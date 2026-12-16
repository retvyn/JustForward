import crypto from "crypto";
import fs from "fs";
import path from "path";
import type { Pool, PoolConnection, PoolOptions } from "mysql2/promise";
import type pg from "pg";
import { loadMysqlDriver, loadPostgresqlDriver, loadSqliteDriver, type SqliteDatabase } from "./databaseDrivers";
import { MIGRATION_TABLES, ensureDatabaseSchema, getDatabaseTableDefs, type ColumnDef } from "./dbSchema";
import {
  type DatabaseConfig, type DatabaseKind, defaultSqlitePath, getDatabaseConfigPath, getDatabaseKind, getDatabasePoolSettings,
  getSchemaDialect, maskDatabaseConfig, queryRaw, readDatabaseConfig, reconnectDatabase, resolveSqliteFilePath, testDatabaseConnection, writeDatabaseConfig,
} from "./dbRuntime";
import { ENV } from "./env";
import { isDockerRuntime } from "./runtimeEnv";
import { exportMigrationSnapshot, summarizeMigrationSnapshot, type MigrationSnapshotSummary } from "./migration";
import { maintainPostgresqlDatabase } from "./postgresqlMaintenance";
import { MYSQL_COMPATIBILITY_FLAGS } from "./mysqlCompatibility";
import { guardDatabasePool, withDatabaseMaintenanceBudget } from "./databaseNetworkGuard";
import { rowBool } from "./repositories/repositoryUtils";
import { setBoundedMapValue } from "./boundedCache";

export type DatabaseSwitchJobStatus = "pending" | "running" | "success" | "failed";
export type DatabaseSwitchStage = "connection" | "permissions" | "schema" | "target-check" | "export" | "transfer" | "optimize" | "switch";
export type DatabaseSwitchFailure = { code: string; message: string; detail: string; suggestion?: string; suggestionCommand?: string };
export interface DatabaseSwitchJob {
  id: string; status: DatabaseSwitchJobStatus; progress: number; step: string; stage?: DatabaseSwitchStage; stageIndex?: number; stageTotal?: number;
  detail?: string; message?: string; error?: string; errorCode?: string; errorDetail?: string; suggestion?: string; suggestionCommand?: string; failedStep?: string;
  currentTable?: string; processedRows?: number; totalRows?: number; processedTables?: number; totalTables?: number;
  sourceType?: DatabaseKind | null; targetType?: DatabaseKind; restartRequired?: boolean; summary?: MigrationSnapshotSummary; inserted?: Record<string, number>;
  startedAt: number; stageStartedAt?: number; updatedAt: number; finishedAt?: number;
}

type TargetHandle = { kind: "mysql"; pool: Pool } | { kind: "postgresql"; pool: pg.Pool } | { kind: "sqlite"; sqlite: SqliteDatabase };
type TargetSession = { kind: "mysql"; executor: PoolConnection } | { kind: "postgresql"; executor: pg.PoolClient } | { kind: "sqlite"; executor: SqliteDatabase };

const MAX_SWITCH_JOBS = 50;
const jobs = new Map<string, DatabaseSwitchJob>();
const tableDefs = new Map(getDatabaseTableDefs().map((t) => [t.name, t]));
let activeJobId: string | null = null;
let restartScheduled = false;

const STAGES: Record<DatabaseSwitchStage, [string, string]> = {
  connection: ["检查目标数据库连接", "验证地址、账号、密码和数据库版本"],
  permissions: ["验证目标数据库权限", "验证建表、写入、修改结构、创建索引和清理权限"],
  schema: ["初始化目标数据库结构", `创建或校验 ${MIGRATION_TABLES.length} 张数据表及索引`],
  "target-check": ["检查目标数据库内容", "确认目标数据库没有需要保留的业务数据"],
  export: ["读取当前面板数据", "正在逐表读取源数据库"],
  transfer: ["写入目标数据库", "正在按表写入并保留原始数据 ID"],
  optimize: ["优化 PostgreSQL 查询性能", "同步序列并更新查询统计信息"],
  switch: ["保存数据库切换配置", "写入新连接配置并准备重启或刷新连接"],
};

export const getDatabaseSwitchStagePlan = (targetType: DatabaseKind): DatabaseSwitchStage[] =>
  targetType === "postgresql" ? ["connection", "permissions", "schema", "target-check", "export", "transfer", "optimize", "switch"]
    : ["connection", "permissions", "schema", "target-check", "export", "transfer", "switch"];

const setJob = (job: DatabaseSwitchJob, patch: Partial<DatabaseSwitchJob>) => {
  Object.assign(job, { ...patch, progress: patch.progress === undefined ? job.progress : Math.max(0, Math.min(100, Math.round(patch.progress))), updatedAt: Date.now() });
  setBoundedMapValue(jobs, job.id, job, MAX_SWITCH_JOBS);
};
const setStage = (job: DatabaseSwitchJob, stage: DatabaseSwitchStage, patch: Partial<DatabaseSwitchJob> = {}) => {
  const plan = getDatabaseSwitchStagePlan(job.targetType || "sqlite"), [label, detail] = STAGES[stage];
  setJob(job, { stage, stageIndex: Math.max(1, plan.indexOf(stage) + 1), stageTotal: plan.length, step: label, detail, ...(job.stage !== stage ? { stageStartedAt: Date.now() } : {}), ...patch });
};

const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e || "未知数据库错误"));
const errCode = (e: unknown) => (e && typeof e === "object" ? String((e as any).code || "").trim() : "");
const q = (kind: DatabaseKind, id: string) => (kind === "mysql" ? `\`${id.replace(/`/g, "``")}\`` : `"${String(id).replace(/"/g, '""')}"`);

export function describeDatabaseSwitchFailure(error: unknown, target: DatabaseConfig): DatabaseSwitchFailure {
  const detail = errMsg(error), code = errCode(error);
  if (target.type === "postgresql" && (/permission denied for schema/i.test(detail) || /no schema has been selected/i.test(detail))) {
    const schema = detail.match(/schema\s+([^\s]+)/i)?.[1]?.replace(/["']/g, "") || "public", user = target.postgresql.user.trim() || "justforward";
    return { code: "POSTGRESQL_SCHEMA_PERMISSION_DENIED", message: `PostgreSQL 账号 ${user} 没有在 ${schema} Schema 中创建和维护数据表的权限。`, detail, suggestion: "请使用数据库管理员授予该账号 Schema 的 USAGE、CREATE 权限，或将目标数据库及 Schema 的所有者改为该账号，然后重新测试连接。", suggestionCommand: `GRANT USAGE, CREATE ON SCHEMA ${q("postgresql", schema)} TO ${q("postgresql", user)};` };
  }
  if (target.type === "postgresql" && (code === "42501" || /permission denied/i.test(detail))) {
    return { code: "POSTGRESQL_WRITE_PERMISSION_DENIED", message: `PostgreSQL 账号 ${target.postgresql.user.trim() || "justforward"} 缺少迁移所需的数据库对象操作权限。`, detail, suggestion: "请将目标数据库及其 Schema 的所有者设为该账号，或授予建表、写入、修改结构、创建索引和删除对象的权限后重新测试。" };
  }
  if (target.type === "mysql" && (["ER_DBACCESS_DENIED_ERROR", "ER_TABLEACCESS_DENIED_ERROR", "ER_SPECIFIC_ACCESS_DENIED_ERROR"].includes(code) || /access denied|command denied/i.test(detail))) {
    return { code: "MYSQL_WRITE_PERMISSION_DENIED", message: `MySQL 账号 ${target.mysql.user.trim() || "justforward"} 缺少迁移所需的建表或写入权限。`, detail, suggestion: "请授予目标数据库的 CREATE、ALTER、INDEX、SELECT、INSERT、UPDATE、DELETE、DROP 权限后重新测试连接。" };
  }
  if (target.type === "sqlite" && (/readonly|read-only|unable to open database file/i.test(detail) || code.startsWith("SQLITE_READONLY"))) {
    return { code: "SQLITE_NOT_WRITABLE", message: "SQLite 数据文件或所在目录不可写。", detail, suggestion: "请检查面板进程对 SQLite 文件及其所在目录的读写权限和剩余磁盘空间。" };
  }
  return { code: code || "DATABASE_SWITCH_FAILED", message: detail, detail };
}

class SwitchValidationError extends Error {
  constructor(readonly failure: DatabaseSwitchFailure) {
    super([failure.message, failure.suggestion ? `处理建议：${failure.suggestion}` : "", failure.suggestionCommand ? `授权命令：${failure.suggestionCommand}` : ""].filter(Boolean).join("\n"));
    this.name = "DatabaseSwitchValidationError";
  }
}

export const getDatabaseSwitchJob = (id: string) => jobs.get(id) || null;
function envOverrideReason() {
  if (String(ENV.databaseType || "").trim()) return "当前服务通过 DATABASE_TYPE/DB_TYPE 强制指定数据库类型，面板内切换不会在重启后生效，请先移除该环境变量。";
  if (String(ENV.mysqlUrl || "").trim() || (ENV.mysqlHost && ENV.mysqlUser && ENV.mysqlDatabase)) return "当前服务通过 MySQL 环境变量指定数据库连接，面板内切换不会在重启后生效，请先移除 MYSQL_URL 或 MYSQL_HOST/MYSQL_USER/MYSQL_DATABASE。";
  if (String(ENV.postgresUrl || "").trim() || (ENV.postgresHost && ENV.postgresUser && ENV.postgresDatabase)) return "当前服务通过 PostgreSQL 环境变量指定数据库连接，面板内切换不会在重启后生效，请先移除 POSTGRES_URL 或 POSTGRES_HOST/POSTGRES_USER/POSTGRES_DATABASE。";
  return null;
}

export function getDatabaseSwitchStatus() {
  const cur = readDatabaseConfig();
  return { current: maskDatabaseConfig(cur), currentType: cur?.type ?? null, activeType: getDatabaseKind(), schemaDialect: getSchemaDialect(), defaultSqlitePath: defaultSqlitePath(), blockedReason: envOverrideReason(), activeJob: activeJobId ? getDatabaseSwitchJob(activeJobId) : null };
}

const normNet = (c: { host: string; port?: number; user: string; password?: string; database: string; ssl?: boolean }, defPort: number) =>
  ({ host: c.host.trim(), port: Number(c.port || defPort), user: c.user.trim(), password: c.password || "", database: c.database.trim(), ssl: !!c.ssl });
const normSqlitePath = (c: DatabaseConfig & { type: "sqlite" }) => resolveSqliteFilePath(c.sqlite.path);
const insideDir = (fp: string, dir: string) => { const rel = path.relative(dir, fp); return Boolean(rel) && !rel.startsWith("..") && !path.isAbsolute(rel); };

export function assertSqliteTargetPersistable(target: DatabaseConfig) {
  if (target.type !== "sqlite" || !isDockerRuntime()) return;
  const resolved = normSqlitePath(target), dataDir = path.resolve(path.dirname(defaultSqlitePath())), cfgDir = path.resolve(path.dirname(getDatabaseConfigPath()));
  if (resolved === ":memory:" || (!insideDir(resolved, dataDir) && !insideDir(resolved, cfgDir))) {
    throw new SwitchValidationError({ code: "SQLITE_PATH_NOT_PERSISTENT", message: `Docker 部署下 SQLite 数据文件必须位于持久化挂载目录 ${dataDir} 内（对应宿主机 ./data），当前路径在容器重建后会丢失数据。`, detail: resolved, suggestion: `请将 SQLite 数据文件路径改为 ${path.join(dataDir, "justforward.db")} 或该目录下的其他 .db 文件。` });
  }
}

function sameLocation(a: DatabaseConfig | null, b: DatabaseConfig) {
  if (!a || a.type !== b.type) return false;
  if (a.type === "sqlite" && b.type === "sqlite") return normSqlitePath(a) === normSqlitePath(b);
  const l = a.type === "mysql" ? normNet(a.mysql, 3306) : a.type === "postgresql" ? normNet(a.postgresql, 5432) : null;
  const r = b.type === "mysql" ? normNet(b.mysql, 3306) : b.type === "postgresql" ? normNet(b.postgresql, 5432) : null;
  return Boolean(l && r && l.host.toLowerCase() === r.host.toLowerCase() && l.port === r.port && l.database === r.database);
}

function assertSwitchAllowed(target: DatabaseConfig) {
  const blocked = envOverrideReason();
  if (blocked) throw new Error(blocked);
  assertSqliteTargetPersistable(target);
  if (sameLocation(readDatabaseConfig(), target)) throw new Error("目标数据库与当前数据库相同，无需执行迁移切换。");
}

export async function testDatabaseSwitchTarget(target: DatabaseConfig) {
  assertSwitchAllowed(target);
  let handle: TargetHandle | null = null;
  try {
    await testDatabaseConnection(target);
    handle = await openTarget(target);
    return { success: true, message: "目标数据库连接及迁移写入权限验证通过", checks: await verifyWriteAccess(handle) };
  } catch (err) { throw new SwitchValidationError(describeDatabaseSwitchFailure(err, target)); } finally { await closeTarget(handle); }
}

async function openTarget(cfg: DatabaseConfig): Promise<TargetHandle> {
  const p = getDatabasePoolSettings();
  if (cfg.type === "mysql") {
    const c = normNet(cfg.mysql, 3306), mysql = await loadMysqlDriver();
    const opts: PoolOptions = { host: c.host, port: c.port, user: c.user, password: c.password, database: c.database, waitForConnections: true, connectionLimit: p.maxOpen, maxIdle: p.maxIdle, idleTimeout: p.idleTimeoutMillis, queueLimit: p.queueLimit, connectTimeout: p.connectTimeoutMillis, timezone: "+00:00", dateStrings: false, flags: MYSQL_COMPATIBILITY_FLAGS, ssl: c.ssl ? {} : undefined };
    const pool = guardDatabasePool(mysql.createPool(opts), "mysql", getDatabasePoolSettings);
    try { await pool.query("SELECT 1"); } catch (e) { await pool.end().catch(() => undefined); throw e; }
    return { kind: "mysql", pool };
  }
  if (cfg.type === "postgresql") {
    const c = normNet(cfg.postgresql, 5432), pg = await loadPostgresqlDriver();
    const pool = guardDatabasePool(new pg.Pool({ host: c.host, port: c.port, user: c.user, password: c.password, database: c.database, max: p.maxOpen, min: p.maxIdle, idleTimeoutMillis: p.idleTimeoutMillis, connectionTimeoutMillis: p.connectTimeoutMillis, maxLifetimeSeconds: p.maxLifetimeSeconds, ssl: c.ssl ? true : undefined } as pg.PoolConfig), "postgresql", getDatabasePoolSettings);
    pool.on("error", () => {});
    try { await pool.query("SELECT 1"); } catch (e) { await pool.end().catch(() => undefined); throw e; }
    return { kind: "postgresql", pool };
  }
  const sp = normSqlitePath(cfg), Database = await loadSqliteDriver();
  fs.mkdirSync(path.dirname(sp), { recursive: true });
  const sqlite = new Database(sp);
  sqlite.pragma("journal_mode = WAL"); sqlite.pragma("foreign_keys = ON"); sqlite.prepare("SELECT 1").get();
  return { kind: "sqlite", sqlite };
}

async function closeTarget(h: TargetHandle | null) {
  if (!h) return;
  if (h.kind === "sqlite") { try { h.sqlite.close(); } catch {} return; }
  await h.pool.end().catch(() => undefined);
}

export const databaseSwitchProbeValueType = (kind: DatabaseKind) => (kind === "mysql" ? "VARCHAR(191)" : "TEXT");
const pgSql = (sql: string, params: any[] = []) => { let i = 0; return { text: sql.replace(/\?/g, () => `$${++i}`), values: params }; };
const normTargetVal = (v: any, k: DatabaseKind) => (v instanceof Date ? Math.floor(v.getTime() / 1000) : typeof v === "boolean" && k !== "postgresql" ? (v ? 1 : 0) : v);

async function tQuery<T = Record<string, any>>(s: TargetSession, sql: string, params: any[] = []): Promise<T[]> {
  const n = params.map((v) => normTargetVal(v, s.kind));
  if (s.kind === "mysql") return (await s.executor.query(sql, n))[0] as T[];
  if (s.kind === "postgresql") return (await s.executor.query(pgSql(sql, n))).rows as T[];
  return s.executor.prepare(sql).all(...n) as T[];
}
async function tExec(s: TargetSession, sql: string, params: any[] = []) {
  const n = params.map((v) => normTargetVal(v, s.kind));
  if (s.kind === "mysql") return (await s.executor.execute(sql, n))[0];
  if (s.kind === "postgresql") return s.executor.query(pgSql(sql, n));
  return s.executor.prepare(sql).run(...n);
}

async function withSession<T>(h: TargetHandle, fn: (s: TargetSession) => Promise<T>) {
  if (h.kind === "sqlite") return fn({ kind: "sqlite", executor: h.sqlite });
  if (h.kind === "mysql") { const c = await h.pool.getConnection(); try { return await fn({ kind: "mysql", executor: c }); } finally { c.release(); } }
  const c = await h.pool.connect(); try { return await fn({ kind: "postgresql", executor: c }); } finally { c.release(); }
}

async function verifyWriteAccess(handle: TargetHandle) {
  const suf = crypto.randomBytes(6).toString("hex"), tbl = `_justforward_switch_probe_${suf}`, idx = `_justforward_switch_probe_idx_${suf}`;
  await withSession(handle, async (s) => {
    const qi = (id: string) => q(s.kind, id), tn = qi(tbl);
    let created = false, opErr: unknown;
    try {
      await tExec(s, `CREATE TABLE ${tn} (${qi("id")} INTEGER PRIMARY KEY, ${qi("value")} ${databaseSwitchProbeValueType(s.kind)} NOT NULL)`); created = true;
      await tExec(s, `INSERT INTO ${tn} (${qi("id")}, ${qi("value")}) VALUES (?, ?)`, [1, "justforward-write-check"]);
      await tExec(s, `UPDATE ${tn} SET ${qi("value")} = ? WHERE ${qi("id")} = ?`, ["justforward-update-check", 1]);
      await tExec(s, `ALTER TABLE ${tn} ADD COLUMN ${qi("checked")} INTEGER DEFAULT 0`);
      await tExec(s, `CREATE INDEX ${qi(idx)} ON ${tn} (${qi("value")})`);
      await tExec(s, `DELETE FROM ${tn} WHERE ${qi("id")} = ?`, [1]);
    } catch (e) { opErr = e; }
    if (created) try { await tExec(s, `DROP TABLE ${tn}`); } catch (e) { opErr ||= e; }
    if (opErr) throw opErr;
  });
  return ["连接", "建表", "写入", "修改表结构", "创建索引", "清理"];
}

function normColVal(v: any, k: DatabaseKind, col: ColumnDef) {
  if (v == null) return v;
  if (v instanceof Date) return Math.floor(v.getTime() / 1000);
  if (col.type === "bool") { const b = rowBool(v); return k === "postgresql" ? b : b ? 1 : 0; }
  if (col.type === "id" || col.type === "int" || col.type === "epoch") {
    if (v === "") return null;
    if (col.type === "epoch" && typeof v === "string") { const p = Date.parse(v); if (Number.isFinite(p)) return Math.floor(p / 1000); }
    const n = Number(v); return Number.isFinite(n) ? n : v;
  }
  return col.type === "bigint" && typeof v === "bigint" ? v.toString() : v;
}

const tCount = async (s: TargetSession, t: string) => Number((await tQuery<{ count: any }>(s, `SELECT COUNT(*) as ${q(s.kind, "count")} FROM ${q(s.kind, t)}`))[0]?.count || 0);

async function assertEmptyTarget(s: TargetSession) {
  const blocking: string[] = [];
  for (const t of MIGRATION_TABLES) { const c = await tCount(s, t); if (t !== "system_settings" && c > 0) blocking.push(`${t}(${c})`); }
  if (blocking.length === 1 && blocking[0] === "users(1)") {
    const rows = await tQuery<any>(s, `SELECT ${q(s.kind, "username")}, ${q(s.kind, "role")}, ${q(s.kind, "mustChangePassword")} FROM ${q(s.kind, "users")} LIMIT 2`);
    if (rows.length === 1 && String(rows[0].username ?? "") === "JustForward" && String(rows[0].role ?? "") === "admin" && rowBool(rows[0].mustChangePassword) && (await tCount(s, "auth_sessions").catch(() => 0)) === 0) {
      await tExec(s, `DELETE FROM ${q(s.kind, "users")}`); return;
    }
  }
  if (blocking.length) throw new Error(`目标数据库不是空库，请先使用新的空数据库。已发现数据表：${blocking.slice(0, 6).join("、")}${blocking.length > 6 ? " 等" : ""}`);
}

async function insertRow(s: TargetSession, table: string, row: Record<string, any>) {
  const def = tableDefs.get(table); if (!def) return false;
  if (table === "system_settings") { const k = String(row.key || ""); if (!k) return false; await tExec(s, `DELETE FROM ${q(s.kind, table)} WHERE ${q(s.kind, "key")} = ?`, [k]); }
  const cols = def.columns.filter((c) => row[c.name] !== undefined); if (!cols.length) return false;
  await tExec(s, `INSERT INTO ${q(s.kind, table)} (${cols.map((c) => q(s.kind, c.name)).join(", ")}) VALUES (${cols.map(() => "?").join(", ")})`, cols.map((c) => normColVal(row[c.name], s.kind, c)));
  return true;
}

async function runTargetTx<T>(h: TargetHandle, fn: (s: TargetSession) => Promise<T>) {
  if (h.kind === "sqlite") {
    try { h.sqlite.exec("BEGIN IMMEDIATE"); const r = await fn({ kind: "sqlite", executor: h.sqlite }); h.sqlite.exec("COMMIT"); return r; }
    catch (e) { try { h.sqlite.exec("ROLLBACK"); } catch {} throw e; }
  }
  if (h.kind === "mysql") {
    const conn = await h.pool.getConnection(); let rbErr: unknown = null;
    try { await conn.beginTransaction(); const r = await fn({ kind: "mysql", executor: conn }); await conn.commit(); return r; }
    catch (e) { await conn.rollback().catch((re) => { rbErr = re; }); throw e; }
    finally { if (rbErr) try { conn.destroy(); } catch {} else conn.release(); }
  }
  const client = await h.pool.connect(); let rbErr: unknown = null;
  try { await client.query("BEGIN"); const r = await fn({ kind: "postgresql", executor: client }); await client.query("COMMIT"); return r; }
  catch (e) { await client.query("ROLLBACK").catch((re) => { rbErr = re; }); throw e; }
  finally { if (rbErr) client.release(rbErr instanceof Error ? rbErr : new Error(String(rbErr))); else client.release(); }
}

export function startDatabaseSwitch(target: DatabaseConfig) {
  const active = activeJobId ? getDatabaseSwitchJob(activeJobId) : null;
  if (active?.status === "pending" || active?.status === "running") throw new Error("已有数据库切换任务正在执行，请等待完成后再操作。");
  assertSwitchAllowed(target);
  const startedAt = Date.now();
  const job: DatabaseSwitchJob = { id: crypto.randomUUID(), status: "pending", progress: 0, step: "等待数据库切换开始", sourceType: readDatabaseConfig()?.type ?? null, targetType: target.type, startedAt, updatedAt: startedAt };
  setBoundedMapValue(jobs, job.id, job, MAX_SWITCH_JOBS); activeJobId = job.id;

  void withDatabaseMaintenanceBudget(async () => {
    let handle: TargetHandle | null = null;
    try {
      setStage(job, "connection", { status: "running", progress: 5 });
      await testDatabaseConnection(target);
      setStage(job, "connection", { progress: 10, detail: "连接和数据库版本检查通过，正在建立迁移会话" });
      handle = await openTarget(target);
      setStage(job, "permissions", { progress: 15 }); await verifyWriteAccess(handle);
      setStage(job, "schema", { progress: 25 }); await ensureDatabaseSchema(handle.kind === "sqlite" ? handle.sqlite : handle.pool);

      const result = await runTargetTx(handle, async (s) => {
        setStage(job, "target-check", { progress: 32 });
        await assertEmptyTarget(s);
        await tExec(s, `DELETE FROM ${q(s.kind, "system_settings")}`);
        setStage(job, "export", { progress: 34, currentTable: undefined, processedRows: 0, totalRows: undefined, processedTables: 0, totalTables: MIGRATION_TABLES.length });
        const snap = await exportMigrationSnapshot(undefined, { consistent: true, onProgress: ({ table, tableIndex, tableTotal, status, rowCount }) => setStage(job, "export", { progress: 34 + Math.floor((tableIndex / Math.max(1, tableTotal)) * 10), currentTable: table, processedTables: status === "complete" ? tableIndex : tableIndex - 1, totalTables: tableTotal, detail: status === "complete" ? `已读取源表 ${table}（${tableIndex}/${tableTotal}，${rowCount || 0} 行）` : `正在读取源表 ${table}（${tableIndex}/${tableTotal}）` }) });
        const summary = summarizeMigrationSnapshot(snap), srcKind = getDatabaseKind() || "sqlite";
        const sessions = await queryRaw<Record<string, any>>(`SELECT * FROM ${q(srcKind, "auth_sessions")} WHERE ${q(srcKind, "revokedAt")} IS NULL`).catch(() => []);
        const inserted: Record<string, number> = {}, totalRows = MIGRATION_TABLES.reduce((sum, t) => sum + (snap.tables?.[t]?.length || 0), 0);
        const popTables = MIGRATION_TABLES.filter((t) => (snap.tables?.[t]?.length || 0) > 0);
        let processed = 0, doneTables = 0;
        setStage(job, "transfer", { progress: 45, detail: `准备写入 ${totalRows} 行数据，涉及 ${popTables.length} 张表`, currentTable: undefined, processedRows: 0, totalRows, processedTables: 0, totalTables: popTables.length });
        for (const t of MIGRATION_TABLES) {
          const rows = snap.tables?.[t] || []; if (!rows.length) continue;
          for (let i = 0; i < rows.length; i += 1) {
            if (await insertRow(s, t, rows[i])) inserted[t] = (inserted[t] || 0) + 1;
            processed += 1;
            if (processed === totalRows || processed % 10 === 0 || i === rows.length - 1) {
              setStage(job, "transfer", { progress: 45 + Math.floor((processed / Math.max(1, totalRows)) * 46), detail: `正在写入 ${t}（本表 ${i + 1}/${rows.length}，总计 ${processed}/${totalRows} 行）`, currentTable: t, processedRows: processed, totalRows, processedTables: doneTables, totalTables: popTables.length });
            }
          }
          if (snap.tables) snap.tables[t] = [];
          doneTables += 1;
          setStage(job, "transfer", { processedTables: doneTables, detail: `已完成 ${t}（${doneTables}/${popTables.length} 张表，总计 ${processed}/${totalRows} 行）` });
        }
        setStage(job, "transfer", { progress: 92, detail: "数据写入完成，正在同步数据库切换标记和序列", currentTable: "system_settings", processedRows: processed, totalRows, processedTables: doneTables, totalTables: popTables.length });
        await tExec(s, `DELETE FROM ${q(s.kind, "auth_sessions")}`);
        for (const sr of sessions) await insertRow(s, "auth_sessions", sr);
        const now = Math.floor(Date.now() / 1000);
        const settings: Record<string, string> = { databaseConfigured: "true", databaseType: target.type, mysqlConfigured: target.type === "mysql" ? "true" : "false", mysqlHost: target.type === "mysql" ? target.mysql.host.trim() : "", mysqlDatabase: target.type === "mysql" ? target.mysql.database.trim() : "", postgresqlConfigured: target.type === "postgresql" ? "true" : "false", postgresqlHost: target.type === "postgresql" ? target.postgresql.host.trim() : "", postgresqlDatabase: target.type === "postgresql" ? target.postgresql.database.trim() : "", sqlitePath: target.type === "sqlite" ? normSqlitePath(target) : "", setupDataChoice: "use-existing", databaseSwitchLastAt: String(now) };
        for (const [k, v] of Object.entries(settings)) await insertRow(s, "system_settings", { key: k, value: v, updatedAt: now });
        if (s.kind === "postgresql") {
          for (const t of [...MIGRATION_TABLES, "auth_sessions"]) {
            if (!tableDefs.get(t)?.columns.some((c) => c.type === "id")) continue;
            const mx = `(SELECT COALESCE(MAX(${q("postgresql", "id")}), 0) FROM ${q("postgresql", t)})`;
            await tExec(s, `SELECT CASE WHEN pg_get_serial_sequence(?, 'id') IS NOT NULL THEN setval(pg_get_serial_sequence(?, 'id')::regclass, GREATEST(${mx}, 1), ${mx} > 0) END`, [t, t]);
          }
        }
        return { summary, inserted };
      });

      if (handle.kind === "postgresql") {
        setStage(job, "optimize", { progress: 95 });
        await maintainPostgresqlDatabase(handle.pool, { forceAnalyze: true }).catch(() => undefined);
      } else if (handle.kind === "sqlite") try { handle.sqlite.pragma("wal_checkpoint(TRUNCATE)"); } catch {}
      await closeTarget(handle); handle = null;

      setStage(job, "switch", { progress: 97 });
      const restartRequired = getSchemaDialect() !== target.type;
      const prevConfig = readDatabaseConfig();
      writeDatabaseConfig(target);
      if (restartRequired) {
        if (!restartScheduled) {
          restartScheduled = true;
          setTimeout(() => { console.info("[DatabaseSwitch] requesting graceful shutdown"); setTimeout(() => process.exit(0), 5000).unref?.(); try { process.kill(process.pid, "SIGTERM"); } catch { process.exit(0); } }, 1500).unref?.();
        }
      } else {
        try {
          await reconnectDatabase();
          await ensureDatabaseSchema();
        } catch (switchErr) {
          if (prevConfig) {
            try { writeDatabaseConfig(prevConfig); await reconnectDatabase(); } catch {}
          }
          throw switchErr;
        }
      }
      setJob(job, { status: "success", progress: 100, step: restartRequired ? "迁移完成，正在重启面板" : "迁移完成，已切换数据库", detail: restartRequired ? "目标数据库已就绪，面板进程正在重启" : "目标数据库已就绪并已启用新连接", message: restartRequired ? "目标数据库已迁移完成，面板将自动重启以加载新的数据库类型。" : "目标数据库已迁移完成，面板已切换到新的数据库连接。", restartRequired, summary: result.summary, inserted: result.inserted, finishedAt: Date.now() });
    } catch (err) {
      const failedStep = job.step, f = err instanceof SwitchValidationError ? err.failure : describeDatabaseSwitchFailure(err, target);
      console.warn(`[DatabaseSwitch] failed stage=${job.stage || "unknown"} code=${f.code}: ${f.detail}`);
      setJob(job, { status: "failed", progress: Math.max(job.progress, 1), step: `${failedStep}失败`, detail: f.message, error: f.message, errorCode: f.code, errorDetail: f.detail, suggestion: f.suggestion, suggestionCommand: f.suggestionCommand, failedStep, finishedAt: Date.now() });
    } finally {
      await closeTarget(handle);
      const latest = activeJobId ? getDatabaseSwitchJob(activeJobId) : null;
      if (latest && latest.id === job.id && latest.status !== "pending" && latest.status !== "running") activeJobId = null;
    }
  });
  return job;
}
