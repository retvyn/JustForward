import fs from "node:fs";
import path from "node:path";
import { AsyncLocalStorage } from "node:async_hooks";
import type { ConnectionOptions, Pool, PoolOptions } from "mysql2/promise";
import type pg from "pg";
import { sql, type SQL } from "drizzle-orm";
import type { SqliteRemoteDatabase } from "drizzle-orm/sqlite-proxy";
import { SCHEMA_DIALECT } from "../drizzle/schema";
import type * as schema from "../drizzle/schema";
import { ENV, isDockerRuntime } from "./env";
import { databaseHealth, guardDatabasePool } from "./databaseHealthState";
import { dashboardSummaries, operationsSummaries } from "./backgroundSummaryCache";
import { displayQueries } from "./displayQueryCache";
import { clearAllHostOccupiedPorts } from "./agentRuntimeState";
import { getSetting, invalidateAgentAuthTokenCandidates, setSetting } from "./repositories/settingsRepository";
import { clearRuleLatencyQueryCaches, latencyHistoryQueryCache } from "./linkLatencyState";
import { agentStatusOrderGuard } from "./agentStatusOrdering";
import { agentHeartbeatGate, agentStableHeartbeatPlanCache, resetTopologyEpoch } from "./agentHeartbeatGate";
import { agentTcpingReportGate } from "./agentReportRoutes";

export type DatabaseKind = "mysql" | "sqlite" | "postgresql";
export type Db = SqliteRemoteDatabase<typeof schema>;
export const MYSQL_MIN_VERSION = "8.0.13", MYSQL_COMPATIBILITY_FLAGS = ["-CLIENT_QUERY_ATTRIBUTES"];
const MYSQL_MIN_PARTS = [8, 0, 13] as const;
export interface MysqlConfig { host: string; port: number; user: string; password: string; database: string; ssl?: boolean }
export interface SqliteConfig { path: string }
export type PostgresqlConfig = MysqlConfig;
export type DatabaseConfig = { type: "mysql"; mysql: MysqlConfig } | { type: "sqlite"; sqlite: SqliteConfig } | { type: "postgresql"; postgresql: PostgresqlConfig };
export type DatabasePoolSettings = { maxOpen: number; maxIdle: number; queueLimit: number; idleTimeoutMillis: number; maxLifetimeSeconds: number; connectTimeoutMillis: number };
export type TransactionAttemptState = { rolledBack: boolean };
export type RawSqlFragment = { sql: string; params: any[] };
export interface SqliteRunResult { changes: number; lastInsertRowid: number | bigint }
export interface SqliteStatement<B extends unknown[] = any[], R = any> { run(...params: B): SqliteRunResult; get(...params: B): R | undefined; all(...params: B): R[]; raw(toggle?: boolean): this }
export interface SqliteDatabase { readonly name: string; readonly readonly: boolean; readonly open: boolean; readonly inTransaction: boolean; prepare<B extends unknown[] = any[], R = any>(sql: string): SqliteStatement<B, R>; exec(sql: string): this; pragma(source: string, options?: { simple?: boolean }): any; transaction<F extends (...args: any[]) => any>(fn: F): (...args: Parameters<F>) => ReturnType<F>; close(): this }
export type SqliteDatabaseConstructor = new (filename: string, options?: { readonly?: boolean; timeout?: number }) => SqliteDatabase;
export class DatabaseWriteFrozenError extends Error { constructor(m = "数据库正在执行切换迁移，暂不允许写入操作，请稍后重试") { super(m); this.name = "DatabaseWriteFrozenError"; } }
export class DatabaseNotConfiguredError extends Error { constructor(m = "Database is not configured") { super(m); this.name = "DatabaseNotConfiguredError"; } }
export class DatabaseDialectMismatchError extends Error { constructor(public configuredType: DatabaseKind, public schemaType: DatabaseKind) { super(`Database type changed to ${configuredType}; server restart is required`); this.name = "DatabaseDialectMismatchError"; } }
export function databasePoolSettingsForHostCount(value: unknown): DatabasePoolSettings {
  const n = Math.max(0, Math.floor(Number(value) || 0)), [maxOpen, queueLimit] = n > 100 ? [32, 512] : n > 30 ? [24, 384] : [16, 256];
  return { maxOpen, maxIdle: maxOpen, queueLimit, idleTimeoutMillis: 300_000, maxLifetimeSeconds: 0, connectTimeoutMillis: 6_000 };
}
export function isRetryableTransactionConflict(error: unknown): boolean {
  const seen = new Set<unknown>();
  for (let cur: any = error; cur && !seen.has(cur) && seen.size < 8; cur = cur.cause) { seen.add(cur); if (cur.code === "ER_LOCK_DEADLOCK" || Number(cur.errno) === 1213 || cur.code === "40P01" || cur.code === "40001") return true; }
  return false;
}
export async function retryTransactionConflicts<T>(run: (s: TransactionAttemptState) => Promise<T>, enabled = false): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    const state = { rolledBack: false };
    try { return await run(state); } catch (err) {
      if (!enabled || !state.rolledBack || attempt >= 2 || !isRetryableTransactionConflict(err)) throw err;
      await new Promise((r) => setTimeout(r, 10 * (attempt + 1) + Math.floor(Math.random() * 20)));
    }
  }
}
const loadDriver = async <T>(pkg: string, label: string, loader: () => Promise<{ default: T }>): Promise<T> => {
  try { return (await loader()).default; } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    if (String((error as any)?.code || "") === "ERR_MODULE_NOT_FOUND" || /Cannot find (?:package|module)/i.test(msg)) throw new Error(`当前环境仅安装了已选数据库驱动，未安装 ${label} 驱动（${pkg}）。如需切换数据库类型，请先在面板目录执行 pnpm install --prod --frozen-lockfile 补齐驱动后重试。`);
    throw error;
  }
};
export const loadMysqlDriver = () => loadDriver("mysql2", "MySQL", () => import("mysql2/promise"));
export const loadPostgresqlDriver = () => loadDriver("pg", "PostgreSQL", () => import("pg"));
let cachedSqliteCtor: Promise<SqliteDatabaseConstructor> | null = null;
const normSqVal = (v: unknown): any => (v === undefined ? null : typeof v === "boolean" ? (v ? 1 : 0) : v);
const isNamedBind = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v) && !ArrayBuffer.isView(v) && !(v instanceof ArrayBuffer) && !(v instanceof Date);
function normalizeBindArgs(args: unknown[]): any[] {
  if (!args.length || args.every((a) => a !== undefined && typeof a !== "boolean" && !Array.isArray(a) && !isNamedBind(a))) return args;
  const out: any[] = [], push = (v: unknown) => { if (!isNamedBind(v)) { out.push(normSqVal(v)); return; } out.push(Object.fromEntries(Object.entries(v).map(([k, val]) => [k, normSqVal(val)]))); };
  for (const a of args) if (Array.isArray(a)) for (const x of a) push(x); else push(a);
  return out;
}
const toPlainRow = (row: unknown): any => (!row || typeof row !== "object" || Array.isArray(row) ? row : { ...(row as any) });
export async function loadSqliteDriver(): Promise<SqliteDatabaseConstructor> {
  return (cachedSqliteCtor ??= (async () => {
    const origWarn = process.emitWarning;
    process.emitWarning = ((w: unknown, ...args: any[]) => {
      const t = typeof args[0] === "string" ? args[0] : (args[0] && typeof args[0] === "object" ? (args[0] as any).type : undefined);
      if (((w instanceof Error ? w.name : t) === "ExperimentalWarning" || /ExperimentalWarning/i.test(String(t || ""))) && /SQLite is an experimental feature/i.test(w instanceof Error ? w.message : String(w ?? ""))) return;
      return Reflect.apply(origWarn, process, [w, ...args]);
    }) as typeof process.emitWarning;
    let mod: typeof import("node:sqlite"); try { mod = await import("node:sqlite"); } finally { process.emitWarning = origWarn; }
    const { DatabaseSync } = mod;
    return class NodeSqliteDatabase implements SqliteDatabase {
      readonly #db: import("node:sqlite").DatabaseSync; readonly #filename: string; readonly #readonly: boolean; #txDepth = 0; #spSeq = 0;
      constructor(filename: string, options: { readonly?: boolean; timeout?: number } = {}) {
        this.#filename = String(filename); this.#readonly = Boolean(options.readonly);
        const timeout = options.timeout === undefined ? 5000 : (Number.isFinite(options.timeout) && options.timeout >= 0 ? Math.floor(options.timeout) : undefined);
        this.#db = new DatabaseSync(this.#filename, { readOnly: this.#readonly, enableForeignKeyConstraints: false, ...(timeout !== undefined ? { timeout } : {}) });
        if (timeout !== undefined && timeout > 0) this.#db.exec(`PRAGMA busy_timeout = ${timeout}`);
      }
      get name() { return this.#filename; } get readonly() { return this.#readonly; } get open() { return this.#db.isOpen; }
      get inTransaction() { const n = (this.#db as any).isTransaction; return typeof n === "boolean" ? n : this.#txDepth > 0; }
      prepare<B extends unknown[] = any[], R = any>(sqlText: string): SqliteStatement<B, R> {
        const stmt = this.#db.prepare(sqlText); stmt.setAllowBareNamedParameters?.(true); stmt.setAllowUnknownNamedParameters?.(true);
        let rawMode = false, arrFlag = false, bigFlag = false;
        const sync = (arr: boolean, big: boolean) => { if (arrFlag !== arr) { stmt.setReturnArrays(arr); arrFlag = arr; } if (bigFlag !== big) { stmt.setReadBigInts(big); bigFlag = big; } };
        return {
          raw(t = true) { rawMode = Boolean(t); return this; },
          run(...p: B): SqliteRunResult { sync(rawMode, true); const r = stmt.run(...normalizeBindArgs(p)), id = r.lastInsertRowid; return { changes: Number(r.changes), lastInsertRowid: typeof id === "bigint" && id >= Number.MIN_SAFE_INTEGER && id <= Number.MAX_SAFE_INTEGER ? Number(id) : id }; },
          get(...p: B): R | undefined { sync(rawMode, false); const row = stmt.get(...normalizeBindArgs(p)); return row === undefined ? undefined : (rawMode ? row : toPlainRow(row)) as R; },
          all(...p: B): R[] { sync(rawMode, false); const rows = stmt.all(...normalizeBindArgs(p)) as unknown[]; if (!rawMode) for (let i = 0; i < rows.length; i++) rows[i] = toPlainRow(rows[i]); return rows as R[]; },
        };
      }
      exec(s: string) { this.#db.exec(s); return this; }
      pragma(source: string, opts?: { simple?: boolean }) {
        const t = String(source || "").trim(), rows = this.prepare(/^\s*PRAGMA\b/i.test(t) ? t : `PRAGMA ${t}`).all();
        if (!opts?.simple) return rows;
        const first = rows[0] as Record<string, unknown> | undefined, k = first ? Object.keys(first)[0] : undefined;
        return k === undefined ? undefined : first![k];
      }
      transaction<F extends (...args: any[]) => any>(fn: F) {
        return (...args: Parameters<F>): ReturnType<F> => {
          const nested = this.inTransaction, sp = nested ? `__jf_sp_${++this.#spSeq}` : "";
          this.#db.exec(nested ? `SAVEPOINT ${sp}` : "BEGIN"); this.#txDepth++;
          try { const res = fn(...args); if (res && typeof (res as any).then === "function") throw new TypeError("Transaction function cannot return a promise"); this.#db.exec(nested ? `RELEASE ${sp}` : "COMMIT"); return res; }
          catch (err) { try { this.#db.exec(nested ? `ROLLBACK TO ${sp}; RELEASE ${sp}` : "ROLLBACK"); } catch {} throw err; }
          finally { this.#txDepth = Math.max(0, this.#txDepth - 1); }
        };
      }
      close() { if (this.#db.isOpen) this.#db.close(); return this; }
    };
  })().catch((e) => { cachedSqliteCtor = null; throw e; }));
}
type PreparedCacheBucket = { prepareFn: SqliteDatabase["prepare"]; plain: Map<string, SqliteStatement>; raw: Map<string, SqliteStatement> };
const PREPARED_SKIP_RE = /^\s*(?:CREATE|ALTER|DROP|REINDEX|VACUUM|ATTACH|DETACH|PRAGMA)\b/i, WRITE_SQL_RE = /^\s*(?:INSERT|UPDATE|DELETE|REPLACE|CREATE|ALTER|DROP)\b/i;
let preparedCaches = new WeakMap<SqliteDatabase, PreparedCacheBucket>(), writeFrozen = false;
export function prepareCached(sqlite: SqliteDatabase, sqlText: string, rawMode = false): SqliteStatement {
  if (PREPARED_SKIP_RE.test(sqlText)) { preparedCaches.delete(sqlite); const s = sqlite.prepare(sqlText); return rawMode ? s.raw() : s; }
  let bucket = preparedCaches.get(sqlite);
  if (!bucket || bucket.prepareFn !== sqlite.prepare) { bucket = { prepareFn: sqlite.prepare, plain: new Map(), raw: new Map() }; preparedCaches.set(sqlite, bucket); }
  const map = rawMode ? bucket.raw : bucket.plain; let stmt = map.get(sqlText); if (stmt) return stmt;
  if (map.size >= 512) map.clear();
  stmt = sqlite.prepare(sqlText); if (rawMode) stmt.raw(); map.set(sqlText, stmt); return stmt;
}
export const clearPreparedStatementCache = (sqlite?: SqliteDatabase) => { if (sqlite) preparedCaches.delete(sqlite); else preparedCaches = new WeakMap(); };
export const setDatabaseWriteFrozen = (frozen: boolean) => { writeFrozen = frozen; };
const assertWriteAllowed = (sqlText: string) => { if (writeFrozen && WRITE_SQL_RE.test(sqlText)) throw new DatabaseWriteFrozenError(); };
const reportingClient = <T extends object>(client: T): T => new Proxy(client, {
  get(target, key) {
    const value = Reflect.get(target, key, target);
    if (typeof value !== "function") return value;
    if (key !== "query" && key !== "execute") return value.bind(target);
    return (...args: any[]) => {
      try {
        const sqlArg = typeof args[0] === "string" ? args[0] : typeof args[0]?.text === "string" ? args[0].text : "";
        if (sqlArg) assertWriteAllowed(sqlArg);
        const res = Reflect.apply(value, target, args);
        return res?.catch ? res.catch((err: unknown) => { databaseHealth.unavailable(err); throw err; }) : res;
      } catch (err) { if (!(err instanceof DatabaseWriteFrozenError)) databaseHealth.unavailable(err); throw err; }
    };
  },
});
let _kind: DatabaseKind | null = null, _pool: Pool | null = null, _pgPool: pg.Pool | null = null, _sqlite: SqliteDatabase | null = null, _db: Db | null = null;
let _databasePoolHostCount = 0, _databasePoolSettings = databasePoolSettingsForHostCount(0);
type HookList = Array<() => Promise<void> | void>;
type TxCtx = { db: Db; mysqlConnection?: any; postgresClient?: any; sqlite?: SqliteDatabase; afterCommit: HookList; afterSettled: HookList };
const transactionContext = new AsyncLocalStorage<TxCtx>(), sqliteLockCtx = new AsyncLocalStorage<{ sqlite: SqliteDatabase; active: boolean }>();
let sqliteQueue: Promise<void> = Promise.resolve(), sqlitePending = 0, sqliteSliceStart = Date.now(), sqliteSliceOps = 0, sqliteSlowLogAt = 0;
async function withSqliteLock<T>(sqlite: SqliteDatabase, work: () => Promise<T> | T, label = "query"): Promise<T> {
  const inh = sqliteLockCtx.getStore(); if (inh?.active && inh.sqlite === sqlite) return work();
  const wasQueued = sqlitePending++ > 0, queuedAt = Date.now(), prev = sqliteQueue; let release = () => {};
  sqliteQueue = new Promise<void>((r) => { release = r; }); await prev;
  const waitMs = Date.now() - queuedAt;
  if (!wasQueued) { sqliteSliceStart = Date.now(); sqliteSliceOps = 0; }
  else if (sqliteSliceOps >= 32 || Date.now() - sqliteSliceStart >= 8) { sqliteSliceOps = 0; await new Promise<void>((r) => setImmediate(r)); sqliteSliceStart = Date.now(); }
  sqliteSliceOps++; const lock = { sqlite, active: true }, startedAt = Date.now();
  try { return await sqliteLockCtx.run(lock, work); } finally {
    const holdMs = Date.now() - startedAt;
    if ((waitMs >= 2_000 || holdMs >= 2_000) && Date.now() - sqliteSlowLogAt >= 300_000) { sqliteSlowLogAt = Date.now(); console.warn(`[Database] SQLite operation slow label=${label} waitMs=${Math.round(waitMs)} holdMs=${Math.round(holdMs)} pending=${sqlitePending}`); }
    lock.active = false; sqlitePending = Math.max(0, sqlitePending - 1); release();
  }
}
async function createSqliteDrizzle(sqlite: SqliteDatabase): Promise<Db> {
  const { drizzle } = await import("drizzle-orm/sqlite-proxy");
  return drizzle<typeof schema>(async (sqlText, params, method) => {
    assertWriteAllowed(sqlText);
    return reportDatabaseErrors(() => withSqliteLock(sqlite, () => method === "run" ? ({ rows: [], ...prepareCached(sqlite, sqlText, false).run(...params) } as any) : ({ rows: method === "get" ? prepareCached(sqlite, sqlText, true).get(...params) : prepareCached(sqlite, sqlText, true).all(...params) }), `drizzle-${method}`));
  });
}
const configFilePath = () => ENV.databaseConfigPath || path.resolve(process.cwd(), "data", "database.json"), legacyMysqlPath = () => ENV.mysqlConfigPath || path.resolve(process.cwd(), "data", "mysql.json");
export const getDatabaseConfigPath = () => configFilePath(), defaultSqlitePath = () => ENV.sqlitePath || "/data/justforward.db";
export function resolveSqliteFilePath(rawPath?: string | null): string {
  const fb = defaultSqlitePath(), t = String(rawPath ?? "").trim() || fb;
  if (t === ":memory:") return ":memory:";
  if (isDockerRuntime() && !path.isAbsolute(t)) {
    const dataDir = path.dirname(path.resolve(fb)), rel = t.replace(/\\/g, "/").replace(/^(?:\.\/)+/, "");
    if (!rel || rel === ".") return path.resolve(fb);
    if (path.basename(dataDir) === "data" && (rel === "data" || rel.startsWith("data/"))) { const sub = rel.slice(4).replace(/^\/+/, ""); return sub ? path.resolve(dataDir, sub) : path.resolve(fb); }
    return path.resolve(dataDir, rel);
  }
  return path.resolve(t);
}
export const normNetConfig = (c: { host: string; port?: number; user: string; password?: string; database: string; ssl?: boolean }, port: number): MysqlConfig => ({ host: c.host.trim(), port: Number(c.port || port), user: c.user.trim(), password: c.password || "", database: c.database.trim(), ssl: !!c.ssl });
const normSq = (c: SqliteConfig): SqliteConfig => ({ path: resolveSqliteFilePath(c.path) });
const normDbType = (v: string | null | undefined): DatabaseKind | "" => { const t = String(v || "").toLowerCase(); return ["postgresql", "postgres", "pg"].includes(t) ? "postgresql" : (t === "mysql" || t === "sqlite" ? t : ""); };
export async function assertSupportedMysqlServer(query: (s: string) => Promise<any>) {
  const res = await query("SELECT VERSION() AS version"), rows = Array.isArray(res) ? res[0] : res, row = Array.isArray(rows) ? rows[0] : rows;
  const ver = String(row?.version ?? row?.["VERSION()"] ?? row?.["@@version"] ?? "").trim(), m = ver.match(/(\d+)\.(\d+)\.(\d+)/), parts = m ? [+m[1], +m[2], +m[3]] : null;
  let ok = Boolean(parts);
  if (parts) for (let i = 0; i < 3; i++) if (parts[i] !== MYSQL_MIN_PARTS[i]) { ok = parts[i] > MYSQL_MIN_PARTS[i]; break; }
  if (!ok) throw new Error(`Unsupported MySQL server version ${ver || "unknown"}. JustForward requires MySQL ${MYSQL_MIN_VERSION} or later. MySQL 5.7 does not support the current metrics queries and default-value DDL syntax.`);
}
export const getDatabasePoolSettings = () => ({ ..._databasePoolSettings });
export function setDatabasePoolHostCount(value: unknown) {
  const hc = Math.max(0, Math.floor(Number(value) || 0)), prev = _databasePoolSettings, next = databasePoolSettingsForHostCount(hc);
  _databasePoolHostCount = hc; _databasePoolSettings = next;
  if ((_pool as any)?.pool?.config) Object.assign((_pool as any).pool.config, { connectionLimit: next.maxOpen, maxIdle: next.maxIdle, idleTimeout: next.idleTimeoutMillis, queueLimit: next.queueLimit });
  if (_pgPool) Object.assign(_pgPool.options, { max: next.maxOpen, min: next.maxIdle, idleTimeoutMillis: next.idleTimeoutMillis, maxLifetimeSeconds: next.maxLifetimeSeconds });
  if ((_pool || _pgPool) && (prev.maxOpen !== next.maxOpen || prev.maxIdle !== next.maxIdle)) console.info(`[Database] Pool capacity adjusted hosts=${hc} maxOpen=${next.maxOpen} maxIdle=${next.maxIdle} queueLimit=${next.queueLimit}`);
  return getDatabasePoolSettings();
}
export const refreshDatabasePoolSettings = async () => (_kind === "mysql" || _kind === "postgresql" ? setDatabasePoolHostCount((await queryRaw<{ count: number | string }>("SELECT COUNT(*) AS count FROM hosts"))[0]?.count ?? _databasePoolHostCount) : getDatabasePoolSettings());
function readNetEnv(kind: "mysql" | "postgresql"): MysqlConfig | null {
  const isPg = kind === "postgresql", rawUrl = isPg ? ENV.postgresUrl : ENV.mysqlUrl, defPort = isPg ? 5432 : 3306;
  if (rawUrl) { const u = new URL(rawUrl); return normNetConfig({ host: u.hostname, port: Number(u.port || defPort), user: decodeURIComponent(u.username), password: decodeURIComponent(u.password), database: u.pathname.replace(/^\/+/, ""), ssl: u.searchParams.get("ssl") === "true" || (isPg && u.searchParams.get("sslmode") === "require") }, defPort); }
  const host = isPg ? ENV.postgresHost : ENV.mysqlHost, user = isPg ? ENV.postgresUser : ENV.mysqlUser, database = isPg ? ENV.postgresDatabase : ENV.mysqlDatabase;
  return host && user && database ? normNetConfig({ host, port: isPg ? ENV.postgresPort : ENV.mysqlPort, user, password: isPg ? ENV.postgresPassword : ENV.mysqlPassword, database, ssl: isPg ? ENV.postgresSsl : ENV.mysqlSsl }, defPort) : null;
}
export function readDatabaseConfig(overrides?: { configPath?: string | null; sqlitePath?: string | null }): DatabaseConfig | null {
  if (overrides?.sqlitePath) return { type: "sqlite", sqlite: normSq({ path: overrides.sqlitePath }) };
  const explicit = normDbType(ENV.databaseType), envMy = readNetEnv("mysql"), envPg = readNetEnv("postgresql");
  if (explicit === "sqlite") return { type: "sqlite", sqlite: normSq({ path: defaultSqlitePath() }) };
  if (explicit === "mysql" && envMy) return { type: "mysql", mysql: envMy };
  if (explicit === "postgresql" && envPg) return { type: "postgresql", postgresql: envPg };
  if (envPg) return { type: "postgresql", postgresql: envPg };
  if (envMy) return { type: "mysql", mysql: envMy };
  const file = overrides?.configPath ? path.resolve(overrides.configPath) : configFilePath();
  if (fs.existsSync(file)) try {
    const p = JSON.parse(fs.readFileSync(file, "utf8")), t = normDbType(p?.type);
    if (t === "sqlite") return { type: "sqlite", sqlite: normSq(p.sqlite || p) };
    const c = t === "mysql" ? (p.mysql || p) : t === "postgresql" ? (p.postgresql || p.postgres || p.pg || p) : null;
    if (c?.host && c?.user && c?.database) return t === "mysql" ? { type: "mysql", mysql: normNetConfig(c, 3306) } : { type: "postgresql", postgresql: normNetConfig(c, 5432) };
  } catch { return null; }
  const legacy = legacyMysqlPath();
  if (fs.existsSync(legacy)) try { const p = JSON.parse(fs.readFileSync(legacy, "utf8")); if (p?.host && p?.user && p?.database) return { type: "mysql", mysql: normNetConfig(p, 3306) }; } catch { return null; }
  return explicit === "mysql" || explicit === "postgresql" ? null : { type: "sqlite", sqlite: normSq({ path: defaultSqlitePath() }) };
}
export const maskDatabaseConfig = (c: DatabaseConfig | null) => !c ? null : c.type === "sqlite" ? { type: "sqlite" as const, sqlite: { path: c.sqlite.path } } : c.type === "postgresql" ? { type: "postgresql" as const, postgresql: { ...c.postgresql, password: c.postgresql.password ? "********" : "" } } : { type: "mysql" as const, mysql: { ...c.mysql, password: c.mysql.password ? "********" : "" } };
export function writeDatabaseConfig(config: DatabaseConfig) {
  const norm: DatabaseConfig = config.type === "sqlite" ? { type: "sqlite", sqlite: normSq(config.sqlite) } : config.type === "postgresql" ? { type: "postgresql", postgresql: normNetConfig(config.postgresql, 5432) } : { type: "mysql", mysql: normNetConfig(config.mysql, 3306) };
  const file = configFilePath(), dir = path.dirname(file), tmp = path.join(dir, `.${path.basename(file)}.tmp.${process.pid}.${Date.now()}`);
  fs.mkdirSync(dir, { recursive: true }); let fd: number | null = null;
  try { fd = fs.openSync(tmp, "w", 0o600); fs.writeFileSync(fd, `${JSON.stringify(norm, null, 2)}\n`, "utf8"); fs.fsyncSync(fd); fs.closeSync(fd); fd = null; fs.renameSync(tmp, file); try { fs.chmodSync(file, 0o600); } catch {} }
  catch (err) { if (fd !== null) try { fs.closeSync(fd); } catch {} try { fs.rmSync(tmp, { force: true }); } catch {} throw err; }
}
export const mysqlPoolOptions = (c: MysqlConfig): PoolOptions => { const p = getDatabasePoolSettings(); return { host: c.host, port: c.port, user: c.user, password: c.password, database: c.database, connectTimeout: p.connectTimeoutMillis, enableKeepAlive: true, keepAliveInitialDelay: 10_000, timezone: "+00:00", dateStrings: false, flags: MYSQL_COMPATIBILITY_FLAGS, ssl: c.ssl ? {} : undefined, waitForConnections: true, connectionLimit: p.maxOpen, maxIdle: p.maxIdle, idleTimeout: p.idleTimeoutMillis, queueLimit: p.queueLimit } satisfies ConnectionOptions & PoolOptions; };
export const pgPoolOptions = (c: PostgresqlConfig): pg.PoolConfig => { const p = getDatabasePoolSettings(); return { host: c.host, port: c.port, user: c.user, password: c.password, database: c.database, max: p.maxOpen, min: p.maxIdle, idleTimeoutMillis: p.idleTimeoutMillis, connectionTimeoutMillis: p.connectTimeoutMillis, keepAlive: true, keepAliveInitialDelayMillis: 10_000, maxLifetimeSeconds: p.maxLifetimeSeconds, ssl: c.ssl ? true : undefined } as pg.PoolConfig; };
export async function testDatabaseConnection(c: DatabaseConfig) {
  if (c.type === "mysql") { const pool = guardDatabasePool((await loadMysqlDriver()).createPool({ ...mysqlPoolOptions(normNetConfig(c.mysql, 3306)), connectionLimit: 1, maxIdle: 1 }), "mysql", () => ({ ...getDatabasePoolSettings(), maxOpen: 1 })); try { await pool.query("SELECT 1"); await assertSupportedMysqlServer((s) => pool.query(s)); } finally { await pool.end(); } return; }
  if (c.type === "postgresql") { const pool = guardDatabasePool(new (await loadPostgresqlDriver()).Pool(pgPoolOptions(normNetConfig(c.postgresql, 5432))), "postgresql", getDatabasePoolSettings); pool.on("error", () => {}); try { await pool.query("SELECT 1"); } finally { await pool.end().catch(() => {}); } return; }
  const n = normSq(c.sqlite), Database = await loadSqliteDriver(); fs.mkdirSync(path.dirname(n.path), { recursive: true });
  const s = new Database(n.path); try { s.pragma("journal_mode = WAL"); s.pragma("foreign_keys = ON"); s.prepare("SELECT 1").get(); } finally { s.close(); }
}
let connectionAttempt: { key: string; promise: Promise<Db | null> } | null = null;
export async function reportDatabaseErrors<T>(work: () => Promise<T>): Promise<T> { try { return await work(); } catch (err) { if (!(err instanceof DatabaseWriteFrozenError)) databaseHealth.unavailable(err); throw err; } }
export async function connectDatabase(config = readDatabaseConfig()): Promise<Db | null> {
  const key = JSON.stringify(config);
  if (connectionAttempt) { if (connectionAttempt.key === key) return connectionAttempt.promise; await connectionAttempt.promise.catch(() => {}); return connectDatabase(config); }
  const promise = connectDatabaseOnce(config).catch(async (err) => { databaseHealth.configure(config?.type || null); databaseHealth.unavailable(err); await closeDatabase(); throw err; });
  connectionAttempt = { key, promise };
  try { return await promise; } finally { if (connectionAttempt?.promise === promise) connectionAttempt = null; }
}
const describeSource = () => normDbType(ENV.databaseType) === "sqlite" || readNetEnv("postgresql") || readNetEnv("mysql") ? "env" : fs.existsSync(configFilePath()) ? `file:${configFilePath()}` : fs.existsSync(legacyMysqlPath()) ? `file:${legacyMysqlPath()}` : "default";
async function connectDatabaseOnce(config: DatabaseConfig | null): Promise<Db | null> {
  databaseHealth.configure(config?.type || null);
  if (!config) { _kind = _pool = _pgPool = _sqlite = _db = null; return null; }
  if (_db && _kind === config.type) return _db;
  if (config.type !== SCHEMA_DIALECT) throw new DatabaseDialectMismatchError(config.type, SCHEMA_DIALECT);
  await closeDatabase(); const source = describeSource();
  if (config.type === "mysql") {
    const n = normNetConfig(config.mysql, 3306), [mysql, { drizzle }] = await Promise.all([loadMysqlDriver(), import("drizzle-orm/mysql2")]);
    _pool = guardDatabasePool(mysql.createPool(mysqlPoolOptions(n)), "mysql", getDatabasePoolSettings);
    await _pool.query("SELECT 1"); await assertSupportedMysqlServer((s) => _pool!.query(s));
    _db = drizzle(reportingClient(_pool)) as unknown as Db; _kind = "mysql"; console.log(`[Database] MySQL connected at ${n.host}:${n.port}/${n.database} source=${source}`); return _db;
  }
  if (config.type === "postgresql") {
    const n = normNetConfig(config.postgresql, 5432), [pgMod, { drizzle }] = await Promise.all([loadPostgresqlDriver(), import("drizzle-orm/node-postgres")]);
    _pgPool = guardDatabasePool(new pgMod.Pool(pgPoolOptions(n)), "postgresql", getDatabasePoolSettings);
    _pgPool.on("error", (err) => { databaseHealth.unavailable(err); }); await _pgPool.query("SELECT 1");
    _db = drizzle(reportingClient(_pgPool)) as unknown as Db; _kind = "postgresql"; console.log(`[Database] PostgreSQL connected at ${n.host}:${n.port}/${n.database} source=${source}`); return _db;
  }
  const n = normSq(config.sqlite), Database = await loadSqliteDriver(); fs.mkdirSync(path.dirname(n.path), { recursive: true });
  _sqlite = new Database(n.path);
  for (const pragma of ["journal_mode = WAL", "synchronous = NORMAL", "temp_store = MEMORY", "cache_size = -32000", "mmap_size = 268435456", "foreign_keys = ON"]) try { _sqlite.pragma(pragma); } catch {}
  _db = await createSqliteDrizzle(_sqlite); _kind = "sqlite"; console.log(`[Database] SQLite opened at ${n.path} source=${source}`); return _db;
}
var databaseCloseHooks: Set<() => void> | undefined;
export function registerDatabaseCloseHook(hook: () => void) { (databaseCloseHooks ??= new Set()).add(hook); }
export async function closeDatabase() {
  writeFrozen = false;
  dashboardSummaries.clear(); operationsSummaries.clear(); displayQueries.invalidate(); displayQueries.clearQueue();
  invalidateAgentAuthTokenCandidates(); clearAllHostOccupiedPorts(); clearRuleLatencyQueryCaches(); latencyHistoryQueryCache.clear();
  agentStatusOrderGuard.clear(); agentHeartbeatGate.clear(); agentStableHeartbeatPlanCache.invalidate(); agentTcpingReportGate.clear(); clearPreparedStatementCache(); resetTopologyEpoch();
  for (const h of databaseCloseHooks || []) try { h(); } catch (err) { console.error("[Database] close hook failed:", err instanceof Error ? err.message : String(err)); }
  if (_pool) await _pool.end().catch(() => {}); if (_pgPool) await _pgPool.end().catch(() => {});
  if (_sqlite) { try { if (!_sqlite.readonly && !_sqlite.inTransaction) _sqlite.pragma("wal_checkpoint(TRUNCATE)"); } catch {} try { _sqlite.close(); } catch {} }
  _pool = _pgPool = _sqlite = _db = _kind = null;
}
export const reconnectDatabase = async () => { await closeDatabase(); return connectDatabase(); };
export const getDb = async (): Promise<Db | null> => transactionContext.getStore()?.db ?? _db ?? connectDatabase();
export const isDatabaseTransactionActive = () => !!transactionContext.getStore();
export const afterDatabaseCommit = async (work: () => Promise<void> | void) => { const a = transactionContext.getStore(); if (a) a.afterCommit.push(work); else await work(); };
export const afterDatabaseTransactionSettled = async (work: () => Promise<void> | void) => { const a = transactionContext.getStore(); if (a) a.afterSettled.push(work); else await work(); };
const runHooks = async (label: string, cbs: HookList) => { for (const cb of cbs) try { await cb(); } catch (err) { console.error(`[Database] ${label} callback failed:`, err instanceof Error ? err.message : String(err)); } };
async function withTxHooks<T>(runner: (ac: HookList, as: HookList) => Promise<T>): Promise<T> { const ac: HookList = [], as: HookList = []; let res: T; try { res = await runner(ac, as); } finally { await runHooks("afterSettled", as); } await runHooks("afterCommit", ac); return res; }
export function withDatabaseTransaction<T>(work: () => Promise<T>, options: { retryConflicts?: boolean } = {}): Promise<T> {
  return reportDatabaseErrors(() => retryTransactionConflicts(async (attempt) => {
    if (transactionContext.getStore()) return work();
    if (!_db || !_kind) await connectDatabase();
    if (_kind === "mysql" || _kind === "postgresql") {
      const isPg = _kind === "postgresql", pool = isPg ? _pgPool : _pool; if (!pool) throw new DatabaseNotConfiguredError(`${isPg ? "PostgreSQL" : "MySQL"} database is not connected`);
      const { drizzle } = isPg ? await import("drizzle-orm/node-postgres") : await import("drizzle-orm/mysql2");
      return withTxHooks(async (ac, as) => {
        const c: any = isPg ? await (pool as pg.Pool).connect() : await (pool as Pool).getConnection(); let rbErr: unknown = null;
        try {
          await (isPg ? c.query("BEGIN") : c.beginTransaction());
          const r = await transactionContext.run({ db: (drizzle as any)(reportingClient(c)) as Db, ...(isPg ? { postgresClient: c } : { mysqlConnection: c }), afterCommit: ac, afterSettled: as }, work);
          await (isPg ? c.query("COMMIT") : c.commit()); return r;
        } catch (err) { await (isPg ? c.query("ROLLBACK") : c.rollback()).then(() => { attempt.rolledBack = true; }).catch((e: unknown) => { rbErr = e; }); throw err; }
        finally { if (isPg) c.release(rbErr ? (rbErr instanceof Error ? rbErr : new Error(String(rbErr))) : undefined); else if (rbErr) try { c.destroy(); } catch {} else c.release(); }
      });
    }
    if (_kind === "sqlite") {
      if (!_sqlite || !_db) throw new DatabaseNotConfiguredError("SQLite database is not connected");
      const sqlite = _sqlite, db = _db;
      return withTxHooks((ac, as) => withSqliteLock(sqlite, async () => {
        try { sqlite.exec(writeFrozen ? "BEGIN DEFERRED" : "BEGIN IMMEDIATE"); const r = await transactionContext.run({ db, sqlite, afterCommit: ac, afterSettled: as }, work); sqlite.exec("COMMIT"); return r; }
        catch (err) { try { sqlite.exec("ROLLBACK"); attempt.rolledBack = true; } catch {} throw err; }
      }, "transaction"));
    }
    throw new DatabaseNotConfiguredError();
  }, options.retryConflicts));
}
export async function withSqliteExclusive<T>(work: (sqlite: SqliteDatabase) => Promise<T> | T): Promise<T> {
  if (transactionContext.getStore()) throw new Error("SQLite exclusive work cannot start inside a database transaction");
  if (!_db || !_kind) await connectDatabase();
  if (_kind !== "sqlite" || !_sqlite) throw new Error("SQLite direct migration requires an active SQLite database");
  return withSqliteLock(_sqlite, () => work(_sqlite!), "exclusive");
}
export const getDatabaseKind = () => _kind, getSchemaDialect = () => SCHEMA_DIALECT, getPool = () => _pool, getPostgresPool = () => _pgPool, getSqlite = () => _sqlite;
export const pgSql = (s: string, p: any[] = []) => { let i = 0; return { text: s.replace(/\?/g, () => `$${++i}`), values: p }; };
export const normRawVal = (v: any, k = _kind) => (v instanceof Date ? Math.floor(v.getTime() / 1000) : typeof v === "boolean" && k !== "postgresql" ? (v ? 1 : 0) : v);
export const quoteId = (k: DatabaseKind, id: string) => (k === "mysql" ? `\`${id.replace(/`/g, "``")}\`` : `"${id.replace(/"/g, "\"\"")}"`);
async function runRaw(mode: "execute" | "query", sqlText: string, params: any[]) {
  if (mode === "execute") assertWriteAllowed(sqlText);
  const active = transactionContext.getStore(), norm = params.length ? params.map((v) => normRawVal(v, _kind)) : params;
  if (_kind === "sqlite") { const sq = active?.sqlite || _sqlite; if (!sq) throw new DatabaseNotConfiguredError("SQLite database is not connected"); return withSqliteLock(sq, () => { const s = prepareCached(sq, sqlText, false); return mode === "execute" ? s.run(...norm) : s.all(...norm); }, mode === "execute" ? "executeRaw" : "queryRaw"); }
  if (_kind === "mysql") { const ex = active?.mysqlConnection || _pool; if (!ex) throw new DatabaseNotConfiguredError("MySQL database is not connected"); const [r] = mode === "execute" ? await ex.execute(sqlText, norm) : await ex.query(sqlText, norm); return r; }
  if (_kind === "postgresql") { const ex = active?.postgresClient || _pgPool; if (!ex) throw new DatabaseNotConfiguredError("PostgreSQL database is not connected"); const r = await ex.query(pgSql(sqlText, norm)); return mode === "execute" ? r : r.rows; }
  throw new DatabaseNotConfiguredError();
}
export const executeRaw = (s: string, p: any[] = []) => reportDatabaseErrors(() => runRaw("execute", s, p));
export const queryRaw = <T = Record<string, any>>(s: string, p: any[] = []): Promise<T[]> => reportDatabaseErrors(() => runRaw("query", s, p) as Promise<T[]>);
export const quoteDbIdentifier = (id: string) => (_kind ? quoteId(_kind, id) : `"${id}"`), quoteIdentifier = quoteDbIdentifier;
export const rawAffectedRows = (r: any) => Number(r?.affectedRows ?? r?.changes ?? r?.rowCount ?? 0);
export async function insertAndGetId(tableName: string, values: Record<string, any>): Promise<number> {
  if (!_kind) throw new DatabaseNotConfiguredError();
  const cols = Object.keys(values).filter((k) => values[k] !== undefined);
  const res: any = await executeRaw(`INSERT INTO ${quoteId(_kind, tableName)} (${cols.map((k) => quoteId(_kind!, k)).join(", ")}) VALUES (${cols.map(() => "?").join(", ")})${_kind === "postgresql" ? " RETURNING id" : ""}`, cols.map((k) => normRawVal(values[k], _kind)));
  return Number(_kind === "postgresql" ? res?.rows?.[0]?.id : _kind === "sqlite" ? res?.lastInsertRowid : res?.insertId) || 0;
}
export const nowDate = () => new Date(), placeholders = (n: number) => Array.from({ length: Math.max(0, Math.floor(Number(n) || 0)) }, () => "?").join(", ");
export const inList = (vals: unknown[]): RawSqlFragment => (vals.length ? { sql: `(${placeholders(vals.length)})`, params: [...vals] } : { sql: "(NULL)", params: [] });
export const countAll = (alias = "count") => `COUNT(*) AS ${quoteIdentifier(alias)}`, sqlCountAll = <T = number>() => sql<T>`COUNT(*)`, sqlCountDistinct = <T = number>(col: SQL | any) => sql<T>`COUNT(DISTINCT ${col})`;
export const boolValue = (v: boolean) => (_kind === "postgresql" ? v : v ? 1 : 0), boolLiteral = (v: boolean) => (_kind === "postgresql" ? (v ? "TRUE" : "FALSE") : (v ? "1" : "0")), sqlBool = (v: boolean) => sql.raw(boolLiteral(v));
export const epochSeconds = (v: Date) => Math.floor(v.getTime() / 1000);
export const limitOffset = (limit?: number, offset?: number): RawSqlFragment => { const params: any[] = []; let text = ""; if (Number.isFinite(limit)) { text += " LIMIT ?"; params.push(Math.max(0, Math.floor(Number(limit)))); } if (Number.isFinite(offset)) { text += " OFFSET ?"; params.push(Math.max(0, Math.floor(Number(offset)))); } return { sql: text, params }; };
export const castInteger = (expr: string, kind = _kind) => (kind === "mysql" ? `CAST(${expr} AS SIGNED)` : kind === "postgresql" ? `CAST(${expr} AS BIGINT)` : `CAST(${expr} AS INTEGER)`);
export const bucketExpression = (alias: string, col: string, sec: number) => `${castInteger(_kind === "sqlite" ? `(${alias}.${quoteIdentifier(col)} / ${sec})` : `FLOOR(${alias}.${quoteIdentifier(col)} / ${sec})`)} * ${sec}`;

export async function maintainCurrentMysqlDatabase(opts: { forceAnalyze?: boolean; logger?: Pick<typeof console, "info" | "warn"> } = {}) {
  if (_kind !== "mysql" || !_pool) return null;
  const log = opts.logger ?? console, marker = "mysql-health-20260612-query-cache-v1", key = "mysqlHealthCheckCompleted";
  if (!opts.forceAnalyze && (await getSetting(key).catch(() => null)) === marker) { log.info?.(`[MySQL] Health check already completed marker=${marker}; skipping`); return { skipped: true, analyzedTables: 0 }; }
  const t0 = Date.now(); let analyzed = 0, failed = 0;
  for (const t of (await import("./dbSchema")).getDatabaseTableDefs()) try { await _pool.query(`ANALYZE TABLE ${quoteId("mysql", t.name)}`); analyzed++; } catch (e) { failed++; log.warn?.(`[MySQL] Failed to analyze ${t.name}: ${e instanceof Error ? e.message : String(e)}`); }
  if (!failed) { await setSetting(key, marker); await setSetting("mysqlHealthCheckCompletedAt", String(Math.floor(Date.now() / 1000))); }
  log.info?.(`[MySQL] Health check complete marker=${marker} tablesAnalyzed=${analyzed} analyzeFailures=${failed} elapsedMs=${Date.now() - t0}`);
  return { skipped: false, analyzedTables: analyzed, analyzeFailures: failed };
}
export async function maintainPostgresqlDatabase(executor: { query: (q: string, v?: any[]) => Promise<any> }, opts: { forceAnalyze?: boolean; logger?: Pick<typeof console, "info" | "warn"> } = {}) {
  const log = opts.logger ?? console, t0 = Date.now(), marker = "pg-health-20260612-query-cache-v2", key = "postgresqlHealthCheckCompleted", pq = (id: string) => quoteId("postgresql", id);
  const existing = (await executor.query(`SELECT ${pq("value")} FROM ${pq("system_settings")} WHERE ${pq("key")} = $1 LIMIT 1`, [key]).catch(() => null))?.rows?.[0]?.value ?? null;
  if (!opts.forceAnalyze && existing === marker) { log.info?.(`[PostgreSQL] Health check already completed marker=${marker}; skipping`); return { skipped: true, indexesChecked: 0, indexesCreated: 0, analyzedTables: 0 }; }
  const tables = (await import("./dbSchema")).getDatabaseTableDefs(); let checked = 0, created = 0, idxFail = 0, analyzed = 0, anFail = 0;
  for (const t of tables) {
    for (const cols of t.indexes || []) {
      checked++; const name = `idx_${t.name}_${cols.join("_")}`.slice(0, 60);
      try { const ex = await executor.query(`SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'i' AND c.relname = $1 AND n.nspname = current_schema() LIMIT 1`, [name]); if (!ex.rows.length) { await executor.query(`CREATE INDEX IF NOT EXISTS ${pq(name)} ON ${pq(t.name)} (${cols.map(pq).join(", ")})`); created++; } }
      catch (e) { idxFail++; log?.warn?.(`[PostgreSQL] Failed to ensure index ${name}: ${e instanceof Error ? e.message : String(e)}`); }
    }
    try { await executor.query(`ANALYZE ${pq(t.name)}`); analyzed++; } catch (e) { anFail++; log?.warn?.(`[PostgreSQL] Failed to analyze ${t.name}: ${e instanceof Error ? e.message : String(e)}`); }
  }
  if (idxFail + anFail === 0) for (const [k, v] of [[key, marker], ["postgresqlHealthCheckCompletedAt", String(Math.floor(Date.now() / 1000))]] as const) await executor.query(`INSERT INTO ${pq("system_settings")} (${pq("key")}, ${pq("value")}, ${pq("updatedAt")}) VALUES ($1, $2, $3) ON CONFLICT (${pq("key")}) DO UPDATE SET ${pq("value")} = EXCLUDED.${pq("value")}, ${pq("updatedAt")} = EXCLUDED.${pq("updatedAt")}`, [k, v, Math.floor(Date.now() / 1000)]).catch(() => {});
  log.info?.(`[PostgreSQL] Health check complete marker=${marker} indexesChecked=${checked} indexesCreated=${created} analyzedTables=${analyzed} elapsedMs=${Date.now() - t0}`);
  return { skipped: false, indexesChecked: checked, indexesCreated: created, indexFailures: idxFail, analyzedTables: analyzed, analyzeFailures: anFail };
}
export const maintainCurrentPostgresqlDatabase = async (opts: { forceAnalyze?: boolean; logger?: Pick<typeof console, "info" | "warn"> } = {}) => (_kind === "postgresql" && _pgPool ? maintainPostgresqlDatabase(_pgPool, opts) : null);
