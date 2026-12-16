import nodeCrypto from "crypto";
import { MIGRATION_TABLES, ensureDatabaseSchema, getDatabaseTableDefs } from "./dbSchema";
import { connectDatabase, executeRaw, getDatabaseKind, nowDate, queryRaw, registerDatabaseCloseHook, withDatabaseTransaction } from "./dbRuntime";
import { countAll, quoteIdentifier } from "./dbCompat";
import { inChunks, rowBool, sqlPlaceholders } from "./repositories/repositoryUtils";
import { setSetting } from "./repositories/settingsRepository";
import { maintainCurrentPostgresqlDatabase } from "./postgresqlMaintenance";
import { maintainCurrentMysqlDatabase } from "./mysqlMaintenance";
import { APP_VERSION } from "../shared/versions";
import { ensureTrafficStatBucketsBackfilled, ensureUserTrafficCountersBackfilled } from "./repositories/metricsRepository";
import { normalizePanelMigrationScope, type PanelMigrationScope } from "../shared/panelMigration";

export interface MigrationSnapshot { version: 1; exportedAt: number; appVersion?: string; sourcePanelUrl?: string; dataScope?: PanelMigrationScope; tables: Record<string, Record<string, any>[]>; }
export interface MigrationSnapshotSummary { exportedAt: number; sourcePanelUrl?: string; appVersion?: string; userCount: number; hostCount: number; ruleCount: number; tunnelCount: number; forwardGroupCount: number; tableCounts: Record<string, number>; }
export interface MigrationImportResult {
  success: true; mode: "restore" | "incremental"; partial: boolean; warnings: string[];
  insertedRows: number; updatedRows: number; reusedRows: number; skippedRows: number; alreadyImported?: boolean;
  agentValidation?: { requestedHosts: number; reachedHosts: number; pendingHosts: number };
  summary: MigrationSnapshotSummary;
  existingData: { hasExistingData: boolean; businessDataCount: number; userCount: number; hostCount: number; ruleCount: number; tunnelCount: number; forwardGroupCount: number };
  inserted: Record<string, number>; updated: Record<string, number>; reused: Record<string, number>; skipped: Record<string, number>;
  hostCount: number; panelUrl?: string; dataScope?: PanelMigrationScope; transferMode?: "structured";
}
export interface MigrationImportedIds { hosts: Record<number, number>; tunnels: Record<number, number>; forwardRules: Record<number, number>; }
export type PanelBackupFormat = "justforward-panel-backup";
export interface EncryptedPanelBackup { format: PanelBackupFormat; version: 1; encrypted: true; exportedAt: number; appVersion: string; cipher: "aes-256-gcm"; kdf: { name: "scrypt"; salt: string; keyLength: 32; cost: number; blockSize: number; parallelization: number }; iv: string; tag: string; data: string; }
export interface PlaintextPanelBackup { format: PanelBackupFormat; version: 1; encrypted: false; exportedAt: number; appVersion: string; snapshot: MigrationSnapshot; }
export type PanelBackupEnvelope = EncryptedPanelBackup | PlaintextPanelBackup;
export type MigrationSnapshotExportProgress = { table: (typeof MIGRATION_TABLES)[number]; tableIndex: number; tableTotal: number; status: "reading" | "complete"; rowCount?: number };

type MigrationTableName = (typeof MIGRATION_TABLES)[number];
type ImportMaps = Record<string, Map<number, number>>;
type PreparedRow = { source: Record<string, any>; oldId: number; payload: Record<string, any>; existingWhere?: Record<string, any> };

const q = quoteIdentifier;
const normUrl = (url: string) => { const v = url.trim().replace(/\/+$/, ""); return /^https?:\/\//i.test(v) ? v : `http://${v}`; };

export const ESSENTIAL_MIGRATION_OMITTED_TABLES = new Set<MigrationTableName>([
  "host_metrics", "tunnel_latency_stats", "forward_group_latency_stats", "traffic_stats", "traffic_stat_buckets",
  "operations_traffic_daily", "operations_source_daily", "operations_source_status", "operations_ip_geo",
  "tcping_stats", "probe_counter_snapshots", "forward_tests", "forward_group_events", "ip_geo_cache", "config_audit_events",
]);
const IMPORT_ORDER = [
  "users", "hosts", "agent_installations", "tunnels", "tunnel_exit_nodes", "forward_groups", "forward_group_members",
  "forward_rules", "forward_rule_tunnel_exits", "tunnel_hops", "user_host_permissions", "user_tunnel_permissions",
  "user_forward_group_permissions", "host_metrics", "host_traffic_counters", "user_traffic_counters",
  "forward_rule_traffic_counters", "resource_traffic_baselines", "tunnel_latency_stats", "forward_group_latency_stats",
  "traffic_stats", "traffic_stat_buckets", "operations_traffic_daily", "operations_source_daily",
  "operations_source_status", "operations_ip_geo", "agent_traffic_reports", "tcping_stats", "probe_counter_snapshots",
  "forward_tests", "forward_group_events", "ip_geo_cache", "config_audit_events", "system_settings",
] as const;
const BEST_EFFORT = new Set<MigrationTableName>([
  "resource_traffic_baselines", "host_metrics", "host_traffic_counters", "user_traffic_counters", "forward_rule_traffic_counters",
  "traffic_stats", "traffic_stat_buckets", "operations_traffic_daily", "operations_source_daily", "operations_source_status",
  "operations_ip_geo", "tunnel_latency_stats", "forward_group_latency_stats", "ip_geo_cache", "tcping_stats",
  "probe_counter_snapshots", "forward_tests", "forward_group_events", "config_audit_events", "system_settings",
]);
const tableDefs = getDatabaseTableDefs();
const boolCols = new Map(tableDefs.map((t) => [t.name, t.columns.filter((c) => c.type === "bool").map((c) => c.name)]));
const allowedCols = new Map(tableDefs.map((t) => [t.name, new Set(t.columns.map((c) => c.name))]));
const SUMMARY_TABLES = ["users", "hosts", "forward_rules", "tunnels", "forward_groups"] as const;
const EXTRA_BIZ_TABLES = MIGRATION_TABLES.filter((t) => t !== "system_settings" && !(SUMMARY_TABLES as readonly string[]).includes(t));
let summaryCache: { kind: string | null; expiresAt: number; data: any } | null = null;
export function invalidatePanelDataSummaryCache() { summaryCache = null; }
registerDatabaseCloseHook(() => invalidatePanelDataSummaryCache());

const normVal = (v: any) => (v instanceof Date ? Math.floor(v.getTime() / 1000) : typeof v === "boolean" && getDatabaseKind() !== "postgresql" ? (v ? 1 : 0) : v);
const toId = (v: unknown) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? n : null; };
const mapId = (m: ImportMaps, t: string, v: unknown) => { const id = toId(v); return id ? (m[t]?.get(id) ?? null) : null; };
const mapReq = (m: ImportMaps, t: string, v: unknown) => { const id = mapId(m, t, v); if (!id) throw new Error(`依赖数据缺失：${t}#${v}`); return id; };
const mapOpt = (m: ImportMaps, t: string, v: unknown) => (v == null || v === "" || v === 0 || v === "0" ? null : mapReq(m, t, v));
const inc = (o: Record<string, number>, k: string) => { o[k] = (o[k] || 0) + 1; };
const sortedRows = (s: MigrationSnapshot, t: string) => [...(s.tables?.[t] || [])].sort((a, b) => Number(a.id || 0) - Number(b.id || 0));

function normPayload(table: string, row: Record<string, any>) {
  const allow = allowedCols.get(table), out: Record<string, any> = {};
  for (const [k, v] of Object.entries(row)) if (v !== undefined && (!allow || allow.has(k))) out[k] = v;
  for (const col of boolCols.get(table) || []) if (out[col] !== undefined && out[col] !== null) out[col] = rowBool(out[col]);
  return out;
}

export async function exportMigrationSnapshot(sourcePanelUrl?: string, opts: { dataScope?: PanelMigrationScope; consistent?: boolean; onProgress?: (p: MigrationSnapshotExportProgress) => void } = {}): Promise<MigrationSnapshot> {
  await connectDatabase(); await ensureDatabaseSchema();
  const dataScope = normalizePanelMigrationScope(opts.dataScope), tables: MigrationSnapshot["tables"] = {};
  const included = MIGRATION_TABLES.filter((t) => dataScope !== "essential" || !ESSENTIAL_MIGRATION_OMITTED_TABLES.has(t));
  const read = async () => {
    if (opts.consistent && getDatabaseKind() === "postgresql") await executeRaw("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ");
    for (const [i, t] of included.entries()) {
      opts.onProgress?.({ table: t, tableIndex: i + 1, tableTotal: included.length, status: "reading" });
      const rows = await queryRaw(`SELECT * FROM ${q(t)}`);
      tables[t] = rows;
      opts.onProgress?.({ table: t, tableIndex: i + 1, tableTotal: included.length, status: "complete", rowCount: rows.length });
    }
  };
  await (opts.consistent ? withDatabaseTransaction(read) : read());
  return { version: 1, exportedAt: Date.now(), appVersion: APP_VERSION, sourcePanelUrl, dataScope, tables };
}

export function pruneMigrationSnapshotForPanelBackup(snapshot: MigrationSnapshot): MigrationSnapshot {
  const tables: MigrationSnapshot["tables"] = {};
  for (const t of MIGRATION_TABLES) if (!ESSENTIAL_MIGRATION_OMITTED_TABLES.has(t) && Array.isArray(snapshot.tables?.[t]) && snapshot.tables[t].length) tables[t] = snapshot.tables[t];
  return { ...snapshot, tables };
}

const getCount = async (t: string) => Number((await queryRaw<{ count: number }>(`SELECT ${countAll()} FROM ${q(t)}`).catch(() => []))[0]?.count || 0);
const hasRows = async (t: string) => (await queryRaw(`SELECT 1 AS p FROM ${q(t)} LIMIT 1`).catch(() => [])).length > 0;

export async function getPanelDataSummary(opts: { useCache?: boolean } = {}) {
  await connectDatabase(); await ensureDatabaseSchema();
  const useCache = opts.useCache !== false, kind = getDatabaseKind(), now = Date.now();
  if (useCache && summaryCache?.kind === kind && summaryCache.expiresAt > now) return summaryCache.data;
  const c = await queryRaw<any>(`SELECT (SELECT COUNT(*) FROM ${q("users")}) AS u, (SELECT COUNT(*) FROM ${q("hosts")}) AS h, (SELECT COUNT(*) FROM ${q("forward_rules")}) AS r, (SELECT COUNT(*) FROM ${q("tunnels")}) AS t, (SELECT COUNT(*) FROM ${q("forward_groups")}) AS g`)
    .then(([row]) => ({ userCount: Number(row?.u || 0), hostCount: Number(row?.h || 0), ruleCount: Number(row?.r || 0), tunnelCount: Number(row?.t || 0), forwardGroupCount: Number(row?.g || 0) }))
    .catch(async () => ({ userCount: await getCount("users"), hostCount: await getCount("hosts"), ruleCount: await getCount("forward_rules"), tunnelCount: await getCount("tunnels"), forwardGroupCount: await getCount("forward_groups") }));
  const core = Math.max(0, c.userCount - 1) + c.hostCount + c.ruleCount + c.tunnelCount + c.forwardGroupCount;
  let extra = 0;
  if (core === 0 && EXTRA_BIZ_TABLES.length > 0) {
    const rows = await queryRaw<{ has_rows: any }>(EXTRA_BIZ_TABLES.map((t) => `SELECT CASE WHEN EXISTS (SELECT 1 FROM ${q(t)} LIMIT 1) THEN 1 ELSE 0 END AS has_rows`).join(" UNION ALL ")).catch(() => []);
    extra = (rows.length ? rows.some((r) => r.has_rows === true || Number(r.has_rows || 0) > 0) : (await Promise.all(EXTRA_BIZ_TABLES.map(hasRows))).some(Boolean)) ? 1 : 0;
  }
  const businessDataCount = core + extra;
  const tableCounts = { ...Object.fromEntries(MIGRATION_TABLES.map((t) => [t, 0])), users: c.userCount, hosts: c.hostCount, forward_rules: c.ruleCount, tunnels: c.tunnelCount, forward_groups: c.forwardGroupCount };
  const data = { hasExistingData: businessDataCount > 0, businessDataCount, ...c, tableCounts };
  if (useCache) summaryCache = { kind, expiresAt: now + 10_000, data };
  return data;
}

export function summarizeMigrationSnapshot(snapshot: MigrationSnapshot): MigrationSnapshotSummary {
  const tc = Object.fromEntries(MIGRATION_TABLES.map((t) => [t, Array.isArray(snapshot.tables?.[t]) ? snapshot.tables[t].length : 0]));
  return { exportedAt: snapshot.exportedAt || Date.now(), sourcePanelUrl: snapshot.sourcePanelUrl, appVersion: snapshot.appVersion, userCount: tc.users || 0, hostCount: tc.hosts || 0, ruleCount: tc.forward_rules || 0, tunnelCount: tc.tunnels || 0, forwardGroupCount: tc.forward_groups || 0, tableCounts: tc };
}

const BACKUP_FORMAT = "justforward-panel-backup" as const, BACKUP_CIPHER = "aes-256-gcm" as const;
const MAX_BACKUP_RAW_BYTES = 50 * 1024 * 1024;
const FORBIDDEN_TABLE_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const BACKUP_KDF = { name: "scrypt" as const, keyLength: 32 as const, cost: 16384, blockSize: 8, parallelization: 1 };
const deriveKey = (pwd: string, salt: Buffer) => nodeCrypto.scryptSync(pwd, salt, 32, { N: 16384, r: 8, p: 1 });
const assertSnap = (s: any): MigrationSnapshot => {
  if (!s || s.version !== 1 || !s.tables || typeof s.tables !== "object" || Array.isArray(s.tables)) throw new Error("备份内容无效");
  for (const [k, rows] of Object.entries(s.tables)) {
    if (FORBIDDEN_TABLE_KEYS.has(k)) throw new Error("备份内容无效");
    if (rows === undefined) continue;
    if (!Array.isArray(rows) || rows.some((r) => !r || typeof r !== "object" || Array.isArray(r))) throw new Error("备份内容无效");
  }
  return s;
};

export const createPlaintextPanelBackup = (snapshot: MigrationSnapshot): PlaintextPanelBackup => ({ format: BACKUP_FORMAT, version: 1, encrypted: false, exportedAt: snapshot.exportedAt || Date.now(), appVersion: APP_VERSION, snapshot });
export function encryptMigrationSnapshot(snapshot: MigrationSnapshot, password: string): EncryptedPanelBackup {
  const pwd = String(password || ""); if (pwd.length < 8) throw new Error("备份密码至少需要 8 位");
  const salt = nodeCrypto.randomBytes(16), iv = nodeCrypto.randomBytes(12), cipher = nodeCrypto.createCipheriv(BACKUP_CIPHER, deriveKey(pwd, salt), iv);
  const enc = Buffer.concat([cipher.update(Buffer.from(JSON.stringify(snapshot), "utf8")), cipher.final()]);
  return { format: BACKUP_FORMAT, version: 1, encrypted: true, exportedAt: snapshot.exportedAt || Date.now(), appVersion: APP_VERSION, cipher: BACKUP_CIPHER, kdf: { ...BACKUP_KDF, salt: salt.toString("base64") }, iv: iv.toString("base64"), tag: cipher.getAuthTag().toString("base64"), data: enc.toString("base64") };
}
export const createPanelBackupEnvelope = (snapshot: MigrationSnapshot, password?: string): PanelBackupEnvelope => (String(password || "") ? encryptMigrationSnapshot(snapshot, String(password)) : createPlaintextPanelBackup(snapshot));

export function decryptMigrationSnapshotBackup(raw: string, password = ""): MigrationSnapshot {
  if (typeof raw !== "string" || !raw.length || Buffer.byteLength(raw, "utf8") > MAX_BACKUP_RAW_BYTES) throw new Error("备份文件过大或格式无效");
  let b: any; try { b = JSON.parse(raw); } catch { throw new Error("备份文件格式无效，无法解析 JSON"); }
  if (!b || String(b.format || "") !== BACKUP_FORMAT || b.version !== 1) throw new Error("备份文件格式无效或版本不受支持");
  if (b.encrypted === false) return assertSnap(b.snapshot);
  if (b.encrypted !== true) throw new Error("备份文件格式无效或版本不受支持");
  if (!String(password || "")) throw new Error("该备份文件已加密，请输入备份密码");
  if (b.cipher !== BACKUP_CIPHER || b.kdf?.name !== "scrypt" || typeof b.kdf?.salt !== "string" || typeof b.iv !== "string" || typeof b.tag !== "string" || typeof b.data !== "string") throw new Error("备份文件加密方式不受支持");
  if (b.kdf.salt.length > 64 || b.iv.length > 64 || b.tag.length > 64 || b.data.length > MAX_BACKUP_RAW_BYTES) throw new Error("备份密码错误或备份文件已损坏");
  const salt = Buffer.from(b.kdf.salt, "base64"), iv = Buffer.from(b.iv, "base64"), tag = Buffer.from(b.tag, "base64");
  if (salt.length !== 16 || iv.length !== 12 || tag.length !== 16) throw new Error("备份密码错误或备份文件已损坏");
  try {
    const dec = nodeCrypto.createDecipheriv(BACKUP_CIPHER, deriveKey(String(password), salt), iv, { authTagLength: 16 });
    dec.setAuthTag(tag);
    const plain = Buffer.concat([dec.update(Buffer.from(b.data, "base64")), dec.final()]);
    if (plain.length > MAX_BACKUP_RAW_BYTES) throw new Error("备份文件过大或格式无效");
    return assertSnap(JSON.parse(plain.toString("utf8")));
  } catch (e) { if (e instanceof Error && (e.message === "备份内容无效" || e.message === "备份文件过大或格式无效")) throw e; throw new Error("备份密码错误或备份文件已损坏"); }
}

async function findExisting(table: string, where: Record<string, any>) {
  const entries = Object.entries(where).filter(([, v]) => v !== undefined && v !== null && v !== "");
  if (!entries.length) return null;
  return (await queryRaw<Record<string, any>>(`SELECT * FROM ${q(table)} WHERE ${entries.map(([k]) => `${q(k)} = ?`).join(" AND ")} LIMIT 1`, entries.map(([, v]) => normVal(v))).catch(() => []))[0] || null;
}
const findExistingId = async (t: string, w: Record<string, any>) => toId((await findExisting(t, w))?.id) || null;

function lookupDesc(where?: Record<string, any>) {
  const entries = where ? Object.entries(where).filter(([, v]) => v !== undefined && v !== null && v !== "").sort(([a], [b]) => a.localeCompare(b)) : [];
  if (!entries.length) return null;
  const cols = entries.map(([c]) => c), sig = cols.join("\u001f");
  const canon = (v: any) => { const n = normVal(v); return typeof n === "boolean" ? `n:${n ? 1 : 0}` : typeof n === "number" || typeof n === "bigint" ? `n:${n}` : `s:${getDatabaseKind() === "mysql" ? String(n).toLocaleLowerCase("en-US") : String(n)}`; };
  return { columns: cols, signature: sig, key: `${sig}\u001d${entries.map(([, v]) => canon(v)).join("\u001e")}` };
}

async function preloadIds(table: string, rows: PreparedRow[]) {
  const groups = new Map<string, string[]>();
  for (const r of rows) { const d = lookupDesc(r.existingWhere); if (d) groups.set(d.signature, d.columns); }
  const ids = new Map<string, number>();
  for (const cols of groups.values()) {
    for (const ex of await queryRaw<Record<string, any>>(`SELECT ${[q("id"), ...cols.map(q)].join(", ")} FROM ${q(table)}`)) {
      const d = lookupDesc(Object.fromEntries(cols.map((c) => [c, ex[c]]))), id = toId(ex.id);
      if (d && id) ids.set(d.key, id);
    }
  }
  return ids;
}

const batchSql = (t: string, cols: string[], n: number) => `INSERT INTO ${q(t)} (${cols.map(q).join(", ")}) VALUES ${Array.from({ length: n }, () => `(${sqlPlaceholders(cols.length)})`).join(", ")}`;
async function insertIsolate<T extends PreparedRow>(cols: string[], rows: T[], run: (c: string[], b: T[]) => Promise<void>, onErr: (r: T, e: unknown) => Promise<void> | void): Promise<void> {
  if (!rows.length) return;
  try { await run(cols, rows); } catch (e) {
    if (rows.length === 1) { await onErr(rows[0], e); return; }
    const m = Math.ceil(rows.length / 2);
    await insertIsolate(cols, rows.slice(0, m), run, onErr);
    await insertIsolate(cols, rows.slice(m), run, onErr);
  }
}
async function insertGrouped<T extends PreparedRow>(rows: T[], run: (c: string[], b: T[]) => Promise<void>, onErr: (r: T, e: unknown) => Promise<void> | void) {
  const groups = new Map<string, T[]>();
  for (const r of rows) { const s = Object.keys(r.payload).sort().join("\u0000"); const l = groups.get(s); if (l) l.push(r); else groups.set(s, [r]); }
  const limit = getDatabaseKind() === "sqlite" ? 900 : getDatabaseKind() === "postgresql" ? 30_000 : 10_000;
  for (const g of groups.values()) {
    const cols = Object.keys(g[0].payload).sort(), per = Math.max(1, Math.min(500, Math.floor(limit / Math.max(1, cols.length))));
    for (const batch of inChunks(g, per)) await insertIsolate(cols, batch, run, onErr);
  }
}

const SIMPLE_SPECS: Record<string, { req?: Record<string, string>; opt?: Record<string, string>; where?: string[] }> = {
  tunnel_hops: { req: { tunnelId: "tunnels", hostId: "hosts" }, where: ["tunnelId", "seq"] },
  tunnel_exit_nodes: { req: { tunnelId: "tunnels", hostId: "hosts" }, where: ["tunnelId", "seq"] },
  forward_rule_tunnel_exits: { req: { ruleId: "forward_rules", tunnelId: "tunnels", exitNodeId: "tunnel_exit_nodes", exitHostId: "hosts" }, where: ["ruleId", "exitNodeId"] },
  agent_installations: { req: { hostId: "hosts" }, where: ["hostId", "installationId"] },
  host_metrics: { req: { hostId: "hosts" } },
  host_traffic_counters: { req: { hostId: "hosts" }, where: ["hostId"] },
  user_traffic_counters: { req: { userId: "users" }, where: ["userId"] },
  forward_rule_traffic_counters: { req: { ruleId: "forward_rules", hostId: "hosts", userId: "users" }, where: ["ruleId", "hostId"] },
  resource_traffic_baselines: { req: { groupId: "forward_groups", ruleId: "forward_rules", hostId: "hosts" }, where: ["groupId", "ruleId", "hostId"] },
  traffic_stats: { req: { ruleId: "forward_rules", hostId: "hosts" } },
  operations_source_status: { req: { hostId: "hosts" }, where: ["hostId"] },
  traffic_stat_buckets: { req: { userId: "users", ruleId: "forward_rules", hostId: "hosts" }, where: ["bucketStart", "bucketMinutes", "ruleId", "hostId"] },
  tunnel_latency_stats: { req: { tunnelId: "tunnels" } },
  forward_group_latency_stats: { req: { groupId: "forward_groups" } },
  tcping_stats: { req: { ruleId: "forward_rules", hostId: "hosts" } },
  forward_tests: { req: { ruleId: "forward_rules", hostId: "hosts", userId: "users" } },
  user_host_permissions: { req: { userId: "users", hostId: "hosts" }, where: ["userId", "hostId"] },
  user_tunnel_permissions: { req: { userId: "users", tunnelId: "tunnels" }, where: ["userId", "tunnelId"] },
  user_forward_group_permissions: { req: { userId: "users", forwardGroupId: "forward_groups" }, where: ["userId", "forwardGroupId"] },
  forward_group_events: { req: { groupId: "forward_groups" }, opt: { memberId: "forward_group_members" } },
};
const SKIP_SETTINGS = new Set(["databaseConfigured", "databaseType", "mysqlConfigured", "mysqlHost", "mysqlDatabase", "postgresqlConfigured", "postgresqlHost", "postgresqlDatabase", "sqlitePath", "setupDataChoice", "panelPublicUrl", "migratedToPanelUrl", "migratedAt", "panelMigrationId", "panelMigrationPhase", "panelMigrationTargetPanelUrl", "panelMigrationHostIds", "panelMigrationSourceUrl", "panelMigrationStartedAt", "agentMigrationTargetPanelUrl", "agentMigrationTargetExpiresAt", "lastPanelBackupImportFingerprint", "lastPanelBackupImportResult", "sidebarMenu", "customSidebarPages", "supportTicketsEnabled", "supportTicketNotificationsEnabled", "registrationEnabled", "homepageEnabled", "homepageCustomEnabled", "personalizationTheme", "allowMultiDeviceLogin", "lookingGlassUserEnabled"]);
const AUDIT_TABLES: Record<string, string> = { host: "hosts", tunnel: "tunnels", forward_rule: "forward_rules", rule: "forward_rules", forward_group: "forward_groups", user: "users" };

async function prepareRow(table: string, src: Record<string, any>, maps: ImportMaps): Promise<{ row: Record<string, any>; existingWhere?: Record<string, any> } | null> {
  const row = { ...src }; delete row.id;
  const spec = SIMPLE_SPECS[table];
  if (spec) {
    for (const [c, ref] of Object.entries(spec.req || {})) row[c] = mapReq(maps, ref, src[c]);
    for (const [c, ref] of Object.entries(spec.opt || {})) row[c] = mapOpt(maps, ref, src[c]);
    return spec.where ? { row, existingWhere: Object.fromEntries(spec.where.map((c) => [c, row[c]])) } : { row };
  }
  switch (table) {
    case "users":
      if (!row.username) return null;
      delete row.browserSessionToken; delete row.mobileSessionToken; delete row.telegramSessionToken;
      for (const k of ["googleSubject", "telegramId", "telegramBindCode", "telegramLoginCode", "discordId", "discordBindCode", "discordLoginCode"]) {
        if (row[k] && await findExistingId("users", { [k]: row[k] })) { row[k] = null; if (k.endsWith("Code")) row[`${k}ExpiresAt`] = null; }
      }
      return { row, existingWhere: { username: row.username } };
    case "hosts":
      row.userId = mapReq(maps, "users", src.userId);
      Object.assign(row, { isOnline: false, lastHeartbeat: null, agentUpgradeRequested: false, agentUpgradeTargetVersion: null, agentUpgradeReleaseVersion: null, agentUpgradeRequestedAt: null });
      return { row, existingWhere: row.agentToken ? { agentToken: row.agentToken } : undefined };
    case "tunnels":
      Object.assign(row, { entryHostId: mapReq(maps, "hosts", src.entryHostId), exitHostId: mapReq(maps, "hosts", src.exitHostId), userId: mapReq(maps, "users", src.userId), entryGroupId: null, exitGroupId: null, isRunning: false });
      return { row, existingWhere: { userId: row.userId, name: row.name, entryHostId: row.entryHostId, exitHostId: row.exitHostId, listenPort: row.listenPort } };
    case "forward_groups":
      Object.assign(row, { userId: mapReq(maps, "users", src.userId), entryGroupId: null, activeMemberId: null });
      return { row, existingWhere: { userId: row.userId, name: row.name, groupMode: row.groupMode || "failover" } };
    case "forward_group_members":
      Object.assign(row, { groupId: mapReq(maps, "forward_groups", src.groupId), hostId: mapOpt(maps, "hosts", src.hostId), tunnelId: mapOpt(maps, "tunnels", src.tunnelId), ruleId: null });
      return { row, existingWhere: row.hostId ? { groupId: row.groupId, memberType: row.memberType, hostId: row.hostId } : row.tunnelId ? { groupId: row.groupId, memberType: row.memberType, tunnelId: row.tunnelId } : undefined };
    case "forward_rules":
      Object.assign(row, { hostId: mapReq(maps, "hosts", src.hostId), userId: mapReq(maps, "users", src.userId), tunnelId: mapOpt(maps, "tunnels", src.tunnelId), forwardGroupId: mapOpt(maps, "forward_groups", src.forwardGroupId), forwardGroupRuleId: null, forwardGroupMemberId: mapOpt(maps, "forward_group_members", src.forwardGroupMemberId), isRunning: false, pendingDelete: src.pendingDelete ?? false });
      return { row, existingWhere: row.name ? { hostId: row.hostId, userId: row.userId, name: row.name, sourcePort: row.sourcePort, protocol: row.protocol || "both", ...(row.tunnelId ? { tunnelId: row.tunnelId } : {}), ...(row.forwardGroupId ? { forwardGroupId: row.forwardGroupId } : {}), ...(row.forwardGroupMemberId ? { forwardGroupMemberId: row.forwardGroupMemberId } : {}) } : undefined };
    case "operations_traffic_daily":
    case "operations_source_daily": {
      const hId = (ref: string, v: unknown) => mapId(maps, ref, v) || -Math.abs(Number(v) || 0);
      Object.assign(row, { ruleId: hId("forward_rules", src.ruleId), logicalRuleId: hId("forward_rules", src.logicalRuleId), hostId: hId("hosts", src.hostId), userId: hId("users", src.userId) });
      if (table === "operations_traffic_daily") {
        const [k, id] = String(src.resourceKey || "").split(":");
        row.resourceKey = `${k}:${hId(k === "group" ? "forward_groups" : k === "tunnel" ? "tunnels" : "hosts", id)}`;
        return { row, existingWhere: { dayStart: row.dayStart, ruleId: row.ruleId, hostId: row.hostId, userId: row.userId, resourceKey: row.resourceKey } };
      }
      return { row, existingWhere: { dayStart: row.dayStart, ruleId: row.ruleId, hostId: row.hostId, ip: row.ip } };
    }
    case "agent_traffic_reports":
      Object.assign(row, { hostId: mapReq(maps, "hosts", src.hostId), producerId: String(src.producerId || row.producerId || "").trim().slice(0, 128) || null, reportId: String(src.reportId || row.reportId || "").slice(0, 128) });
      return row.reportId ? { row, existingWhere: row.producerId ? { hostId: row.hostId, producerId: row.producerId } : { hostId: row.hostId, reportId: row.reportId } } : null;
    case "probe_counter_snapshots": {
      const ref = src.kind === "rule" ? "forward_rules" : src.kind === "tunnel" ? "tunnels" : src.kind === "forwardGroup" ? "forward_groups" : null;
      if (!ref) return null;
      Object.assign(row, { refId: mapReq(maps, ref, src.refId), hostId: mapReq(maps, "hosts", src.hostId) });
      return { row, existingWhere: { hostId: row.hostId, kind: row.kind, refId: row.refId, probeKey: row.probeKey, epoch: row.epoch, totalCount: row.totalCount } };
    }
    case "operations_ip_geo": case "ip_geo_cache": return { row, existingWhere: row.address ? { address: row.address } : undefined };
    case "system_settings": { const k = String(src.key || ""); return k && !SKIP_SETTINGS.has(k) ? { row: { key: k, value: src.value ?? null, updatedAt: src.updatedAt || nowDate() }, existingWhere: { key: k } } : null; }
    case "config_audit_events": {
      const ref = AUDIT_TABLES[String(src.resourceType || "").trim()] || null, rawRes = toId(src.resourceId);
      row.resourceId = ref && rawRes ? (maps[ref]?.get(rawRes) ?? rawRes) : (rawRes ?? 0);
      for (const [f, t] of [["hostId", "hosts"], ["actorUserId", "users"]] as const) if (src[f] != null) { const r = toId(src[f]); row[f] = r ? (maps[t]?.get(r) ?? r) : null; }
      return { row };
    }
    default: return { row };
  }
}

export async function importMigrationSnapshot(
  snapshot: MigrationSnapshot,
  options: { targetPanelUrl?: string; onProgress?: (p: number, s: string) => void; onImportedIds?: (ids: MigrationImportedIds) => void } | ((p: number, s: string) => void) = {},
): Promise<MigrationImportResult> {
  const onProgress = typeof options === "function" ? options : options.onProgress;
  const targetPanelUrl = typeof options === "function" ? undefined : options.targetPanelUrl;
  const onImportedIds = typeof options === "function" ? undefined : options.onImportedIds;
  await connectDatabase(); await ensureDatabaseSchema();
  try { assertSnap(snapshot); } catch { throw new Error("迁移数据格式无效"); }

  const existing = await getPanelDataSummary({ useCache: false }), mode = existing.hasExistingData ? "incremental" : "restore";
  const dataScope = normalizePanelMigrationScope(snapshot.dataScope), summary = summarizeMigrationSnapshot(snapshot);
  const maps: ImportMaps = Object.fromEntries(MIGRATION_TABLES.map((t) => [t, new Map<number, number>()]));
  const inserted: Record<string, number> = {}, updated: Record<string, number> = {}, reused: Record<string, number> = {}, skipped: Record<string, number> = {}, warnings: string[] = [];
  const totalRows = Math.max(1, IMPORT_ORDER.reduce((s, t) => s + (snapshot.tables?.[t]?.length || 0), 0));
  let processed = 0, lastP = -1, lastAt = 0;
  const reportP = (t: string, force = false) => { const p = Math.min(90, 45 + Math.floor((processed / totalRows) * 45)), now = Date.now(); if (force || p !== lastP || now - lastAt >= 1_000) { lastP = p; lastAt = now; onProgress?.(p, `正在导入 ${t}（${processed}/${totalRows}）`); } };
  const mysqlStep = getDatabaseKind() === "mysql" ? Math.max(1, Number((await queryRaw<any>("SELECT @@auto_increment_increment AS step"))[0]?.step || 1)) : 1;

  onProgress?.(40, mode === "incremental" ? "正在增量合并旧面板数据" : "正在导入旧面板数据");
  const recMap = (t: string, ctr: Record<string, number>, oldId: number, newId: number) => { maps[t].set(oldId, newId); inc(ctr, t); processed += 1; reportP(t); };
  const recSkip = (t: string, src: Record<string, any>, err?: unknown) => { inc(skipped, t); processed += 1; reportP(t); if (err !== undefined) console.warn(`[Migration] skipped ${t}#${src.id || "-"}: ${err instanceof Error ? err.message : String(err)}`); };

  for (const table of IMPORT_ORDER) {
    const rows = sortedRows(snapshot, table);
    if (!rows.length) continue;
    reportP(table, true);
    if (table === "system_settings") {
      for (const src of rows) {
        try {
          const p = await prepareRow(table, src, maps);
          if (!p) { inc(skipped, table); continue; }
          const k = String(p.row.key || ""); if (!k) { inc(skipped, table); continue; }
          const ex = await findExisting("system_settings", { key: k });
          if (ex && mode !== "restore") inc(reused, table);
          else { await setSetting(k, p.row.value ?? null); inc(ex ? updated : inserted, table); }
        } catch (e) { inc(skipped, table); console.warn(`[Migration] skipped ${table}#${src.id || "-"}: ${e instanceof Error ? e.message : String(e)}`); } finally { processed += 1; reportP(table); }
      }
      reportP(table, true); continue;
    }
    const direct = mode === "restore" && table !== "users", prepared: PreparedRow[] = [];
    for (const src of rows) {
      const oldId = toId(src.id);
      try {
        if (!oldId) throw new Error("源数据缺少有效 ID");
        const p = await prepareRow(table, src, maps);
        if (!p) { recSkip(table, src); continue; }
        prepared.push({ source: src, oldId, existingWhere: p.existingWhere, payload: normPayload(table, direct ? { id: oldId, ...p.row } : p.row) });
      } catch (e) { recSkip(table, src, e); }
    }
    if (direct) {
      await insertGrouped(prepared, async (cols, batch) => {
        await withDatabaseTransaction(() => executeRaw(batchSql(table, cols, batch.length), batch.flatMap((i) => cols.map((c) => normVal(i.payload[c])))));
        for (const r of batch) recMap(table, inserted, r.oldId, r.oldId);
      }, (r, e) => recSkip(table, r.source, e));
      reportP(table, true); continue;
    }
    const destHas = await hasRows(table);
    let existingIds = new Map<string, number>(), preloadFailed = false;
    if (destHas && prepared.some((r) => !!r.existingWhere)) {
      try { existingIds = await preloadIds(table, prepared); } catch (e) { preloadFailed = true; console.warn(`[Migration] bulk duplicate lookup failed table=${table}:`, e instanceof Error ? e.message : String(e)); }
    }
    const toInsert: PreparedRow[] = [];
    for (const r of prepared) {
      const exId = destHas && r.existingWhere ? (preloadFailed ? await findExistingId(table, r.existingWhere) : (existingIds.get(lookupDesc(r.existingWhere)?.key || "") || null)) : null;
      if (exId) recMap(table, reused, r.oldId, exId); else toInsert.push(r);
    }
    await insertGrouped(toInsert, async (cols, batch) => {
      const sql = batchSql(table, cols, batch.length), params = batch.flatMap((i) => cols.map((c) => normVal(i.payload[c])));
      const ids = await withDatabaseTransaction(async () => {
        if (getDatabaseKind() === "mysql") {
          const first = toId(((await executeRaw(sql, params)) as any)?.insertId);
          if (!first) throw new Error("批量写入后未返回有效 ID");
          return batch.map((_, idx) => first + idx * mysqlStep);
        }
        const ret = (await queryRaw<{ id: number | string }>(`${sql} RETURNING ${q("id")}`, params)).map((x) => toId(x.id)).filter((id): id is number => !!id);
        if (ret.length !== batch.length) throw new Error("批量写入返回的 ID 数量不一致");
        return ret;
      });
      batch.forEach((r, idx) => recMap(table, inserted, r.oldId, ids[idx]));
    }, async (r, e) => { const exId = r.existingWhere ? await findExistingId(table, r.existingWhere) : null; if (exId) recMap(table, reused, r.oldId, exId); else recSkip(table, r.source, e); });
    reportP(table, true);
  }

  const critSkip = Object.entries(skipped).filter(([t, c]) => c > 0 && !BEST_EFFORT.has(t as MigrationTableName));
  if (critSkip.length) warnings.push(`部分关键数据未能导入：${critSkip.map(([t, c]) => `${t} ${c} 条`).join("，")}。其余数据已经导入，请先检查结果，不要重复提交同一备份。`);
  onImportedIds?.({ hosts: Object.fromEntries(maps.hosts || []), tunnels: Object.fromEntries(maps.tunnels || []), forwardRules: Object.fromEntries(maps.forward_rules || []) });

  const post = async (label: string, fn: () => Promise<void>) => { try { await fn(); } catch (e) { const d = e instanceof Error ? e.message : String(e); warnings.push(`${label}未完全完成：${d}`); console.warn(`[Migration] ${label} failed:`, d); } };

  onProgress?.(92, "正在修复关联关系");
  await post("关联关系修复", async () => {
    const errs: string[] = [];
    const collect = (st: string, sc: string, rt: string, strict = false) => {
      const out: Array<{ id: number; value: number }> = [];
      for (const r of sortedRows(snapshot, st)) {
        const nid = mapId(maps, st, r.id); if (!nid) continue;
        try { const v = strict ? mapOpt(maps, rt, r[sc]) : mapId(maps, rt, r[sc]); if (v) out.push({ id: nid, value: v }); } catch (e) { errs.push(`${st}#${r.id}: ${e instanceof Error ? e.message : String(e)}`); }
      }
      return out;
    };
    const tasks: Array<[string, string, Array<{ id: number; value: number }>]> = [
      ["tunnels", "entryGroupId", collect("tunnels", "entryGroupId", "forward_groups")],
      ["tunnels", "exitGroupId", collect("tunnels", "exitGroupId", "forward_groups")],
      ["forward_groups", "entryGroupId", collect("forward_groups", "entryGroupId", "forward_groups")],
      ["forward_groups", "activeMemberId", collect("forward_groups", "activeMemberId", "forward_group_members", true)],
      ["forward_group_members", "ruleId", collect("forward_group_members", "ruleId", "forward_rules", true)],
      ["forward_rules", "forwardGroupRuleId", collect("forward_rules", "forwardGroupRuleId", "forward_rules", true)],
    ];
    await withDatabaseTransaction(async () => {
      for (const [t, col, ups] of tasks) {
        const uniq = [...new Map(ups.map((u) => [u.id, u.value]))].map(([id, value]) => ({ id, value }));
        for (const ch of inChunks(uniq, 250)) {
          await executeRaw(`UPDATE ${q(t)} SET ${q(col)} = CASE ${q("id")} ${ch.map(() => "WHEN ? THEN ?").join(" ")} ELSE ${q(col)} END WHERE ${q("id")} IN (${sqlPlaceholders(ch.length)})`, [...ch.flatMap((i) => [i.id, i.value]), ...ch.map((i) => i.id)]);
        }
      }
    });
    if (errs.length) throw new Error(`${errs.length} 条延迟关联无法恢复；${errs.slice(0, 3).join("；")}`);
  });

  await post("运行状态重置", async () => {
    const now = Math.floor(Date.now() / 1000);
    const upd = async (t: string, ids: number[], patch: Record<string, any>) => {
      const cols = Object.keys(patch);
      for (const ch of inChunks(ids, 400)) await executeRaw(`UPDATE ${q(t)} SET ${cols.map((k) => `${q(k)} = ?`).join(", ")} WHERE ${q("id")} IN (${sqlPlaceholders(ch.length)})`, [...cols.map((k) => normVal(patch[k])), ...ch]);
    };
    const uniq = (t: string) => [...new Set([...(maps[t]?.values() || [])])].filter(Boolean);
    await withDatabaseTransaction(async () => {
      await upd("hosts", uniq("hosts"), { isOnline: false, lastHeartbeat: null, mimicAvailable: null, mimicVersion: null, mimicStatus: "pending", mimicMessage: null, mimicCheckedAt: null, agentUpgradeRequested: false, agentUpgradeTargetVersion: null, agentUpgradeReleaseVersion: null, agentUpgradeRequestedAt: null, updatedAt: now });
      await upd("tunnels", uniq("tunnels"), { isRunning: false, updatedAt: now });
      await upd("forward_rules", uniq("forward_rules"), { isRunning: false, updatedAt: now });
    });
  });

  await post("数据库序列同步", async () => {
    if (getDatabaseKind() !== "postgresql") return;
    for (const t of MIGRATION_TABLES) {
      if (t === "system_settings") continue;
      const mx = `COALESCE((SELECT MAX(${q("id")}) FROM ${q(t)}), 0)`;
      await executeRaw(`SELECT CASE WHEN pg_get_serial_sequence(?, 'id') IS NOT NULL THEN setval(pg_get_serial_sequence(?, 'id')::regclass, GREATEST(${mx}, 1), ${mx} > 0) END`, [t, t]);
    }
  });

  onProgress?.(95, "正在恢复系统标记");
  await post("系统标记恢复", async () => {
    await setSetting("setupDataChoice", "use-existing");
    await setSetting("lastPanelImportAt", String(Math.floor(Date.now() / 1000)));
    await setSetting("lastPanelImportMode", mode);
    await setSetting("lastPanelMigrationScope", dataScope);
    if (targetPanelUrl) await setSetting("panelPublicUrl", normUrl(targetPanelUrl));
  });
  invalidatePanelDataSummaryCache();
  const [{ invalidateAgentAuthTokenCandidates }, { clearAllHostOccupiedPorts }, { clearLinkAccessScopeCache }, { displayQueries }, { dashboardSummaries, operationsSummaries }] = await Promise.all([
    import("./repositories/tokenRepository"), import("./hostOccupiedPorts"), import("./linkAccessView"), import("./displayQueryCache"), import("./backgroundSummaryCache"),
  ]);
  invalidateAgentAuthTokenCandidates(); clearAllHostOccupiedPorts(); clearLinkAccessScopeCache(); displayQueries.invalidate(); dashboardSummaries.clear(); operationsSummaries.clear();

  onProgress?.(96, "正在重建流量汇总缓存");
  const hasBuckets = (snapshot.tables.traffic_stat_buckets?.length || 0) > 0;
  const hasCounters = (snapshot.tables.forward_rule_traffic_counters?.length || 0) > 0 || (snapshot.tables.user_traffic_counters?.length || 0) > 0;
  const rebuildComb = mode === "incremental" && dataScope === "full" && (snapshot.tables.traffic_stats?.length || 0) > 0;
  await ensureTrafficStatBucketsBackfilled({ preserveExisting: !rebuildComb && (mode === "incremental" || hasBuckets), force: dataScope === "full" && (snapshot.tables.traffic_stats?.length || 0) > 0 }).catch(() => undefined);
  await ensureUserTrafficCountersBackfilled({ preserveExisting: mode === "incremental" || hasCounters, force: true }).catch(() => undefined);

  onProgress?.(97, "正在优化数据库查询性能");
  await maintainCurrentPostgresqlDatabase({ forceAnalyze: true }).catch(() => undefined);
  await maintainCurrentMysqlDatabase({ forceAnalyze: true }).catch(() => undefined);

  const sum = (c: Record<string, number>) => Object.values(c).reduce((s, n) => s + Math.max(0, Number(n) || 0), 0);
  return {
    success: true, mode, partial: critSkip.length > 0 || warnings.length > 0, warnings,
    insertedRows: sum(inserted), updatedRows: sum(updated), reusedRows: sum(reused), skippedRows: sum(skipped),
    summary, existingData: { hasExistingData: existing.hasExistingData, businessDataCount: existing.businessDataCount, userCount: existing.userCount, hostCount: existing.hostCount, ruleCount: existing.ruleCount, tunnelCount: existing.tunnelCount, forwardGroupCount: existing.forwardGroupCount },
    inserted, updated, reused, skipped, hostCount: maps.hosts?.size || summary.hostCount,
    panelUrl: targetPanelUrl ? normUrl(targetPanelUrl) : undefined, dataScope, transferMode: "structured",
  };
}
