import nodeCrypto from "crypto";
import fs from "fs";
import path from "path";
import type { Pool, PoolConnection } from "mysql2/promise";
import type pg from "pg";
import { MIGRATION_TABLES, ensureDatabaseSchema, getDatabaseTableDefs, type ColumnDef } from "./dbSchema";
import { connectDatabase, countAll, defaultSqlitePath, executeRaw, getDatabaseConfigPath, getDatabaseKind, getDatabasePoolSettings, getSchemaDialect, loadMysqlDriver, loadPostgresqlDriver, loadSqliteDriver, maintainCurrentMysqlDatabase, maintainCurrentPostgresqlDatabase, maintainPostgresqlDatabase, maskDatabaseConfig, mysqlPoolOptions, normNetConfig, normRawVal, nowDate, pgPoolOptions, pgSql, queryRaw, quoteId, quoteIdentifier, readDatabaseConfig, reconnectDatabase, resolveSqliteFilePath, setDatabaseWriteFrozen, testDatabaseConnection, withDatabaseTransaction, writeDatabaseConfig, type DatabaseConfig, type DatabaseKind, type SqliteDatabase } from "./dbRuntime";
import { inChunks, rowBool, sqlPlaceholders } from "./repositories/repositoryUtils";
import { getSetting, setSetting } from "./repositories/settingsRepository";
import { setBoundedMapValue, withKeyedTaskLock } from "./boundedCache";
import { APP_VERSION } from "../shared/versions";
import { ensureTrafficStatBucketsBackfilled, ensureUserTrafficCountersBackfilled } from "./repositories/metricsRepository";
import { normalizePanelMigrationScope, type PanelMigrationScope } from "../shared/const";
import { ENV, isDockerRuntime } from "./env";
import { guardDatabasePool, withDatabaseMaintenanceBudget } from "./databaseHealthState";

export interface MigrationSnapshot { version: 1; exportedAt: number; appVersion?: string; sourcePanelUrl?: string; dataScope?: PanelMigrationScope; tables: Record<string, Record<string, any>[]>; }
export interface MigrationSnapshotSummary { exportedAt: number; sourcePanelUrl?: string; appVersion?: string; userCount: number; hostCount: number; ruleCount: number; tunnelCount: number; forwardGroupCount: number; tableCounts: Record<string, number>; }
export interface MigrationImportResult { success: true; mode: "restore" | "incremental"; partial: boolean; warnings: string[]; insertedRows: number; updatedRows: number; reusedRows: number; skippedRows: number; alreadyImported?: boolean; agentValidation?: { requestedHosts: number; reachedHosts: number; pendingHosts: number }; summary: MigrationSnapshotSummary; existingData: { hasExistingData: boolean; businessDataCount: number; userCount: number; hostCount: number; ruleCount: number; tunnelCount: number; forwardGroupCount: number }; inserted: Record<string, number>; updated: Record<string, number>; reused: Record<string, number>; skipped: Record<string, number>; hostCount: number; panelUrl?: string; dataScope?: PanelMigrationScope; transferMode?: "structured"; }
export interface MigrationImportedIds { hosts: Record<number, number>; tunnels: Record<number, number>; forwardRules: Record<number, number>; }
export type PanelBackupFormat = "justforward-panel-backup";
export interface EncryptedPanelBackup { format: PanelBackupFormat; version: 1; encrypted: true; exportedAt: number; appVersion: string; cipher: "aes-256-gcm"; kdf: { name: "scrypt"; salt: string; keyLength: 32; cost: number; blockSize: number; parallelization: number }; iv: string; tag: string; data: string; }
export interface PlaintextPanelBackup { format: PanelBackupFormat; version: 1; encrypted: false; exportedAt: number; appVersion: string; snapshot: MigrationSnapshot; }
export type PanelBackupEnvelope = EncryptedPanelBackup | PlaintextPanelBackup;
export type MigrationSnapshotExportProgress = { table: (typeof MIGRATION_TABLES)[number]; tableIndex: number; tableTotal: number; status: "reading" | "complete"; rowCount?: number };
type MigrationTableName = (typeof MIGRATION_TABLES)[number];
type ImportMaps = Record<string, Map<number, number>>;
type PreparedRow = { source: Record<string, any>; oldId: number; payload: Record<string, any>; existingWhere?: Record<string, any> };
const q = (id: string) => quoteIdentifier(id);
const normUrl = (url: string) => { const v = url.trim().replace(/\/+$/, ""); return /^https?:\/\//i.test(v) ? v : `http://${v}`; };
const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e || "未知数据库错误"));
const ESSENTIAL_OMITTED = new Set<MigrationTableName>(["host_metrics", "tunnel_latency_stats", "forward_group_latency_stats", "traffic_stats", "traffic_stat_buckets", "operations_traffic_daily", "operations_source_daily", "operations_source_status", "operations_ip_geo", "tcping_stats", "probe_counter_snapshots", "forward_tests", "forward_group_events", "ip_geo_cache", "config_audit_events"]);
const IMPORT_ORDER = [
  "users", "hosts", "agent_installations", "tunnels", "tunnel_exit_nodes", "forward_groups", "forward_group_members",
  "forward_rules", "forward_rule_tunnel_exits", "tunnel_hops", "user_host_permissions", "user_tunnel_permissions",
  "user_forward_group_permissions", "host_metrics", "host_traffic_counters", "user_traffic_counters",
  "forward_rule_traffic_counters", "resource_traffic_baselines", "tunnel_latency_stats", "forward_group_latency_stats",
  "traffic_stats", "traffic_stat_buckets", "operations_traffic_daily", "operations_source_daily",
  "operations_source_status", "operations_ip_geo", "agent_traffic_reports", "tcping_stats", "probe_counter_snapshots",
  "forward_tests", "forward_group_events", "ip_geo_cache", "config_audit_events", "system_settings",
] as const;
const BEST_EFFORT = new Set<MigrationTableName>(["resource_traffic_baselines", "host_metrics", "host_traffic_counters", "user_traffic_counters", "forward_rule_traffic_counters", "traffic_stats", "traffic_stat_buckets", "operations_traffic_daily", "operations_source_daily", "operations_source_status", "operations_ip_geo", "tunnel_latency_stats", "forward_group_latency_stats", "ip_geo_cache", "tcping_stats", "probe_counter_snapshots", "forward_tests", "forward_group_events", "config_audit_events", "system_settings"]);
const tableDefsList = getDatabaseTableDefs(), tableDefMap = new Map(tableDefsList.map((t) => [t.name, t])), boolCols = new Map(tableDefsList.map((t) => [t.name, t.columns.filter((c) => c.type === "bool").map((c) => c.name)])), allowedCols = new Map(tableDefsList.map((t) => [t.name, new Set(t.columns.map((c) => c.name))]));
const EXTRA_BIZ_TABLES = MIGRATION_TABLES.filter((t) => !["system_settings", "users", "hosts", "forward_rules", "tunnels", "forward_groups"].includes(t));
const toId = (v: unknown) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? n : null; };
const mapId = (m: ImportMaps, t: string, v: unknown) => { const id = toId(v); return id ? (m[t]?.get(id) ?? null) : null; };
const mapReq = (m: ImportMaps, t: string, v: unknown) => { const id = mapId(m, t, v); if (!id) throw new Error(`依赖数据缺失：${t}#${v}`); return id; };
const mapOpt = (m: ImportMaps, t: string, v: unknown) => (v == null || v === "" || v === 0 || v === "0" ? null : mapReq(m, t, v));
const inc = (o: Record<string, number>, k: string) => { o[k] = (o[k] || 0) + 1; };
const sortedRows = (s: MigrationSnapshot, t: string) => [...(s.tables?.[t] || [])].sort((a, b) => Number(a.id || 0) - Number(b.id || 0));
const pgSeqSyncSql = (t: string) => { const mx = `COALESCE((SELECT MAX(${quoteId("postgresql", "id")}) FROM ${quoteId("postgresql", t)}), 0)`; return `SELECT CASE WHEN pg_get_serial_sequence(?, 'id') IS NOT NULL THEN setval(pg_get_serial_sequence(?, 'id')::regclass, GREATEST(${mx}, 1), ${mx} > 0) END`; };
const paramLimitFor = (kind: DatabaseKind | null) => (kind === "sqlite" ? 900 : kind === "postgresql" ? 30_000 : 10_000);
const batchSql = (t: string, cols: string[], n: number, kind?: DatabaseKind | null) => { const qi = (id: string) => (kind ? quoteId(kind, id) : q(id)); return `INSERT INTO ${qi(t)} (${cols.map(qi).join(", ")}) VALUES ${Array.from({ length: n }, () => `(${sqlPlaceholders(cols.length)})`).join(", ")}`; };
function normPayload(table: string, row: Record<string, any>) {
  const allow = allowedCols.get(table), out: Record<string, any> = {};
  for (const [k, v] of Object.entries(row)) if (v !== undefined && (!allow || allow.has(k))) out[k] = v;
  for (const col of boolCols.get(table) || []) if (out[col] != null) out[col] = rowBool(out[col]);
  return out;
}
export async function exportMigrationSnapshot(sourcePanelUrl?: string, opts: { dataScope?: PanelMigrationScope; consistent?: boolean; onProgress?: (p: MigrationSnapshotExportProgress) => void } = {}): Promise<MigrationSnapshot> {
  await connectDatabase(); await ensureDatabaseSchema();
  const dataScope = normalizePanelMigrationScope(opts.dataScope), tables: MigrationSnapshot["tables"] = {}, included = MIGRATION_TABLES.filter((t) => dataScope !== "essential" || !ESSENTIAL_OMITTED.has(t));
  const read = async () => {
    if (opts.consistent && getDatabaseKind() === "postgresql") await executeRaw("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ");
    for (const [i, t] of included.entries()) { opts.onProgress?.({ table: t, tableIndex: i + 1, tableTotal: included.length, status: "reading" }); const rows = await queryRaw(`SELECT * FROM ${q(t)}`); tables[t] = rows; opts.onProgress?.({ table: t, tableIndex: i + 1, tableTotal: included.length, status: "complete", rowCount: rows.length }); }
  };
  await (opts.consistent ? withDatabaseTransaction(read) : read());
  return { version: 1, exportedAt: Date.now(), appVersion: APP_VERSION, sourcePanelUrl, dataScope, tables };
}
export function pruneMigrationSnapshotForPanelBackup(snapshot: MigrationSnapshot): MigrationSnapshot {
  const tables: MigrationSnapshot["tables"] = {};
  for (const t of MIGRATION_TABLES) if (!ESSENTIAL_OMITTED.has(t) && Array.isArray(snapshot.tables?.[t]) && snapshot.tables[t].length) tables[t] = snapshot.tables[t];
  return { ...snapshot, tables };
}
const getCount = async (t: string) => Number((await queryRaw<{ count: number }>(`SELECT ${countAll()} FROM ${q(t)}`).catch(() => []))[0]?.count || 0);
const hasRows = async (t: string) => (await queryRaw(`SELECT 1 AS p FROM ${q(t)} LIMIT 1`).catch(() => [])).length > 0;
export async function getPanelDataSummary(_opts?: { useCache?: boolean }) {
  await connectDatabase(); await ensureDatabaseSchema();
  const c = await queryRaw<any>(`SELECT (SELECT COUNT(*) FROM ${q("users")}) AS u, (SELECT COUNT(*) FROM ${q("hosts")}) AS h, (SELECT COUNT(*) FROM ${q("forward_rules")}) AS r, (SELECT COUNT(*) FROM ${q("tunnels")}) AS t, (SELECT COUNT(*) FROM ${q("forward_groups")}) AS g`).then(([row]) => ({ userCount: Number(row?.u || 0), hostCount: Number(row?.h || 0), ruleCount: Number(row?.r || 0), tunnelCount: Number(row?.t || 0), forwardGroupCount: Number(row?.g || 0) })).catch(async () => ({ userCount: await getCount("users"), hostCount: await getCount("hosts"), ruleCount: await getCount("forward_rules"), tunnelCount: await getCount("tunnels"), forwardGroupCount: await getCount("forward_groups") }));
  const core = Math.max(0, c.userCount - 1) + c.hostCount + c.ruleCount + c.tunnelCount + c.forwardGroupCount;
  let extra = 0;
  if (core === 0 && EXTRA_BIZ_TABLES.length > 0) { const rows = await queryRaw<{ has_rows: any }>(EXTRA_BIZ_TABLES.map((t) => `SELECT CASE WHEN EXISTS (SELECT 1 FROM ${q(t)} LIMIT 1) THEN 1 ELSE 0 END AS has_rows`).join(" UNION ALL ")).catch(() => []); extra = (rows.length ? rows.some((r) => r.has_rows === true || Number(r.has_rows || 0) > 0) : (await Promise.all(EXTRA_BIZ_TABLES.map(hasRows))).some(Boolean)) ? 1 : 0; }
  const businessDataCount = core + extra, tableCounts = { ...Object.fromEntries(MIGRATION_TABLES.map((t) => [t, 0])), users: c.userCount, hosts: c.hostCount, forward_rules: c.ruleCount, tunnels: c.tunnelCount, forward_groups: c.forwardGroupCount };
  return { hasExistingData: businessDataCount > 0, businessDataCount, ...c, tableCounts };
}
export function summarizeMigrationSnapshot(snapshot: MigrationSnapshot): MigrationSnapshotSummary {
  const tc = Object.fromEntries(MIGRATION_TABLES.map((t) => [t, Array.isArray(snapshot.tables?.[t]) ? snapshot.tables[t].length : 0]));
  return { exportedAt: snapshot.exportedAt || Date.now(), sourcePanelUrl: snapshot.sourcePanelUrl, appVersion: snapshot.appVersion, userCount: tc.users || 0, hostCount: tc.hosts || 0, ruleCount: tc.forward_rules || 0, tunnelCount: tc.tunnels || 0, forwardGroupCount: tc.forward_groups || 0, tableCounts: tc };
}
const BACKUP_FORMAT = "justforward-panel-backup" as const, BACKUP_CIPHER = "aes-256-gcm" as const, MAX_BACKUP_RAW_BYTES = 50 * 1024 * 1024;
const FORBIDDEN_TABLE_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const BACKUP_KDF = { name: "scrypt" as const, keyLength: 32 as const, cost: 16384, blockSize: 8, parallelization: 1 };
const deriveKey = (pwd: string, salt: Buffer) => nodeCrypto.scryptSync(pwd, salt, 32, { N: 16384, r: 8, p: 1 });
const assertSnap = (s: any): MigrationSnapshot => {
  if (!s || s.version !== 1 || !s.tables || typeof s.tables !== "object" || Array.isArray(s.tables)) throw new Error("备份内容无效");
  for (const [k, rows] of Object.entries(s.tables)) if (FORBIDDEN_TABLE_KEYS.has(k) || (rows !== undefined && (!Array.isArray(rows) || rows.some((r) => !r || typeof r !== "object" || Array.isArray(r))))) throw new Error("备份内容无效");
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
    const dec = nodeCrypto.createDecipheriv(BACKUP_CIPHER, deriveKey(String(password), salt), iv, { authTagLength: 16 }); dec.setAuthTag(tag);
    const plain = Buffer.concat([dec.update(Buffer.from(b.data, "base64")), dec.final()]);
    if (plain.length > MAX_BACKUP_RAW_BYTES) throw new Error("备份文件过大或格式无效");
    return assertSnap(JSON.parse(plain.toString("utf8")));
  } catch (e) { if (e instanceof Error && (e.message === "备份内容无效" || e.message === "备份文件过大或格式无效")) throw e; throw new Error("备份密码错误或备份文件已损坏"); }
}
async function findExisting(table: string, where: Record<string, any>) { const entries = Object.entries(where).filter(([, v]) => v !== undefined && v !== null && v !== ""); return entries.length ? (await queryRaw<Record<string, any>>(`SELECT * FROM ${q(table)} WHERE ${entries.map(([k]) => `${q(k)} = ?`).join(" AND ")} LIMIT 1`, entries.map(([, v]) => normRawVal(v))).catch(() => []))[0] || null : null; }
const findExistingId = async (t: string, w: Record<string, any>) => toId((await findExisting(t, w))?.id) || null;
function lookupDesc(where?: Record<string, any>) {
  const entries = where ? Object.entries(where).filter(([, v]) => v !== undefined && v !== null && v !== "").sort(([a], [b]) => a.localeCompare(b)) : [];
  if (!entries.length) return null;
  const cols = entries.map(([c]) => c), sig = cols.join("\u001f"), canon = (v: any) => { const n = normRawVal(v); return typeof n === "boolean" ? `n:${n ? 1 : 0}` : typeof n === "number" || typeof n === "bigint" ? `n:${n}` : `s:${getDatabaseKind() === "mysql" ? String(n).toLocaleLowerCase("en-US") : String(n)}`; };
  return { columns: cols, signature: sig, key: `${sig}\u001d${entries.map(([, v]) => canon(v)).join("\u001e")}` };
}
async function preloadIds(table: string, rows: PreparedRow[]) {
  const groups = new Map<string, string[]>(), ids = new Map<string, number>();
  for (const r of rows) { const d = lookupDesc(r.existingWhere); if (d) groups.set(d.signature, d.columns); }
  for (const cols of groups.values()) for (const ex of await queryRaw<Record<string, any>>(`SELECT ${[q("id"), ...cols.map(q)].join(", ")} FROM ${q(table)}`)) { const d = lookupDesc(Object.fromEntries(cols.map((c) => [c, ex[c]]))), id = toId(ex.id); if (d && id) ids.set(d.key, id); }
  return ids;
}
async function insertIsolate<T extends PreparedRow>(cols: string[], rows: T[], run: (c: string[], b: T[]) => Promise<void>, onErr: (r: T, e: unknown) => Promise<void> | void): Promise<void> {
  if (!rows.length) return;
  try { await run(cols, rows); } catch (e) { if (rows.length === 1) { await onErr(rows[0], e); return; } const m = Math.ceil(rows.length / 2); await insertIsolate(cols, rows.slice(0, m), run, onErr); await insertIsolate(cols, rows.slice(m), run, onErr); }
}
async function insertGrouped<T extends PreparedRow>(rows: T[], run: (c: string[], b: T[]) => Promise<void>, onErr: (r: T, e: unknown) => Promise<void> | void) {
  const groups = new Map<string, T[]>(); for (const r of rows) { const s = Object.keys(r.payload).sort().join("\u0000"), l = groups.get(s); if (l) l.push(r); else groups.set(s, [r]); }
  const limit = paramLimitFor(getDatabaseKind());
  for (const g of groups.values()) { const cols = Object.keys(g[0].payload).sort(), per = Math.max(1, Math.min(500, Math.floor(limit / Math.max(1, cols.length)))); for (const batch of inChunks(g, per)) await insertIsolate(cols, batch, run, onErr); }
}
const SIMPLE_SPECS: Record<string, { req?: Record<string, string>; opt?: Record<string, string>; where?: string[] }> = {
  tunnel_hops: { req: { tunnelId: "tunnels", hostId: "hosts" }, where: ["tunnelId", "seq"] }, tunnel_exit_nodes: { req: { tunnelId: "tunnels", hostId: "hosts" }, where: ["tunnelId", "seq"] },
  forward_rule_tunnel_exits: { req: { ruleId: "forward_rules", tunnelId: "tunnels", exitNodeId: "tunnel_exit_nodes", exitHostId: "hosts" }, where: ["ruleId", "exitNodeId"] },
  agent_installations: { req: { hostId: "hosts" }, where: ["hostId", "installationId"] }, host_metrics: { req: { hostId: "hosts" } },
  host_traffic_counters: { req: { hostId: "hosts" }, where: ["hostId"] }, user_traffic_counters: { req: { userId: "users" }, where: ["userId"] },
  forward_rule_traffic_counters: { req: { ruleId: "forward_rules", hostId: "hosts", userId: "users" }, where: ["ruleId", "hostId"] },
  resource_traffic_baselines: { req: { groupId: "forward_groups", ruleId: "forward_rules", hostId: "hosts" }, where: ["groupId", "ruleId", "hostId"] },
  traffic_stats: { req: { ruleId: "forward_rules", hostId: "hosts" } }, operations_source_status: { req: { hostId: "hosts" }, where: ["hostId"] },
  traffic_stat_buckets: { req: { userId: "users", ruleId: "forward_rules", hostId: "hosts" }, where: ["bucketStart", "bucketMinutes", "ruleId", "hostId"] },
  tunnel_latency_stats: { req: { tunnelId: "tunnels" } }, forward_group_latency_stats: { req: { groupId: "forward_groups" } }, tcping_stats: { req: { ruleId: "forward_rules", hostId: "hosts" } },
  forward_tests: { req: { ruleId: "forward_rules", hostId: "hosts", userId: "users" } }, user_host_permissions: { req: { userId: "users", hostId: "hosts" }, where: ["userId", "hostId"] },
  user_tunnel_permissions: { req: { userId: "users", tunnelId: "tunnels" }, where: ["userId", "tunnelId"] }, user_forward_group_permissions: { req: { userId: "users", forwardGroupId: "forward_groups" }, where: ["userId", "forwardGroupId"] },
  forward_group_events: { req: { groupId: "forward_groups" }, opt: { memberId: "forward_group_members" } },
};
const SKIP_SETTINGS = new Set(["databaseConfigured", "databaseType", "mysqlConfigured", "mysqlHost", "mysqlDatabase", "postgresqlConfigured", "postgresqlHost", "postgresqlDatabase", "sqlitePath", "setupDataChoice", "panelPublicUrl", "migratedToPanelUrl", "migratedAt", "panelMigrationId", "panelMigrationPhase", "panelMigrationTargetPanelUrl", "panelMigrationHostIds", "panelMigrationSourceUrl", "panelMigrationStartedAt", "agentMigrationTargetPanelUrl", "agentMigrationTargetExpiresAt", "lastPanelBackupImportFingerprint", "lastPanelBackupImportResult", "sidebarMenu", "customSidebarPages", "supportTicketsEnabled", "supportTicketNotificationsEnabled", "registrationEnabled", "homepageEnabled", "homepageCustomEnabled", "personalizationTheme", "allowMultiDeviceLogin", "lookingGlassUserEnabled"]);
const AUDIT_TABLES: Record<string, string> = { host: "hosts", tunnel: "tunnels", forward_rule: "forward_rules", rule: "forward_rules", forward_group: "forward_groups", user: "users" };
async function prepareRow(table: string, src: Record<string, any>, maps: ImportMaps): Promise<{ row: Record<string, any>; existingWhere?: Record<string, any> } | null> {
  const row = { ...src }; delete row.id;
  const spec = SIMPLE_SPECS[table];
  if (spec) { for (const [c, ref] of Object.entries(spec.req || {})) row[c] = mapReq(maps, ref, src[c]); for (const [c, ref] of Object.entries(spec.opt || {})) row[c] = mapOpt(maps, ref, src[c]); return spec.where ? { row, existingWhere: Object.fromEntries(spec.where.map((c) => [c, row[c]])) } : { row }; }
  switch (table) {
    case "users":
      if (!row.username) return null;
      delete row.browserSessionToken; delete row.mobileSessionToken; delete row.telegramSessionToken;
      for (const k of ["googleSubject", "telegramId", "telegramBindCode", "telegramLoginCode", "discordId", "discordBindCode", "discordLoginCode"]) if (row[k] && await findExistingId("users", { [k]: row[k] })) { row[k] = null; if (k.endsWith("Code")) row[`${k}ExpiresAt`] = null; }
      return { row, existingWhere: { username: row.username } };
    case "hosts": Object.assign(row, { userId: mapReq(maps, "users", src.userId), isOnline: false, lastHeartbeat: null, agentUpgradeRequested: false, agentUpgradeTargetVersion: null, agentUpgradeReleaseVersion: null, agentUpgradeRequestedAt: null }); return { row, existingWhere: row.agentToken ? { agentToken: row.agentToken } : undefined };
    case "tunnels": Object.assign(row, { entryHostId: mapReq(maps, "hosts", src.entryHostId), exitHostId: mapReq(maps, "hosts", src.exitHostId), userId: mapReq(maps, "users", src.userId), entryGroupId: null, exitGroupId: null, isRunning: false }); return { row, existingWhere: { userId: row.userId, name: row.name, entryHostId: row.entryHostId, exitHostId: row.exitHostId, listenPort: row.listenPort } };
    case "forward_groups": Object.assign(row, { userId: mapReq(maps, "users", src.userId), entryGroupId: null, activeMemberId: null }); return { row, existingWhere: { userId: row.userId, name: row.name, groupMode: row.groupMode || "failover" } };
    case "forward_group_members": Object.assign(row, { groupId: mapReq(maps, "forward_groups", src.groupId), hostId: mapOpt(maps, "hosts", src.hostId), tunnelId: mapOpt(maps, "tunnels", src.tunnelId), ruleId: null }); return { row, existingWhere: row.hostId ? { groupId: row.groupId, memberType: row.memberType, hostId: row.hostId } : row.tunnelId ? { groupId: row.groupId, memberType: row.memberType, tunnelId: row.tunnelId } : undefined };
    case "forward_rules": Object.assign(row, { hostId: mapReq(maps, "hosts", src.hostId), userId: mapReq(maps, "users", src.userId), tunnelId: mapOpt(maps, "tunnels", src.tunnelId), forwardGroupId: mapOpt(maps, "forward_groups", src.forwardGroupId), forwardGroupRuleId: null, forwardGroupMemberId: mapOpt(maps, "forward_group_members", src.forwardGroupMemberId), isRunning: false, pendingDelete: src.pendingDelete ?? false }); return { row, existingWhere: row.name ? { hostId: row.hostId, userId: row.userId, name: row.name, sourcePort: row.sourcePort, protocol: row.protocol || "both", ...(row.tunnelId ? { tunnelId: row.tunnelId } : {}), ...(row.forwardGroupId ? { forwardGroupId: row.forwardGroupId } : {}), ...(row.forwardGroupMemberId ? { forwardGroupMemberId: row.forwardGroupMemberId } : {}) } : undefined };
    case "operations_traffic_daily": case "operations_source_daily": {
      const hId = (ref: string, v: unknown) => mapId(maps, ref, v) || -Math.abs(Number(v) || 0);
      Object.assign(row, { ruleId: hId("forward_rules", src.ruleId), logicalRuleId: hId("forward_rules", src.logicalRuleId), hostId: hId("hosts", src.hostId), userId: hId("users", src.userId) });
      if (table === "operations_traffic_daily") { const [k, id] = String(src.resourceKey || "").split(":"); row.resourceKey = `${k}:${hId(k === "group" ? "forward_groups" : k === "tunnel" ? "tunnels" : "hosts", id)}`; return { row, existingWhere: { dayStart: row.dayStart, ruleId: row.ruleId, hostId: row.hostId, userId: row.userId, resourceKey: row.resourceKey } }; }
      return { row, existingWhere: { dayStart: row.dayStart, ruleId: row.ruleId, hostId: row.hostId, ip: row.ip } };
    }
    case "agent_traffic_reports": Object.assign(row, { hostId: mapReq(maps, "hosts", src.hostId), producerId: String(src.producerId || row.producerId || "").trim().slice(0, 128) || null, reportId: String(src.reportId || row.reportId || "").trim().slice(0, 128) }); return row.reportId ? { row, existingWhere: { hostId: row.hostId, reportId: row.reportId } } : null;
    case "probe_counter_snapshots": { const ref = src.kind === "rule" ? "forward_rules" : src.kind === "tunnel" ? "tunnels" : src.kind === "forwardGroup" ? "forward_groups" : null; if (!ref) return null; Object.assign(row, { refId: mapReq(maps, ref, src.refId), hostId: mapReq(maps, "hosts", src.hostId) }); return { row, existingWhere: { hostId: row.hostId, kind: row.kind, refId: row.refId, probeKey: row.probeKey, epoch: row.epoch, totalCount: row.totalCount } }; }
    case "operations_ip_geo": case "ip_geo_cache": return { row, existingWhere: row.address ? { address: row.address } : undefined };
    case "system_settings": { const k = String(src.key || ""); return k && !SKIP_SETTINGS.has(k) ? { row: { key: k, value: src.value ?? null, updatedAt: src.updatedAt || nowDate() }, existingWhere: { key: k } } : null; }
    case "config_audit_events": { const ref = AUDIT_TABLES[String(src.resourceType || "").trim()] || null, rawRes = toId(src.resourceId); row.resourceId = ref && rawRes ? (maps[ref]?.get(rawRes) ?? rawRes) : (rawRes ?? 0); for (const [f, t] of [["hostId", "hosts"], ["actorUserId", "users"]] as const) if (src[f] != null) { const r = toId(src[f]); row[f] = r ? (maps[t]?.get(r) ?? r) : null; } return { row }; }
    default: return { row };
  }
}
export async function importMigrationSnapshot(snapshot: MigrationSnapshot, options: { targetPanelUrl?: string; onProgress?: (p: number, s: string) => void; onImportedIds?: (ids: MigrationImportedIds) => void } | ((p: number, s: string) => void) = {}): Promise<MigrationImportResult> {
  return withKeyedTaskLock("panel-migration-import", async () => {
    const onProgress = typeof options === "function" ? options : options.onProgress, targetPanelUrl = typeof options === "function" ? undefined : options.targetPanelUrl, onImportedIds = typeof options === "function" ? undefined : options.onImportedIds;
    await connectDatabase(); await ensureDatabaseSchema();
    try { assertSnap(snapshot); } catch { throw new Error("迁移数据格式无效"); }
    const fpHash = nodeCrypto.createHash("sha256");
    fpHash.update(JSON.stringify({ v: snapshot.version, exportedAt: snapshot.exportedAt || 0, appVersion: snapshot.appVersion || "", dataScope: normalizePanelMigrationScope(snapshot.dataScope), targetPanelUrl: targetPanelUrl ? normUrl(targetPanelUrl) : "" }));
    for (const t of IMPORT_ORDER) { const rows = sortedRows(snapshot, t); fpHash.update(`\0${t}:${rows.length}:`); for (const r of rows) fpHash.update(JSON.stringify(r)); }
    const fingerprint = fpHash.digest("hex");
    if ((await getSetting("lastPanelBackupImportFingerprint").catch(() => null)) === fingerprint) {
      const prevRaw = await getSetting("lastPanelBackupImportResult").catch(() => null);
      if (prevRaw) try { const parsed = JSON.parse(prevRaw) as MigrationImportResult; if (parsed?.success === true) return { ...parsed, alreadyImported: true }; } catch {}
    }
    const existing = await getPanelDataSummary(), mode = existing.hasExistingData ? "incremental" : "restore", dataScope = normalizePanelMigrationScope(snapshot.dataScope), summary = summarizeMigrationSnapshot(snapshot);
    const maps: ImportMaps = Object.fromEntries(MIGRATION_TABLES.map((t) => [t, new Map<number, number>()]));
    const inserted: Record<string, number> = {}, updated: Record<string, number> = {}, reused: Record<string, number> = {}, skipped: Record<string, number> = {}, warnings: string[] = [];
    const totalRows = Math.max(1, IMPORT_ORDER.reduce((s, t) => s + (snapshot.tables?.[t]?.length || 0), 0));
    let processed = 0, lastP = -1, lastAt = 0;
    const reportP = (t: string, force = false) => { const p = Math.min(90, 45 + Math.floor((processed / totalRows) * 45)), now = Date.now(); if (force || p !== lastP || now - lastAt >= 1_000) { lastP = p; lastAt = now; onProgress?.(p, `正在导入 ${t}（${processed}/${totalRows}）`); } };
    const mysqlStep = getDatabaseKind() === "mysql" ? Math.max(1, Number((await queryRaw<any>("SELECT @@auto_increment_increment AS step"))[0]?.step || 1)) : 1;
    onProgress?.(40, mode === "incremental" ? "正在增量合并旧面板数据" : "正在导入旧面板数据");
    const recMap = (t: string, ctr: Record<string, number>, oldId: number, newId: number) => { maps[t].set(oldId, newId); inc(ctr, t); processed++; reportP(t); };
    const recSkip = (t: string, src: Record<string, any>, err?: unknown) => { inc(skipped, t); processed++; reportP(t); if (err !== undefined) console.warn(`[Migration] skipped ${t}#${src.id || "-"}: ${errMsg(err)}`); };
    for (const table of IMPORT_ORDER) {
      const rows = sortedRows(snapshot, table); if (!rows.length) continue; reportP(table, true);
      if (table === "system_settings") {
        for (const src of rows) { try { const p = await prepareRow(table, src, maps), k = String(p?.row.key || ""); if (!p || !k) { inc(skipped, table); continue; } const ex = await findExisting("system_settings", { key: k }); if (ex && mode !== "restore") inc(reused, table); else { await setSetting(k, p.row.value ?? null); inc(ex ? updated : inserted, table); } } catch (e) { inc(skipped, table); console.warn(`[Migration] skipped ${table}#${src.id || "-"}: ${errMsg(e)}`); } finally { processed++; reportP(table); } }
        reportP(table, true); continue;
      }
      const direct = mode === "restore" && table !== "users", prepared: PreparedRow[] = [];
      for (const src of rows) { const oldId = toId(src.id); try { if (!oldId) throw new Error("源数据缺少有效 ID"); const p = await prepareRow(table, src, maps); if (!p) { recSkip(table, src); continue; } prepared.push({ source: src, oldId, existingWhere: p.existingWhere, payload: normPayload(table, direct ? { id: oldId, ...p.row } : p.row) }); } catch (e) { recSkip(table, src, e); } }
      if (direct) { await insertGrouped(prepared, async (cols, batch) => { await withDatabaseTransaction(() => executeRaw(batchSql(table, cols, batch.length), batch.flatMap((i) => cols.map((c) => normRawVal(i.payload[c]))))); for (const r of batch) recMap(table, inserted, r.oldId, r.oldId); }, (r, e) => recSkip(table, r.source, e)); reportP(table, true); continue; }
      const destHas = await hasRows(table); let existingIds = new Map<string, number>(), preloadFailed = false;
      if (destHas && prepared.some((r) => !!r.existingWhere)) try { existingIds = await preloadIds(table, prepared); } catch (e) { preloadFailed = true; console.warn(`[Migration] bulk duplicate lookup failed table=${table}:`, errMsg(e)); }
      const toInsert: PreparedRow[] = [];
      for (const r of prepared) { const exId = destHas && r.existingWhere ? (preloadFailed ? await findExistingId(table, r.existingWhere) : (existingIds.get(lookupDesc(r.existingWhere)?.key || "") || null)) : null; if (exId) recMap(table, reused, r.oldId, exId); else toInsert.push(r); }
      await insertGrouped(toInsert, async (cols, batch) => {
        const sql = batchSql(table, cols, batch.length), params = batch.flatMap((i) => cols.map((c) => normRawVal(i.payload[c])));
        const ids = await withDatabaseTransaction(async () => {
          if (getDatabaseKind() === "mysql") { const first = toId(((await executeRaw(sql, params)) as any)?.insertId); if (!first) throw new Error("批量写入后未返回有效 ID"); return batch.map((_, idx) => first + idx * mysqlStep); }
          const ret = (await queryRaw<{ id: number | string }>(`${sql} RETURNING ${q("id")}`, params)).map((x) => toId(x.id)).filter((id): id is number => !!id);
          if (ret.length !== batch.length) throw new Error("批量写入返回的 ID 数量不一致"); return ret;
        });
        batch.forEach((r, idx) => recMap(table, inserted, r.oldId, ids[idx]));
      }, async (r, e) => { const exId = r.existingWhere ? await findExistingId(table, r.existingWhere) : null; if (exId) recMap(table, reused, r.oldId, exId); else recSkip(table, r.source, e); });
      reportP(table, true);
    }
    const critSkip = Object.entries(skipped).filter(([t, c]) => c > 0 && !BEST_EFFORT.has(t as MigrationTableName));
    if (critSkip.length) warnings.push(`部分关键数据未能导入：${critSkip.map(([t, c]) => `${t} ${c} 条`).join("，")}。其余数据已经导入，请先检查结果，不要重复提交同一备份。`);
    onImportedIds?.({ hosts: Object.fromEntries(maps.hosts || []), tunnels: Object.fromEntries(maps.tunnels || []), forwardRules: Object.fromEntries(maps.forward_rules || []) });
    const post = async (label: string, fn: () => Promise<void>) => { try { await fn(); } catch (e) { const d = errMsg(e); warnings.push(`${label}未完全完成：${d}`); console.warn(`[Migration] ${label} failed:`, d); } };
    onProgress?.(92, "正在修复关联关系");
    await post("关联关系修复", async () => {
      const errs: string[] = [], collect = (st: string, sc: string, rt: string, strict = false) => { const out: Array<{ id: number; value: number }> = []; for (const r of sortedRows(snapshot, st)) { const nid = mapId(maps, st, r.id); if (!nid) continue; try { const v = strict ? mapOpt(maps, rt, r[sc]) : mapId(maps, rt, r[sc]); if (v) out.push({ id: nid, value: v }); } catch (e) { errs.push(`${st}#${r.id}: ${errMsg(e)}`); } } return out; };
      const tasks: Array<[string, string, Array<{ id: number; value: number }>]> = [["tunnels", "entryGroupId", collect("tunnels", "entryGroupId", "forward_groups")], ["tunnels", "exitGroupId", collect("tunnels", "exitGroupId", "forward_groups")], ["forward_groups", "entryGroupId", collect("forward_groups", "entryGroupId", "forward_groups")], ["forward_groups", "activeMemberId", collect("forward_groups", "activeMemberId", "forward_group_members", true)], ["forward_group_members", "ruleId", collect("forward_group_members", "ruleId", "forward_rules", true)], ["forward_rules", "forwardGroupRuleId", collect("forward_rules", "forwardGroupRuleId", "forward_rules", true)]];
      await withDatabaseTransaction(async () => { for (const [t, col, ups] of tasks) for (const ch of inChunks([...new Map(ups.map((u) => [u.id, u.value]))].map(([id, value]) => ({ id, value })), 250)) await executeRaw(`UPDATE ${q(t)} SET ${q(col)} = CASE ${q("id")} ${ch.map(() => "WHEN ? THEN ?").join(" ")} ELSE ${q(col)} END WHERE ${q("id")} IN (${sqlPlaceholders(ch.length)})`, [...ch.flatMap((i) => [i.id, i.value]), ...ch.map((i) => i.id)]); });
      if (errs.length) throw new Error(`${errs.length} 条延迟关联无法恢复；${errs.slice(0, 3).join("；")}`);
    });
    await post("运行状态重置", async () => {
      const now = Math.floor(Date.now() / 1000), upd = async (t: string, ids: number[], patch: Record<string, any>) => { const cols = Object.keys(patch); for (const ch of inChunks(ids, 400)) await executeRaw(`UPDATE ${q(t)} SET ${cols.map((k) => `${q(k)} = ?`).join(", ")} WHERE ${q("id")} IN (${sqlPlaceholders(ch.length)})`, [...cols.map((k) => normRawVal(patch[k])), ...ch]); }, uniq = (t: string) => [...new Set([...(maps[t]?.values() || [])])].filter(Boolean);
      await withDatabaseTransaction(async () => { await upd("hosts", uniq("hosts"), { isOnline: false, lastHeartbeat: null, mimicAvailable: null, mimicVersion: null, mimicStatus: "pending", mimicMessage: null, mimicCheckedAt: null, agentUpgradeRequested: false, agentUpgradeTargetVersion: null, agentUpgradeReleaseVersion: null, agentUpgradeRequestedAt: null, updatedAt: now }); await upd("tunnels", uniq("tunnels"), { isRunning: false, updatedAt: now }); await upd("forward_rules", uniq("forward_rules"), { isRunning: false, updatedAt: now }); });
    });
    await post("数据库序列同步", async () => { if (getDatabaseKind() !== "postgresql") return; for (const t of MIGRATION_TABLES) if (t !== "system_settings") await executeRaw(pgSeqSyncSql(t), [t, t]); });
    onProgress?.(95, "正在恢复系统标记");
    await post("系统标记恢复", async () => { await setSetting("setupDataChoice", "use-existing"); await setSetting("lastPanelImportAt", String(Math.floor(Date.now() / 1000))); await setSetting("lastPanelImportMode", mode); await setSetting("lastPanelMigrationScope", dataScope); if (targetPanelUrl) await setSetting("panelPublicUrl", normUrl(targetPanelUrl)); });
    const [{ invalidateAgentAuthTokenCandidates }, { clearAllHostOccupiedPorts }, { clearLinkAccessScopeCache }, { displayQueries }, { dashboardSummaries, operationsSummaries }] = await Promise.all([import("./repositories/settingsRepository"), import("./agentRuntimeState"), import("./linkAccessView"), import("./displayQueryCache"), import("./backgroundSummaryCache")]);
    invalidateAgentAuthTokenCandidates(); clearAllHostOccupiedPorts(); clearLinkAccessScopeCache(); displayQueries.invalidate(); dashboardSummaries.clear(); operationsSummaries.clear();
    onProgress?.(96, "正在重建流量汇总缓存");
    const hasBuckets = (snapshot.tables.traffic_stat_buckets?.length || 0) > 0, hasCounters = (snapshot.tables.forward_rule_traffic_counters?.length || 0) > 0 || (snapshot.tables.user_traffic_counters?.length || 0) > 0, rebuildComb = mode === "incremental" && dataScope === "full" && (snapshot.tables.traffic_stats?.length || 0) > 0;
    await ensureTrafficStatBucketsBackfilled({ preserveExisting: !rebuildComb && (mode === "incremental" || hasBuckets), force: dataScope === "full" && (snapshot.tables.traffic_stats?.length || 0) > 0 }).catch(() => undefined);
    await ensureUserTrafficCountersBackfilled({ preserveExisting: mode === "incremental" || hasCounters, force: true }).catch(() => undefined);
    onProgress?.(97, "正在优化数据库查询性能");
    await maintainCurrentPostgresqlDatabase({ forceAnalyze: true }).catch(() => undefined); await maintainCurrentMysqlDatabase({ forceAnalyze: true }).catch(() => undefined);
    const sum = (c: Record<string, number>) => Object.values(c).reduce((s, n) => s + Math.max(0, Number(n) || 0), 0);
    const result: MigrationImportResult = { success: true, mode, partial: critSkip.length > 0 || warnings.length > 0, warnings, insertedRows: sum(inserted), updatedRows: sum(updated), reusedRows: sum(reused), skippedRows: sum(skipped), summary, existingData: { hasExistingData: existing.hasExistingData, businessDataCount: existing.businessDataCount, userCount: existing.userCount, hostCount: existing.hostCount, ruleCount: existing.ruleCount, tunnelCount: existing.tunnelCount, forwardGroupCount: existing.forwardGroupCount }, inserted, updated, reused, skipped, hostCount: maps.hosts?.size || summary.hostCount, panelUrl: targetPanelUrl ? normUrl(targetPanelUrl) : undefined, dataScope, transferMode: "structured" };
    if (!result.partial) { await setSetting("lastPanelBackupImportFingerprint", fingerprint).catch(() => undefined); await setSetting("lastPanelBackupImportResult", JSON.stringify(result)).catch(() => undefined); }
    return result;
  });
}
export type DatabaseSwitchStage = "connection" | "permissions" | "schema" | "target-check" | "export" | "transfer" | "optimize" | "switch";
export type DatabaseSwitchFailure = { code: string; message: string; detail: string; suggestion?: string; suggestionCommand?: string };
export interface DatabaseSwitchJob { id: string; status: "pending" | "running" | "success" | "failed"; progress: number; step: string; stage?: DatabaseSwitchStage; stageIndex?: number; stageTotal?: number; detail?: string; message?: string; error?: string; errorCode?: string; errorDetail?: string; suggestion?: string; suggestionCommand?: string; failedStep?: string; currentTable?: string; processedRows?: number; totalRows?: number; processedTables?: number; totalTables?: number; sourceType?: DatabaseKind | null; targetType?: DatabaseKind; restartRequired?: boolean; summary?: MigrationSnapshotSummary; inserted?: Record<string, number>; startedAt: number; stageStartedAt?: number; updatedAt: number; finishedAt?: number; }
type TargetHandle = { kind: "mysql"; pool: Pool } | { kind: "postgresql"; pool: pg.Pool } | { kind: "sqlite"; sqlite: SqliteDatabase };
type TargetSession = { kind: "mysql"; executor: PoolConnection } | { kind: "postgresql"; executor: pg.PoolClient } | { kind: "sqlite"; executor: SqliteDatabase };
const switchJobs = new Map<string, DatabaseSwitchJob>(), SWITCH_STAGES: Record<DatabaseSwitchStage, [string, string]> = { connection: ["检查目标数据库连接", "验证地址、账号、密码和数据库版本"], permissions: ["验证目标数据库权限", "验证建表、写入、修改结构、创建索引和清理权限"], schema: ["初始化目标数据库结构", `创建或校验 ${MIGRATION_TABLES.length} 张数据表及索引`], "target-check": ["检查目标数据库内容", "确认目标数据库没有需要保留的业务数据"], export: ["读取当前面板数据", "正在逐表读取源数据库"], transfer: ["写入目标数据库", "正在按表写入并保留原始数据 ID"], optimize: ["优化 PostgreSQL 查询性能", "同步序列并更新查询统计信息"], switch: ["保存数据库切换配置", "写入新连接配置并准备重启或刷新连接"] };
let activeSwitchJobId: string | null = null, switchRestartScheduled = false;
const setSwitchJob = (job: DatabaseSwitchJob, patch: Partial<DatabaseSwitchJob>) => { Object.assign(job, { ...patch, progress: patch.progress === undefined ? job.progress : Math.max(0, Math.min(100, Math.round(patch.progress))), updatedAt: Date.now() }); setBoundedMapValue(switchJobs, job.id, job, 50); };
const setSwitchStage = (job: DatabaseSwitchJob, stage: DatabaseSwitchStage, patch: Partial<DatabaseSwitchJob> = {}) => { const plan: DatabaseSwitchStage[] = job.targetType === "postgresql" ? ["connection", "permissions", "schema", "target-check", "export", "transfer", "optimize", "switch"] : ["connection", "permissions", "schema", "target-check", "export", "transfer", "switch"], [label, detail] = SWITCH_STAGES[stage]; setSwitchJob(job, { stage, stageIndex: Math.max(1, plan.indexOf(stage) + 1), stageTotal: plan.length, step: label, detail, ...(job.stage !== stage ? { stageStartedAt: Date.now() } : {}), ...patch }); };
function describeSwitchFailure(error: unknown, target: DatabaseConfig): DatabaseSwitchFailure {
  const detail = errMsg(error), code = error && typeof error === "object" ? String((error as any).code || "").trim() : "";
  if (target.type === "postgresql" && (/permission denied for schema/i.test(detail) || /no schema has been selected/i.test(detail))) { const schema = detail.match(/schema\s+([^\s]+)/i)?.[1]?.replace(/["']/g, "") || "public", user = target.postgresql.user.trim() || "justforward"; return { code: "POSTGRESQL_SCHEMA_PERMISSION_DENIED", message: `PostgreSQL 账号 ${user} 没有在 ${schema} Schema 中创建和维护数据表的权限。`, detail, suggestion: "请使用数据库管理员授予该账号 Schema 的 USAGE、CREATE 权限，或将目标数据库及 Schema 的所有者改为该账号，然后重新测试连接。", suggestionCommand: `GRANT USAGE, CREATE ON SCHEMA ${quoteId("postgresql", schema)} TO ${quoteId("postgresql", user)};` }; }
  if (target.type === "postgresql" && (code === "42501" || /permission denied/i.test(detail))) return { code: "POSTGRESQL_WRITE_PERMISSION_DENIED", message: `PostgreSQL 账号 ${target.postgresql.user.trim() || "justforward"} 缺少迁移所需的数据库对象操作权限。`, detail, suggestion: "请将目标数据库及其 Schema 的所有者设为该账号，或授予建表、写入、修改结构、创建索引和删除对象的权限后重新测试。" };
  if (target.type === "mysql" && (["ER_DBACCESS_DENIED_ERROR", "ER_TABLEACCESS_DENIED_ERROR", "ER_SPECIFIC_ACCESS_DENIED_ERROR"].includes(code) || /access denied|command denied/i.test(detail))) return { code: "MYSQL_WRITE_PERMISSION_DENIED", message: `MySQL 账号 ${target.mysql.user.trim() || "justforward"} 缺少迁移所需的建表或写入权限。`, detail, suggestion: "请授予目标数据库的 CREATE、ALTER、INDEX、SELECT、INSERT、UPDATE、DELETE、DROP 权限后重新测试连接。" };
  if (target.type === "sqlite" && (/readonly|read-only|unable to open database file/i.test(detail) || code.startsWith("SQLITE_READONLY"))) return { code: "SQLITE_NOT_WRITABLE", message: "SQLite 数据文件或所在目录不可写。", detail, suggestion: "请检查面板进程对 SQLite 文件及其所在目录的读写权限和剩余磁盘空间。" };
  return { code: code || "DATABASE_SWITCH_FAILED", message: detail, detail };
}
class SwitchValidationError extends Error { constructor(readonly failure: DatabaseSwitchFailure) { super([failure.message, failure.suggestion ? `处理建议：${failure.suggestion}` : "", failure.suggestionCommand ? `授权命令：${failure.suggestionCommand}` : ""].filter(Boolean).join("\n")); this.name = "DatabaseSwitchValidationError"; } }
const envOverrideReason = () => String(ENV.databaseType || "").trim() ? "当前服务通过 DATABASE_TYPE/DB_TYPE 强制指定数据库类型，面板内切换不会在重启后生效，请先移除该环境变量。" : (String(ENV.mysqlUrl || "").trim() || (ENV.mysqlHost && ENV.mysqlUser && ENV.mysqlDatabase)) ? "当前服务通过 MySQL 环境变量指定数据库连接，面板内切换不会在重启后生效，请先移除 MYSQL_URL 或 MYSQL_HOST/MYSQL_USER/MYSQL_DATABASE。" : (String(ENV.postgresUrl || "").trim() || (ENV.postgresHost && ENV.postgresUser && ENV.postgresDatabase)) ? "当前服务通过 PostgreSQL 环境变量指定数据库连接，面板内切换不会在重启后生效，请先移除 POSTGRES_URL 或 POSTGRES_HOST/POSTGRES_USER/POSTGRES_DATABASE。" : null;
export const getDatabaseSwitchJob = (id: string) => switchJobs.get(id) || null;
export function getDatabaseSwitchStatus() { const cur = readDatabaseConfig(); return { current: maskDatabaseConfig(cur), currentType: cur?.type ?? null, activeType: getDatabaseKind(), schemaDialect: getSchemaDialect(), defaultSqlitePath: defaultSqlitePath(), blockedReason: envOverrideReason(), activeJob: activeSwitchJobId ? getDatabaseSwitchJob(activeSwitchJobId) : null }; }
const normSqlitePath = (c: DatabaseConfig & { type: "sqlite" }) => resolveSqliteFilePath(c.sqlite.path);
const insideDir = (fp: string, dir: string) => { const rel = path.relative(dir, fp); return Boolean(rel) && !rel.startsWith("..") && !path.isAbsolute(rel); };
function assertSwitchAllowed(target: DatabaseConfig) {
  const blocked = envOverrideReason(); if (blocked) throw new Error(blocked);
  if (target.type === "sqlite" && isDockerRuntime()) { const resolved = normSqlitePath(target), dataDir = path.resolve(path.dirname(defaultSqlitePath())), cfgDir = path.resolve(path.dirname(getDatabaseConfigPath())); if (resolved === ":memory:" || (!insideDir(resolved, dataDir) && !insideDir(resolved, cfgDir))) throw new SwitchValidationError({ code: "SQLITE_PATH_NOT_PERSISTENT", message: `Docker 部署下 SQLite 数据文件必须位于持久化挂载目录 ${dataDir} 内（对应宿主机 ./data），当前路径在容器重建后会丢失数据。`, detail: resolved, suggestion: `请将 SQLite 数据文件路径改为 ${path.join(dataDir, "justforward.db")} 或该目录下的其他 .db 文件。` }); }
  const cur = readDatabaseConfig();
  if (cur && cur.type === target.type) {
    if (cur.type === "sqlite" && target.type === "sqlite" && normSqlitePath(cur) === normSqlitePath(target)) throw new Error("目标数据库与当前数据库相同，无需执行迁移切换。");
    const l = cur.type === "mysql" ? normNetConfig(cur.mysql, 3306) : cur.type === "postgresql" ? normNetConfig(cur.postgresql, 5432) : null, r = target.type === "mysql" ? normNetConfig(target.mysql, 3306) : target.type === "postgresql" ? normNetConfig(target.postgresql, 5432) : null;
    if (l && r && l.host.toLowerCase() === r.host.toLowerCase() && l.port === r.port && l.database === r.database) throw new Error("目标数据库与当前数据库相同，无需执行迁移切换。");
  }
}
async function openTarget(cfg: DatabaseConfig): Promise<TargetHandle> {
  if (cfg.type === "mysql") { const pool = guardDatabasePool((await loadMysqlDriver()).createPool(mysqlPoolOptions(normNetConfig(cfg.mysql, 3306))), "mysql", getDatabasePoolSettings); try { await pool.query("SELECT 1"); } catch (e) { await pool.end().catch(() => undefined); throw e; } return { kind: "mysql", pool }; }
  if (cfg.type === "postgresql") { const pool = guardDatabasePool(new (await loadPostgresqlDriver()).Pool(pgPoolOptions(normNetConfig(cfg.postgresql, 5432))), "postgresql", getDatabasePoolSettings); pool.on("error", () => {}); try { await pool.query("SELECT 1"); } catch (e) { await pool.end().catch(() => undefined); throw e; } return { kind: "postgresql", pool }; }
  const sp = normSqlitePath(cfg), Database = await loadSqliteDriver(); fs.mkdirSync(path.dirname(sp), { recursive: true });
  const sqlite = new Database(sp); sqlite.pragma("journal_mode = WAL"); sqlite.pragma("foreign_keys = ON"); sqlite.prepare("SELECT 1").get(); return { kind: "sqlite", sqlite };
}
const closeTarget = async (h: TargetHandle | null) => { if (!h) return; if (h.kind === "sqlite") try { h.sqlite.close(); } catch {} else await h.pool.end().catch(() => undefined); };
async function tRun<T = any>(s: TargetSession, mode: "query" | "exec", sql: string, params: any[] = []): Promise<T> {
  const n = params.map((v) => normRawVal(v, s.kind));
  if (s.kind === "mysql") return (mode === "query" ? (await s.executor.query(sql, n))[0] : (await s.executor.execute(sql, n))[0]) as T;
  if (s.kind === "postgresql") { const r = await s.executor.query(pgSql(sql, n)); return (mode === "query" ? r.rows : r) as T; }
  return (mode === "query" ? s.executor.prepare(sql).all(...n) : s.executor.prepare(sql).run(...n)) as T;
}
async function withTargetSession<T>(h: TargetHandle, tx: boolean, fn: (s: TargetSession) => Promise<T>): Promise<T> {
  if (h.kind === "sqlite") { if (!tx) return fn({ kind: "sqlite", executor: h.sqlite }); try { h.sqlite.exec("BEGIN IMMEDIATE"); const r = await fn({ kind: "sqlite", executor: h.sqlite }); h.sqlite.exec("COMMIT"); return r; } catch (e) { try { h.sqlite.exec("ROLLBACK"); } catch {} throw e; } }
  if (h.kind === "mysql") { const c = await h.pool.getConnection(); let rb: unknown = null; try { if (tx) await c.beginTransaction(); const r = await fn({ kind: "mysql", executor: c }); if (tx) await c.commit(); return r; } catch (e) { if (tx) await c.rollback().catch((re) => { rb = re; }); throw e; } finally { if (rb) try { c.destroy(); } catch {} else c.release(); } }
  const c = await h.pool.connect(); let rb: unknown = null; try { if (tx) await c.query("BEGIN"); const r = await fn({ kind: "postgresql", executor: c }); if (tx) await c.query("COMMIT"); return r; } catch (e) { if (tx) await c.query("ROLLBACK").catch((re) => { rb = re; }); throw e; } finally { if (rb) c.release(rb instanceof Error ? rb : new Error(String(rb))); else c.release(); }
}
async function verifyWriteAccess(handle: TargetHandle) {
  const suf = nodeCrypto.randomBytes(6).toString("hex"), tbl = `_justforward_switch_probe_${suf}`, idx = `_justforward_switch_probe_idx_${suf}`;
  await withTargetSession(handle, false, async (s) => {
    const qi = (id: string) => quoteId(s.kind, id), tn = qi(tbl); let created = false, opErr: unknown;
    try { await tRun(s, "exec", `CREATE TABLE ${tn} (${qi("id")} INTEGER PRIMARY KEY, ${qi("value")} ${s.kind === "mysql" ? "VARCHAR(191)" : "TEXT"} NOT NULL)`); created = true; await tRun(s, "exec", `INSERT INTO ${tn} (${qi("id")}, ${qi("value")}) VALUES (?, ?)`, [1, "justforward-write-check"]); await tRun(s, "exec", `UPDATE ${tn} SET ${qi("value")} = ? WHERE ${qi("id")} = ?`, ["justforward-update-check", 1]); await tRun(s, "exec", `ALTER TABLE ${tn} ADD COLUMN ${qi("checked")} INTEGER DEFAULT 0`); await tRun(s, "exec", `CREATE INDEX ${qi(idx)} ON ${tn} (${qi("value")})`); await tRun(s, "exec", `DELETE FROM ${tn} WHERE ${qi("id")} = ?`, [1]); } catch (e) { opErr = e; }
    if (created) try { await tRun(s, "exec", `DROP TABLE ${tn}`); } catch (e) { opErr ||= e; }
    if (opErr) throw opErr;
  });
  return ["连接", "建表", "写入", "修改表结构", "创建索引", "清理"];
}
export async function testDatabaseSwitchTarget(target: DatabaseConfig) {
  assertSwitchAllowed(target); let handle: TargetHandle | null = null;
  try { await testDatabaseConnection(target); handle = await openTarget(target); return { success: true, message: "目标数据库连接及迁移写入权限验证通过", checks: await verifyWriteAccess(handle) }; }
  catch (err) { throw new SwitchValidationError(describeSwitchFailure(err, target)); } finally { await closeTarget(handle); }
}
function normColVal(v: any, k: DatabaseKind, col: ColumnDef) {
  if (v == null) return v; if (v instanceof Date) return Math.floor(v.getTime() / 1000);
  if (col.type === "bool") { const b = rowBool(v); return k === "postgresql" ? b : b ? 1 : 0; }
  if (col.type === "id" || col.type === "int" || col.type === "epoch") { if (v === "") return null; if (col.type === "epoch" && typeof v === "string") { const p = Date.parse(v); if (Number.isFinite(p)) return Math.floor(p / 1000); } const n = Number(v); return Number.isFinite(n) ? n : v; }
  return col.type === "bigint" && typeof v === "bigint" ? v.toString() : v;
}
async function insertTargetRows(s: TargetSession, table: string, rows: Record<string, any>[], onChunk?: (n: number) => void): Promise<number> {
  const def = tableDefMap.get(table); if (!def || !rows.length) return 0;
  let total = 0; const groups = new Map<string, { cols: ColumnDef[]; rows: Record<string, any>[] }>();
  for (const row of rows) { if (table === "system_settings" && !String(row.key || "")) continue; const cols = def.columns.filter((c) => row[c.name] !== undefined); if (!cols.length) continue; const sig = cols.map((c) => c.name).join("\u0000"), e = groups.get(sig); if (e) e.rows.push(row); else groups.set(sig, { cols, rows: [row] }); }
  const limit = paramLimitFor(s.kind);
  for (const { cols, rows: gRows } of groups.values()) {
    const colNames = cols.map((c) => c.name), bs = Math.max(1, Math.min(500, Math.floor(limit / Math.max(1, cols.length))));
    for (const batch of inChunks(gRows, bs)) { if (table === "system_settings") for (const r of batch) await tRun(s, "exec", `DELETE FROM ${quoteId(s.kind, table)} WHERE ${quoteId(s.kind, "key")} = ?`, [String(r.key)]); await tRun(s, "exec", batchSql(table, colNames, batch.length, s.kind), batch.flatMap((r) => cols.map((c) => normColVal(r[c.name], s.kind, c)))); total += batch.length; onChunk?.(batch.length); }
  }
  return total;
}
export function startDatabaseSwitch(target: DatabaseConfig) {
  const active = activeSwitchJobId ? getDatabaseSwitchJob(activeSwitchJobId) : null;
  if (active?.status === "pending" || active?.status === "running") throw new Error("已有数据库切换任务正在执行，请等待完成后再操作。");
  assertSwitchAllowed(target);
  const startedAt = Date.now(), job: DatabaseSwitchJob = { id: nodeCrypto.randomUUID(), status: "pending", progress: 0, step: "等待数据库切换开始", sourceType: readDatabaseConfig()?.type ?? null, targetType: target.type, startedAt, updatedAt: startedAt };
  setBoundedMapValue(switchJobs, job.id, job, 50); activeSwitchJobId = job.id;
  void withDatabaseMaintenanceBudget(async () => {
    let handle: TargetHandle | null = null;
    try {
      setSwitchStage(job, "connection", { status: "running", progress: 5 }); await testDatabaseConnection(target);
      setSwitchStage(job, "connection", { progress: 10, detail: "连接和数据库版本检查通过，正在建立迁移会话" }); handle = await openTarget(target);
      setSwitchStage(job, "permissions", { progress: 15 }); await verifyWriteAccess(handle);
      setSwitchStage(job, "schema", { progress: 25 }); await ensureDatabaseSchema(handle.kind === "sqlite" ? handle.sqlite : handle.pool);
      let writeFence = false;
      const result = await withTargetSession(handle, true, async (s) => {
        setSwitchStage(job, "target-check", { progress: 32 });
        const tCount = async (t: string) => Number((await tRun<any[]>(s, "query", `SELECT COUNT(*) as ${quoteId(s.kind, "count")} FROM ${quoteId(s.kind, t)}`))[0]?.count || 0), blocking: string[] = [];
        for (const t of MIGRATION_TABLES) { const c = await tCount(t); if (t !== "system_settings" && c > 0) blocking.push(`${t}(${c})`); }
        if (blocking.length === 1 && blocking[0] === "users(1)") { const uRows = await tRun<any[]>(s, "query", `SELECT ${quoteId(s.kind, "username")}, ${quoteId(s.kind, "role")}, ${quoteId(s.kind, "mustChangePassword")} FROM ${quoteId(s.kind, "users")} LIMIT 2`); if (uRows.length === 1 && String(uRows[0].username ?? "") === "JustForward" && String(uRows[0].role ?? "") === "admin" && rowBool(uRows[0].mustChangePassword) && (await tCount("auth_sessions").catch(() => 0)) === 0) { await tRun(s, "exec", `DELETE FROM ${quoteId(s.kind, "users")}`); blocking.length = 0; } }
        if (blocking.length) throw new Error(`目标数据库不是空库，请先使用新的空数据库。已发现数据表：${blocking.slice(0, 6).join("、")}${blocking.length > 6 ? " 等" : ""}`);
        await tRun(s, "exec", `DELETE FROM ${quoteId(s.kind, "system_settings")}`); setDatabaseWriteFrozen(true); writeFence = true;
        setSwitchStage(job, "export", { progress: 34, currentTable: undefined, processedRows: 0, totalRows: undefined, processedTables: 0, totalTables: MIGRATION_TABLES.length });
        const snap = await exportMigrationSnapshot(undefined, { consistent: true, onProgress: ({ table, tableIndex, tableTotal, status, rowCount }) => setSwitchStage(job, "export", { progress: 34 + Math.floor((tableIndex / Math.max(1, tableTotal)) * 10), currentTable: table, processedTables: status === "complete" ? tableIndex : tableIndex - 1, totalTables: tableTotal, detail: status === "complete" ? `已读取源表 ${table}（${tableIndex}/${tableTotal}，${rowCount || 0} 行）` : `正在读取源表 ${table}（${tableIndex}/${tableTotal}）` }) });
        const summary = summarizeMigrationSnapshot(snap), srcKind = getDatabaseKind() || "sqlite", sessions = await queryRaw<Record<string, any>>(`SELECT * FROM ${quoteId(srcKind, "auth_sessions")} WHERE ${quoteId(srcKind, "revokedAt")} IS NULL`).catch(() => []);
        const inserted: Record<string, number> = {}, totalRows = MIGRATION_TABLES.reduce((sum, t) => sum + (snap.tables?.[t]?.length || 0), 0), popTables = MIGRATION_TABLES.filter((t) => (snap.tables?.[t]?.length || 0) > 0);
        let processed = 0, doneTables = 0;
        setSwitchStage(job, "transfer", { progress: 45, detail: `准备写入 ${totalRows} 行数据，涉及 ${popTables.length} 张表`, currentTable: undefined, processedRows: 0, totalRows, processedTables: 0, totalTables: popTables.length });
        for (const t of MIGRATION_TABLES) {
          const rows = snap.tables?.[t] || []; if (!rows.length) continue; let tableDone = 0;
          const count = await insertTargetRows(s, t, rows, (n) => { tableDone += n; processed += n; setSwitchStage(job, "transfer", { progress: 45 + Math.floor((processed / Math.max(1, totalRows)) * 46), detail: `正在写入 ${t}（本表 ${tableDone}/${rows.length}，总计 ${processed}/${totalRows} 行）`, currentTable: t, processedRows: processed, totalRows, processedTables: doneTables, totalTables: popTables.length }); });
          if (count > 0) inserted[t] = count; if (snap.tables) snap.tables[t] = []; doneTables++; setSwitchStage(job, "transfer", { processedTables: doneTables, detail: `已完成 ${t}（${doneTables}/${popTables.length} 张表，总计 ${processed}/${totalRows} 行）` });
        }
        setSwitchStage(job, "transfer", { progress: 92, detail: "数据写入完成，正在同步数据库切换标记和序列", currentTable: "system_settings", processedRows: processed, totalRows, processedTables: doneTables, totalTables: popTables.length });
        await tRun(s, "exec", `DELETE FROM ${quoteId(s.kind, "auth_sessions")}`); await insertTargetRows(s, "auth_sessions", sessions);
        const now = Math.floor(Date.now() / 1000);
        const settings: Record<string, string> = { databaseConfigured: "true", databaseType: target.type, mysqlConfigured: target.type === "mysql" ? "true" : "false", mysqlHost: target.type === "mysql" ? target.mysql.host.trim() : "", mysqlDatabase: target.type === "mysql" ? target.mysql.database.trim() : "", postgresqlConfigured: target.type === "postgresql" ? "true" : "false", postgresqlHost: target.type === "postgresql" ? target.postgresql.host.trim() : "", postgresqlDatabase: target.type === "postgresql" ? target.postgresql.database.trim() : "", sqlitePath: target.type === "sqlite" ? normSqlitePath(target) : "", setupDataChoice: "use-existing", databaseSwitchLastAt: String(now) };
        await insertTargetRows(s, "system_settings", Object.entries(settings).map(([key, value]) => ({ key, value, updatedAt: now })));
        if (s.kind === "postgresql") for (const t of [...MIGRATION_TABLES, "auth_sessions"]) if (tableDefMap.get(t)?.columns.some((c) => c.type === "id")) await tRun(s, "exec", pgSeqSyncSql(t), [t, t]);
        return { summary, inserted };
      }).finally(() => { if (writeFence) setDatabaseWriteFrozen(false); });
      if (handle.kind === "postgresql") { setSwitchStage(job, "optimize", { progress: 95 }); await maintainPostgresqlDatabase(handle.pool, { forceAnalyze: true }).catch(() => undefined); }
      else if (handle.kind === "sqlite") try { handle.sqlite.pragma("wal_checkpoint(TRUNCATE)"); } catch {}
      await closeTarget(handle); handle = null;
      setSwitchStage(job, "switch", { progress: 97 });
      const restartRequired = getSchemaDialect() !== target.type, prevConfig = readDatabaseConfig(); writeDatabaseConfig(target);
      if (restartRequired) { if (!switchRestartScheduled) { switchRestartScheduled = true; setTimeout(() => { console.info("[DatabaseSwitch] requesting graceful shutdown"); setTimeout(() => process.exit(0), 5000).unref?.(); try { process.kill(process.pid, "SIGTERM"); } catch { process.exit(0); } }, 1500).unref?.(); } }
      else try { await reconnectDatabase(); await ensureDatabaseSchema(); } catch (switchErr) { if (prevConfig) try { writeDatabaseConfig(prevConfig); await reconnectDatabase(); } catch {} throw switchErr; }
      setSwitchJob(job, { status: "success", progress: 100, step: restartRequired ? "迁移完成，正在重启面板" : "迁移完成，已切换数据库", detail: restartRequired ? "目标数据库已就绪，面板进程正在重启" : "目标数据库已就绪并已启用新连接", message: restartRequired ? "目标数据库已迁移完成，面板将自动重启以加载新的数据库类型。" : "目标数据库已迁移完成，面板已切换到新的数据库连接。", restartRequired, summary: result.summary, inserted: result.inserted, finishedAt: Date.now() });
    } catch (err) {
      const failedStep = job.step, f = err instanceof SwitchValidationError ? err.failure : describeSwitchFailure(err, target);
      console.warn(`[DatabaseSwitch] failed stage=${job.stage || "unknown"} code=${f.code}: ${f.detail}`);
      setSwitchJob(job, { status: "failed", progress: Math.max(job.progress, 1), step: `${failedStep}失败`, detail: f.message, error: f.message, errorCode: f.code, errorDetail: f.detail, suggestion: f.suggestion, suggestionCommand: f.suggestionCommand, failedStep, finishedAt: Date.now() });
    } finally { await closeTarget(handle); const latest = activeSwitchJobId ? getDatabaseSwitchJob(activeSwitchJobId) : null; if (latest && latest.id === job.id && latest.status !== "pending" && latest.status !== "running") activeSwitchJobId = null; }
  });
  return job;
}
