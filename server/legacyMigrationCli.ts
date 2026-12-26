import fs from "node:fs";
import { loadMysqlDriver, loadPostgresqlDriver, loadSqliteDriver, MYSQL_COMPATIBILITY_FLAGS, pgSql, quoteId, readDatabaseConfig, type DatabaseConfig, type DatabaseKind } from "./dbRuntime";

export const LEGACY_COMPAT_MIGRATION_ID = "legacy-compat-v1";
export type LegacyMigrationDatabaseKind = DatabaseKind;
export interface LegacyMigrationDatabase { kind: DatabaseKind; query<T extends Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>; execute(sql: string, params?: unknown[]): Promise<number>; transaction<T>(work: () => Promise<T>): Promise<T>; }
export const LEGACY_SESSION_FIELDS = ["browserSessionToken", "mobileSessionToken", "telegramSessionToken"] as const;
type LegacySessionField = (typeof LEGACY_SESSION_FIELDS)[number];
export type ForwardProtocolsMigration = { state: "missing" | "unchanged" | "pending" | "invalid"; hasLegacyKey: boolean; hasCurrentKey: boolean; migratedValue: string | null; error: string | null };
export type LegacyMigrationReport = { migrationId: string; databaseKind: DatabaseKind; markerPresent: boolean; markerValue: string | null; legacyTunnelModes: number; forwardProtocols: ForwardProtocolsMigration; legacySessionValues: number; legacySessionUsers: number; currentSessionValues: number; pendingChanges: number; warnings: string[] };
export type LegacyMigrationApplyResult = { before: LegacyMigrationReport; after: LegacyMigrationReport; applied: { tunnelModes: number; forwardProtocols: number; sessionValues: number } };
const countVal = (v: unknown) => { const n = Number(v ?? 0); return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0; };
export function isCurrentSessionLeaseValue(value: unknown) {
  const t = String(value ?? "").trim(); if (!t) return false;
  try { const p = JSON.parse(t) as any; return !!String(p?.sid ?? "").trim() && Number.isFinite(Number(p?.activeAt)) && Number(p?.activeAt) > 0; } catch { return false; }
}
export function migrateLegacyForwardProtocolsValue(rawValue: string | null | undefined): ForwardProtocolsMigration {
  const raw = String(rawValue ?? "").trim(), base = { hasLegacyKey: false, hasCurrentKey: false, migratedValue: null, error: null };
  if (!raw) return { ...base, state: "missing" };
  let parsed: unknown; try { parsed = JSON.parse(raw); } catch { return { ...base, state: "invalid", error: "forwardProtocols is not valid JSON" }; }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return { ...base, state: "invalid", error: "forwardProtocols must be a JSON object" };
  const s = parsed as Record<string, unknown>, hasLegacyKey = Object.prototype.hasOwnProperty.call(s, "nginx_tls"), hasCurrentKey = Object.prototype.hasOwnProperty.call(s, "nginx_stream");
  if (!hasLegacyKey) return { state: "unchanged", hasLegacyKey, hasCurrentKey, migratedValue: raw, error: null };
  const migrated = { ...s }; if (!hasCurrentKey) migrated.nginx_stream = migrated.nginx_tls; delete migrated.nginx_tls;
  return { state: "pending", hasLegacyKey, hasCurrentKey, migratedValue: JSON.stringify(migrated), error: null };
}
async function inspectDetail(db: LegacyMigrationDatabase) {
  const q = (id: string) => quoteId(db.kind, id), readSetting = (key: string) => db.query<{ value: unknown }>(`SELECT ${q("value")} AS value FROM ${q("system_settings")} WHERE ${q("key")} = ?`, [key]);
  const legacyTunnelModes = countVal((await db.query<{ count: unknown }>(`SELECT COUNT(*) AS count FROM ${q("tunnels")} WHERE LOWER(TRIM(${q("mode")})) = ?`, ["nginx_tls"]))[0]?.count);
  const settingRows = await readSetting("forwardProtocols"), forwardProtocolsSettingExists = settingRows.length > 0;
  const forwardProtocols = migrateLegacyForwardProtocolsValue(forwardProtocolsSettingExists ? String(settingRows[0]?.value ?? "") : null);
  const markerRows = await readSetting(LEGACY_COMPAT_MIGRATION_ID), markerExists = markerRows.length > 0;
  const sessionRows = await db.query<Record<LegacySessionField, unknown> & { id: unknown }>(`SELECT ${[q("id"), ...LEGACY_SESSION_FIELDS.map(q)].join(", ")} FROM ${q("users")} WHERE ${LEGACY_SESSION_FIELDS.map((f) => `COALESCE(${q(f)}, '') <> ''`).join(" OR ")}`);
  const pendingSessionUpdates: Array<{ id: unknown; field: LegacySessionField; value: string }> = [], legacyUsers = new Set<unknown>();
  let currentSessionValues = 0;
  for (const row of sessionRows) for (const field of LEGACY_SESSION_FIELDS) {
    const raw = String(row[field] ?? ""); if (!raw.trim()) continue;
    if (isCurrentSessionLeaseValue(raw.trim())) currentSessionValues++; else { pendingSessionUpdates.push({ id: row.id, field, value: raw }); legacyUsers.add(row.id); }
  }
  const warnings = forwardProtocols.state === "invalid" && forwardProtocols.error ? [`${forwardProtocols.error}; repair or remove this setting before applying the migration`] : [];
  return { markerExists, forwardProtocolsSettingExists, pendingSessionUpdates, report: { migrationId: LEGACY_COMPAT_MIGRATION_ID, databaseKind: db.kind, markerPresent: markerExists, markerValue: markerExists ? String(markerRows[0]?.value ?? "") : null, legacyTunnelModes, forwardProtocols, legacySessionValues: pendingSessionUpdates.length, legacySessionUsers: legacyUsers.size, currentSessionValues, pendingChanges: legacyTunnelModes + (forwardProtocols.state === "pending" ? 1 : 0) + pendingSessionUpdates.length, warnings } as LegacyMigrationReport };
}
export const inspectLegacyCompatibility = async (db: LegacyMigrationDatabase) => (await inspectDetail(db)).report;
export async function applyLegacyCompatibilityMigration(db: LegacyMigrationDatabase, completedAt = new Date()): Promise<LegacyMigrationApplyResult> {
  const q = (id: string) => quoteId(db.kind, id), nowEpoch = Math.floor(completedAt.getTime() / 1000);
  const res = await db.transaction(async () => {
    const d = await inspectDetail(db); if (d.report.forwardProtocols.state === "invalid") throw new Error(d.report.forwardProtocols.error || "forwardProtocols cannot be migrated");
    const tunnelModes = d.report.legacyTunnelModes > 0 ? await db.execute(`UPDATE ${q("tunnels")} SET ${q("mode")} = ?, ${q("updatedAt")} = ? WHERE LOWER(TRIM(${q("mode")})) = ?`, ["nginx_stream", nowEpoch, "nginx_tls"]) : 0;
    const forwardProtocols = d.report.forwardProtocols.state === "pending" && d.forwardProtocolsSettingExists ? await db.execute(`UPDATE ${q("system_settings")} SET ${q("value")} = ?, ${q("updatedAt")} = ? WHERE ${q("key")} = ?`, [d.report.forwardProtocols.migratedValue, nowEpoch, "forwardProtocols"]) : 0;
    let sessionValues = 0;
    for (const u of d.pendingSessionUpdates) sessionValues += await db.execute(`UPDATE ${q("users")} SET ${q(u.field)} = NULL WHERE ${q("id")} = ? AND ${q(u.field)} = ?`, [u.id, u.value]);
    const applied = { tunnelModes, forwardProtocols, sessionValues }, markerVal = JSON.stringify({ migrationId: LEGACY_COMPAT_MIGRATION_ID, completedAt: completedAt.toISOString(), databaseKind: db.kind, applied });
    if (d.markerExists) await db.execute(`UPDATE ${q("system_settings")} SET ${q("value")} = ?, ${q("updatedAt")} = ? WHERE ${q("key")} = ?`, [markerVal, nowEpoch, LEGACY_COMPAT_MIGRATION_ID]);
    else await db.execute(`INSERT INTO ${q("system_settings")} (${q("key")}, ${q("value")}, ${q("updatedAt")}) VALUES (?, ?, ?)`, [LEGACY_COMPAT_MIGRATION_ID, markerVal, nowEpoch]);
    return { before: d.report, applied };
  });
  return { ...res, after: await inspectLegacyCompatibility(db) };
}
const USAGE = `JustForward legacy compatibility migration\n\nUsage:\n  node dist/migrate-legacy.js [--json]\n  node dist/migrate-legacy.js --apply [--json]\n\nOptions:\n  --apply            Apply the migration (read-only without this flag).\n  --config PATH      Override DATABASE_CONFIG_PATH.\n  --sqlite PATH      Override SQLITE_PATH and use SQLite.\n  --json             Print the report as JSON.\n  --help             Show this help.`;
function parseArgs(argv: string[]) {
  const o = { apply: false, json: false, help: false, configPath: null as string | null, sqlitePath: null as string | null };
  const take = (i: number, opt: string) => { const v = argv[i + 1]; if (!v || v.startsWith("--")) throw new Error(`${opt} requires a value`); return v; };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--apply") o.apply = true; else if (a === "--json") o.json = true; else if (a === "--help" || a === "-h") o.help = true;
    else if (a === "--config") o.configPath = take(i++, a); else if (a.startsWith("--config=")) o.configPath = a.slice(9);
    else if (a === "--sqlite") o.sqlitePath = take(i++, a); else if (a.startsWith("--sqlite=")) o.sqlitePath = a.slice(9);
    else throw new Error(`Unknown option: ${a}`);
  }
  return o;
}
async function runTx<T>(b: () => unknown, c: () => unknown, r: () => unknown, w: () => Promise<T>) { await b(); try { const x = await w(); await c(); return x; } catch (e) { await r(); throw e; } }
async function openDatabase(config: DatabaseConfig): Promise<{ db: LegacyMigrationDatabase; close: () => Promise<void> }> {
  if (config.type === "sqlite") {
    if (!fs.existsSync(config.sqlite.path)) throw new Error(`SQLite database does not exist: ${config.sqlite.path}`);
    const sqlite = new (await loadSqliteDriver())(config.sqlite.path); sqlite.pragma("busy_timeout = 10000"); sqlite.pragma("foreign_keys = ON");
    return { db: { kind: "sqlite", async query<T extends Record<string, unknown>>(s: string, p: unknown[] = []) { return sqlite.prepare(s).all(...p) as T[]; }, async execute(s: string, p: unknown[] = []) { return sqlite.prepare(s).run(...p).changes; }, transaction: (w) => runTx(() => sqlite.exec("BEGIN IMMEDIATE"), () => sqlite.exec("COMMIT"), () => sqlite.exec("ROLLBACK"), w) }, close: async () => { sqlite.close(); } };
  }
  if (config.type === "mysql") {
    const conn = await (await loadMysqlDriver()).createConnection({ ...config.mysql, ssl: config.mysql.ssl ? {} : undefined, connectTimeout: 10_000, supportBigNumbers: true, bigNumberStrings: true, flags: MYSQL_COMPATIBILITY_FLAGS });
    return { db: { kind: "mysql", async query<T extends Record<string, unknown>>(s: string, p: unknown[] = []) { return (await conn.query(s, p as any[]))[0] as T[]; }, async execute(s: string, p: unknown[] = []) { return Number(((await conn.execute(s, p as any[])) as any)[0]?.affectedRows || 0); }, transaction: (w) => runTx(() => conn.beginTransaction(), () => conn.commit(), () => conn.rollback(), w) }, close: async () => conn.end() };
  }
  const client = new (await loadPostgresqlDriver()).Client({ ...config.postgresql, connectionTimeoutMillis: 10_000, ssl: config.postgresql.ssl ? true : undefined }); await client.connect();
  return { db: { kind: "postgresql", async query<T extends Record<string, unknown>>(s: string, p: unknown[] = []) { return (await client.query(pgSql(s, p as any[]))).rows as T[]; }, async execute(s: string, p: unknown[] = []) { return Number((await client.query(pgSql(s, p as any[]))).rowCount || 0); }, transaction: (w) => runTx(() => client.query("BEGIN"), () => client.query("COMMIT"), () => client.query("ROLLBACK"), w) }, close: async () => client.end() };
}
function printReport(r: LegacyMigrationReport) {
  const fp = r.forwardProtocols.state !== "pending" ? r.forwardProtocols.state : r.forwardProtocols.hasCurrentKey ? "pending (nginx_stream kept, nginx_tls removed)" : "pending (nginx_tls renamed to nginx_stream)";
  console.log([`Migration: ${r.migrationId}`, `Database: ${r.databaseKind}`, `Completion marker: ${r.markerPresent ? "present" : "absent"}`, `Legacy tunnel modes: ${r.legacyTunnelModes}`, `Forward protocol settings: ${fp}`, `Legacy session values: ${r.legacySessionValues} across ${r.legacySessionUsers} users`, `Current session values preserved: ${r.currentSessionValues}`, `Pending changes: ${r.pendingChanges}`].join("\n"));
  for (const w of r.warnings) console.warn(`Warning: ${w}`);
}
export async function runLegacyMigrationCli(argv = process.argv.slice(2)) {
  const o = parseArgs(argv); if (o.help) { console.log(USAGE); return; }
  const cfg = readDatabaseConfig({ configPath: o.configPath, sqlitePath: o.sqlitePath }); if (!cfg) throw new Error("Database is not configured"); const conn = await openDatabase(cfg);
  try {
    if (!o.apply) {
      const report = await inspectLegacyCompatibility(conn.db);
      if (o.json) console.log(JSON.stringify({ mode: "check", report }, null, 2)); else { printReport(report); console.log("Check only: no data was changed. Re-run with --apply after stopping the panel and creating a backup."); }
      return;
    }
    const result = await applyLegacyCompatibilityMigration(conn.db);
    if (o.json) console.log(JSON.stringify({ mode: "apply", result }, null, 2)); else { printReport(result.before); console.log(`Applied: tunnel modes=${result.applied.tunnelModes}, forward settings=${result.applied.forwardProtocols}, session values=${result.applied.sessionValues}\nRemaining legacy changes: ${result.after.pendingChanges}\nMigration complete.`); }
  } finally { await conn.close(); }
}
if (Boolean(process.argv[1]) && /(?:^|[\\/])(?:migrate-legacy\.m?js|legacyMigrationCli\.ts)$/.test(process.argv[1])) runLegacyMigrationCli().catch((e) => { console.error(`Migration failed: ${e instanceof Error ? e.message : String(e)}`); process.exitCode = 1; });
