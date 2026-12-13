export const LEGACY_COMPAT_MIGRATION_ID = "legacy-compat-v1";
export type LegacyMigrationDatabaseKind = "sqlite" | "mysql" | "postgresql";
export interface LegacyMigrationDatabase {
  kind: LegacyMigrationDatabaseKind;
  query<T extends Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>;
  execute(sql: string, params?: unknown[]): Promise<number>;
  transaction<T>(work: () => Promise<T>): Promise<T>;
}

export const LEGACY_SESSION_FIELDS = ["browserSessionToken", "mobileSessionToken", "telegramSessionToken"] as const;
type LegacySessionField = (typeof LEGACY_SESSION_FIELDS)[number];
export type ForwardProtocolsMigration = { state: "missing" | "unchanged" | "pending" | "invalid"; hasLegacyKey: boolean; hasCurrentKey: boolean; migratedValue: string | null; error: string | null };
export type LegacyMigrationReport = {
  migrationId: string; databaseKind: LegacyMigrationDatabaseKind; markerPresent: boolean; markerValue: string | null;
  legacyTunnelModes: number; forwardProtocols: ForwardProtocolsMigration; legacySessionValues: number; legacySessionUsers: number;
  currentSessionValues: number; pendingChanges: number; warnings: string[];
};
export type LegacyMigrationApplyResult = { before: LegacyMigrationReport; after: LegacyMigrationReport; applied: { tunnelModes: number; forwardProtocols: number; sessionValues: number } };

const quoteId = (k: LegacyMigrationDatabaseKind, id: string) => (k === "mysql" ? `\`${id.replaceAll("`", "``")}\`` : `"${id.replace(/"/g, '""')}"`);
const countVal = (v: unknown) => { const n = Number(v ?? 0); return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0; };

export function isCurrentSessionLeaseValue(value: unknown) {
  const text = String(value ?? "").trim();
  if (!text) return false;
  try { const p = JSON.parse(text) as Record<string, unknown>; return !!String(p?.sid ?? "").trim() && Number.isFinite(Number(p?.activeAt)) && Number(p?.activeAt) > 0; }
  catch { return false; }
}

export function migrateLegacyForwardProtocolsValue(rawValue: string | null | undefined): ForwardProtocolsMigration {
  const raw = String(rawValue ?? "").trim(), base = { hasLegacyKey: false, hasCurrentKey: false, migratedValue: null, error: null };
  if (!raw) return { ...base, state: "missing" };
  let parsed: unknown;
  try { parsed = JSON.parse(raw); } catch { return { ...base, state: "invalid", error: "forwardProtocols is not valid JSON" }; }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return { ...base, state: "invalid", error: "forwardProtocols must be a JSON object" };
  const s = parsed as Record<string, unknown>, hasLegacyKey = Object.prototype.hasOwnProperty.call(s, "nginx_tls"), hasCurrentKey = Object.prototype.hasOwnProperty.call(s, "nginx_stream");
  if (!hasLegacyKey) return { state: "unchanged", hasLegacyKey, hasCurrentKey, migratedValue: raw, error: null };
  const migrated = { ...s };
  if (!hasCurrentKey) migrated.nginx_stream = migrated.nginx_tls;
  delete migrated.nginx_tls;
  return { state: "pending", hasLegacyKey, hasCurrentKey, migratedValue: JSON.stringify(migrated), error: null };
}

async function inspectDetail(db: LegacyMigrationDatabase) {
  const q = (id: string) => quoteId(db.kind, id);
  const readSetting = (key: string) => db.query<{ value: unknown }>(`SELECT ${q("value")} AS value FROM ${q("system_settings")} WHERE ${q("key")} = ?`, [key]);
  const legacyTunnelModes = countVal((await db.query<{ count: unknown }>(`SELECT COUNT(*) AS count FROM ${q("tunnels")} WHERE LOWER(TRIM(${q("mode")})) = ?`, ["nginx_tls"]))[0]?.count);
  const settingRows = await readSetting("forwardProtocols"), forwardProtocolsSettingExists = settingRows.length > 0;
  const forwardProtocols = migrateLegacyForwardProtocolsValue(forwardProtocolsSettingExists ? String(settingRows[0]?.value ?? "") : null);
  const markerRows = await readSetting(LEGACY_COMPAT_MIGRATION_ID), markerExists = markerRows.length > 0;
  const sessionRows = await db.query<Record<LegacySessionField, unknown> & { id: unknown }>(`SELECT ${[q("id"), ...LEGACY_SESSION_FIELDS.map(q)].join(", ")} FROM ${q("users")} WHERE ${LEGACY_SESSION_FIELDS.map((f) => `COALESCE(${q(f)}, '') <> ''`).join(" OR ")}`);
  const pendingSessionUpdates: Array<{ id: unknown; field: LegacySessionField; value: string }> = [], legacyUsers = new Set<unknown>();
  let currentSessionValues = 0;
  for (const row of sessionRows) {
    for (const field of LEGACY_SESSION_FIELDS) {
      const raw = String(row[field] ?? "");
      if (!raw.trim()) continue;
      if (isCurrentSessionLeaseValue(raw.trim())) currentSessionValues += 1;
      else { pendingSessionUpdates.push({ id: row.id, field, value: raw }); legacyUsers.add(row.id); }
    }
  }
  const warnings = forwardProtocols.state === "invalid" && forwardProtocols.error ? [`${forwardProtocols.error}; repair or remove this setting before applying the migration`] : [];
  return {
    markerExists, forwardProtocolsSettingExists, pendingSessionUpdates,
    report: {
      migrationId: LEGACY_COMPAT_MIGRATION_ID, databaseKind: db.kind, markerPresent: markerExists,
      markerValue: markerExists ? String(markerRows[0]?.value ?? "") : null, legacyTunnelModes, forwardProtocols,
      legacySessionValues: pendingSessionUpdates.length, legacySessionUsers: legacyUsers.size, currentSessionValues,
      pendingChanges: legacyTunnelModes + (forwardProtocols.state === "pending" ? 1 : 0) + pendingSessionUpdates.length, warnings,
    } as LegacyMigrationReport,
  };
}

export const inspectLegacyCompatibility = async (db: LegacyMigrationDatabase) => (await inspectDetail(db)).report;

export async function applyLegacyCompatibilityMigration(db: LegacyMigrationDatabase, completedAt = new Date()): Promise<LegacyMigrationApplyResult> {
  const q = (id: string) => quoteId(db.kind, id), nowEpoch = Math.floor(completedAt.getTime() / 1000);
  const res = await db.transaction(async () => {
    const d = await inspectDetail(db);
    if (d.report.forwardProtocols.state === "invalid") throw new Error(d.report.forwardProtocols.error || "forwardProtocols cannot be migrated");
    const tunnelModes = d.report.legacyTunnelModes > 0 ? await db.execute(`UPDATE ${q("tunnels")} SET ${q("mode")} = ?, ${q("updatedAt")} = ? WHERE LOWER(TRIM(${q("mode")})) = ?`, ["nginx_stream", nowEpoch, "nginx_tls"]) : 0;
    const forwardProtocols = d.report.forwardProtocols.state === "pending" && d.forwardProtocolsSettingExists ? await db.execute(`UPDATE ${q("system_settings")} SET ${q("value")} = ?, ${q("updatedAt")} = ? WHERE ${q("key")} = ?`, [d.report.forwardProtocols.migratedValue, nowEpoch, "forwardProtocols"]) : 0;
    let sessionValues = 0;
    for (const u of d.pendingSessionUpdates) sessionValues += await db.execute(`UPDATE ${q("users")} SET ${q(u.field)} = NULL WHERE ${q("id")} = ? AND ${q(u.field)} = ?`, [u.id, u.value]);
    const applied = { tunnelModes, forwardProtocols, sessionValues };
    const markerVal = JSON.stringify({ migrationId: LEGACY_COMPAT_MIGRATION_ID, completedAt: completedAt.toISOString(), databaseKind: db.kind, applied });
    if (d.markerExists) await db.execute(`UPDATE ${q("system_settings")} SET ${q("value")} = ?, ${q("updatedAt")} = ? WHERE ${q("key")} = ?`, [markerVal, nowEpoch, LEGACY_COMPAT_MIGRATION_ID]);
    else await db.execute(`INSERT INTO ${q("system_settings")} (${q("key")}, ${q("value")}, ${q("updatedAt")}) VALUES (?, ?, ?)`, [LEGACY_COMPAT_MIGRATION_ID, markerVal, nowEpoch]);
    return { before: d.report, applied };
  });
  return { ...res, after: await inspectLegacyCompatibility(db) };
}
