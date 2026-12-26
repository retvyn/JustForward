import { and, desc, eq, inArray } from "drizzle-orm";
import { hosts, systemSettings, users } from "../../drizzle/schema";
import { afterDatabaseCommit, executeRaw, getDatabaseKind, getDb, isDatabaseTransactionActive, quoteIdentifier as q, registerDatabaseCloseHook } from "../dbRuntime";
import { inChunks, nowSec, posInt, touchTopology } from "./repositoryUtils";

type SettingsMap = Record<string, string | null>;
type HostIdentity = { id: number; name: string; agentInstallationId: string };
type TokenSnap = { tokens: string[]; tokenSet: Set<string>; byToken: Map<string, HostIdentity>; byTokenInstall: Map<string, HostIdentity> };
let settingsCache: { db: unknown; expiresAt: number; values: SettingsMap } | null = null, settingsPending: { db: unknown; promise: Promise<SettingsMap> } | null = null, settingsGen = 0;
let tokenCache: (TokenSnap & { expiresAt: number; loadedAt: number }) | null = null, tokenPending: Promise<TokenSnap> | null = null, tokenGen = 0;
const invalidateSettings = () => { settingsCache = null; settingsPending = null; settingsGen += 1; };
export const invalidateAgentAuthTokenCandidates = () => { tokenGen += 1; tokenCache = null; tokenPending = null; };
registerDatabaseCloseHook(() => { invalidateSettings(); invalidateAgentAuthTokenCandidates(); });
const rowsToMap = (rows: Array<{ key: string; value: string | null }>): SettingsMap => Object.fromEntries(rows.map((r) => [r.key, r.value ?? null]));
export const getSetting = async (key: string): Promise<string | null> => { const db = await getDb(); return db ? (await db.select().from(systemSettings).where(eq(systemSettings.key, key)).limit(1))[0]?.value ?? null : null; };
export async function getSettings(keys: string[]): Promise<SettingsMap> {
  const unique = [...new Set(keys)], values: SettingsMap = Object.fromEntries(unique.map((k) => [k, null])), db = unique.length ? await getDb() : null;
  if (db) for (const c of inChunks(unique, 500)) for (const r of await db.select().from(systemSettings).where(inArray(systemSettings.key, c))) values[r.key] = r.value ?? null;
  return values;
}
export async function getAllSettings(): Promise<SettingsMap> {
  const db = await getDb(); if (!db) return {};
  if (isDatabaseTransactionActive()) return rowsToMap(await db.select().from(systemSettings));
  if (settingsCache && settingsCache.db === db && settingsCache.expiresAt > Date.now()) return { ...settingsCache.values };
  if (settingsPending && settingsPending.db === db) return { ...await settingsPending.promise };
  const myGen = settingsGen, promise = db.select().from(systemSettings).then((rows: any[]) => { const values = rowsToMap(rows); if (myGen === settingsGen) settingsCache = { db, expiresAt: Date.now() + 5_000, values }; return values; });
  settingsPending = { db, promise };
  try { return { ...await promise }; } finally { if (settingsPending?.promise === promise) settingsPending = null; }
}
export async function cleanOldReminderMarkers(retentionDays = 7): Promise<void> {
  if (!await getDb()) return;
  try { await executeRaw(`DELETE FROM system_settings WHERE (${q("key")} LIKE ? OR ${q("key")} LIKE ?) AND ${q("updatedAt")} < ?`, ["emailReminder:%", "telegramReminder:%", nowSec() - retentionDays * 86400]); await afterDatabaseCommit(invalidateSettings); }
  finally { invalidateSettings(); }
}
export const setSetting = (key: string, value: string | null) => setSettings({ [key]: value });
export async function setSettings(map: SettingsMap): Promise<void> {
  const entries = Object.entries(map); if (!entries.length || !await getDb()) return;
  invalidateSettings();
  try {
    const kCol = q("key"), uCol = q("updatedAt"), now = nowSec(), conflict = getDatabaseKind() === "mysql" ? `ON DUPLICATE KEY UPDATE value=VALUES(value), ${uCol}=VALUES(${uCol})` : `ON CONFLICT (${kCol}) DO UPDATE SET value=excluded.value, ${uCol}=excluded.${uCol}`;
    for (const batch of inChunks(entries, 200)) await executeRaw(`INSERT INTO system_settings (${kCol}, value, ${uCol}) VALUES ${batch.map(() => "(?, ?, ?)").join(",")} ${conflict}`, batch.flatMap(([k, v]) => [k, v, now]));
    touchTopology(); await afterDatabaseCommit(invalidateSettings);
  } finally { invalidateSettings(); }
}
async function getTokenSnapshot(options: { force?: boolean } = {}) {
  const now = Date.now();
  if (tokenCache && tokenCache.expiresAt > now && (!options.force || now - tokenCache.loadedAt < 1000)) return tokenCache;
  if (tokenPending) return tokenPending;
  const g = tokenGen, load = (async (): Promise<TokenSnap> => {
    const db = await getDb(), byToken = new Map<string, HostIdentity>(), byTokenInstall = new Map<string, HostIdentity>(), tokenSet = new Set<string>();
    if (!db) return { tokens: [], tokenSet, byToken, byTokenInstall };
    for (const row of await db.select({ id: hosts.id, name: hosts.name, token: hosts.agentToken, agentInstallationId: hosts.agentInstallationId }).from(hosts).innerJoin(users, eq(hosts.userId, users.id)).where(and(eq(users.role, "admin"), eq(users.accountEnabled, true))).orderBy(desc(hosts.id)) as any[]) {
      const token = String(row?.token || "").trim(), id = posInt(row?.id); if (!token) continue;
      tokenSet.add(token);
      if (id) { const ident: HostIdentity = { id, name: String(row.name || ""), agentInstallationId: String(row.agentInstallationId || "") }; if (!byToken.has(token)) byToken.set(token, ident); if (ident.agentInstallationId) { const k = `${token}\0${ident.agentInstallationId}`; if (!byTokenInstall.has(k)) byTokenInstall.set(k, ident); } }
    }
    return { tokens: [...tokenSet], tokenSet, byToken, byTokenInstall };
  })().then((snap) => { if (g === tokenGen) tokenCache = { loadedAt: Date.now(), expiresAt: Date.now() + 60_000, ...snap }; return snap; });
  tokenPending = load; try { return await load; } finally { if (tokenPending === load) tokenPending = null; }
}
export const getAgentAuthTokenCandidates = async (options: { force?: boolean } = {}) => (await getTokenSnapshot(options)).tokens;
export const isKnownAgentAuthToken = async (token: string, options: { force?: boolean } = {}) => (await getTokenSnapshot(options)).tokenSet.has(token);
export async function getAgentAuthHostIdentity(tokenValue: unknown, options: { force?: boolean; installationId?: string } = {}) {
  const token = String(tokenValue || "").trim(); if (!token) return undefined; const snap = await getTokenSnapshot(options);
  return (options.installationId ? snap.byTokenInstall.get(`${token}\0${options.installationId}`) : undefined) ?? snap.byToken.get(token);
}
