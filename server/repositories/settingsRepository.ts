import { eq, inArray } from "drizzle-orm";
import { systemSettings } from "../../drizzle/schema";
import { quoteIdentifier as q } from "../dbCompat";
import { afterDatabaseCommit, executeRaw, getDatabaseKind, getDb, isDatabaseTransactionActive, registerDatabaseCloseHook } from "../dbRuntime";
import { inChunks, nowSec, touchTopology } from "./repositoryUtils";

const CACHE_TTL_MS = 5_000;
let cache: { db: unknown; expiresAt: number; values: Record<string, string | null> } | null = null;
let pending: { db: unknown; promise: Promise<Record<string, string | null>> } | null = null;
let gen = 0;

export function invalidateAllSettingsCache() { cache = null; pending = null; gen += 1; }
registerDatabaseCloseHook(invalidateAllSettingsCache);

const rowsToMap = (rows: Array<{ key: string; value: string | null }>) => {
  const values: Record<string, string | null> = {};
  for (const r of rows) values[r.key] = r.value ?? null;
  return values;
};

export async function getSetting(key: string): Promise<string | null> {
  const db = await getDb();
  return db ? (await db.select().from(systemSettings).where(eq(systemSettings.key, key)).limit(1))[0]?.value ?? null : null;
}

export async function getSettings(keys: string[]): Promise<Record<string, string | null>> {
  const unique = [...new Set(keys)];
  const values: Record<string, string | null> = Object.fromEntries(unique.map((k) => [k, null]));
  const db = unique.length ? await getDb() : null;
  if (!db) return values;
  for (const chunk of inChunks(unique, 500)) {
    for (const r of await db.select().from(systemSettings).where(inArray(systemSettings.key, chunk))) values[r.key] = r.value ?? null;
  }
  return values;
}

export async function getAllSettings(): Promise<Record<string, string | null>> {
  const db = await getDb();
  if (!db) return {};
  if (isDatabaseTransactionActive()) return rowsToMap(await db.select().from(systemSettings));
  if (cache && cache.db === db && cache.expiresAt > Date.now()) return { ...cache.values };
  if (pending && pending.db === db) return { ...await pending.promise };
  const myGen = gen;
  const promise = db.select().from(systemSettings).then((rows: Array<{ key: string; value: string | null }>) => {
    const values = rowsToMap(rows);
    if (myGen === gen) cache = { db, expiresAt: Date.now() + CACHE_TTL_MS, values };
    return values;
  });
  pending = { db, promise };
  try { return { ...await promise }; } finally { if (pending?.promise === promise) pending = null; }
}

export async function cleanOldReminderMarkers(retentionDays = 7): Promise<void> {
  if (!await getDb()) return;
  const cutoff = nowSec() - retentionDays * 86400;
  try {
    await executeRaw(`DELETE FROM system_settings WHERE (${q("key")} LIKE ? OR ${q("key")} LIKE ?) AND ${q("updatedAt")} < ?`, ["emailReminder:%", "telegramReminder:%", cutoff]);
    await afterDatabaseCommit(invalidateAllSettingsCache);
  } finally { invalidateAllSettingsCache(); }
}

export const setSetting = (key: string, value: string | null) => setSettings({ [key]: value });

export async function setSettings(map: Record<string, string | null>): Promise<void> {
  const entries = Object.entries(map);
  if (!entries.length || !await getDb()) return;
  invalidateAllSettingsCache();
  try {
    const keyCol = q("key"), updCol = q("updatedAt"), now = nowSec();
    const conflict = getDatabaseKind() === "mysql"
      ? `ON DUPLICATE KEY UPDATE value=VALUES(value), ${updCol}=VALUES(${updCol})`
      : `ON CONFLICT (${keyCol}) DO UPDATE SET value=excluded.value, ${updCol}=excluded.${updCol}`;
    for (const batch of inChunks(entries, 200)) {
      await executeRaw(`INSERT INTO system_settings (${keyCol}, value, ${updCol}) VALUES ${batch.map(() => "(?, ?, ?)").join(",")} ${conflict}`, batch.flatMap(([k, v]) => [k, v, now]));
    }
    touchTopology();
    await afterDatabaseCommit(invalidateAllSettingsCache);
  } finally { invalidateAllSettingsCache(); }
}
