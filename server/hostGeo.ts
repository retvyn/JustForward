import dns from "node:dns/promises";
import net from "node:net";
import * as db from "./db";
import { executeRaw, queryRaw } from "./dbRuntime";
import { quoteIdentifier as q } from "./dbCompat";
import { deleteExpiredHistoryRows } from "./repositories/historyRetention";
import { countryCodeToEmoji } from "./hostGeoDisplay";
import { isRestrictedIp } from "./ssrf";

const GEO_TIMEOUT = 8000, FRESH_MS = 7 * 86_400_000, STALE_MS = 30 * 86_400_000, NEG_MS = 1_800_000, COOLDOWN_MS = 3_600_000, MAX_ENTRIES = 4096;
const GEO_COLS = ["address", "resolvedAddress", "geoCountryCode", "geoCountryName", "geoRegion", "geoEmoji", "geoLatitudeMicro", "geoLongitudeMicro", "provider", "fetchedAt", "expiresAt"] as const;
type CacheEntry = { freshUntil: number; expiresAt: number; value: AddressGeoLookupResult | null };
export type AddressGeoLookupResult = { address: string; resolvedAddress: string; geoCountryCode: string; geoCountryName: string | null; geoRegion: string | null; geoEmoji: string | null; geoLatitudeMicro: number | null; geoLongitudeMicro: number | null; geoUpdatedAt: Date };

const refreshingHostIds = new Set<number>(), addressGeoCache = new Map<string, CacheEntry>(), addressGeoInflight = new Map<string, Promise<AddressGeoLookupResult | null>>();
let geoRateLimitedUntil = 0;
const epochSec = (d = new Date()) => Math.floor(d.getTime() / 1000), trimNull = (v: unknown) => String(v || "").trim() || null;
const normAddr = (v: string) => { const s = String(v || "").trim(); return s.startsWith("[") && s.endsWith("]") ? s.slice(1, -1).trim() : s; };
const isPrivate = (a: string) => { const n = normAddr(a); return net.isIP(n.split("%")[0]) !== 0 && isRestrictedIp(n, false); };
const toMicro = (v: unknown) => { if (v == null || v === "") return null; const n = Number(v); return Number.isFinite(n) ? Math.round(n * 1e6) : null; };
const pickAddr = (h: any) => [h?.ipv4, h?.ipv6, h?.ip, h?.entryIp].map((v) => String(v || "").trim()).find((v) => v && v.toLowerCase() !== "unknown") || "";
const setCache = (k: string, e: CacheEntry) => { addressGeoCache.delete(k); addressGeoCache.set(k, e); while (addressGeoCache.size > MAX_ENTRIES) { const o = addressGeoCache.keys().next().value; if (!o) break; addressGeoCache.delete(o); } };
const cacheNeg = (k: string) => { const exp = Date.now() + NEG_MS; setCache(k, { freshUntil: exp, expiresAt: exp, value: null }); };

export function cachedAddressCountry(address: string): string | null {
  const key = address.replace(/^::ffff:/i, "").toLowerCase(); if (!net.isIP(key)) return null;
  const c = addressGeoCache.get(key); return c && c.expiresAt > Date.now() ? c.value?.geoCountryCode ?? null : null;
}
function toTime(v: unknown) {
  if (!v) return 0;
  if (v instanceof Date) return Number.isFinite(v.getTime()) ? v.getTime() : 0;
  if (typeof v === "number" || (typeof v === "string" && /^\d+(?:\.\d+)?$/.test(v.trim()))) { const n = Number(v); if (Number.isFinite(n) && n > 0) return n < 1e12 ? n * 1000 : n; }
  const t = new Date(v as any).getTime(); return Number.isFinite(t) ? t : 0;
}
function rowDate(v: unknown) {
  if (v instanceof Date) return v;
  const n = Number(v || 0); if (Number.isFinite(n) && n > 0) return new Date(n * 1000);
  const d = new Date(v as any); return Number.isFinite(d.getTime()) ? d : new Date();
}
function entryFromRow(row: any): CacheEntry | null {
  const geoCountryCode = String(row?.geoCountryCode || "").trim().toUpperCase(), resolvedAddress = String(row?.resolvedAddress || "").trim(), address = String(row?.address || resolvedAddress || "").trim();
  if (!geoCountryCode || !resolvedAddress || !address) return null;
  const fetchedAt = toTime(row?.fetchedAt), expiresAt = Number(row?.expiresAt || 0);
  return {
    freshUntil: fetchedAt > 0 ? fetchedAt + FRESH_MS : Date.now(), expiresAt: expiresAt > 0 ? expiresAt * 1000 : Date.now() + STALE_MS,
    value: { address, resolvedAddress, geoCountryCode, geoCountryName: trimNull(row?.geoCountryName), geoRegion: trimNull(row?.geoRegion), geoEmoji: trimNull(row?.geoEmoji) || countryCodeToEmoji(geoCountryCode) || null, geoLatitudeMicro: row?.geoLatitudeMicro == null ? null : Number(row.geoLatitudeMicro), geoLongitudeMicro: row?.geoLongitudeMicro == null ? null : Number(row.geoLongitudeMicro), geoUpdatedAt: rowDate(row?.fetchedAt || row?.geoUpdatedAt) },
  };
}
const isRefreshDue = (h: any) => (!h?.geoCountryCode && !h?.geoCountryName && !h?.geoEmoji) || h?.geoLatitudeMicro == null || h?.geoLongitudeMicro == null || !toTime(h?.geoUpdatedAt) || Date.now() - toTime(h?.geoUpdatedAt) >= FRESH_MS;
async function resolveAddr(addr: string) {
  const n = normAddr(addr); if (net.isIP(n) !== 0) return n;
  const res = await dns.lookup(n, { all: true, family: 0, verbatim: false });
  return (res.find((r) => !isPrivate(r.address)) || res[0])?.address || n;
}
async function fetchHostGeo(addr: string) {
  if (geoRateLimitedUntil > Date.now()) throw new Error(`ipapi.co rate limited until ${new Date(geoRateLimitedUntil).toISOString()}`);
  const res = await fetch(`https://ipapi.co/${encodeURIComponent(addr)}/json/`, { cache: "no-store", headers: { Accept: "application/json", "User-Agent": "JustForward" }, signal: AbortSignal.timeout(GEO_TIMEOUT) });
  if (res.status === 429) { geoRateLimitedUntil = Date.now() + COOLDOWN_MS; throw new Error("ipapi.co 429 rate limited"); }
  if (!res.ok) throw new Error(`ipapi.co ${res.status}`);
  const d = await res.json() as any, geoCountryCode = String(d.country_code || "").trim().toUpperCase();
  if (!geoCountryCode || d.error) throw new Error(String(d.reason || d.error || "ipapi.co empty response"));
  return { geoCountryCode, geoCountryName: trimNull(d.country_name), geoRegion: trimNull(d.region), geoEmoji: trimNull(d.emoji) || countryCodeToEmoji(geoCountryCode) || null, geoLatitudeMicro: toMicro(d.latitude), geoLongitudeMicro: toMicro(d.longitude), geoUpdatedAt: new Date() };
}
async function readPersistent(key: string) {
  const rows = await queryRaw<any>(`SELECT ${GEO_COLS.filter((c) => c !== "provider").map(q).join(", ")} FROM ${q("ip_geo_cache")} WHERE ${q("address")} = ? AND ${q("expiresAt")} > ? LIMIT 1`, [key, epochSec()]).catch(() => []);
  const e = entryFromRow(rows[0]); if (e) setCache(key, e); return e;
}
async function writePersistent(key: string, v: AddressGeoLookupResult) {
  const table = q("ip_geo_cache");
  await executeRaw(`DELETE FROM ${table} WHERE ${q("address")} = ?`, [key]).catch(() => undefined);
  await executeRaw(`INSERT INTO ${table} (${GEO_COLS.map(q).join(", ")}) VALUES (${GEO_COLS.map(() => "?").join(", ")})`, [key, v.resolvedAddress, v.geoCountryCode, v.geoCountryName, v.geoRegion, v.geoEmoji, v.geoLatitudeMicro, v.geoLongitudeMicro, "ipapi.co", epochSec(), Math.floor((Date.now() + STALE_MS) / 1000)]).catch(() => undefined);
}
export const cleanOldAddressGeoCache = async () => { await deleteExpiredHistoryRows("ip_geo_cache", "expiresAt", epochSec(new Date(Date.now() - STALE_MS)) + 1); };
async function lookupUncached(normalized: string, key: string): Promise<AddressGeoLookupResult | null> {
  const stale = await readPersistent(key);
  if (stale && (stale.freshUntil > Date.now() || (stale.value && stale.expiresAt > Date.now() && geoRateLimitedUntil > Date.now()))) return stale.value;
  const resolved = await resolveAddr(normalized); if (!resolved || isPrivate(resolved)) { cacheNeg(key); return null; }
  const rKey = resolved.toLowerCase();
  if (rKey !== key) {
    const re = await readPersistent(rKey);
    if (re && re.freshUntil > Date.now() && re.value) { const val = { ...re.value, address: normalized, resolvedAddress: resolved }; setCache(key, { ...re, value: val }); await writePersistent(key, val); return val; }
  }
  let geo: Awaited<ReturnType<typeof fetchHostGeo>>;
  try { geo = await fetchHostGeo(resolved); } catch (err) {
    if (stale?.value) return stale.value;
    if (rKey !== key) { const rs = await readPersistent(rKey); if (rs?.value) return { ...rs.value, address: normalized, resolvedAddress: resolved }; }
    throw err;
  }
  if (geo.geoLatitudeMicro == null || geo.geoLongitudeMicro == null) { if (stale?.value) return stale.value; cacheNeg(key); return null; }
  const value = { address: normalized, resolvedAddress: resolved, ...geo };
  setCache(key, { freshUntil: Date.now() + FRESH_MS, expiresAt: Date.now() + STALE_MS, value });
  await writePersistent(key, value);
  if (rKey !== key) await writePersistent(rKey, { ...value, address: resolved });
  return value;
}
async function refreshHostGeo(host: any) {
  const hostId = Number(host?.id) || 0; if (!hostId || refreshingHostIds.has(hostId) || !isRefreshDue(host)) return;
  refreshingHostIds.add(hostId);
  try {
    const addr = pickAddr(host), geo = addr ? await lookupAddressGeo(addr) : null; if (!geo) return;
    const { geoCountryCode, geoCountryName, geoRegion, geoEmoji, geoLatitudeMicro, geoLongitudeMicro, geoUpdatedAt } = geo;
    await db.updateHost(hostId, { geoCountryCode, geoCountryName, geoRegion, geoEmoji, geoLatitudeMicro, geoLongitudeMicro, geoUpdatedAt } as any);
  } catch (e: any) { console.warn(`[HostGeo] refresh failed host=${hostId}:`, e?.message || e); } finally { refreshingHostIds.delete(hostId); }
}
export async function lookupAddressGeo(address: string): Promise<AddressGeoLookupResult | null> {
  const normalized = normAddr(address); if (!normalized) return null;
  const key = normalized.toLowerCase(), cached = addressGeoCache.get(key), now = Date.now();
  if (cached && cached.expiresAt > now && (cached.freshUntil > now || (cached.value && geoRateLimitedUntil > now))) return cached.value;
  const inflight = addressGeoInflight.get(key); if (inflight) return inflight;
  const p = lookupUncached(normalized, key).catch((e: any) => {
    const fb = addressGeoCache.get(key); if (fb?.value && fb.expiresAt > Date.now()) return fb.value;
    cacheNeg(key); console.warn(`[HostGeo] lookup failed address=${normalized}:`, e?.message || e); return null;
  }).finally(() => { addressGeoInflight.delete(key); });
  addressGeoInflight.set(key, p); return p;
}
export function scheduleHostGeoRefresh(hostRows: any[]) { for (const h of hostRows.filter(isRefreshDue)) void refreshHostGeo(h); }
