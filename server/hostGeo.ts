import dns from "node:dns/promises";
import net from "node:net";
import { performance } from "node:perf_hooks";
import * as db from "./db";
import { executeRaw, queryRaw, quoteIdentifier as q, registerDatabaseCloseHook } from "./dbRuntime";
import { deleteExpiredHistoryRows, rowDate } from "./repositories/repositoryUtils";
import { countryLabelPoints, normalizeHostCountryOverride } from "../shared/hostMeta";
import { isRestrictedIp } from "./backendListener";

const countryNames = new Intl.DisplayNames("en", { type: "region" });
export const countryCodeToEmoji = (cc: string | null | undefined) => { const c = String(cc || "").trim().toUpperCase(); return /^[A-Z]{2}$/.test(c) ? Array.from(c, (x) => String.fromCodePoint(0x1f1e6 + x.charCodeAt(0) - 65)).join("") : ""; };
export function hostGeoForDisplay<T extends { geoCountryCodeOverride?: string | null; geoCountryCode?: string | null; geoLatitudeMicro?: number | null; geoLongitudeMicro?: number | null }>(host: T) {
  const code = normalizeHostCountryOverride(host.geoCountryCodeOverride); if (!code) return { ...host, geoLocationApproximate: false };
  const same = host.geoCountryCode?.trim().toUpperCase() === code, approx = !same || host.geoLatitudeMicro == null || host.geoLongitudeMicro == null, [lat, lng] = countryLabelPoints[code];
  return { ...host, geoCountryCode: code, geoCountryName: countryNames.of(code) ?? code, geoEmoji: countryCodeToEmoji(code), ...(!same && { geoRegion: null }), ...(approx && { geoLatitudeMicro: Math.round(lat * 1e6), geoLongitudeMicro: Math.round(lng * 1e6) }), geoLocationApproximate: approx };
}
const GEO_TIMEOUT = 8000, FRESH_MS = 7 * 86_400_000, STALE_MS = 30 * 86_400_000, NEG_MS = 1_800_000, COOLDOWN_MS = 3_600_000, MAX_ENTRIES = 4096, MAX_INFLIGHT = 256, MAX_REFRESHING = 64, MAX_BODY = 64 * 1024;
const GEO_COLS = ["address", "resolvedAddress", "geoCountryCode", "geoCountryName", "geoRegion", "geoEmoji", "geoLatitudeMicro", "geoLongitudeMicro", "provider", "fetchedAt", "expiresAt"] as const;
type CacheEntry = { freshUntil: number; expiresAt: number; value: AddressGeoLookupResult | null };
export type AddressGeoLookupResult = { address: string; resolvedAddress: string; geoCountryCode: string; geoCountryName: string | null; geoRegion: string | null; geoEmoji: string | null; geoLatitudeMicro: number | null; geoLongitudeMicro: number | null; geoUpdatedAt: Date };
const refreshingHostIds = new Set<number>(), addressGeoCache = new Map<string, CacheEntry>(), addressGeoInflight = new Map<string, Promise<AddressGeoLookupResult | null>>();
let geoRateLimitedUntilMono = 0, geoCacheGen = 0;
export const clearHostGeoCache = () => { geoCacheGen++; refreshingHostIds.clear(); addressGeoCache.clear(); addressGeoInflight.clear(); geoRateLimitedUntilMono = 0; };
export const getHostGeoCacheStats = () => ({ entries: addressGeoCache.size, inflight: addressGeoInflight.size, refreshingHosts: refreshingHostIds.size });
registerDatabaseCloseHook(clearHostGeoCache);
const isRateLimited = () => geoRateLimitedUntilMono > performance.now(), epochSec = (d = new Date()) => Math.floor(d.getTime() / 1000), trimNull = (v: unknown) => String(v || "").trim() || null;
const normAddr = (v: string) => { const s = String(v || "").trim(); return s.startsWith("[") && s.endsWith("]") ? s.slice(1, -1).trim() : s; };
const isPrivate = (a: string) => { const n = normAddr(a); return net.isIP(n.split("%")[0]) !== 0 && isRestrictedIp(n, false); };
const toMicro = (v: unknown) => { if (v == null || v === "") return null; const n = Number(v); return Number.isFinite(n) ? Math.round(n * 1e6) : null; };
const pickAddr = (h: any) => [h?.ipv4, h?.ipv6, h?.ip, h?.entryIp].map((v) => String(v || "").trim()).find((v) => v && v.toLowerCase() !== "unknown") || "";
const isFresh = (e: CacheEntry, now: number) => e.freshUntil > now && e.freshUntil - now <= (e.value ? FRESH_MS : NEG_MS) + 60_000;
const isUnexpired = (e: CacheEntry, now: number) => e.expiresAt > now && e.expiresAt - now <= (e.value ? STALE_MS : NEG_MS) + 60_000;
const setCache = (k: string, e: CacheEntry, gen = geoCacheGen) => { if (gen !== geoCacheGen) return; addressGeoCache.delete(k); addressGeoCache.set(k, e); while (addressGeoCache.size > MAX_ENTRIES) { const o = addressGeoCache.keys().next().value; if (!o) break; addressGeoCache.delete(o); } };
const cacheNeg = (k: string, gen = geoCacheGen) => { const exp = Date.now() + NEG_MS; setCache(k, { freshUntil: exp, expiresAt: exp, value: null }, gen); };
export function cachedAddressCountry(address: string): string | null {
  const key = normAddr(address).replace(/^::ffff:/i, "").toLowerCase(), c = net.isIP(key) ? addressGeoCache.get(key) : undefined;
  return !c ? null : isUnexpired(c, Date.now()) ? (c.value?.geoCountryCode ?? null) : (addressGeoCache.delete(key), null);
}
function entryFromRow(row: any): CacheEntry | null {
  const geoCountryCode = String(row?.geoCountryCode || "").trim().toUpperCase(), resolvedAddress = String(row?.resolvedAddress || "").trim(), address = String(row?.address || resolvedAddress || "").trim();
  if (!geoCountryCode || !resolvedAddress || !address) return null;
  const fetchedMs = rowDate(row?.fetchedAt).getTime(), expiresAt = Number(row?.expiresAt || 0);
  return { freshUntil: fetchedMs > 0 ? fetchedMs + FRESH_MS : Date.now(), expiresAt: expiresAt > 0 ? expiresAt * 1000 : Date.now() + STALE_MS, value: { address, resolvedAddress, geoCountryCode, geoCountryName: trimNull(row?.geoCountryName), geoRegion: trimNull(row?.geoRegion), geoEmoji: trimNull(row?.geoEmoji) || countryCodeToEmoji(geoCountryCode) || null, geoLatitudeMicro: row?.geoLatitudeMicro == null ? null : Number(row.geoLatitudeMicro), geoLongitudeMicro: row?.geoLongitudeMicro == null ? null : Number(row.geoLongitudeMicro), geoUpdatedAt: rowDate(row?.fetchedAt || row?.geoUpdatedAt || Date.now()) } };
}
const isRefreshDue = (h: any) => { const u = rowDate(h?.geoUpdatedAt).getTime(), now = Date.now(); return (!h?.geoCountryCode && !h?.geoCountryName && !h?.geoEmoji) || h?.geoLatitudeMicro == null || h?.geoLongitudeMicro == null || !u || now - u >= FRESH_MS || u - now > 60_000; };
async function resolveAddr(addr: string) {
  const n = normAddr(addr); if (net.isIP(n) !== 0) return n;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try { const res = await Promise.race([dns.lookup(n, { all: true, family: 0, verbatim: false }), new Promise<never>((_, rej) => { timer = setTimeout(() => rej(new Error("DNS lookup timed out")), GEO_TIMEOUT); timer.unref?.(); })]); return (res.find((r) => !isPrivate(r.address)) || res[0])?.address || n; }
  finally { if (timer) clearTimeout(timer); }
}
async function fetchHostGeo(addr: string) {
  if (isRateLimited()) throw new Error("ipapi.co rate limited");
  const res = await fetch(`https://ipapi.co/${encodeURIComponent(addr)}/json/`, { cache: "no-store", headers: { Accept: "application/json", "User-Agent": "JustForward" }, signal: AbortSignal.timeout(GEO_TIMEOUT) });
  if (res.status === 429) { geoRateLimitedUntilMono = performance.now() + COOLDOWN_MS; throw new Error("ipapi.co 429 rate limited"); }
  if (!res.ok) throw new Error(`ipapi.co ${res.status}`);
  const cl = Number(res.headers.get("content-length") || 0); if (Number.isFinite(cl) && cl > MAX_BODY) throw new Error("ipapi.co response too large");
  const raw = await res.text(); if (Buffer.byteLength(raw) > MAX_BODY) throw new Error("ipapi.co response too large");
  const d = JSON.parse(raw) as any, geoCountryCode = String(d?.country_code || "").trim().toUpperCase();
  if (!geoCountryCode || d?.error) throw new Error(String(d?.reason || d?.error || "ipapi.co empty response"));
  return { geoCountryCode, geoCountryName: trimNull(d.country_name), geoRegion: trimNull(d.region), geoEmoji: trimNull(d.emoji) || countryCodeToEmoji(geoCountryCode) || null, geoLatitudeMicro: toMicro(d.latitude), geoLongitudeMicro: toMicro(d.longitude), geoUpdatedAt: new Date() };
}
async function readPersistent(key: string, gen: number) {
  const e = entryFromRow((await queryRaw<any>(`SELECT ${GEO_COLS.filter((c) => c !== "provider").map(q).join(", ")} FROM ${q("ip_geo_cache")} WHERE ${q("address")} = ? AND ${q("expiresAt")} > ? LIMIT 1`, [key, epochSec()]).catch(() => []))[0]);
  if (e) setCache(key, e, gen); return e;
}
async function writePersistent(key: string, v: AddressGeoLookupResult, gen: number) {
  if (gen !== geoCacheGen) return; const table = q("ip_geo_cache");
  await executeRaw(`DELETE FROM ${table} WHERE ${q("address")} = ?`, [key]).catch(() => undefined);
  await executeRaw(`INSERT INTO ${table} (${GEO_COLS.map(q).join(", ")}) VALUES (${GEO_COLS.map(() => "?").join(", ")})`, [key, v.resolvedAddress, v.geoCountryCode, v.geoCountryName, v.geoRegion, v.geoEmoji, v.geoLatitudeMicro, v.geoLongitudeMicro, "ipapi.co", epochSec(), Math.floor((Date.now() + STALE_MS) / 1000)]).catch(() => undefined);
}
export const cleanOldAddressGeoCache = async () => { await deleteExpiredHistoryRows("ip_geo_cache", "expiresAt", epochSec(new Date(Date.now() - STALE_MS)) + 1); };
async function lookupUncached(normalized: string, key: string, gen: number): Promise<AddressGeoLookupResult | null> {
  const stale = await readPersistent(key, gen), now = Date.now();
  if (stale && (isFresh(stale, now) || (stale.value && isUnexpired(stale, now) && isRateLimited()))) return stale.value;
  const resolved = await resolveAddr(normalized); if (!resolved || isPrivate(resolved)) { cacheNeg(key, gen); return null; }
  const rKey = resolved.toLowerCase();
  if (rKey !== key) { const re = await readPersistent(rKey, gen); if (re && isFresh(re, Date.now()) && re.value) { const val = { ...re.value, address: normalized, resolvedAddress: resolved }; setCache(key, { ...re, value: val }, gen); await writePersistent(key, val, gen); return val; } }
  let geo: Awaited<ReturnType<typeof fetchHostGeo>>;
  try { geo = await fetchHostGeo(resolved); } catch (err) {
    if (stale?.value) return stale.value;
    if (rKey !== key) { const rs = await readPersistent(rKey, gen); if (rs?.value) return { ...rs.value, address: normalized, resolvedAddress: resolved }; }
    throw err;
  }
  if (geo.geoLatitudeMicro == null || geo.geoLongitudeMicro == null) { if (stale?.value) return stale.value; cacheNeg(key, gen); return null; }
  const value = { address: normalized, resolvedAddress: resolved, ...geo };
  setCache(key, { freshUntil: Date.now() + FRESH_MS, expiresAt: Date.now() + STALE_MS, value }, gen);
  await writePersistent(key, value, gen); if (rKey !== key) await writePersistent(rKey, { ...value, address: resolved }, gen);
  return value;
}
async function refreshHostGeo(host: any) {
  const hostId = Number(host?.id) || 0; if (!hostId || refreshingHostIds.has(hostId) || refreshingHostIds.size >= MAX_REFRESHING || isRateLimited() || !isRefreshDue(host)) return;
  const gen = geoCacheGen; refreshingHostIds.add(hostId);
  try {
    const addr = pickAddr(host), geo = addr ? await lookupAddressGeo(addr) : null; if (!geo || gen !== geoCacheGen) return;
    const { geoCountryCode, geoCountryName, geoRegion, geoEmoji, geoLatitudeMicro, geoLongitudeMicro, geoUpdatedAt } = geo;
    await db.updateHost(hostId, { geoCountryCode, geoCountryName, geoRegion, geoEmoji, geoLatitudeMicro, geoLongitudeMicro, geoUpdatedAt } as any);
  } catch (e: any) { console.warn(`[HostGeo] refresh failed host=${hostId}:`, e?.message || e); } finally { refreshingHostIds.delete(hostId); }
}
export async function lookupAddressGeo(address: string): Promise<AddressGeoLookupResult | null> {
  const normalized = normAddr(address); if (!normalized || normalized.length > 253 || isPrivate(normalized)) return null;
  const key = normalized.toLowerCase(), cached = addressGeoCache.get(key), now = Date.now();
  if (cached && isUnexpired(cached, now) && (isFresh(cached, now) || (cached.value && isRateLimited()))) return cached.value;
  const inflight = addressGeoInflight.get(key); if (inflight) return inflight;
  if (addressGeoInflight.size >= MAX_INFLIGHT) return cached?.value ?? null;
  const gen = geoCacheGen, p = lookupUncached(normalized, key, gen).catch((e: any) => { const fb = addressGeoCache.get(key); if (fb?.value && isUnexpired(fb, Date.now())) return fb.value; cacheNeg(key, gen); console.warn(`[HostGeo] lookup failed address=${normalized}:`, e?.message || e); return null; }).finally(() => { if (addressGeoInflight.get(key) === p) addressGeoInflight.delete(key); });
  addressGeoInflight.set(key, p); return p;
}
export const scheduleHostGeoRefresh = (hostRows: any[]) => { for (const h of hostRows.filter(isRefreshDue)) { if (refreshingHostIds.size >= MAX_REFRESHING) break; void refreshHostGeo(h); } };
