import { getLanguage, type Language } from "@/i18n";
import { LINK_PROBE_FRESH_MS, LINK_PROBE_MAX_FUTURE_SKEW_MS } from "@shared/diagnostics";

export const RULE_STATUS_CACHE_STORAGE_PREFIX = "justforward.rules.visualStatus.v1.";
type State = "disabled" | "running" | "pending" | "error";
export type RuleVisualStatusSnapshot = { state: State; title: string; updatedAt: number };
type SnapInput = { state: State; title?: unknown; updatedAt?: unknown };
type Probe = { latestLatencyMs?: number | null; latestLatencyIsTimeout?: boolean; latestLatencyAt?: Date | string | number | null };
type Boundary = { invalidatedAt: number; previousProbeAt: number };

const STATES = new Set<State>(["disabled", "running", "pending", "error"]), LANGS: readonly Language[] = ["zh-CN", "en"];
const mem = new Map<string, Map<number, RuleVisualStatusSnapshot>>(), loaded = new Set<string>();
const probesByUser = new Map<string, Map<number, Probe>>(), invByUser = new Map<string, Map<number, Boundary>>();
const normUser = (v: unknown) => (v == null ? null : String(v).trim() || null), normRule = (v: unknown) => { const n = Number(v); return Number.isInteger(n) && n > 0 ? n : 0; };
const sKey = (u: string, l: Language) => `${RULE_STATUS_CACHE_STORAGE_PREFIX}${l}.${encodeURIComponent(u)}`;
const legacyKey = (u: string) => `${RULE_STATUS_CACHE_STORAGE_PREFIX}${encodeURIComponent(u)}`;
const getStorage = () => { if (typeof window === "undefined") return null; try { return window.localStorage || null; } catch { return null; } };
const setBounded = <K, V>(map: Map<K, V>, k: K, v: V, lim: number) => { map.delete(k); map.set(k, v); while (map.size > lim) { const o = map.keys().next().value; if (o === undefined) break; map.delete(o); } };
const normTs = (v: unknown, fb = 0) => {
  if (v instanceof Date) { const t = v.getTime(); return Number.isFinite(t) && t > 0 ? t : fb; }
  if (typeof v === "number" && Number.isFinite(v)) return v <= 0 ? fb : v < 1e12 ? v * 1000 : v;
  if (typeof v === "string" && v.trim()) { const n = Number(v); if (Number.isFinite(n) && n > 0) return n < 1e12 ? n * 1000 : n; const p = new Date(v).getTime(); return Number.isFinite(p) && p > 0 ? p : fb; }
  return fb;
};
const normSnap = (v: unknown, fb = 0): RuleVisualStatusSnapshot | null => {
  if (!v || typeof v !== "object") return null;
  const s = v as Record<string, unknown>, state = String(s.state || "").trim().toLowerCase() as State, updatedAt = STATES.has(state) ? normTs(s.updatedAt, fb) : 0;
  return updatedAt ? { state, title: String(s.title ?? "").slice(0, 512), updatedAt } : null;
};
const trimCache = (c: Map<number, RuleVisualStatusSnapshot>) => { if (c.size <= 2000) return; const keep = Array.from(c.entries()).sort(([, a], [, b]) => b.updatedAt - a.updatedAt).slice(0, 2000); c.clear(); keep.forEach(([id, s]) => c.set(id, s)); };

function getUserCache(userId: unknown, language: Language = getLanguage()) {
  const userKey = normUser(userId); if (!userKey) return { userKey: null, language, cache: null as Map<number, RuleVisualStatusSnapshot> | null };
  const sk = `${language}:${userKey}`; let cache = mem.get(sk);
  if (!cache) { while (mem.size >= 16) { const old = mem.keys().next().value; if (old === undefined) break; mem.delete(old); loaded.delete(old); } mem.set(sk, cache = new Map()); }
  if (!loaded.has(sk)) {
    loaded.add(sk);
    try {
      const st = getStorage(), raw = st?.getItem(sKey(userKey, language)) ?? (language === "zh-CN" ? st?.getItem(legacyKey(userKey)) : null);
      if (raw && raw.length <= 512_000) {
        const parsed = JSON.parse(raw) as Record<string, any>, entries = parsed?.entries && typeof parsed.entries === "object" ? parsed.entries : parsed;
        if (entries && typeof entries === "object" && !Array.isArray(entries)) {
          for (const [k, v] of Object.entries(entries)) { const rid = normRule(k), snap = normSnap(v), cur = rid ? cache.get(rid) : undefined; if (rid && snap && (!cur || snap.updatedAt > cur.updatedAt)) cache.set(rid, snap); }
          trimCache(cache);
        }
      }
    } catch {}
  }
  return { userKey, language, cache };
}
function persistCache(userKey: string, cache: Map<number, RuleVisualStatusSnapshot>, language: Language = getLanguage()) {
  trimCache(cache); const st = getStorage(); if (!st) return;
  const entries: Record<string, RuleVisualStatusSnapshot> = {}; cache.forEach((s, id) => { entries[String(id)] = { ...s }; });
  try { st.setItem(sKey(userKey, language), JSON.stringify({ version: 1, entries })); if (language === "zh-CN") st.removeItem(legacyKey(userKey)); } catch {}
}

export const readRuleStatusSnapshot = (userId: unknown, ruleId: unknown): RuleVisualStatusSnapshot | null => { const id = normRule(ruleId), s = id ? getUserCache(userId).cache?.get(id) : undefined; return s ? { ...s } : null; };
export function readRuleStatusSnapshots(userId: unknown, ruleIds?: Iterable<number>) {
  const { cache } = getUserCache(userId), out = new Map<number, RuleVisualStatusSnapshot>(); if (!cache) return out;
  if (ruleIds === undefined) { cache.forEach((s, id) => out.set(id, { ...s })); return out; }
  for (const raw of ruleIds) { const id = normRule(raw), s = id ? cache.get(id) : undefined; if (s) out.set(id, { ...s }); }
  return out;
}
export function writeRuleStatusSnapshots(userId: unknown, snapshots: ReadonlyMap<number, SnapInput> | Iterable<readonly [number, SnapInput]>) {
  const { userKey, language, cache } = getUserCache(userId); if (!userKey || !cache) return 0;
  let written = 0;
  for (const [rawId, input] of snapshots instanceof Map ? snapshots.entries() : snapshots) {
    const rid = normRule(rawId); if (!rid || !input) continue;
    const now = Date.now(), snap = normSnap({ ...input, updatedAt: input.updatedAt ?? now }, now), cur = snap ? cache.get(rid) : undefined;
    if (!snap || (cur && cur.updatedAt > snap.updatedAt)) continue;
    cache.set(rid, snap); written++;
  }
  if (written > 0) persistCache(userKey, cache, language);
  return written;
}
export const writeRuleStatusSnapshot = (userId: unknown, ruleId: unknown, input: SnapInput) => normRule(ruleId) > 0 && writeRuleStatusSnapshots(userId, [[normRule(ruleId), input]]) > 0;
export function clearRuleStatusSnapshots(userId: unknown, ruleIds?: Iterable<number>) {
  const userKey = normUser(userId); if (!userKey) return 0;
  const st = getStorage(), rm = (l: Language) => { try { st?.removeItem(sKey(userKey, l)); if (l === "zh-CN") st?.removeItem(legacyKey(userKey)); } catch {} };
  if (ruleIds === undefined) {
    let removed = 0;
    for (const l of LANGS) { const sk = `${l}:${userKey}`; removed += mem.get(sk)?.size || 0; mem.delete(sk); loaded.delete(sk); rm(l); }
    return removed;
  }
  const ids = Array.from(ruleIds, normRule).filter((id) => id > 0), removedIds = new Set<number>();
  for (const l of LANGS) {
    const { cache } = getUserCache(userKey, l); if (!cache) continue;
    let changed = false; for (const id of ids) if (cache.delete(id)) { removedIds.add(id); changed = true; }
    if (cache.size === 0) { mem.delete(`${l}:${userKey}`); if (changed) rm(l); } else if (changed) persistCache(userKey, cache, l);
  }
  return removedIds.size;
}

const pTs = (p: Probe | null | undefined) => normTs(p?.latestLatencyAt);
const validP = (p: Probe | null | undefined) => !!p && pTs(p) > 0 && (p.latestLatencyIsTimeout === true || (p.latestLatencyMs != null && Number.isFinite(Number(p.latestLatencyMs)) && Number(p.latestLatencyMs) >= 0));
const freshP = (p: Probe, now: number) => { const t = pTs(p); return t > 0 && t <= now + LINK_PROBE_MAX_FUTURE_SKEW_MS && now - t <= LINK_PROBE_FRESH_MS; };
const afterInv = (b: Boundary | undefined, p: Probe | null | undefined) => validP(p) && (!b || (b.previousProbeAt > 0 ? pTs(p) > b.previousProbeAt : pTs(p) >= b.invalidatedAt));
export function updateRuleProbeCache(userId: unknown, probes: ReadonlyMap<number, Probe>) {
  const uk = normUser(userId); if (!uk) return;
  let cache = probesByUser.get(uk); const inv = invByUser.get(uk);
  for (const [rawId, probe] of probes) {
    const rid = normRule(rawId); if (!rid || !afterInv(inv?.get(rid), probe)) continue;
    if (!cache) setBounded(probesByUser, uk, cache = new Map(), 8);
    const cached = cache.get(rid); if (!cached || pTs(probe) >= pTs(cached)) setBounded(cache, rid, probe, 5_000);
  }
}
export function clearRuleProbeCache(userId: unknown, ruleIds: Iterable<number>) {
  const uk = normUser(userId); if (!uk) return;
  const cache = probesByUser.get(uk), now = Date.now(), invalidatedAt = Math.floor(now / 1000) * 1000;
  let inv = invByUser.get(uk);
  if (inv) for (const [id, b] of inv) if (now - b.invalidatedAt > LINK_PROBE_FRESH_MS) inv.delete(id);
  for (const rawId of ruleIds) {
    const rid = normRule(rawId); if (!rid) continue;
    const previousProbeAt = pTs(cache?.get(rid)); cache?.delete(rid);
    if (!inv) setBounded(invByUser, uk, inv = new Map(), 8);
    setBounded(inv, rid, { invalidatedAt, previousProbeAt }, 5_000);
  }
  if (cache?.size === 0) probesByUser.delete(uk); if (inv?.size === 0) invByUser.delete(uk);
}
export function resetRuleProbeCache(userId?: unknown) {
  if (userId === undefined) { probesByUser.clear(); invByUser.clear(); return; }
  const uk = normUser(userId); if (uk) { probesByUser.delete(uk); invByUser.delete(uk); }
}
export function hasRuleProbeAfterInvalidation(userId: unknown, ruleId: number, probe: Probe | null | undefined) {
  const uk = normUser(userId), rid = normRule(ruleId); if (!uk || !rid) return false;
  const inv = invByUser.get(uk), b = inv?.get(rid); if (!afterInv(b, probe)) return false;
  if (b) { inv?.delete(rid); if (inv?.size === 0) invByUser.delete(uk); }
  return true;
}
export function buildStableRuleProbeMap(userId: unknown, ruleIds: Iterable<number>, currentProbes: ReadonlyMap<number, Probe>, now = Date.now(), invalidatedRuleIds: ReadonlySet<number> = new Set()) {
  const uk = normUser(userId), cache = uk ? probesByUser.get(uk) : undefined, stable = new Map<number, Probe>();
  for (const rawId of ruleIds) {
    const rid = normRule(rawId); if (!rid || invalidatedRuleIds.has(rid)) continue;
    const cur = currentProbes.get(rid), cached = cache?.get(rid);
    if (validP(cur) && (!cached || pTs(cur) >= pTs(cached))) stable.set(rid, cur!);
    else if (cached && freshP(cached, now)) stable.set(rid, cached);
    else if (validP(cur)) stable.set(rid, cur!);
  }
  return stable;
}
