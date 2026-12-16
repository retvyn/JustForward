import { getLanguage, type Language } from "@/i18n";

export const RULE_STATUS_CACHE_VERSION = 1;
export const RULE_STATUS_CACHE_STORAGE_PREFIX = "justforward.rules.visualStatus.v1.";
export type RuleVisualStatusState = "disabled" | "running" | "pending" | "error";
export type RuleVisualStatusSnapshot = { state: RuleVisualStatusState; title: string; updatedAt: number };
export type RuleVisualStatusSnapshotInput = { state: RuleVisualStatusState; title?: unknown; updatedAt?: unknown };

const VALID_STATES = new Set<RuleVisualStatusState>(["disabled", "running", "pending", "error"]);
const LANGS: readonly Language[] = ["zh-CN", "en"];
const MAX_SCOPES = 16;
const memByScope = new Map<string, Map<number, RuleVisualStatusSnapshot>>(), loadedScopes = new Set<string>();
const normUser = (v: unknown) => (v == null ? null : String(v).trim() || null);
const normRule = (v: unknown) => { const n = Number(v); return Number.isInteger(n) && n > 0 ? n : 0; };
const scopeOf = (u: string, l: Language) => `${l}:${u}`;
const sKey = (u: string, l: Language) => `${RULE_STATUS_CACHE_STORAGE_PREFIX}${l}.${encodeURIComponent(u)}`;
const legacyKey = (u: string) => `${RULE_STATUS_CACHE_STORAGE_PREFIX}${encodeURIComponent(u)}`;
const getStorage = (): Storage | null => { if (typeof window === "undefined") return null; try { return window.localStorage || null; } catch { return null; } };

function normTs(value: unknown, fallback = 0) {
  if (value instanceof Date) { const t = value.getTime(); return Number.isFinite(t) && t > 0 ? t : fallback; }
  if (typeof value === "number" && Number.isFinite(value)) return value <= 0 ? fallback : value < 1e12 ? value * 1000 : value;
  if (typeof value === "string" && value.trim()) {
    const n = Number(value); if (Number.isFinite(n) && n > 0) return n < 1e12 ? n * 1000 : n;
    const p = new Date(value).getTime(); return Number.isFinite(p) && p > 0 ? p : fallback;
  }
  return fallback;
}
export function normalizeRuleStatusSnapshot(value: unknown, fallbackUpdatedAt = 0): RuleVisualStatusSnapshot | null {
  if (!value || typeof value !== "object") return null;
  const src = value as Record<string, unknown>, state = String(src.state || "").trim().toLowerCase() as RuleVisualStatusState;
  const updatedAt = VALID_STATES.has(state) ? normTs(src.updatedAt, fallbackUpdatedAt) : 0;
  return updatedAt ? { state, title: String(src.title ?? "").slice(0, 512), updatedAt } : null;
}
function trimCache(cache: Map<number, RuleVisualStatusSnapshot>) {
  if (cache.size <= 2000) return;
  const keep = Array.from(cache.entries()).sort(([, a], [, b]) => b.updatedAt - a.updatedAt).slice(0, 2000);
  cache.clear(); keep.forEach(([id, s]) => cache.set(id, s));
}
function getUserCache(userId: unknown, language: Language = getLanguage()) {
  const userKey = normUser(userId);
  if (!userKey) return { userKey: null, language, cache: null as Map<number, RuleVisualStatusSnapshot> | null };
  const sk = scopeOf(userKey, language);
  let cache = memByScope.get(sk);
  if (!cache) {
    while (memByScope.size >= MAX_SCOPES) {
      const oldest = memByScope.keys().next().value;
      if (oldest === undefined) break;
      memByScope.delete(oldest);
      loadedScopes.delete(oldest);
    }
    memByScope.set(sk, cache = new Map());
  }
  if (!loadedScopes.has(sk)) {
    loadedScopes.add(sk);
    try {
      const st = getStorage(), raw = st?.getItem(sKey(userKey, language)) ?? (language === "zh-CN" ? st?.getItem(legacyKey(userKey)) : null);
      if (raw && raw.length <= 512_000) {
        const parsed = JSON.parse(raw) as Record<string, any>, entries = parsed?.entries && typeof parsed.entries === "object" ? parsed.entries : parsed;
        if (entries && typeof entries === "object" && !Array.isArray(entries)) {
          for (const [k, v] of Object.entries(entries)) {
            const rid = normRule(k), snap = normalizeRuleStatusSnapshot(v), cur = rid ? cache.get(rid) : undefined;
            if (rid && snap && (!cur || snap.updatedAt > cur.updatedAt)) cache.set(rid, snap);
          }
          trimCache(cache);
        }
      }
    } catch {}
  }
  return { userKey, language, cache };
}
function persistCache(userKey: string, cache: Map<number, RuleVisualStatusSnapshot>, language: Language = getLanguage()) {
  trimCache(cache);
  const st = getStorage(); if (!st) return;
  const entries: Record<string, RuleVisualStatusSnapshot> = {};
  cache.forEach((s, id) => { entries[String(id)] = { ...s }; });
  try { st.setItem(sKey(userKey, language), JSON.stringify({ version: RULE_STATUS_CACHE_VERSION, entries })); if (language === "zh-CN") st.removeItem(legacyKey(userKey)); } catch {}
}

export function readRuleStatusSnapshot(userId: unknown, ruleId: unknown): RuleVisualStatusSnapshot | null {
  const id = normRule(ruleId), snap = id ? getUserCache(userId).cache?.get(id) : undefined;
  return snap ? { ...snap } : null;
}
export function readRuleStatusSnapshots(userId: unknown, ruleIds?: Iterable<number>): Map<number, RuleVisualStatusSnapshot> {
  const { cache } = getUserCache(userId), out = new Map<number, RuleVisualStatusSnapshot>();
  if (!cache) return out;
  if (ruleIds === undefined) { cache.forEach((s, id) => out.set(id, { ...s })); return out; }
  for (const rawId of ruleIds) { const id = normRule(rawId), s = id ? cache.get(id) : undefined; if (s) out.set(id, { ...s }); }
  return out;
}
export function writeRuleStatusSnapshots(userId: unknown, snapshots: ReadonlyMap<number, RuleVisualStatusSnapshotInput> | Iterable<readonly [number, RuleVisualStatusSnapshotInput]>): number {
  const { userKey, language, cache } = getUserCache(userId);
  if (!userKey || !cache) return 0;
  let written = 0;
  for (const [rawId, input] of snapshots instanceof Map ? snapshots.entries() : snapshots) {
    const rid = normRule(rawId); if (!rid || !input) continue;
    const now = Date.now(), snap = normalizeRuleStatusSnapshot({ ...input, updatedAt: input.updatedAt ?? now }, now), cur = snap ? cache.get(rid) : undefined;
    if (!snap || (cur && cur.updatedAt > snap.updatedAt)) continue;
    cache.set(rid, snap); written++;
  }
  if (written > 0) persistCache(userKey, cache, language);
  return written;
}
export const writeRuleStatusSnapshot = (userId: unknown, ruleId: unknown, input: RuleVisualStatusSnapshotInput): boolean => normRule(ruleId) > 0 && writeRuleStatusSnapshots(userId, [[normRule(ruleId), input]]) > 0;
export function clearRuleStatusSnapshots(userId: unknown, ruleIds?: Iterable<number>): number {
  const userKey = normUser(userId); if (!userKey) return 0;
  const st = getStorage();
  const rmStorage = (l: Language) => { try { st?.removeItem(sKey(userKey, l)); if (l === "zh-CN") st?.removeItem(legacyKey(userKey)); } catch {} };
  if (ruleIds === undefined) {
    let removed = 0;
    for (const l of LANGS) { const sk = scopeOf(userKey, l); removed += memByScope.get(sk)?.size || 0; memByScope.delete(sk); loadedScopes.delete(sk); rmStorage(l); }
    return removed;
  }
  const ids = Array.from(ruleIds, normRule).filter((id) => id > 0), removedIds = new Set<number>();
  for (const l of LANGS) {
    const { cache } = getUserCache(userKey, l); if (!cache) continue;
    let changed = false;
    for (const id of ids) if (cache.delete(id)) { removedIds.add(id); changed = true; }
    if (cache.size === 0) { memByScope.delete(scopeOf(userKey, l)); if (changed) rmStorage(l); } else if (changed) persistCache(userKey, cache, l);
  }
  return removedIds.size;
}
