import { LINK_PROBE_FRESH_MS, LINK_PROBE_MAX_FUTURE_SKEW_MS } from "@shared/linkProbePolicy";

export type RuleProbeSummary = { latestLatencyMs?: number | null; latestLatencyIsTimeout?: boolean; latestLatencyAt?: Date | string | number | null };
type InvalidationBoundary = { invalidatedAt: number; previousProbeAt: number };

const probesByUser = new Map<string, Map<number, RuleProbeSummary>>();
const invalidationsByUser = new Map<string, Map<number, InvalidationBoundary>>();
const userCacheKey = (u: unknown) => (u == null ? null : String(u).trim() || null);
const validRuleId = (v: unknown) => (Number.isInteger(Number(v)) && Number(v) > 0 ? Number(v) : 0);
function timestampMillis(v: unknown) {
  if (v instanceof Date) return v.getTime();
  const n = typeof v === "number" ? v : (typeof v === "string" && v.trim() ? Number(v) : Number.NaN);
  if (Number.isFinite(n)) return n > 0 && n < 1e12 ? n * 1000 : n;
  const ts = new Date(String(v || "")).getTime();
  return Number.isFinite(ts) ? ts : 0;
}
const probeTs = (p: RuleProbeSummary | null | undefined) => timestampMillis(p?.latestLatencyAt);
const isValidProbe = (p: RuleProbeSummary | null | undefined) => !!p && probeTs(p) > 0 && (p.latestLatencyIsTimeout === true || (p.latestLatencyMs != null && Number.isFinite(Number(p.latestLatencyMs)) && Number(p.latestLatencyMs) >= 0));
const isFreshProbe = (p: RuleProbeSummary, now: number) => { const t = probeTs(p); return t > 0 && t <= now + LINK_PROBE_MAX_FUTURE_SKEW_MS && now - t <= LINK_PROBE_FRESH_MS; };
const isAfterInvalidation = (b: InvalidationBoundary | undefined, p: RuleProbeSummary | null | undefined) =>
  isValidProbe(p) && (!b || (b.previousProbeAt > 0 ? probeTs(p) > b.previousProbeAt : probeTs(p) >= b.invalidatedAt));

export function updateRuleProbeCache(userId: unknown, probes: ReadonlyMap<number, RuleProbeSummary>) {
  const uk = userCacheKey(userId); if (!uk) return;
  let cache = probesByUser.get(uk);
  const inv = invalidationsByUser.get(uk);
  for (const [rawId, probe] of probes) {
    const rid = validRuleId(rawId);
    if (!rid || !isAfterInvalidation(inv?.get(rid), probe)) continue;
    if (!cache) probesByUser.set(uk, cache = new Map());
    const cached = cache.get(rid);
    if (!cached || probeTs(probe) >= probeTs(cached)) cache.set(rid, probe);
  }
}

export function clearRuleProbeCache(userId: unknown, ruleIds: Iterable<number>) {
  const uk = userCacheKey(userId); if (!uk) return;
  const cache = probesByUser.get(uk), invalidatedAt = Math.floor(Date.now() / 1000) * 1000;
  let inv = invalidationsByUser.get(uk);
  for (const rawId of ruleIds) {
    const rid = validRuleId(rawId); if (!rid) continue;
    const previousProbeAt = probeTs(cache?.get(rid));
    cache?.delete(rid);
    if (!inv) invalidationsByUser.set(uk, inv = new Map());
    inv.set(rid, { invalidatedAt, previousProbeAt });
  }
  if (cache?.size === 0) probesByUser.delete(uk);
}

export function hasRuleProbeAfterInvalidation(userId: unknown, ruleId: number, probe: RuleProbeSummary | null | undefined) {
  const uk = userCacheKey(userId), rid = validRuleId(ruleId);
  if (!uk || !rid) return false;
  const inv = invalidationsByUser.get(uk), boundary = inv?.get(rid);
  if (!isAfterInvalidation(boundary, probe)) return false;
  if (boundary) { inv?.delete(rid); if (inv?.size === 0) invalidationsByUser.delete(uk); }
  return true;
}

export function buildStableRuleProbeMap(userId: unknown, ruleIds: Iterable<number>, currentProbes: ReadonlyMap<number, RuleProbeSummary>, now = Date.now(), invalidatedRuleIds: ReadonlySet<number> = new Set<number>()) {
  const uk = userCacheKey(userId), cache = uk ? probesByUser.get(uk) : undefined, stable = new Map<number, RuleProbeSummary>();
  for (const rawId of ruleIds) {
    const rid = validRuleId(rawId); if (!rid || invalidatedRuleIds.has(rid)) continue;
    const cur = currentProbes.get(rid), cached = cache?.get(rid);
    if (isValidProbe(cur) && (!cached || probeTs(cur) >= probeTs(cached))) stable.set(rid, cur!);
    else if (cached && isFreshProbe(cached, now)) stable.set(rid, cached);
    else if (isValidProbe(cur)) stable.set(rid, cur!);
  }
  return stable;
}
