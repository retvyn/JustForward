import { combineAgentProbeCounts, normalizeAgentProbeCounts, optionalAgentProbeCounts } from "../shared/agentDtos";
import { setBoundedMapValue } from "./boundedCache";

export type TunnelAutoHopDetail = { hopIndex: number; hopCount: number; fromHostId: number | null; toHostId: number | null; latencyMs: number | null; isTimeout: boolean; probeCount?: number; probeSuccesses?: number; recordedAt: number };
type AutoHopResult = TunnelAutoHopDetail & { generation: string };

const byTunnel = new Map<string, Map<number, AutoHopResult>>(), TTL_MS = 360_000, MAX_PATHS = 10_000, PRUNE_MS = 60_000;
let lastPrunedAt = 0;
const pathKeyFor = (tid: number, pk?: string | null) => `${tid}:${String(pk || "default").trim().toLowerCase() || "default"}`;
const posHostId = (v: unknown) => (Number.isInteger(Number(v)) && Number(v) > 0 ? Number(v) : null);
const attachCounts = <T extends { success: boolean; latencyMs: number | null }>(agg: T, rows: AutoHopResult[]) => ({ ...agg, ...optionalAgentProbeCounts(combineAgentProbeCounts(rows), agg.success) });
function pruneExpired(now: number) {
  if (now - lastPrunedAt < PRUNE_MS) return;
  lastPrunedAt = now;
  for (const [k, hops] of byTunnel) { for (const [i, r] of hops) if (now - r.recordedAt > TTL_MS) hops.delete(i); if (!hops.size) byTunnel.delete(k); }
}
export function clearTunnelAutoHopLatencyState(tunnelId: number) {
  if (!Number.isInteger(Number(tunnelId)) || Number(tunnelId) <= 0) return;
  const p = `${Number(tunnelId)}:`; for (const k of byTunnel.keys()) if (k.startsWith(p)) byTunnel.delete(k);
}
function cleanupHops(stateKey: string, hopCount: number, gen: string, now: number) {
  const hops = byTunnel.get(stateKey); if (!hops) return;
  for (const [i, r] of hops) if (i >= hopCount || r.hopCount !== hopCount || r.generation !== gen || now - r.recordedAt > TTL_MS) hops.delete(i);
  if (!hops.size) byTunnel.delete(stateKey);
}
function aggregateHops(stateKey: string, hopCount: number, gen: string, now: number, earlyFail = false) {
  cleanupHops(stateKey, hopCount, gen, now);
  const hops = byTunnel.get(stateKey); if (!hops) return null;
  const okHop = (r: AutoHopResult) => (r.probeSuccesses ?? (r.isTimeout ? 0 : 1)) > 0 && Number(r.latencyMs || 0) > 0;
  if (earlyFail && Array.from(hops.values()).some((r) => r.generation === gen && now - r.recordedAt <= TTL_MS && !okHop(r))) return attachCounts({ success: false, latencyMs: null }, Array.from(hops.values()));
  const res: AutoHopResult[] = [];
  for (let i = 0; i < hopCount; i++) { const r = hops.get(i); if (!r || r.hopCount !== hopCount || r.generation !== gen || now - r.recordedAt > TTL_MS) return null; res.push(r); }
  const success = combineAgentProbeCounts(res).probeSuccesses > 0 && res.every(okHop);
  return attachCounts({ success, latencyMs: success ? res.reduce((s, r) => s + Number(r.latencyMs || 0), 0) : null }, res);
}
export function recordTunnelAutoHopLatency(input: { tunnelId: number; hopIndex: number; hopCount: number; latencyMs: number | null; isTimeout: boolean; generation?: string | null; pathKey?: string | null; allowEarlyFailure?: boolean; fromHostId?: number | null; toHostId?: number | null; probeCount?: number | null; probeSuccesses?: number | null }): null | { success: boolean; latencyMs: number | null; probeCount?: number; probeSuccesses?: number } {
  const tid = Number(input.tunnelId), hi = Number(input.hopIndex), hc = Number(input.hopCount);
  if (!Number.isFinite(tid) || tid <= 0 || !Number.isFinite(hi) || hi < 0 || !Number.isFinite(hc) || hc <= 0 || hi >= hc) return null;
  const gen = String(input.generation || `legacy:${hc}`).slice(0, 1024), key = pathKeyFor(tid, input.pathKey), now = Date.now();
  pruneExpired(now);
  const hops = byTunnel.get(key) || new Map<number, AutoHopResult>();
  setBoundedMapValue(byTunnel, key, hops, MAX_PATHS);
  for (const [i, r] of hops) if (r.hopCount !== hc || r.generation !== gen || now - r.recordedAt > TTL_MS) hops.delete(i);
  hops.set(hi, { hopIndex: hi, hopCount: hc, generation: gen, fromHostId: posHostId(input.fromHostId), toHostId: posHostId(input.toHostId), latencyMs: input.latencyMs, isTimeout: !!input.isTimeout, ...normalizeAgentProbeCounts(input, { legacyZeroAsSuccess: false }), recordedAt: now });
  return aggregateHops(key, hc, gen, now, !!input.allowEarlyFailure);
}
export function getTunnelAutoHopAggregate(tunnelId: number, hopCount: number, generation?: string, pathKey?: string | null, allowEarlyFailure = false) {
  const id = Number(tunnelId), c = Number(hopCount); if (!Number.isFinite(id) || id <= 0 || !Number.isFinite(c) || c <= 0) return null;
  const key = pathKeyFor(id, pathKey);
  return aggregateHops(key, c, String(generation || byTunnel.get(key)?.get(0)?.generation || `legacy:${c}`), Date.now(), allowEarlyFailure);
}
export function getTunnelAutoHopDetails(input: { tunnelId: number; hopCount: number; generation?: string | null; pathKey?: string | null; referenceAt?: number | Date | null; maxAgeMs?: number }) {
  const tid = Number(input.tunnelId), hc = Number(input.hopCount); if (!Number.isInteger(tid) || tid <= 0 || !Number.isInteger(hc) || hc <= 0) return null;
  const key = pathKeyFor(tid, input.pathKey), hops = byTunnel.get(key); if (!hops) return null;
  const gen = String(input.generation || hops.get(0)?.generation || `legacy:${hc}`).slice(0, 1024), now = Date.now();
  cleanupHops(key, hc, gen, now);
  const ref = byTunnel.get(key); if (!ref) return null;
  const refAt = input.referenceAt instanceof Date ? input.referenceAt.getTime() : Number(input.referenceAt || 0), maxAge = Math.max(1_000, Number(input.maxAgeMs || TTL_MS)), details: TunnelAutoHopDetail[] = [];
  for (let i = 0; i < hc; i += 1) {
    const r = ref.get(i); if (!r || r.hopCount !== hc || r.generation !== gen || now - r.recordedAt > maxAge || (refAt > 0 && Math.abs(r.recordedAt - refAt) > 30_000)) return null;
    details.push({ hopIndex: r.hopIndex, hopCount: r.hopCount, fromHostId: r.fromHostId, toHostId: r.toHostId, latencyMs: r.latencyMs, isTimeout: r.isTimeout, recordedAt: r.recordedAt, ...(r.probeCount !== 1 || r.probeSuccesses !== (r.isTimeout ? 0 : 1) ? { probeCount: r.probeCount, probeSuccesses: r.probeSuccesses } : {}) });
  }
  return details;
}
