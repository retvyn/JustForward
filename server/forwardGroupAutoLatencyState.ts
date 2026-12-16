import { performance } from "node:perf_hooks";
import { combineAgentProbeCounts, normalizeAgentProbeCounts, optionalAgentProbeCounts } from "../shared/agentDtos";
import { setBoundedMapValue } from "./boundedCache";
import { registerDatabaseCloseHook } from "./dbRuntime";

type AutoHopResult = { hopCount: number; generation: string; latencyMs: number | null; isTimeout: boolean; probeCount: number; probeSuccesses: number; recordedMono: number };

const byGroup = new Map<number, Map<number, AutoHopResult>>();
const AUTO_HOP_TTL_MS = 6 * 60 * 1000, AUTO_HOP_MAX_GROUPS = 10_000, AUTO_HOP_PRUNE_INTERVAL_MS = 60 * 1000, MAX_HOP_COUNT = 256;
let lastPrunedMono = -Infinity;
let sweepTimer: ReturnType<typeof setInterval> | null = null;
const stopSweepTimer = () => { if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; } };
const ensureSweepTimer = () => {
  if (sweepTimer) return;
  sweepTimer = setInterval(() => pruneExpiredGroups(performance.now(), true), 60_000);
  sweepTimer.unref?.();
};

function pruneExpiredGroups(nowMono: number, force = false) {
  if (!force && nowMono - lastPrunedMono < AUTO_HOP_PRUNE_INTERVAL_MS) return;
  lastPrunedMono = nowMono;
  for (const [id, hops] of byGroup) {
    for (const [idx, r] of hops) if (nowMono - r.recordedMono > AUTO_HOP_TTL_MS) hops.delete(idx);
    if (!hops.size) byGroup.delete(id);
  }
  if (byGroup.size === 0) stopSweepTimer();
}

export function clearForwardGroupAutoHopLatencyState(groupId: number) {
  const id = Number(groupId);
  if (Number.isInteger(id) && id > 0) byGroup.delete(id);
  if (byGroup.size === 0) stopSweepTimer();
}
export function clearAllForwardGroupAutoHopLatencyState() { byGroup.clear(); lastPrunedMono = -Infinity; stopSweepTimer(); }
export const getForwardGroupAutoLatencyStats = () => ({ groups: byGroup.size, sweepTimerActive: sweepTimer !== null });
registerDatabaseCloseHook(clearAllForwardGroupAutoHopLatencyState);

export function recordForwardGroupAutoHopLatency(input: {
  groupId: number; hopIndex: number; hopCount: number; latencyMs: number | null; isTimeout: boolean;
  probeCount?: number | null; probeSuccesses?: number | null; generation?: string | null;
}): null | { success: boolean; latencyMs: number | null; probeCount?: number; probeSuccesses?: number } {
  const groupId = Number(input.groupId), hopIndex = Number(input.hopIndex), hopCount = Number(input.hopCount);
  if (!Number.isInteger(groupId) || groupId <= 0 || !Number.isInteger(hopIndex) || hopIndex < 0 || !Number.isInteger(hopCount) || hopCount <= 0 || hopCount > MAX_HOP_COUNT || hopIndex >= hopCount) return null;
  const generation = String(input.generation || `legacy:${hopCount}`).slice(0, 1024), nowMono = performance.now();
  pruneExpiredGroups(nowMono);
  const hops = byGroup.get(groupId) || new Map<number, AutoHopResult>();
  setBoundedMapValue(byGroup, groupId, hops, AUTO_HOP_MAX_GROUPS);
  ensureSweepTimer();
  for (const [idx, r] of hops) if (r.hopCount !== hopCount || r.generation !== generation || nowMono - r.recordedMono > AUTO_HOP_TTL_MS) hops.delete(idx);
  hops.set(hopIndex, { hopCount, generation, latencyMs: input.latencyMs, isTimeout: !!input.isTimeout, ...normalizeAgentProbeCounts(input, { legacyZeroAsSuccess: false }), recordedMono: nowMono });
  if (hops.size < hopCount) return null;
  const results: AutoHopResult[] = [];
  for (let i = 0; i < hopCount; i++) {
    const r = hops.get(i);
    if (!r || r.hopCount !== hopCount || r.generation !== generation || nowMono - r.recordedMono > AUTO_HOP_TTL_MS) return null;
    results.push(r);
  }
  const counts = combineAgentProbeCounts(results);
  const success = counts.probeSuccesses > 0 && results.every((r) => r.probeSuccesses > 0 && Number(r.latencyMs || 0) > 0);
  return { success, latencyMs: success ? results.reduce((s, r) => s + Number(r.latencyMs || 0), 0) : null, ...optionalAgentProbeCounts(counts, success) };
}
