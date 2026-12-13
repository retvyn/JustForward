import { combineAgentProbeCounts, normalizeAgentProbeCounts, optionalAgentProbeCounts } from "../shared/agentDtos";
import { setBoundedMapValue } from "./boundedCache";

type AutoHopResult = { hopCount: number; generation: string; latencyMs: number | null; isTimeout: boolean; probeCount: number; probeSuccesses: number; recordedAt: number };

const byGroup = new Map<number, Map<number, AutoHopResult>>();
const AUTO_HOP_TTL_MS = 6 * 60 * 1000, AUTO_HOP_MAX_GROUPS = 10_000, AUTO_HOP_PRUNE_INTERVAL_MS = 60 * 1000;
let lastPrunedAt = 0;

function pruneExpiredGroups(now: number) {
  if (now - lastPrunedAt < AUTO_HOP_PRUNE_INTERVAL_MS) return;
  lastPrunedAt = now;
  for (const [id, hops] of byGroup) {
    for (const [idx, r] of hops) if (now - r.recordedAt > AUTO_HOP_TTL_MS) hops.delete(idx);
    if (!hops.size) byGroup.delete(id);
  }
}

export function clearForwardGroupAutoHopLatencyState(groupId: number) {
  const id = Number(groupId);
  if (Number.isInteger(id) && id > 0) byGroup.delete(id);
}

export function recordForwardGroupAutoHopLatency(input: {
  groupId: number; hopIndex: number; hopCount: number; latencyMs: number | null; isTimeout: boolean;
  probeCount?: number | null; probeSuccesses?: number | null; generation?: string | null;
}): null | { success: boolean; latencyMs: number | null; probeCount?: number; probeSuccesses?: number } {
  const groupId = Number(input.groupId), hopIndex = Number(input.hopIndex), hopCount = Number(input.hopCount);
  if (!Number.isFinite(groupId) || groupId <= 0 || !Number.isFinite(hopIndex) || hopIndex < 0 || !Number.isFinite(hopCount) || hopCount <= 0 || hopIndex >= hopCount) return null;
  const generation = String(input.generation || `legacy:${hopCount}`).slice(0, 1024), now = Date.now();
  pruneExpiredGroups(now);
  const hops = byGroup.get(groupId) || new Map<number, AutoHopResult>();
  setBoundedMapValue(byGroup, groupId, hops, AUTO_HOP_MAX_GROUPS);
  for (const [idx, r] of hops) if (r.hopCount !== hopCount || r.generation !== generation || now - r.recordedAt > AUTO_HOP_TTL_MS) hops.delete(idx);
  hops.set(hopIndex, { hopCount, generation, latencyMs: input.latencyMs, isTimeout: !!input.isTimeout, ...normalizeAgentProbeCounts(input, { legacyZeroAsSuccess: false }), recordedAt: now });
  if (hops.size < hopCount) return null;
  const results: AutoHopResult[] = [];
  for (let i = 0; i < hopCount; i++) {
    const r = hops.get(i);
    if (!r || r.hopCount !== hopCount || r.generation !== generation || now - r.recordedAt > AUTO_HOP_TTL_MS) return null;
    results.push(r);
  }
  const counts = combineAgentProbeCounts(results);
  const success = counts.probeSuccesses > 0 && results.every((r) => r.probeSuccesses > 0 && Number(r.latencyMs || 0) > 0);
  return { success, latencyMs: success ? results.reduce((s, r) => s + Number(r.latencyMs || 0), 0) : null, ...optionalAgentProbeCounts(counts, success) };
}
