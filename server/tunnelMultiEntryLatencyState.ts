import { performance } from "node:perf_hooks";
import { combineAgentProbeCounts, normalizeAgentProbeCounts, optionalAgentProbeCounts } from "../shared/agentDtos";
import { setBoundedMapValue } from "./boundedCache";
import { registerDatabaseCloseHook } from "./dbRuntime";

export type TunnelEntryLatencyDetail = { hostId: number; label: string; latencyMs: number | null; isTimeout: boolean; probeCount?: number; probeSuccesses?: number };
export type TunnelMultiEntryHopDetail = { hopIndex: number; hopCount: number; fromHostId: number | null; toHostId: number | null; latencyMs: number | null; isTimeout: boolean; probeCount?: number; probeSuccesses?: number; recordedAt: number };
export type TunnelMultiEntryLatencyAggregate = { success: boolean; partial: boolean; latencyMs: number | null; details: TunnelEntryLatencyDetail[]; probeCount?: number; probeSuccesses?: number };
type ProbeResult = { latencyMs: number | null; isTimeout: boolean; label: string; fromHostId: number; toHostId: number | null; hopIndex: number; probeCount: number; probeSuccesses: number; recordedAt: number; recordedMono: number };
type MultiEntryPathState = { generation: string; hopCount: number; expectedEntryHostIds: number[]; entryHops: Map<number, ProbeResult>; sharedHops: Map<number, ProbeResult>; createdMono: number; updatedMono: number };
type MultiEntryLookupInput = { tunnelId: number; expectedEntryHostIds: number[]; hopCount: number; generation?: string | null; pathKey?: string | null };

const states = new Map<string, MultiEntryPathState>(), TTL_MS = 6 * 60_000, WARMUP_MS = 2 * 60_000, PRUNE_MS = 60_000, MAX_STATES = 10_000, MAX_HOPS = 256, MAX_ENTRIES = 256;
let lastPrunedMono = -Infinity;
let sweepTimer: ReturnType<typeof setInterval> | null = null;
const stopSweepTimer = () => { if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; } };
const ensureSweepTimer = () => {
  if (sweepTimer) return;
  sweepTimer = setInterval(() => pruneStates(performance.now(), true), 60_000);
  sweepTimer.unref?.();
};
const normIds = (v: number[]) => Array.from(new Set((v || []).map(Number).filter((n) => Number.isInteger(n) && n > 0))).sort((a, b) => a - b);
const stateKey = (tid: number, pk?: string | null) => `${tid}:${(String(pk || "default").trim().toLowerCase() || "default").slice(0, 128)}`;
const okRes = (r: ProbeResult | undefined) => !!r && r.probeSuccesses > 0 && Number(r.latencyMs || 0) > 0;
const pruneMap = <K, V>(m: Map<K, V>, nowMono: number, ts: (v: V) => number) => { for (const [k, v] of m) if (nowMono - ts(v) > TTL_MS) m.delete(k); };
const pruneStates = (nowMono: number, force = false) => {
  if (!force && nowMono - lastPrunedMono < PRUNE_MS) return;
  lastPrunedMono = nowMono;
  pruneMap(states, nowMono, (s) => s.updatedMono);
  if (states.size === 0) stopSweepTimer();
};
const cleanResults = (s: MultiEntryPathState, nowMono: number) => { pruneMap(s.entryHops, nowMono, (r) => r.recordedMono); pruneMap(s.sharedHops, nowMono, (r) => r.recordedMono); };

export function clearTunnelMultiEntryLatencyState(tunnelId: number) {
  if (!Number.isInteger(Number(tunnelId)) || Number(tunnelId) <= 0) return;
  const p = `${Number(tunnelId)}:`; for (const k of states.keys()) if (k.startsWith(p)) states.delete(k);
  if (states.size === 0) stopSweepTimer();
}
export function clearAllTunnelMultiEntryLatencyState() { states.clear(); lastPrunedMono = -Infinity; stopSweepTimer(); }
export const getTunnelMultiEntryLatencyStats = () => ({ states: states.size, sweepTimerActive: sweepTimer !== null });
registerDatabaseCloseHook(clearAllTunnelMultiEntryLatencyState);

function repCounts(details: Array<{ probeCount?: number; probeSuccesses?: number; isTimeout: boolean }>, fb: ProbeResult[] = []) {
  const ok = details.map((d) => normalizeAgentProbeCounts(d, { legacyZeroAsSuccess: false })).filter((c) => c.probeSuccesses > 0).sort((a, b) => b.probeSuccesses / b.probeCount - a.probeSuccesses / a.probeCount);
  return ok.length ? ok[0] : combineAgentProbeCounts(fb);
}
function aggregateState(state: MultiEntryPathState, nowMono: number): TunnelMultiEntryLatencyAggregate | null {
  cleanResults(state, nowMono);
  const shared: ProbeResult[] = [];
  for (let i = 1; i < state.hopCount; i += 1) { const s = state.sharedHops.get(i); if (!s) return null; shared.push(s); }
  const sharedFailed = shared.some((s) => !okRes(s)), sharedLat = shared.reduce((sum, s) => sum + Number(s.latencyMs || 0), 0), sharedCounts = combineAgentProbeCounts(shared);
  const details: TunnelEntryLatencyDetail[] = state.expectedEntryHostIds.flatMap((hostId) => {
    const entry = state.entryHops.get(hostId); if (!entry && !sharedFailed) return [];
    const success = !sharedFailed && okRes(entry), counts = entry ? combineAgentProbeCounts([entry, ...shared]) : { probeCount: sharedCounts.probeCount, probeSuccesses: 0 };
    return [{ hostId, label: entry?.label || `入口 ${hostId}`, latencyMs: success ? Number(entry?.latencyMs || 0) + sharedLat : null, isTimeout: !success, ...optionalAgentProbeCounts(counts, success) }];
  });
  const ok = details.filter((d) => !d.isTimeout && Number(d.latencyMs || 0) > 0);
  if (ok.length) return { success: true, partial: ok.length < state.expectedEntryHostIds.length, latencyMs: Math.max(...ok.map((d) => Number(d.latencyMs))), details, ...optionalAgentProbeCounts(repCounts(ok), true) };
  if (sharedFailed || details.length === state.expectedEntryHostIds.length) return { success: false, partial: false, latencyMs: null, details, ...optionalAgentProbeCounts(repCounts([], [...state.entryHops.values(), ...shared]), false) };
  return null;
}

export function recordTunnelMultiEntryLatency(input: { tunnelId: number; sourceHostId: number; sourceLabel?: string | null; expectedEntryHostIds: number[]; hopIndex: number; hopCount: number; latencyMs: number | null; isTimeout: boolean; generation?: string | null; pathKey?: string | null; toHostId?: number | null; probeCount?: number | null; probeSuccesses?: number | null }): TunnelMultiEntryLatencyAggregate | null {
  const tid = Number(input.tunnelId), sid = Number(input.sourceHostId), hi = Number(input.hopIndex), hc = Number(input.hopCount), expected = normIds(input.expectedEntryHostIds);
  if (!Number.isInteger(tid) || tid <= 0 || !Number.isInteger(sid) || sid <= 0 || !Number.isInteger(hi) || hi < 0 || !Number.isInteger(hc) || hc <= 0 || hc > MAX_HOPS || hi >= hc || expected.length < 2 || expected.length > MAX_ENTRIES || (hi === 0 && !expected.includes(sid))) return null;
  const gen = String(input.generation || `legacy:${hc}`).slice(0, 1024), key = stateKey(tid, input.pathKey), now = Date.now(), nowMono = performance.now();
  pruneStates(nowMono);
  let state = states.get(key);
  if (state && nowMono - state.updatedMono > TTL_MS) { states.delete(key); state = undefined; }
  if (!state || state.generation !== gen || state.hopCount !== hc || state.expectedEntryHostIds.join(",") !== expected.join(",")) {
    state = { generation: gen, hopCount: hc, expectedEntryHostIds: expected, entryHops: new Map(), sharedHops: new Map(), createdMono: nowMono, updatedMono: nowMono };
    setBoundedMapValue(states, key, state, MAX_STATES);
    ensureSweepTimer();
  }
  cleanResults(state, nowMono);
  const latencyMs = typeof input.latencyMs === "number" && input.latencyMs > 0 ? input.latencyMs : null, isTimeout = !!input.isTimeout || latencyMs === null, toId = Number(input.toHostId);
  const res: ProbeResult = { latencyMs, isTimeout, label: String(input.sourceLabel || "").trim().slice(0, 96), fromHostId: sid, toHostId: Number.isInteger(toId) && toId > 0 ? toId : null, hopIndex: hi, ...normalizeAgentProbeCounts({ ...input, isTimeout }, { legacyZeroAsSuccess: false }), recordedAt: now, recordedMono: nowMono };
  if (hi === 0) state.entryHops.set(sid, res); else state.sharedHops.set(hi, res);
  state.updatedMono = nowMono;
  return aggregateState(state, nowMono);
}
function matchState(input: MultiEntryLookupInput, defaultExisting = false) {
  const tid = Number(input.tunnelId), hc = Number(input.hopCount), expected = normIds(input.expectedEntryHostIds);
  if (!Number.isInteger(tid) || tid <= 0 || !Number.isInteger(hc) || hc <= 0 || hc > MAX_HOPS || expected.length < 2 || expected.length > MAX_ENTRIES) return null;
  const key = stateKey(tid, input.pathKey), state = states.get(key); if (!state) return null;
  const gen = String(input.generation || (defaultExisting ? state.generation : `legacy:${hc}`)).slice(0, 1024);
  return state.generation !== gen || state.hopCount !== hc || state.expectedEntryHostIds.join(",") !== expected.join(",") ? null : { key, nowMono: performance.now(), state, expected, hc };
}
export function getTunnelMultiEntryLatency(input: MultiEntryLookupInput): TunnelMultiEntryLatencyAggregate | null {
  const m = matchState(input); if (!m) return null;
  if (m.nowMono - m.state.updatedMono > TTL_MS) { states.delete(m.key); if (states.size === 0) stopSweepTimer(); return null; }
  return aggregateState(m.state, m.nowMono);
}
export const tunnelMultiEntryProbeWarmingUp = (input: { tunnelId: number; pathKey?: string | null }) => { const s = states.get(stateKey(input.tunnelId, input.pathKey)); return !!s && performance.now() - s.createdMono < WARMUP_MS; };
export function getTunnelMultiEntryHopDetails(input: MultiEntryLookupInput & { referenceAt?: number | Date | null; maxAgeMs?: number }) {
  pruneStates(performance.now());
  const m = matchState(input, true); if (!m) return null;
  if (m.nowMono - m.state.updatedMono > TTL_MS) { states.delete(m.key); if (states.size === 0) stopSweepTimer(); return null; }
  const { nowMono, state, expected, hc } = m; cleanResults(state, nowMono);
  const refAt = input.referenceAt instanceof Date ? input.referenceAt.getTime() : Number(input.referenceAt || 0), maxAge = Math.max(1_000, Number(input.maxAgeMs || TTL_MS));
  const fresh = (r: ProbeResult) => nowMono - r.recordedMono <= maxAge && (refAt <= 0 || Math.abs(r.recordedAt - refAt) <= maxAge);
  const toHop = (hi: number, f: number | null, t: number | null, s: ProbeResult): TunnelMultiEntryHopDetail => ({ hopIndex: hi, hopCount: hc, fromHostId: f, toHostId: t, latencyMs: s.latencyMs, isTimeout: s.isTimeout, recordedAt: s.recordedAt, ...(s.probeCount !== 1 || s.probeSuccesses !== (s.isTimeout ? 0 : 1) ? { probeCount: s.probeCount, probeSuccesses: s.probeSuccesses } : {}) });
  const sharedFirst = state.sharedHops.get(1)?.fromHostId || null, details: TunnelMultiEntryHopDetail[] = [];
  for (const hid of expected) { const e = state.entryHops.get(hid); if (e && fresh(e)) details.push(toHop(0, hid, e.toHostId || sharedFirst, e)); }
  for (let i = 1; i < hc; i += 1) { const s = state.sharedHops.get(i); if (s && fresh(s)) details.push(toHop(i, s.fromHostId || null, s.toHostId || null, s)); }
  return details.length ? details : null;
}
