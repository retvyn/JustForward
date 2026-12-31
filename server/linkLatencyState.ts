import { createHash, randomUUID } from "node:crypto";
import { performance } from "node:perf_hooks";
import { and, eq } from "drizzle-orm";
import { z } from "zod";
import { TRPCError } from "@trpc/server";
import { tunnels } from "../drizzle/schema";
import { combineAgentProbeCounts, isSelfTestMeta, normalizeAgentProbeCounts, optionalAgentProbeCounts, type SelfTestMeta } from "../shared/agentDtos";
import { exitGroupUsesMultipleExits, isReverseTunnel, isTunnelRelayFailover, normalizeExitGroupStrategy, normalizeForwardRuleProtocol, normalizeTunnelRelayMode, tunnelRelayCandidates } from "../shared/forwardTypes";
import { hostTrafficExcluded } from "../shared/hostMeta";
import { isRuleLatencyReportMethodCompatible, LATENCY_HISTORY_HOURS, latencyHistoryCacheOptions, linkProbeMethodForRule, normalizeLinkProbeMethod, ruleLatencyProbeMethodForRule, type LinkProbeMethod } from "../shared/diagnostics";
import { appendPanelLog } from "./_core/panelLogger";
import { createLazySweep, createQueryCache, setBoundedMapValue } from "./boundedCache";
import { boolLiteral, executeRaw, getDatabaseKind, getDb, nowDate, queryRaw, quoteIdentifier as q, rawAffectedRows, registerDatabaseCloseHook, withDatabaseTransaction } from "./dbRuntime";
import { selectTunnelDialAddress, selectTunnelHopDialAddress } from "./forwardProtocols";
import { buildRuleTunnelProbeResult, createForwardTest, SELF_TEST_MAX_LIFETIME_SECONDS, selfTestSweepActivity } from "./repositories/forwardRuleRepository";
import { insertForwardGroupLatencyStat, insertTcpingStat, insertTunnelLatencyStat } from "./repositories/metricsRepository";
import { optDate, posInt, rowBool as isEnabled, uniquePositiveIds as uniquePosIds } from "./repositories/repositoryUtils";
import type { ResolvedRuleChainedPlan } from "./ruleChainedTopology";

const latencyQueryCache = createQueryCache(600);
const scopedCache = (prefix: string) => ({ get: <T>(key: string, opts: any, load: () => Promise<T>) => latencyQueryCache.get(`${prefix}:${key}`, opts, load), clear: () => latencyQueryCache.clear() });
export const ruleTrafficQueryCache = scopedCache("rt"), ruleLatencySeriesQueryCache = scopedCache("rls"), latencyHistoryQueryCache = scopedCache("lh"), clearRuleLatencyQueryCaches = () => latencyQueryCache.clear();
export const PROBE_TIMEOUT_MESSAGE = "探测超时：未在截止时间内收到 Agent 结果";
const lockClause = () => (getDatabaseKind() === "sqlite" ? "" : " FOR UPDATE");
export function parseJsonObject(v: unknown): any {
  if (typeof v !== "string" || !v.trim().startsWith("{")) return {};
  try { const p = JSON.parse(v); return p && typeof p === "object" && !Array.isArray(p) ? p : {}; } catch { return {}; }
}
export const parseSelfTestMeta = (msg: unknown): SelfTestMeta | null => { const p = parseJsonObject(msg); return isSelfTestMeta(p) ? p : null; };
export const isProbeRowPending = (r: { status?: unknown } | null | undefined) => r?.status === "pending" || r?.status === "running";
export const isProbeRowSettled = (r: { batchSettled?: unknown } | null | undefined) => isEnabled(r?.batchSettled);
export const probeRowOutcomeMessage = (r: { status?: unknown; message?: unknown; requestMessage?: unknown }): string | null =>
  isProbeRowPending(r) ? null : r.status === "timeout" ? PROBE_TIMEOUT_MESSAGE : r.message === r.requestMessage ? null : typeof r.message === "string" ? r.message : null;
export const tunnelProbeMethod = (_tunnel: any): LinkProbeMethod => "ping_tcp";
export const cleanTunnelSeriesKey = (v: unknown, fb = "") => (String(v || fb).trim().toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "") || fb).slice(0, 64);
export const cleanTunnelSeriesLabel = (v: unknown, fb: string) => (String(v || fb).trim().replace(/[\r\n\t]+/g, " ").replace(/\s{2,}/g, " ") || fb).slice(0, 96);
export function aggregateManualTunnelProbes(details: any[]) {
  const paths = new Map<string, any[]>();
  for (const d of details) for (const k of d.pathKeys || []) (paths.get(k) || (paths.set(k, []), paths.get(k)!)).push(d);
  const ok = [...paths.values()].filter((rows) => rows.length && rows.every((r) => r.success));
  return { success: ok.length > 0, latencyMs: ok.length ? Math.max(...ok.map((rows) => rows.reduce((s, r) => s + Number(r.latencyMs || 0), 0))) : null, available: ok.length, total: paths.size };
}
export const resolveSegmentProbeMethod = (reqMethod: unknown, fb: LinkProbeMethod = "tcp"): LinkProbeMethod => reqMethod ? normalizeLinkProbeMethod(reqMethod) : fb;
export const structuredLinkTestMessage = (i: { kind: string; message: string; details?: any[]; totalLatencyMs?: number | null; groupId?: number | null; tunnelId?: number | null; tunnelProbeTimedOut?: boolean }) =>
  JSON.stringify({ kind: i.kind, ...(i.groupId ? { groupId: i.groupId } : {}), ...(i.tunnelId ? { tunnelId: i.tunnelId } : {}), ...(i.tunnelProbeTimedOut ? { tunnelProbeTimedOut: true } : {}), generatedAt: new Date().toISOString(), message: i.message, details: i.details || [], totalLatencyMs: i.totalLatencyMs ?? null });
export const latencyHistoryWindowInput = { hours: z.number().min(0.5).max(LATENCY_HISTORY_HOURS).default(24), startAt: z.date().optional(), endAt: z.date().optional(), dayBoundaries: z.array(z.date()).length(31).optional(), includeTrend: z.boolean().optional() };
export function resolveLatencyHistoryWindow(input: { hours?: number; startAt?: Date; endAt?: Date; dayBoundaries?: Date[]; includeTrend?: boolean }, now = Date.now()) {
  const hours = input.hours || 24;
  if (!!input.startAt !== !!input.endAt || (input.startAt && input.endAt && (input.startAt >= input.endAt || input.endAt.getTime() - input.startAt.getTime() > (LATENCY_HISTORY_HOURS + 2) * 3600_000))) throw new TRPCError({ code: "BAD_REQUEST", message: "Invalid latency history time range" });
  if (input.dayBoundaries && (input.dayBoundaries.length !== 31 || input.dayBoundaries[0].getTime() !== input.startAt?.getTime() || input.dayBoundaries[30].getTime() !== input.endAt?.getTime() || input.dayBoundaries.some((d, i, arr) => i > 0 && (d.getTime() - arr[i - 1].getTime() < 20 * 3600_000 || d.getTime() - arr[i - 1].getTime() > 26 * 3600_000)))) throw new TRPCError({ code: "BAD_REQUEST", message: "Invalid latency history dates" });
  const since = new Date(Math.max(input.startAt?.getTime() ?? now - hours * 3600_000, now - LATENCY_HISTORY_HOURS * 3600_000)), until = input.endAt || new Date(now + 1000), historical = until.getTime() <= now;
  return { since, until, hours: input.startAt ? Math.max(0.5, (until.getTime() - since.getTime()) / 3600_000) : hours, cacheKey: `${hours}:${input.startAt?.getTime() || "rolling"}:${input.endAt?.getTime() || "now"}:${input.dayBoundaries?.map((d) => d.getTime()).join(",") || "chart"}:${input.includeTrend ? "trend" : "summary"}`, cacheOptions: latencyHistoryCacheOptions(historical || input.dayBoundaries ? 48 : hours), longHistory: historical || hours > 24 || !!input.dayBoundaries, dayBoundaries: input.dayBoundaries, includeTrend: !!input.includeTrend && !!input.dayBoundaries };
}
const ptText = (v: unknown) => String(v ?? "").trim().toLowerCase(), ptDigest = (prefix: string, parts: unknown[]) => `${prefix}:${createHash("sha256").update(JSON.stringify(parts)).digest("hex").slice(0, 24)}`;
export function tunnelProbeTopologyKey(tunnel: any, hops: any[] = [], exitNodes: any[] = []) {
  const exitStrategy = normalizeExitGroupStrategy(tunnel?.loadBalanceStrategy);
  const hopParts = [...(hops || [])].sort((a, b) => Number(a?.seq || 0) - Number(b?.seq || 0)).map((h) => [Number(h?.seq || 0), Number(h?.hostId || 0), Number(h?.listenPort || 0), Number(h?.mimicPort || 0), ptText(h?.connectHost), h?.isEnabled !== false]);
  const exitParts = (exitGroupUsesMultipleExits(exitStrategy) ? [...(exitNodes || [])] : []).filter((n) => n?.isEnabled !== false).sort((a, b) => Number(a?.seq || 0) - Number(b?.seq || 0)).map((n) => [Number(n?.seq || 0), Number(n?.hostId || 0), Number(n?.listenPort || 0), Number(n?.mimicPort || 0), ptText(n?.connectHost)]);
  return ptDigest(`tunnel:${Number(tunnel?.id || 0)}`, [tunnel?.isEnabled !== false, ptText(tunnel?.mode), normalizeTunnelRelayMode(tunnel?.relayMode), ptText(tunnel?.protocolVersion), ptText(tunnel?.networkType) === "private" ? "private" : "public", Number(tunnel?.entryHostId || 0), Number(tunnel?.exitHostId || 0), Number(tunnel?.entryGroupId || 0), Number(tunnel?.exitGroupId || 0), Number(tunnel?.listenPort || 0), Number(tunnel?.mimicPort || 0), !!tunnel?.loadBalanceEnabled, exitStrategy, hopParts, exitParts, ...(isReverseTunnel(tunnel) ? ["reverse", ptText(tunnel.reverseConnectHost), Number(tunnel.reverseListenPort), tunnel.secret] : [])]);
}
export const forwardGroupProbeTopologyKey = (groupId: number, probes: any[] = []) =>
  ptDigest(`forward-group:${Number(groupId || 0)}`, [...(probes || [])].sort((a, b) => Number(a?.hopIndex || 0) - Number(b?.hopIndex || 0) || Number(a?.fromHostId || 0) - Number(b?.fromHostId || 0)).map((p) => [Number(p?.fromHostId || 0), Number(p?.hopIndex || 0), Number(p?.hopCount || 0), ptText(p?.targetIp), Number(p?.targetPort || 0), ptText(p?.method)]));
export const TUNNEL_RULE_LATENCY_FRESH_MS = 5 * 60_000;
export type RuleForwardGroupHealthSpec = { groupId: number; memberId: number; failoverSeconds: number; recoverSeconds: number };
const rlPort = (v: unknown) => { const p = Number(v || 0); return Number.isInteger(p) && p > 0 && p <= 65535 ? p : 0; };
const rlLat = (v: unknown) => { if (v == null || typeof v === "boolean" || (typeof v === "string" && !v.trim())) return null; const n = Number(v); return Number.isFinite(n) && n >= 0 ? n : null; };
const rlExits = (t: any, extra?: unknown[]) => new Set(uniquePosIds([t?.exitHostId, ...(extra || [])]));
export const parseLatencyEpochMs = (v: unknown) => optDate(v)?.getTime() ?? 0;
export const timestampMs = parseLatencyEpochMs;
export function canReuseRecentTunnelLatencySample({ sample, tunnel, nowMs: rawNow, maxAgeMs: rawMax }: { sample: any; tunnel: any; nowMs?: number; maxAgeMs?: number }) {
  if (!sample || sample.isTimeout === true || rlLat(sample.latencyMs) === null) return false;
  const recAt = parseLatencyEpochMs(sample.recordedAt), nowMs = Number.isFinite(rawNow) ? Number(rawNow) : Date.now(), maxAge = Number.isFinite(rawMax) ? Math.max(0, Number(rawMax)) : TUNNEL_RULE_LATENCY_FRESH_MS;
  if (!recAt || recAt > nowMs + 60_000 || nowMs - recAt > maxAge || ptText(tunnel?.lastTestStatus) !== "success") return false;
  const invAt = Math.max(parseLatencyEpochMs(tunnel?.updatedAt), parseLatencyEpochMs(tunnel?.lastTestAt));
  return !(invAt > 0 && recAt + 1000 < invAt);
}
const tunnelRuleLatencyTopologyKey = (rule: any, tunnel: any, targetIp: unknown = rule?.targetIp, probeHostId: unknown = tunnel?.exitHostId) =>
  ["rule-latency-v1", posInt(rule?.id), posInt(tunnel?.id), posInt(probeHostId) || posInt(tunnel?.exitHostId), String(targetIp || "").trim().replace(/^\[|\]$/g, "").toLowerCase(), rlPort(rule?.targetPort), normalizeForwardRuleProtocol(rule?.protocol)].join(":");
export function buildTunnelRuleLatencyProbe(input: { hostId: unknown; rule: any; tunnel: any; targetIp?: unknown; allowedExitHostIds?: unknown[]; forwardGroupHealth?: RuleForwardGroupHealthSpec }) {
  const hostId = posInt(input.hostId), ruleId = posInt(input.rule?.id), tunnelId = posInt(input.tunnel?.id), targetIp = String(input.targetIp ?? input.rule?.targetIp ?? "").trim(), targetPort = rlPort(input.rule?.targetPort);
  if (!hostId || !ruleId || !tunnelId || !rlExits(input.tunnel, input.allowedExitHostIds).has(hostId) || !targetIp || !targetPort) return null;
  const topologyKey = tunnelRuleLatencyTopologyKey(input.rule, input.tunnel, input.rule?.targetIp ?? targetIp, hostId);
  return { ruleId, tunnelId, targetIp, targetPort, method: ruleLatencyProbeMethodForRule(input.rule), probeKey: topologyKey, topologyKey, ...(input.forwardGroupHealth ? { forwardGroupHealth: input.forwardGroupHealth } : {}) };
}
export function validateTunnelRuleLatencyReport(input: { hostId: unknown; rule: any; tunnel: any; report: { targetPort?: unknown; method?: unknown; topologyKey?: unknown }; allowedExitHostIds?: unknown[] }) {
  const hostId = posInt(input.hostId), rp = Number(input.report?.targetPort || 0), key = String(input.report?.topologyKey || "").trim();
  return Boolean(hostId && rlExits(input.tunnel, input.allowedExitHostIds).has(hostId) && posInt(input.rule?.tunnelId) === posInt(input.tunnel?.id) && input.tunnel?.isEnabled !== false && input.rule?.isEnabled !== false && !input.rule?.pendingDelete && (!(rp > 0) || rp === rlPort(input.rule?.targetPort)) && isRuleLatencyReportMethodCompatible(input.rule?.protocol, input.report?.method) && (!key || key === tunnelRuleLatencyTopologyKey(input.rule, input.tunnel, input.rule?.targetIp, hostId)));
}
export function combineTunnelRuleLatencySample(input: { targetLatencyMs: unknown; targetIsTimeout: boolean; tunnelLatencyMs?: unknown; tunnelIsTimeout?: boolean; tunnelRecordedAt?: Date | string | number | null; nowMs?: number }) {
  const targetLat = rlLat(input.targetLatencyMs); if (input.targetIsTimeout || targetLat === null) return { latencyMs: null, isTimeout: true } as const;
  const recAt = parseLatencyEpochMs(input.tunnelRecordedAt), nowMs = Number.isFinite(input.nowMs) ? Number(input.nowMs) : Date.now();
  if (!recAt || nowMs - recAt > TUNNEL_RULE_LATENCY_FRESH_MS) return null;
  if (input.tunnelIsTimeout) return { latencyMs: null, isTimeout: true } as const;
  const tunnelLat = rlLat(input.tunnelLatencyMs);
  return tunnelLat === null ? null : { latencyMs: Math.round((targetLat + tunnelLat) * 10) / 10, isTimeout: false } as const;
}
export const tunnelRuleLatencySampleSucceeded = (ok: boolean, combined: { latencyMs: number | null; isTimeout: boolean } | null | undefined) => !!ok && !!combined && !combined.isTimeout && rlLat(combined.latencyMs) !== null;
const tunnelRuntimeStatus = new Map<number, Map<number, boolean>>(), tunnelRuntimeGeneration = new Map<number, number>();
const tunnelExitReadyPortsByHost = { realm: new Map<number, Set<number>>(), justforward: new Map<number, Set<number>>() };
const tunnelRuleEntryRunning = new Map<number, Map<number, boolean>>();
export function recordTunnelExitReadyPorts(engine: "realm" | "justforward", hostId: number, ports: Set<number> | null) {
  const byHost = tunnelExitReadyPortsByHost[engine];
  if (ports === null) byHost.delete(hostId);
  else setBoundedMapValue(byHost, hostId, ports, 10_000);
}
export const getTunnelExitReadyPorts = (engine: "realm" | "justforward", hostId: number) => tunnelExitReadyPortsByHost[engine].get(hostId);
export function recordTunnelRuleEntryRunning(ruleId: number, running: boolean, entryHostId: number) {
  const rid = posInt(ruleId); if (!rid) return;
  const hosts = tunnelRuleEntryRunning.get(rid) ?? new Map<number, boolean>();
  setBoundedMapValue(tunnelRuleEntryRunning, rid, hosts, 50_000);
  setBoundedMapValue(hosts, posInt(entryHostId), !!running, 512);
}
export function getTunnelRuleEntryRunning(ruleId: number): boolean | undefined {
  const hosts = tunnelRuleEntryRunning.get(posInt(ruleId));
  if (!hosts || !hosts.size) return undefined;
  for (const running of hosts.values()) if (running) return true;
  return false;
}
export const clearTunnelRuleEntryRunning = (ruleId: number) => { const rid = posInt(ruleId); if (rid) tunnelRuleEntryRunning.delete(rid); };
export const getTunnelRuntimeCacheStats = () => ({ tunnels: tunnelRuntimeStatus.size, generations: tunnelRuntimeGeneration.size });
export function bumpTunnelRuntimeGeneration(tunnelId: number) { const tid = posInt(tunnelId); if (!tid) return 0; const cur = tunnelRuntimeGeneration.get(tid) || 0, next = cur >= Number.MAX_SAFE_INTEGER ? 1 : cur + 1; setBoundedMapValue(tunnelRuntimeGeneration, tid, next, 10_000); return next; }
export function recordTunnelRuntimeHostStatus(tunnelId: number, hostId: number, running: boolean) { const tid = posInt(tunnelId), hid = posInt(hostId); if (!tid || !hid) return; const hosts = tunnelRuntimeStatus.get(tid) ?? new Map<number, boolean>(); setBoundedMapValue(tunnelRuntimeStatus, tid, hosts, 10_000); setBoundedMapValue(hosts, hid, !!running, 512); }
export const getTunnelRuntimeHostStatus = (tunnelId: number, hostId: number) => tunnelRuntimeStatus.get(Number(tunnelId))?.get(Number(hostId));
export type TunnelRuntimeTopology = { entryHostIds?: number[]; hopHostIds?: number[]; primaryExitHostId?: number; extraExitHostIds?: number[]; relayMode?: string; loadBalanceEnabled?: boolean; loadBalanceStrategy?: string };
export function getTunnelRuntimeTopologyStatus(tunnelId: number, topo: TunnelRuntimeTopology) {
  const hops = uniquePosIds(topo.hopHostIds || []), entry = uniquePosIds(topo.entryHostIds?.length ? topo.entryHostIds : [hops[0]]);
  const exits = uniquePosIds([Number(topo.primaryExitHostId || hops[hops.length - 1] || 0), ...(topo.loadBalanceEnabled === true && ptText(topo.loadBalanceStrategy) !== "none" ? topo.extraExitHostIds || [] : [])]);
  const ready = (hid: number) => getTunnelRuntimeHostStatus(tunnelId, hid) === true, relays = hops.length >= 3 ? hops.slice(1, -1) : [], observed = uniquePosIds([...entry, ...relays, ...exits]);
  return { running: (hops.length < 3 || entry.some(ready)) && (!relays.length || (ptText(topo.relayMode || "chain") === "failover" ? relays.some(ready) : relays.every(ready))) && exits.some(ready), readyCount: observed.filter(ready).length, hostCount: observed.length, missingHostIds: observed.filter((id) => !ready(id)) };
}
export function clearTunnelRuntimeStatusForHost(hostId: number) {
  const hid = posInt(hostId), affected: number[] = []; if (!hid) return affected;
  for (const ports of Object.values(tunnelExitReadyPortsByHost)) ports.delete(hid);
  for (const [rid, hosts] of tunnelRuleEntryRunning) { hosts.delete(hid); if (!hosts.size) tunnelRuleEntryRunning.delete(rid); }
  for (const [tid, hosts] of tunnelRuntimeStatus) { if (hosts.delete(hid)) { affected.push(tid); bumpTunnelRuntimeGeneration(tid); } if (!hosts.size) tunnelRuntimeStatus.delete(tid); }
  return affected;
}
export const clearTunnelRuntimeStatus = (tunnelId: number) => { const tid = posInt(tunnelId); if (tid) { tunnelRuntimeStatus.delete(tid); bumpTunnelRuntimeGeneration(tid); } };
const AUTO_TTL_MS = 360_000, MAX_AUTO_PATHS = 10_000, MAX_HOPS = 256;
export type TunnelAutoHopDetail = { hopIndex: number; hopCount: number; fromHostId: number | null; toHostId: number | null; latencyMs: number | null; isTimeout: boolean; probeCount?: number; probeSuccesses?: number; recordedAt: number };
type AutoHopRec = TunnelAutoHopDetail & { generation: string; recordedMono: number };
export type TunnelEntryLatencyDetail = { hostId: number; label: string; latencyMs: number | null; isTimeout: boolean; probeCount?: number; probeSuccesses?: number };
export type TunnelMultiEntryLatencyAggregate = { success: boolean; partial: boolean; latencyMs: number | null; details: TunnelEntryLatencyDetail[]; probeCount?: number; probeSuccesses?: number };
type MeRec = { latencyMs: number | null; isTimeout: boolean; label: string; fromHostId: number; toHostId: number | null; hopIndex: number; probeCount: number; probeSuccesses: number; recordedAt: number; recordedMono: number };
type MeState = { generation: string; hopCount: number; expectedEntryHostIds: number[]; entryHops: Map<number, MeRec>; sharedHops: Map<number, MeRec>; createdMono: number; updatedMono: number };
const autoByTunnel = new Map<string, Map<number, AutoHopRec>>(), multiEntryStates = new Map<string, MeState>(), autoByGroup = new Map<number, Map<number, AutoHopRec>>();
let autoLastPruned = -Infinity;
const pathKeyFor = (tid: number, pk?: string | null) => `${tid}:${(ptText(pk || "default") || "default").slice(0, 128)}`;
const validHopCount = (hc: number) => Number.isInteger(hc) && hc > 0 && hc <= MAX_HOPS;
const autoSweep = createLazySweep(60_000, () => !autoByTunnel.size && !multiEntryStates.size && !autoByGroup.size, () => pruneAllAutoLatency(performance.now(), true));
function pruneAllAutoLatency(nowMono: number, force = false) {
  if (!force && nowMono - autoLastPruned < 60_000) return;
  autoLastPruned = nowMono;
  for (const store of [autoByTunnel, autoByGroup] as Array<Map<any, Map<number, AutoHopRec>>>)
    for (const [k, hops] of store) { for (const [i, r] of hops) if (nowMono - r.recordedMono > AUTO_TTL_MS) hops.delete(i); if (!hops.size) store.delete(k); }
  for (const [k, s] of multiEntryStates) if (nowMono - s.updatedMono > AUTO_TTL_MS) multiEntryStates.delete(k);
  autoSweep.sync();
}
const deletePrefix = (m: Map<string, any>, tid: number) => { if (posInt(tid)) { const p = `${Number(tid)}:`; for (const k of m.keys()) if (k.startsWith(p)) m.delete(k); autoSweep.sync(); } };
export const clearTunnelAutoHopLatencyState = (tid: number) => deletePrefix(autoByTunnel, tid);
export const clearTunnelMultiEntryLatencyState = (tid: number) => deletePrefix(multiEntryStates, tid);
export const clearForwardGroupAutoHopLatencyState = (gid: number) => { if (posInt(gid)) { autoByGroup.delete(Number(gid)); autoSweep.sync(); } };
export const getTunnelAutoLatencyStats = () => ({ paths: autoByTunnel.size, sweepTimerActive: autoSweep.active() });
export const getTunnelMultiEntryLatencyStats = () => ({ states: multiEntryStates.size, sweepTimerActive: autoSweep.active() });
export const getForwardGroupAutoLatencyStats = () => ({ groups: autoByGroup.size, sweepTimerActive: autoSweep.active() });
registerDatabaseCloseHook(() => { tunnelRuntimeStatus.clear(); tunnelRuntimeGeneration.clear(); for (const ports of Object.values(tunnelExitReadyPortsByHost)) ports.clear(); tunnelRuleEntryRunning.clear(); autoByTunnel.clear(); multiEntryStates.clear(); autoByGroup.clear(); autoLastPruned = -Infinity; autoSweep.sync(); });
const okHopRec = (r: { probeSuccesses?: number; isTimeout: boolean; latencyMs: number | null } | undefined) => !!r && (r.probeSuccesses ?? (r.isTimeout ? 0 : 1)) > 0 && Number(r.latencyMs || 0) > 0;
function cleanupHops<K>(store: Map<K, Map<number, AutoHopRec>>, key: K, hc: number, gen: string, nowMono: number) {
  const hops = store.get(key); if (!hops) return null;
  for (const [i, r] of hops) if (i >= hc || r.hopCount !== hc || r.generation !== gen || nowMono - r.recordedMono > AUTO_TTL_MS) hops.delete(i);
  if (!hops.size) { store.delete(key); autoSweep.sync(); return null; }
  return hops;
}
function aggregateHopMap<K>(store: Map<K, Map<number, AutoHopRec>>, key: K, hc: number, gen: string, nowMono: number, earlyFail = false) {
  const hops = cleanupHops(store, key, hc, gen, nowMono); if (!hops) return null;
  const attach = <T extends { success: boolean; latencyMs: number | null }>(a: T, rows: AutoHopRec[]) => ({ ...a, ...optionalAgentProbeCounts(combineAgentProbeCounts(rows), a.success) });
  if (earlyFail && [...hops.values()].some((r) => !okHopRec(r))) return attach({ success: false, latencyMs: null }, [...hops.values()]);
  if (hops.size < hc) return null;
  const res: AutoHopRec[] = []; for (let i = 0; i < hc; i++) { const r = hops.get(i); if (!r) return null; res.push(r); }
  const ok = combineAgentProbeCounts(res).probeSuccesses > 0 && res.every(okHopRec);
  return attach({ success: ok, latencyMs: ok ? res.reduce((s, r) => s + Number(r.latencyMs || 0), 0) : null }, res);
}
function recordHopInMap<K>(store: Map<K, Map<number, AutoHopRec>>, key: K, input: { hopIndex: number; hopCount: number; latencyMs: number | null; isTimeout: boolean; generation?: string | null; allowEarlyFailure?: boolean; fromHostId?: number | null; toHostId?: number | null; probeCount?: number | null; probeSuccesses?: number | null }) {
  const hi = Number(input.hopIndex), hc = Number(input.hopCount);
  if (!Number.isInteger(hi) || hi < 0 || !validHopCount(hc) || hi >= hc) return null;
  const gen = String(input.generation || `legacy:${hc}`).slice(0, 1024), now = Date.now(), nowMono = performance.now();
  pruneAllAutoLatency(nowMono);
  const hops = store.get(key) || new Map<number, AutoHopRec>(); setBoundedMapValue(store, key, hops, MAX_AUTO_PATHS); autoSweep.sync();
  for (const [i, r] of hops) if (r.hopCount !== hc || r.generation !== gen || nowMono - r.recordedMono > AUTO_TTL_MS) hops.delete(i);
  hops.set(hi, { hopIndex: hi, hopCount: hc, generation: gen, fromHostId: posInt(input.fromHostId) || null, toHostId: posInt(input.toHostId) || null, latencyMs: input.latencyMs, isTimeout: !!input.isTimeout, ...normalizeAgentProbeCounts(input, { legacyZeroAsSuccess: false }), recordedAt: now, recordedMono: nowMono });
  return aggregateHopMap(store, key, hc, gen, nowMono, !!input.allowEarlyFailure);
}
export const recordTunnelAutoHopLatency = (input: { tunnelId: number; hopIndex: number; hopCount: number; latencyMs: number | null; isTimeout: boolean; generation?: string | null; pathKey?: string | null; allowEarlyFailure?: boolean; fromHostId?: number | null; toHostId?: number | null; probeCount?: number | null; probeSuccesses?: number | null }) =>
  posInt(input.tunnelId) ? recordHopInMap(autoByTunnel, pathKeyFor(input.tunnelId, input.pathKey), input) : null;
export const recordForwardGroupAutoHopLatency = (input: { groupId: number; hopIndex: number; hopCount: number; latencyMs: number | null; isTimeout: boolean; probeCount?: number | null; probeSuccesses?: number | null; generation?: string | null }) =>
  posInt(input.groupId) ? recordHopInMap(autoByGroup, Number(input.groupId), input) : null;
export function getTunnelAutoHopAggregate(tid: number, hc: number, gen?: string, pk?: string | null, earlyFail = false) {
  if (!posInt(tid) || !validHopCount(hc)) return null;
  const key = pathKeyFor(tid, pk); return aggregateHopMap(autoByTunnel, key, hc, String(gen || autoByTunnel.get(key)?.get(0)?.generation || `legacy:${hc}`), performance.now(), earlyFail);
}
const toHopDetail = (hi: number, hc: number, f: number | null, t: number | null, s: { latencyMs: number | null; isTimeout: boolean; recordedAt: number; probeCount?: number; probeSuccesses?: number }): TunnelAutoHopDetail =>
  ({ hopIndex: hi, hopCount: hc, fromHostId: f, toHostId: t, latencyMs: s.latencyMs, isTimeout: s.isTimeout, recordedAt: s.recordedAt, ...(s.probeCount !== 1 || s.probeSuccesses !== (s.isTimeout ? 0 : 1) ? { probeCount: s.probeCount, probeSuccesses: s.probeSuccesses } : {}) });
export function getTunnelAutoHopDetails(input: { tunnelId: number; hopCount: number; generation?: string | null; pathKey?: string | null; referenceAt?: number | Date | null; maxAgeMs?: number }) {
  const tid = Number(input.tunnelId), hc = Number(input.hopCount); if (!posInt(tid) || !validHopCount(hc)) return null;
  const key = pathKeyFor(tid, input.pathKey), gen = String(input.generation || autoByTunnel.get(key)?.get(0)?.generation || `legacy:${hc}`).slice(0, 1024), nowMono = performance.now();
  const ref = cleanupHops(autoByTunnel, key, hc, gen, nowMono); if (!ref) return null;
  const refAt = parseLatencyEpochMs(input.referenceAt), maxAge = Math.max(1_000, Number(input.maxAgeMs || AUTO_TTL_MS)), details: TunnelAutoHopDetail[] = [];
  for (let i = 0; i < hc; i++) { const r = ref.get(i); if (!r || nowMono - r.recordedMono > maxAge || (refAt > 0 && Math.abs(r.recordedAt - refAt) > 30_000)) return null; details.push(toHopDetail(r.hopIndex, r.hopCount, r.fromHostId, r.toHostId, r)); }
  return details;
}
const normEntryIds = (v: number[]) => uniquePosIds(v || []).sort((a, b) => a - b);
const cleanMe = (s: MeState, nowMono: number) => { for (const m of [s.entryHops, s.sharedHops]) for (const [k, r] of m) if (nowMono - r.recordedMono > AUTO_TTL_MS) m.delete(k); };
function aggMe(s: MeState, nowMono: number): TunnelMultiEntryLatencyAggregate | null {
  cleanMe(s, nowMono);
  const shared: MeRec[] = []; for (let i = 1; i < s.hopCount; i++) { const r = s.sharedHops.get(i); if (!r) return null; shared.push(r); }
  const sharedFailed = shared.some((r) => !okHopRec(r)), sharedLat = shared.reduce((sum, r) => sum + Number(r.latencyMs || 0), 0), sharedCounts = combineAgentProbeCounts(shared);
  const details: TunnelEntryLatencyDetail[] = s.expectedEntryHostIds.flatMap((hostId) => {
    const e = s.entryHops.get(hostId); if (!e && !sharedFailed) return [];
    const ok = !sharedFailed && okHopRec(e), counts = e ? combineAgentProbeCounts([e, ...shared]) : { probeCount: sharedCounts.probeCount, probeSuccesses: 0 };
    return [{ hostId, label: e?.label || `入口 ${hostId}`, latencyMs: ok ? Number(e?.latencyMs || 0) + sharedLat : null, isTimeout: !ok, ...optionalAgentProbeCounts(counts, ok) }];
  });
  const ok = details.filter((d) => !d.isTimeout && Number(d.latencyMs || 0) > 0);
  if (ok.length) return { success: true, partial: ok.length < s.expectedEntryHostIds.length, latencyMs: Math.max(...ok.map((d) => Number(d.latencyMs))), details, ...optionalAgentProbeCounts(ok.map((d) => normalizeAgentProbeCounts(d, { legacyZeroAsSuccess: false })).filter((c) => c.probeSuccesses > 0).sort((a, b) => b.probeSuccesses / b.probeCount - a.probeSuccesses / a.probeCount)[0] || combineAgentProbeCounts([]), true) };
  return sharedFailed || details.length === s.expectedEntryHostIds.length ? { success: false, partial: false, latencyMs: null, details, ...optionalAgentProbeCounts(combineAgentProbeCounts([...s.entryHops.values(), ...shared]), false) } : null;
}
type MeLookup = { tunnelId: number; expectedEntryHostIds: number[]; hopCount: number; generation?: string | null; pathKey?: string | null };
export function recordTunnelMultiEntryLatency(input: MeLookup & { sourceHostId: number; sourceLabel?: string | null; hopIndex: number; latencyMs: number | null; isTimeout: boolean; toHostId?: number | null; probeCount?: number | null; probeSuccesses?: number | null }): TunnelMultiEntryLatencyAggregate | null {
  const tid = Number(input.tunnelId), sid = Number(input.sourceHostId), hi = Number(input.hopIndex), hc = Number(input.hopCount), expected = normEntryIds(input.expectedEntryHostIds);
  if (!posInt(tid) || !posInt(sid) || !Number.isInteger(hi) || hi < 0 || !validHopCount(hc) || hi >= hc || expected.length < 2 || expected.length > 256 || (hi === 0 && !expected.includes(sid))) return null;
  const gen = String(input.generation || `legacy:${hc}`).slice(0, 1024), key = pathKeyFor(tid, input.pathKey), now = Date.now(), nowMono = performance.now();
  pruneAllAutoLatency(nowMono);
  let state = multiEntryStates.get(key);
  if (!state || nowMono - state.updatedMono > AUTO_TTL_MS || state.generation !== gen || state.hopCount !== hc || state.expectedEntryHostIds.join(",") !== expected.join(",")) {
    state = { generation: gen, hopCount: hc, expectedEntryHostIds: expected, entryHops: new Map(), sharedHops: new Map(), createdMono: nowMono, updatedMono: nowMono };
    setBoundedMapValue(multiEntryStates, key, state, MAX_AUTO_PATHS); autoSweep.sync();
  }
  cleanMe(state, nowMono);
  const latencyMs = typeof input.latencyMs === "number" && input.latencyMs > 0 ? input.latencyMs : null, isTimeout = !!input.isTimeout || latencyMs === null;
  const res: MeRec = { latencyMs, isTimeout, label: String(input.sourceLabel || "").trim().slice(0, 96), fromHostId: sid, toHostId: posInt(input.toHostId) || null, hopIndex: hi, ...normalizeAgentProbeCounts({ ...input, isTimeout }, { legacyZeroAsSuccess: false }), recordedAt: now, recordedMono: nowMono };
  if (hi === 0) state.entryHops.set(sid, res); else state.sharedHops.set(hi, res);
  state.updatedMono = nowMono; return aggMe(state, nowMono);
}
function matchMe(input: MeLookup, defExisting = false) {
  const tid = Number(input.tunnelId), hc = Number(input.hopCount), expected = normEntryIds(input.expectedEntryHostIds);
  if (!posInt(tid) || !validHopCount(hc) || expected.length < 2 || expected.length > 256) return null;
  const key = pathKeyFor(tid, input.pathKey), state = multiEntryStates.get(key); if (!state) return null;
  const gen = String(input.generation || (defExisting ? state.generation : `legacy:${hc}`)).slice(0, 1024), nowMono = performance.now();
  if (nowMono - state.updatedMono > AUTO_TTL_MS) { multiEntryStates.delete(key); autoSweep.sync(); return null; }
  return state.generation !== gen || state.hopCount !== hc || state.expectedEntryHostIds.join(",") !== expected.join(",") ? null : { key, nowMono, state, expected, hc };
}
export const getTunnelMultiEntryLatency = (input: MeLookup): TunnelMultiEntryLatencyAggregate | null => { const m = matchMe(input); return m ? aggMe(m.state, m.nowMono) : null; };
export const tunnelMultiEntryProbeWarmingUp = (input: { tunnelId: number; pathKey?: string | null }) => { const s = multiEntryStates.get(pathKeyFor(input.tunnelId, input.pathKey)); return !!s && performance.now() - s.createdMono < 120_000; };
export function getTunnelMultiEntryHopDetails(input: MeLookup & { referenceAt?: number | Date | null; maxAgeMs?: number }) {
  pruneAllAutoLatency(performance.now()); const m = matchMe(input, true); if (!m) return null;
  const { nowMono, state, expected, hc } = m; cleanMe(state, nowMono);
  const refAt = parseLatencyEpochMs(input.referenceAt), maxAge = Math.max(1_000, Number(input.maxAgeMs || AUTO_TTL_MS)), fresh = (r: MeRec) => nowMono - r.recordedMono <= maxAge && (refAt <= 0 || Math.abs(r.recordedAt - refAt) <= maxAge);
  const sharedFirst = state.sharedHops.get(1)?.fromHostId || null, details: TunnelAutoHopDetail[] = [];
  for (const hid of expected) { const e = state.entryHops.get(hid); if (e && fresh(e)) details.push(toHopDetail(0, hc, hid, e.toHostId || sharedFirst, e)); }
  for (let i = 1; i < hc; i++) { const s = state.sharedHops.get(i); if (s && fresh(s)) details.push(toHopDetail(i, hc, s.fromHostId || null, s.toHostId || null, s)); }
  return details.length ? details : null;
}
export type TunnelLinkLatencyItem = { entryHostId: number; entryHostName: string; exitHostId: number; exitHostName: string; isPrimaryExit: boolean; disabledByTraffic: boolean; entryTrafficExcluded: boolean; exitTrafficExcluded: boolean; latencyMs: number | null; isTimeout: boolean; pending: boolean; recordedAt: Date | string | null };
type TunnelLatencySeriesSample = { seriesKey?: string | null; latencyMs?: number | null; isTimeout?: boolean; recordedAt?: unknown };
const normPathKey = (v: unknown) => { const k = ptText(v); return k === "primary" || /^(?:exit|relay)-\d+$/.test(k) ? k : null; };
const pathRank = (k: string) => { if (k === "primary") return 0; const m = k.match(/^(relay|exit)-(\d+)$/); return m ? (m[1] === "relay" ? 100_000 : 200_000) + Number(m[2] || 0) : Number.MAX_SAFE_INTEGER; };
export function buildTunnelLinkLatencies(input: { tunnel: any; entryHosts: any[]; exitHosts: any[]; latestLatencySeries?: TunnelLatencySeriesSample[]; lastTestMessage?: string | null; latestLatencyMs?: number | null; latestLatencyIsTimeout?: boolean; latestLatencyAt?: Date | string | null }): TunnelLinkLatencyItem[] {
  const entries = (input.entryHosts || []).filter((h) => posInt(h?.id) > 0), exits = (input.exitHosts || []).filter((h) => posInt(h?.id) > 0);
  if (!entries.length || !exits.length) return [];
  const seriesByKey = new Map<string, TunnelLatencySeriesSample>();
  for (const s of input.latestLatencySeries || []) { const k = ptText(s?.seriesKey); if (!k) continue; const prev = seriesByKey.get(k); if (!prev || timestampMs(s?.recordedAt) >= timestampMs(prev?.recordedAt)) seriesByKey.set(k, s); }
  const parsedMsg = parseJsonObject(input.lastTestMessage), msgPending = ["pending", "running"].includes(ptText(input.tunnel?.lastTestStatus)), msgAt = timestampMs(parsedMsg?.generatedAt) || timestampMs(input.tunnel?.lastTestAt), msgEdges = new Map<string, any>();
  for (const d of Array.isArray(parsedMsg?.details) ? parsedMsg.details : []) { const f = posInt(d?.fromHostId), t = posInt(d?.toHostId); if (f && t) msgEdges.set(`${f}:${t}`, d); }
  const primaryExitId = posInt(input.tunnel?.exitHostId) || posInt(exits[0]?.id), tunnelUpdatedAt = timestampMs(input.tunnel?.updatedAt), singleEntry = entries.length === 1, singleExit = exits.length === 1, out: TunnelLinkLatencyItem[] = [];
  const validLat = (to: boolean, v: unknown) => !to && typeof v === "number" && Number.isFinite(v) && v > 0 ? Number(v) : null;
  for (const entry of entries) {
    const eId = posInt(entry.id), eName = String(entry.name || `主机 #${eId}`), entryEx = hostTrafficExcluded(entry);
    for (let xIdx = 0; xIdx < exits.length; xIdx++) {
      const exit = exits[xIdx], xId = posInt(exit.id), xName = String(exit.name || `主机 #${xId}`), isPrimaryExit = xId === primaryExitId, exitEx = hostTrafficExcluded(exit);
      const cands: Array<{ latencyMs: number | null; isTimeout: boolean; pending: boolean; recordedAt: Date | string | null; at: number; canonical: boolean }> = [];
      const pushS = (key: string, canonical: boolean) => { const s = seriesByKey.get(key); if (!s) return; const at = timestampMs(s.recordedAt); if (!canonical && tunnelUpdatedAt > 0 && at > 0 && at + 1_000 < tunnelUpdatedAt) return; const lat = validLat(!!s.isTimeout, s.latencyMs); cands.push({ latencyMs: lat, isTimeout: !!s.isTimeout || lat === null, pending: false, recordedAt: (s.recordedAt as any) ?? null, at, canonical }); };
      pushS(`hop-${eId}-${xId}`, true); pushS(isPrimaryExit ? `entry-${eId}-primary` : `entry-${eId}-exit-${xIdx + 1}`, false);
      if (singleExit) pushS(`entry-${eId}`, false); if (singleEntry) pushS(isPrimaryExit ? "primary" : `exit-${xIdx + 1}`, false);
      const md = msgEdges.get(`${eId}:${xId}`);
      if (md?.pending === true && msgPending) cands.push({ latencyMs: null, isTimeout: false, pending: true, recordedAt: input.tunnel?.lastTestAt ?? null, at: msgAt, canonical: true });
      else if (md && md.pending !== true) { const lat = validLat(!md.success, md.latencyMs); cands.push({ latencyMs: lat, isTimeout: !md.success || lat === null, pending: false, recordedAt: parsedMsg?.generatedAt ?? input.tunnel?.lastTestAt ?? null, at: msgAt, canonical: true }); }
      if (!cands.length && singleEntry && singleExit && (input.latestLatencyMs != null || input.latestLatencyIsTimeout)) { const lat = validLat(!!input.latestLatencyIsTimeout, input.latestLatencyMs); cands.push({ latencyMs: lat, isTimeout: !!input.latestLatencyIsTimeout || lat === null, pending: false, recordedAt: input.latestLatencyAt ?? null, at: timestampMs(input.latestLatencyAt), canonical: false }); }
      const best = cands.sort((a, b) => (b.at - a.at) || (Number(b.canonical) - Number(a.canonical)))[0];
      out.push({ entryHostId: eId, entryHostName: eName, exitHostId: xId, exitHostName: xName, isPrimaryExit, disabledByTraffic: entryEx || exitEx, entryTrafficExcluded: entryEx, exitTrafficExcluded: exitEx, latencyMs: best?.latencyMs ?? null, isTimeout: best?.isTimeout ?? false, pending: best?.pending ?? false, recordedAt: best?.recordedAt ?? null });
    }
  }
  return out;
}
export function selectTunnelLatencyDetailPathKey(latest: TunnelLatencySeriesSample | null | undefined, series: TunnelLatencySeriesSample[]) {
  const explicit = normPathKey(latest?.seriesKey); if (explicit) return explicit; const latestAt = timestampMs(latest?.recordedAt); if (latestAt <= 0) return "default";
  const lTo = !!latest?.isTimeout, lLat = typeof latest?.latencyMs === "number" && latest.latencyMs > 0 ? Number(latest.latencyMs) : null;
  const cands = (series || []).flatMap((s) => {
    const key = normPathKey(s?.seriesKey), at = timestampMs(s?.recordedAt); if (!key || at <= 0 || Math.abs(at - latestAt) > 1_000) return [];
    const st = !!s?.isTimeout, sl = typeof s?.latencyMs === "number" && s.latencyMs > 0 ? Number(s.latencyMs) : null;
    return st !== lTo || (!lTo && sl !== lLat) ? [] : [{ key, rank: pathRank(key) }];
  }).sort((a, b) => a.rank - b.rank || a.key.localeCompare(b.key));
  return cands[0]?.key || "default";
}
export const structuredTunnelMessageMatchesLatency = (generatedAt: unknown, latencyRecordedAt: unknown, maxSkewMs = 30_000) => { const refAt = timestampMs(latencyRecordedAt); if (refAt <= 0) return true; const msgAt = timestampMs(generatedAt); return msgAt > 0 && Math.abs(msgAt - refAt) <= Math.max(1_000, maxSkewMs); };
export const tunnelLatencySampleIsAfterBaseline = (sample: any, baselineId: unknown) => { const sid = posInt(sample?.id), base = posInt(baselineId); return sid > 0 && (base <= 0 || sid > base); };
export const tunnelLatencyProbeSourceHostIds = (entryHostIds: number[], hops: any[]) => uniquePosIds([...(entryHostIds || []), ...(Array.isArray(hops) && hops.length >= 3 ? hops.slice(1, -1).map((h) => h?.hostId) : [])]);
export function tunnelDetailsMatchTopology(input: { tunnel: any; hops: any[]; exitNodes?: any[]; entryHostIds?: number[]; details: any[] }) {
  const details: Array<[number, number]> = [];
  for (const d of input.details || []) {
    const f = posInt(d?.fromHostId), t = posInt(d?.toHostId); if (f && t) { details.push([f, t]); continue; }
    for (const label of [d?.hopLabel, d?.routeLabel].map((v) => String(v || "")).filter(Boolean)) { const m = label.match(/(\d+)\s*->\s*(\d+)/), mf = posInt(m?.[1]), mt = posInt(m?.[2]); if (mf && mt) { details.push([mf, mt]); break; } }
  }
  const { tunnel } = input, hops = Array.isArray(input.hops) ? input.hops : [], hopIds = hops.length >= 2 ? uniquePosIds(hops.map((h) => h?.hostId)) : uniquePosIds([tunnel?.entryHostId, tunnel?.exitHostId]);
  const entryIds = hopIds.length >= 2 ? uniquePosIds([tunnel?.entryHostId, hopIds[0], ...(input.entryHostIds || [])]) : [];
  if (!details.length || !entryIds.length) return false;
  const edgeSet = new Set(details.map(([f, t]) => `${f}->${t}`)), allowed = new Set<string>();
  if (isTunnelRelayFailover(tunnel, hops)) {
    const relays = uniquePosIds(tunnelRelayCandidates(hops).map((h: any) => h?.hostId)), exitId = posInt(hops[hops.length - 1]?.hostId);
    if (relays.length < 2 || !exitId) return false;
    for (const rid of relays) { for (const eid of entryIds) allowed.add(`${eid}->${rid}`); allowed.add(`${rid}->${exitId}`); }
    if (!details.every(([f, t]) => allowed.has(`${f}->${t}`))) return false;
    const used = relays.filter((rid) => edgeSet.has(`${rid}->${exitId}`) || entryIds.some((eid) => edgeSet.has(`${eid}->${rid}`)));
    return used.length > 0 && used.every((rid) => edgeSet.has(`${rid}->${exitId}`) && entryIds.some((eid) => edgeSet.has(`${eid}->${rid}`)));
  }
  const required = new Set<string>();
  for (const eid of entryIds) { const e = `${eid}->${hopIds[1]}`; allowed.add(e); required.add(e); }
  for (let i = 1; i < hopIds.length - 1; i++) { const e = `${hopIds[i]}->${hopIds[i + 1]}`; allowed.add(e); required.add(e); }
  if (tunnel?.loadBalanceEnabled && exitGroupUsesMultipleExits(tunnel?.loadBalanceStrategy) && hopIds.length === 2)
    for (const eid of entryIds) for (const xid of uniquePosIds((input.exitNodes || []).filter((n) => n?.isEnabled !== false && posInt(n?.listenPort) > 0).map((n) => n?.hostId))) allowed.add(`${eid}->${xid}`);
  return details.every(([f, t]) => allowed.has(`${f}->${t}`)) && [...required].every((e) => edgeSet.has(e));
}
export type ManualTunnelProbe = { fromHostId: number; toHostId: number; targetIp: string; targetPort: number; hopIndex: number; hopCount: number; routeLabel: string; hopLabel: string; pathKeys: string[] };
export type HopTestResult = { success: boolean; latencyMs: number | null; message: string | null; hopLabel: string; routeLabel?: string | null; method?: "tcp" | "ping" | string | null; groupKey?: string | null; groupLabel?: string | null };
export type HopTestLatencyMode = "sum" | "max" | "multi-source" | "remaining-path" | "multi-source-remaining-path";
const markBatchSettled = async (batchId: string) => rawAffectedRows(await executeRaw(`UPDATE ${q("forward_tests")} SET ${q("batchSettled")} = ${boolLiteral(true)} WHERE ${q("batchId")} = ? AND ${q("batchSettled")} = ${boolLiteral(false)}`, [batchId])) > 0;
const loadBatchRows = (batchId: string) => queryRaw<any>(`SELECT * FROM ${q("forward_tests")} WHERE ${q("batchId")} = ? ORDER BY ${q("id")}${lockClause()}`, [batchId]);
export function planManualTunnelProbes(input: { tunnel: any; hops: any[]; exits: any[]; entryHostIds: number[]; hosts: Map<number, any> }) {
  const { tunnel, hosts } = input;
  if (isReverseTunnel(tunnel)) {
    const f = Number(tunnel.entryHostId), t = Number(tunnel.exitHostId);
    return [{ fromHostId: f, toHostId: t, targetIp: "127.0.0.1", targetPort: Number(tunnel.mode === "tls" ? tunnel.reverseListenPort : tunnel.listenPort), hopIndex: 0, hopCount: 1, hopLabel: `1/1 ${f}->${t}`, routeLabel: `${hosts.get(f)?.name || f} -> ${hosts.get(t)?.name || t}`, pathKeys: ["reverse"] }];
  }
  const hops = input.hops.length >= 2 ? input.hops : [{ hostId: tunnel.entryHostId }, { hostId: tunnel.exitHostId, listenPort: tunnel.listenPort }], paths: Array<{ key: string; nodes: any[] }> = [];
  for (const eid of Array.from(new Set(input.entryHostIds))) {
    const entry = { hostId: eid };
    if (isTunnelRelayFailover(tunnel, hops)) tunnelRelayCandidates(hops).forEach((r: any, i) => paths.push({ key: `entry-${eid}-relay-${i + 1}`, nodes: [entry, r, hops[hops.length - 1]] }));
    else if (hops.length >= 3) paths.push({ key: `entry-${eid}`, nodes: [entry, ...hops.slice(1)] });
    else {
      paths.push({ key: `entry-${eid}-primary`, nodes: [entry, { hostId: tunnel.exitHostId, listenPort: tunnel.listenPort, connectHost: tunnel.connectHost }] });
      if (isEnabled(tunnel.loadBalanceEnabled) && normalizeExitGroupStrategy(tunnel.loadBalanceStrategy) !== "none") input.exits.filter((n) => n.isEnabled == null || isEnabled(n.isEnabled)).forEach((ex, i) => paths.push({ key: `entry-${eid}-exit-${i + 2}`, nodes: [entry, ex] }));
    }
  }
  const edges = new Map<string, ManualTunnelProbe>();
  for (const path of paths) for (let i = 0; i < path.nodes.length - 1; i++) {
    const fromHostId = Number(path.nodes[i].hostId), next = path.nodes[i + 1], toHostId = Number(next.hostId), nextHost = hosts.get(toHostId);
    const targetIp = hops.length >= 3 ? selectTunnelHopDialAddress(next, nextHost, tunnel) : selectTunnelDialAddress({ ...tunnel, connectHost: next.connectHost }, nextHost), targetPort = Number(next.listenPort);
    if (!fromHostId || !toHostId || !targetIp || !rlPort(targetPort)) throw new Error(`TUNNEL_HOP_TEST_TARGET_INVALID from=${fromHostId} to=${toHostId} target=${targetIp || "-"} port=${targetPort || "-"}`);
    const key = `${fromHostId}:${toHostId}:${targetIp}:${targetPort}`, prev = edges.get(key);
    if (prev) prev.pathKeys.push(path.key);
    else edges.set(key, { fromHostId, toHostId, targetIp, targetPort, hopIndex: i, hopCount: path.nodes.length - 1, hopLabel: `${i + 1}/${path.nodes.length - 1} ${fromHostId}->${toHostId}`, routeLabel: `${hosts.get(fromHostId)?.name || `主机${fromHostId}`} -> ${nextHost?.name || `主机${toHostId}`}`, pathKeys: [path.key] });
  }
  if (!edges.size) throw new Error("隧道没有可测试的有效链路");
  return Array.from(edges.values()).sort((a, b) => a.hopIndex - b.hopIndex);
}
export async function queueManualTunnelProbeBatch(tunnel: any, probes: ManualTunnelProbe[]) {
  if (!probes.length) throw new Error("隧道没有可测试的有效链路");
  const probeMethod = tunnelProbeMethod(tunnel), batchId = `tp-${randomUUID()}`;
  const message = JSON.stringify({ ...parseJsonObject(structuredLinkTestMessage({ kind: "tunnel-hop-pending", tunnelId: tunnel.id, message: `隧道逐段探测中：${probes.length} 段`, totalLatencyMs: null, details: probes.map((p) => ({ ...p, success: false, pending: true, latencyMs: null, method: probeMethod })) })), batchId, deadlineAt: Date.now() + SELF_TEST_MAX_LIFETIME_SECONDS * 1000 });
  return withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) throw new Error("DB not available");
    const [cur] = await queryRaw<any>(`SELECT ${q("lastTestStatus")}, ${q("lastTestMessage")} FROM ${q("tunnels")} WHERE ${q("id")} = ?${lockClause()}`, [Number(tunnel.id)]);
    if (!cur) throw new Error("隧道不存在");
    const pending = parseJsonObject(cur.lastTestMessage), same = Array.isArray(pending.details) && pending.details.length === probes.length && probes.every((p) => pending.details.some((d: any) => d.fromHostId === p.fromHostId && d.toHostId === p.toHostId && d.targetIp === p.targetIp && d.targetPort === p.targetPort && resolveSegmentProbeMethod(d.method, "tcp") === probeMethod && JSON.stringify(d.pathKeys) === JSON.stringify(p.pathKeys)));
    if (["pending", "running"].includes(cur.lastTestStatus) && pending.deadlineAt > Date.now() && String(pending.batchId || "").startsWith("tp-") && same) { selfTestSweepActivity.markActive(); return { success: false, pending: true, latencyMs: null, message: cur.lastTestMessage as string, batchId: pending.batchId as string }; }
    for (const p of probes) await createForwardTest({ ruleId: 0, userId: Number(tunnel.userId), hostId: p.fromHostId, batchId, message: JSON.stringify({ ...p, kind: "tunnel-hop", tunnelId: Number(tunnel.id), batchId, method: probeMethod }) });
    await db.update(tunnels).set({ lastTestStatus: "pending", lastTestMessage: message, lastTestAt: nowDate() }).where(eq(tunnels.id, Number(tunnel.id)));
    selfTestSweepActivity.markActive(); return { success: false, pending: true, latencyMs: null, message, batchId };
  });
}
export async function settleManualTunnelProbeBatch(batchId: string) {
  if (!batchId?.startsWith("tp-")) return false;
  return withDatabaseTransaction(async () => {
    const rows = await loadBatchRows(batchId); if (!rows.length || rows.every(isProbeRowSettled)) return false;
    const tunnelId = posInt(parseJsonObject(rows[0].requestMessage).tunnelId); if (!tunnelId) return false; const db = await getDb(); if (!db) throw new Error("DB not available");
    const [tunnel] = await db.select().from(tunnels).where(eq(tunnels.id, tunnelId)).limit(1), pending = parseJsonObject(tunnel?.lastTestMessage), fbMethod = tunnelProbeMethod(tunnel);
    const details = rows.map((row) => { const req = parseJsonObject(row.requestMessage), ok = row.status === "success" && Number(row.latencyMs) > 0; return { ...req, success: ok, latencyMs: ok ? Number(row.latencyMs) : null, pending: isProbeRowPending(row), method: resolveSegmentProbeMethod(req.method, fbMethod), message: probeRowOutcomeMessage(row) }; });
    if (rows.some(isProbeRowPending)) { if (tunnel && pending.batchId === batchId) await db.update(tunnels).set({ lastTestMessage: JSON.stringify({ ...pending, details }) }).where(and(eq(tunnels.id, tunnelId), eq(tunnels.lastTestMessage, tunnel.lastTestMessage!))); return false; }
    if (!await markBatchSettled(batchId) || !tunnel || pending.batchId !== batchId) return false;
    const summary = aggregateManualTunnelProbes(details), message = structuredLinkTestMessage({ kind: "tunnel-hop-summary", tunnelId, details, totalLatencyMs: summary.latencyMs, message: summary.success ? `隧道逐段探测成功，总延迟 ${summary.latencyMs}ms（${summary.available}/${summary.total} 路可用）` : "隧道逐段探测失败：没有完整可用路径，请查看失败分段详情" });
    if (!rawAffectedRows(await executeRaw(`UPDATE ${q("tunnels")} SET ${q("lastTestStatus")} = ?, ${q("lastTestMessage")} = ?, ${q("lastLatencyMs")} = ?, ${q("lastTestAt")} = ? WHERE ${q("id")} = ? AND ${q("lastTestMessage")} = ?`, [summary.success ? "success" : "failed", message, summary.latencyMs, nowDate(), tunnelId, tunnel.lastTestMessage]))) return false;
    await insertTunnelLatencyStat({ tunnelId, latencyMs: summary.latencyMs, isTimeout: !summary.success }, { updateTunnel: false });
    for (const d of details) await insertTunnelLatencyStat({ tunnelId, latencyMs: d.latencyMs, isTimeout: !d.success, seriesKey: `hop-${d.fromHostId}-${d.toHostId}`, seriesLabel: d.routeLabel }, { updateTunnel: false });
    appendPanelLog(summary.success ? "info" : "warn", `[TunnelTest] completed tunnel=${tunnelId} batch=${batchId} segments=${rows.length} paths=${summary.available}/${summary.total} latency=${summary.latencyMs ?? "-"}ms`);
    return true;
  });
}
async function recoverUnsettled(prefix: "tp-" | "rt-" | "fc-", settle: (batchId: string) => Promise<boolean>) {
  const batches = await queryRaw<{ batchId: string }>(`SELECT ${q("batchId")} FROM ${q("forward_tests")} WHERE ${q("batchSettled")} = ${boolLiteral(false)} AND ${q("batchId")} LIKE ? GROUP BY ${q("batchId")} HAVING SUM(CASE WHEN ${q("status")} IN ('pending', 'running') THEN 1 ELSE 0 END) = 0 LIMIT 100`, [`${prefix}%`]);
  for (const { batchId } of batches) await settle(batchId);
  if (batches.length === 100) selfTestSweepActivity.markActive();
}
export async function recoverManualTunnelProbeBatches() {
  await recoverUnsettled("tp-", settleManualTunnelProbeBatch);
  const cutoff = Math.floor(Date.now() / 1000) - SELF_TEST_MAX_LIFETIME_SECONDS, candidates = await queryRaw<any>(`SELECT ${q("id")}, ${q("lastTestAt")}, ${q("lastTestMessage")} FROM ${q("tunnels")} WHERE ${q("lastTestStatus")} IN ('pending', 'running') OR ${q("lastTestMessage")} LIKE '%"kind":"tunnel-hop-pending"%'`);
  if (candidates.length) selfTestSweepActivity.markActive();
  for (const row of candidates) {
    const old = parseJsonObject(row.lastTestMessage); if (String(old.batchId || "").startsWith("tp-")) continue;
    const started = Date.parse(old.generatedAt || "") / 1000; if ((Number.isFinite(started) ? started : Number(row.lastTestAt)) >= cutoff) continue;
    const message = structuredLinkTestMessage({ kind: "tunnel-hop-summary", tunnelId: Number(row.id), message: "探测超时或任务状态已失效，请重新发起探测", details: (old.details || []).map((d: any) => (d.pending ? { ...d, pending: false, success: false, latencyMs: null, message: "未收到探测结果" } : d)) });
    await executeRaw(`UPDATE ${q("tunnels")} SET ${q("lastTestStatus")} = 'failed', ${q("lastLatencyMs")} = NULL, ${q("lastTestMessage")} = ? WHERE ${q("id")} = ? AND ${q("lastTestMessage")} = ?`, [message, row.id, row.lastTestMessage]);
  }
}
export async function queueRuleTunnelProbeBatch(rule: any, tunnel: any, probes: ManualTunnelProbe[], hosts: Map<number, any>) {
  if (!probes.length) throw new Error("隧道没有可测试的有效链路");
  const batchId = `rt-${randomUUID()}`, hopMethod = tunnelProbeMethod(tunnel), requests: any[] = probes.map((p) => ({ ...p, kind: "tunnel-hop", method: hopMethod })), targets = new Map<number, Set<string>>();
  for (const p of probes.filter((p) => p.hopIndex === p.hopCount - 1)) { const keys = targets.get(p.toHostId) || (targets.set(p.toHostId, new Set()), targets.get(p.toHostId)!); p.pathKeys.forEach((k) => keys.add(k)); }
  for (const [fromHostId, keys] of targets) requests.push({ kind: "forward-via-tunnel", fromHostId, toHostId: null, targetIp: rule.targetIp, targetPort: rule.targetPort, method: linkProbeMethodForRule(rule), pathKeys: [...keys], hopLabel: `出口 -> 目标 ${rule.targetIp}:${rule.targetPort}`, routeLabel: `${hosts.get(fromHostId)?.name || `主机${fromHostId}`} -> 目标 ${rule.targetIp}:${rule.targetPort}` });
  return withDatabaseTransaction(async () => {
    let id = 0;
    for (const req of requests) id = Number(await createForwardTest({ ruleId: Number(rule.id), userId: Number(rule.userId), hostId: req.fromHostId, batchId, message: JSON.stringify({ ...req, tunnelId: Number(tunnel.id), entryHostId: Number(tunnel.entryHostId), exitHostId: Number(tunnel.exitHostId), batchId }) }));
    appendPanelLog("info", `[SelfTest] rule=${rule.id} tunnel=${tunnel.id} batch=${batchId} queued segments=${requests.length}`);
    return { id, queued: requests.length, hostIds: [...new Set(requests.map((r) => Number(r.fromHostId)))] };
  });
}
export async function queueChainedRuleTunnelProbeBatch(rule: any, rootTunnel: any, plan: ResolvedRuleChainedPlan) {
  if (!plan.probes.length) throw new Error("隧道没有可测试的有效链路");
  const batchId = `rt-${randomUUID()}`, activeHostIds = new Set<number>();
  const queued = await withDatabaseTransaction(async () => {
    let id = 0;
    for (const p of plan.probes) {
      const payload = JSON.stringify({ edgeKey: p.edgeKey, kind: p.kind, fromHostId: p.fromHostId, toHostId: p.toHostId, dispatchHostId: p.dispatchHostId, targetIp: p.targetIp, targetPort: p.targetPort, method: p.method, hopIndex: p.hopIndex, hopCount: p.hopCount, hopLabel: p.hopLabel, routeLabel: p.routeLabel, pathKeys: p.pathKeys, ...(p.dnatPassthrough ? { dnatPassthrough: true, nextEdgeKeys: p.nextEdgeKeys || [] } : {}), ...(p.downstreamRuleId ? { downstreamRuleId: p.downstreamRuleId } : {}), tunnelId: Number(p.probeTunnelId || rootTunnel.id), entryHostId: Number(rootTunnel.entryHostId), exitHostId: Number(rootTunnel.exitHostId), batchId });
      const preFailed = typeof p.preFailedError === "string" && p.preFailedError.trim().length > 0;
      id = Number(await createForwardTest({ ruleId: Number(rule.id), userId: Number(rule.userId), hostId: p.dispatchHostId, batchId, requestMessage: payload, message: preFailed ? p.preFailedError!.trim() : payload, status: preFailed ? "failed" : "pending", listenOk: false, targetReachable: false, forwardOk: false }));
      if (!preFailed) activeHostIds.add(p.dispatchHostId);
    }
    appendPanelLog("info", `[SelfTest] rule=${rule.id} chained-tunnel=${rootTunnel.id} batch=${batchId} chainRules=${plan.chainItems.map((i) => i.ruleId).join("->")} queued segments=${plan.probes.length} activeHosts=${activeHostIds.size}`);
    return { id, queued: plan.probes.length, hostIds: Array.from(activeHostIds) };
  });
  if (!queued.hostIds.length) await settleRuleTunnelProbeBatch(batchId);
  return queued;
}
export async function settleRuleTunnelProbeBatch(batchId: string) {
  if (!batchId?.startsWith("rt-")) return false;
  return withDatabaseTransaction(async () => {
    const rows = await loadBatchRows(batchId); if (!rows.length || rows.every(isProbeRowSettled)) return false;
    const result = buildRuleTunnelProbeResult(rows)!; if (result.status === "running" || !await markBatchSettled(batchId)) return false;
    await insertTcpingStat({ ruleId: Number(result.ruleId), hostId: Number(result.hostId), latencyMs: result.latencyMs, isTimeout: result.status !== "success" });
    clearRuleLatencyQueryCaches();
    const missing = [...new Set(rows.filter((r) => r.status === "timeout").map((r) => r.hostId))];
    appendPanelLog(result.status === "success" && !missing.length ? "info" : "warn", `[SelfTest] rule=${result.ruleId} batch=${batchId} completed segments=${rows.length} status=${result.status} latency=${result.latencyMs ?? "-"}ms unreportedHosts=${missing.join(",") || "-"}`);
    return true;
  });
}
export const recoverRuleTunnelProbeBatches = () => recoverUnsettled("rt-", settleRuleTunnelProbeBatch);
const cleanLbl = (v: unknown) => String(v || "").replace(/^第\s*\d+\s*跳\s*/, "").replace(/\s+/g, " ").trim();
function parseEndpoints(d: HopTestResult, i: number) {
  const parts = String(d.routeLabel || "").replace(/\s+/g, " ").trim().split(/\s*(?:->|→)\s*/).filter(Boolean);
  if (parts.length >= 2) return { from: cleanLbl(parts[0]), to: cleanLbl(parts.slice(1).join(" -> ")) };
  const m = String(d.hopLabel || "").replace(/\s+/g, " ").trim().match(/(?:(?:入口|出口)\s*)?(?:\d+\s*\/\s*\d+\s*)?(.+?)\s*->\s*(.+)$/);
  return m ? { from: cleanLbl(m[1]), to: cleanLbl(m[2]) } : { from: i === 0 ? "入口" : `节点 ${i + 1}`, to: `节点 ${i + 2}` };
}
function multiSourceInit(details: HopTestResult[]) {
  if (details.length < 2) return null;
  const firstTo = parseEndpoints(details[0], 0).to; if (!firstTo) return null;
  const idx: number[] = []; for (let i = 0; i < details.length; i++) { if (details[i].groupKey || parseEndpoints(details[i], i).to !== firstTo) break; idx.push(i); }
  return idx.length >= 2 && new Set(idx.map((i) => parseEndpoints(details[i], i).from).filter(Boolean)).size >= 2 ? idx : null;
}
function remainingPathDetails(details: HopTestResult[], multi: boolean) {
  const init = multi ? multiSourceInit(details) : null;
  if (details.length < 2 || (multi && !init)) return details;
  const sharedStart = init?.length || 0, ok = (d: HopTestResult) => d.success && Number.isFinite(Number(d.latencyMs));
  if (!(multi ? init!.some((i) => ok(details[i])) && details.slice(sharedStart).every(ok) : details.every(ok))) return details;
  const cum = details.map((d) => Math.max(0, Number(d.latencyMs) || 0)), firstShared = sharedStart < cum.length ? cum[sharedStart] : 0;
  return details.map((d, i) => ({ ...d, latencyMs: !d.success ? null : init?.includes(i) ? Math.max(0, cum[i] - firstShared) : i === details.length - 1 ? cum[i] : Math.max(0, cum[i] - cum[i + 1]) }));
}
export function aggregateHopTestResults(ownerId: number, rawDetails: HopTestResult[], options: { successPrefix: string; failurePrefix: string; totalLabel?: string; latencyMode?: HopTestLatencyMode; successMode?: "all" | "any" | "multi-source" }) {
  const multiRem = options.latencyMode === "multi-source-remaining-path", mode = multiRem ? "multi-source" : options.successMode;
  const isOk = (list: HopTestResult[]) => mode === "any" ? list.some((v) => v.success) : mode !== "multi-source" ? list.every((v) => v.success) : (() => { const init = multiSourceInit(list); return !init ? list.every((d) => d.success) : init.some((i) => list[i].success) && list.slice(init.length).every((d) => d.success); })();
  const details = isOk(rawDetails) && (options.latencyMode === "remaining-path" || multiRem) ? remainingPathDetails(rawDetails, multiRem) : rawDetails;
  const okDetails = details.filter((v) => v.success), verified = isOk(details), latDetails = mode === "any" ? okDetails : details, lats = latDetails.map((v) => Number(v.latencyMs) || 0), sum = lats.reduce((s, v) => s + v, 0);
  const initLat = options.latencyMode === "multi-source" ? multiSourceInit(latDetails) : null, initRaw = multiRem ? multiSourceInit(rawDetails) : null;
  const totalLatency = !verified ? null : options.latencyMode === "max" ? lats.reduce((m, v) => Math.max(m, v), 0) : options.latencyMode === "multi-source" ? (initLat ? Math.max(...initLat.map((i) => lats[i] || 0)) + lats.slice(initLat.length).reduce((s, v) => s + v, 0) : sum) : options.latencyMode === "remaining-path" || multiRem ? (initRaw ? initRaw.map((i) => rawDetails[i]).filter((d) => d?.success) : rawDetails.slice(0, 1)).reduce((m, d) => Math.max(m, Number(d?.latencyMs) || 0), 0) : sum;
  const lines = details.map((v) => `${String(v.routeLabel || v.hopLabel || "未知链路").trim()} ${v.success ? "成功" : "失败"}${v.success && v.latencyMs !== null ? ` ${v.latencyMs}ms` : ""}${!v.success && v.message ? `：${v.message}` : ""}`);
  const msEntries = mode === "multi-source" ? multiSourceInit(details) : null, avail = msEntries ? `${msEntries.filter((i) => details[i].success).length}/${msEntries.length} 个入口可用` : okDetails.length === details.length ? `${details.length} 跳` : `${okDetails.length}/${details.length} 路可用`;
  return { ownerId, success: verified, latencyMs: totalLatency, message: verified ? `${options.successPrefix}，${options.totalLabel || "总延迟"} ${totalLatency}ms（${avail}）` : `${options.failurePrefix}：${lines.join("；")}`, details };
}
export function buildForwardChainProbeResult(rows: any[]) {
  if (!rows.length) return undefined;
  const settled = rows.find((r) => typeof r?.message === "string" && r.message.includes("forward-chain-hop-summary") && parseJsonObject(r.message).kind === "forward-chain-hop-summary");
  if (settled) return settled;
  let groupId = 0, latencyMode: HopTestLatencyMode = "sum";
  const details = rows.map((row, i) => {
    const req = parseSelfTestMeta(row?.requestMessage ?? row?.message) as any;
    if (!groupId && Number(req?.groupId || 0) > 0) groupId = Number(req.groupId);
    if (req?.latencyMode === "multi-source-remaining-path") latencyMode = "multi-source-remaining-path";
    else if (req?.latencyMode === "remaining-path" && latencyMode === "sum") latencyMode = "remaining-path";
    const ok = row.status === "success" && Number(row.latencyMs) > 0;
    return { success: ok, pending: isProbeRowPending(row), latencyMs: ok ? Number(row.latencyMs) : null, message: probeRowOutcomeMessage(row), hopLabel: String(req?.hopLabel || `hop-${i + 1}`), routeLabel: typeof req?.routeLabel === "string" ? req.routeLabel : null, method: normalizeLinkProbeMethod(req?.method) };
  });
  const last = rows[rows.length - 1];
  if (details.some((d) => d.pending)) return { ...last, status: "running" as const, listenOk: false, targetReachable: false, forwardOk: false, latencyMs: null, message: structuredLinkTestMessage({ kind: "forward-chain-hop-summary", groupId, message: `转发链逐跳探测中：${details.filter((d) => !d.pending).length}/${rows.length}`, details, totalLatencyMs: null }) };
  const agg = aggregateHopTestResults(groupId, details.map(({ pending: _p, ...d }) => d), { successPrefix: "转发链逐跳测试成功", failurePrefix: "转发链逐跳测试失败", latencyMode });
  const status = agg.success ? "success" as const : rows.some((r) => r.status === "timeout") ? "timeout" as const : "failed" as const;
  return { ...last, status, listenOk: agg.success, targetReachable: agg.success, forwardOk: agg.success, latencyMs: agg.success ? agg.latencyMs : null, message: structuredLinkTestMessage({ kind: "forward-chain-hop-summary", groupId, message: agg.message, details: agg.details, totalLatencyMs: agg.latencyMs }) };
}
export async function settleForwardChainProbeBatch(batchId: string) {
  if (!batchId?.startsWith("fc-")) return false;
  return withDatabaseTransaction(async () => {
    const rows = await loadBatchRows(batchId); if (!rows.length || rows.every(isProbeRowSettled) || rows.some(isProbeRowPending)) return false;
    const res = buildForwardChainProbeResult(rows); if (!res || res.status === "running" || !await markBatchSettled(batchId)) return false;
    const summaryRowId = Number(res.id || rows[rows.length - 1]?.id || 0);
    if (summaryRowId > 0) await executeRaw(`UPDATE ${q("forward_tests")} SET ${q("status")} = ?, ${q("listenOk")} = ?, ${q("targetReachable")} = ?, ${q("forwardOk")} = ?, ${q("latencyMs")} = ?, ${q("message")} = ?, ${q("updatedAt")} = ? WHERE ${q("id")} = ?`, [res.status, !!res.listenOk, !!res.targetReachable, !!res.forwardOk, res.latencyMs ?? null, res.message ?? null, nowDate(), summaryRowId]);
    const groupId = Number((parseSelfTestMeta(rows[0]?.requestMessage ?? rows[0]?.message) as any)?.groupId || 0), ruleId = Number(res.ruleId || 0), ok = res.status === "success";
    if (groupId > 0) await insertForwardGroupLatencyStat({ groupId, latencyMs: ok ? (res.latencyMs ?? null) : null, isTimeout: !ok });
    if (ruleId > 0) clearRuleLatencyQueryCaches();
    const missing = [...new Set(rows.filter((r) => r.status === "timeout").map((r) => r.hostId))];
    appendPanelLog(ok && !missing.length ? "info" : "warn", `[SelfTest] forward-chain group=${groupId || "-"} rule=${ruleId || "-"} batch=${batchId} completed segments=${rows.length} status=${res.status} latency=${res.latencyMs ?? "-"}ms unreportedHosts=${missing.join(",") || "-"}`);
    return true;
  });
}
export const recoverForwardChainProbeBatches = () => recoverUnsettled("fc-", settleForwardChainProbeBatch);
