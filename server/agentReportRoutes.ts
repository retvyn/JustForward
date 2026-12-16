import { Router, type Request, type Response } from "express";
import * as db from "./db";
import { sourceAnalyticsEnabled, parseSourceObservations } from "./repositories/operationsRepository";
import { isHostMetricsWatching } from "./agentEvents";
import { resolveEnabledTunnelEntryHostIds } from "./userAgentRefresh";
import { enqueueTrafficIngest, shouldAccountForwardRuleTraffic, trafficAccountingHostIds } from "./trafficIngestPipeline";
import {
  combineAgentProbeCounts, hasAgentProbeCounter, isAgentForwardGroupLatencyResult, isAgentHostTrafficStat,
  isAgentTcpingResult, isAgentTrafficStat, isAgentTunnelTcpingResult, normalizeAgentProbeCounts, optionalAgentProbeCounts,
  type AgentForwardGroupLatencyResult, type AgentHostTrafficStat, type AgentTcpingResult, type AgentTrafficStat, type AgentTunnelTcpingResult,
} from "../shared/agentDtos";
import { cleanTunnelSeriesKey, cleanTunnelSeriesLabel } from "./linkTestMessages";
import { recordForwardGroupAutoHopLatency } from "./forwardGroupAutoLatencyState";
import { getTunnelAutoHopAggregate, recordTunnelAutoHopLatency } from "./tunnelAutoLatencyState";
import { getTunnelMultiEntryLatency, recordTunnelMultiEntryLatency } from "./tunnelMultiEntryLatencyState";
import { tunnelMultiEntryProbeMessage } from "./tunnelMultiEntryProbeMessage";
import { completeLookingGlassAgentTask, updateLookingGlassAgentTaskProgress, type LookingGlassMethod } from "./lookingGlassAgentTasks";
import { completeIperf3AgentTask } from "./iperf3AgentTasks";
import { claimLinkSpeedTask, reportLinkSpeedTask } from "./linkSpeedTasks";
import { getAgentHostIdentityFromRequest } from "./agentAuth";
import { mapWithConcurrency } from "./asyncPool";
import { forwardGroupProbeTopologyKey, tunnelProbeTopologyKey } from "./probeTopology";
import { isReverseTunnel } from "../shared/tunnelDirection";
import { observeReverseTunnelConnection, reverseTunnelProbeKey } from "./reverseTunnelStatus";
import { withKeyedTaskLock } from "./keyedTaskLock";
import { isTunnelRelayFailover, tunnelRelayCandidates } from "../shared/tunnelRelay";
import { hostTrafficExcluded } from "../shared/hostTrafficPolicy";
import { exitGroupUsesMultipleExits } from "../shared/exitStrategy";
import { isRuleLatencyReportMethodCompatible } from "../shared/latencyProbe";
import { combineTunnelRuleLatencySample, validateTunnelRuleLatencyReport } from "./ruleLatency";
import { respondIfDatabaseUnavailable } from "./databaseHealthRoutes";
import { resolveChainedPeriodicDownstreamLatency } from "./ruleChainedTopology";
import { clearRuleLatencyQueryCaches } from "./ruleLatencyQueryCache";
import { agentTcpingReportGate } from "./agentTcpingReportGate";
import { selectAgentTrafficReportInterval } from "./agentHeartbeatGate";
import { pruneMapEntries, setBoundedMapValue } from "./boundedCache";
import { probeCounterSnapshot, type ProbeCounterSnapshot } from "./repositories/probeCounterRepository";
import { agentProbeCounterReportGate } from "./agentProbeCounterReportGate";
import { registerDatabaseCloseHook } from "./dbRuntime";

export { shouldAccountForwardRuleTraffic, trafficAccountingHostIds };

const VERBOSE_REPORTS = /^(1|true|yes|on)$/i.test(String(process.env.JUSTFORWARD_VERBOSE_AGENT_REPORTS || ""));
const LOG_CACHE_MAX = 20_000;
const trafficLogBuckets = new Map<string, { lastLoggedAt: number; updatedAt: number; samples: number; bytesIn: number; bytesOut: number; connectionsMax: number }>();
const reportLogTimes = new Map<string, number>();
registerDatabaseCloseHook(() => { trafficLogBuckets.clear(); reportLogTimes.clear(); });
export const getAgentReportLogCacheStats = () => ({ trafficLogBuckets: trafficLogBuckets.size, reportLogTimes: reportLogTimes.size });
setInterval(() => {
  const now = Date.now(), exp = (ts: number) => !Number.isFinite(ts) || now - ts >= 3_600_000;
  pruneMapEntries(trafficLogBuckets, (b) => exp(b.updatedAt));
  pruneMapEntries(reportLogTimes, exp);
}, 600_000).unref?.();

function shouldLog(key: string, intervalMs: number) {
  const now = Date.now();
  if (now - (reportLogTimes.get(key) || 0) < intervalMs) return false;
  setBoundedMapValue(reportLogTimes, key, now, LOG_CACHE_MAX);
  return true;
}

function logTrafficSample(key: string, label: string, bytesIn: number, bytesOut: number, connections: number) {
  if (!VERBOSE_REPORTS) return;
  const now = Date.now(), b = trafficLogBuckets.get(key) || { lastLoggedAt: 0, updatedAt: now, samples: 0, bytesIn: 0, bytesOut: 0, connectionsMax: 0 };
  b.samples += 1; b.bytesIn += Math.max(0, Number(bytesIn) || 0); b.bytesOut += Math.max(0, Number(bytesOut) || 0);
  b.connectionsMax = Math.max(b.connectionsMax, Number(connections) || 0); b.updatedAt = now;
  if (b.lastLoggedAt === 0 || now - b.lastLoggedAt >= 10_000) {
    console.log(`${label} samples=${b.samples} in=${b.bytesIn} out=${b.bytesOut} connectionsMax=${b.connectionsMax}`);
    setBoundedMapValue(trafficLogBuckets, key, { lastLoggedAt: now, updatedAt: now, samples: 0, bytesIn: 0, bytesOut: 0, connectionsMax: 0 }, LOG_CACHE_MAX);
  } else setBoundedMapValue(trafficLogBuckets, key, b, LOG_CACHE_MAX);
}

function logTrafficSummary(i: { hostId: number; hostName?: string; reported: number; accepted: number; routedAway: number; ignored: number; bytesIn: number; bytesOut: number; hostBytesIn?: number; hostBytesOut?: number; duplicate?: boolean; durationMs: number }) {
  if (i.hostId <= 0 || !shouldLog(`traffic-summary:${i.hostId}`, 300_000)) return;
  const name = String(i.hostName || "-").replace(/[\r\n\t]+/g, " ").slice(0, 96);
  const hb = i.hostBytesIn !== undefined || i.hostBytesOut !== undefined ? ` hostBytes=${Math.max(0, Number(i.hostBytesIn) || 0)}/${Math.max(0, Number(i.hostBytesOut) || 0)}` : "";
  console.info(`[Agent Traffic] summary host=${i.hostId} name=${name} reported=${i.reported} accepted=${i.accepted} routedAway=${i.routedAway} ignored=${i.ignored} bytes=${Math.max(0, Number(i.bytesIn) || 0)}/${Math.max(0, Number(i.bytesOut) || 0)}${hb} duplicate=${i.duplicate === true} duration=${Math.max(0, Number(i.durationMs) || 0)}ms`);
}

function compactTrafficStats(value: unknown): AgentTrafficStat[] {
  if (!Array.isArray(value)) return [];
  const out: AgentTrafficStat[] = [];
  for (const row of value) if (Array.isArray(row) && Number.isFinite(Number(row[0]))) out.push({ ruleId: Number(row[0]), bytesIn: Number(row[1]) || 0, bytesOut: Number(row[2]) || 0, connections: Number(row[3]) || 0 });
  return out;
}
const compactHostTraffic = (v: unknown): AgentHostTrafficStat | null => (Array.isArray(v) && (Number.isFinite(Number(v[0])) || Number.isFinite(Number(v[1]))) ? { bytesIn: Number(v[0]) || 0, bytesOut: Number(v[1]) || 0 } : null);
const posLatency = (v: unknown): number | null => (typeof v === "number" && v > 0 ? v : null);
const sameTarget = (a: unknown, b: unknown) => String(a || "").trim().replace(/^\[|\]$/g, "").toLowerCase() === String(b || "").trim().replace(/^\[|\]$/g, "").toLowerCase();

function groupByPosId<T>(items: T[], getId: (x: T) => unknown) {
  const m = new Map<number, T[]>();
  for (const x of items) { const id = Number(getId(x) || 0); if (id <= 0) continue; const arr = m.get(id); if (arr) arr.push(x); else m.set(id, [x]); }
  return m;
}

export function tunnelProbeTargetHostId(tunnel: any, hops: any[], exitNodes: any[], report: AgentTunnelTcpingResult, seriesKey = "") {
  const hi = Number(report.hopIndex), hc = Number(report.hopCount);
  if (Number.isInteger(hi) && Number.isInteger(hc) && hc > 0) {
    if (isTunnelRelayFailover(tunnel, hops) && /^relay-\d+$/.test(seriesKey)) {
      const relay = tunnelRelayCandidates(hops)[Number(seriesKey.slice(6)) - 1] as any;
      if (relay && hi === 0) return Number(relay.hostId || 0) || null;
      if (relay && hi === 1) return Number(hops[hops.length - 1]?.hostId || 0) || null;
    }
    return Number(hops[hi + 1]?.hostId || 0) || null;
  }
  if (seriesKey === "primary") return Number(tunnel?.exitHostId || 0) || null;
  const em = seriesKey.match(/^exit-(\d+)$/);
  if (em && tunnel?.loadBalanceEnabled && exitGroupUsesMultipleExits(tunnel?.loadBalanceStrategy)) {
    const idx = Number(em[1]) - 2;
    const active = [...(exitNodes || [])].filter((n) => n?.isEnabled !== false && Number(n?.hostId || 0) > 0 && Number(n?.listenPort || 0) > 0).sort((a, b) => Number(a?.seq || 0) - Number(b?.seq || 0));
    if (idx >= 0) return Number(active[idx]?.hostId || 0) || null;
  }
  return Number(tunnel?.exitHostId || 0) || null;
}

type TunnelRelayAggregate = { key: string; label: string; aggregate: { success: boolean; latencyMs: number | null; probeCount?: number; probeSuccesses?: number } | null };
export function readyTunnelRelayAggregates(aggs: TunnelRelayAggregate[]) {
  const done = aggs.filter((x): x is TunnelRelayAggregate & { aggregate: NonNullable<TunnelRelayAggregate["aggregate"]> } => x.aggregate !== null);
  return done.some((x) => x.aggregate.success) || done.length === aggs.length ? done : [];
}

export async function validateTunnelProbeSource(hostId: number, tunnel: any, report: AgentTunnelTcpingResult, ctx?: { hops: any[]; exitNodes: any[]; entryHostIds?: Set<number>; topologyKey?: string }) {
  if (!tunnel?.isEnabled) return false;
  const hops = ctx?.hops || await db.getTunnelHops(Number(tunnel.id)) as any[];
  const exitNodes = ctx?.exitNodes || await db.getTunnelExitNodes(Number(tunnel.id)) as any[];
  const tk = String((report as any).topologyKey || ""), expectedTk = ctx?.topologyKey || tunnelProbeTopologyKey(tunnel, hops, exitNodes);
  if (tk && tk !== expectedTk) return false;
  if (isReverseTunnel(tunnel)) {
    const gost = tunnel.mode === "tls";
    return Number(hostId) === Number(tunnel.entryHostId) && tk === expectedTk && report.probeKey === reverseTunnelProbeKey(tunnel)
      && Number(report.targetPort) === Number(gost ? tunnel.reverseListenPort : tunnel.listenPort) && (!gost || report.method === "gost-reverse");
  }
  const hi = Number(report.hopIndex), hc = Number(report.hopCount);
  if (Number.isInteger(hi) && Number.isInteger(hc) && hc > 0) {
    if (isTunnelRelayFailover(tunnel, hops)) {
      const rm = String(report.seriesKey || "").match(/^relay-(\d+)$/), rIdx = Number(rm?.[1] || 0), relays = tunnelRelayCandidates(hops) as any[];
      if (!rm || rIdx <= 0 || rIdx > relays.length || hc !== 2 || hi < 0 || hi > 1) return false;
      const relay = relays[rIdx - 1] as any;
      if (hi === 0) return (ctx?.entryHostIds || await resolveEnabledTunnelEntryHostIds(tunnel)).has(Number(hostId)) && (!report.targetPort || Number(relay?.listenPort || 0) === Number(report.targetPort));
      return Number(relay?.hostId || 0) === Number(hostId) && (!report.targetPort || Number(hops[hops.length - 1]?.listenPort || 0) === Number(report.targetPort));
    }
    if (!Array.isArray(hops) || hops.length - 1 !== hc || hi < 0 || hi >= hc) return false;
    if (hi === 0) { if (!(ctx?.entryHostIds || await resolveEnabledTunnelEntryHostIds(tunnel)).has(Number(hostId))) return false; }
    else if (Number(hops[hi]?.hostId || 0) !== Number(hostId)) return false;
    return !report.targetPort || Number(hops[hi + 1]?.listenPort || 0) === Number(report.targetPort);
  }
  if (!(ctx?.entryHostIds || await resolveEnabledTunnelEntryHostIds(tunnel)).has(Number(hostId))) return false;
  const ports = new Set<number>([Number(tunnel.listenPort || 0)]);
  for (const n of exitNodes) if (n?.isEnabled !== false && Number(n?.listenPort || 0) > 0) ports.add(Number(n.listenPort));
  return !report.targetPort || ports.has(Number(report.targetPort));
}

function branchRank(key: unknown, idx: number): [number, number] {
  const n = String(key || "").trim().toLowerCase();
  if (n === "primary") return [0, 0];
  const em = n.match(/^exit-(\d+)$/); if (em) return [1, Number(em[1])];
  const rm = n.match(/^relay-(\d+)$/); if (rm) return [2, Number(rm[1])];
  return [3, idx];
}

function pickFallbackBranch<T extends { key?: string; latencyMs: number | null; isTimeout: boolean }>(branches: T[], strategy: unknown): T | undefined {
  if (String(strategy || "").trim().toLowerCase() !== "fallback") return undefined;
  return branches.map((b, i) => ({ b, i })).filter(({ b }) => !b.isTimeout && Number(b.latencyMs || 0) > 0)
    .sort((a, b) => { const [ag, ao] = branchRank(a.b.key, a.i), [bg, bo] = branchRank(b.b.key, b.i); return ag - bg || ao - bo || a.i - b.i; })[0]?.b;
}

export function summarizeTunnelBranches(branches: Array<{ key?: string; latencyMs: number | null; isTimeout: boolean; probeCount?: number; probeSuccesses?: number }>, opts?: { strategy?: string }) {
  const ok = branches.filter((b) => !b.isTimeout && Number(b.latencyMs || 0) > 0);
  const norm = (b: typeof branches[number]) => normalizeAgentProbeCounts(b, { legacyZeroAsSuccess: false });
  const okCounts = ok.map(norm).sort((a, b) => b.probeSuccesses / b.probeCount - a.probeSuccesses / a.probeCount);
  const fb = pickFallbackBranch(branches, opts?.strategy), unavailable = ok.length === 0;
  const counts = fb ? norm(fb) : okCounts.length ? okCounts[0] : branches.length ? combineAgentProbeCounts(branches) : { probeCount: 1, probeSuccesses: 0 };
  return {
    unavailable, partial: ok.length > 0 && ok.length < branches.length,
    latencyMs: fb ? Number(fb.latencyMs) : ok.length ? Math.max(...ok.map((b) => Number(b.latencyMs))) : null,
    ...optionalAgentProbeCounts(counts, !unavailable),
  };
}

export function combineTunnelRuleProbeCounts(input: { target: { isTimeout?: unknown; probeCount?: unknown; probeSuccesses?: unknown }; tunnel?: { isTimeout?: unknown; probeCount?: unknown; probeSuccesses?: unknown } | null; combinedIsTimeout: boolean }) {
  const target = normalizeAgentProbeCounts(input.target, { legacyZeroAsSuccess: false });
  if (!input.tunnel) return { probeCount: target.probeCount, probeSuccesses: input.combinedIsTimeout ? 0 : target.probeSuccesses };
  const combined = combineAgentProbeCounts([target, normalizeAgentProbeCounts(input.tunnel)]);
  return input.combinedIsTimeout ? { probeCount: combined.probeCount, probeSuccesses: 0 } : combined;
}

function postReport(r: Router, path: string, fn: (host: any, req: Request, res: Response) => Promise<void> | void, opts: { log?: string; err?: string } = {}) {
  r.post(path, async (req, res) => {
    try {
      const host = await getAgentHostIdentityFromRequest(req);
      if (!host) { res.status(401).json({ error: "Invalid token" }); return; }
      await fn(host, req, res);
    } catch (e) { if (respondIfDatabaseUnavailable(e, res)) return; if (opts.log) console.error(`${opts.log} Error:`, e); res.status(500).json({ error: opts.err || "Internal server error" }); }
  });
}
const reqTaskResult = (req: Request, res: Response) => { const r = req.body?.result; if (!r?.taskId) { res.status(400).json({ error: "result.taskId is required" }); return null; } return r; };

const MAX_TASK_OUTPUT_CHARS = 256 * 1024;
const capStr = (v: unknown, max: number) => String(v ?? "").slice(0, max);

export function registerAgentReportRoutes(agentRouter: Router) {
  postReport(agentRouter, "/api/agent/looking-glass-result", (host, req, res) => {
    const r = reqTaskResult(req, res); if (!r) return;
    res.json({ success: completeLookingGlassAgentTask(host.id, { taskId: capStr(r.taskId, 128), method: r.method as LookingGlassMethod, target: capStr(r.target, 256), port: r.port == null ? undefined : Number(r.port), resolvedAddress: capStr(r.resolvedAddress, 128), resolvedAddresses: Array.isArray(r.resolvedAddresses) ? r.resolvedAddresses.slice(0, 64).map((x: unknown) => capStr(x, 128)) : [], output: capStr(r.output, MAX_TASK_OUTPUT_CHARS), exitCode: r.exitCode == null ? null : Number(r.exitCode), timedOut: !!r.timedOut, durationMs: Number(r.durationMs || 0), startedAt: capStr(r.startedAt || new Date().toISOString(), 64), finishedAt: capStr(r.finishedAt || new Date().toISOString(), 64), error: r.error ? capStr(r.error, 2048) : undefined }) });
  }, { log: "[Agent LookingGlass]" });

  postReport(agentRouter, "/api/agent/looking-glass-progress", (host, req, res) => {
    const r = reqTaskResult(req, res); if (!r) return;
    res.json({ success: updateLookingGlassAgentTaskProgress(host.id, { taskId: capStr(r.taskId, 128), output: capStr(r.output, MAX_TASK_OUTPUT_CHARS), durationMs: Number(r.durationMs || 0), startedAt: capStr(r.startedAt || new Date().toISOString(), 64), error: r.error ? capStr(r.error, 2048) : undefined }) });
  }, { log: "[Agent LookingGlassProgress]" });

  postReport(agentRouter, "/api/agent/link-speed-claim", (h, req, res) => { res.json({ allowed: claimLinkSpeedTask(h.id, capStr(req.body?.taskId, 128), capStr(req.body?.jobId, 128)) }); }, { err: "Speed test claim failed" });
  postReport(agentRouter, "/api/agent/link-speed-result", (h, req, res) => { res.json({ success: reportLinkSpeedTask(h.id, req.body?.result) }); }, { err: "Speed test report failed" });

  postReport(agentRouter, "/api/agent/iperf3-result", (host, req, res) => {
    const r = reqTaskResult(req, res); if (!r) return;
    res.json({ success: completeIperf3AgentTask(host.id, { taskId: capStr(r.taskId, 128), op: r.op === "stop" ? "stop" : "start", port: Number(r.port || 5201), status: r.status === "stopped" ? "stopped" : r.status === "error" ? "error" : "running", output: capStr(r.output, MAX_TASK_OUTPUT_CHARS), pid: r.pid == null ? null : Number(r.pid), startedAt: r.startedAt ? capStr(r.startedAt, 64) : undefined, updatedAt: r.updatedAt ? capStr(r.updatedAt, 64) : undefined, error: r.error ? capStr(r.error, 2048) : undefined }) });
  }, { log: "[Agent Iperf3]" });

  agentRouter.post("/api/agent/traffic", async (req, res) => {
    const started = Date.now(); let hid = 0, hName = "";
    try {
      const host = await getAgentHostIdentityFromRequest(req);
      if (!host) { res.status(401).json({ error: "Invalid token" }); return; }
      hid = Number((host as any).id || 0); hName = cleanTunnelSeriesLabel((host as any).name, "-");
      const analytics = await sourceAnalyticsEnabled();
      const sourceSamples = analytics && typeof req.body?.reportId === "string" ? parseSourceObservations(req.body?.sourceSamples) : [];
      const reportId = typeof req.body?.reportId === "string" ? req.body.reportId.trim().slice(0, 128) : "";
      const producerId = typeof req.body?.reportProducerId === "string" ? req.body.reportProducerId.trim().slice(0, 128) : "";
      const objStats = Array.isArray(req.body?.stats) ? req.body.stats.filter(isAgentTrafficStat) : [];
      const stats = objStats.length ? objStats : compactTrafficStats(req.body?.s);
      const hostTraffic = isAgentHostTrafficStat(req.body?.hostTraffic) ? req.body.hostTraffic : compactHostTraffic(req.body?.h);
      if (!Array.isArray(req.body?.stats) && !Array.isArray(req.body?.s) && !hostTraffic) { res.status(400).json({ error: "stats array or hostTraffic is required" }); return; }

      const out = await enqueueTrafficIngest({ host, analyticsEnabled: analytics, sourceSamples, reportedRuleIds: sourceSamples.map((r) => r.ruleId), sourceStatus: req.body?.sourceStatus, sourceSampledAt: req.body?.sourceSampledAt, trafficReportId: reportId, trafficReportProducerId: producerId, stats, hostTraffic, logSample: logTrafficSample });
      const dur = Date.now() - started;
      if (out.duplicate) {
        logTrafficSummary({ hostId: hid, hostName: hName, reported: stats.length, accepted: 0, routedAway: 0, ignored: 0, bytesIn: 0, bytesOut: 0, hostBytesIn: !out.hasRuleOrSourceWork && hostTraffic ? Number(hostTraffic.bytesIn) || 0 : undefined, hostBytesOut: !out.hasRuleOrSourceWork && hostTraffic ? Number(hostTraffic.bytesOut) || 0 : undefined, duplicate: true, durationMs: dur });
        res.json({ success: true, duplicate: true, sourceAnalyticsEnabled: analytics }); return;
      }
      logTrafficSummary({ hostId: hid, hostName: hName, reported: stats.length, accepted: out.acceptedStatCount, routedAway: out.routedAwayStatCount, ignored: out.ignoredStatCount, bytesIn: out.acceptedBytesIn, bytesOut: out.acceptedBytesOut, hostBytesIn: hostTraffic ? Number(hostTraffic.bytesIn) || 0 : undefined, hostBytesOut: hostTraffic ? Number(hostTraffic.bytesOut) || 0 : undefined, durationMs: dur });
      if (dur >= 2_000 && shouldLog(`traffic-slow:${hid}`, 60_000)) console.warn(`[Agent Traffic] slow host=${hid} name=${hName || "-"} stats=${stats.length} duration=${dur}ms`);
      if (!out.hasRuleOrSourceWork) { res.json({ success: true, sourceAnalyticsEnabled: analytics }); return; }
      res.json({ success: true, sourceAnalyticsEnabled: analytics, trafficReportInterval: selectAgentTrafficReportInterval({ metricsWatching: isHostMetricsWatching(Number(host.id)), strictAccounting: out.strictTrafficAccounting }) });
    } catch (err) { if (respondIfDatabaseUnavailable(err, res)) return; console.error(`[Agent Traffic] Error host=${hid || "-"} name=${hName || "-"}:`, err); res.status(500).json({ error: "Internal server error" }); }
  });

  postReport(agentRouter, "/api/agent/tcping", async (host, req, res) => {
    const pRules: AgentTcpingResult[] = Array.isArray(req.body?.results) ? req.body.results.filter(isAgentTcpingResult) : [];
    const pTunnels: AgentTunnelTcpingResult[] = (Array.isArray(req.body?.tunnels) ? req.body.tunnels : Array.isArray(req.body?.tunnelResults) ? req.body.tunnelResults : []).filter(isAgentTunnelTcpingResult);
    const pGroups: AgentForwardGroupLatencyResult[] = (Array.isArray(req.body?.forwardGroups) ? req.body.forwardGroups : Array.isArray(req.body?.forwardGroupResults) ? req.body.forwardGroupResults : []).filter(isAgentForwardGroupLatencyResult);
    for (const r of [...pRules, ...pTunnels, ...pGroups]) { const c = normalizeAgentProbeCounts(r, { legacyZeroAsSuccess: false }); Object.assign(r, c); r.isTimeout = c.probeSuccesses <= 0; }
    if (!pRules.length && !pTunnels.length && !pGroups.length) { res.status(400).json({ error: "results, tunnels or forwardGroups array is required" }); return; }
    const force = req.body?.force === true;
    const topoPlan = agentTcpingReportGate.plan({ hostId: Number(host.id), force, gateRules: false, results: pRules, tunnels: pTunnels, forwardGroups: pGroups, services: [] });
    const { results, tunnels: tunnelResults, forwardGroups: fgResults } = topoPlan;
    if (VERBOSE_REPORTS && shouldLog(`tcping:${host.id}`, 30_000)) {
      const all = [...results, ...tunnelResults, ...fgResults] as any[], lats = all.map((x) => Number(x.latencyMs)).filter((v) => Number.isFinite(v) && v > 0);
      console.info(`[Agent TCPing] host=${host.id} rules=${results.length} tunnels=${tunnelResults.length} groups=${fgResults.length} timeouts=${all.filter((x) => !!x.isTimeout).length}/${all.length} avg=${lats.length ? `${Math.round(lats.reduce((a, b) => a + b, 0) / lats.length)}ms` : "-"}`);
    }

    const counters: ProbeCounterSnapshot[] = [], validated = new Set<unknown>();
    const collectCounter = (kind: "rule" | "tunnel" | "forwardGroup", refId: number, report: any) => { validated.add(report); const snap = probeCounterSnapshot(kind, refId, Number(host.id), report); if (snap) counters.push(snap); };
    const accTunnels = new Set(tunnelResults), accGroups = new Set(fgResults);
    const cntGroups = pGroups.filter((r) => accGroups.has(r) || (hasAgentProbeCounter(r) && !["china", "entry"].includes(String(r.probeType || ""))));
    if (!results.length && !pTunnels.length && !cntGroups.length) { res.json({ success: true }); return; }

    const groupedPTunnels = groupByPosId(pTunnels, (r) => r.tunnelId);
    const pTunnelIds = Array.from(groupedPTunnels.keys());
    const [prefetchedTunnels, prefetchedHops, prefetchedExits] = pTunnelIds.length
      ? await Promise.all([db.getTunnelsByIds(pTunnelIds), db.getTunnelHopsByTunnelIds(pTunnelIds), db.getTunnelExitNodesByTunnelIds(pTunnelIds)]) as [any[], any[], any[]]
      : [[], [], []];
    const tunnelById = new Map<number, any>(prefetchedTunnels.map((t) => [Number(t.id), t]));
    const hopsByTid = groupByPosId(prefetchedHops, (h) => h?.tunnelId);
    const exitsByTid = groupByPosId(prefetchedExits, (e) => e?.tunnelId);

    await mapWithConcurrency(Array.from(groupedPTunnels.entries()), 12, async ([tid, reports]) => withKeyedTaskLock(`tunnel-latency:${tid}`, async () => {
      const tunnel = tunnelById.get(tid), hops = hopsByTid.get(tid) || [], exitNodes = exitsByTid.get(tid) || [];
      if (!tunnel) return;
      const entryIds = await resolveEnabledTunnelEntryHostIds(tunnel), tk = tunnelProbeTopologyKey(tunnel, hops, exitNodes);
      const allEndpointIds = Array.from(new Set([...entryIds, Number(tunnel.exitHostId || 0), Number(host.id), ...(exitNodes as any[]).map((n) => Number(n?.hostId || 0)), ...(hops as any[]).map((h) => Number(h?.hostId || 0))].filter((id) => Number.isInteger(id) && id > 0)));
      const endpointHostById = new Map<number, any>((allEndpointIds.length ? await db.getHostsByIds(allEndpointIds) as any[] : []).map((h) => [Number(h.id), h]));
      const activeEntryIds = Array.from(entryIds).filter((id) => !hostTrafficExcluded(endpointHostById.get(id))).sort((a, b) => a - b);
      const ordEntries = activeEntryIds.length > 0 ? activeEntryIds : Array.from(entryIds).sort((a, b) => a - b), multiEntry = ordEntries.length > 1, multiGen = `${tk}:entries:${ordEntries.join(",")}`;
      const relayFail = isTunnelRelayFailover(tunnel, hops), relayCnt = relayFail ? tunnelRelayCandidates(hops).length : 0;
      const ensureRun = async (ok: boolean) => { if (ok && !tunnel.isRunning) { await db.updateTunnelRunningStatus(tid, true); tunnel.isRunning = true; } };
      const liveMsg = (pk: string, hc: number, ms: number | null) => {
        const s = tunnelMultiEntryProbeMessage({ tunnelId: tid, expectedEntryHostIds: ordEntries, hopCount: hc, generation: multiGen, pathKey: pk, totalLatencyMs: ms });
        if (s?.missingEntryHostIds.length && !s.warmingUp && s.sampleAgeMs >= 30_000 && shouldLog(`tunnel-probe-missing:${tid}`, 300_000)) {
          console.warn(`[TunnelProbe] incomplete tunnel=${tid} path=${pk} missingEntryHosts=${s.missingEntryHostIds.join(",")} expectedEntries=${ordEntries.length}; no fresh Agent samples, not a confirmed network timeout`);
        }
        return s?.message;
      };
      const branches = new Map<string, { key: string; label: string; latencyMs: number | null; isTimeout: boolean; probeCount?: number; probeSuccesses?: number }>(), incomplete = new Map<string, number>();

      for (const rep of reports) {
        if (!await validateTunnelProbeSource(Number(host.id), tunnel, rep, { hops, exitNodes, entryHostIds: entryIds, topologyKey: tk })) continue;
        collectCounter("tunnel", tid, rep);
        const acc = accTunnels.has(rep), lat = posLatency(rep.latencyMs), isTo = !!rep.isTimeout || lat === null;
        if (isReverseTunnel(tunnel)) observeReverseTunnelConnection(tunnel, !isTo);
        const sk = cleanTunnelSeriesKey(rep.seriesKey), hi = Number(rep.hopIndex), hc = Number(rep.hopCount), hasHop = Number.isInteger(hi) && Number.isInteger(hc) && hc > 0;
        const toHid = tunnelProbeTargetHostId(tunnel, hops, exitNodes, rep, sk), pSucc = isTo ? 0 : rep.probeSuccesses;
        if (acc && toHid && toHid > 0) {
          const fromName = cleanTunnelSeriesLabel(endpointHostById.get(Number(host.id))?.name ?? (host as any).name, `主机${host.id}`);
          const toName = cleanTunnelSeriesLabel(endpointHostById.get(toHid)?.name, `主机${toHid}`);
          await db.insertTunnelLatencyStat({
            tunnelId: tid, latencyMs: isTo ? null : lat, isTimeout: isTo, probeCount: Number(rep.probeCount) || 1, probeSuccesses: isTo ? 0 : (Number(rep.probeSuccesses) || 0),
            seriesKey: `hop-${Number(host.id)}-${toHid}`, seriesLabel: cleanTunnelSeriesLabel(`${fromName} -> ${toName}`, `${host.id} -> ${toHid}`),
          }, { preserveMessage: true, updateTunnel: false });
        }

        if (multiEntry) {
          const agg = recordTunnelMultiEntryLatency({ tunnelId: tid, sourceHostId: Number(host.id), sourceLabel: String((host as any).name || `入口 ${host.id}`), expectedEntryHostIds: ordEntries, hopIndex: hasHop ? hi : 0, hopCount: hasHop ? hc : 1, latencyMs: lat, isTimeout: isTo, probeCount: rep.probeCount, probeSuccesses: pSucc, generation: multiGen, pathKey: sk || "default", toHostId: toHid });
          if (!acc) continue;
          if (!agg) { incomplete.set(sk || "default", hasHop ? hc : 1); continue; }
          incomplete.delete(sk || "default");
          const recAt = new Date(), bLbl = sk ? cleanTunnelSeriesLabel(rep.seriesLabel, sk) : "";
          await mapWithConcurrency(agg.details, 4, (d) => db.insertTunnelLatencyStat({ tunnelId: tid, latencyMs: d.isTimeout ? null : d.latencyMs, isTimeout: d.isTimeout, probeCount: d.probeCount ?? 1, probeSuccesses: d.probeSuccesses ?? (d.isTimeout ? 0 : 1), seriesKey: cleanTunnelSeriesKey(`entry-${d.hostId}${sk ? `-${sk}` : ""}`), seriesLabel: cleanTunnelSeriesLabel(bLbl ? `${d.label} / ${bLbl}` : d.label, `入口 ${d.hostId}`), recordedAt: recAt }, { preserveMessage: true, updateTunnel: false }));
          if (sk) { branches.set(sk, { key: sk, label: cleanTunnelSeriesLabel(rep.seriesLabel, sk === "primary" ? "主出口" : sk), latencyMs: agg.success ? agg.latencyMs : null, isTimeout: !agg.success, probeCount: agg.probeCount ?? 1, probeSuccesses: agg.probeSuccesses ?? (agg.success ? 1 : 0) }); continue; }
          await db.insertTunnelLatencyStat({ tunnelId: tid, latencyMs: agg.success ? agg.latencyMs : null, isTimeout: !agg.success, probeCount: agg.probeCount ?? 1, probeSuccesses: agg.probeSuccesses ?? (agg.success ? 1 : 0), seriesKey: "total", seriesLabel: agg.partial ? "可用入口最大延迟" : "多入口最大延迟", recordedAt: recAt }, { preserveMessage: true, message: liveMsg("default", hasHop ? hc : 1, agg.latencyMs) });
          await ensureRun(agg.success); continue;
        }
        if (!acc) continue;
        const base = { tunnelId: tid, latencyMs: lat, isTimeout: isTo, probeCount: rep.probeCount, probeSuccesses: pSucc, generation: tk, fromHostId: Number(host.id), toHostId: toHid };
        if (relayFail && sk && /^relay-\d+$/.test(sk)) { recordTunnelAutoHopLatency({ ...base, hopIndex: hi, hopCount: 2, pathKey: sk, allowEarlyFailure: true }); continue; }
        if (sk) { recordTunnelAutoHopLatency({ ...base, hopIndex: hasHop ? hi : 0, hopCount: hasHop ? hc : 1, pathKey: sk }); branches.set(sk, { key: sk, label: cleanTunnelSeriesLabel(rep.seriesLabel, sk === "primary" ? "主出口" : sk), latencyMs: lat, isTimeout: isTo, probeCount: Number(rep.probeCount) || 1, probeSuccesses: isTo ? 0 : (Number(rep.probeSuccesses) || 0) }); continue; }
        if (hasHop) {
          const agg = recordTunnelAutoHopLatency({ ...base, hopIndex: hi, hopCount: hc }); if (!agg) continue;
          await db.insertTunnelLatencyStat({ tunnelId: tid, latencyMs: agg.success ? agg.latencyMs : null, isTimeout: !agg.success, probeCount: agg.probeCount ?? 1, probeSuccesses: agg.probeSuccesses ?? (agg.success ? 1 : 0), seriesKey: "total", seriesLabel: "总延迟" }, { preserveMessage: true });
          await ensureRun(agg.success); continue;
        }
        await db.insertTunnelLatencyStat({ tunnelId: tid, latencyMs: lat, isTimeout: isTo, probeCount: Number(rep.probeCount) || 1, probeSuccesses: isTo ? 0 : (Number(rep.probeSuccesses) || 0), seriesKey: "total", seriesLabel: "总延迟" }, { preserveMessage: true });
        await ensureRun(!isTo);
      }

      if (!reports.some((r) => accTunnels.has(r))) return;
      if (relayFail) {
        const aggs = Array.from({ length: relayCnt }, (_, i) => { const k = `relay-${i + 1}`; return { key: k, label: `中转 ${i + 1}`, aggregate: multiEntry ? getTunnelMultiEntryLatency({ tunnelId: tid, expectedEntryHostIds: ordEntries, hopCount: 2, generation: multiGen, pathKey: k }) : getTunnelAutoHopAggregate(tid, 2, tk, k, true) }; });
        for (const it of readyTunnelRelayAggregates(aggs)) branches.set(it.key, { key: it.key, label: it.label, latencyMs: it.aggregate.success ? it.aggregate.latencyMs : null, isTimeout: !it.aggregate.success, probeCount: it.aggregate.probeCount ?? 1, probeSuccesses: it.aggregate.probeSuccesses ?? (it.aggregate.success ? 1 : 0) });
      }
      const bList = Array.from(branches.values());
      if (!bList.length) {
        const p = [...incomplete.keys()].sort((a, b) => Number(b === "default" || b === "primary") - Number(a === "default" || a === "primary") || a.localeCompare(b))[0];
        if (p) { const msg = liveMsg(p, incomplete.get(p)!, null); if (msg) await db.updateTunnelAutoProbeMessage(tid, msg); }
        return;
      }
      const recAt = new Date();
      await mapWithConcurrency(bList, 4, (b) => db.insertTunnelLatencyStat({ tunnelId: tid, latencyMs: b.isTimeout ? null : b.latencyMs, isTimeout: b.isTimeout, probeCount: b.probeCount || 1, probeSuccesses: b.probeSuccesses ?? (b.isTimeout ? 0 : 1), seriesKey: b.key, seriesLabel: b.label, recordedAt: recAt }, { preserveMessage: true, updateTunnel: false }));
      const strat = String(tunnel.loadBalanceStrategy || ""), sum = summarizeTunnelBranches(bList, { strategy: strat });
      const rep = pickFallbackBranch(bList, strat) ?? [...bList].sort((a, b) => Number(b.latencyMs || 0) - Number(a.latencyMs || 0))[0];
      await db.insertTunnelLatencyStat({ tunnelId: tid, latencyMs: sum.latencyMs, isTimeout: sum.unavailable, probeCount: sum.probeCount ?? 1, probeSuccesses: sum.probeSuccesses ?? (sum.unavailable ? 0 : 1), seriesKey: "total", seriesLabel: sum.partial ? "可用出口最大延迟" : "最大延迟", recordedAt: recAt }, { preserveMessage: true, message: multiEntry && rep ? liveMsg(rep.key, relayFail ? 2 : Math.max(1, hops.length - 1), sum.latencyMs) : undefined });
      await ensureRun(!sum.unavailable);
    }));

    const healthTopo = fgResults.some((r) => ["china", "entry"].includes(String(r.probeType || ""))) ? await db.getForwardGroupProbeTopologyForHost(Number(host.id)) as any : { chinaHealthProbes: [], entryHealthProbes: [] };
    const mkMap = (l: any[]) => new Map((l || []).map((p: any) => [`${Number(p.groupId)}:${Number(p.memberId)}`, p]));
    const chinaExp = mkMap(healthTopo.chinaHealthProbes), entryExp = mkMap(healthTopo.entryHealthProbes);

    const groupedCntGroups = groupByPosId(cntGroups, (r) => r.groupId);
    const cntGroupIds = Array.from(groupedCntGroups.keys());
    const groupById = new Map<number, any>((cntGroupIds.length ? await db.getForwardGroupsBasicByIds(cntGroupIds) as any[] : []).map((g) => [Number(g.id), g]));

    await mapWithConcurrency(Array.from(groupedCntGroups.entries()), 12, async ([gid, reports]) => {
      const group = groupById.get(gid);
      if (!group?.isEnabled) return;
      const isChain = String(group.groupMode || "failover") === "chain", chainProbes = isChain ? await db.getForwardGroupChainProbes(gid) : [], tk = forwardGroupProbeTopologyKey(gid, chainProbes);
      for (const rep of reports) {
        const pt = String(rep.probeType || "");
        if (pt === "china" || pt === "entry") {
          if (!accGroups.has(rep)) continue;
          const mid = Number(rep.memberId || 0), exp = (pt === "china" ? chinaExp : entryExp).get(`${gid}:${mid}`) as any;
          if (!exp) continue;
          if (pt === "china") {
            if ((rep.targetIp && !sameTarget(rep.targetIp, exp.targetIp)) || (rep.targetPort && Number(rep.targetPort) !== Number(exp.targetPort))) continue;
            validated.add(rep); await db.updateForwardGroupMemberChinaHealth({ groupId: gid, memberId: mid, hostId: Number(host.id), latencyMs: posLatency(rep.latencyMs), isTimeout: !!rep.isTimeout, healthStatus: rep.healthStatus });
          } else if (rep.healthStatus !== undefined) {
            validated.add(rep); await db.updateForwardGroupMemberAgentHealth({ groupId: gid, memberId: mid, hostId: Number(host.id), healthStatus: rep.healthStatus });
          }
          continue;
        }
        const hi = Number(rep.hopIndex), hc = Number(rep.hopCount);
        if (!isChain || (rep.topologyKey && rep.topologyKey !== tk) || !Number.isInteger(hi) || !Number.isInteger(hc) || hc <= 0) continue;
        const exp = (chainProbes as any[]).find((p: any) => Number(p.fromHostId) === Number(host.id) && Number(p.hopIndex) === hi && Number(p.hopCount) === hc && (!rep.targetIp || sameTarget(rep.targetIp, p.targetIp)) && (!rep.targetPort || Number(rep.targetPort) === Number(p.targetPort)));
        if (!exp) continue;
        collectCounter("forwardGroup", gid, rep);
        if (!accGroups.has(rep)) continue;
        const agg = recordForwardGroupAutoHopLatency({ groupId: gid, hopIndex: hi, hopCount: hc, latencyMs: posLatency(rep.latencyMs), isTimeout: !!rep.isTimeout, probeCount: rep.probeCount, probeSuccesses: rep.probeSuccesses, generation: tk });
        if (agg) await db.insertForwardGroupLatencyStat({ groupId: gid, latencyMs: agg.success ? agg.latencyMs : null, isTimeout: !agg.success, probeCount: agg.probeCount ?? 1, probeSuccesses: agg.probeSuccesses ?? (agg.success ? 1 : 0) });
      }
    });

    const ruleMap = new Map(((await db.getForwardRulesByIds(results.map((r) => Number(r.ruleId || 0)))) as any[]).map((r) => [Number(r.id), r]));
    const ruleTunnelIds = Array.from(new Set(results.map((rep) => Number(ruleMap.get(Number(rep.ruleId))?.tunnelId || 0)).filter((id) => Number.isInteger(id) && id > 0)));
    const missRuleTids = ruleTunnelIds.filter((id) => !tunnelById.has(id));
    const [extraRuleTunnels, extraRuleExits, ruleTunnelLats] = await Promise.all([
      missRuleTids.length ? db.getTunnelsByIds(missRuleTids) as Promise<any[]> : Promise.resolve([] as any[]),
      missRuleTids.length ? db.getTunnelExitNodesByTunnelIds(missRuleTids).catch(() => [] as any[]) : Promise.resolve([] as any[]),
      ruleTunnelIds.length ? db.getLatestTunnelLatencies(ruleTunnelIds) : Promise.resolve(new Map<number, any>()),
    ]);
    for (const t of extraRuleTunnels) tunnelById.set(Number(t.id), t);
    for (const [tid, list] of groupByPosId(extraRuleExits, (e) => e?.tunnelId)) exitsByTid.set(tid, list);
    const tunCtxById = new Map<number, { tunnel: any; allowedExitHostIds: number[] }>();
    for (const tid of ruleTunnelIds) {
      const t = tunnelById.get(tid); if (!t) continue;
      const exits: number[] = Number(t.exitHostId || 0) > 0 ? [Number(t.exitHostId)] : [];
      if ((t.loadBalanceEnabled === true || Number(t.loadBalanceEnabled) === 1) && exitGroupUsesMultipleExits(t.loadBalanceStrategy)) {
        for (const n of (exitsByTid.get(tid) || [])) { const hid = Number(n?.hostId || 0); if (n?.isEnabled !== false && Number(n?.isEnabled) !== 0 && hid > 0 && !exits.includes(hid)) exits.push(hid); }
      }
      tunCtxById.set(tid, { tunnel: t, allowedExitHostIds: exits });
    }

    const ruleStats = (await mapWithConcurrency(results, 16, async (rep) => {
      const rid = Number(rep.ruleId), rule = rid > 0 ? ruleMap.get(rid) : null;
      if (!rule || rule.pendingDelete || !rule.isEnabled) return null;
      const tid = Number(rule.tunnelId || 0), baseLat = typeof rep.latencyMs === "number" && Number.isFinite(rep.latencyMs) && rep.latencyMs >= 0 ? Number(rep.latencyMs) : null;
      if (tid <= 0) {
        if (Number(rule.hostId || 0) !== Number(host.id) || (rep.sourcePort && Number(rep.sourcePort) !== Number(rule.sourcePort || 0)) || (rep.targetPort && Number(rep.targetPort) !== Number(rule.targetPort || 0)) || !isRuleLatencyReportMethodCompatible(rule.protocol, rep.method)) return null;
        collectCounter("rule", rid, rep);
        const isTo = !!rep.isTimeout || baseLat === null, lat = isTo ? null : baseLat;
        return { stat: { ruleId: rid, hostId: host.id, latencyMs: lat, isTimeout: isTo, probeCount: Number(rep.probeCount) || 1, probeSuccesses: isTo ? 0 : (Number(rep.probeSuccesses) || 0), healthStatus: rep.healthStatus || null, healthPending: !!rep.healthPending }, gateReport: { ...rep, latencyMs: lat, isTimeout: isTo } };
      }
      const tCtx = tunCtxById.get(tid);
      if (!tCtx || !validateTunnelRuleLatencyReport({ hostId: host.id, rule, tunnel: tCtx.tunnel, report: rep, allowedExitHostIds: tCtx.allowedExitHostIds })) return null;
      collectCounter("rule", rid, rep);
      const tLat = rep.isTimeout ? null : (ruleTunnelLats.get(tid) ?? null);
      let comb = combineTunnelRuleLatencySample({ targetLatencyMs: baseLat, targetIsTimeout: !!rep.isTimeout, tunnelLatencyMs: tLat?.latencyMs, tunnelIsTimeout: !!tLat?.isTimeout, tunnelRecordedAt: tLat?.recordedAt });
      if (!comb) return null;
      if (!comb.isTimeout && comb.latencyMs !== null) {
        const ds = await resolveChainedPeriodicDownstreamLatency(rule);
        if (ds) comb = ds.isTimeout ? { latencyMs: null, isTimeout: true } : ds.latencyMs !== null ? { latencyMs: Math.round(comb.latencyMs + ds.latencyMs), isTimeout: false } : comb;
      }
      const tunTo = comb.isTimeout && !rep.isTimeout, pc = combineTunnelRuleProbeCounts({ target: rep, tunnel: tLat, combinedIsTimeout: comb.isTimeout });
      return { stat: { ruleId: rid, hostId: host.id, latencyMs: comb.latencyMs, isTimeout: comb.isTimeout, probeCount: pc.probeCount, probeSuccesses: pc.probeSuccesses, healthStatus: tunTo ? null : rep.healthStatus || null, healthPending: tunTo ? false : !!rep.healthPending }, gateReport: { ...rep, tunnelId: tid, latencyMs: comb.latencyMs, isTimeout: comb.isTimeout } };
    })).filter((x): x is NonNullable<typeof x> => !!x);

    const rulePlan = agentTcpingReportGate.plan({ hostId: Number(host.id), force, results: ruleStats.map((e) => e.gateReport), tunnels: [], forwardGroups: [], services: [] });
    const accRids = new Set(rulePlan.results.map((r) => Number(r.ruleId))), stats = ruleStats.filter((e) => accRids.has(Number(e.stat.ruleId))).map((e) => e.stat);
    if (stats.length > 0) {
      await db.insertTcpingStats(stats); clearRuleLatencyQueryCaches();
      db.scheduleForwardGroupFailover(Array.from(new Set(stats.filter((s) => rulePlan.transitionRuleIds.has(Number(s.ruleId))).map((s) => Number(ruleMap.get(s.ruleId)?.forwardGroupId || 0)).filter((id) => Number.isInteger(id) && id > 0))));
    }
    const cPlan = agentProbeCounterReportGate.plan(counters, force);
    await db.insertProbeCounterSnapshots(cPlan.rows);
    cPlan.commit(); topoPlan.commit(validated); rulePlan.commit();
    res.json({ success: true });
  }, { log: "[Agent TCPing]" });
}
