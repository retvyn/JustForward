import { Router, type Request, type Response } from "express";
import * as db from "./db";
import { isHostMetricsWatching } from "./agentEvents";
import { resolveEnabledTunnelEntryHostIds } from "./scheduler";
import { enqueueTrafficIngest, shouldAccountForwardRuleTraffic, trafficAccountingHostIds } from "./trafficIngestPipeline";
import { combineAgentProbeCounts, hasAgentProbeCounter, isAgentForwardGroupLatencyResult, isAgentHostTrafficStat, isAgentTcpingResult, isAgentTrafficStat, isAgentTunnelTcpingResult, normalizeAgentProbeCounts, optionalAgentProbeCounts, type AgentForwardGroupLatencyResult, type AgentHostProbeServiceResult, type AgentHostTrafficStat, type AgentTcpingResult, type AgentTrafficStat, type AgentTunnelTcpingResult } from "../shared/agentDtos";
import { cleanTunnelSeriesKey, cleanTunnelSeriesLabel, clearRuleLatencyQueryCaches, combineTunnelRuleLatencySample, forwardGroupProbeTopologyKey, getTunnelAutoHopAggregate, getTunnelMultiEntryHopDetails, getTunnelMultiEntryLatency, recordForwardGroupAutoHopLatency, recordTunnelAutoHopLatency, recordTunnelMultiEntryLatency, structuredLinkTestMessage, tunnelMultiEntryProbeWarmingUp, tunnelProbeTopologyKey, validateTunnelRuleLatencyReport } from "./linkLatencyState";
import { claimLinkSpeedTask, completeIperf3AgentTask, completeLookingGlassAgentTask, reportLinkSpeedTask, updateLookingGlassAgentTaskProgress, type LookingGlassMethod } from "./agentDiagTasks";
import { getAgentHostIdentityFromRequest } from "./agentRoutes";
import { createLogThrottle, mapWithConcurrency, pruneMapEntries, setBoundedMapValue, withKeyedTaskLock } from "./boundedCache";
import { groupByNum, posInt, rowBool, uniquePositiveIds } from "./repositories/repositoryUtils";
import { exitGroupUsesMultipleExits, isReverseTunnel, isTunnelRelayFailover, tunnelRelayCandidates } from "../shared/forwardTypes";
import { hostTrafficExcluded } from "../shared/hostMeta";
import { isRuleLatencyReportMethodCompatible, normalizeLinkProbeMethod, type LinkProbeMethod } from "../shared/diagnostics";
import { respondIfDatabaseUnavailable } from "./databaseHealthRoutes";
import { resolveChainedPeriodicDownstreamLatency } from "./ruleChainedTopology";
import { selectAgentTrafficReportInterval } from "./agentHeartbeatGate";
import { registerDatabaseCloseHook } from "./dbRuntime";

export { shouldAccountForwardRuleTraffic, trafficAccountingHostIds };
const VERBOSE_REPORTS = /^(1|true|yes|on)$/i.test(String(process.env.JUSTFORWARD_VERBOSE_AGENT_REPORTS || "")), LOG_CACHE_MAX = 20_000, MAX_TASK_OUTPUT_CHARS = 256 * 1024;
const trafficLogBuckets = new Map<string, { lastLoggedAt: number; updatedAt: number; samples: number; bytesIn: number; bytesOut: number; connectionsMax: number }>();
const reportLogThrottle = createLogThrottle(LOG_CACHE_MAX, 300_000), reverseObservations = new Map<number, { topologyKey: string; everConnected: boolean; connected: boolean; at: number }>();
let trafficLogPrunedAt = 0;
export const getAgentReportLogCacheStats = () => ({ trafficLogBuckets: trafficLogBuckets.size, reportLogTimes: reportLogThrottle.size() });
const shouldLog = (key: string, intervalMs: number) => reportLogThrottle.allow(key, intervalMs);
function logTrafficSample(key: string, label: string, bytesIn: number, bytesOut: number, connections: number) {
  if (!VERBOSE_REPORTS) return;
  const now = Date.now();
  if (now - trafficLogPrunedAt >= 600_000) { trafficLogPrunedAt = now; pruneMapEntries(trafficLogBuckets, (b) => now - b.updatedAt >= 3_600_000); }
  const b = trafficLogBuckets.get(key) || { lastLoggedAt: 0, updatedAt: now, samples: 0, bytesIn: 0, bytesOut: 0, connectionsMax: 0 };
  b.samples++; b.bytesIn += Math.max(0, Number(bytesIn) || 0); b.bytesOut += Math.max(0, Number(bytesOut) || 0); b.connectionsMax = Math.max(b.connectionsMax, Number(connections) || 0); b.updatedAt = now;
  const flush = !b.lastLoggedAt || now - b.lastLoggedAt >= 10_000;
  if (flush) console.log(`${label} samples=${b.samples} in=${b.bytesIn} out=${b.bytesOut} connectionsMax=${b.connectionsMax}`);
  setBoundedMapValue(trafficLogBuckets, key, flush ? { lastLoggedAt: now, updatedAt: now, samples: 0, bytesIn: 0, bytesOut: 0, connectionsMax: 0 } : b, LOG_CACHE_MAX);
}
function logTrafficSummary(i: { hostId: number; hostName?: string; reported: number; accepted: number; routedAway: number; ignored: number; bytesIn: number; bytesOut: number; hostBytesIn?: number; hostBytesOut?: number; duplicate?: boolean; durationMs: number }) {
  if (i.hostId <= 0 || !shouldLog(`traffic-summary:${i.hostId}`, 300_000)) return;
  const name = String(i.hostName || "-").replace(/[\r\n\t]+/g, " ").slice(0, 96), hb = i.hostBytesIn !== undefined || i.hostBytesOut !== undefined ? ` hostBytes=${Math.max(0, Number(i.hostBytesIn) || 0)}/${Math.max(0, Number(i.hostBytesOut) || 0)}` : "";
  console.info(`[Agent Traffic] summary host=${i.hostId} name=${name} reported=${i.reported} accepted=${i.accepted} routedAway=${i.routedAway} ignored=${i.ignored} bytes=${Math.max(0, Number(i.bytesIn) || 0)}/${Math.max(0, Number(i.bytesOut) || 0)}${hb} duplicate=${i.duplicate === true} duration=${Math.max(0, Number(i.durationMs) || 0)}ms`);
}
const compactTrafficStats = (v: unknown): AgentTrafficStat[] => Array.isArray(v) ? v.filter((r) => Array.isArray(r) && Number.isFinite(Number(r[0]))).map((r) => ({ ruleId: Number(r[0]), bytesIn: Number(r[1]) || 0, bytesOut: Number(r[2]) || 0, connections: Number(r[3]) || 0 })) : [];
const compactHostTraffic = (v: unknown): AgentHostTrafficStat | null => (Array.isArray(v) && (Number.isFinite(Number(v[0])) || Number.isFinite(Number(v[1]))) ? { bytesIn: Number(v[0]) || 0, bytesOut: Number(v[1]) || 0 } : null);
const posLatency = (v: unknown): number | null => (typeof v === "number" && v > 0 ? v : null);
const sameTarget = (a: unknown, b: unknown) => String(a || "").trim().replace(/^\[|\]$/g, "").toLowerCase() === String(b || "").trim().replace(/^\[|\]$/g, "").toLowerCase();
const capStr = (v: unknown, max: number) => String(v ?? "").slice(0, max);
const probeCountsOf = (p: { probeCount?: number | null; probeSuccesses?: number | null }, isTimeout: boolean) => ({ probeCount: Number(p.probeCount) || 1, probeSuccesses: isTimeout ? 0 : (Number(p.probeSuccesses ?? 1) || 0) });
function tunnelProbeTargetHostId(tunnel: any, hops: any[], exitNodes: any[], report: AgentTunnelTcpingResult, seriesKey = "") {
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
    const idx = Number(em[1]) - 2, active = [...(exitNodes || [])].filter((n) => n?.isEnabled !== false && Number(n?.hostId || 0) > 0 && Number(n?.listenPort || 0) > 0).sort((a, b) => Number(a?.seq || 0) - Number(b?.seq || 0));
    if (idx >= 0) return Number(active[idx]?.hostId || 0) || null;
  }
  return Number(tunnel?.exitHostId || 0) || null;
}
async function validateTunnelProbeSource(hostId: number, tunnel: any, report: AgentTunnelTcpingResult, ctx: { hops: any[]; exitNodes: any[]; entryHostIds: Set<number>; topologyKey: string }) {
  if (!tunnel?.isEnabled) return false;
  const { hops, exitNodes, entryHostIds, topologyKey: expectedTk } = ctx, tk = String((report as any).topologyKey || "");
  if (tk && tk !== expectedTk) return false;
  if (isReverseTunnel(tunnel)) {
    const gost = tunnel.mode === "tls";
    return Number(hostId) === Number(tunnel.entryHostId) && tk === expectedTk && report.probeKey === reverseTunnelProbeKey(tunnel) && Number(report.targetPort) === Number(gost ? tunnel.reverseListenPort : tunnel.listenPort) && (!gost || report.method === "gost-reverse");
  }
  const hi = Number(report.hopIndex), hc = Number(report.hopCount);
  if (Number.isInteger(hi) && Number.isInteger(hc) && hc > 0) {
    if (isTunnelRelayFailover(tunnel, hops)) {
      const rm = String(report.seriesKey || "").match(/^relay-(\d+)$/), rIdx = Number(rm?.[1] || 0), relays = tunnelRelayCandidates(hops) as any[];
      if (!rm || rIdx <= 0 || rIdx > relays.length || hc !== 2 || hi < 0 || hi > 1) return false;
      const relay = relays[rIdx - 1] as any;
      return hi === 0 ? entryHostIds.has(Number(hostId)) && (!report.targetPort || Number(relay?.listenPort || 0) === Number(report.targetPort)) : Number(relay?.hostId || 0) === Number(hostId) && (!report.targetPort || Number(hops[hops.length - 1]?.listenPort || 0) === Number(report.targetPort));
    }
    return Array.isArray(hops) && hops.length - 1 === hc && hi >= 0 && hi < hc && (hi === 0 ? entryHostIds.has(Number(hostId)) : Number(hops[hi]?.hostId || 0) === Number(hostId)) && (!report.targetPort || Number(hops[hi + 1]?.listenPort || 0) === Number(report.targetPort));
  }
  return entryHostIds.has(Number(hostId)) && (!report.targetPort || new Set<number>([Number(tunnel.listenPort || 0), ...exitNodes.filter((n) => n?.isEnabled !== false && Number(n?.listenPort || 0) > 0).map((n) => Number(n.listenPort))]).has(Number(report.targetPort)));
}
const branchRank = (key: unknown, idx: number): [number, number] => { const n = String(key || "").trim().toLowerCase(); if (n === "primary") return [0, 0]; const em = n.match(/^exit-(\d+)$/); if (em) return [1, Number(em[1])]; const rm = n.match(/^relay-(\d+)$/); return rm ? [2, Number(rm[1])] : [3, idx]; };
const pickFallbackBranch = <T extends { key?: string; latencyMs: number | null; isTimeout: boolean }>(branches: T[], strategy: unknown): T | undefined =>
  String(strategy || "").trim().toLowerCase() !== "fallback" ? undefined : branches.map((b, i) => ({ b, i })).filter(({ b }) => !b.isTimeout && Number(b.latencyMs || 0) > 0).sort((a, b) => { const [ag, ao] = branchRank(a.b.key, a.i), [bg, bo] = branchRank(b.b.key, b.i); return ag - bg || ao - bo || a.i - b.i; })[0]?.b;
function summarizeTunnelBranches(branches: Array<{ key?: string; latencyMs: number | null; isTimeout: boolean; probeCount?: number; probeSuccesses?: number }>, strategy?: string) {
  const ok = branches.filter((b) => !b.isTimeout && Number(b.latencyMs || 0) > 0), norm = (b: typeof branches[number]) => normalizeAgentProbeCounts(b, { legacyZeroAsSuccess: false });
  const okCounts = ok.map(norm).sort((a, b) => b.probeSuccesses / b.probeCount - a.probeSuccesses / a.probeCount), fb = pickFallbackBranch(branches, strategy), unavailable = !ok.length;
  const counts = fb ? norm(fb) : okCounts[0] ?? (branches.length ? combineAgentProbeCounts(branches) : { probeCount: 1, probeSuccesses: 0 });
  return { unavailable, partial: ok.length > 0 && ok.length < branches.length, latencyMs: fb ? Number(fb.latencyMs) : ok.length ? Math.max(...ok.map((b) => Number(b.latencyMs))) : null, ...optionalAgentProbeCounts(counts, !unavailable) };
}
function combineTunnelRuleProbeCounts(target: any, tunnel: any, combinedIsTimeout: boolean) {
  const t = normalizeAgentProbeCounts(target, { legacyZeroAsSuccess: false }), c = tunnel ? combineAgentProbeCounts([t, normalizeAgentProbeCounts(tunnel)]) : t;
  return combinedIsTimeout ? { probeCount: c.probeCount, probeSuccesses: 0 } : c;
}
function postReport(r: Router, path: string, fn: (host: any, req: Request, res: Response) => Promise<void> | void, opts: { log?: string; err?: string } = {}) {
  r.post(path, async (req, res) => {
    try { const host = await getAgentHostIdentityFromRequest(req); if (!host) { res.status(401).json({ error: "Invalid token" }); return; } await fn(host, req, res); }
    catch (e) { if (respondIfDatabaseUnavailable(e, res)) return; if (opts.log) console.error(`${opts.log} Error:`, e); res.status(500).json({ error: opts.err || "Internal server error" }); }
  });
}
const reqTaskResult = (req: Request, res: Response) => { const r = req.body?.result; if (!r?.taskId) { res.status(400).json({ error: "result.taskId is required" }); return null; } return r; };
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
      const host = await getAgentHostIdentityFromRequest(req); if (!host) { res.status(401).json({ error: "Invalid token" }); return; }
      hid = Number((host as any).id || 0); hName = cleanTunnelSeriesLabel((host as any).name, "-");
      const rawReportId = req.body?.reportId, reportId = typeof rawReportId === "string" ? rawReportId.trim().slice(0, 128) : "";
      if (rawReportId !== undefined && !reportId) { res.status(400).json({ error: "reportId must not be empty" }); return; }
      const producerId = typeof req.body?.reportProducerId === "string" ? req.body.reportProducerId.trim().slice(0, 128) : "";
      const agentBootId = typeof req.body?.agentBootId === "string" ? req.body.agentBootId.trim().slice(0, 128) : ((host as any).agentBootId || null);
      const objStats = Array.isArray(req.body?.stats) ? req.body.stats.filter(isAgentTrafficStat) : [], stats = objStats.length ? objStats : compactTrafficStats(req.body?.s);
      const hostTraffic = isAgentHostTrafficStat(req.body?.hostTraffic) ? req.body.hostTraffic : compactHostTraffic(req.body?.h);
      if (!Array.isArray(req.body?.stats) && !Array.isArray(req.body?.s) && !hostTraffic) { res.status(400).json({ error: "stats array or hostTraffic is required" }); return; }
      const out = await enqueueTrafficIngest({ host, trafficReportId: reportId, trafficReportProducerId: producerId, agentBootId, stats, hostTraffic, logSample: logTrafficSample });
      const dur = Date.now() - started, hb = hostTraffic ? { hostBytesIn: Number(hostTraffic.bytesIn) || 0, hostBytesOut: Number(hostTraffic.bytesOut) || 0 } : {};
      if (out.duplicate) { logTrafficSummary({ hostId: hid, hostName: hName, reported: stats.length, accepted: 0, routedAway: 0, ignored: 0, bytesIn: 0, bytesOut: 0, ...(!out.hasRuleOrSourceWork ? hb : {}), duplicate: true, durationMs: dur }); res.json({ success: true, duplicate: true, sourceAnalyticsEnabled: false }); return; }
      logTrafficSummary({ hostId: hid, hostName: hName, reported: stats.length, accepted: out.acceptedStatCount, routedAway: out.routedAwayStatCount, ignored: out.ignoredStatCount, bytesIn: out.acceptedBytesIn, bytesOut: out.acceptedBytesOut, ...hb, durationMs: dur });
      if (dur >= 2_000 && shouldLog(`traffic-slow:${hid}`, 60_000)) console.warn(`[Agent Traffic] slow host=${hid} name=${hName || "-"} stats=${stats.length} duration=${dur}ms`);
      res.json({ success: true, sourceAnalyticsEnabled: false, ...(out.hasRuleOrSourceWork ? { trafficReportInterval: selectAgentTrafficReportInterval({ metricsWatching: isHostMetricsWatching(Number(host.id)), strictAccounting: out.strictTrafficAccounting }) } : {}) });
    } catch (err) { if (respondIfDatabaseUnavailable(err, res)) return; console.error(`[Agent Traffic] Error host=${hid || "-"} name=${hName || "-"}:`, err); res.status(500).json({ error: "Internal server error" }); }
  });
  postReport(agentRouter, "/api/agent/tcping", async (host, req, res) => {
    const pRules: AgentTcpingResult[] = Array.isArray(req.body?.results) ? req.body.results.filter(isAgentTcpingResult) : [];
    const pTunnels: AgentTunnelTcpingResult[] = (Array.isArray(req.body?.tunnels) ? req.body.tunnels : Array.isArray(req.body?.tunnelResults) ? req.body.tunnelResults : []).filter(isAgentTunnelTcpingResult);
    const pGroups: AgentForwardGroupLatencyResult[] = (Array.isArray(req.body?.forwardGroups) ? req.body.forwardGroups : Array.isArray(req.body?.forwardGroupResults) ? req.body.forwardGroupResults : []).filter(isAgentForwardGroupLatencyResult);
    for (const r of [...pRules, ...pTunnels, ...pGroups]) { const c = normalizeAgentProbeCounts(r, { legacyZeroAsSuccess: false }); Object.assign(r, c); r.isTimeout = c.probeSuccesses <= 0; }
    if (!pRules.length && !pTunnels.length && !pGroups.length) { res.status(400).json({ error: "results, tunnels or forwardGroups array is required" }); return; }
    // S-04: serialize per-host tcping ingestion and drop client-supplied force=true.
    const force = false, hid = Number(host.id);
    await withKeyedTaskLock(`agent-tcping:${hid}`, async () => {
      const topoPlan = agentTcpingReportGate.plan({ hostId: hid, force, gateRules: false, results: pRules, tunnels: pTunnels, forwardGroups: pGroups, services: [] });
      const { results, tunnels: tunnelResults, forwardGroups: fgResults } = topoPlan;
      if (VERBOSE_REPORTS && shouldLog(`tcping:${hid}`, 30_000)) {
        const all = [...results, ...tunnelResults, ...fgResults] as any[], lats = all.map((x) => Number(x.latencyMs)).filter((v) => Number.isFinite(v) && v > 0);
        console.info(`[Agent TCPing] host=${hid} rules=${results.length} tunnels=${tunnelResults.length} groups=${fgResults.length} timeouts=${all.filter((x) => !!x.isTimeout).length}/${all.length} avg=${lats.length ? `${Math.round(lats.reduce((a, b) => a + b, 0) / lats.length)}ms` : "-"}`);
      }
      const counters: db.ProbeCounterSnapshot[] = [], validated = new Set<unknown>();
      const collectCounter = (kind: "rule" | "tunnel" | "forwardGroup", refId: number, report: any) => { validated.add(report); const snap = db.probeCounterSnapshot(kind, refId, hid, report); if (snap) counters.push(snap); };
      const accTunnels = new Set(tunnelResults), accGroups = new Set(fgResults), cntGroups = pGroups.filter((r) => accGroups.has(r) || (hasAgentProbeCounter(r) && !["china", "entry"].includes(String(r.probeType || ""))));
      if (!results.length && !pTunnels.length && !cntGroups.length) { res.json({ success: true }); return; }
      const groupedPTunnels = groupByNum(pTunnels, (r) => posInt(r.tunnelId)), pTunnelIds = [...groupedPTunnels.keys()];
      const [prefetchedTunnels, prefetchedHops, prefetchedExits] = pTunnelIds.length ? await Promise.all([db.getTunnelsByIds(pTunnelIds), db.getTunnelHopsByTunnelIds(pTunnelIds), db.getTunnelExitNodesByTunnelIds(pTunnelIds)]) as [any[], any[], any[]] : [[], [], []];
      const tunnelById = new Map<number, any>(prefetchedTunnels.map((t) => [Number(t.id), t])), hopsByTid = groupByNum(prefetchedHops, (h) => posInt(h?.tunnelId)), exitsByTid = groupByNum(prefetchedExits, (e) => posInt(e?.tunnelId));
      await mapWithConcurrency([...groupedPTunnels.entries()], 12, async ([tid, reports]) => withKeyedTaskLock(`tunnel-latency:${tid}`, async () => {
        const tunnel = tunnelById.get(tid), hops = hopsByTid.get(tid) || [], exitNodes = exitsByTid.get(tid) || []; if (!tunnel) return;
        const entryIds = await resolveEnabledTunnelEntryHostIds(tunnel), tk = tunnelProbeTopologyKey(tunnel, hops, exitNodes);
        const allEpIds = uniquePositiveIds([...entryIds, tunnel.exitHostId, hid, ...(exitNodes as any[]).map((n) => n?.hostId), ...(hops as any[]).map((h) => h?.hostId)]);
        const epHostById = new Map<number, any>((allEpIds.length ? await db.getHostsByIds(allEpIds) as any[] : []).map((h) => [Number(h.id), h]));
        const activeEntryIds = [...entryIds].filter((id) => !hostTrafficExcluded(epHostById.get(id))).sort((a, b) => a - b);
        const ordEntries = activeEntryIds.length ? activeEntryIds : [...entryIds].sort((a, b) => a - b), multiEntry = ordEntries.length > 1, multiGen = `${tk}:entries:${ordEntries.join(",")}`;
        const relayFail = isTunnelRelayFailover(tunnel, hops), relayCnt = relayFail ? tunnelRelayCandidates(hops).length : 0;
        const saveStat = (d: { latencyMs: number | null; isTimeout: boolean; probeCount?: number | null; probeSuccesses?: number | null; seriesKey: string; seriesLabel: string; recordedAt?: Date }, o: { updateTunnel?: boolean; message?: string } = {}) =>
          db.insertTunnelLatencyStat({ tunnelId: tid, latencyMs: d.isTimeout ? null : d.latencyMs, isTimeout: d.isTimeout, ...probeCountsOf(d, d.isTimeout), seriesKey: d.seriesKey, seriesLabel: d.seriesLabel, ...(d.recordedAt ? { recordedAt: d.recordedAt } : {}) }, { preserveMessage: true, ...o });
        const ensureRun = async (ok: boolean) => { if (ok && !tunnel.isRunning) { await db.updateTunnelRunningStatus(tid, true); tunnel.isRunning = true; } };
        const liveMsg = (pk: string, hc: number, ms: number | null) => {
          const s = tunnelMultiEntryProbeMessage({ tunnelId: tid, expectedEntryHostIds: ordEntries, hopCount: hc, generation: multiGen, pathKey: pk, totalLatencyMs: ms });
          if (s?.missingEntryHostIds.length && !s.warmingUp && s.sampleAgeMs >= 30_000 && shouldLog(`tunnel-probe-missing:${tid}`, 300_000)) console.warn(`[TunnelProbe] incomplete tunnel=${tid} path=${pk} missingEntryHosts=${s.missingEntryHostIds.join(",")} expectedEntries=${ordEntries.length}; no fresh Agent samples, not a confirmed network timeout`);
          return s?.message;
        };
        const branches = new Map<string, { key: string; label: string; latencyMs: number | null; isTimeout: boolean; probeCount?: number; probeSuccesses?: number }>(), incomplete = new Map<string, number>();
        for (const rep of reports) {
          if (!await validateTunnelProbeSource(hid, tunnel, rep, { hops, exitNodes, entryHostIds: entryIds, topologyKey: tk })) continue;
          collectCounter("tunnel", tid, rep);
          const acc = accTunnels.has(rep), lat = posLatency(rep.latencyMs), isTo = !!rep.isTimeout || lat === null;
          if (isReverseTunnel(tunnel)) observeReverseTunnelConnection(tunnel, !isTo);
          const sk = cleanTunnelSeriesKey(rep.seriesKey), hi = Number(rep.hopIndex), hc = Number(rep.hopCount), hasHop = Number.isInteger(hi) && Number.isInteger(hc) && hc > 0;
          const toHid = tunnelProbeTargetHostId(tunnel, hops, exitNodes, rep, sk), pSucc = isTo ? 0 : rep.probeSuccesses;
          if (acc && toHid && toHid > 0) await saveStat({ latencyMs: lat, isTimeout: isTo, probeCount: rep.probeCount, probeSuccesses: pSucc, seriesKey: `hop-${hid}-${toHid}`, seriesLabel: cleanTunnelSeriesLabel(`${cleanTunnelSeriesLabel(epHostById.get(hid)?.name ?? (host as any).name, `主机${hid}`)} -> ${cleanTunnelSeriesLabel(epHostById.get(toHid)?.name, `主机${toHid}`)}`, `${hid} -> ${toHid}`) }, { updateTunnel: false });
          if (multiEntry) {
            const agg = recordTunnelMultiEntryLatency({ tunnelId: tid, sourceHostId: hid, sourceLabel: String((host as any).name || `入口 ${hid}`), expectedEntryHostIds: ordEntries, hopIndex: hasHop ? hi : 0, hopCount: hasHop ? hc : 1, latencyMs: lat, isTimeout: isTo, probeCount: rep.probeCount, probeSuccesses: pSucc, generation: multiGen, pathKey: sk || "default", toHostId: toHid });
            if (!acc) continue; if (!agg) { incomplete.set(sk || "default", hasHop ? hc : 1); continue; }
            incomplete.delete(sk || "default"); const recAt = new Date(), bLbl = sk ? cleanTunnelSeriesLabel(rep.seriesLabel, sk) : "";
            await mapWithConcurrency(agg.details, 4, (d) => saveStat({ ...d, seriesKey: cleanTunnelSeriesKey(`entry-${d.hostId}${sk ? `-${sk}` : ""}`), seriesLabel: cleanTunnelSeriesLabel(bLbl ? `${d.label} / ${bLbl}` : d.label, `入口 ${d.hostId}`), recordedAt: recAt }, { updateTunnel: false }));
            if (sk) { branches.set(sk, { key: sk, label: cleanTunnelSeriesLabel(rep.seriesLabel, sk === "primary" ? "主出口" : sk), latencyMs: agg.success ? agg.latencyMs : null, isTimeout: !agg.success, ...probeCountsOf(agg, !agg.success) }); continue; }
            await saveStat({ ...agg, isTimeout: !agg.success, seriesKey: "total", seriesLabel: agg.partial ? "可用入口最大延迟" : "多入口最大延迟", recordedAt: recAt }, { message: liveMsg("default", hasHop ? hc : 1, agg.latencyMs) });
            await ensureRun(agg.success); continue;
          }
          if (!acc) continue;
          const base = { tunnelId: tid, latencyMs: lat, isTimeout: isTo, probeCount: rep.probeCount, probeSuccesses: pSucc, generation: tk, fromHostId: hid, toHostId: toHid };
          if (relayFail && sk && /^relay-\d+$/.test(sk)) { recordTunnelAutoHopLatency({ ...base, hopIndex: hi, hopCount: 2, pathKey: sk, allowEarlyFailure: true }); continue; }
          if (sk) { recordTunnelAutoHopLatency({ ...base, hopIndex: hasHop ? hi : 0, hopCount: hasHop ? hc : 1, pathKey: sk }); branches.set(sk, { key: sk, label: cleanTunnelSeriesLabel(rep.seriesLabel, sk === "primary" ? "主出口" : sk), latencyMs: lat, isTimeout: isTo, ...probeCountsOf(rep, isTo) }); continue; }
          if (hasHop) { const agg = recordTunnelAutoHopLatency({ ...base, hopIndex: hi, hopCount: hc }); if (!agg) continue; await saveStat({ ...agg, isTimeout: !agg.success, seriesKey: "total", seriesLabel: "总延迟" }); await ensureRun(agg.success); continue; }
          await saveStat({ latencyMs: lat, isTimeout: isTo, probeCount: rep.probeCount, probeSuccesses: pSucc, seriesKey: "total", seriesLabel: "总延迟" }); await ensureRun(!isTo);
        }
        if (!reports.some((r) => accTunnels.has(r))) return;
        if (relayFail) {
          const aggs = Array.from({ length: relayCnt }, (_, i) => { const k = `relay-${i + 1}`; return { key: k, label: `中转 ${i + 1}`, aggregate: multiEntry ? getTunnelMultiEntryLatency({ tunnelId: tid, expectedEntryHostIds: ordEntries, hopCount: 2, generation: multiGen, pathKey: k }) : getTunnelAutoHopAggregate(tid, 2, tk, k, true) }; });
          const done = aggs.filter((x): x is typeof x & { aggregate: NonNullable<typeof x["aggregate"]> } => x.aggregate !== null);
          for (const it of (done.some((x) => x.aggregate.success) || done.length === aggs.length ? done : [])) branches.set(it.key, { key: it.key, label: it.label, latencyMs: it.aggregate.success ? it.aggregate.latencyMs : null, isTimeout: !it.aggregate.success, ...probeCountsOf(it.aggregate, !it.aggregate.success) });
        }
        const bList = Array.from(branches.values());
        if (!bList.length) {
          const p = [...incomplete.keys()].sort((a, b) => Number(b === "default" || b === "primary") - Number(a === "default" || a === "primary") || a.localeCompare(b))[0];
          if (p) { const msg = liveMsg(p, incomplete.get(p)!, null); if (msg) await db.updateTunnelAutoProbeMessage(tid, msg); }
          return;
        }
        const recAt = new Date();
        await mapWithConcurrency(bList, 4, (b) => saveStat({ ...b, seriesKey: b.key, seriesLabel: b.label, recordedAt: recAt }, { updateTunnel: false }));
        const strat = String(tunnel.loadBalanceStrategy || ""), sum = summarizeTunnelBranches(bList, strat), rep = pickFallbackBranch(bList, strat) ?? [...bList].sort((a, b) => Number(b.latencyMs || 0) - Number(a.latencyMs || 0))[0];
        await saveStat({ ...sum, isTimeout: sum.unavailable, seriesKey: "total", seriesLabel: sum.partial ? "可用出口最大延迟" : "最大延迟", recordedAt: recAt }, { message: multiEntry && rep ? liveMsg(rep.key, relayFail ? 2 : Math.max(1, hops.length - 1), sum.latencyMs) : undefined });
        await ensureRun(!sum.unavailable);
      }));
      const healthTopo = fgResults.some((r) => ["china", "entry"].includes(String(r.probeType || ""))) ? await db.getForwardGroupProbeTopologyForHost(hid) as any : { chinaHealthProbes: [], entryHealthProbes: [] };
      const mkMap = (l: any[]) => new Map((l || []).map((p: any) => [`${Number(p.groupId)}:${Number(p.memberId)}`, p])), chinaExp = mkMap(healthTopo.chinaHealthProbes), entryExp = mkMap(healthTopo.entryHealthProbes);
      const groupedCntGroups = groupByNum(cntGroups, (r) => posInt(r.groupId)), cntGroupIds = [...groupedCntGroups.keys()], groupById = new Map<number, any>((cntGroupIds.length ? await db.getForwardGroupsBasicByIds(cntGroupIds) as any[] : []).map((g) => [Number(g.id), g]));
      await mapWithConcurrency([...groupedCntGroups.entries()], 12, async ([gid, reports]) => {
        const group = groupById.get(gid); if (!group?.isEnabled) return;
        const isChain = String(group.groupMode || "failover") === "chain", chainProbes = isChain ? await db.getForwardGroupChainProbes(gid) : [], tk = forwardGroupProbeTopologyKey(gid, chainProbes);
        for (const rep of reports) {
          const pt = String(rep.probeType || "");
          if (pt === "china" || pt === "entry") {
            if (!accGroups.has(rep)) continue;
            const mid = Number(rep.memberId || 0), exp = (pt === "china" ? chinaExp : entryExp).get(`${gid}:${mid}`) as any; if (!exp) continue;
            if (pt === "china") { if ((rep.targetIp && !sameTarget(rep.targetIp, exp.targetIp)) || (rep.targetPort && Number(rep.targetPort) !== Number(exp.targetPort))) continue; validated.add(rep); await db.updateForwardGroupMemberChinaHealth({ groupId: gid, memberId: mid, hostId: hid, latencyMs: posLatency(rep.latencyMs), isTimeout: !!rep.isTimeout, healthStatus: rep.healthStatus }); }
            else if (rep.healthStatus !== undefined) { validated.add(rep); await db.updateForwardGroupMemberAgentHealth({ groupId: gid, memberId: mid, hostId: hid, healthStatus: rep.healthStatus }); }
            continue;
          }
          const hi = Number(rep.hopIndex), hc = Number(rep.hopCount);
          if (!isChain || (rep.topologyKey && rep.topologyKey !== tk) || !Number.isInteger(hi) || !Number.isInteger(hc) || hc <= 0) continue;
          if (!(chainProbes as any[]).some((p: any) => Number(p.fromHostId) === hid && Number(p.hopIndex) === hi && Number(p.hopCount) === hc && (!rep.targetIp || sameTarget(rep.targetIp, p.targetIp)) && (!rep.targetPort || Number(rep.targetPort) === Number(p.targetPort)))) continue;
          collectCounter("forwardGroup", gid, rep); if (!accGroups.has(rep)) continue;
          const agg = recordForwardGroupAutoHopLatency({ groupId: gid, hopIndex: hi, hopCount: hc, latencyMs: posLatency(rep.latencyMs), isTimeout: !!rep.isTimeout, probeCount: rep.probeCount, probeSuccesses: rep.probeSuccesses, generation: tk });
          if (agg) await db.insertForwardGroupLatencyStat({ groupId: gid, latencyMs: agg.success ? agg.latencyMs : null, isTimeout: !agg.success, ...probeCountsOf(agg, !agg.success) });
        }
      });
      const ruleMap = new Map(((await db.getForwardRulesByIds(results.map((r) => posInt(r.ruleId)))) as any[]).map((r) => [Number(r.id), r]));
      const ruleTunnelIds = uniquePositiveIds(results.map((rep) => ruleMap.get(Number(rep.ruleId))?.tunnelId)), missRuleTids = ruleTunnelIds.filter((id) => !tunnelById.has(id));
      const [extraRuleTunnels, extraRuleExits, ruleTunnelLats] = await Promise.all([missRuleTids.length ? db.getTunnelsByIds(missRuleTids) as Promise<any[]> : Promise.resolve([]), missRuleTids.length ? db.getTunnelExitNodesByTunnelIds(missRuleTids).catch(() => []) : Promise.resolve([]), ruleTunnelIds.length ? db.getLatestTunnelLatencies(ruleTunnelIds) : Promise.resolve(new Map<number, any>())]);
      for (const t of extraRuleTunnels) tunnelById.set(Number(t.id), t);
      for (const [tid, list] of groupByNum(extraRuleExits, (e) => posInt(e?.tunnelId))) exitsByTid.set(tid, list);
      const tunCtxById = new Map<number, { tunnel: any; allowedExitHostIds: number[] }>();
      for (const tid of ruleTunnelIds) {
        const t = tunnelById.get(tid); if (!t) continue;
        const exits = uniquePositiveIds([t.exitHostId, ...(rowBool(t.loadBalanceEnabled) && exitGroupUsesMultipleExits(t.loadBalanceStrategy) ? (exitsByTid.get(tid) || []).filter((n) => rowBool(n?.isEnabled, true)).map((n) => n?.hostId) : [])]);
        tunCtxById.set(tid, { tunnel: t, allowedExitHostIds: exits });
      }
      const ruleStats = (await mapWithConcurrency(results, 16, async (rep) => {
        const rid = Number(rep.ruleId), rule = rid > 0 ? ruleMap.get(rid) : null; if (!rule || rule.pendingDelete || !rule.isEnabled) return null;
        const tid = Number(rule.tunnelId || 0), baseLat = typeof rep.latencyMs === "number" && Number.isFinite(rep.latencyMs) && rep.latencyMs >= 0 ? Number(rep.latencyMs) : null;
        if (tid <= 0) {
          if (Number(rule.hostId || 0) !== hid || (rep.sourcePort && Number(rep.sourcePort) !== Number(rule.sourcePort || 0)) || (rep.targetPort && Number(rep.targetPort) !== Number(rule.targetPort || 0)) || !isRuleLatencyReportMethodCompatible(rule.protocol, rep.method)) return null;
          collectCounter("rule", rid, rep); const isTo = !!rep.isTimeout || baseLat === null, lat = isTo ? null : baseLat;
          return { stat: { ruleId: rid, hostId: hid, latencyMs: lat, isTimeout: isTo, ...probeCountsOf(rep, isTo), healthStatus: rep.healthStatus || null, healthPending: !!rep.healthPending }, gateReport: { ...rep, latencyMs: lat, isTimeout: isTo } };
        }
        const tCtx = tunCtxById.get(tid); if (!tCtx || !validateTunnelRuleLatencyReport({ hostId: hid, rule, tunnel: tCtx.tunnel, report: rep, allowedExitHostIds: tCtx.allowedExitHostIds })) return null;
        collectCounter("rule", rid, rep); const tLat = rep.isTimeout ? null : (ruleTunnelLats.get(tid) ?? null);
        let comb = combineTunnelRuleLatencySample({ targetLatencyMs: baseLat, targetIsTimeout: !!rep.isTimeout, tunnelLatencyMs: tLat?.latencyMs, tunnelIsTimeout: !!tLat?.isTimeout, tunnelRecordedAt: tLat?.recordedAt });
        if (!comb) return null;
        if (!comb.isTimeout && comb.latencyMs !== null) { const ds = await resolveChainedPeriodicDownstreamLatency(rule); if (ds) comb = ds.isTimeout ? { latencyMs: null, isTimeout: true } : ds.latencyMs !== null ? { latencyMs: Math.round(comb.latencyMs + ds.latencyMs), isTimeout: false } : comb; }
        const tunTo = comb.isTimeout && !rep.isTimeout, pc = combineTunnelRuleProbeCounts(rep, tLat, comb.isTimeout);
        return { stat: { ruleId: rid, hostId: hid, latencyMs: comb.latencyMs, isTimeout: comb.isTimeout, probeCount: pc.probeCount, probeSuccesses: pc.probeSuccesses, healthStatus: tunTo ? null : rep.healthStatus || null, healthPending: tunTo ? false : !!rep.healthPending }, gateReport: { ...rep, tunnelId: tid, latencyMs: comb.latencyMs, isTimeout: comb.isTimeout } };
      })).filter((x): x is NonNullable<typeof x> => !!x);
      const rulePlan = agentTcpingReportGate.plan({ hostId: hid, force, results: ruleStats.map((e) => e.gateReport), tunnels: [], forwardGroups: [], services: [] });
      const accRids = new Set(rulePlan.results.map((r) => Number(r.ruleId))), stats = ruleStats.filter((e) => accRids.has(Number(e.stat.ruleId))).map((e) => e.stat);
      if (stats.length) {
        await db.insertTcpingStats(stats); clearRuleLatencyQueryCaches();
        db.scheduleForwardGroupFailover(Array.from(new Set(stats.filter((s) => rulePlan.transitionRuleIds.has(Number(s.ruleId))).map((s) => Number(ruleMap.get(s.ruleId)?.forwardGroupId || 0)).filter(Boolean))));
      }
      const cPlan = agentProbeCounterReportGate.plan(counters, force);
      await db.insertProbeCounterSnapshots(cPlan.rows); cPlan.commit(); topoPlan.commit(validated); rulePlan.commit();
      res.json({ success: true });
    });
  }, { log: "[Agent TCPing]" });
}
const reverseTunnelProbeKey = (tunnel: any) => `reverse:${tunnelProbeTopologyKey(tunnel)}`;
export const clearReverseTunnelConnection = (tunnelId: number) => { reverseObservations.delete(tunnelId); };
const observeReverseTunnelConnection = (tunnel: any, connected: boolean, now = Date.now()) => { const tid = Number(tunnel.id), key = tunnelProbeTopologyKey(tunnel), prev = reverseObservations.get(tid); setBoundedMapValue(reverseObservations, tid, { topologyKey: key, everConnected: connected || (prev?.topologyKey === key && prev.everConnected), connected, at: now }, 10_000); };
export function getReverseTunnelConnectionStatus(tunnel: any, now = Date.now()) {
  if (!isReverseTunnel(tunnel) || !tunnel.isEnabled) return null;
  const obs = reverseObservations.get(Number(tunnel.id));
  return !obs?.everConnected || obs.topologyKey !== tunnelProbeTopologyKey(tunnel) ? "waiting" : obs.connected && now - obs.at <= 150_000 ? "connected" : "reconnecting";
}
function tunnelMultiEntryProbeMessage(input: { tunnelId: number; expectedEntryHostIds: number[]; hopCount: number; generation: string; pathKey?: string; totalLatencyMs: number | null; method?: LinkProbeMethod }) {
  const samples = getTunnelMultiEntryHopDetails(input); if (!samples?.length) return null;
  const method = normalizeLinkProbeMethod(input.method || "tcp"), reported = new Set(samples.filter((s) => s.hopIndex === 0).map((s) => s.fromHostId));
  const missingEntryHostIds = [...new Set(input.expectedEntryHostIds)].filter((id) => !reported.has(id)), warmingUp = tunnelMultiEntryProbeWarmingUp(input), firstTarget = samples.find((s) => s.hopIndex === 0)?.toHostId || samples.find((s) => s.hopIndex === 1)?.fromHostId;
  const details = [...samples.map((s) => ({ ...s, success: !s.isTimeout && Number(s.latencyMs) > 0, pending: false, message: s.isTimeout ? "隧道跳探测超时" : null, hopLabel: `${s.hopIndex + 1}/${s.hopCount} ${s.fromHostId}->${s.toHostId}`, method })), ...missingEntryHostIds.map((hostId) => ({ fromHostId: hostId, toHostId: firstTarget || null, hopIndex: 0, hopCount: input.hopCount, latencyMs: null, isTimeout: false, recordedAt: 0, success: false, pending: warmingUp, message: warmingUp ? "等待探测结果" : "未收到探测结果", hopLabel: `1/${input.hopCount} ${hostId}->${firstTarget}`, method }))].sort((a, b) => a.hopIndex - b.hopIndex || Number(a.fromHostId) - Number(b.fromHostId));
  return { missingEntryHostIds, warmingUp, sampleAgeMs: Date.now() - Math.min(...samples.map((s) => s.recordedAt)), message: structuredLinkTestMessage({ kind: "tunnel-entry-group-summary", tunnelId: input.tunnelId, details, totalLatencyMs: input.totalLatencyMs, message: missingEntryHostIds.length ? "部分入口尚未回报探测结果" : "多入口隧道探测结果" }) };
}
const maybePruneBySeen = <V>(map: Map<string, V>, lastAt: number, now: number, isExpired: (v: V) => boolean) => ((now - lastAt >= 60_000 || now < lastAt) && map.size > 0 ? (pruneMapEntries(map, isExpired), now) : lastAt);
export class AgentProbeCounterReportGate {
  private readonly states = new Map<string, { count: number; signature: string; savedAt: number; seenAt: number }>();
  private lastPruneAt = 0;
  constructor(private readonly capacity = 32768, private readonly ttlMs = 30 * 60_000) {}
  clear() { this.states.clear(); this.lastPruneAt = 0; }
  size() { return this.states.size; }
  plan(rows: db.ProbeCounterSnapshot[], force = false, now = Date.now()) {
    this.lastPruneAt = maybePruneBySeen(this.states, this.lastPruneAt, now, (s) => now - s.seenAt > this.ttlMs);
    const updates = new Map<string, { count: number; signature: string; savedAt: number; seenAt: number }>();
    const selected = rows.filter((row) => {
      const key = `${row.hostId}:${row.kind}:${row.refId}:${capStr(row.probeKey, 128)}:${row.epoch}`, raw = this.states.get(key), prev = raw && now - raw.seenAt > this.ttlMs ? (this.states.delete(key), undefined) : raw;
      if (prev) prev.seenAt = now;
      const sig = `${row.batchCount}/${row.batchSuccesses}`;
      if (prev && (row.totalCount <= prev.count || (!force && sig === prev.signature && now - prev.savedAt < 5 * 60_000))) return false;
      updates.set(key, { count: row.totalCount, signature: sig, savedAt: now, seenAt: now }); return true;
    });
    let committed = false;
    return { rows: selected, commit: () => { if (committed) return; committed = true; for (const [k, s] of updates) { const p = this.states.get(k); if (!p || s.count > p.count) setBoundedMapValue(this.states, k, s, this.capacity); } } };
  }
}
export const agentProbeCounterReportGate = new AgentProbeCounterReportGate();
const AGENT_TCPING_STEADY_REPORT_MS = 5 * 60_000, AGENT_HEALTH_STEADY_REPORT_MS = 60_000, AGENT_TUNNEL_STEADY_REPORT_MS = 30_000;
type GateKind = "rule" | "tunnel" | "forwardGroup";
type GateProbe = AgentTcpingResult | AgentTunnelTcpingResult | AgentForwardGroupLatencyResult;
type GateState = { signature: string; latencyMs: number; acceptedAt: number; lastSeenAt: number; sequence: number };
export type AgentTcpingReportGateInput = { hostId: number; force?: boolean; gateRules?: boolean; results: AgentTcpingResult[]; tunnels: AgentTunnelTcpingResult[]; forwardGroups: AgentForwardGroupLatencyResult[]; services: AgentHostProbeServiceResult[] };
export type AgentTcpingReportGatePlan = { results: AgentTcpingResult[]; tunnels: AgentTunnelTcpingResult[]; forwardGroups: AgentForwardGroupLatencyResult[]; services: AgentHostProbeServiceResult[]; transitionRuleIds: Set<number>; commit: (acceptedReports?: Set<unknown>) => void };
const gText = (v: unknown) => capStr(String(v ?? "").trim(), 128), gInt = (v: unknown) => (Number.isInteger(Number(v)) ? Number(v) : 0), gLat = (v: unknown) => (Number.isFinite(Number(v)) && Number(v) > 0 ? Number(v) : 0);
const gRecovered = (prev: number, cur?: { maxLatencyMs: number; hasTimeout: boolean }) => !!cur && !cur.hasTimeout && cur.maxLatencyMs > 0 && prev > cur.maxLatencyMs && ((prev >= 50 && cur.maxLatencyMs <= Math.floor(prev / 2) && prev - cur.maxLatencyMs >= 35) || (prev >= 100 && cur.maxLatencyMs < 100 && prev - cur.maxLatencyMs >= 40));
const gStateKey = (k: GateKind, r: GateProbe) => gText(r.probeKey) || [k, gInt((r as any).ruleId), gInt((r as any).tunnelId), gInt((r as any).groupId), gInt((r as any).memberId), gText((r as any).targetIp).toLowerCase(), gInt((r as any).targetPort), gText((r as any).method).toLowerCase(), gInt((r as any).hopIndex), gInt((r as any).hopCount), gText((r as any).seriesKey).toLowerCase()].join(":");
const gUnitKey = (hid: number, k: GateKind, r: GateProbe) => k === "rule" ? `${hid}:rule:${gInt((r as any).ruleId)}` : k === "tunnel" ? `${hid}:tunnel:${gInt((r as any).tunnelId)}:${gText((r as any).topologyKey)}` : `${hid}:forward-group:${gInt((r as any).groupId)}:${gText((r as any).topologyKey)}`;
export class AgentTcpingReportGate {
  private readonly states = new Map<string, GateState>();
  private sequence = 0; private lastPrunedAt = 0;
  constructor(private readonly steadyReportMs = AGENT_TCPING_STEADY_REPORT_MS, private readonly stateTtlMs = 30 * 60_000, private readonly maxSize = 20_000) {}
  clear() { this.states.clear(); this.lastPrunedAt = 0; }
  size() { return this.states.size; }
  plan(input: AgentTcpingReportGateInput, now = Date.now()): AgentTcpingReportGatePlan {
    const hid = gInt(input.hostId), units = new Map<string, string[]>(), uLat = new Map<string, { maxLatencyMs: number; hasTimeout: boolean }>(), uReps = new Map<string, GateProbe[]>(), tunU = new Set<string>(), hU = new Set<string>();
    const ingest = (k: GateKind, reps: GateProbe[]) => {
      for (const r of reps) {
        const key = gUnitKey(hid, k, r), i = r as any, pc = Number.isInteger(Number(i.probeCount)) ? Number(i.probeCount) : 1, ps = Number.isInteger(Number(i.probeSuccesses)) ? Number(i.probeSuccesses) : (i.isTimeout ? 0 : pc);
        (units.get(key) || (units.set(key, []), units.get(key)!)).push(`${gStateKey(k, r)}=${!!r.isTimeout}:${gText(i.healthStatus)}:${pc}/${ps}`);
        (uReps.get(key) || (uReps.set(key, []), uReps.get(key)!)).push(r);
        const li = uLat.get(key) || { maxLatencyMs: 0, hasTimeout: false };
        if (r.isTimeout) li.hasTimeout = true; else li.maxLatencyMs = Math.max(li.maxLatencyMs, gLat(i.latencyMs));
        uLat.set(key, li); if (k === "tunnel") tunU.add(key); else if (gText(i.healthStatus)) hU.add(key);
      }
    };
    if (input.gateRules !== false) ingest("rule", input.results);
    ingest("tunnel", input.tunnels); ingest("forwardGroup", input.forwardGroups);
    this.lastPrunedAt = maybePruneBySeen(this.states, this.lastPrunedAt, now, (s) => now - s.lastSeenAt > this.stateTtlMs);
    const selected = new Set<string>(), transitions = new Set<string>(), updates: Array<GateState & { key: string; reports: GateProbe[] }> = [];
    for (const [key, vals] of units) {
      const sig = [...vals].sort().join("|"), prev = this.states.get(key), ap = prev && now - prev.lastSeenAt > this.stateTtlMs ? (this.states.delete(key), undefined) : prev;
      if (ap) ap.lastSeenAt = now;
      const trans = !ap || ap.signature !== sig, ul = uLat.get(key), steady = tunU.has(key) ? Math.min(this.steadyReportMs, AGENT_TUNNEL_STEADY_REPORT_MS) : hU.has(key) ? Math.min(this.steadyReportMs, AGENT_HEALTH_STEADY_REPORT_MS) : this.steadyReportMs;
      if (!input.force && !trans && !(ap && gRecovered(ap.latencyMs, ul)) && now - ap.acceptedAt < steady) continue;
      selected.add(key); if (trans || input.force) transitions.add(key);
      updates.push({ key, signature: sig, latencyMs: ul?.maxLatencyMs ?? 0, acceptedAt: now, lastSeenAt: now, sequence: ++this.sequence, reports: uReps.get(key) || [] });
    }
    const sel = <T extends GateProbe>(arr: T[], k: GateKind) => arr.filter((r) => selected.has(gUnitKey(hid, k, r))), results = input.gateRules === false ? [...input.results] : sel(input.results, "rule");
    let committed = false;
    return {
      results, tunnels: sel(input.tunnels, "tunnel"), forwardGroups: sel(input.forwardGroups, "forwardGroup"), services: [...input.services],
      transitionRuleIds: new Set(results.filter((r) => transitions.has(gUnitKey(hid, "rule", r))).map((r) => gInt(r.ruleId)).filter(Boolean)),
      commit: (accepted?: Set<unknown>) => { if (committed) return; committed = true; for (const u of updates) { if (accepted && !u.reports.some((r) => accepted.has(r))) continue; const c = this.states.get(u.key); if (!c || c.sequence < u.sequence) setBoundedMapValue(this.states, u.key, { signature: u.signature, latencyMs: u.latencyMs, acceptedAt: u.acceptedAt, lastSeenAt: u.lastSeenAt, sequence: u.sequence }, this.maxSize); } },
    };
  }
}
export const agentTcpingReportGate = new AgentTcpingReportGate();
registerDatabaseCloseHook(() => { trafficLogBuckets.clear(); trafficLogPrunedAt = 0; reportLogThrottle.clear(); reverseObservations.clear(); agentTcpingReportGate.clear(); agentProbeCounterReportGate.clear(); });
