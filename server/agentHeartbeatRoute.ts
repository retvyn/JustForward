import crypto from "crypto";
import { isIP } from "net";
import { resolve4, resolve6 } from "dns/promises";
import { Router, type Request, type Response } from "express";
import * as db from "./db";
import { agentHeartbeatBodySchema, agentPresenceBodySchema, parseAgentBody } from "./agentSchemas";
import { AGENT_VERSION } from "./_core/systemRouter";
import { isReleaseSemver } from "../shared/versions";
import { appendPanelLog } from "./_core/panelLogger";
import { isDatabaseBusyError } from "./databaseHealthState";
import { SERVICE_BUSY_MESSAGE } from "../shared/databaseHealth";
import { FORWARD_TYPES, forwardRuleProtocols, isForwardProtocolEnabled, normalizeForwardRuleProtocol, normalizeForwardProtocolSettings, type ForwardType } from "@shared/forwardTypes";
import { isTunnelProtocolEnabled } from "./forwardProtocolSettings";
import { buildPortForwardSpec, gostRuntimeApiConfig, sanitizeStructuredAgentAction } from "./agentActionCommands";
import { clearHostTcpingRequest, hasHostTcpingRequest, isHostMetricsWatching, resolveAgentUninstallTombstoneByToken } from "./agentEvents";
import { claimPendingSelfTestsForAgent, hasAgentVersionChanged, isAgentUpgradeTargetSatisfied, tunnelSecretSeed } from "./agentRouteUtils";
import { effectiveGithubAcceleratorFromRecord } from "./_core/systemRouter";
import {
  agentHeartbeatGate, agentStableHeartbeatPlanCache, buildBusyAgentHeartbeatResponse, buildPresenceAgentHeartbeatResponse,
  selectAgentHeartbeatInterval, selectAgentTrafficReportInterval, shouldPersistAgentPresence, type AgentStableHeartbeatMatch, type AgentStableHeartbeatPlan,
} from "./agentHeartbeatGate";
import { getAgentHostFromRequest, getAgentPresenceHostFromRequest, getResolvedAgentToken } from "./agentAuth";
import { normalizeAgentText, normalizeNetworkInterface } from "./agentInputValidation";
import { mergeAgentReportedAddress } from "./agentAddressState";
import { updateAgentToolInventory } from "./agentToolInventory";
import { recordAgentConnectionStats } from "./agentConnectionStats";
import { getHostExternallyOccupiedPorts, pruneHostOccupiedPorts, updateHostOccupiedPorts } from "./hostOccupiedPorts";
import { hostNetworkLive } from "./hostNetworkLive";
import { handleHostAddressChanged, refreshAgentsAffectedByHostAddress } from "./hostAddressRuntime";
import { clearTunnelRuntimeStatusForHost } from "./tunnelRuntimeStatus";
import { recordAuthenticatedAgentActivity } from "./agentActivity";
import { observePresenceCapableHostActivity, registerPresenceCapableHost } from "./agentFastLiveness";
import { runAgentRuntimeRecovery } from "./agentRuntimeRecovery";
import { pruneMapEntries, setBoundedMapValue } from "./boundedCache";
import { gostMuxKeepaliveMetadata, gostTunnelHandlerMetadata, planGostTunnelExitRelay, planGostTunnelRuleProtocol } from "./gostTunnelProtocol";
import { gostProxyProtocolMetadata, gostTunnelProxyProtocolPlan, planGuardAndBackendProxyProtocol, resolveRuleProxyProtocolOptions } from "./gostProxyProtocol";
import { formatRealmBalance, isRealmTunnelMode, planRealmTunnelTransport, realmTunnelSupportsUdp, renderRealmTunnelExitToml, type RealmTunnelExitEndpoint } from "./realmTunnelProtocol";
import { gostTunnelTransportType } from "./tunnelRuntimePlan";
import { gostExitSelector, shouldUseFastTunnelFailover } from "./tunnelExitStrategy";
import { selectTunnelDialAddress } from "./tunnelAddressSelection";
import { buildTunnelRuleLatencyProbe } from "./ruleLatency";
import { gateForwardRulesForRuntime } from "./linkAccessView";
import { selectResolvedTargetIp } from "./dnsTargetResolution";
import { ipAccessLimitAction, ipAccessLimitSpecs } from "./ipAccessLimits";
import { connectionLimitAction, connectionLimitSpecs } from "./connectionLimits";
import { portAccessLimitAction, portAccessLimitSpecs } from "./portAccessLimits";
import { agentStatusOrderGuard, agentStatusOrderingKey } from "./agentStatusOrdering";
import { forwardGroupProbeTopologyKey, tunnelProbeTopologyKey } from "./probeTopology";
import { hasQueuedLookingGlassAgentTasks, takeLookingGlassAgentTasks } from "./lookingGlassAgentTasks";
import { hasQueuedIperf3AgentTasks, takeIperf3AgentTasks } from "./iperf3AgentTasks";
import { hasQueuedLinkSpeedTasks, recordLinkSpeedCapability, takeLinkSpeedTasks } from "./linkSpeedTasks";
import { normalizeLinkProbeMethod, normalizeRuleLatencyProbeMethod, ruleLatencyProbeMethodForRule } from "@shared/latencyProbe";
import { exitGroupUsesMultipleExits } from "@shared/exitStrategy";
import { hostPolicyBool, hostTrafficExcluded } from "../shared/hostTrafficPolicy";
import { isReverseTunnel } from "../shared/tunnelDirection";
import { evaluateAgentHeartbeatPanelUrl } from "./agentPanelUrlRollout";
import { isAgentUpgradeRequestExpired, parseUpgradeRequestedAtMs } from "./agentUpgradeRollout";
import { registerDatabaseCloseHook } from "./dbRuntime";
import { bumpTopologyEpoch, getHostTopologyEpoch } from "./topologyEpoch";

const GOST_TUNNEL_MODES = new Set(["tls", "wss", "tcp", "mtls", "mwss", "mtcp"]);
const RUNTIME_CONFIG_PATH = "/etc/justforward/runtime/gost.json";
const TUNNEL_RUNTIME_CONFIG_PATH = "/etc/justforward/runtime/tunnel-gost.json";
const REALM_TUNNEL_EXIT_CONFIG_PATH = "/etc/justforward/realm/tunnel-exit.toml";
const GOST_SVC = "justforward-runtime";
const TUNNEL_GOST_SVC = "justforward-tunnel-runtime";
const REALM_EXIT_SVC = "justforward-realm-tunnel-exit";
const BYTES_PER_MBIT = 125_000;
const HOST_CACHE_MAX = 4096;
const DNS_CACHE_TTL_MS = 60_000;
const DESIRED_STATE_RESEND_MS = 30_000;
const GOST_UDP_META = { keepalive: true, ttl: "120s", readBufferSize: "8192", readQueueSize: "1024", backlog: "512" } as const;
const SECTION_NAMES = ["runningRules", "ruleLatencyProbes", "tunnelProbes", "forwardGroupProbes", "guardRules", "dnsWatch"] as const;
type SectionName = (typeof SECTION_NAMES)[number];
const OMITTED_ACTION_KEYS = new Set(["issuedAt", "configRevision", "configHash", "forceRuntimeSync", "reportStatus"]);

const desiredStateSendCache = new Map<number, { signature: string; sentAt: number }>();
const configRevisionByHost = new Map<number, number>();
const agentDnsCache = new Map<string, { ip: string; resolvedAt: number }>();
const hostMetricsLastInsertAt = new Map<number, number>();
const steadyHostAuthCache = new Map<string, { host: any; epoch: number; persistedAt: number }>();
const fastPathStats = { hits: 0, misses: 0 };

registerDatabaseCloseHook(() => {
  desiredStateSendCache.clear(); configRevisionByHost.clear(); agentDnsCache.clear();
  hostMetricsLastInsertAt.clear(); steadyHostAuthCache.clear();
  fastPathStats.hits = 0; fastPathStats.misses = 0;
});

export const getHeartbeatFastPathStats = () => ({ ...fastPathStats });
export function resetHeartbeatFastPathStats() { fastPathStats.hits = 0; fastPathStats.misses = 0; }

export const buildGostRuleListener = (protocol: "tcp" | "udp") =>
  protocol === "udp" ? { type: protocol, metadata: { ...GOST_UDP_META } } : { type: protocol };

export function normalizeAgentRuntimeBoolean(v: unknown): unknown {
  if (typeof v === "boolean") return v;
  if (v === 1 || v === "1" || v === "true") return true;
  if (v === 0 || v === "0" || v === "false") return false;
  return v;
}
const runtimeBool = (v: unknown, fb = false) => { const n = normalizeAgentRuntimeBoolean(v); return typeof n === "boolean" ? n : fb; };

function canonicalJsonString(v: any, omit?: ReadonlySet<string>): string | undefined {
  if (v === undefined) return undefined;
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) {
    const items = v.map((item) => { const s = canonicalJsonString(item); return s === undefined ? { k: "", s: "null" } : { k: s, s }; })
      .sort((a, b) => (a.k < b.k ? -1 : a.k > b.k ? 1 : 0));
    return `[${items.map((i) => i.s).join(",")}]`;
  }
  if (typeof v.toJSON === "function") return JSON.stringify(v);
  const parts: string[] = [];
  for (const key of Object.keys(v).sort()) {
    if (omit?.has(key)) continue;
    const s = canonicalJsonString(v[key]);
    if (s !== undefined) parts.push(`${JSON.stringify(key)}:${s}`);
  }
  return `{${parts.join(",")}}`;
}

const sha256Short = (text: string) => crypto.createHash("sha256").update(text).digest("hex").slice(0, 24);
export const stableStateSignature = (v: any) => sha256Short(canonicalJsonString(v) ?? "null");
export function stableDesiredStateHash(actions: any[]) {
  const items = (actions || []).map((a) => canonicalJsonString(a || {}, OMITTED_ACTION_KEYS) ?? "{}").sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return sha256Short(`[${items.join(",")}]`);
}

export function invalidateAgentDesiredStateCache(hostId: number, _options: { preserveLocalRuntimeState?: boolean } = {}) {
  const id = Number(hostId);
  if (!Number.isInteger(id) || id <= 0) return;
  desiredStateSendCache.delete(id);
  agentStableHeartbeatPlanCache.invalidate(id);
  agentHeartbeatGate.clear(id);
  bumpTopologyEpoch(id);
  for (const [k, entry] of steadyHostAuthCache) if (Number(entry.host?.id) === id) steadyHostAuthCache.delete(k);
  setBoundedMapValue(configRevisionByHost, id, (configRevisionByHost.get(id) || 0) + 1, HOST_CACHE_MAX);
}

export function pruneAgentHeartbeatCaches(now = Date.now()) {
  pruneMapEntries(desiredStateSendCache, (e) => now - e.sentAt > 3_600_000);
  pruneMapEntries(agentDnsCache, (e) => now - e.resolvedAt > 600_000);
  pruneMapEntries(hostMetricsLastInsertAt, (ts) => now - ts > 3_600_000);
  pruneMapEntries(steadyHostAuthCache, (e) => now - e.persistedAt > 600_000);
  pruneHostOccupiedPorts(now);
}
setInterval(() => pruneAgentHeartbeatCaches(), 600_000).unref?.();

const normRev = (v: unknown) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0; };
export type HostConfigRevisionContext = { floorRevision?: number; reportedReceivedRevision?: number; reportedReceivedHash?: string; reportedAppliedHash?: string };

export function nextHostConfigRevision(hostId: number, hash: string, ctx: HostConfigRevisionContext = {}): number {
  const cur = configRevisionByHost.get(hostId) || 0, repRec = normRev(ctx.reportedReceivedRevision);
  const floor = Math.max(cur, normRev(ctx.floorRevision), repRec);
  const cached = desiredStateSendCache.get(hostId);
  if (cached && cached.signature === hash && cur > 0 && cur >= floor) return cur;
  const rHash = String(ctx.reportedReceivedHash || "").trim(), aHash = String(ctx.reportedAppliedHash || "").trim();
  if (floor > 0 && repRec >= floor && rHash === hash && (!aHash || aHash === hash)) {
    setBoundedMapValue(configRevisionByHost, hostId, floor, HOST_CACHE_MAX); return floor;
  }
  const next = Math.max(floor, 1) + 1;
  setBoundedMapValue(configRevisionByHost, hostId, next, HOST_CACHE_MAX);
  return next;
}

function shouldSendDesiredState(hostId: number, hash: string, force: boolean, now: number): boolean {
  const cached = desiredStateSendCache.get(hostId);
  if (force || !cached || cached.signature !== hash || now - cached.sentAt >= DESIRED_STATE_RESEND_MS) {
    setBoundedMapValue(desiredStateSendCache, hostId, { signature: hash, sentAt: now }, HOST_CACHE_MAX);
    return true;
  }
  return false;
}

const cleanHost = (v: unknown) => String(v || "").trim().replace(/^\[(.*)\]$/, "$1");
const hostPort = (h: unknown, p: unknown) => { const c = cleanHost(h), port = Math.max(0, Math.floor(Number(p) || 0)); return isIP(c) === 6 ? `[${c}]:${port}` : `${c}:${port}`; };
const isGostMode = (t: any) => !!t && GOST_TUNNEL_MODES.has(String(t.mode || "").trim().toLowerCase());
const isHostname = (v: string) => { const c = cleanHost(v); return !!c && isIP(c) === 0; };

async function resolveTargetIpCached(ruleId: number, raw: string, force = false): Promise<string> {
  const clean = cleanHost(raw);
  if (!clean || isIP(clean) !== 0) return clean;
  const key = `${ruleId}:${clean}`, now = Date.now(), cached = agentDnsCache.get(key);
  if (!force && cached && now - cached.resolvedAt < DNS_CACHE_TTL_MS) return cached.ip;
  try {
    const [v4, v6] = await Promise.all([resolve4(clean).catch(() => [] as string[]), resolve6(clean).catch(() => [] as string[])]);
    const picked = selectResolvedTargetIp(clean, [...v4, ...v6], cached ? { raw: clean, ip: cached.ip } : undefined);
    if (picked) { setBoundedMapValue(agentDnsCache, key, { ip: picked, resolvedAt: now }, HOST_CACHE_MAX); return picked; }
  } catch {}
  return cached?.ip || clean;
}

const normMbps = (v: unknown) => { const n = Number(v || 0); return Number.isFinite(n) && n > 0 ? Math.min(100_000, n) : 0; };
const mbpsToBps = (m: number) => Math.max(1024, Math.round(m * BYTES_PER_MBIT));

function buildStateSections(sections: Record<SectionName, any[]>, rawClient: any) {
  const client: Partial<Record<SectionName, string>> = {};
  if (rawClient && typeof rawClient === "object") {
    for (const n of SECTION_NAMES) { const s = typeof rawClient[n] === "string" ? rawClient[n].trim().slice(0, 64) : ""; if (s) client[n] = s; }
  }
  const signatures: Record<SectionName, string> = {} as any, payload: Partial<Record<SectionName, any[]>> = {};
  for (const n of SECTION_NAMES) {
    const sig = stableStateSignature(sections[n]);
    signatures[n] = sig;
    if (client[n] !== sig) payload[n] = sections[n];
  }
  return { signatures, payload };
}

function respondBusy(err: unknown, res: Response): boolean {
  if (!isDatabaseBusyError(err)) return false;
  res.status(503).setHeader("Retry-After", "5").json({ success: false, error: SERVICE_BUSY_MESSAGE });
  return true;
}

export async function resetAgentRuntimeStateForRecovery(hostId: number, reason: string, force = false) {
  await runAgentRuntimeRecovery(hostId, { preserveReportedRuntime: false, force }, async () => {
    await db.resetAgentRuntimeStateForHost(hostId);
    clearTunnelRuntimeStatusForHost(hostId);
    invalidateAgentDesiredStateCache(hostId);
    await refreshAgentsAffectedByHostAddress(hostId, reason);
    appendPanelLog("info", `[AgentRecovery] host=${hostId} reason=${reason}`);
  });
}

const mapGostSelector = (s: unknown): "fifo" | "round" | "rand" | "hash" => {
  const k = String(s || "fallback").trim().toLowerCase();
  return k === "round_robin" || k === "round" ? "round" : k === "random" || k === "rand" ? "rand" : k === "ip_hash" || k === "hash" ? "hash" : "fifo";
};

function parseExtraTargets(raw: unknown) {
  if (!raw || typeof raw !== "string") return [];
  try {
    const arr = JSON.parse(raw);
    return Array.isArray(arr) ? arr.map((x: any) => ({ targetIp: cleanHost(x?.targetIp), targetPort: Math.floor(Number(x?.targetPort || 0)) })).filter((x) => x.targetIp && x.targetPort >= 1 && x.targetPort <= 65535) : [];
  } catch { return []; }
}

async function resolveRuleTargets(ruleId: number, rule: any, force: boolean, dnsWatches: Map<string, { host: string; scope: string; refId?: number }>, watch: boolean) {
  const cands: Array<{ targetIp: string; targetPort: number }> = [];
  const pIp = cleanHost(rule?.targetIp), pPort = Math.floor(Number(rule?.targetPort || 0));
  if (pIp && pPort >= 1 && pPort <= 65535) cands.push({ targetIp: pIp, targetPort: pPort });
  if (runtimeBool(rule?.failoverEnabled)) cands.push(...parseExtraTargets(rule?.failoverTargets));
  const seen = new Set<string>(), out: Array<{ rawIp: string; resolvedIp: string; port: number; addr: string }> = [];
  for (const item of cands) {
    const k = `${item.targetIp}:${item.targetPort}`;
    if (seen.has(k)) continue;
    seen.add(k);
    if (watch && isHostname(item.targetIp)) dnsWatches.set(`rule:${ruleId}:${item.targetIp}`, { host: item.targetIp, scope: "rule", refId: ruleId });
    const ip = (await resolveTargetIpCached(ruleId, item.targetIp, force)) || item.targetIp;
    out.push({ rawIp: item.targetIp, resolvedIp: ip, port: item.targetPort, addr: hostPort(ip, item.targetPort) });
  }
  return out;
}

function pickRateLimits(rule: any, tunnel: any, group: any, user: any) {
  const minPos = (vals: number[]) => { const p = vals.filter((v) => v > 0); return p.length ? Math.min(...p) : 0; };
  const shared = [normMbps(tunnel?.rateLimitMbps), normMbps(group?.rateLimitMbps)];
  return {
    inMbps: minPos([normMbps(rule?.rateLimitIn) || normMbps(rule?.rateLimitMbps), ...shared, normMbps(user?.gostRateLimitIn)]),
    outMbps: minPos([normMbps(rule?.rateLimitOut) || normMbps(rule?.rateLimitMbps), ...shared, normMbps(user?.gostRateLimitOut)]),
  };
}
const scalarMbps = (l: { inMbps: number; outMbps: number }) => Math.round(l.inMbps > 0 && l.outMbps > 0 ? Math.min(l.inMbps, l.outMbps) : Math.max(l.inMbps, l.outMbps));

export function allocateGuardBackendPort(ruleId: number, reserved: Set<number>): number {
  const start = ((Math.max(1, Math.floor(ruleId)) * 2_654_435_761) >>> 0) % 20_000;
  for (let i = 0; i < 20_000; i += 1) {
    const c = 40_000 + ((start + i) % 20_000);
    if (!reserved.has(c)) { reserved.add(c); return c; }
  }
  return 40_000 + start;
}

function fgHealthSpec(rule: any, group: any) {
  if (!rule || !group || String(group.groupMode || "") !== "failover" || !runtimeBool(group.isEnabled) || runtimeBool(group.chinaHealthCheckEnabled)) return undefined;
  const gid = Number(group.id || rule.forwardGroupId || 0), mid = Number(rule.forwardGroupMemberId || 0);
  return gid > 0 && mid > 0 ? { groupId: gid, memberId: mid, failoverSeconds: Math.max(10, Math.floor(Number(group.failoverSeconds || 60))), recoverSeconds: Math.max(10, Math.floor(Number(group.recoverSeconds || 120))) } : undefined;
}

const activeExitsFor = <T extends { hostId: number; primary: boolean }>(t: any, all: T[]) =>
  runtimeBool(t?.loadBalanceEnabled) && exitGroupUsesMultipleExits(t?.loadBalanceStrategy) ? all : all.slice(0, 1);

function buildGuardPayload(i: {
  ruleId: number; tunnelId: number; sourcePort: number; targetIp: string; targetPort: number; backendPort: number; backendForwardType: string; protocol: string;
  blockHttp: boolean; blockSocks: boolean; blockTls: boolean; proxyProtocolReceive?: boolean; proxyProtocolSend?: boolean; proxyProtocolVersion?: number; limits: { inMbps: number; outMbps: number };
}) {
  const apply = i.backendForwardType !== "gost";
  const limitIn = apply && i.limits.inMbps > 0 ? mbpsToBps(i.limits.inMbps) : 0, limitOut = apply && i.limits.outMbps > 0 ? mbpsToBps(i.limits.outMbps) : 0;
  return {
    ruleId: i.ruleId, tunnelId: i.tunnelId, listenPort: i.sourcePort, sourcePort: i.sourcePort, bindAddress: "",
    targetIp: i.targetIp, targetPort: i.targetPort, backendPort: i.backendPort, backendForwardType: i.backendForwardType, protocol: i.protocol,
    policy: { blockHttp: i.blockHttp, blockSocks: i.blockSocks, blockTls: i.blockTls },
    blockHttp: i.blockHttp, blockSocks: i.blockSocks, blockTls: i.blockTls,
    proxyProtocolReceive: !!i.proxyProtocolReceive, proxyProtocolSend: !!i.proxyProtocolSend,
    proxyProtocolVersion: Number(i.proxyProtocolVersion) === 2 ? 2 : 1,
    limitIn, limitOut, rateLimitScope: limitIn > 0 || limitOut > 0 ? `rule:${i.ruleId}` : "",
  };
}

const buildGostForwarder = (ruleId: number, proto: "tcp" | "udp", targets: Array<{ addr: string }>, strategy: unknown) => ({
  ...(targets.length > 1 ? { selector: { strategy: mapGostSelector(strategy), maxFails: 3, failTimeout: "15s" } } : {}),
  nodes: targets.map((t, idx) => ({ name: idx === 0 ? `target-${ruleId}` : `target-${ruleId}-${idx}`, addr: t.addr, connector: { type: proto }, dialer: { type: proto } })),
});

function groupByKey<T>(rows: T[], getKey: (r: T) => unknown, filter?: (r: T) => boolean) {
  const map = new Map<number, T[]>();
  for (const r of rows) {
    if (filter && !filter(r)) continue;
    const k = Number(getKey(r) || 0);
    if (k <= 0) continue;
    const list = map.get(k); if (list) list.push(r); else map.set(k, [r]);
  }
  return map;
}
const managedCfg = (p: string, content: string, format: "json" | "toml", serviceName: string) =>
  ({ path: p, contentBase64: Buffer.from(content, "utf8").toString("base64"), format, mode: 0o600, serviceName });

function computeTaskQueueFlags(hostId: number, metricsWatching: boolean, upgradeRequested: boolean): number {
  let flags = metricsWatching ? 1 : 0;
  if (upgradeRequested) flags |= 2;
  if (hasHostTcpingRequest(hostId)) flags |= 4;
  if (hasQueuedLookingGlassAgentTasks(hostId)) flags |= 8;
  if (hasQueuedIperf3AgentTasks(hostId)) flags |= 16;
  if (hasQueuedLinkSpeedTasks(hostId)) flags |= 32;
  return flags;
}

export function buildSteadyHeartbeatAck(plan: { stateSignatures: Record<string, string>; idleNextInterval: number }, metricsWatching: boolean, strictHostTraffic = false) {
  const payload: Record<string, unknown> = {
    success: true, actions: [], selfTests: [], stateSignatures: plan.stateSignatures,
    lookingGlassTests: [], iperf3Tasks: [], linkSpeedTasks: [], agentUpgrade: null, forceTcping: false,
    nextInterval: plan.idleNextInterval, requestLocalState: false, compactReports: true, presenceSupported: true,
    metricsOnly: metricsWatching, ...(metricsWatching ? { trafficReportInterval: 10 } : {}),
    ...(strictHostTraffic ? { strictHostTraffic: true } : {}),
  };
  return { payload, json: JSON.stringify(payload) };
}

/** O(1) steady-state heartbeat fast-path evaluation (zero DB queries, zero recursive JSON hashing). */
export function evaluateSteadyHeartbeatFastPath(hostId: number, input: Omit<AgentStableHeartbeatMatch, "topologyEpoch"> & { topologyEpoch?: number }): AgentStableHeartbeatPlan | null {
  const matched = agentStableHeartbeatPlanCache.match(hostId, { ...input, topologyEpoch: input.topologyEpoch ?? getHostTopologyEpoch(hostId) });
  if (matched) fastPathStats.hits += 1;
  else fastPathStats.misses += 1;
  return matched;
}

export function registerAgentHeartbeatRoute(agentRouter: Router) {
  agentRouter.post("/api/agent/presence", async (req: Request, res: Response) => {
    try {
      const bodyCheck = parseAgentBody(agentPresenceBodySchema, req.body);
      if (!bodyCheck.ok) { res.status(400).json({ error: bodyCheck.error }); return; }
      const host = await getAgentPresenceHostFromRequest(req);
      if (!host) {
        const tomb = resolveAgentUninstallTombstoneByToken(getResolvedAgentToken(req));
        if (tomb) { res.json({ success: true, presence: false, presenceSupported: false, agentUninstall: { requested: true, reason: tomb.reason } }); return; }
        res.status(401).json({ error: "Invalid token" }); return;
      }
      const wasOnline = !!host.isOnline && db.isFreshHostHeartbeat((host as any).lastHeartbeat);
      recordAuthenticatedAgentActivity(host.id);
      registerPresenceCapableHost(host.id);
      hostNetworkLive.record(Number(host.id), req.body?.networkSample, normalizeAgentText(req.body?.agentBootId, 128));
      if (shouldPersistAgentPresence({ wasOnline, lastHeartbeat: (host as any).lastHeartbeat })) await db.touchHostHeartbeat(host.id);
      if (!wasOnline) void resetAgentRuntimeStateForRecovery(host.id, "agent-reconnected-presence").catch((e) => console.warn(`[AgentRecovery] Presence recovery failed host=${host.id}: ${e instanceof Error ? e.message : String(e)}`));
      res.json(buildPresenceAgentHeartbeatResponse({ metricsWatching: isHostMetricsWatching(host.id) }));
    } catch (err) {
      if (respondBusy(err, res)) return;
      console.error("[Agent Presence] Error:", err);
      res.status(500).json({ error: "Internal server error" });
    }
  });

  agentRouter.post("/api/agent/heartbeat", async (req: Request, res: Response) => {
    let logHostId = 0;
    let releaseGate: (() => void) | null = null;
    try {
      const bodyCheck = parseAgentBody(agentHeartbeatBodySchema, req.body);
      if (!bodyCheck.ok) { res.status(400).json({ error: bodyCheck.error }); return; }
      const token = getResolvedAgentToken(req);
      const installId = typeof (req as any).agentInstallationId === "string" ? (req as any).agentInstallationId : "";
      const cacheKey = token ? `${token}:${installId}` : "";
      const now = Date.now();
      const cachedAuth = cacheKey ? steadyHostAuthCache.get(cacheKey) : undefined;
      const cachedHostId = Number(cachedAuth?.host?.id || 0);
      const authCacheValid = Boolean(
        cachedAuth && cachedHostId > 0
        && cachedAuth.epoch === getHostTopologyEpoch(cachedHostId)
        && !cachedAuth.host.agentUpgradeRequested
        && now - cachedAuth.persistedAt < 90_000,
      );

      const host = authCacheValid ? cachedAuth!.host : await getAgentHostFromRequest(req, { recordActivity: false });
      if (!host) {
        const tomb = resolveAgentUninstallTombstoneByToken(token);
        if (tomb) {
          res.json({ success: true, actions: [], selfTests: [], nextInterval: 300, requestLocalState: false, compactReports: true, presenceSupported: false, agentUninstall: { requested: true, reason: tomb.reason } });
          return;
        }
        res.status(401).json({ error: "Invalid token" }); return;
      }
      logHostId = Number(host.id);
      const wasOnline = authCacheValid ? true : (!!host.isOnline && db.isFreshHostHeartbeat((host as any).lastHeartbeat));
      recordAuthenticatedAgentActivity(logHostId);
      observePresenceCapableHostActivity(logHostId);

      updateAgentToolInventory(logHostId, req.body?.forwardTools, req.body?.forwardToolsCheckedAt);
      recordAgentConnectionStats(logHostId, req.body?.connectionStats);
      if (req.body?.occupiedPorts !== undefined) updateHostOccupiedPorts(logHostId, req.body.occupiedPorts);
      if (req.body?.linkSpeedSupported !== undefined) recordLinkSpeedCapability(logHostId, req.body.linkSpeedSupported);

      const compact = Array.isArray(req.body?.m) ? req.body.m : [];
      const metric = (k: string, idx: number) => req.body?.[k] ?? compact[idx];
      const [cpuUsage, memoryUsage, memoryUsed, memoryTotal, networkIn, networkOut, uptime] = [
        metric("cpuUsage", 0), metric("memoryUsage", 1), metric("memoryUsed", 2), metric("memoryTotal", 3), metric("networkIn", 7), metric("networkOut", 8), metric("uptime", 12),
      ];
      const agentBootId = normalizeAgentText(req.body?.agentBootId, 128) || "";
      hostNetworkLive.record(logHostId, { networkIn, networkOut, uptime }, agentBootId);

      const busyHeartbeat = runtimeBool(req.body?.busy);
      const forceReconcile = runtimeBool(req.body?.forceReconcile);
      const metricsWatching = isHostMetricsWatching(logHostId);
      const strictHostTraffic = Number((host as any).trafficLimit || 0) > 0 && hostPolicyBool((host as any).trafficFailoverEnabled);

      if (busyHeartbeat) {
        await db.touchHostHeartbeat(logHostId);
        res.json({
          ...buildBusyAgentHeartbeatResponse({ requestLocalState: false, metricsWatching, trafficReportInterval: selectAgentTrafficReportInterval({ metricsWatching, strictAccounting: false }) }),
          ...(strictHostTraffic ? { strictHostTraffic: true } : {}),
        });
        return;
      }

      const reportedOsInfo = normalizeAgentText(req.body?.osInfo, 256);
      const reportedCpuInfo = normalizeAgentText(req.body?.cpuInfo, 256);
      const reportedAgentVersion = normalizeAgentText(req.body?.agentVersion, 64);
      const reportedRecRev = normRev(req.body?.agentLastReceivedRevision);
      const reportedAppRev = normRev(req.body?.agentLastAppliedRevision);
      const reportedRecHash = normalizeAgentText(req.body?.agentLastReceivedHash, 128) || "";
      const reportedAppHash = normalizeAgentText(req.body?.agentLastAppliedHash, 128) || "";
      const reportedPanelUrl = typeof req.body?.panelUrl === "string" ? req.body.panelUrl.trim() : "";
      const reportedDnsChanged = new Set<string>();
      if (Array.isArray(req.body?.dnsChanged)) {
        for (const item of req.body.dnsChanged) {
          const h = cleanHost(typeof item === "string" ? item : item?.host).replace(/\.$/, "").toLowerCase();
          if (h) reportedDnsChanged.add(h);
        }
      }
      const hasDnsChanges = reportedDnsChanged.size > 0;
      const reportedAddress = mergeAgentReportedAddress(req.body, host);
      const addressChanged = (["ip", "ipv4", "ipv6"] as const).some((k) => String((reportedAddress as any)[k] || "") !== String((host as any)[k] || ""));
      const hostEpoch = getHostTopologyEpoch(logHostId);
      const taskQueueFlags = computeTaskQueueFlags(logHostId, metricsWatching, Boolean((host as any).agentUpgradeRequested));
      const metricsDue = now - (hostMetricsLastInsertAt.get(logHostId) || 0) >= (metricsWatching ? 5_000 : 30_000) && (cpuUsage !== undefined || memoryUsage !== undefined || networkIn !== undefined);
      const metadataUnchanged = !addressChanged && !hasDnsChanges
        && (!reportedOsInfo || reportedOsInfo === String((host as any).osInfo || ""))
        && (!reportedCpuInfo || reportedCpuInfo === String((host as any).cpuInfo || ""))
        && (!(Number(memoryTotal) > 0) || Number(memoryTotal) === Number((host as any).memoryTotal || 0))
        && (!reportedAgentVersion || reportedAgentVersion === String((host as any).agentVersion || ""));

      // O(1) Steady-State Heartbeat Fast Path: zero DB queries, zero JSON canonicalization/hashing!
      if (wasOnline && metadataUnchanged && !forceReconcile && !metricsDue && (taskQueueFlags & ~1) === 0 && (authCacheValid || !shouldPersistAgentPresence({ wasOnline, lastHeartbeat: (host as any).lastHeartbeat, nowMs: now }))) {
        const steady = evaluateSteadyHeartbeatFastPath(logHostId, {
          now, topologyEpoch: hostEpoch, taskQueueFlags, forceReconcile: false, hasBlockingWork: false, addressChanged: false, hasDnsChanges: false,
          stateSignatures: req.body?.stateSignatures,
          agentVersion: reportedAgentVersion || String((host as any).agentVersion || ""),
          agentBootId, defaultNetworkInterface: normalizeNetworkInterface((host as any).networkInterface || ""),
          reportedPanelUrl, agentLastReceivedRevision: reportedRecRev, agentLastAppliedRevision: reportedAppRev,
          agentLastReceivedHash: reportedRecHash, agentLastAppliedHash: reportedAppHash,
        });
        if (steady?.steadyAckPayload) {
          if (steady.steadyAckJson && typeof (res as any).sendPreSerializedAgentJson === "function") {
            (res as any).sendPreSerializedAgentJson(steady.steadyAckJson);
          } else {
            res.json(steady.steadyAckPayload);
          }
          return;
        }
      }

      releaseGate = agentHeartbeatGate.tryAcquire(logHostId, { force: forceReconcile });
      if (!releaseGate) {
        await db.touchHostHeartbeat(logHostId);
        if (!wasOnline) void resetAgentRuntimeStateForRecovery(logHostId, "agent-reconnected-heartbeat-coalesced").catch(() => undefined);
        res.json({ success: true, actions: [], selfTests: [], nextInterval: 5, requestLocalState: false, compactReports: true, presenceSupported: true, reconciliationCoalesced: true, ...(strictHostTraffic ? { strictHostTraffic: true } : {}) });
        return;
      }

      const dbRecRev = normRev((host as any).agentLastReceivedRevision), dbAppRev = normRev((host as any).agentLastAppliedRevision);
      const revisionFloor = Math.max(dbRecRev, dbAppRev, reportedRecRev, reportedAppRev);
      const hostPatch: Record<string, any> = {
        ...reportedAddress,
        ...(reportedOsInfo ? { osInfo: reportedOsInfo } : {}),
        ...(reportedCpuInfo ? { cpuInfo: reportedCpuInfo } : {}),
        ...(Number(memoryTotal) > 0 ? { memoryTotal: Number(memoryTotal) } : {}),
        ...(reportedAgentVersion ? { agentVersion: reportedAgentVersion } : {}),
        ...(reportedRecRev > 0 && reportedRecRev !== dbRecRev ? { agentLastReceivedRevision: reportedRecRev } : {}),
        ...(reportedAppRev > 0 && reportedAppRev !== dbAppRev ? { agentLastAppliedRevision: reportedAppRev } : {}),
        ...(reportedRecHash && reportedRecHash !== String((host as any).agentLastReceivedHash || "") ? { agentLastReceivedHash: reportedRecHash } : {}),
        ...(reportedAppHash && reportedAppHash !== String((host as any).agentLastAppliedHash || "") ? { agentLastAppliedHash: reportedAppHash } : {}),
        ...(addressChanged ? { geoCountryCode: null, geoCountryName: null, geoRegion: null, geoEmoji: null, geoLatitudeMicro: null, geoLongitudeMicro: null, geoUpdatedAt: null } : {}),
      };
      await db.updateHostHeartbeat(logHostId, hostPatch as any);
      if (addressChanged) await handleHostAddressChanged(logHostId, { ...host, ...reportedAddress }, host, "agent-heartbeat-address-changed");
      if (!wasOnline) await resetAgentRuntimeStateForRecovery(logHostId, "agent-reconnected");
      if (hasAgentVersionChanged((host as any).agentVersion, reportedAgentVersion) && reportedAgentVersion) invalidateAgentDesiredStateCache(logHostId);

      if (metricsDue) {
        setBoundedMapValue(hostMetricsLastInsertAt, logHostId, now, HOST_CACHE_MAX);
        await db.insertHostMetric({
          hostId: logHostId, cpuUsage: cpuUsage != null ? Number(cpuUsage) : null, memoryUsage: memoryUsage != null ? Number(memoryUsage) : null,
          memoryUsed: memoryUsed != null ? Number(memoryUsed) : null, networkIn: networkIn != null ? Math.max(0, Number(networkIn) || 0) : null,
          networkOut: networkOut != null ? Math.max(0, Number(networkOut) || 0) : null, uptime: uptime != null ? Math.max(0, Math.floor(Number(uptime) || 0)) : null,
        } as any).catch((e) => console.warn(`[AgentMetrics] insert failed host=${logHostId}:`, e instanceof Error ? e.message : String(e)));
      }

      const effectiveAgentVersion = reportedAgentVersion || String((host as any).agentVersion || "");
      let clearedUpgradeRequest = false;
      let pendingUpgradeTarget = "";
      if ((host as any).agentUpgradeRequested) {
        const defTarget = isReleaseSemver(AGENT_VERSION) ? AGENT_VERSION : "";
        const target = String((host as any).agentUpgradeTargetVersion || defTarget);
        const reqAtMs = parseUpgradeRequestedAtMs((host as any).agentUpgradeRequestedAt);
        if (!target || (effectiveAgentVersion && isAgentUpgradeTargetSatisfied(effectiveAgentVersion, target, defTarget || undefined))) {
          await db.clearHostAgentUpgradeRequest(logHostId);
          clearedUpgradeRequest = true;
        } else if (isAgentUpgradeRequestExpired(reqAtMs, now)) {
          await db.clearHostAgentUpgradeRequest(logHostId);
          clearedUpgradeRequest = true;
          appendPanelLog("warn", `[AgentUpgrade] expired stale upgrade request host=${logHostId} target=${target} current=${effectiveAgentVersion || "-"} requestedAt=${new Date(reqAtMs).toISOString()}`);
        } else if (!reqAtMs || reqAtMs <= now) {
          pendingUpgradeTarget = target;
        }
      }
      const planEpoch = getHostTopologyEpoch(logHostId);
      const [hostRulesRaw, hostTunnels, allSettings, pendingTests, fgProbeTopology] = await Promise.all([
        db.getForwardRulesForAgent(logHostId), db.getTunnelsByHost(logHostId), db.getAllSettings(),
        db.getPendingForwardTestsByHost(logHostId),
        db.getForwardGroupProbeTopologyForHost(logHostId).catch(() => ({ chainGroups: [], chinaHealthProbes: [], entryHealthProbes: [] })),
      ]);
      let agentUpgrade: { targetVersion: string; releaseVersion: string | null; githubAccelerator?: string } | null = null;
      if (pendingUpgradeTarget) {
        const accel = effectiveGithubAcceleratorFromRecord(allSettings);
        agentUpgrade = { targetVersion: pendingUpgradeTarget, releaseVersion: (host as any).agentUpgradeReleaseVersion || null, ...(accel.enabled ? { githubAccelerator: accel.url } : {}) };
      }
      const protoSettings = normalizeForwardProtocolSettings(allSettings);
      const tunnelById = new Map<number, any>((hostTunnels as any[]).map((t) => [Number(t.id), t]));
      const hostTunnelIds = (hostTunnels as any[]).map((t) => Number(t.id)).filter((id) => id > 0);
      const entryGroupIds = Array.from(new Set((hostTunnels as any[]).map((t) => Number(t.entryGroupId || 0)).filter((id) => id > 0)));
      const [extraExitRows, hopRows, entryGroupRows] = await Promise.all([
        hostTunnelIds.length > 0 ? db.getTunnelExitNodesByTunnelIds(hostTunnelIds) : Promise.resolve([] as any[]),
        hostTunnelIds.length > 0 ? db.getTunnelHopsByTunnelIds(hostTunnelIds) : Promise.resolve([] as any[]),
        entryGroupIds.length > 0 ? db.getForwardGroups(undefined, { includeRuntime: false, ids: entryGroupIds }) as Promise<any[]> : Promise.resolve([] as any[]),
      ]);

      const entryGroupById = new Map<number, any>((entryGroupRows as any[]).map((g) => [Number(g.id), g]));
      const rawExtraExitsByTid = groupByKey(extraExitRows as any[], (n) => n.tunnelId);
      const extraExitsByTid = groupByKey(extraExitRows as any[], (n) => n.tunnelId, (n) => runtimeBool(n?.isEnabled, true));
      const hopsByTid = groupByKey(hopRows as any[], (h) => h.tunnelId);
      const entryIdsByTid = new Map<number, number[]>();
      const exitsByTid = new Map<number, Array<{ hostId: number; listenPort: number; connectHost: string | null; primary: boolean; exitNodeId: number }>>();
      const peerIds = new Set<number>();

      for (const tunnel of hostTunnels as any[]) {
        const tid = Number(tunnel.id), primEntry = Number(tunnel.entryHostId || 0), eg = entryGroupById.get(Number(tunnel.entryGroupId || 0));
        const gIds = eg && runtimeBool(eg.isEnabled) && String(eg.groupMode || "") === "entry" && Array.isArray(eg.members)
          ? eg.members.filter((m: any) => m?.memberType === "host" && runtimeBool(m?.isEnabled, true) && Number(m?.hostId || 0) > 0).map((m: any) => Number(m.hostId)) : [];
        const eIds = Array.from(new Set([...gIds, ...(primEntry > 0 ? [primEntry] : [])]));
        entryIdsByTid.set(tid, eIds); eIds.forEach((id) => peerIds.add(id));
        const exits: Array<{ hostId: number; listenPort: number; connectHost: string | null; primary: boolean; exitNodeId: number }> = [];
        if (Number(tunnel.exitHostId || 0) > 0) { exits.push({ hostId: Number(tunnel.exitHostId), listenPort: Number(tunnel.listenPort || 0), connectHost: tunnel.connectHost ?? null, primary: true, exitNodeId: 0 }); peerIds.add(Number(tunnel.exitHostId)); }
        for (const n of extraExitsByTid.get(tid) || []) {
          const hid = Number(n.hostId || 0);
          if (hid > 0) { exits.push({ hostId: hid, listenPort: Number(n.listenPort || 0), connectHost: n.connectHost ?? null, primary: false, exitNodeId: Number(n.id || 0) }); peerIds.add(hid); }
        }
        exitsByTid.set(tid, exits);
      }

      const updatedHost = {
        ...host,
        ...hostPatch,
        ...(clearedUpgradeRequest ? { agentUpgradeRequested: false, agentUpgradeTargetVersion: null, agentUpgradeReleaseVersion: null } : {}),
        isOnline: true,
        lastHeartbeat: new Date(now),
      };
      const hostById = new Map<number, any>((peerIds.size > 0 ? await db.getHostsByIds(Array.from(peerIds)) as any[] : []).map((h) => [Number(h.id), h]));
      hostById.set(logHostId, updatedHost);

      const groupsById = new Map<number, any>();
      const loadGroups = async (ids: number[]) => {
        const miss = ids.filter((id) => id > 0 && !groupsById.has(id));
        if (!miss.length) return;
        for (const g of await Promise.all(miss.map((id) => db.getForwardGroupById(id).catch(() => null)))) if (g) groupsById.set(Number((g as any).id), g);
      };
      await loadGroups(Array.from(new Set((hostRulesRaw as any[]).map((r) => Number(r.forwardGroupId || 0)).filter((id) => id > 0))));

      const gatedRules = await gateForwardRulesForRuntime(hostRulesRaw as any[]);
      const realmRuleIds = gatedRules.filter((r: any) => Number(r.tunnelId || 0) > 0 && isRealmTunnelMode(tunnelById.get(Number(r.tunnelId))?.mode)).map((r: any) => Number(r.id));
      const ruleExitMapByRid = groupByKey(realmRuleIds.length > 0 ? await db.getForwardRuleTunnelExitsByRuleIds(realmRuleIds) as any[] : [], (m) => m.ruleId);

      const ownerIds = Array.from(new Set(gatedRules.map((r) => Number(r.userId || 0)).filter((id) => id > 0)));
      const ownerById = new Map<number, any>();
      await Promise.all(ownerIds.map(async (uid) => { const u = await db.getUserById(uid).catch(() => null); if (u) ownerById.set(uid, u); }));

      const rawActions: any[] = [], gostServices: any[] = [], gostChains: any[] = [], gostLimiters: any[] = [], tunnelGostServices: any[] = [];
      const runningRules: any[] = [], ruleLatencyProbes: any[] = [], tunnelProbes: any[] = [], guardRules: any[] = [], activeRulesForLimits: any[] = [];
      const dnsWatches = new Map<string, { host: string; scope: string; refId?: number }>();
      const hostIface = normalizeNetworkInterface((host as any).networkInterface || "");
      const [blockHttp, blockSocks, blockTls] = [runtimeBool((host as any).blockHttp), runtimeBool((host as any).blockSocks), runtimeBool((host as any).blockTls)];
      const localTrafficExcluded = hostTrafficExcluded(hostById.get(logHostId));
      const emittedProbeRids = new Set<number>();
      const reservedPorts = new Set<number>(getHostExternallyOccupiedPorts(logHostId, "both"));
      for (const r of gatedRules as any[]) { const sp = Number(r?.sourcePort || 0); if (sp > 0) reservedPorts.add(sp); }
      for (const t of hostTunnels as any[]) if (!isReverseTunnel(t)) for (const ep of exitsByTid.get(Number(t.id)) || []) if (ep.hostId === logHostId && ep.listenPort > 0) reservedPorts.add(ep.listenPort);

      const addLimiter = (ruleId: number, l: { inMbps: number; outMbps: number }) => {
        if (l.inMbps <= 0 && l.outMbps <= 0) return undefined;
        const name = `limiter-rule-${ruleId}`;
        const inBps = l.inMbps > 0 ? mbpsToBps(l.inMbps) : 0;
        const outBps = l.outMbps > 0 ? mbpsToBps(l.outMbps) : 0;
        const burst = Math.max(65_536, inBps, outBps);
        gostLimiters.push({ name, limits: [`$ ${inBps}B ${outBps}B ${burst}B`] });
        return name;
      };
      const emitTunnelProbe = (rule: any, tunnel: any, group: any, allowedExits: number[], targetIp?: string) => {
        const rid = Number(rule.id || 0);
        if (rid <= 0 || emittedProbeRids.has(rid)) return;
        const probe = buildTunnelRuleLatencyProbe({ hostId: logHostId, rule, tunnel, ...(targetIp !== undefined ? { targetIp } : {}), allowedExitHostIds: allowedExits, forwardGroupHealth: fgHealthSpec(rule, group) });
        if (probe) { emittedProbeRids.add(rid); ruleLatencyProbes.push(probe); }
      };

      const orderedGatedRules = [...(gatedRules as any[])].sort((a, b) => Number(a?.id || 0) - Number(b?.id || 0));
      for (const rule of orderedGatedRules) {
        if (rule.isForwardGroupTemplate) continue;
        const ruleId = Number(rule.id), sourcePort = Number(rule.sourcePort || 0), targetPort = Number(rule.targetPort || 0);
        const protocol = normalizeForwardRuleProtocol(rule.protocol, "both"), tunnelId = Number(rule.tunnelId || 0);
        const tunnel = tunnelId > 0 ? tunnelById.get(tunnelId) : null;
        const group = Number(rule.forwardGroupId || 0) > 0 ? groupsById.get(Number(rule.forwardGroupId)) : null;
        const owner = ownerById.get(Number(rule.userId || 0));
        const isPendingDelete = runtimeBool(rule.pendingDelete), isRuleEnabled = runtimeBool(rule.isEnabled) && !isPendingDelete;

        const rawTip = cleanHost(rule.targetIp);
        const ruleDnsRefresh = forceReconcile || (hasDnsChanges && (reportedDnsChanged.has(rawTip.replace(/\.$/, "").toLowerCase()) || (runtimeBool(rule.failoverEnabled) && parseExtraTargets(rule.failoverTargets).some((t) => reportedDnsChanged.has(t.targetIp.replace(/\.$/, "").toLowerCase())))));
        const targetEps = await resolveRuleTargets(ruleId, rule, ruleDnsRefresh, dnsWatches, isRuleEnabled);
        const resTip = targetEps[0]?.resolvedIp || (rawTip ? await resolveTargetIpCached(ruleId, rawTip, ruleDnsRefresh) : "");
        const effTip = resTip || rawTip;
        const targets = targetEps.length > 0 ? targetEps : [{ rawIp: rawTip, resolvedIp: effTip, port: targetPort, addr: hostPort(effTip, targetPort) }];

        if (tunnelId > 0) {
          const isRealm = !!tunnel && isRealmTunnelMode(tunnel.mode), isGost = !!tunnel && isGostMode(tunnel);
          const entryIds = entryIdsByTid.get(tunnelId) || (tunnel ? [Number(tunnel.entryHostId || 0)] : []);
          const rawExits = tunnel ? activeExitsFor(tunnel, exitsByTid.get(tunnelId) || []) : [];
          const exits = rawExits.filter((ep) => !hostTrafficExcluded(hostById.get(ep.hostId)));
          const ready = !!tunnel && !isReverseTunnel(tunnel) && runtimeBool(tunnel.isEnabled) && (isGost || isRealm)
            && isTunnelProtocolEnabled(protoSettings, tunnel) && entryIds.includes(logHostId) && !localTrafficExcluded && exits.length > 0;
          if (!isRuleEnabled || !ready) {
            if (isPendingDelete || runtimeBool(rule.isRunning) || (isRealm && isRuleEnabled && (localTrafficExcluded || exits.length === 0))) {
              const rProto = isRealm && !realmTunnelSupportsUdp(tunnel?.mode) ? "tcp" : protocol;
              const rGuard = isRealm && (blockHttp || runtimeBool(tunnel?.blockHttp) || blockSocks || runtimeBool(tunnel?.blockSocks) || blockTls || runtimeBool(tunnel?.blockTls)) && rProto !== "udp";
              rawActions.push({
                op: "remove", ruleId, tunnelId, forwardType: isRealm ? "realm" : "gost", protocol, sourcePort, targetIp: effTip, targetPort,
                ...(isRealm ? { portForward: buildPortForwardSpec({ ruleId, tool: "realm", protocol: rProto, listenPort: rGuard ? allocateGuardBackendPort(ruleId, new Set(reservedPorts)) : sourcePort, targetHost: effTip || "127.0.0.1", targetPort: targetPort || 1 }) } : {}),
              });
            }
            continue;
          }
          const proxyOpts = resolveRuleProxyProtocolOptions(rule, tunnel), limits = pickRateLimits(rule, tunnel, group, owner);
          const ruleIface = normalizeNetworkInterface(rule.networkInterface || "") || hostIface;
          const rHttp = blockHttp || runtimeBool(tunnel?.blockHttp), rSocks = blockSocks || runtimeBool(tunnel?.blockSocks), rTls = blockTls || runtimeBool(tunnel?.blockTls);

          if (isRealm) {
            const portByExit = new Map<number, number>();
            for (const m of ruleExitMapByRid.get(ruleId) || []) { const hid = Number(m.exitHostId || 0), p = Number(m.tunnelExitPort || 0); if (hid > 0 && p > 0) portByExit.set(hid, p); }
            const dials: Array<{ addr: string; port: number }> = [];
            for (const ep of exits) {
              const a = selectTunnelDialAddress(ep.primary ? tunnel : { ...tunnel, connectHost: ep.connectHost }, hostById.get(ep.hostId));
              const p = ep.primary ? Number(rule.tunnelExitPort || 0) : Number(portByExit.get(ep.hostId) || 0);
              if (!a || p <= 0) continue;
              if (isHostname(a)) dnsWatches.set(`tunnel:${tunnelId}:${a}`, { host: a, scope: "tunnel", refId: tunnelId });
              dials.push({ addr: a, port: p });
            }
            if (!dials.length) continue;
            const tp = planRealmTunnelTransport(tunnel, tunnelSecretSeed(tunnel)), effProto = realmTunnelSupportsUdp(tunnel.mode) ? protocol : "tcp";
            const useGuard = (rHttp || rSocks || rTls) && effProto !== "udp", gPort = useGuard ? allocateGuardBackendPort(ruleId, reservedPorts) : 0;
            const gp = planGuardAndBackendProxyProtocol({ useGuard, hasLocalBackend: useGuard, receive: proxyOpts.proxyProtocolReceive, send: proxyOpts.proxyProtocolSend, version: proxyOpts.proxyProtocolVersion });
            const extraRemotes = dials.slice(1).map((d) => hostPort(d.addr, d.port));
            rawActions.push({
              op: "apply", ruleId, tunnelId, forwardType: "realm", protocol: effProto, sourcePort, targetIp: dials[0].addr, targetPort: dials[0].port, networkInterface: ruleIface || undefined,
              portForward: buildPortForwardSpec({
                ruleId, tool: "realm", protocol: effProto, listenPort: useGuard ? gPort : sourcePort, bindIp: useGuard ? "127.0.0.1" : "", targetHost: dials[0].addr, targetPort: dials[0].port,
                ...(extraRemotes.length ? { extraRemotes, balance: formatRealmBalance(tunnel.loadBalanceStrategy, dials.length) } : {}),
                interfaceName: ruleIface, proxyProtocolReceive: gp.backendReceive, proxyProtocolSend: gp.backendSend, proxyProtocolVersion: gp.version, rateLimitMbps: scalarMbps(limits), remoteTransport: tp.entryRemoteTransport,
              }),
              ...(runtimeBool(rule.isRunning) ? {} : { reportStatus: true }),
            });
            activeRulesForLimits.push(rule);
            runningRules.push({ ruleId, tunnelId, sourcePort, targetIp: effTip, targetPort, protocol: effProto, forwardType: useGuard ? "guard" : "realm" });
            if (useGuard) guardRules.push(buildGuardPayload({ ruleId, tunnelId, sourcePort, targetIp: "127.0.0.1", targetPort: gPort, backendPort: gPort, backendForwardType: "realm", protocol: effProto, blockHttp: rHttp, blockSocks: rSocks, blockTls: rTls, proxyProtocolReceive: gp.guardReceive, proxyProtocolSend: gp.guardSend, proxyProtocolVersion: gp.version, limits }));
            emitTunnelProbe(rule, tunnel, group, exits.map((e) => e.hostId), rawTip || resTip);
            continue;
          }

          const mode = gostTunnelTransportType(tunnel.mode), mux = gostMuxKeepaliveMetadata(mode);
          const pPlan = planGostTunnelRuleProtocol({ protocol, tunnelId, ruleId, secretSeed: tunnelSecretSeed(tunnel), mode });
          const exitNodes: any[] = [];
          for (const [idx, ep] of exits.entries()) {
            const a = selectTunnelDialAddress(ep.primary ? tunnel : { ...tunnel, connectHost: ep.connectHost }, hostById.get(ep.hostId)), p = Number(ep.listenPort || 0);
            if (!a || p <= 0) continue;
            if (isHostname(a)) dnsWatches.set(`tunnel:${tunnelId}:${a}`, { host: a, scope: "tunnel", refId: tunnelId });
            exitNodes.push({ name: `exit-${ruleId}-${idx}`, addr: hostPort(a, p), connector: pPlan.chainConnector, dialer: { type: mode, ...(mux ? { metadata: mux } : {}) } });
          }
          if (!exitNodes.length) continue;
          const useGuard = (rHttp || rSocks || rTls) && protocol !== "udp", gPort = useGuard ? allocateGuardBackendPort(ruleId, reservedPorts) : 0;
          const gp = planGuardAndBackendProxyProtocol({ useGuard, hasLocalBackend: useGuard, receive: proxyOpts.proxyProtocolReceive, send: proxyOpts.proxyProtocolSend, version: proxyOpts.proxyProtocolVersion });
          const tp = gostTunnelProxyProtocolPlan({ entryReceive: gp.backendReceive, entrySend: gp.backendSend, exitReceive: proxyOpts.proxyProtocolExitReceive, exitSend: proxyOpts.proxyProtocolExitSend, version: gp.version });
          const limName = addLimiter(ruleId, limits), chainName = `chain-tunnel-${ruleId}`;
          gostChains.push({ name: chainName, hops: [{ name: `hop-tunnel-${ruleId}`, ...(exitNodes.length > 1 ? { selector: gostExitSelector(tunnel.loadBalanceStrategy || "round_robin") } : {}), nodes: exitNodes }] });
          const listenAddr = useGuard ? `127.0.0.1:${gPort}` : `:${sourcePort}`, retries = Math.max(0, exitNodes.length - 1);
          const fastFail = shouldUseFastTunnelFailover(exitNodes.length) || targets.length > 1;
          for (const proto of forwardRuleProtocols(protocol, "both")) {
            const hBase = { ...(proto === "tcp" && tp.entryHandler ? tp.entryHandler : {}), ...(targets.length > 1 ? { maxTries: targets.length } : {}) };
            gostServices.push({
              name: `jf-${ruleId}-${proto}`, addr: listenAddr,
              handler: { type: proto, chain: chainName, ...(retries > 0 ? { retries } : {}), metadata: gostTunnelHandlerMetadata(Object.keys(hBase).length ? hBase : undefined) },
              listener: buildGostRuleListener(proto), forwarder: buildGostForwarder(ruleId, proto, targets, rule.failoverStrategy),
              metadata: { ...(proto === "tcp" && tp.entryListener ? tp.entryListener : {}), ...(fastFail ? { dialTimeout: "10s" } : {}), enableStats: true, "observer.resetTraffic": false },
              ...(limName ? { limiter: limName } : {}),
            });
          }
          rawActions.push({
            op: "apply", ruleId, tunnelId, forwardType: "gost", protocol, sourcePort, targetIp: effTip, targetPort, networkInterface: ruleIface || undefined,
            portForward: buildPortForwardSpec({ ruleId, tool: "gost", protocol, listenPort: useGuard ? gPort : sourcePort, bindIp: useGuard ? "127.0.0.1" : "", targetHost: effTip, targetPort, interfaceName: ruleIface, proxyProtocolReceive: gp.backendReceive, proxyProtocolSend: gp.backendSend, proxyProtocolVersion: gp.version, rateLimitMbps: scalarMbps(limits) }),
            ...(runtimeBool(rule.isRunning) ? {} : { reportStatus: true }),
          });
          activeRulesForLimits.push(rule);
          runningRules.push({ ruleId, tunnelId, sourcePort, targetIp: effTip, targetPort, protocol, forwardType: useGuard ? "guard" : "gost" });
          if (useGuard) guardRules.push(buildGuardPayload({ ruleId, tunnelId, sourcePort, targetIp: "127.0.0.1", targetPort: gPort, backendPort: gPort, backendForwardType: "gost", protocol, blockHttp: rHttp, blockSocks: rSocks, blockTls: rTls, proxyProtocolReceive: gp.guardReceive, proxyProtocolSend: gp.guardSend, proxyProtocolVersion: gp.version, limits }));
          emitTunnelProbe(rule, tunnel, group, exits.map((e) => e.hostId), rawTip || resTip);
          continue;
        }

        const fType: ForwardType = (FORWARD_TYPES as readonly string[]).includes(String(rule.forwardType || "")) ? (rule.forwardType as ForwardType) : "gost";
        const allowed = isForwardProtocolEnabled(protoSettings, fType), ruleIface = normalizeNetworkInterface(rule.networkInterface || "") || hostIface;
        const limits = pickRateLimits(rule, null, group, owner), proxyOpts = resolveRuleProxyProtocolOptions(rule, null);
        const extraRemotes = fType === "realm" && targets.length > 1 ? targets.slice(1).map((t) => t.addr) : [];
        const useGuard = (blockHttp || blockSocks || blockTls) && protocol !== "udp", isProc = fType === "gost" || fType === "realm" || fType === "socat";
        const isPortForwardGroup = String(group?.groupMode || "") === "port";
        const willApply = isRuleEnabled && allowed && !(Number(rule.forwardGroupId || 0) > 0 && !isPortForwardGroup && !rule.isForwardGroupTemplate && localTrafficExcluded);
        const gPort = useGuard && isProc && (willApply || isPendingDelete || runtimeBool(rule.isRunning)) ? allocateGuardBackendPort(ruleId, willApply ? reservedPorts : new Set(reservedPorts)) : 0;
        const gp = planGuardAndBackendProxyProtocol({ useGuard, hasLocalBackend: (fType === "gost" || fType === "realm") && gPort > 0, receive: proxyOpts.proxyProtocolReceive, send: proxyOpts.proxyProtocolSend, version: proxyOpts.proxyProtocolVersion });
        const spec = buildPortForwardSpec({
          ruleId, tool: fType, protocol, listenPort: gPort > 0 ? gPort : sourcePort, targetHost: effTip, targetPort,
          ...(extraRemotes.length ? { extraRemotes, balance: formatRealmBalance(rule.failoverStrategy || "fallback", targets.length) } : {}),
          bindIp: gPort > 0 ? "127.0.0.1" : "", interfaceName: ruleIface, proxyProtocolReceive: gp.backendReceive, proxyProtocolSend: gp.backendSend, proxyProtocolVersion: gp.version,
          rateLimitMbps: scalarMbps(limits), tcpFastOpen: runtimeBool(rule.tcpFastOpen), zeroCopy: runtimeBool(rule.zeroCopy),
        });
        if (!willApply) {
          if (isPendingDelete || runtimeBool(rule.isRunning)) rawActions.push({ op: "remove", ruleId, forwardType: fType, protocol, sourcePort, targetIp: effTip, targetPort, networkInterface: ruleIface || undefined, portForward: spec });
          continue;
        }
        if (fType === "gost") {
          const limName = addLimiter(ruleId, limits), addr = gPort > 0 ? `127.0.0.1:${gPort}` : `:${sourcePort}`;
          for (const proto of forwardRuleProtocols(protocol, "both")) {
            const hMeta: Record<string, unknown> = { ...(proto === "tcp" && gp.backendSend ? gostProxyProtocolMetadata(gp.version) : {}), ...(targets.length > 1 ? { maxTries: targets.length } : {}) };
            gostServices.push({
              name: `jf-${ruleId}-${proto}`, addr, handler: { type: proto, ...(Object.keys(hMeta).length ? { metadata: hMeta } : {}) },
              listener: buildGostRuleListener(proto), forwarder: buildGostForwarder(ruleId, proto, targets, rule.failoverStrategy),
              metadata: { ...(proto === "tcp" && gp.backendReceive ? gostProxyProtocolMetadata(gp.version) : {}), ...(targets.length > 1 ? { dialTimeout: "8s" } : {}), enableStats: true, "observer.resetTraffic": false },
              ...(limName ? { limiter: limName } : {}),
            });
          }
        }
        const fgHealth = fgHealthSpec(rule, group), guardOwns = useGuard && !isProc;
        rawActions.push({ op: "apply", ruleId, forwardType: guardOwns ? "guard" : fType, protocol, sourcePort, targetIp: effTip, targetPort, networkInterface: ruleIface || undefined, portForward: guardOwns ? undefined : spec, ...(runtimeBool(rule.isRunning) ? {} : { reportStatus: true }) });
        activeRulesForLimits.push(rule);
        runningRules.push({ ruleId, sourcePort, targetIp: effTip, targetPort, protocol, forwardType: useGuard ? "guard" : fType, ...(fgHealth ? { forwardGroupHealth: fgHealth } : {}) });
        ruleLatencyProbes.push({ ruleId, targetIp: effTip, targetPort, method: normalizeRuleLatencyProbeMethod(rule.latencyProbeMethod || ruleLatencyProbeMethodForRule(rule)), ...(fgHealth ? { forwardGroupHealth: fgHealth } : {}) });
        if (useGuard) guardRules.push(buildGuardPayload({ ruleId, tunnelId: 0, sourcePort, targetIp: gPort > 0 ? "127.0.0.1" : effTip, targetPort: gPort > 0 ? gPort : targetPort, backendPort: gPort, backendForwardType: gPort > 0 ? fType : "", protocol, blockHttp, blockSocks, blockTls, proxyProtocolReceive: gp.guardReceive, proxyProtocolSend: gp.guardSend, proxyProtocolVersion: gp.version, limits }));
      }

      const realmExitEps: RealmTunnelExitEndpoint[] = [];
      const emitTunnelLatProbes = (tunnel: any, exits: Array<{ hostId: number; listenPort: number; connectHost: string | null; primary: boolean; origIdx: number }>, topoKey: string, isMultiExit: boolean) => {
        for (const ep of (isMultiExit ? exits : exits.slice(0, 1))) {
          const eh = hostById.get(ep.hostId), addr = selectTunnelDialAddress(ep.primary ? tunnel : { ...tunnel, connectHost: ep.connectHost }, eh);
          if (!addr || ep.listenPort <= 0) continue;
          const m = normalizeLinkProbeMethod(tunnel.probeMethod || "ping_tcp");
          tunnelProbes.push({
            tunnelId: Number(tunnel.id), targetIp: addr, targetPort: ep.listenPort, protocol: m, method: m,
            ...(isMultiExit ? { seriesKey: ep.primary ? "primary" : `exit-${ep.origIdx + 1}`, seriesLabel: String(eh?.name || (ep.primary ? "主出口" : `出口 ${ep.origIdx + 1}`)) } : {}),
            topologyKey: topoKey,
          });
        }
      };
      const electProbeExit = (_tunnel: any, exits: Array<{ hostId: number; primary: boolean }>) => {
        const avail = (hid: number) => { const h = hostById.get(hid); return !!h && !hostTrafficExcluded(h) && runtimeBool(h.isOnline) && db.isFreshHostHeartbeat(h.lastHeartbeat); };
        const prim = exits.find((e) => e.primary);
        if (prim && avail(prim.hostId)) return prim.hostId;
        const next = exits.find((e) => avail(e.hostId));
        if (next) return next.hostId;
        return exits[0]?.hostId ?? 0;
      };
      const emitExitRuleProbes = async (tunnel: any, exits: Array<{ hostId: number; primary: boolean }>, gatedExitRules: any[]) => {
        if (!exits.length || electProbeExit(tunnel, exits) !== logHostId) return;
        await loadGroups(Array.from(new Set(gatedExitRules.map((r) => Number(r?.forwardGroupId || 0)))));
        const allowed = exits.map((e) => e.hostId);
        for (const r of gatedExitRules) {
          if (r.isForwardGroupTemplate || !runtimeBool(r.isEnabled) || runtimeBool(r.pendingDelete)) continue;
          emitTunnelProbe(r, tunnel, Number(r.forwardGroupId || 0) > 0 ? groupsById.get(Number(r.forwardGroupId)) : null, allowed);
        }
      };

      for (const tunnel of hostTunnels as any[]) {
        if (isReverseTunnel(tunnel) || !runtimeBool(tunnel.isEnabled) || !isTunnelProtocolEnabled(protoSettings, tunnel)) continue;
        const tid = Number(tunnel.id), eIds = entryIdsByTid.get(tid) || [Number(tunnel.entryHostId || 0)];
        const rawExits = activeExitsFor(tunnel, exitsByTid.get(tid) || []).map((ep, origIdx) => ({ ...ep, origIdx }));
        const exits = rawExits.filter((e) => !hostTrafficExcluded(hostById.get(e.hostId)));
        const localExits = localTrafficExcluded ? [] : exits.filter((e) => e.hostId === logHostId);
        const isEntry = eIds.includes(logHostId) && !localTrafficExcluded;
        const isMultiExit = runtimeBool(tunnel.loadBalanceEnabled) && exitGroupUsesMultipleExits(tunnel.loadBalanceStrategy) && rawExits.length > 1;
        const topoKey = tunnelProbeTopologyKey(tunnel, hopsByTid.get(tid) || [], rawExtraExitsByTid.get(tid) || []);
        if (isGostMode(tunnel)) {
          const mode = gostTunnelTransportType(tunnel.mode), mux = gostMuxKeepaliveMetadata(mode);
          for (const ep of localExits) if (ep.listenPort > 0) tunnelGostServices.push({ name: `jf-tunnel-exit-${tid}-${ep.listenPort}`, addr: `:${ep.listenPort}`, handler: planGostTunnelExitRelay({ tunnelId: tid, secretSeed: tunnelSecretSeed(tunnel), mode }), listener: { type: mode, ...(mux ? { metadata: mux } : {}) }, metadata: { dialTimeout: "6s" } });
          if (localExits.length > 0 && electProbeExit(tunnel, exits) === logHostId) await emitExitRuleProbes(tunnel, exits, await gateForwardRulesForRuntime(await db.getForwardRulesByTunnel(tid) as any[]));
          if (isEntry && exits.length > 0) emitTunnelLatProbes(tunnel, exits, topoKey, isMultiExit);
          continue;
        }
        if (isRealmTunnelMode(tunnel.mode)) {
          const tp = planRealmTunnelTransport(tunnel, tunnelSecretSeed(tunnel));
          if (localExits.length > 0) {
            for (const ep of localExits) if (ep.listenPort > 0) realmExitEps.push({ listenPort: ep.listenPort, remoteAddr: "127.0.0.1:9", listenTransport: tp.exitListenTransport, useUdp: tp.supportsUdp });
            const gatedExitRules = await gateForwardRulesForRuntime(await db.getForwardRulesByTunnel(tid) as any[]);
            await emitExitRuleProbes(tunnel, exits, gatedExitRules);
            const rIds = gatedExitRules.map((r: any) => Number(r.id)).filter((id: number) => id > 0);
            const exitMap = new Map<string, number>((rIds.length ? await db.getForwardRuleTunnelExitsByRuleIds(rIds) as any[] : []).map((m) => [`${Number(m.ruleId)}:${Number(m.exitHostId)}`, Number(m.tunnelExitPort || 0)]));
            for (const er of gatedExitRules as any[]) {
              if (er.isForwardGroupTemplate || !runtimeBool(er.isEnabled) || runtimeBool(er.pendingDelete)) continue;
              const erRawTip = cleanHost(er.targetIp);
              const erDnsRefresh = forceReconcile || (hasDnsChanges && (reportedDnsChanged.has(erRawTip.replace(/\.$/, "").toLowerCase()) || (runtimeBool(er.failoverEnabled) && parseExtraTargets(er.failoverTargets).some((t) => reportedDnsChanged.has(t.targetIp.replace(/\.$/, "").toLowerCase())))));
              const tgs = await resolveRuleTargets(Number(er.id), er, erDnsRefresh, dnsWatches, true);
              if (!tgs.length) continue;
              const extras = tgs.slice(1).map((t) => t.addr);
              const erProxy = resolveRuleProxyProtocolOptions(er, tunnel);
              const erProxySend = Boolean(erProxy.proxyProtocolSend);
              for (const ep of localExits) {
                const port = ep.primary ? Number(er.tunnelExitPort || 0) : Number(exitMap.get(`${Number(er.id)}:${logHostId}`) || 0);
                if (port <= 0 || port === ep.listenPort) continue;
                realmExitEps.push({
                  listenPort: port, remoteAddr: tgs[0].addr,
                  ...(extras.length ? { extraRemotes: extras, balance: formatRealmBalance(er.failoverStrategy || "fallback", tgs.length) } : {}),
                  listenTransport: tp.exitListenTransport,
                  useUdp: tp.supportsUdp && normalizeForwardRuleProtocol(er.protocol, "tcp") !== "tcp",
                  ...(erProxySend ? { acceptProxy: true, sendProxy: true, sendProxyVersion: erProxy.proxyProtocolVersion === 2 ? 2 : 1 } : {}),
                });
              }
            }
          }
          if (isEntry && exits.length > 0) emitTunnelLatProbes(tunnel, exits, topoKey, isMultiExit);
        }
      }

      const byName = (a: { name?: string }, b: { name?: string }) => String(a?.name || "").localeCompare(String(b?.name || ""));
      gostServices.sort(byName); gostChains.sort(byName); gostLimiters.sort(byName); tunnelGostServices.sort(byName);
      const gostSync = {
        op: "apply", statusType: "runtime", ruleId: 0, forwardType: "gost-runtime-sync", reportStatus: true, forceRuntimeSync: false,
        managedConfigs: [
          managedCfg(RUNTIME_CONFIG_PATH, JSON.stringify({ services: gostServices, chains: gostChains, limiters: gostLimiters, api: gostRuntimeApiConfig(GOST_SVC) }, null, 2), "json", GOST_SVC),
          managedCfg(TUNNEL_RUNTIME_CONFIG_PATH, JSON.stringify({ services: tunnelGostServices, api: gostRuntimeApiConfig(TUNNEL_GOST_SVC) }, null, 2), "json", TUNNEL_GOST_SVC),
        ],
      };
      const realmSync = { op: "apply", statusType: "runtime", ruleId: 0, forwardType: "realm-tunnel-sync", reportStatus: true, forceRuntimeSync: false, managedConfigs: [managedCfg(REALM_TUNNEL_EXIT_CONFIG_PATH, renderRealmTunnelExitToml(realmExitEps), "toml", REALM_EXIT_SVC)] };
      if (realmExitEps.length === 0 && tunnelGostServices.length > 0) rawActions.push(realmSync, gostSync); else rawActions.push(gostSync, realmSync);

      const limAct = runtimeBool(req.body?.portAccessLimitsSupported) && !runtimeBool(req.body?.ipAccessLimitsSupported)
        ? portAccessLimitAction(portAccessLimitSpecs(activeRulesForLimits, (uid) => ({ maxIPs: Number(ownerById.get(uid)?.maxIPs || 0), maxConnections: Number(ownerById.get(uid)?.maxConnections || 0) })), true)
        : ipAccessLimitAction(ipAccessLimitSpecs(activeRulesForLimits, (uid) => ({ maxIPs: Number(ownerById.get(uid)?.maxIPs || 0) })), true);
      if (limAct) rawActions.push(limAct);
      const connAct = connectionLimitAction(connectionLimitSpecs(activeRulesForLimits, (uid) => ({ maxConnections: Number(ownerById.get(uid)?.maxConnections || 0) })), true);
      if (connAct) rawActions.push(connAct);

      const issuedAt = Date.now(), sanitized = rawActions.map(sanitizeStructuredAgentAction), desiredStateHash = stableDesiredStateHash(sanitized);
      const configRevision = nextHostConfigRevision(logHostId, desiredStateHash, { floorRevision: revisionFloor, reportedReceivedRevision: reportedRecRev, reportedReceivedHash: reportedRecHash, reportedAppliedHash: reportedAppHash });
      const orderedActions = sanitized.map((a) => ({ ...a, issuedAt, configRevision, configHash: desiredStateHash }));

      const selfTests = await claimPendingSelfTestsForAgent({ pendingTests: pendingTests as any[], markRunning: (id) => db.markForwardTestRunning(id), resolveRule: async (id) => gatedRules.find((r: any) => Number(r.id) === id) || await db.getForwardRuleById(id) });
      const lookingGlassTests = takeLookingGlassAgentTasks(logHostId), iperf3Tasks = takeIperf3AgentTasks(logHostId), linkSpeedTasks = takeLinkSpeedTasks(logHostId);
      const tcpingRequested = hasHostTcpingRequest(logHostId); if (tcpingRequested) clearHostTcpingRequest(logHostId);
      const hasInteractive = !!(lookingGlassTests.length || iperf3Tasks.length || linkSpeedTasks.length || selfTests.length || tcpingRequested || hasQueuedLookingGlassAgentTasks(logHostId) || hasQueuedIperf3AgentTasks(logHostId) || hasQueuedLinkSpeedTasks(logHostId));

      const prevSig = desiredStateSendCache.get(logHostId)?.signature;
      const sendDesired = shouldSendDesiredState(logHostId, desiredStateHash, forceReconcile, issuedAt);
      if (sendDesired && prevSig !== desiredStateHash) for (const a of orderedActions) agentStatusOrderGuard.expect(agentStatusOrderingKey(logHostId, a), a.issuedAt, issuedAt);
      const desiredState = sendDesired ? { version: 1, issuedAt, configRevision, configHash: desiredStateHash, actions: orderedActions } : undefined;

      const forwardGroupProbes: any[] = [];
      for (const chain of (fgProbeTopology as any)?.chainGroups || []) {
        const tk = forwardGroupProbeTopologyKey(Number(chain.groupId), chain.probes || []);
        for (const p of chain.probes || []) {
          if (Number(p.fromHostId) !== logHostId) continue;
          const m = normalizeLinkProbeMethod(p.method || "tcp");
          forwardGroupProbes.push({ groupId: Number(chain.groupId), memberId: 0, probeType: "chain", targetIp: String(p.targetIp || ""), targetPort: Number(p.targetPort || 0), method: m, hopIndex: Number(p.hopIndex || 0), hopCount: Math.max(1, Number(p.hopCount || 1)), probeKey: `group-chain:${Number(chain.groupId)}:${Number(p.hopIndex || 0)}:${String(p.targetIp || "")}:${Number(p.targetPort || 0)}:${m}`, topologyKey: tk });
        }
      }
      for (const p of (fgProbeTopology as any)?.chinaHealthProbes || []) {
        forwardGroupProbes.push({ groupId: Number(p.groupId), memberId: Number(p.memberId || 0), probeType: "china", targetIp: String(p.targetIp || ""), targetPort: Number(p.targetPort || 0), method: "tcp", hopIndex: 0, hopCount: 1, failoverSeconds: Number(p.failoverSeconds || 60), recoverSeconds: Number(p.recoverSeconds || 120), probeKey: `group-china:${Number(p.groupId)}:${Number(p.memberId || 0)}:${String(p.targetIp || "")}:${Number(p.targetPort || 0)}` });
      }
      for (const p of (fgProbeTopology as any)?.entryHealthProbes || []) {
        forwardGroupProbes.push({ groupId: Number(p.groupId), memberId: Number(p.memberId || 0), probeType: "entry", targetIp: "", targetPort: 0, method: "self", hopIndex: 0, hopCount: 1, failoverSeconds: Number(p.failoverSeconds || 60), recoverSeconds: Number(p.recoverSeconds || 120), probeKey: `group-entry:${Number(p.groupId)}:${Number(p.memberId || 0)}` });
      }

      const stateSections = buildStateSections({ runningRules, ruleLatencyProbes, tunnelProbes, forwardGroupProbes, guardRules, dnsWatch: Array.from(dnsWatches.values()) }, req.body?.stateSignatures);
      const panelUrlUpdate = evaluateAgentHeartbeatPanelUrl({ host, reportedPanelUrl: req.body?.panelUrl, configuredPanelUrl: allSettings.panelPublicUrl || "" });
      const idleNextInterval = selectAgentHeartbeatInterval({ requestLocalState: false, hasInteractiveTasks: false, metricsWatching });
      const nextInterval = selectAgentHeartbeatInterval({ requestLocalState: false, hasInteractiveTasks: hasInteractive, metricsWatching });

      // Cache compiled steady-state plan for O(1) subsequent heartbeats if topology didn't change mid-plan.
      if (!agentUpgrade && !panelUrlUpdate && !hasInteractive && planEpoch === getHostTopologyEpoch(logHostId)) {
        const steadyAck = buildSteadyHeartbeatAck({ stateSignatures: stateSections.signatures, idleNextInterval }, metricsWatching, strictHostTraffic);
        agentStableHeartbeatPlanCache.remember(logHostId, {
          plannedAt: issuedAt, topologyEpoch: planEpoch, taskQueueFlags: metricsWatching ? 1 : 0,
          configRevision, desiredStateHash, localStateSignature: "", stateSignatures: stateSections.signatures,
          agentVersion: effectiveAgentVersion, agentBootId, agentProcessStartedAt: 0,
          defaultNetworkInterface: hostIface, reportedPanelUrl, idleNextInterval,
          steadyAckPayload: steadyAck.payload, steadyAckJson: steadyAck.json,
        });
        if (cacheKey) setBoundedMapValue(steadyHostAuthCache, cacheKey, { host: updatedHost, epoch: planEpoch, persistedAt: now }, HOST_CACHE_MAX);
      }

      res.json({
        success: true, actions: [], desiredState, selfTests, ...stateSections.payload, stateSignatures: stateSections.signatures,
        lookingGlassTests, iperf3Tasks, linkSpeedTasks, agentUpgrade, forceTcping: tcpingRequested,
        nextInterval, requestLocalState: false, compactReports: true, presenceSupported: true,
        metricsOnly: metricsWatching && !hasInteractive && !desiredState,
        ...(metricsWatching ? { trafficReportInterval: 10 } : {}),
        ...(strictHostTraffic ? { strictHostTraffic: true } : {}),
        ...(panelUrlUpdate ? { panelUrlUpdate } : {}),
      });
    } catch (err) {
      if (respondBusy(err, res)) return;
      console.error(`[Agent Heartbeat] Error host=${logHostId || "-"}:`, err);
      res.status(500).json({ error: "Internal server error" });
    } finally { releaseGate?.(); }
  });
}
