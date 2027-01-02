import crypto from "node:crypto";
import { isIP } from "node:net";
import { resolve4, resolve6 } from "node:dns/promises";
import { Router, type Request, type Response } from "express";
import * as db from "./db";
import { appendPanelLog } from "./_core/panelLogger";
import { parseRuleFailoverTargetsStrict, exitGroupUsesMultipleExits, FORWARD_TYPES, forwardRuleProtocols, isForwardProtocolEnabled, isForwardRuleProtocolTcpEnabled, isForwardRuleProtocolUdpEnabled, isJustForwardTunnelProtocol, isLoadBalanceStrategySupported, isReverseTunnel, isTunnelRuleMultiTargetIpHashUnsupported, JUSTFORWARD_MAX_BACKENDS_PER_RULE, justForwardTunnelTcpMode, normalizeForwardRuleProtocol, normalizeJustForwardTcpMode, type ForwardType, type JustForwardTcpMode } from "@shared/forwardTypes";
import { hostPolicyBool, hostTrafficExcluded } from "../shared/hostMeta";
import { normalizeLinkProbeMethod, normalizeRuleLatencyProbeMethod, ruleLatencyProbeMethodForRule } from "@shared/diagnostics";
import { AGENT_VERSION, isReleaseSemver } from "../shared/versions";
import { ackIperf3AgentTasks, ackLinkSpeedTasks, ackLookingGlassAgentTasks, hasQueuedIperf3AgentTasks, hasQueuedLinkSpeedTasks, hasQueuedLookingGlassAgentTasks, recordLinkSpeedCapability, takeIperf3AgentTasks, takeLinkSpeedTasks, takeLookingGlassAgentTasks } from "./agentDiagTasks";
import { clearHostTcpingRequest, hasHostTcpingRequest, isHostMetricsWatching, resolveAgentUninstallTombstoneByToken } from "./agentEvents";
import { AGENT_PRESENCE_PERSIST_INTERVAL_MS, agentHeartbeatGate, agentStableHeartbeatPlanCache, buildBusyAgentHeartbeatResponse, buildPresenceAgentHeartbeatResponse, bumpTopologyEpoch, getHostTopologyEpoch, selectAgentHeartbeatInterval, selectAgentTrafficReportInterval, shouldPersistAgentPresence, type AgentStableHeartbeatMatch, type AgentStableHeartbeatPlan } from "./agentHeartbeatGate";
import { evaluateAgentHeartbeatPanelUrl } from "./agentPanelUrlRollout";
import { agentHeartbeatBodySchema, agentPresenceBodySchema, claimPendingSelfTestsForAgent, effectiveGithubAcceleratorFromRecord, getAgentHostFromRequest, getAgentPresenceHostFromRequest, getResolvedAgentToken, hasAgentVersionChanged, isHostUpgradeSatisfied, NULL_GEO_PATCH, parseAgentBody, tunnelSecretSeed } from "./agentRoutes";
import { getHostExternallyOccupiedPorts, handleHostAddressChanged, hostNetworkLive, isPresenceCapableHostConfirmedOffline, mergeAgentReportedAddress, normalizeAgentText, normalizeNetworkInterface, observePresenceCapableHostActivity, pruneAuthenticatedAgentActivity, pruneHostOccupiedPorts, recordAgentConnectionStats, recordAuthenticatedAgentActivity, refreshAgentsAffectedByHostAddress, registerDesiredStateInvalidator, registerPresenceCapableHost, runAgentRuntimeRecovery, updateAgentToolInventory, updateHostOccupiedPorts } from "./agentRuntimeState";
import { agentStatusOrderGuard, agentStatusOrderingKey } from "./agentStatusOrdering";
import { isAgentUpgradeRequestExpired, parseUpgradeRequestedAtMs } from "./agentUpgradeRollout";
import { createLogThrottle, mapWithConcurrency, pruneMapEntries, setBoundedMapValue } from "./boundedCache";
import { respondIfDatabaseUnavailable } from "./databaseHealthRoutes";
import { registerDatabaseCloseHook } from "./dbRuntime";
import { defaultTunnelHostAddress, formatRealmBalance, gostExitSelector, gostMuxKeepaliveMetadata, gostProxyProtocolMetadata, gostTunnelHandlerMetadata, gostTunnelProxyProtocolPlan, isIpHashStrategy, isRealmTunnelMode, isTunnelProtocolEnabled, needsInternalRealmExitProxy, parseForwardProtocolSettingsValue, planGostTunnelExitRelay, planGuardAndBackendProxyProtocol, planRealmTunnelTransport, realmTunnelSupportsUdp, renderRealmTunnelExitToml, resolveRuleProxyProtocolOptions, selectResolvedTargetIp, selectTunnelDialAddress, shouldUseFastTunnelFailover, UnsupportedLoadBalanceStrategyError, type RealmTunnelExitEndpoint } from "./forwardProtocols";
import { gateForwardRulesForRuntime } from "./linkAccessView";
import { buildTunnelRuleLatencyProbe, clearTunnelRuntimeStatusForHost, forwardGroupProbeTopologyKey, tunnelProbeTopologyKey } from "./linkLatencyState";
import { groupByNum, optDate, rowBool as runtimeBool } from "./repositories/repositoryUtils";

export type PortForwardTool = "iptables" | "nftables" | "realm" | "socat" | "gost" | "justforward";
export type CountingRuleMode = "none" | "kernel" | "process";
export type PortForwardSpec = { ruleId: number; tool: PortForwardTool; protocol: "tcp" | "udp" | "both"; listenPort: number; targetHost: string; targetPort: number; justforwardTcpMode?: JustForwardTcpMode; justforwardUdpMode?: "tc_l4" | "userspace"; extraRemotes?: string[]; balance?: string; autoFailback?: boolean; bindIp?: string; interfaceName?: string; proxyProtocolReceive?: boolean; proxyProtocolSend?: boolean; proxyProtocolVersion?: 1 | 2; rateLimitMbps?: number; tcpFastOpen?: boolean; zeroCopy?: boolean; listenTransport?: string; remoteTransport?: string };
export const countingRuleModeForForwardType = (t?: string): CountingRuleMode => { const n = String(t || "").trim().toLowerCase(); return n === "nftables" || n === "justforward" ? "none" : n === "iptables" ? "kernel" : "process"; };
const GOST_API_DIR = "/run/justforward-agent/gost-api", gostRuntimeApiConfig = (s: string) => ({ addr: `unix://${GOST_API_DIR}/${s}.sock` });
const cleanTarget = (v: unknown) => { const a = String(v || "").trim().replace(/^\[(.*)\]$/, "$1"); if (a && (a.length > 253 || !/^[A-Za-z0-9_:][A-Za-z0-9_.:-]*$/.test(a))) throw new Error("Invalid forwarding target address"); return a; };
const cleanStr = (v: unknown, max: number, re: RegExp, err: string) => { const s = String(v || "").trim(); if (s && (s.length > max || !re.test(s))) throw new Error(err); return s; };
const cleanTool = (v: unknown): PortForwardTool => { const t = String(v || "").trim().toLowerCase(); if (t === "iptables" || t === "nftables" || t === "realm" || t === "socat" || t === "gost" || t === "justforward") return t; throw new Error(`Unsupported forwarding tool: ${String(v ?? "")}`); };
export function buildPortForwardSpec(i: { ruleId: number; tool: unknown; protocol?: unknown; listenPort: number; targetHost: unknown; targetPort: number; justforwardTcpMode?: unknown; justforwardUdpMode?: unknown; extraRemotes?: string[]; balance?: unknown; autoFailback?: boolean; bindIp?: unknown; interfaceName?: unknown; proxyProtocolReceive?: boolean; proxyProtocolSend?: boolean; proxyProtocolVersion?: number; rateLimitMbps?: number; tcpFastOpen?: boolean; zeroCopy?: boolean; listenTransport?: unknown; remoteTransport?: unknown }): PortForwardSpec {
  const tool = cleanTool(i.tool), cp = (p: number) => Math.max(0, Math.min(65535, Math.floor(Number(p) || 0)));
  const extraRemotes = Array.isArray(i.extraRemotes) ? i.extraRemotes.map((x) => cleanStr(x, 265, /^[A-Za-z0-9_.:[\]-]+$/, "Invalid extra remote endpoint")).filter(Boolean) : [];
  const balance = extraRemotes.length ? cleanStr(i.balance, 256, /^[A-Za-z0-9_:,.\s-]+$/, "Invalid realm balance specification") : "";
  const listenTransport = cleanStr(i.listenTransport, 256, /^[A-Za-z0-9._:/;=-]+$/, "Invalid realm transport specification"), remoteTransport = cleanStr(i.remoteTransport, 256, /^[A-Za-z0-9._:/;=-]+$/, "Invalid realm transport specification");
  const iface = String(i.interfaceName || "").trim(), jfUdpMode = String(i.justforwardUdpMode || "").trim().toLowerCase() === "userspace" ? ("userspace" as const) : undefined;
  return { ruleId: Math.max(0, Math.floor(Number(i.ruleId) || 0)), tool, protocol: normalizeForwardRuleProtocol(i.protocol, "both"), ...(tool === "justforward" ? { justforwardTcpMode: normalizeJustForwardTcpMode(i.justforwardTcpMode), ...(jfUdpMode ? { justforwardUdpMode: jfUdpMode } : {}) } : {}), listenPort: cp(i.listenPort), targetHost: cleanTarget(i.targetHost), targetPort: cp(i.targetPort), ...(extraRemotes.length ? { extraRemotes, ...(i.autoFailback === false ? { autoFailback: false } : {}) } : {}), ...(balance ? { balance } : {}), bindIp: cleanTarget(i.bindIp || ""), interfaceName: iface.length <= 15 && /^[a-zA-Z0-9_.:-]+$/.test(iface) ? iface : "", proxyProtocolReceive: !!i.proxyProtocolReceive, proxyProtocolSend: !!i.proxyProtocolSend, proxyProtocolVersion: Number(i.proxyProtocolVersion) === 2 ? 2 : 1, rateLimitMbps: Math.max(0, Math.round(Number(i.rateLimitMbps) || 0)), tcpFastOpen: !!i.tcpFastOpen, zeroCopy: !!i.zeroCopy, ...(listenTransport ? { listenTransport } : {}), ...(remoteTransport ? { remoteTransport } : {}) };
}
const FORBIDDEN_ACTION_KEYS = ["preCommands", "commands", "postCommands", "removalCommands", "removalToken", "rollbackCommands", "svcName", "svcNameExtra", "unit", "unitExtra", "validateCommand", "pluginId", "fxp", "wireGuard", "requiresMimicEnvironment"] as const;
export function sanitizeStructuredAgentAction<T extends Record<string, any>>(action: T): T {
  const cleaned: Record<string, any> = { ...action };
  for (const k of FORBIDDEN_ACTION_KEYS) delete cleaned[k];
  if (Array.isArray(cleaned.managedConfigs)) cleaned.managedConfigs = cleaned.managedConfigs.filter((c: any) => c && typeof c.path === "string" && (c.path.startsWith("/etc/justforward/runtime/") || c.path.startsWith("/etc/justforward/realm/"))).map(({ validateCommand: _drop, ...safe }: any) => ({ ...safe, mode: 0o600 }));
  return cleaned as T;
}
function collectUserLimits(rules: any[], limitOf: (uid: number) => number, tcpOnly = false) {
  const users = new Map<number, { userId: number; limit: number; tcpPorts: Set<number>; udpPorts: Set<number> }>();
  for (const r of rules) {
    if (tcpOnly && (r.tunnelId || !isForwardRuleProtocolTcpEnabled(r.protocol))) continue;
    const uid = Number(r.userId), port = Number(r.sourcePort), lim = Math.max(0, Math.floor(Number(limitOf(uid)) || 0));
    if (!Number.isSafeInteger(uid) || uid <= 0 || !Number.isInteger(port) || port < 1 || port > 65535 || !lim) continue;
    const e = users.get(uid) || (users.set(uid, { userId: uid, limit: lim, tcpPorts: new Set(), udpPorts: new Set() }), users.get(uid)!);
    if (isForwardRuleProtocolTcpEnabled(r.protocol)) e.tcpPorts.add(port);
    if (!tcpOnly && isForwardRuleProtocolUdpEnabled(r.protocol)) e.udpPorts.add(port);
  }
  return [...users.values()].sort((a, b) => a.userId - b.userId).map((e) => ({ userId: e.userId, limit: e.limit, tcpPorts: [...e.tcpPorts].sort((a, b) => a - b), udpPorts: [...e.udpPorts].sort((a, b) => a - b) })).filter((e) => e.tcpPorts.length || e.udpPorts.length);
}
const mkLimitAction = (forwardType: string, protocol: "tcp" | "both", key: string, specs: any[]) => ({ statusType: "runtime", op: "apply", forwardType, sourcePort: 0, targetIp: "", targetPort: 0, protocol, reportStatus: true, [key]: specs, knownRunning: true, commands: [] });
export const onlyPortAccessLimitChanged = (b: any, a: any) => !!b && !!a && Number(b.maxIPs || 0) !== Number(a.maxIPs || 0) && ["maxConnections", "gostRateLimitIn", "gostRateLimitOut"].every((k) => Number(b[k] || 0) === Number(a[k] || 0));
const GOST_TUNNEL_MODES = new Set(["tls", "wss", "tcp", "mtls", "mwss", "mtcp"]);
const gostTunnelTransportType = (m: unknown): "tls" | "wss" | "tcp" | "mtls" | "mwss" | "mtcp" => { const s = String(m || "").trim().toLowerCase(); if (GOST_TUNNEL_MODES.has(s)) return s as any; throw new Error(`Unsupported GOST tunnel transport mode: ${String(m ?? "")}`); };
const makeJustForwardExitRuleId = (id: number) => 0x0040_0000 | (Math.max(1, Math.floor(id)) & 0x003f_ffff);
const normalizeIpLower = (raw: unknown) => { const s = String(raw || "").trim().replace(/^\[|\]$/g, "").toLowerCase(); return s.startsWith("::ffff:") && isIP(s.slice(7)) === 4 ? s.slice(7) : s; };
function collectHostSelfIps(host: any): Set<string> {
  const out = new Set<string>(), add = (v: unknown) => { const n = normalizeIpLower(v); if (n && isIP(n) !== 0) out.add(n); };
  if (!host) return out;
  for (const k of ["ip", "ipv4", "ipv6", "entryIp", "tunnelEntryIp"]) add(host[k]);
  for (const raw of [host.ipv4Addresses, host.ipv6Addresses]) { const arr = Array.isArray(raw) ? raw : typeof raw === "string" && raw.trim() ? (() => { try { return JSON.parse(raw); } catch { return []; } })() : []; if (Array.isArray(arr)) for (const v of arr) add(v); }
  return out;
}
const isLoopbackOrSelfHostIp = (raw: unknown, selfIps: Set<string>) => { const ip = normalizeIpLower(raw); return !!ip && (ip === "localhost" || ip === "::1" || ip === "0.0.0.0" || ip === "::" || ip.startsWith("127.") || selfIps.has(ip)); };
const RUNTIME_CONFIG_PATH = "/etc/justforward/runtime/gost.json", TUNNEL_RUNTIME_CONFIG_PATH = "/etc/justforward/runtime/tunnel-gost.json", REALM_TUNNEL_EXIT_CONFIG_PATH = "/etc/justforward/realm/tunnel-exit.toml";
const GOST_SVC = "justforward-runtime", TUNNEL_GOST_SVC = "justforward-tunnel-runtime", REALM_EXIT_SVC = "justforward-realm-tunnel-exit";
const BYTES_PER_MBIT = 125_000, HOST_CACHE_MAX = 4096, DNS_CACHE_TTL_MS = 60_000, DESIRED_STATE_RESEND_MS = 30_000;
const GOST_UDP_META = { keepalive: true, ttl: "120s", readBufferSize: "8192", readQueueSize: "1024", backlog: "512" } as const;
const SECTION_NAMES = ["runningRules", "ruleLatencyProbes", "tunnelProbes", "forwardGroupProbes", "guardRules", "dnsWatch"] as const;
type SectionName = (typeof SECTION_NAMES)[number];
const OMITTED_ACTION_KEYS = new Set(["issuedAt", "configRevision", "configHash", "forceRuntimeSync", "reportStatus"]);
const desiredStateSendCache = new Map<number, { signature: string; sentAt: number }>(), configRevisionByHost = new Map<number, number>(), agentDnsCache = new Map<string, { ip: string; resolvedAt: number }>(), hostMetricsLastInsertAt = new Map<number, number>();
const steadyHostAuthCache = new Map<string, { host: any; epoch: number; persistedAt: number }>(), presenceHostAuthCache = new Map<string, { hostId: number; epoch: number; persistedAt: number }>();
const quarantineLogs = createLogThrottle(2000, 300_000);
const fastPathStats = { hits: 0, misses: 0 }, presenceFastPathStats = { hits: 0, misses: 0 };
const PRESENCE_ACK_PAYLOAD_IDLE = buildPresenceAgentHeartbeatResponse({ metricsWatching: false }), PRESENCE_ACK_JSON_IDLE = JSON.stringify(PRESENCE_ACK_PAYLOAD_IDLE);
const PRESENCE_ACK_PAYLOAD_WATCH = buildPresenceAgentHeartbeatResponse({ metricsWatching: true }), PRESENCE_ACK_JSON_WATCH = JSON.stringify(PRESENCE_ACK_PAYLOAD_WATCH);
registerDatabaseCloseHook(() => { desiredStateSendCache.clear(); configRevisionByHost.clear(); agentDnsCache.clear(); hostMetricsLastInsertAt.clear(); steadyHostAuthCache.clear(); presenceHostAuthCache.clear(); quarantineLogs.clear(); fastPathStats.hits = fastPathStats.misses = presenceFastPathStats.hits = presenceFastPathStats.misses = 0; });
export const getHeartbeatFastPathStats = () => ({ ...fastPathStats });
export const resetHeartbeatFastPathStats = () => { fastPathStats.hits = fastPathStats.misses = 0; };
export const getPresenceFastPathStats = () => ({ ...presenceFastPathStats });
export const resetPresenceFastPathStats = () => { presenceFastPathStats.hits = presenceFastPathStats.misses = 0; };
export const getSteadyHostAuthCachePersistedAt = (token: string, installId = "") => steadyHostAuthCache.get(`${token}:${installId}`)?.persistedAt ?? null;
const buildGostRuleListener = (p: "tcp" | "udp") => (p === "udp" ? { type: p, metadata: { ...GOST_UDP_META } } : { type: p });
const clampHbMs = (raw: unknown, now: number) => { const ms = optDate(raw)?.getTime() ?? 0; return ms > 0 ? Math.min(ms, now) : now; };
const sendPreSerializedJson = (res: Response, json: string) => { if (typeof (res as any).sendPreSerializedAgentJson === "function") (res as any).sendPreSerializedAgentJson(json); else res.setHeader("Content-Type", "application/json; charset=utf-8").send(json); };
export function evaluatePresenceFastPath(cacheKey: string, now = Date.now(), metricsWatching?: boolean) {
  const c = cacheKey ? presenceHostAuthCache.get(cacheKey) : undefined;
  if (!c || c.hostId <= 0 || c.epoch !== getHostTopologyEpoch(c.hostId) || now - c.persistedAt >= AGENT_PRESENCE_PERSIST_INTERVAL_MS || now < c.persistedAt) { presenceFastPathStats.misses++; return null; }
  presenceFastPathStats.hits++;
  const w = metricsWatching ?? isHostMetricsWatching(c.hostId);
  return { hostId: c.hostId, json: w ? PRESENCE_ACK_JSON_WATCH : PRESENCE_ACK_JSON_IDLE, payload: w ? PRESENCE_ACK_PAYLOAD_WATCH : PRESENCE_ACK_PAYLOAD_IDLE };
}
const SIMPLE_KEY_RE = /^[A-Za-z0-9_.-]+$/, ORDERED_ARRAY_KEYS = new Set(["backupTargets", "extraRemotes"]);
function canonicalJsonString(v: any, omit?: ReadonlySet<string>, preserveOrder = false): string | undefined {
  if (v === undefined) return undefined; if (v === null) return "null";
  const t = typeof v; if (t === "boolean") return v ? "true" : "false"; if (t === "number") return Number.isFinite(v) ? String(v) : "null"; if (t !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) {
    if (!v.length) return "[]"; if (v.length === 1) { const s = canonicalJsonString(v[0]); return s === undefined ? "[null]" : `[${s}]`; }
    if (preserveOrder) return `[${v.map((x) => canonicalJsonString(x) ?? "null").join(",")}]`;
    const strs = v.map((x) => canonicalJsonString(x) ?? ""); strs.sort();
    for (let i = 0; i < strs.length && strs[i] === ""; i++) strs[i] = "null";
    return `[${strs.join(",")}]`;
  }
  if (typeof v.toJSON === "function") return JSON.stringify(v);
  const keys = Object.keys(v).sort(); let out = "{", first = true;
  for (const key of keys) { if (omit?.has(key)) continue; const s = canonicalJsonString(v[key], undefined, ORDERED_ARRAY_KEYS.has(key)); if (s === undefined) continue; out += `${first ? "" : ","}${SIMPLE_KEY_RE.test(key) ? `"${key}"` : JSON.stringify(key)}:${s}`; first = false; }
  return `${out}}`;
}
const sha256Short = (text: string) => crypto.createHash("sha256").update(text).digest("hex").slice(0, 24);
const hashSortedArray = (items: string[]) => { items.sort(); const h = crypto.createHash("sha256").update("["); for (let i = 0; i < items.length; i++) { if (i > 0) h.update(","); h.update(items[i] === "" ? "null" : items[i]); } return h.update("]").digest("hex").slice(0, 24); };
export const stableStateSignature = (v: any) => (!Array.isArray(v) ? sha256Short(canonicalJsonString(v) ?? "null") : !v.length ? sha256Short("[]") : hashSortedArray(v.map((x) => canonicalJsonString(x) ?? "")));
export const stableDesiredStateHash = (actions: any[]) => (actions?.length ? hashSortedArray(actions.map((a) => canonicalJsonString(a || {}, OMITTED_ACTION_KEYS) ?? "{}")) : sha256Short("[]"));
export function invalidateAgentDesiredStateCache(hostId: number, _options: { preserveLocalRuntimeState?: boolean } = {}) {
  const id = Number(hostId); if (!Number.isInteger(id) || id <= 0) return;
  desiredStateSendCache.delete(id); agentStableHeartbeatPlanCache.invalidate(id); agentHeartbeatGate.clear(id); bumpTopologyEpoch(id);
  for (const [k, e] of steadyHostAuthCache) if (Number(e.host?.id) === id) steadyHostAuthCache.delete(k);
  for (const [k, e] of presenceHostAuthCache) if (e.hostId === id) presenceHostAuthCache.delete(k);
  setBoundedMapValue(configRevisionByHost, id, (configRevisionByHost.get(id) || 0) + 1, HOST_CACHE_MAX);
}
registerDesiredStateInvalidator(invalidateAgentDesiredStateCache);
setInterval(() => {
  const now = Date.now();
  pruneMapEntries(desiredStateSendCache, (e) => now - e.sentAt > 3_600_000); pruneMapEntries(agentDnsCache, (e) => now - e.resolvedAt > 600_000);
  pruneMapEntries(hostMetricsLastInsertAt, (ts) => now - ts > 3_600_000); pruneMapEntries(steadyHostAuthCache, (e) => now - e.persistedAt > 600_000); pruneMapEntries(presenceHostAuthCache, (e) => now - e.persistedAt > 600_000);
  pruneHostOccupiedPorts(now); pruneAuthenticatedAgentActivity(now);
}, 600_000).unref?.();
const normRev = (v: unknown) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0; };
export type HostConfigRevisionContext = { floorRevision?: number; reportedReceivedRevision?: number; reportedReceivedHash?: string; reportedAppliedHash?: string };
export function nextHostConfigRevision(hostId: number, hash: string, ctx: HostConfigRevisionContext = {}): number {
  const cur = configRevisionByHost.get(hostId) || 0, repRec = normRev(ctx.reportedReceivedRevision), floor = Math.max(cur, normRev(ctx.floorRevision), repRec), cached = desiredStateSendCache.get(hostId);
  if (cached && cached.signature === hash && cur > 0 && cur >= floor) return cur;
  const rHash = String(ctx.reportedReceivedHash || "").trim(), aHash = String(ctx.reportedAppliedHash || "").trim();
  if (floor > 0 && repRec >= floor && rHash === hash && (!aHash || aHash === hash)) { setBoundedMapValue(configRevisionByHost, hostId, floor, HOST_CACHE_MAX); return floor; }
  const next = Math.max(floor, 1) + 1; setBoundedMapValue(configRevisionByHost, hostId, next, HOST_CACHE_MAX); return next;
}
function shouldSendDesiredState(hostId: number, hash: string, force: boolean, now: number) {
  const c = desiredStateSendCache.get(hostId);
  if (force || !c || c.signature !== hash || now - c.sentAt >= DESIRED_STATE_RESEND_MS) { setBoundedMapValue(desiredStateSendCache, hostId, { signature: hash, sentAt: now }, HOST_CACHE_MAX); return true; }
  return false;
}
const cleanHost = (v: unknown) => String(v || "").trim().replace(/^\[(.*)\]$/, "$1");
const hostPort = (h: unknown, p: unknown) => { const c = cleanHost(h), port = Math.max(0, Math.floor(Number(p) || 0)); return isIP(c) === 6 ? `[${c}]:${port}` : `${c}:${port}`; };
const isGostMode = (t: any) => !!t && GOST_TUNNEL_MODES.has(String(t.mode || "").trim().toLowerCase()), isHostname = (v: string) => { const c = cleanHost(v); return !!c && isIP(c) === 0; };
async function resolveTargetIpCached(raw: string, force = false): Promise<string> {
  const clean = cleanHost(raw); if (!clean || isIP(clean) !== 0) return clean; const key = clean.toLowerCase(), now = Date.now(), cached = agentDnsCache.get(key);
  if (!force && cached && now - cached.resolvedAt < DNS_CACHE_TTL_MS) return cached.ip;
  try {
    const [v4, v6] = await Promise.all([resolve4(clean).catch(() => [] as string[]), resolve6(clean).catch(() => [] as string[])]);
    const picked = selectResolvedTargetIp(clean, [...v4, ...v6], cached ? { raw: clean, ip: cached.ip } : undefined);
    if (picked) { setBoundedMapValue(agentDnsCache, key, { ip: picked, resolvedAt: now }, HOST_CACHE_MAX); return picked; }
  } catch {}
  return cached?.ip || clean;
}
async function prefetchDnsHostnames(items: Iterable<{ host: string; force: boolean }>) {
  const now = Date.now(), pending = new Map<string, string>();
  for (const it of items) { const clean = cleanHost(it.host); if (!clean || isIP(clean) !== 0) continue; const key = clean.toLowerCase(), c = agentDnsCache.get(key); if ((it.force || !c || now - c.resolvedAt >= DNS_CACHE_TTL_MS) && !pending.has(key)) pending.set(key, clean); }
  if (pending.size) await mapWithConcurrency(Array.from(pending.values()), 16, async (h) => { await resolveTargetIpCached(h, true); });
}
const normMbps = (v: unknown) => { const n = Number(v || 0); return Number.isFinite(n) && n > 0 ? Math.min(100_000, n) : 0; };
const mbpsToBps = (m: number) => Math.max(1024, Math.round(m * BYTES_PER_MBIT));
const scalarMbps = (l: { inMbps: number; outMbps: number }) => Math.round(l.inMbps > 0 && l.outMbps > 0 ? Math.min(l.inMbps, l.outMbps) : Math.max(l.inMbps, l.outMbps));
function buildStateSections(sections: Record<SectionName, any[]>, rawClient: any) {
  const signatures: Record<SectionName, string> = {} as any, payload: Partial<Record<SectionName, any[]>> = {};
  for (const n of SECTION_NAMES) { const sig = stableStateSignature(sections[n]); signatures[n] = sig; const cs = rawClient && typeof rawClient === "object" && typeof rawClient[n] === "string" ? rawClient[n].trim().slice(0, 64) : ""; if (cs !== sig) payload[n] = sections[n]; }
  return { signatures, payload };
}
export async function resetAgentRuntimeStateForRecovery(hostId: number, reason: string, force = false) {
  await runAgentRuntimeRecovery(hostId, { preserveReportedRuntime: false, force }, async () => { await db.resetAgentRuntimeStateForHost(hostId); clearTunnelRuntimeStatusForHost(hostId); invalidateAgentDesiredStateCache(hostId); await refreshAgentsAffectedByHostAddress(hostId, reason); appendPanelLog("info", `[AgentRecovery] host=${hostId} reason=${reason}`); });
}
const mapGostSelector = (s: unknown): "fifo" | "round" | "rand" | "hash" => {
  const raw = String(s ?? "").trim().toLowerCase(), k = raw || "fallback";
  if (k === "fallback" || k === "fifo") return "fifo";
  if (k === "round_robin" || k === "round") return "round";
  if (k === "random" || k === "rand") return "rand";
  if (k === "ip_hash" || k === "hash" || k === "iphash") return "hash";
  throw new UnsupportedLoadBalanceStrategyError(`GOST does not support load-balance strategy "${String(s ?? "")}"`);
};
async function resolveRuleTargets(ruleId: number, rule: any, force: boolean, dnsWatches: Map<string, { host: string; scope: string; refId?: number }>, watch: boolean) {
  const cands: Array<{ targetIp: string; targetPort: number }> = [], pIp = cleanHost(rule?.targetIp), pPort = Math.floor(Number(rule?.targetPort || 0));
  if (pIp && pPort >= 1 && pPort <= 65535) cands.push({ targetIp: pIp, targetPort: pPort });
  let failoverError: string | undefined;
  if (runtimeBool(rule?.failoverEnabled)) {
    const parsed = parseRuleFailoverTargetsStrict(rule?.failoverTargets);
    if (parsed.ok) cands.push(...parsed.targets);
    else failoverError = parsed.error;
  }
  const seen = new Set<string>(), targets: Array<{ rawIp: string; resolvedIp: string; port: number; addr: string }> = [];
  for (const it of cands) { const k = `${it.targetIp}:${it.targetPort}`; if (seen.has(k)) continue; seen.add(k); if (watch && isHostname(it.targetIp)) dnsWatches.set(`rule:${ruleId}:${it.targetIp}`, { host: it.targetIp, scope: "rule", refId: ruleId }); const ip = (await resolveTargetIpCached(it.targetIp, force)) || it.targetIp; targets.push({ rawIp: it.targetIp, resolvedIp: ip, port: it.targetPort, addr: hostPort(ip, it.targetPort) }); }
  return { targets, failoverError };
}
const pickRateLimits = (rule: any, tunnel: any, group: any, user: any) => { const mp = (v: number[]) => { const p = v.filter((x) => x > 0); return p.length ? Math.min(...p) : 0; }, sh = [normMbps(tunnel?.rateLimitMbps), normMbps(group?.rateLimitMbps)]; return { inMbps: mp([normMbps(rule?.rateLimitIn) || normMbps(rule?.rateLimitMbps), ...sh, normMbps(user?.gostRateLimitIn)]), outMbps: mp([normMbps(rule?.rateLimitOut) || normMbps(rule?.rateLimitMbps), ...sh, normMbps(user?.gostRateLimitOut)]) }; };
export function allocateGuardBackendPort(ruleId: number, reserved: Set<number>): number { const s = ((Math.max(1, Math.floor(ruleId)) * 2_654_435_761) >>> 0) % 20_000; for (let i = 0; i < 20_000; i++) { const c = 40_000 + ((s + i) % 20_000); if (!reserved.has(c)) { reserved.add(c); return c; } } throw new Error(`No available local guard backend port in 40000-59999 for rule ${ruleId}`); }
const fgHealthSpec = (rule: any, group: any) => { if (!rule || !group || String(group.groupMode || "") !== "failover" || !runtimeBool(group.isEnabled) || runtimeBool(group.chinaHealthCheckEnabled)) return undefined; const gid = Number(group.id || rule.forwardGroupId || 0), mid = Number(rule.forwardGroupMemberId || 0); return gid > 0 && mid > 0 ? { groupId: gid, memberId: mid, failoverSeconds: Math.max(10, Math.floor(Number(group.failoverSeconds || 60))), recoverSeconds: Math.max(10, Math.floor(Number(group.recoverSeconds || 120))) } : undefined; };
const activeExitsFor = <T extends { hostId: number; primary: boolean }>(t: any, all: T[]) => (runtimeBool(t?.loadBalanceEnabled) && exitGroupUsesMultipleExits(t?.loadBalanceStrategy) ? all : all.slice(0, 1));
export const isHostAvailableForTunnelRouting = (host: any): boolean =>
  !!host && !hostTrafficExcluded(host) && runtimeBool(host.isOnline) && db.isFreshHostHeartbeat(host.lastHeartbeat) && !isPresenceCapableHostConfirmedOffline(Number(host.id || 0));
export function selectRoutingExitsForTunnel<T extends { hostId: number; primary: boolean }>(exits: readonly T[], hostById: ReadonlyMap<number, any>, loadBalanceStrategy: unknown): T[] {
  if (exits.length <= 1) return [...exits];
  const online: T[] = [], offline: T[] = [];
  for (const ep of exits) {
    if (isHostAvailableForTunnelRouting(hostById.get(ep.hostId))) online.push(ep);
    else offline.push(ep);
  }
  if (!online.length || !offline.length) return [...exits];
  const strat = String(loadBalanceStrategy ?? "").trim().toLowerCase();
  const isFallback = strat === "fallback" || strat === "fifo" || strat === "ha" || strat === "failover";
  return isFallback ? [...online, ...offline] : online;
}
function buildGuardPayload(i: { ruleId: number; tunnelId: number; sourcePort: number; targetIp: string; targetPort: number; backendPort: number; backendForwardType: string; protocol: string; blockHttp: boolean; blockSocks: boolean; blockTls: boolean; proxyProtocolReceive?: boolean; proxyProtocolSend?: boolean; proxyProtocolVersion?: number; limits: { inMbps: number; outMbps: number }; engineMode?: string; backupTargets?: Array<{ targetIp: string; targetPort: number }>; interfaceName?: string; balance?: string; udpExpectReply?: boolean }) {
  const apply = i.backendForwardType !== "gost" && i.engineMode !== "justforward_sockmap", limitIn = apply && i.limits.inMbps > 0 ? mbpsToBps(i.limits.inMbps) : 0, limitOut = apply && i.limits.outMbps > 0 ? mbpsToBps(i.limits.outMbps) : 0;
  return { ruleId: i.ruleId, tunnelId: i.tunnelId, listenPort: i.sourcePort, sourcePort: i.sourcePort, bindAddress: "", targetIp: i.targetIp, targetPort: i.targetPort, backendPort: i.backendPort, backendForwardType: i.backendForwardType, protocol: i.protocol, policy: { blockHttp: i.blockHttp, blockSocks: i.blockSocks, blockTls: i.blockTls }, blockHttp: i.blockHttp, blockSocks: i.blockSocks, blockTls: i.blockTls, proxyProtocolReceive: !!i.proxyProtocolReceive, proxyProtocolSend: !!i.proxyProtocolSend, proxyProtocolVersion: Number(i.proxyProtocolVersion) === 2 ? 2 : 1, limitIn, limitOut, rateLimitScope: limitIn > 0 || limitOut > 0 ? `rule:${i.ruleId}` : "", ...(i.engineMode ? { engineMode: i.engineMode } : {}), ...(i.backupTargets?.length ? { backupTargets: i.backupTargets } : {}), ...(i.interfaceName ? { interfaceName: i.interfaceName } : {}), ...(i.balance ? { balance: i.balance } : {}), ...(i.udpExpectReply ? { udpExpectReply: true } : {}) };
}
export function compileJustForwardDataplanePlan(i: { ruleId: number; tunnelId: number; sourcePort: number; protocol: "tcp" | "udp" | "both"; targets: Array<{ resolvedIp: string; port: number; addr: string }>; host: any; localHostSelfIps: Set<string>; primaryFamily?: number; blockHttp: boolean; blockSocks: boolean; blockTls: boolean; proxyProtocolReceive: boolean; proxyProtocolSend: boolean; proxyProtocolVersion: number; guardProxyReceive?: boolean; guardProxySend?: boolean; needInternalProxy?: boolean; limits: { inMbps: number; outMbps: number }; interfaceName: string; balance: string; tcpFastOpen?: boolean; zeroCopy?: boolean; rateLimitMbps?: number; udpExpectReply?: boolean }) {
  if (i.targets.length > JUSTFORWARD_MAX_BACKENDS_PER_RULE) throw new Error(`JustForward rule ${i.ruleId} exceeds maximum backend count (${i.targets.length} > ${JUSTFORWARD_MAX_BACKENDS_PER_RULE})`);
  const v4Raw = String((i.host as any)?.ipv4 || (i.host as any)?.ip || "").trim(), hasV4 = Boolean(v4Raw && !v4Raw.includes(":")), hasV6 = Boolean(String((i.host as any)?.ipv6 || "").trim()), pf = i.primaryFamily ?? 0;
  const hasCross = i.targets.some((t) => { const tf = isIP(t.resolvedIp); return tf !== 0 && ((pf !== 0 && tf !== pf) || (tf === 6 && hasV4 && !hasV6) || (tf === 4 && hasV6 && !hasV4)); });
  const hasLocal = i.targets.some((t) => isLoopbackOrSelfHostIp(t.resolvedIp, i.localHostSelfIps));
  const tcpMode: "tc_l4" | "sockmap" = (i.blockHttp || i.blockSocks || i.blockTls || i.proxyProtocolReceive || i.proxyProtocolSend || i.needInternalProxy || hasCross || hasLocal) ? "sockmap" : "tc_l4";
  const usesSockmap = i.protocol !== "udp" && tcpMode === "sockmap", userspaceUdp = i.protocol !== "tcp" && (hasCross || hasLocal || i.targets.length > 1), needsDataplane = usesSockmap || userspaceUdp, extraRemotes = i.targets.length > 1 ? i.targets.slice(1).map((t) => t.addr) : [], first = i.targets[0];
  const portForward = buildPortForwardSpec({ ruleId: i.ruleId, tool: "justforward", justforwardTcpMode: tcpMode, ...(userspaceUdp ? { justforwardUdpMode: "userspace" as const } : {}), protocol: i.protocol, listenPort: i.sourcePort, targetHost: first.resolvedIp, targetPort: first.port, ...(extraRemotes.length ? { extraRemotes, balance: i.balance } : {}), interfaceName: i.interfaceName, rateLimitMbps: i.rateLimitMbps ?? scalarMbps(i.limits), ...(i.tcpFastOpen !== undefined ? { tcpFastOpen: i.tcpFastOpen } : {}), ...(i.zeroCopy !== undefined ? { zeroCopy: i.zeroCopy } : {}) });
  const balKind = String(i.balance || "").split(":")[0].trim().toLowerCase();
  const isFallbackBal = balKind === "" || balKind === "fallback" || balKind === "fifo" || balKind === "ha" || balKind === "failover";
  const guardRule = needsDataplane ? buildGuardPayload({ ruleId: i.ruleId, tunnelId: i.tunnelId, sourcePort: i.sourcePort, targetIp: first.resolvedIp, targetPort: first.port, backendPort: 0, backendForwardType: "justforward", protocol: usesSockmap ? (userspaceUdp ? "both" : "tcp") : "udp", blockHttp: usesSockmap && i.blockHttp, blockSocks: usesSockmap && i.blockSocks, blockTls: usesSockmap && i.blockTls, proxyProtocolReceive: usesSockmap && (i.guardProxyReceive ?? i.proxyProtocolReceive), proxyProtocolSend: usesSockmap && (i.guardProxySend ?? (i.proxyProtocolSend || Boolean(i.needInternalProxy))), proxyProtocolVersion: i.proxyProtocolVersion, limits: i.limits, engineMode: "justforward_sockmap", backupTargets: i.targets.slice(1).map((t) => ({ targetIp: t.resolvedIp, targetPort: t.port })), interfaceName: i.interfaceName, balance: i.balance, udpExpectReply: userspaceUdp && i.targets.length > 1 && isFallbackBal && Boolean(i.udpExpectReply) }) : null;
  return { tcpMode, usesSockmap, userspaceUdp, needsDataplane, portForward, guardRule };
}
const buildGostForwarder = (ruleId: number, proto: "tcp" | "udp", targets: Array<{ addr: string }>, strategy: unknown) => ({ ...(targets.length > 1 ? { selector: { strategy: mapGostSelector(strategy), maxFails: 3, failTimeout: "15s" } } : {}), nodes: targets.map((t, idx) => ({ name: idx === 0 ? `target-${ruleId}` : `target-${ruleId}-${idx}`, addr: t.addr, connector: { type: proto }, dialer: { type: proto } })) });
const managedCfg = (p: string, content: string, format: "json" | "toml", serviceName: string) => ({ path: p, contentBase64: Buffer.from(content, "utf8").toString("base64"), format, mode: 0o600, serviceName });
const computeTaskQueueFlags = (hid: number, watch: boolean, upg: boolean) => (watch ? 1 : 0) | (upg ? 2 : 0) | (hasHostTcpingRequest(hid) ? 4 : 0) | (hasQueuedLookingGlassAgentTasks(hid) ? 8 : 0) | (hasQueuedIperf3AgentTasks(hid) ? 16 : 0) | (hasQueuedLinkSpeedTasks(hid) ? 32 : 0);
export function buildSteadyHeartbeatAck(plan: { stateSignatures: Record<string, string>; idleNextInterval: number }, metricsWatching: boolean, strictHostTraffic = false) {
  const payload: Record<string, unknown> = { success: true, actions: [], selfTests: [], stateSignatures: plan.stateSignatures, lookingGlassTests: [], iperf3Tasks: [], linkSpeedTasks: [], agentUpgrade: null, forceTcping: false, nextInterval: plan.idleNextInterval, requestLocalState: false, compactReports: true, presenceSupported: true, metricsOnly: metricsWatching, ...(metricsWatching ? { trafficReportInterval: 10 } : {}), ...(strictHostTraffic ? { strictHostTraffic: true } : {}) };
  return { payload, json: JSON.stringify(payload) };
}
export function evaluateSteadyHeartbeatFastPath(hostId: number, input: Omit<AgentStableHeartbeatMatch, "topologyEpoch"> & { topologyEpoch?: number }): AgentStableHeartbeatPlan | null {
  const matched = agentStableHeartbeatPlanCache.match(hostId, { ...input, topologyEpoch: input.topologyEpoch ?? getHostTopologyEpoch(hostId) });
  if (matched) fastPathStats.hits++; else fastPathStats.misses++;
  return matched;
}
async function persistHostMetric(hostId: number, now: number, m: { cpuUsage: any; memoryUsage: any; memoryUsed: any; networkIn: any; networkOut: any; uptime: any }) {
  setBoundedMapValue(hostMetricsLastInsertAt, hostId, now, HOST_CACHE_MAX);
  await db.insertHostMetric({ hostId, cpuUsage: m.cpuUsage != null ? Number(m.cpuUsage) : null, memoryUsage: m.memoryUsage != null ? Number(m.memoryUsage) : null, memoryUsed: m.memoryUsed != null ? Number(m.memoryUsed) : null, networkIn: m.networkIn != null ? Math.max(0, Number(m.networkIn) || 0) : null, networkOut: m.networkOut != null ? Math.max(0, Number(m.networkOut) || 0) : null, uptime: m.uptime != null ? Math.max(0, Math.floor(Number(m.uptime) || 0)) : null } as any).catch((e) => console.warn(`[AgentMetrics] insert failed host=${hostId}:`, e instanceof Error ? e.message : String(e)));
}
function collectRuleTargetDns(rule: any, force: boolean, dnsChanged: Set<string> | null, out: Array<{ host: string; force: boolean }>) {
  const f = (h: string) => force || Boolean(dnsChanged?.has(h.replace(/\.$/, "").toLowerCase())), tip = cleanHost(rule.targetIp);
  if (isHostname(tip)) out.push({ host: tip, force: f(tip) });
  if (runtimeBool(rule.failoverEnabled)) {
    const parsed = parseRuleFailoverTargetsStrict(rule.failoverTargets);
    if (parsed.ok) for (const ex of parsed.targets) if (isHostname(ex.targetIp)) out.push({ host: ex.targetIp, force: f(ex.targetIp) });
  }
}
const buildRevPatch = (h: any, rRev: number, aRev: number, rHash: string, aHash: string) => ({ ...(rRev > 0 && rRev !== normRev(h.agentLastReceivedRevision) ? { agentLastReceivedRevision: rRev } : {}), ...(aRev > 0 && aRev !== normRev(h.agentLastAppliedRevision) ? { agentLastAppliedRevision: aRev } : {}), ...(rHash && rHash !== String(h.agentLastReceivedHash || "") ? { agentLastReceivedHash: rHash } : {}), ...(aHash && aHash !== String(h.agentLastAppliedHash || "") ? { agentLastAppliedHash: aHash } : {}) });
export function registerAgentHeartbeatRoute(agentRouter: Router) {
  agentRouter.post("/api/agent/presence", async (req: Request, res: Response) => {
    try {
      const bc = parseAgentBody(agentPresenceBodySchema, req.body); if (!bc.ok) { res.status(400).json({ error: bc.error }); return; }
      const token = getResolvedAgentToken(req), installId = typeof (req as any).agentInstallationId === "string" ? (req as any).agentInstallationId : "", cacheKey = token ? `${token}:${installId}` : "", now = Date.now();
      const fastHit = evaluatePresenceFastPath(cacheKey, now);
      if (fastHit) { recordAuthenticatedAgentActivity(fastHit.hostId); registerPresenceCapableHost(fastHit.hostId); hostNetworkLive.record(fastHit.hostId, req.body?.networkSample, normalizeAgentText(req.body?.agentBootId, 128)); sendPreSerializedJson(res, fastHit.json); return; }
      const host = await getAgentPresenceHostFromRequest(req);
      if (!host) { const tomb = resolveAgentUninstallTombstoneByToken(token); if (tomb) { res.json({ success: true, presence: false, presenceSupported: false, agentUninstall: { requested: true, reason: tomb.reason } }); return; } res.status(401).json({ error: "Invalid token" }); return; }
      const hostId = Number(host.id), wasOnline = !!host.isOnline && db.isFreshHostHeartbeat((host as any).lastHeartbeat) && !isPresenceCapableHostConfirmedOffline(hostId);
      recordAuthenticatedAgentActivity(hostId); registerPresenceCapableHost(hostId); hostNetworkLive.record(hostId, req.body?.networkSample, normalizeAgentText(req.body?.agentBootId, 128));
      const persisted = shouldPersistAgentPresence({ wasOnline, lastHeartbeat: (host as any).lastHeartbeat, nowMs: now });
      if (persisted) await db.touchHostHeartbeat(hostId);
      if (cacheKey && (wasOnline || persisted)) setBoundedMapValue(presenceHostAuthCache, cacheKey, { hostId, epoch: getHostTopologyEpoch(hostId), persistedAt: persisted ? now : clampHbMs((host as any).lastHeartbeat, now) }, HOST_CACHE_MAX);
      if (!wasOnline) void resetAgentRuntimeStateForRecovery(hostId, "agent-reconnected-presence").catch((e) => console.warn(`[AgentRecovery] Presence recovery failed host=${hostId}: ${e instanceof Error ? e.message : String(e)}`));
      sendPreSerializedJson(res, isHostMetricsWatching(hostId) ? PRESENCE_ACK_JSON_WATCH : PRESENCE_ACK_JSON_IDLE);
    } catch (err) { if (respondIfDatabaseUnavailable(err, res)) return; console.error("[Agent Presence] Error:", err); res.status(500).json({ error: "Internal server error" }); }
  });
  agentRouter.post("/api/agent/heartbeat", async (req: Request, res: Response) => {
    let logHostId = 0, releaseGate: (() => void) | null = null;
    try {
      const bc = parseAgentBody(agentHeartbeatBodySchema, req.body); if (!bc.ok) { res.status(400).json({ error: bc.error }); return; }
      const token = getResolvedAgentToken(req), installId = typeof (req as any).agentInstallationId === "string" ? (req as any).agentInstallationId : "", cacheKey = token ? `${token}:${installId}` : "", now = Date.now();
      const cachedAuth = cacheKey ? steadyHostAuthCache.get(cacheKey) : undefined, cachedHostId = Number(cachedAuth?.host?.id || 0);
      const authCacheValid = Boolean(cachedAuth && cachedHostId > 0 && cachedAuth.epoch === getHostTopologyEpoch(cachedHostId) && !cachedAuth.host.agentUpgradeRequested && now - cachedAuth.persistedAt < 90_000);
      const host = authCacheValid ? cachedAuth!.host : await getAgentHostFromRequest(req, { recordActivity: false });
      if (!host) { const tomb = resolveAgentUninstallTombstoneByToken(token); if (tomb) { res.json({ success: true, actions: [], selfTests: [], nextInterval: 300, requestLocalState: false, compactReports: true, presenceSupported: false, agentUninstall: { requested: true, reason: tomb.reason } }); return; } res.status(401).json({ error: "Invalid token" }); return; }
      logHostId = Number(host.id);
      if (Array.isArray(req.body?.ackedTaskIds) && req.body.ackedTaskIds.length) { ackLookingGlassAgentTasks(logHostId, req.body.ackedTaskIds); ackIperf3AgentTasks(logHostId, req.body.ackedTaskIds); ackLinkSpeedTasks(logHostId, req.body.ackedTaskIds); }
      const wasOnline = (authCacheValid ? true : (!!host.isOnline && db.isFreshHostHeartbeat((host as any).lastHeartbeat))) && !isPresenceCapableHostConfirmedOffline(logHostId);
      recordAuthenticatedAgentActivity(logHostId); observePresenceCapableHostActivity(logHostId);
      updateAgentToolInventory(logHostId, req.body?.forwardTools, req.body?.forwardToolsCheckedAt, now, req.body?.forwardToolReasons);
      recordAgentConnectionStats(logHostId, req.body?.connectionStats);
      if (req.body?.occupiedPorts !== undefined) updateHostOccupiedPorts(logHostId, req.body.occupiedPorts);
      if (req.body?.linkSpeedSupported !== undefined) recordLinkSpeedCapability(logHostId, req.body.linkSpeedSupported);
      const compact = Array.isArray(req.body?.m) ? req.body.m : [], metric = (k: string, idx: number) => req.body?.[k] ?? compact[idx];
      const metricsObj = { cpuUsage: metric("cpuUsage", 0), memoryUsage: metric("memoryUsage", 1), memoryUsed: metric("memoryUsed", 2), memoryTotal: metric("memoryTotal", 3), networkIn: metric("networkIn", 7), networkOut: metric("networkOut", 8), uptime: metric("uptime", 12) };
      const agentBootId = normalizeAgentText(req.body?.agentBootId, 128) || "";
      hostNetworkLive.record(logHostId, { networkIn: metricsObj.networkIn, networkOut: metricsObj.networkOut, uptime: metricsObj.uptime }, agentBootId);
      const forceReconcile = runtimeBool(req.body?.forceReconcile), metricsWatching = isHostMetricsWatching(logHostId), strictHostTraffic = Number((host as any).trafficLimit || 0) > 0 && hostPolicyBool((host as any).trafficFailoverEnabled);
      if (runtimeBool(req.body?.busy)) {
        await db.touchHostHeartbeat(logHostId);
        res.json({ ...buildBusyAgentHeartbeatResponse({ requestLocalState: false, metricsWatching, trafficReportInterval: selectAgentTrafficReportInterval({ metricsWatching, strictAccounting: false }) }), ...(strictHostTraffic ? { strictHostTraffic: true } : {}) });
        return;
      }
      const reportedOsInfo = normalizeAgentText(req.body?.osInfo, 256), reportedCpuInfo = normalizeAgentText(req.body?.cpuInfo, 256), reportedAgentVersion = normalizeAgentText(req.body?.agentVersion, 64);
      const reportedRecRev = normRev(req.body?.agentLastReceivedRevision), reportedAppRev = normRev(req.body?.agentLastAppliedRevision);
      const reportedRecHash = normalizeAgentText(req.body?.agentLastReceivedHash, 128) || "", reportedAppHash = normalizeAgentText(req.body?.agentLastAppliedHash, 128) || "", reportedPanelUrl = typeof req.body?.panelUrl === "string" ? req.body.panelUrl.trim() : "";
      let reportedDnsChanged: Set<string> | null = null;
      if (Array.isArray(req.body?.dnsChanged) && req.body.dnsChanged.length) for (const it of req.body.dnsChanged) { const h = cleanHost(typeof it === "string" ? it : it?.host).replace(/\.$/, "").toLowerCase(); if (h) (reportedDnsChanged ||= new Set()).add(h); }
      const hasDnsChanges = Boolean(reportedDnsChanged?.size), reportedAddress = mergeAgentReportedAddress(req.body, host), addressChanged = (["ip", "ipv4", "ipv6"] as const).some((k) => String((reportedAddress as any)[k] || "") !== String((host as any)[k] || ""));
      const hostEpoch = getHostTopologyEpoch(logHostId), taskQueueFlags = computeTaskQueueFlags(logHostId, metricsWatching, Boolean((host as any).agentUpgradeRequested));
      const metricsDue = now - (hostMetricsLastInsertAt.get(logHostId) || 0) >= (metricsWatching ? 5_000 : 30_000) && (metricsObj.cpuUsage !== undefined || metricsObj.memoryUsage !== undefined || metricsObj.networkIn !== undefined);
      const metadataUnchanged = !addressChanged && !hasDnsChanges && (!reportedOsInfo || reportedOsInfo === String((host as any).osInfo || "")) && (!reportedCpuInfo || reportedCpuInfo === String((host as any).cpuInfo || "")) && (!(Number(metricsObj.memoryTotal) > 0) || Number(metricsObj.memoryTotal) === Number((host as any).memoryTotal || 0)) && (!reportedAgentVersion || reportedAgentVersion === String((host as any).agentVersion || ""));
      const revPatch = buildRevPatch(host, reportedRecRev, reportedAppRev, reportedRecHash, reportedAppHash);
      if (wasOnline && metadataUnchanged && !forceReconcile && (taskQueueFlags & ~1) === 0) {
        const steady = evaluateSteadyHeartbeatFastPath(logHostId, { now, topologyEpoch: hostEpoch, taskQueueFlags, forceReconcile: false, hasBlockingWork: false, addressChanged: false, hasDnsChanges: false, stateSignatures: req.body?.stateSignatures, agentVersion: reportedAgentVersion || String((host as any).agentVersion || ""), agentBootId, defaultNetworkInterface: normalizeNetworkInterface((host as any).networkInterface || ""), reportedPanelUrl, agentLastReceivedRevision: reportedRecRev, agentLastAppliedRevision: reportedAppRev, agentLastReceivedHash: reportedRecHash, agentLastAppliedHash: reportedAppHash });
        if (steady?.steadyAckPayload) {
          const hasRev = Object.keys(revPatch).length > 0, needsPersist = !authCacheValid && shouldPersistAgentPresence({ wasOnline, lastHeartbeat: (host as any).lastHeartbeat, nowMs: now });
          if (hasRev || needsPersist) { if (hasRev) await db.updateHostHeartbeat(logHostId, revPatch as any); else await db.touchHostHeartbeat(logHostId); if (cacheKey) setBoundedMapValue(steadyHostAuthCache, cacheKey, { host: { ...host, ...(hasRev ? revPatch : {}), isOnline: true, lastHeartbeat: new Date(now) }, epoch: hostEpoch, persistedAt: now }, HOST_CACHE_MAX); }
          else if (!authCacheValid && cacheKey) setBoundedMapValue(steadyHostAuthCache, cacheKey, { host, epoch: hostEpoch, persistedAt: clampHbMs((host as any).lastHeartbeat, now) }, HOST_CACHE_MAX);
          if (metricsDue) await persistHostMetric(logHostId, now, metricsObj);
          if (steady.steadyAckJson && typeof (res as any).sendPreSerializedAgentJson === "function") (res as any).sendPreSerializedAgentJson(steady.steadyAckJson); else res.json(steady.steadyAckPayload);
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
      const revisionFloor = Math.max(normRev((host as any).agentLastReceivedRevision), normRev((host as any).agentLastAppliedRevision), reportedRecRev, reportedAppRev);
      const hostPatch: Record<string, any> = { ...reportedAddress, ...revPatch, ...(reportedOsInfo ? { osInfo: reportedOsInfo } : {}), ...(reportedCpuInfo ? { cpuInfo: reportedCpuInfo } : {}), ...(Number(metricsObj.memoryTotal) > 0 ? { memoryTotal: Number(metricsObj.memoryTotal) } : {}), ...(reportedAgentVersion ? { agentVersion: reportedAgentVersion } : {}), ...(addressChanged ? NULL_GEO_PATCH : {}) };
      await db.updateHostHeartbeat(logHostId, hostPatch as any);
      if (addressChanged) await handleHostAddressChanged(logHostId, { ...host, ...reportedAddress }, host, "agent-heartbeat-address-changed");
      if (!wasOnline) await resetAgentRuntimeStateForRecovery(logHostId, "agent-reconnected");
      if (hasAgentVersionChanged((host as any).agentVersion, reportedAgentVersion) && reportedAgentVersion) invalidateAgentDesiredStateCache(logHostId);
      if (metricsDue) await persistHostMetric(logHostId, now, metricsObj);
      const effectiveAgentVersion = reportedAgentVersion || String((host as any).agentVersion || "");
      let clearedUpgradeRequest = false, pendingUpgradeTarget = "";
      if ((host as any).agentUpgradeRequested) {
        const defTarget = isReleaseSemver(AGENT_VERSION) ? AGENT_VERSION : "", target = String((host as any).agentUpgradeTargetVersion || defTarget), reqAtMs = parseUpgradeRequestedAtMs((host as any).agentUpgradeRequestedAt);
        if (!target || isHostUpgradeSatisfied(host, effectiveAgentVersion)) { await db.clearHostAgentUpgradeRequest(logHostId); clearedUpgradeRequest = true; }
        else if (isAgentUpgradeRequestExpired(reqAtMs, now)) { await db.clearHostAgentUpgradeRequest(logHostId); clearedUpgradeRequest = true; appendPanelLog("warn", `[AgentUpgrade] expired stale upgrade request host=${logHostId} target=${target} current=${effectiveAgentVersion || "-"} requestedAt=${new Date(reqAtMs).toISOString()}`); }
        else if (!reqAtMs || reqAtMs <= now) pendingUpgradeTarget = target;
      }
      const planEpoch = getHostTopologyEpoch(logHostId);
      const [allSettings, pendingTests, hostRulesRaw, hostTunnels, fgProbeTopology] = await Promise.all([
        db.getAllSettings(), db.getPendingForwardTestsByHost(logHostId), db.getForwardRulesForAgent(logHostId), db.getTunnelsByHost(logHostId),
        db.getForwardGroupProbeTopologyForHost(logHostId).catch(() => ({ chainGroups: [], chinaHealthProbes: [], entryHealthProbes: [] })),
      ]);
      let agentUpgrade: { targetVersion: string; releaseVersion: string | null; githubAccelerator?: string } | null = null;
      if (pendingUpgradeTarget) { const accel = effectiveGithubAcceleratorFromRecord(allSettings); agentUpgrade = { targetVersion: pendingUpgradeTarget, releaseVersion: (host as any).agentUpgradeReleaseVersion || null, ...(accel.enabled ? { githubAccelerator: accel.url } : {}) }; }
      const protoSettings = parseForwardProtocolSettingsValue(allSettings.forwardProtocols), hostIface = normalizeNetworkInterface((host as any).networkInterface || "");
      const updatedHost = { ...host, ...hostPatch, ...(clearedUpgradeRequest ? { agentUpgradeRequested: false, agentUpgradeTargetVersion: null, agentUpgradeReleaseVersion: null } : {}), isOnline: true, lastHeartbeat: new Date(now) };
      const tunnelById = new Map<number, any>((hostTunnels as any[]).map((t) => [Number(t.id), t])), hostTunnelIds = (hostTunnels as any[]).map((t) => Number(t.id)).filter((id) => id > 0);
      const entryGroupIds = Array.from(new Set((hostTunnels as any[]).map((t) => Number(t.entryGroupId || 0)).filter((id) => id > 0)));
      const [extraExitRows, hopRows, entryGroupRows] = await Promise.all([
        hostTunnelIds.length ? db.getTunnelExitNodesByTunnelIds(hostTunnelIds) : Promise.resolve([] as any[]),
        hostTunnelIds.length ? db.getTunnelHopsByTunnelIds(hostTunnelIds) : Promise.resolve([] as any[]),
        entryGroupIds.length ? db.getForwardGroups(undefined, { includeRuntime: false, full: false, ids: entryGroupIds }) as Promise<any[]> : Promise.resolve([] as any[]),
      ]);
      const entryGroupById = new Map<number, any>((entryGroupRows as any[]).map((g) => [Number(g.id), g])), rawExtraExitsByTid = groupByNum(extraExitRows as any[], (n) => Number(n.tunnelId || 0)), extraExitsByTid = groupByNum((extraExitRows as any[]).filter((n) => runtimeBool(n?.isEnabled, true)), (n) => Number(n.tunnelId || 0)), hopsByTid = groupByNum(hopRows as any[], (h) => Number(h.tunnelId || 0));
      const entryIdsByTid = new Map<number, number[]>(), exitsByTid = new Map<number, Array<{ hostId: number; listenPort: number; connectHost: string | null; primary: boolean; exitNodeId: number }>>(), peerIds = new Set<number>();
      for (const t of hostTunnels as any[]) {
        const tid = Number(t.id), eIds = await db.resolveTunnelEntryHostIds(t, 0, entryGroupById); entryIdsByTid.set(tid, eIds); eIds.forEach((id) => peerIds.add(id));
        const exits: Array<{ hostId: number; listenPort: number; connectHost: string | null; primary: boolean; exitNodeId: number }> = [];
        if (Number(t.exitHostId || 0) > 0) { exits.push({ hostId: Number(t.exitHostId), listenPort: Number(t.listenPort || 0), connectHost: t.connectHost ?? null, primary: true, exitNodeId: 0 }); peerIds.add(Number(t.exitHostId)); }
        for (const n of extraExitsByTid.get(tid) || []) { const hid = Number(n.hostId || 0); if (hid > 0) { exits.push({ hostId: hid, listenPort: Number(n.listenPort || 0), connectHost: n.connectHost ?? null, primary: false, exitNodeId: Number(n.id || 0) }); peerIds.add(hid); } }
        exitsByTid.set(tid, exits);
      }
      peerIds.delete(logHostId);
      const hostById = new Map<number, any>((peerIds.size ? await db.getHostsByIds(Array.from(peerIds)) as any[] : []).map((h) => [Number(h.id), h])); hostById.set(logHostId, updatedHost);
      const groupsById = new Map<number, any>(entryGroupById);
      const loadGroups = async (ids: number[]) => { const miss = ids.filter((id) => id > 0 && !groupsById.has(id)); if (miss.length) for (const g of await db.getForwardGroupsBasicByIds(miss)) if (g) groupsById.set(Number((g as any).id), g); };
      await loadGroups(Array.from(new Set((hostRulesRaw as any[]).map((r) => Number(r.forwardGroupId || 0)).filter((id) => id > 0))));
      const gatedRules = await gateForwardRulesForRuntime(hostRulesRaw as any[]);
      const perRuleExitIds = gatedRules.filter((r: any) => { const tm = tunnelById.get(Number(r.tunnelId))?.mode; return Number(r.tunnelId || 0) > 0 && (isRealmTunnelMode(tm) || isJustForwardTunnelProtocol(tm)); }).map((r: any) => Number(r.id));
      const ruleExitMapByRid = groupByNum(perRuleExitIds.length ? await db.getForwardRuleTunnelExitsByRuleIds(perRuleExitIds) as any[] : [], (m) => Number(m.ruleId || 0));
      const ownerIds = Array.from(new Set(gatedRules.map((r) => Number(r.userId || 0)).filter((id) => id > 0))), ownerById = new Map<number, any>((ownerIds.length ? await db.getUsersRuntimeLimitsByIds(ownerIds) : []).filter(Boolean).map((u: any) => [Number(u.id), u]));
      const rawActions: any[] = [], gostServices: any[] = [], gostChains: any[] = [], gostLimiters: any[] = [], tunnelGostServices: any[] = [], runningRules: any[] = [], ruleLatencyProbes: any[] = [], tunnelProbes: any[] = [], guardRules: any[] = [], activeRulesForLimits: any[] = [];
      const dnsWatches = new Map<string, { host: string; scope: string; refId?: number }>(), localHostSelfIps = collectHostSelfIps(updatedHost);
      const [blockHttp, blockSocks, blockTls] = [runtimeBool((host as any).blockHttp), runtimeBool((host as any).blockSocks), runtimeBool((host as any).blockTls)];
      const localTrafficExcluded = hostTrafficExcluded(hostById.get(logHostId)), emittedProbeRids = new Set<number>(), reservedPorts = new Set<number>(getHostExternallyOccupiedPorts(logHostId, "both"));
      for (const r of gatedRules as any[]) if (Number(r?.sourcePort || 0) > 0) reservedPorts.add(Number(r.sourcePort));
      for (const t of hostTunnels as any[]) if (!isReverseTunnel(t)) for (const ep of exitsByTid.get(Number(t.id)) || []) if (ep.hostId === logHostId && ep.listenPort > 0) reservedPorts.add(ep.listenPort);
      const addLimiter = (ruleId: number, l: { inMbps: number; outMbps: number }) => { if (l.inMbps <= 0 && l.outMbps <= 0) return undefined; const name = `limiter-rule-${ruleId}`, inBps = l.inMbps > 0 ? mbpsToBps(l.inMbps) : 0, outBps = l.outMbps > 0 ? mbpsToBps(l.outMbps) : 0; gostLimiters.push({ name, limits: [`$ ${inBps}B ${outBps}B ${Math.max(65_536, inBps, outBps)}B`] }); return name; };
      const emitTunnelProbe = (rule: any, tunnel: any, group: any, allowedExits: number[], targetIp?: string) => { const rid = Number(rule.id || 0); if (rid <= 0 || emittedProbeRids.has(rid)) return; const p = buildTunnelRuleLatencyProbe({ hostId: logHostId, rule, tunnel, ...(targetIp !== undefined ? { targetIp } : {}), allowedExitHostIds: allowedExits, forwardGroupHealth: fgHealthSpec(rule, group) }); if (p) { emittedProbeRids.add(rid); ruleLatencyProbes.push(p); } };
      const realmTpByTid = new Map<number, ReturnType<typeof planRealmTunnelTransport>>();
      const getRealmTp = (t: any) => realmTpByTid.get(Number(t.id)) ?? (realmTpByTid.set(Number(t.id), planRealmTunnelTransport(t, tunnelSecretSeed(t))), realmTpByTid.get(Number(t.id))!);
      const gostPlanByTid = new Map<number, { mode: ReturnType<typeof gostTunnelTransportType>; mux: Record<string, string | number> | undefined; relay: ReturnType<typeof planGostTunnelExitRelay>; dialTargets: Array<{ addr: string }> }>();
      const getGostPlan = (t: any, exits: Array<{ hostId: number; listenPort: number; connectHost: string | null; primary: boolean }>) => {
        const tid = Number(t.id); let c = gostPlanByTid.get(tid);
        if (!c) { const mode = gostTunnelTransportType(t.mode), mux = gostMuxKeepaliveMetadata(mode), relay = planGostTunnelExitRelay({ tunnelId: tid, secretSeed: tunnelSecretSeed(t), mode }), dialTargets: Array<{ addr: string }> = []; for (const ep of exits) { const a = selectTunnelDialAddress(ep.primary ? t : { ...t, connectHost: ep.connectHost }, hostById.get(ep.hostId)), p = Number(ep.listenPort || 0); if (!a || p <= 0) continue; if (isHostname(a)) dnsWatches.set(`tunnel:${tid}:${a}`, { host: a, scope: "tunnel", refId: tid }); dialTargets.push({ addr: hostPort(a, p) }); } c = { mode, mux, relay, dialTargets }; gostPlanByTid.set(tid, c); }
        return c;
      };
      const collectExitDials = (ruleId: number, rule: any, tunnelId: number, tunnel: any, exits: Array<{ hostId: number; connectHost: string | null; primary: boolean }>) => {
        const portByExit = new Map<number, number>((ruleExitMapByRid.get(ruleId) || []).map((m: any) => [Number(m.exitHostId || 0), Number(m.tunnelExitPort || 0)])), out: Array<{ rawAddr: string; port: number }> = [];
        for (const ep of exits) { const a = selectTunnelDialAddress(ep.primary ? tunnel : { ...tunnel, connectHost: ep.connectHost }, hostById.get(ep.hostId)), p = ep.primary ? Number(rule.tunnelExitPort || 0) : Number(portByExit.get(ep.hostId) || 0); if (!a || p <= 0) continue; if (isHostname(a)) dnsWatches.set(`tunnel:${tunnelId}:${a}`, { host: a, scope: "tunnel", refId: tunnelId }); out.push({ rawAddr: a, port: p }); }
        return out;
      };
      const orderedGatedRules = [...(gatedRules as any[])].sort((a, b) => Number(a?.id || 0) - Number(b?.id || 0));
      const entryDnsQueue: Array<{ host: string; force: boolean }> = [];
      for (const r of orderedGatedRules) {
        if (r.isForwardGroupTemplate || (!(runtimeBool(r.isEnabled) && !runtimeBool(r.pendingDelete)) && !runtimeBool(r.pendingDelete) && !runtimeBool(r.isRunning))) continue;
        collectRuleTargetDns(r, forceReconcile, reportedDnsChanged, entryDnsQueue);
        const tid = Number(r.tunnelId || 0), t = tid > 0 ? tunnelById.get(tid) : null;
        if (t && isJustForwardTunnelProtocol(t.mode)) for (const ep of activeExitsFor(t, exitsByTid.get(tid) || [])) { const a = selectTunnelDialAddress(ep.primary ? t : { ...t, connectHost: ep.connectHost }, hostById.get(ep.hostId)); if (isHostname(a)) entryDnsQueue.push({ host: a, force: forceReconcile || Boolean(reportedDnsChanged?.has(a.replace(/\.$/, "").toLowerCase())) }); }
      }
      if (entryDnsQueue.length) await prefetchDnsHostnames(entryDnsQueue);
      for (const rule of orderedGatedRules) {
        if (rule.isForwardGroupTemplate) continue;
        const ruleId = Number(rule.id), sourcePort = Number(rule.sourcePort || 0), targetPort = Number(rule.targetPort || 0), protocol = normalizeForwardRuleProtocol(rule.protocol, "both"), tunnelId = Number(rule.tunnelId || 0);
        const tunnel = tunnelId > 0 ? tunnelById.get(tunnelId) : null, group = Number(rule.forwardGroupId || 0) > 0 ? groupsById.get(Number(rule.forwardGroupId)) : null, owner = ownerById.get(Number(rule.userId || 0));
        const isPendingDelete = runtimeBool(rule.pendingDelete), isRuleEnabled = runtimeBool(rule.isEnabled) && !isPendingDelete;
        if (!isRuleEnabled && !isPendingDelete && !runtimeBool(rule.isRunning)) continue;
        const rawTip = cleanHost(rule.targetIp), { targets: targetEps, failoverError } = await resolveRuleTargets(ruleId, rule, false, dnsWatches, isRuleEnabled), resTip = targetEps[0]?.resolvedIp || (rawTip ? await resolveTargetIpCached(rawTip, false) : ""), effTip = resTip || rawTip;
        const targets = targetEps.length ? targetEps : [{ rawIp: rawTip, resolvedIp: effTip, port: targetPort, addr: hostPort(effTip, targetPort) }];
        if (tunnelId > 0) {
          const isRealm = !!tunnel && isRealmTunnelMode(tunnel.mode), isJfTunnel = !!tunnel && isJustForwardTunnelProtocol(tunnel.mode), isGost = !!tunnel && isGostMode(tunnel);
          const entryIds = entryIdsByTid.get(tunnelId) || (tunnel ? [Number(tunnel.entryHostId || 0)] : []), exits = (tunnel ? activeExitsFor(tunnel, exitsByTid.get(tunnelId) || []) : []).filter((ep) => !hostTrafficExcluded(hostById.get(ep.hostId)));
          const routingExits = selectRoutingExitsForTunnel(exits, hostById, tunnel?.loadBalanceStrategy);
          const protoAllowed = !!tunnel && isTunnelProtocolEnabled(protoSettings, tunnel);
          if (isRuleEnabled && tunnel && !isReverseTunnel(tunnel) && runtimeBool(tunnel.isEnabled) && !isGost && !isRealm && !isJfTunnel) {
            throw new Error(`Unsupported tunnel mode "${String(tunnel.mode ?? "")}" for tunnel ${tunnelId}`);
          }
          const ready = !!tunnel && !isReverseTunnel(tunnel) && runtimeBool(tunnel.isEnabled) && (isGost || isRealm || isJfTunnel) && protoAllowed && entryIds.includes(logHostId) && !localTrafficExcluded && exits.length > 0;
          const emitTunnelRuleRemove = () => {
            const rProto = isRealm && !realmTunnelSupportsUdp(tunnel?.mode) ? "tcp" : protocol, rLimits = isRealm ? pickRateLimits(rule, tunnel, group, owner) : { inMbps: 0, outMbps: 0 }, rGuard = isRealm && (((blockHttp || runtimeBool(tunnel?.blockHttp) || blockSocks || runtimeBool(tunnel?.blockSocks) || blockTls || runtimeBool(tunnel?.blockTls)) && rProto !== "udp") || rLimits.inMbps > 0 || rLimits.outMbps > 0);
            const rDirectGuard = rGuard && rProto !== "tcp" && exits.length > 1 && isIpHashStrategy(tunnel?.loadBalanceStrategy);
            rawActions.push({ op: "remove", ruleId, tunnelId, forwardType: isJfTunnel ? "justforward" : isRealm ? "realm" : "gost", protocol, sourcePort, targetIp: effTip, targetPort, ...(isRealm ? { portForward: buildPortForwardSpec({ ruleId, tool: "realm", protocol: rProto, listenPort: rGuard && !rDirectGuard ? allocateGuardBackendPort(ruleId, new Set(reservedPorts)) : sourcePort, targetHost: effTip || "127.0.0.1", targetPort: targetPort || 1 }) } : {}), ...(isJfTunnel ? { portForward: buildPortForwardSpec({ ruleId, tool: "justforward", justforwardTcpMode: justForwardTunnelTcpMode(tunnel?.mode), protocol, listenPort: sourcePort, targetHost: effTip || "127.0.0.1", targetPort: targetPort || 1 }) } : {}) });
          };
          if (!isRuleEnabled || !ready) {
            if (isPendingDelete || runtimeBool(rule.isRunning) || ((isRealm || isJfTunnel) && isRuleEnabled && (localTrafficExcluded || !exits.length || !protoAllowed))) emitTunnelRuleRemove();
            continue;
          }
          if (failoverError) {
            if (quarantineLogs.allowValue(`tunnel-failover-targets:${logHostId}:${tunnelId}:${ruleId}`, failoverError, true)) {
              appendPanelLog("warn", `[AgentHeartbeat] quarantined tunnel rule=${ruleId} tunnel=${tunnelId} host=${logHostId} invalid failoverTargets: ${failoverError}`);
            }
            if (runtimeBool(rule.isRunning)) emitTunnelRuleRemove();
            continue;
          }
          if (sourcePort < 1 || sourcePort > 65535) throw new Error(`Rule ${ruleId} has invalid source port (${sourcePort})`);
          const proxyOpts = resolveRuleProxyProtocolOptions(rule, tunnel), limits = pickRateLimits(rule, tunnel, group, owner), ruleIface = normalizeNetworkInterface(rule.networkInterface || "") || hostIface;
          const [rHttp, rSocks, rTls] = [blockHttp || runtimeBool(tunnel?.blockHttp), blockSocks || runtimeBool(tunnel?.blockSocks), blockTls || runtimeBool(tunnel?.blockTls)];
          const commitTunnelRule = (actionFt: string, runFt: string, effProto: string, actionTip: string, actionTp: number, pf: PortForwardSpec | undefined, iface: string | undefined, guardObj: any) => {
            rawActions.push({ op: "apply", ruleId, tunnelId, forwardType: actionFt, protocol: effProto, sourcePort, targetIp: actionTip, targetPort: actionTp, networkInterface: iface || undefined, ...(pf ? { portForward: pf } : {}), ...(runtimeBool(rule.isRunning) ? {} : { reportStatus: true }) });
            activeRulesForLimits.push(rule); runningRules.push({ ruleId, tunnelId, sourcePort, targetIp: effTip, targetPort, protocol: effProto, forwardType: runFt });
            if (guardObj) guardRules.push(guardObj);
            emitTunnelProbe(rule, tunnel, group, exits.map((e) => e.hostId), rawTip || resTip);
          };
          if (isJfTunnel) {
            const rawDials = collectExitDials(ruleId, rule, tunnelId, tunnel, routingExits); if (!rawDials.length) continue;
            if (exits.length > JUSTFORWARD_MAX_BACKENDS_PER_RULE || rawDials.length > JUSTFORWARD_MAX_BACKENDS_PER_RULE || targets.length > JUSTFORWARD_MAX_BACKENDS_PER_RULE) {
              if (quarantineLogs.allowValue(`jf-tunnel-entry:${logHostId}:${tunnelId}:${ruleId}`, `${exits.length}:${rawDials.length}:${targets.length}`, true)) {
                appendPanelLog("warn", `[AgentHeartbeat] quarantined over-limit JustForward tunnel rule=${ruleId} tunnel=${tunnelId} host=${logHostId} exits=${exits.length} dials=${rawDials.length} targets=${targets.length} max=${JUSTFORWARD_MAX_BACKENDS_PER_RULE}`);
              }
              if (runtimeBool(rule.isRunning)) emitTunnelRuleRemove();
              continue;
            }
            if (targets.length > 1 && isTunnelRuleMultiTargetIpHashUnsupported({ tunnelMode: tunnel.mode, protocol, failoverEnabled: true, failoverStrategy: rule.failoverStrategy })) {
              if (quarantineLogs.allowValue(`jf-tunnel-udp-iphash:${logHostId}:${tunnelId}:${ruleId}`, `${protocol}:${rule.failoverStrategy}`, true)) {
                appendPanelLog("warn", `[AgentHeartbeat] quarantined unsupported JustForward UDP multi-target ip_hash rule=${ruleId} tunnel=${tunnelId} host=${logHostId} protocol=${protocol}`);
              }
              if (runtimeBool(rule.isRunning)) emitTunnelRuleRemove();
              continue;
            }
            const dials = await Promise.all(rawDials.map(async (d) => { const ip = (await resolveTargetIpCached(d.rawAddr, false)) || d.rawAddr; return { resolvedIp: ip, port: d.port, addr: hostPort(ip, d.port) }; }));
            const jfEntryIface = normalizeNetworkInterface(rule.networkInterface || ""), needInternalExitProxy = targets.length > 1 && isIpHashStrategy(rule.failoverStrategy) && protocol !== "udp";
            const jfPlan = compileJustForwardDataplanePlan({ ruleId, tunnelId, sourcePort, protocol, targets: dials, host: updatedHost, localHostSelfIps, primaryFamily: isIP(defaultTunnelHostAddress(updatedHost)), blockHttp: rHttp, blockSocks: rSocks, blockTls: rTls, proxyProtocolReceive: proxyOpts.proxyProtocolReceive, proxyProtocolSend: proxyOpts.proxyProtocolSend, proxyProtocolVersion: proxyOpts.proxyProtocolVersion, needInternalProxy: needInternalExitProxy, limits, interfaceName: jfEntryIface, balance: String(tunnel.loadBalanceStrategy || "round_robin"), udpExpectReply: runtimeBool(tunnel.udpExpectReply) });
            commitTunnelRule("justforward", "justforward", protocol, dials[0].resolvedIp, dials[0].port, jfPlan.portForward, jfEntryIface, jfPlan.guardRule); continue;
          }
          if (isRealm) {
            const dials = collectExitDials(ruleId, rule, tunnelId, tunnel, routingExits); if (!dials.length) continue;
            const tp = getRealmTp(tunnel), effProto = realmTunnelSupportsUdp(tunnel.mode) ? protocol : "tcp";
            const badTunStrat = dials.length > 1 && !isLoadBalanceStrategySupported("realm", tunnel.loadBalanceStrategy || "round_robin");
            const badRuleStrat = targets.length > 1 && !isLoadBalanceStrategySupported("realm", rule.failoverStrategy || "fallback");
            const badUdpIpHash = targets.length > 1 && isTunnelRuleMultiTargetIpHashUnsupported({ tunnelMode: tunnel.mode, protocol: effProto, failoverEnabled: true, failoverStrategy: rule.failoverStrategy });
            if (badTunStrat || badRuleStrat || badUdpIpHash) {
              if (quarantineLogs.allowValue(`tunnel-entry:${logHostId}:${tunnelId}:${ruleId}`, `${tunnel.loadBalanceStrategy}:${rule.failoverStrategy}:${effProto}:${badUdpIpHash}`, true)) {
                appendPanelLog("warn", `[AgentHeartbeat] quarantined incompatible Realm tunnel rule=${ruleId} tunnel=${tunnelId} host=${logHostId} tunnelStrategy=${String(tunnel.loadBalanceStrategy || "")} ruleStrategy=${String(rule.failoverStrategy || "")} protocol=${effProto}`);
              }
              if (runtimeBool(rule.isRunning)) emitTunnelRuleRemove();
              continue;
            }
            const useGuard = ((rHttp || rSocks || rTls) && effProto !== "udp") || limits.inMbps > 0 || limits.outMbps > 0;
            const needInternalRealm = needsInternalRealmExitProxy({ tunnelMode: tunnel.mode, protocol, targetCount: targets.length, strategy: rule.failoverStrategy });
            const realmUdpDirectGuard = useGuard && effProto !== "tcp" && dials.length > 1 && isIpHashStrategy(tunnel.loadBalanceStrategy);
            if (realmUdpDirectGuard) {
              const gp = planGuardAndBackendProxyProtocol({ useGuard: true, hasLocalBackend: false, receive: proxyOpts.proxyProtocolReceive, send: proxyOpts.proxyProtocolSend || needInternalRealm, version: proxyOpts.proxyProtocolVersion });
              commitTunnelRule("guard", "guard", effProto, dials[0].rawAddr, dials[0].port, undefined, ruleIface, buildGuardPayload({ ruleId, tunnelId, sourcePort, targetIp: dials[0].rawAddr, targetPort: dials[0].port, backendPort: 0, backendForwardType: "", protocol: effProto, blockHttp: effProto !== "udp" && rHttp, blockSocks: effProto !== "udp" && rSocks, blockTls: effProto !== "udp" && rTls, proxyProtocolReceive: gp.guardReceive, proxyProtocolSend: gp.guardSend, proxyProtocolVersion: gp.version, limits, backupTargets: dials.slice(1).map((d) => ({ targetIp: d.rawAddr, targetPort: d.port })), interfaceName: ruleIface, balance: "ip_hash" }));
              continue;
            }
            const gPort = useGuard ? allocateGuardBackendPort(ruleId, reservedPorts) : 0;
            const gp = planGuardAndBackendProxyProtocol({ useGuard, hasLocalBackend: useGuard, receive: proxyOpts.proxyProtocolReceive, send: proxyOpts.proxyProtocolSend, version: proxyOpts.proxyProtocolVersion, preserveClientIp: effProto !== "udp" && ((dials.length > 1 && isIpHashStrategy(tunnel.loadBalanceStrategy)) || needInternalRealm) });
            const extraRemotes = dials.slice(1).map((d) => hostPort(d.rawAddr, d.port));
            const pf = buildPortForwardSpec({ ruleId, tool: "realm", protocol: effProto, listenPort: useGuard ? gPort : sourcePort, bindIp: useGuard ? "127.0.0.1" : "", targetHost: dials[0].rawAddr, targetPort: dials[0].port, ...(extraRemotes.length ? { extraRemotes, balance: formatRealmBalance(tunnel.loadBalanceStrategy, dials.length) } : {}), interfaceName: ruleIface, proxyProtocolReceive: gp.backendReceive, proxyProtocolSend: gp.backendSend || needInternalRealm, proxyProtocolVersion: gp.version, rateLimitMbps: scalarMbps(limits), remoteTransport: tp.entryRemoteTransport });
            commitTunnelRule("realm", useGuard ? "guard" : "realm", effProto, dials[0].rawAddr, dials[0].port, pf, ruleIface, useGuard ? buildGuardPayload({ ruleId, tunnelId, sourcePort, targetIp: "127.0.0.1", targetPort: gPort, backendPort: gPort, backendForwardType: "realm", protocol: effProto, blockHttp: effProto !== "udp" && rHttp, blockSocks: effProto !== "udp" && rSocks, blockTls: effProto !== "udp" && rTls, proxyProtocolReceive: gp.guardReceive, proxyProtocolSend: gp.guardSend, proxyProtocolVersion: gp.version, limits }) : null); continue;
          }
          const gPlan = getGostPlan(tunnel, routingExits), exitNodes = gPlan.dialTargets.map((dt, idx) => ({ name: `exit-${ruleId}-${idx}`, addr: dt.addr, connector: gPlan.relay, dialer: { type: gPlan.mode, ...(gPlan.mux ? { metadata: gPlan.mux } : {}) } }));
          if (!exitNodes.length) continue;
          const badGostTunStrat = exitNodes.length > 1 && !isLoadBalanceStrategySupported("gost", tunnel.loadBalanceStrategy || "round_robin");
          const badGostRuleStrat = targets.length > 1 && !isLoadBalanceStrategySupported("gost", rule.failoverStrategy || "fallback");
          if (badGostTunStrat || badGostRuleStrat) {
            if (quarantineLogs.allowValue(`tunnel-entry:${logHostId}:${tunnelId}:${ruleId}`, `${tunnel.loadBalanceStrategy}:${rule.failoverStrategy}`, true)) {
              appendPanelLog("warn", `[AgentHeartbeat] quarantined incompatible GOST tunnel rule=${ruleId} tunnel=${tunnelId} host=${logHostId} tunnelStrategy=${String(tunnel.loadBalanceStrategy || "")} ruleStrategy=${String(rule.failoverStrategy || "")}`);
            }
            if (runtimeBool(rule.isRunning)) emitTunnelRuleRemove();
            continue;
          }
          if (!effTip || targetPort < 1 || targetPort > 65535) throw new Error(`Rule ${ruleId} is missing valid target address (${effTip}:${targetPort})`);
          const useGuard = (rHttp || rSocks || rTls) && protocol !== "udp", gPort = useGuard ? allocateGuardBackendPort(ruleId, reservedPorts) : 0;
          const preserveClientIp = (exitNodes.length > 1 && isIpHashStrategy(tunnel.loadBalanceStrategy)) || (targets.length > 1 && isIpHashStrategy(rule.failoverStrategy));
          const gostSplitUdp = useGuard && protocol === "both" && preserveClientIp;
          const gp = planGuardAndBackendProxyProtocol({ useGuard, hasLocalBackend: useGuard, receive: proxyOpts.proxyProtocolReceive, send: proxyOpts.proxyProtocolSend, version: proxyOpts.proxyProtocolVersion, preserveClientIp });
          const tp = gostTunnelProxyProtocolPlan({ entryReceive: gp.backendReceive, entrySend: gp.backendSend, exitReceive: proxyOpts.proxyProtocolExitReceive, exitSend: proxyOpts.proxyProtocolExitSend, version: gp.version });
          const limName = addLimiter(ruleId, limits), chainName = `chain-tunnel-${ruleId}`, retries = Math.max(0, exitNodes.length - 1), fastFail = shouldUseFastTunnelFailover(exitNodes.length) || targets.length > 1;
          gostChains.push({ name: chainName, hops: [{ name: `hop-tunnel-${ruleId}`, ...(exitNodes.length > 1 ? { selector: gostExitSelector(tunnel.loadBalanceStrategy || "round_robin") } : {}), nodes: exitNodes }] });
          for (const proto of forwardRuleProtocols(protocol, "both")) {
            // When ip_hash is active on GOST dual-protocol rules, Protocol Guard only inspects TCP while GOST binds UDP directly on :sourcePort so UDP ip_hash sees the real client IP.
            const svcAddr = useGuard && (!gostSplitUdp || proto === "tcp") ? `127.0.0.1:${gPort}` : `:${sourcePort}`;
            const hBase = { ...(proto === "tcp" && tp.entryHandler ? tp.entryHandler : {}), ...(targets.length > 1 ? { maxTries: targets.length } : {}) };
            gostServices.push({ name: `jf-${ruleId}-${proto}`, addr: svcAddr, handler: { type: proto, chain: chainName, ...(retries > 0 ? { retries } : {}), metadata: gostTunnelHandlerMetadata(Object.keys(hBase).length ? hBase : undefined) }, listener: buildGostRuleListener(proto), forwarder: buildGostForwarder(ruleId, proto, targets, rule.failoverStrategy), metadata: { ...(proto === "tcp" && tp.entryListener ? tp.entryListener : {}), ...(fastFail ? { dialTimeout: exitNodes.length > 1 ? "4s" : "8s" } : {}), ...(limName ? { "limiter.scope": "service" } : {}), enableStats: true, "observer.resetTraffic": false }, ...(limName ? { limiter: limName } : {}) });
          }
          const pf = buildPortForwardSpec({ ruleId, tool: "gost", protocol, listenPort: useGuard ? gPort : sourcePort, bindIp: useGuard ? "127.0.0.1" : "", targetHost: effTip, targetPort, interfaceName: ruleIface, proxyProtocolReceive: gp.backendReceive, proxyProtocolSend: gp.backendSend, proxyProtocolVersion: gp.version, rateLimitMbps: scalarMbps(limits) });
          commitTunnelRule("gost", useGuard && !gostSplitUdp ? "guard" : "gost", protocol, effTip, targetPort, pf, ruleIface, useGuard ? buildGuardPayload({ ruleId, tunnelId, sourcePort, targetIp: "127.0.0.1", targetPort: gPort, backendPort: gPort, backendForwardType: "gost", protocol: gostSplitUdp ? "tcp" : protocol, blockHttp: rHttp, blockSocks: rSocks, blockTls: rTls, proxyProtocolReceive: gp.guardReceive, proxyProtocolSend: gp.guardSend, proxyProtocolVersion: gp.version, limits }) : null); continue;
        }
        const rawFType = String(rule.forwardType || "").trim().toLowerCase();
        if (!(FORWARD_TYPES as readonly string[]).includes(rawFType)) throw new Error(`Unsupported forwardType "${String(rule.forwardType ?? "")}" for rule ${ruleId}`);
        const fType = rawFType as ForwardType;
        const allowed = isForwardProtocolEnabled(protoSettings, fType), ruleIface = normalizeNetworkInterface(rule.networkInterface || "") || hostIface, limits = pickRateLimits(rule, null, group, owner), proxyOpts = resolveRuleProxyProtocolOptions(rule, null), isJf = fType === "justforward";
        const willApply = isRuleEnabled && allowed && !(Number(rule.forwardGroupId || 0) > 0 && String(group?.groupMode || "") !== "port" && !rule.isForwardGroupTemplate && localTrafficExcluded);
        const useGuard = !isJf && (((blockHttp || blockSocks || blockTls) && protocol !== "udp") || (fType === "realm" && (limits.inMbps > 0 || limits.outMbps > 0))), isProc = fType === "gost" || fType === "realm" || fType === "socat";
        const realmDirectUdpGuard = fType === "realm" && useGuard && protocol !== "tcp" && targets.length > 1 && isIpHashStrategy(rule.failoverStrategy);
        const emitDirectRuleRemove = () => {
          const remGPort = useGuard && isProc && !realmDirectUdpGuard ? allocateGuardBackendPort(ruleId, new Set(reservedPorts)) : 0;
          const remSpec = buildPortForwardSpec({ ruleId, tool: fType, ...(isJf ? { justforwardTcpMode: rule.justforwardTcpMode } : {}), protocol, listenPort: remGPort > 0 ? remGPort : sourcePort, targetHost: effTip || "127.0.0.1", targetPort: targetPort || 1, bindIp: remGPort > 0 ? "127.0.0.1" : "", interfaceName: ruleIface });
          rawActions.push({ op: "remove", ruleId, forwardType: fType, protocol, sourcePort, targetIp: effTip, targetPort, networkInterface: ruleIface || undefined, portForward: remSpec });
        };
        if (!willApply) {
          if (isPendingDelete || runtimeBool(rule.isRunning) || (isRuleEnabled && !allowed)) emitDirectRuleRemove();
          continue;
        }
        if (failoverError) {
          if (quarantineLogs.allowValue(`direct-failover-targets:${logHostId}:${ruleId}`, failoverError, true)) {
            appendPanelLog("warn", `[AgentHeartbeat] quarantined direct rule=${ruleId} host=${logHostId} invalid failoverTargets: ${failoverError}`);
          }
          if (runtimeBool(rule.isRunning)) emitDirectRuleRemove();
          continue;
        }
        if (!effTip || targetPort < 1 || targetPort > 65535 || sourcePort < 1 || sourcePort > 65535) {
          throw new Error(`Rule ${ruleId} is missing valid source port or target address (sourcePort=${sourcePort}, target=${effTip}:${targetPort})`);
        }
        if ((fType === "gost" || fType === "realm") && targets.length > 1 && !isLoadBalanceStrategySupported(fType, rule.failoverStrategy || "fallback")) {
          if (quarantineLogs.allowValue(`direct-rule:${logHostId}:${ruleId}`, `${fType}:${rule.failoverStrategy}`, true)) {
            appendPanelLog("warn", `[AgentHeartbeat] quarantined incompatible direct rule=${ruleId} host=${logHostId} engine=${fType} strategy=${String(rule.failoverStrategy || "")} targets=${targets.length}`);
          }
          if (runtimeBool(rule.isRunning)) emitDirectRuleRemove();
          continue;
        }
        if (isJf && targets.length > JUSTFORWARD_MAX_BACKENDS_PER_RULE) {
          if (quarantineLogs.allowValue(`jf-direct-rule:${logHostId}:${ruleId}`, String(targets.length), true)) {
            appendPanelLog("warn", `[AgentHeartbeat] quarantined over-limit JustForward direct rule=${ruleId} host=${logHostId} targets=${targets.length} max=${JUSTFORWARD_MAX_BACKENDS_PER_RULE}`);
          }
          if (runtimeBool(rule.isRunning)) emitDirectRuleRemove();
          continue;
        }
        const jfDirect = isJf ? compileJustForwardDataplanePlan({ ruleId, tunnelId: 0, sourcePort, protocol, targets, host: updatedHost, localHostSelfIps, blockHttp, blockSocks, blockTls, proxyProtocolReceive: proxyOpts.proxyProtocolReceive, proxyProtocolSend: proxyOpts.proxyProtocolSend, proxyProtocolVersion: proxyOpts.proxyProtocolVersion, limits, interfaceName: ruleIface, balance: rule.failoverStrategy || "fallback", tcpFastOpen: runtimeBool(rule.tcpFastOpen), zeroCopy: runtimeBool(rule.zeroCopy), udpExpectReply: runtimeBool(rule.udpExpectReply) }) : null;
        const guardOwns = useGuard && (!isProc || realmDirectUdpGuard);
        const gPort = useGuard && !guardOwns ? allocateGuardBackendPort(ruleId, reservedPorts) : 0;
        const gp = isJf ? { guardReceive: false, guardSend: false, backendReceive: false, backendSend: false, version: proxyOpts.proxyProtocolVersion } : planGuardAndBackendProxyProtocol({ useGuard, hasLocalBackend: (fType === "gost" || fType === "realm") && gPort > 0, receive: proxyOpts.proxyProtocolReceive, send: proxyOpts.proxyProtocolSend, version: proxyOpts.proxyProtocolVersion, preserveClientIp: protocol !== "udp" && (fType === "gost" || fType === "realm") && targets.length > 1 && isIpHashStrategy(rule.failoverStrategy) });
        const extraRemotes = fType === "realm" && !guardOwns && targets.length > 1 ? targets.slice(1).map((t) => t.addr) : [];
        const spec = jfDirect ? jfDirect.portForward : guardOwns ? undefined : buildPortForwardSpec({ ruleId, tool: fType, protocol, listenPort: gPort > 0 ? gPort : sourcePort, targetHost: effTip, targetPort, ...(extraRemotes.length ? { extraRemotes, balance: formatRealmBalance(rule.failoverStrategy || "fallback", targets.length), autoFailback: runtimeBool(rule.autoFailback, true) } : {}), bindIp: gPort > 0 ? "127.0.0.1" : "", interfaceName: ruleIface, proxyProtocolReceive: gp.backendReceive, proxyProtocolSend: gp.backendSend, proxyProtocolVersion: gp.version, rateLimitMbps: scalarMbps(limits), tcpFastOpen: runtimeBool(rule.tcpFastOpen), zeroCopy: runtimeBool(rule.zeroCopy) });
        const gostSplitGuard = fType === "gost" && useGuard && protocol === "both" && targets.length > 1 && isIpHashStrategy(rule.failoverStrategy);
        if (fType === "gost") {
          const limName = addLimiter(ruleId, limits);
          for (const proto of forwardRuleProtocols(protocol, "both")) {
            const addr = gPort > 0 && (!gostSplitGuard || proto === "tcp") ? `127.0.0.1:${gPort}` : `:${sourcePort}`;
            const hMeta: Record<string, unknown> = { ...(proto === "tcp" && gp.backendSend ? gostProxyProtocolMetadata(gp.version) : {}), ...(targets.length > 1 ? { maxTries: targets.length } : {}) };
            gostServices.push({ name: `jf-${ruleId}-${proto}`, addr, handler: { type: proto, ...(Object.keys(hMeta).length ? { metadata: hMeta } : {}) }, listener: buildGostRuleListener(proto), forwarder: buildGostForwarder(ruleId, proto, targets, rule.failoverStrategy), metadata: { ...(proto === "tcp" && gp.backendReceive ? gostProxyProtocolMetadata(gp.version) : {}), ...(targets.length > 1 ? { dialTimeout: "8s" } : {}), ...(limName ? { "limiter.scope": "service" } : {}), enableStats: true, "observer.resetTraffic": false }, ...(limName ? { limiter: limName } : {}) });
          }
        }
        const fgHealth = fgHealthSpec(rule, group);
        rawActions.push({ op: "apply", ruleId, forwardType: guardOwns ? "guard" : fType, protocol, sourcePort, targetIp: effTip, targetPort, networkInterface: ruleIface || undefined, ...(spec ? { portForward: spec } : {}), ...(runtimeBool(rule.isRunning) ? {} : { reportStatus: true }) });
        activeRulesForLimits.push(rule);
        runningRules.push({ ruleId, sourcePort, targetIp: effTip, targetPort, protocol, forwardType: isJf ? "justforward" : (useGuard && !gostSplitGuard ? "guard" : fType), ...(fgHealth ? { forwardGroupHealth: fgHealth } : {}) });
        ruleLatencyProbes.push({ ruleId, targetIp: effTip, targetPort, method: normalizeRuleLatencyProbeMethod(rule.latencyProbeMethod || ruleLatencyProbeMethodForRule(rule)), ...(fgHealth ? { forwardGroupHealth: fgHealth } : {}) });
        if (jfDirect?.guardRule) guardRules.push(jfDirect.guardRule);
        else if (useGuard) guardRules.push(buildGuardPayload({ ruleId, tunnelId: 0, sourcePort, targetIp: gPort > 0 ? "127.0.0.1" : effTip, targetPort: gPort > 0 ? gPort : targetPort, backendPort: gPort, backendForwardType: gPort > 0 ? fType : "", protocol: gostSplitGuard ? "tcp" : protocol, blockHttp: protocol !== "udp" && blockHttp, blockSocks: protocol !== "udp" && blockSocks, blockTls: protocol !== "udp" && blockTls, proxyProtocolReceive: gp.guardReceive, proxyProtocolSend: gp.guardSend, proxyProtocolVersion: gp.version, limits, ...(realmDirectUdpGuard ? { backupTargets: targets.slice(1).map((t) => ({ targetIp: t.resolvedIp, targetPort: t.port })), interfaceName: ruleIface, balance: "ip_hash" } : {}) }));
      }
      const realmExitEps: RealmTunnelExitEndpoint[] = [];
      const electProbeExit = (exits: Array<{ hostId: number; primary: boolean }>) => { const avail = (hid: number) => isHostAvailableForTunnelRouting(hostById.get(hid)); const prim = exits.find((e) => e.primary); return prim && avail(prim.hostId) ? prim.hostId : exits.find((e) => avail(e.hostId))?.hostId ?? exits[0]?.hostId ?? 0; };
      const emitExitRuleProbes = (tunnel: any, exits: Array<{ hostId: number; primary: boolean }>, gatedExitRules: any[]) => { if (!exits.length || electProbeExit(exits) !== logHostId) return; const allowed = exits.map((e) => e.hostId); for (const r of gatedExitRules) if (!r.isForwardGroupTemplate && runtimeBool(r.isEnabled) && !runtimeBool(r.pendingDelete)) emitTunnelProbe(r, tunnel, Number(r.forwardGroupId || 0) > 0 ? groupsById.get(Number(r.forwardGroupId)) : null, allowed); };
      const activeHostTunnels: Array<{ tunnel: any; tid: number; exits: Array<{ hostId: number; listenPort: number; connectHost: string | null; primary: boolean; exitNodeId: number; origIdx: number }>; localExits: Array<{ hostId: number; listenPort: number; connectHost: string | null; primary: boolean; exitNodeId: number; origIdx: number }>; isEntry: boolean; isMultiExit: boolean; topoKey: string; isGost: boolean; isRealm: boolean; isJfTunnel: boolean; needExitRules: boolean }> = [];
      for (const tunnel of hostTunnels as any[]) {
        if (isReverseTunnel(tunnel) || !runtimeBool(tunnel.isEnabled)) continue;
        const isGost = isGostMode(tunnel), isRealm = !isGost && isRealmTunnelMode(tunnel.mode), isJfTunnel = !isGost && !isRealm && isJustForwardTunnelProtocol(tunnel.mode);
        if (!isGost && !isRealm && !isJfTunnel) throw new Error(`Unsupported tunnel mode "${String(tunnel.mode ?? "")}" for tunnel ${Number(tunnel.id || 0)}`);
        if (!isTunnelProtocolEnabled(protoSettings, tunnel)) continue;
        const tid = Number(tunnel.id), eIds = entryIdsByTid.get(tid) || [Number(tunnel.entryHostId || 0)], rawExits = activeExitsFor(tunnel, exitsByTid.get(tid) || []).map((ep, origIdx) => ({ ...ep, origIdx })), exits = rawExits.filter((e) => !hostTrafficExcluded(hostById.get(e.hostId))), localExits = localTrafficExcluded ? [] : exits.filter((e) => e.hostId === logHostId);
        if ((isGost || isRealm) && exits.length > 1 && !isLoadBalanceStrategySupported(isRealm ? "realm" : "gost", tunnel.loadBalanceStrategy || "round_robin")) {
          if (quarantineLogs.allowValue(`tunnel-exit:${logHostId}:${tid}`, `${tunnel.mode}:${tunnel.loadBalanceStrategy}`, true)) {
            appendPanelLog("warn", `[AgentHeartbeat] quarantined incompatible multi-exit tunnel=${tid} host=${logHostId} mode=${String(tunnel.mode || "")} strategy=${String(tunnel.loadBalanceStrategy || "")}`);
          }
          continue;
        }
        if (isJfTunnel && exits.length > JUSTFORWARD_MAX_BACKENDS_PER_RULE) {
          if (quarantineLogs.allowValue(`jf-tunnel-exit:${logHostId}:${tid}`, String(exits.length), true)) {
            appendPanelLog("warn", `[AgentHeartbeat] quarantined over-limit JustForward multi-exit tunnel=${tid} host=${logHostId} exits=${exits.length} max=${JUSTFORWARD_MAX_BACKENDS_PER_RULE}`);
          }
          continue;
        }
        const isEntry = eIds.includes(logHostId) && !localTrafficExcluded, isMultiExit = runtimeBool(tunnel.loadBalanceEnabled) && exitGroupUsesMultipleExits(tunnel.loadBalanceStrategy) && rawExits.length > 1, topoKey = tunnelProbeTopologyKey(tunnel, hopsByTid.get(tid) || [], rawExtraExitsByTid.get(tid) || []);
        activeHostTunnels.push({ tunnel, tid, exits, localExits, isEntry, isMultiExit, topoKey, isGost, isRealm, isJfTunnel, needExitRules: localExits.length > 0 && (isRealm || isJfTunnel || electProbeExit(exits) === logHostId) });
      }
      const exitRuleTids = activeHostTunnels.filter((t) => t.needExitRules).map((t) => t.tid), rawExitRules = exitRuleTids.length ? await db.getForwardRulesByTunnelIds(exitRuleTids) as any[] : [];
      const gatedExitRulesAll = rawExitRules.length ? await gateForwardRulesForRuntime(rawExitRules) : [], gatedExitRulesByTid = groupByNum(gatedExitRulesAll, (r) => Number(r.tunnelId || 0));
      if (gatedExitRulesAll.length) await loadGroups(Array.from(new Set(gatedExitRulesAll.map((r: any) => Number(r?.forwardGroupId || 0)))));
      const perRuleExitRids = activeHostTunnels.filter((t) => (t.isRealm || t.isJfTunnel) && t.localExits.length).flatMap((t) => (gatedExitRulesByTid.get(t.tid) || []).map((r: any) => Number(r?.id || 0)).filter((id) => id > 0));
      const realmExitMap = new Map<string, number>((perRuleExitRids.length ? await db.getForwardRuleTunnelExitsByRuleIds(perRuleExitRids) as any[] : []).map((m) => [`${Number(m.ruleId)}:${Number(m.exitHostId)}`, Number(m.tunnelExitPort || 0)]));
      const exitDnsQueue: Array<{ host: string; force: boolean }> = [];
      for (const it of activeHostTunnels) {
        if ((!it.isJfTunnel && !it.isRealm) || !it.localExits.length) continue;
        if (it.isJfTunnel) for (const ep of it.localExits) { const d = selectTunnelDialAddress(ep.primary ? it.tunnel : { ...it.tunnel, connectHost: ep.connectHost }, updatedHost); if (isHostname(d)) exitDnsQueue.push({ host: d, force: forceReconcile }); }
        for (const er of gatedExitRulesByTid.get(it.tid) || []) if (!er.isForwardGroupTemplate && runtimeBool(er.isEnabled) && !runtimeBool(er.pendingDelete)) collectRuleTargetDns(er, forceReconcile, reportedDnsChanged, exitDnsQueue);
      }
      if (exitDnsQueue.length) await prefetchDnsHostnames(exitDnsQueue);
      for (const { tunnel, tid, exits, localExits, isEntry, isMultiExit, topoKey, isGost, isRealm, isJfTunnel } of activeHostTunnels) {
        if (isGost) {
          const mode = gostTunnelTransportType(tunnel.mode), mux = gostMuxKeepaliveMetadata(mode);
          for (const ep of localExits) if (ep.listenPort > 0) tunnelGostServices.push({ name: `jf-tunnel-exit-${tid}-${ep.listenPort}`, addr: `:${ep.listenPort}`, handler: planGostTunnelExitRelay({ tunnelId: tid, secretSeed: tunnelSecretSeed(tunnel), mode }), listener: { type: mode, ...(mux ? { metadata: mux } : {}) }, metadata: { dialTimeout: "6s" } });
          if (localExits.length && electProbeExit(exits) === logHostId) emitExitRuleProbes(tunnel, exits, gatedExitRulesByTid.get(tid) || []);
        } else if ((isJfTunnel || isRealm) && localExits.length) {
          const tp = isRealm ? getRealmTp(tunnel) : null;
          for (const ep of localExits) if (ep.listenPort > 0) {
            if (isJfTunnel) rawActions.push({ op: "apply", statusType: "tunnel", ruleId: 0, tunnelId: tid, forwardType: "justforward-tunnel-probe", protocol: "both", sourcePort: ep.listenPort, reportStatus: true });
            else realmExitEps.push({ listenPort: ep.listenPort, remoteAddr: "127.0.0.1:9", listenTransport: tp!.exitListenTransport, useUdp: tp!.supportsUdp });
          }
          const gatedExitRules = gatedExitRulesByTid.get(tid) || [], validExitRules: any[] = [];
          for (const er of gatedExitRules as any[]) {
            if (er.isForwardGroupTemplate || !runtimeBool(er.isEnabled) || runtimeBool(er.pendingDelete)) continue;
            const { targets: tgs, failoverError: erFailoverErr } = await resolveRuleTargets(Number(er.id), er, false, dnsWatches, true);
            if (erFailoverErr) {
              if (quarantineLogs.allowValue(`exit-failover-targets:${logHostId}:${tid}:${Number(er.id)}`, erFailoverErr, true)) {
                appendPanelLog("warn", `[AgentHeartbeat] quarantined exit rule=${Number(er.id)} tunnel=${tid} host=${logHostId} invalid failoverTargets: ${erFailoverErr}`);
              }
              continue;
            }
            if (!tgs.length) continue;
            const erProto = normalizeForwardRuleProtocol(er.protocol, "both"), erProxy = resolveRuleProxyProtocolOptions(er, tunnel), erProxySend = Boolean(erProxy.proxyProtocolSend);
            let emittedExitEp = false;
            for (const ep of localExits) {
              const port = ep.primary ? Number(er.tunnelExitPort || 0) : Number(realmExitMap.get(`${Number(er.id)}:${logHostId}`) || 0); if (port <= 0 || port === ep.listenPort) continue;
              if (isJfTunnel) {
                if (tgs.length > JUSTFORWARD_MAX_BACKENDS_PER_RULE) {
                  if (quarantineLogs.allowValue(`jf-exit-rule:${logHostId}:${tid}:${Number(er.id)}`, String(tgs.length), true)) {
                    appendPanelLog("warn", `[AgentHeartbeat] quarantined over-limit JustForward exit rule=${Number(er.id)} tunnel=${tid} host=${logHostId} targets=${tgs.length} max=${JUSTFORWARD_MAX_BACKENDS_PER_RULE}`);
                  }
                  continue;
                }
                if (tgs.length > 1 && isTunnelRuleMultiTargetIpHashUnsupported({ tunnelMode: tunnel.mode, protocol: erProto, failoverEnabled: true, failoverStrategy: er.failoverStrategy })) {
                  if (quarantineLogs.allowValue(`jf-exit-udp-iphash:${logHostId}:${tid}:${Number(er.id)}`, `${erProto}:${er.failoverStrategy}`, true)) {
                    appendPanelLog("warn", `[AgentHeartbeat] quarantined unsupported JustForward UDP multi-target ip_hash exit rule=${Number(er.id)} tunnel=${tid} host=${logHostId} protocol=${erProto}`);
                  }
                  continue;
                }
                const erNeedInternalProxy = tgs.length > 1 && isIpHashStrategy(er.failoverStrategy) && erProto !== "udp", exitRuleId = makeJustForwardExitRuleId(Number(er.id));
                const rawEpDial = selectTunnelDialAddress(ep.primary ? tunnel : { ...tunnel, connectHost: ep.connectHost }, updatedHost), resolvedEpDial = rawEpDial && isIP(rawEpDial) === 0 ? ((await resolveTargetIpCached(rawEpDial, false)) || rawEpDial) : rawEpDial;
                const exitPlan = compileJustForwardDataplanePlan({ ruleId: exitRuleId, tunnelId: tid, sourcePort: port, protocol: erProto, targets: tgs, host: updatedHost, localHostSelfIps, primaryFamily: isIP(resolvedEpDial), blockHttp, blockSocks, blockTls, proxyProtocolReceive: false, proxyProtocolSend: erProxySend, guardProxyReceive: erProxySend || erNeedInternalProxy, guardProxySend: erProxySend, proxyProtocolVersion: erProxy.proxyProtocolVersion, needInternalProxy: erNeedInternalProxy, limits: { inMbps: 0, outMbps: 0 }, rateLimitMbps: 0, interfaceName: "", balance: String(er.failoverStrategy || "fallback"), udpExpectReply: runtimeBool(er.udpExpectReply) });
                rawActions.push({ op: "apply", ruleId: exitRuleId, tunnelId: tid, forwardType: "justforward", protocol: erProto, sourcePort: port, targetIp: tgs[0].resolvedIp, targetPort: tgs[0].port, portForward: exitPlan.portForward, reportStatus: false });
                if (exitPlan.guardRule) guardRules.push(exitPlan.guardRule);
                emittedExitEp = true;
              } else {
                const badRealmExitStrat = tgs.length > 1 && !isLoadBalanceStrategySupported("realm", er.failoverStrategy || "fallback");
                const badRealmExitUdpIpHash = tgs.length > 1 && isTunnelRuleMultiTargetIpHashUnsupported({ tunnelMode: tunnel.mode, protocol: erProto, failoverEnabled: true, failoverStrategy: er.failoverStrategy });
                if (badRealmExitStrat || badRealmExitUdpIpHash) {
                  if (quarantineLogs.allowValue(`realm-exit-rule:${logHostId}:${tid}:${Number(er.id)}`, `${er.failoverStrategy}:${erProto}:${badRealmExitUdpIpHash}`, true)) {
                    appendPanelLog("warn", `[AgentHeartbeat] quarantined incompatible Realm exit rule=${Number(er.id)} tunnel=${tid} host=${logHostId} strategy=${String(er.failoverStrategy || "")} protocol=${erProto}`);
                  }
                  continue;
                }
                const extras = tgs.slice(1).map((t) => t.addr), erNeedInternalProxy = needsInternalRealmExitProxy({ tunnelMode: tunnel.mode, protocol: er.protocol, targetCount: tgs.length, strategy: er.failoverStrategy }), epNoTcp = tp!.supportsUdp && erProto === "udp", epUseUdp = tp!.supportsUdp && erProto !== "tcp";
                realmExitEps.push({ listenPort: port, remoteAddr: tgs[0].addr, ...(extras.length ? { extraRemotes: extras, balance: formatRealmBalance(er.failoverStrategy || "fallback", tgs.length), ...(runtimeBool(er.autoFailback, true) ? {} : { autoFailback: false }) } : {}), listenTransport: tp!.exitListenTransport, ...(epNoTcp ? { noTcp: true } : {}), useUdp: epUseUdp, acceptProxy: !epNoTcp && (erProxySend || erNeedInternalProxy), sendProxy: !epNoTcp && erProxySend, sendProxyVersion: erProxy.proxyProtocolVersion });
                emittedExitEp = true;
              }
            }
            if (emittedExitEp) validExitRules.push(er);
          }
          emitExitRuleProbes(tunnel, exits, validExitRules);
        }
        if (isEntry) {
          const m = normalizeLinkProbeMethod(tunnel.probeMethod || "ping_tcp");
          for (const ep of (isMultiExit ? exits : exits.slice(0, 1))) {
            const eh = hostById.get(ep.hostId), addr = selectTunnelDialAddress(ep.primary ? tunnel : { ...tunnel, connectHost: ep.connectHost }, eh);
            if (addr && ep.listenPort > 0) tunnelProbes.push({ tunnelId: tid, targetIp: addr, targetPort: ep.listenPort, protocol: m, method: m, ...(isMultiExit ? { seriesKey: ep.primary ? "primary" : `exit-${ep.origIdx + 1}`, seriesLabel: String(eh?.name || (ep.primary ? "主出口" : `出口 ${ep.origIdx + 1}`)) } : {}), topologyKey: topoKey });
          }
        }
      }
      const byName = (a: { name?: string }, b: { name?: string }) => String(a?.name || "").localeCompare(String(b?.name || ""));
      gostServices.sort(byName); gostChains.sort(byName); gostLimiters.sort(byName); tunnelGostServices.sort(byName);
      const gostSync = { op: "apply", statusType: "runtime", ruleId: 0, forwardType: "gost-runtime-sync", reportStatus: true, forceRuntimeSync: false, managedConfigs: [managedCfg(RUNTIME_CONFIG_PATH, JSON.stringify({ services: gostServices, chains: gostChains, limiters: gostLimiters, api: gostRuntimeApiConfig(GOST_SVC) }), "json", GOST_SVC), managedCfg(TUNNEL_RUNTIME_CONFIG_PATH, JSON.stringify({ services: tunnelGostServices, api: gostRuntimeApiConfig(TUNNEL_GOST_SVC) }), "json", TUNNEL_GOST_SVC)] };
      const realmSync = { op: "apply", statusType: "runtime", ruleId: 0, forwardType: "realm-tunnel-sync", reportStatus: true, forceRuntimeSync: false, managedConfigs: [managedCfg(REALM_TUNNEL_EXIT_CONFIG_PATH, renderRealmTunnelExitToml(realmExitEps), "toml", REALM_EXIT_SVC)] };
      if (!realmExitEps.length && tunnelGostServices.length) rawActions.push(realmSync, gostSync); else rawActions.push(gostSync, realmSync);
      const maxIPsOf = (uid: number) => Number(ownerById.get(uid)?.maxIPs || 0), maxConnsOf = (uid: number) => Number(ownerById.get(uid)?.maxConnections || 0);
      rawActions.push(
        runtimeBool(req.body?.portAccessLimitsSupported) && !runtimeBool(req.body?.ipAccessLimitsSupported)
          ? mkLimitAction("port-access-limit-sync", "tcp", "portAccessLimits", collectUserLimits(activeRulesForLimits, maxIPsOf, true).map(({ userId, limit, tcpPorts }) => ({ userId, maxIPs: limit, ports: tcpPorts })))
          : mkLimitAction("ip-access-limit-sync", "both", "ipAccessLimits", collectUserLimits(activeRulesForLimits, maxIPsOf).map(({ userId, limit, tcpPorts, udpPorts }) => ({ userId, maxIPs: limit, tcpPorts, udpPorts }))),
        mkLimitAction("connection-limit-sync", "both", "connectionLimits", collectUserLimits(activeRulesForLimits, maxConnsOf).map(({ userId, limit, tcpPorts, udpPorts }) => ({ userId, maxConnections: limit, tcpPorts, udpPorts }))),
      );
      const forwardGroupProbes: any[] = [];
      for (const chain of (fgProbeTopology as any)?.chainGroups || []) { const tk = forwardGroupProbeTopologyKey(Number(chain.groupId), chain.probes || []); for (const p of chain.probes || []) if (Number(p.fromHostId) === logHostId) { const m = normalizeLinkProbeMethod(p.method || "tcp"); forwardGroupProbes.push({ groupId: Number(chain.groupId), memberId: 0, probeType: "chain", targetIp: String(p.targetIp || ""), targetPort: Number(p.targetPort || 0), method: m, hopIndex: Number(p.hopIndex || 0), hopCount: Math.max(1, Number(p.hopCount || 1)), probeKey: `group-chain:${Number(chain.groupId)}:${Number(p.hopIndex || 0)}:${String(p.targetIp || "")}:${Number(p.targetPort || 0)}:${m}`, topologyKey: tk }); } }
      for (const p of (fgProbeTopology as any)?.chinaHealthProbes || []) forwardGroupProbes.push({ groupId: Number(p.groupId), memberId: Number(p.memberId || 0), probeType: "china", targetIp: String(p.targetIp || ""), targetPort: Number(p.targetPort || 0), method: "tcp", hopIndex: 0, hopCount: 1, failoverSeconds: Number(p.failoverSeconds || 60), recoverSeconds: Number(p.recoverSeconds || 120), probeKey: `group-china:${Number(p.groupId)}:${Number(p.memberId || 0)}:${String(p.targetIp || "")}:${Number(p.targetPort || 0)}` });
      for (const p of (fgProbeTopology as any)?.entryHealthProbes || []) forwardGroupProbes.push({ groupId: Number(p.groupId), memberId: Number(p.memberId || 0), probeType: "entry", targetIp: "", targetPort: 0, method: "self", hopIndex: 0, hopCount: 1, failoverSeconds: Number(p.failoverSeconds || 60), recoverSeconds: Number(p.recoverSeconds || 120), probeKey: `group-entry:${Number(p.groupId)}:${Number(p.memberId || 0)}` });
      const sanitized = rawActions.map(sanitizeStructuredAgentAction), desiredStateHash = stableDesiredStateHash(sanitized);
      const compiledSections: Record<SectionName, any[]> = { runningRules, ruleLatencyProbes, tunnelProbes, forwardGroupProbes, guardRules, dnsWatch: Array.from(dnsWatches.values()) };
      const gatedRuleById = new Map<number, any>(gatedRules.map((r: any) => [Number(r.id), r]));
      const issuedAt = Date.now(), configRevision = nextHostConfigRevision(logHostId, desiredStateHash, { floorRevision: revisionFloor, reportedReceivedRevision: reportedRecRev, reportedReceivedHash: reportedRecHash, reportedAppliedHash: reportedAppHash });
      const orderedActions = sanitized.map((a) => ({ ...a, issuedAt, configRevision, configHash: desiredStateHash }));
      const selfTests = await claimPendingSelfTestsForAgent({ pendingTests: pendingTests as any[], markRunning: (id) => db.markForwardTestRunning(id), resolveRule: async (id) => gatedRuleById.get(id) || await db.getForwardRuleById(id) });
      const lookingGlassTests = takeLookingGlassAgentTasks(logHostId), iperf3Tasks = takeIperf3AgentTasks(logHostId), linkSpeedTasks = takeLinkSpeedTasks(logHostId);
      const tcpingRequested = hasHostTcpingRequest(logHostId); if (tcpingRequested) clearHostTcpingRequest(logHostId);
      const hasInteractive = !!(lookingGlassTests.length || iperf3Tasks.length || linkSpeedTasks.length || selfTests.length || tcpingRequested || hasQueuedLookingGlassAgentTasks(logHostId) || hasQueuedIperf3AgentTasks(logHostId) || hasQueuedLinkSpeedTasks(logHostId));
      const prevSig = desiredStateSendCache.get(logHostId)?.signature, sendDesired = shouldSendDesiredState(logHostId, desiredStateHash, forceReconcile, issuedAt);
      if (sendDesired && prevSig !== desiredStateHash) {
        for (const a of orderedActions) agentStatusOrderGuard.expect(agentStatusOrderingKey(logHostId, a), a.issuedAt, issuedAt);
        if (orderedActions.some((a) => a.forwardType === "justforward-tunnel-probe")) {
          agentStatusOrderGuard.expect(agentStatusOrderingKey(logHostId, { statusType: "runtime", forwardType: "justforward-tunnel-sync" }), issuedAt, issuedAt);
        }
      }
      const desiredState = sendDesired ? { version: 1, issuedAt, configRevision, configHash: desiredStateHash, actions: orderedActions } : undefined;
      const stateSections = buildStateSections(compiledSections, req.body?.stateSignatures), panelUrlUpdate = evaluateAgentHeartbeatPanelUrl({ host, reportedPanelUrl: req.body?.panelUrl, configuredPanelUrl: allSettings.panelPublicUrl || "" });
      const idleNextInterval = selectAgentHeartbeatInterval({ requestLocalState: false, hasInteractiveTasks: false, metricsWatching }), nextInterval = selectAgentHeartbeatInterval({ requestLocalState: false, hasInteractiveTasks: hasInteractive, metricsWatching });
      if (!agentUpgrade && !panelUrlUpdate && !hasInteractive && planEpoch === getHostTopologyEpoch(logHostId)) {
        const steadyAck = buildSteadyHeartbeatAck({ stateSignatures: stateSections.signatures, idleNextInterval }, metricsWatching, strictHostTraffic);
        agentStableHeartbeatPlanCache.remember(logHostId, { plannedAt: issuedAt, topologyEpoch: planEpoch, taskQueueFlags: metricsWatching ? 1 : 0, configRevision, desiredStateHash, localStateSignature: "", stateSignatures: stateSections.signatures, agentVersion: effectiveAgentVersion, agentBootId, agentProcessStartedAt: 0, defaultNetworkInterface: hostIface, reportedPanelUrl, idleNextInterval, steadyAckPayload: steadyAck.payload, steadyAckJson: steadyAck.json });
        if (cacheKey) setBoundedMapValue(steadyHostAuthCache, cacheKey, { host: updatedHost, epoch: planEpoch, persistedAt: now }, HOST_CACHE_MAX);
      }
      res.json({ success: true, actions: [], desiredState, selfTests, ...stateSections.payload, stateSignatures: stateSections.signatures, lookingGlassTests, iperf3Tasks, linkSpeedTasks, agentUpgrade, forceTcping: tcpingRequested, nextInterval, requestLocalState: false, compactReports: true, presenceSupported: true, metricsOnly: metricsWatching && !hasInteractive && !desiredState, ...(metricsWatching ? { trafficReportInterval: 10 } : {}), ...(strictHostTraffic ? { strictHostTraffic: true } : {}), ...(panelUrlUpdate ? { panelUrlUpdate } : {}) });
    } catch (err) { if (respondIfDatabaseUnavailable(err, res)) return; console.error(`[Agent Heartbeat] Error host=${logHostId || "-"}:`, err); res.status(500).json({ error: "Internal server error" }); }
    finally { releaseGate?.(); }
  });
}
