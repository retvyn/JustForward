import { isIP } from "node:net";
import { and, asc, desc, eq, inArray, isNotNull, isNull, notInArray, or, sql } from "drizzle-orm";
import { forwardGroupEvents, forwardGroupLatencyStats, forwardGroupMembers, forwardGroups, forwardRules, hosts, tunnels, userForwardGroupPermissions, type InsertForwardGroup, type InsertForwardGroupMember } from "../../drizzle/schema";
import { pushAgentRefresh } from "../agentEvents";
import { getPresenceCapableHostLivenessSnapshot, isPresenceCapableHostConfirmedOffline } from "../agentFastLiveness";
import { invalidateAgentDesiredStateCache } from "../agentHeartbeatRoute";
import { appendPanelLog } from "../_core/panelLogger";
import { forwardGroupDdnsHostValue, normalizeForwardGroupRecordType, type ForwardGroupRecordType } from "../../shared/forwardGroupDdns";
import { afterDatabaseCommit, afterDatabaseTransactionSettled, executeRaw, getDb, insertAndGetId, isDatabaseTransactionActive, nowDate, queryRaw, registerDatabaseCloseHook, withDatabaseTransaction } from "../dbRuntime";
import { clearLinkAccessScopeCache } from "../linkAccessView";
import { displayQueries } from "../displayQueryCache";
import { dashboardSummaries } from "../backgroundSummaryCache";
import { inList, quoteIdentifier as q } from "../dbCompat";
import { pageResult, pageWindowForTotal, type PageRequest } from "../../shared/pagination";
import { deleteExpiredHistoryRows } from "./historyRetention";
import { createForwardRule, getForwardGroupChildRules, getForwardGroupChildRulesForMember, getForwardGroupChildRulesForTemplate, getForwardGroupTemplateRules, getForwardRuleById, getForwardRulesByTunnel, markForwardRulePendingDelete, updateForwardRule } from "./forwardRuleRepository";
import { getHostById, getHosts, getHostsByIds, HOST_ONLINE_TTL_MS, isFreshHostHeartbeat } from "./hostRepository";
import { disableForwardRulesByTunnel, ensureTunnelListenerPortPolicy, findAvailablePort, getTunnelById, getTunnelExitNodes, getTunnelHops, getTunnels, getTunnelsByIds, getUsedPortsOnHost, isPortUsedOnHost, reconcileForwardRuleTunnelExits, reserveTunnelExitPort, resetForwardRulesByTunnel, restoreForwardRulesByTunnel, syncTunnelExitGroupEndpoints, updateTunnel, usesSharedGostTunnelListener, usesSharedTunnelPrimaryListener } from "./tunnelRepository";
import { combineHostPortPolicyWithRange, combinePortPolicies, isPortAllowedByPolicy, portPolicyErrorMessage, portPolicyFrom, type PortPolicy } from "../portPolicy";
import { clearTunnelRuntimeStatus } from "../tunnelRuntimeStatus";
import { linkProbeMethodForProtocol, type LinkProbeMethod } from "@shared/latencyProbe";
import { ForwardGroupEvaluationQueue, ForwardGroupHealthRecheckScheduler, FORWARD_GROUP_AGENT_HEALTH_FRESHNESS_TTL_MS, forwardGroupChinaHealthStateAt } from "../forwardGroupHealthRecheck";
import { withKeyedTaskLock } from "../keyedTaskLock";
import { releaseHostPortReservations, reserveAvailableHostPort, reserveSpecificHostPort, type HostPortReservation } from "../portReservations";
import { repairPortForwardRuleHostReferences } from "../portForwardRuleHosts";
import { summarizeForwardGroupRuntime } from "../forwardGroupRuntimeStatus";
import { summarizePortEntryRuntime } from "../portEntryRuntime";
import { nextPortEntrySyncDiagnostic } from "../../shared/portEntryDiagnostics";
import { missingPortForwardToolMessage, MissingPortForwardToolError, portForwardToolPreflight } from "../portForwardToolPreflight";
import { chunkedQuery, groupByNum, inChunks, likeExpr, likePattern, rowBool as dbBool, rowDate, searchTokens, sqlBool, touchTopology, uniquePositiveIds, validInt32Token } from "./repositoryUtils";
import { normalizeExitGroupStrategy } from "@shared/exitStrategy";
import { MAX_FORWARD_GROUP_MEMBERS, forwardGroupRouteMembers } from "../../shared/forwardGroup";
import { getLastAuthenticatedAgentActivity } from "../agentActivity";
import { setBoundedMapValue } from "../boundedCache";
import { buildForwardChainProbeResult } from "../forwardChainManualProbe";
import { isProxyProtocolTunnelMode } from "../gostProxyProtocol";
import { isHostPortExternallyOccupied } from "../hostOccupiedPorts";
import { assertNoDirectSelfForwardLoop } from "../directForwardLoop";
import { hostTrafficExcluded } from "../../shared/hostTrafficPolicy";
import { getTrafficExcludedHostIds } from "../hostTrafficPolicy";
import { planTunnelTrafficParticipation } from "../hostTrafficRuntimePlan";
import { isTunnelRelayFailover } from "../../shared/tunnelRelay";
import { runForwardGroupFailover, runForwardGroupFailoverByIds } from "./forwardGroupFailoverDdns";

export { dbBool };
export type ForwardGroupMemberInput = { memberType: "host" | "tunnel"; hostId?: number | null; tunnelId?: number | null; connectHost?: string | null; priority?: number; isEnabled?: boolean };
type ForwardGroupRuleConfig = { sourcePort: number; protocol?: "tcp" | "udp" | "both" | string | null; excludeTemplateRuleId?: number | null };
type SyncForwardGroupRulesOptions = { validatePorts?: boolean; createMissing?: boolean; preserveRuntime?: boolean; deferRefresh?: boolean; templateRuleId?: number; preservePendingRuntime?: boolean };
type ForwardGroupSyncResources = { hosts: Map<number, Awaited<ReturnType<typeof getHostById>>>; tunnels: Map<number, any>; childByMemberTemplate?: Map<string, any> };
type ForwardGroupMode = "port" | "failover" | "chain" | "entry" | "exit";
export type ForwardGroupFailoverOptions = { forcePriority?: boolean; forceSync?: boolean; manual?: boolean; suppressSwitchNotify?: boolean; skipRuleSync?: boolean };
export type MemberAgentLiveness = { hostId: number; available: boolean; trafficExcluded: boolean; failureSince: Date | null; lastOfflineAt: number | null; signature: string };
export type ForwardGroupListQuery = PageRequest & { allowedGroupIds?: number[]; groupMode: ForwardGroupMode; search?: string };
export type ForwardGroupChainProbe = { groupId: number; fromHostId: number; targetIp: string; targetPort: number; method: LinkProbeMethod; hopIndex: number; hopCount: number; hopLabel: string; routeLabel: string; runtimeDependent: boolean };
type ForwardGroupChainProbeOptions = { includeFinalTarget?: boolean; templateRule?: any; method?: LinkProbeMethod; sourcePort?: number; listenerPorts?: ReadonlyMap<string, number> };
export type ForwardGroupChinaHealthProbe = { groupId: number; memberId: number; fromHostId: number; targetIp: string; targetPort: number; method: "tcp"; probeType: "china"; failoverSeconds: number; recoverSeconds: number };
export type ForwardGroupEntryHealthProbe = { groupId: number; memberId: number; fromHostId: number; targetIp: ""; targetPort: 0; method: "self"; probeType: "entry"; failoverSeconds: number; recoverSeconds: number };
export type ForwardGroupProbeTopologyForHost = { chainGroups: Array<{ groupId: number; probes: ForwardGroupChainProbe[] }>; chinaHealthProbes: ForwardGroupChinaHealthProbe[]; entryHealthProbes: ForwardGroupEntryHealthProbe[] };
class PortEntryConfigurationError extends Error {}

const FORWARD_GROUP_ORDER = [asc(forwardGroups.sortOrder), desc(forwardGroups.createdAt), desc(forwardGroups.id)] as const;
const MAIN_BACKUP_GOST_MODES = new Set(["tls", "wss", "tcp", "mtls", "mwss", "mtcp", "realm_tls", "realm_wss", "realm_ws", "realm_tcp", "jf_sockmap", "jf_tc_l4"]);
const CHILD_NUM_KEYS = ["hostId", "sourcePort", "targetPort", "tunnelId", "tunnelExitPort", "forwardGroupId", "forwardGroupRuleId", "forwardGroupMemberId", "proxyProtocolVersion", "failoverSeconds", "recoverSeconds", "gostRelayPort", "udpOverTcpPort"] as const;
const CHILD_STR_KEYS = ["forwardType", "justforwardTcpMode", "protocol", "gostMode", "gostRelayHost", "targetIp", "failoverStrategy", "failoverTargets", "protocolBlockReason"] as const;
const CHILD_BOOL_KEYS = ["proxyProtocolReceive", "proxyProtocolSend", "proxyProtocolExitReceive", "proxyProtocolExitSend", "tcpFastOpen", "zeroCopy", "udpOverTcp", "failoverEnabled", "autoFailback", "isEnabled", "disabledByGroup", "disabledByTunnel", "disabledByUser", "isForwardGroupTemplate", "blockHttp", "blockSocks", "blockTls"] as const;

const numOrNull = (v: unknown) => { const n = Number(v || 0); return Number.isFinite(n) && n > 0 ? n : null; };
const strOrNull = (v: unknown) => String(v || "").trim() || null;
const normFt = (v: unknown, fb = "iptables") => String(v || "").trim().toLowerCase() || fb;
const normProto = (p: unknown): "tcp" | "udp" | "both" => { const t = String(p || "both").toLowerCase(); return t === "tcp" || t === "udp" ? t : "both"; };
const isCollectionMode = (m: ForwardGroupMode) => m === "entry" || m === "exit";
const supportsChinaHealth = (m: ForwardGroupMode) => m === "failover" || m === "entry";
const entryAddr = (h: any) => String(h?.entryIp || h?.ipv4 || h?.ipv6 || h?.ip || "").trim();
const privAddr = (h: any) => String(h?.tunnelEntryIp || "").trim();
const ipv6Addr = (h: any) => String(h?.ipv6 || "").trim();
const hostLabel = (h: any, fb = "") => String(h?.name || fb || (Number(h?.id || 0) > 0 ? `主机${Number(h.id)}` : "")).trim();
const isSafeAddr = (v: string) => { const t = v.trim(); return !!t && t.length <= 253 && !/[\s'"<>]/.test(t); };
const stripBrackets = (v: unknown) => { const t = String(v || "").trim(); return t.startsWith("[") && t.endsWith("]") ? t.slice(1, -1).trim() : t; };
const addrKey = (v: unknown) => stripBrackets(v).toLowerCase();
const chainListenerKey = (mid: unknown, hid: unknown) => `${Number(mid || 0)}:${Number(hid || 0)}`;
const clampedMs = (raw: unknown, fb: number) => Math.max(10, Number.isFinite(Number(raw || fb)) ? Number(raw || fb) : fb) * 1000;
const syncHostById = (hid: number, res?: ForwardGroupSyncResources) => (res ? res.hosts.get(hid) : getHostById(hid));
const matchAltAddr = (raw: string, host: any) => { const p = privAddr(host), v6 = ipv6Addr(host); return raw && p && raw === p ? p : raw && v6 && raw === v6 ? v6 : null; };
const runtimeFieldEq = (cur: unknown, next: unknown) => next === null ? (cur === null || cur === undefined || cur === "") : typeof next === "number" ? Number(cur || 0) === next : typeof next === "boolean" ? dbBool(cur) === next : next instanceof Date ? toDate(cur)?.getTime() === next.getTime() : String(cur ?? "") === String(next ?? "");
const childConfigEqual = (a: any, b: any) => CHILD_NUM_KEYS.every((k) => numOrNull(a?.[k]) === numOrNull(b?.[k])) && CHILD_STR_KEYS.every((k) => strOrNull(a?.[k]) === strOrNull(b?.[k])) && CHILD_BOOL_KEYS.every((k) => dbBool(a?.[k]) === dbBool(b?.[k]));
const canPreserveChildRuntime = (ex: any, payload: any, opts: SyncForwardGroupRulesOptions, host?: any, isPortMode = false) => !!opts.preserveRuntime && !dbBool(ex?.pendingDelete) && childConfigEqual(ex, payload) && (!!opts.preservePendingRuntime || (!dbBool(payload.isEnabled) ? !dbBool(ex.isRunning) : dbBool(ex.isRunning) || (!!host && (!dbBool(host.isOnline) || (!isPortMode && hostTrafficExcluded(host))))));

const evalQueue = new ForwardGroupEvaluationQueue((ids) => runForwardGroupFailoverByIds(ids, { skipRuleSync: true }), {
  debounceMs: 250, retryBaseMs: 1_000, retryMaxMs: 30_000,
  onError: (err, ms) => console.warn(`[ForwardGroup] queued health evaluation failed; retrying in ${ms}ms: ${err instanceof Error ? err.message : String(err)}`),
});
export const scheduleForwardGroupFailover = (groupIds: number[]) => evalQueue.enqueue(groupIds);
const healthRechecks = new ForwardGroupHealthRecheckScheduler((gid) => { scheduleForwardGroupFailover([gid]); }, Date.now, setTimeout, clearTimeout, (err) => console.warn(`[ForwardGroup] delayed health evaluation failed: ${err instanceof Error ? err.message : String(err)}`));
const lastDdnsEventByKey = new Map<string, string>(), pendingRuleSync = new Map<number, number>(), portEntryRetryLogs = new Map<number, number>();
registerDatabaseCloseHook(() => { evalQueue.clear(); healthRechecks.clear(); lastDdnsEventByKey.clear(); pendingRuleSync.clear(); portEntryRetryLogs.clear(); });

export async function updateForwardGroupRuntimeIfChanged(db: any, group: any, patch: Record<string, unknown>) {
  if (Object.entries(patch).every(([k, v]) => runtimeFieldEq(group?.[k], v))) return false;
  await db.update(forwardGroups).set({ ...patch, updatedAt: nowDate() }).where(eq(forwardGroups.id, group.id));
  Object.assign(group, patch);
  if ("activeMemberId" in patch || "isEnabled" in patch) touchTopology();
  return true;
}

export function normalizeChinaHealthTarget(raw: unknown) {
  const s = (String(raw || "").trim() || "www.189.cn:80").replace(/^tcp:\/\//i, "").replace(/：/g, ":").trim();
  let host = s, port = 80;
  const bm = s.match(/^\[([^\]]+)\](?::(\d+))?$/);
  if (bm) { host = bm[1]; port = bm[2] ? Number(bm[2]) : 80; }
  else {
    const i = s.lastIndexOf(":"), mh = i > 0 ? s.slice(0, i).trim() : "", mpt = i > 0 ? s.slice(i + 1) : "", mp = Number(mpt);
    if (i > 0 && (s.indexOf(":") === i || isIP(mh) === 6) && /^\d+$/.test(mpt) && Number.isInteger(mp) && mp >= 1 && mp <= 65535) { host = mh; port = mp; }
  }
  host = stripBrackets(host).trim();
  if (host.includes(":") && isIP(host) !== 6) throw new Error("China health IPv6 target format is invalid");
  if (!host || host.length > 253 || /[\s'"<>/]/.test(host)) throw new Error("China health target format is invalid");
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("China health target port must be 1-65535");
  return { host, port, text: `${isIP(host) === 6 ? `[${host}]` : host}:${port}` };
}

export function toDate(value: unknown): Date | null {
  if (!value) return null;
  if (value instanceof Date) return value;
  const n = Number(value);
  if (Number.isFinite(n) && n > 0) return new Date(n > 10_000_000_000 ? n : n * 1000);
  const d = new Date(String(value));
  return Number.isNaN(d.getTime()) ? null : d;
}

export const forwardGroupFailoverDelayMs = (g: any) => clampedMs(g?.failoverSeconds, 60);
export const forwardGroupRecoverDelayMs = (g: any) => clampedMs(g?.recoverSeconds, 120);
export const getForwardGroupFailoverRuntime = () => ({ forwardGroupHealthRechecks: healthRechecks, pendingRuleSync });
export const markForwardGroupRulesSyncPending = (ruleIds: number[]) => afterDatabaseCommit(() => { const since = Math.floor(Date.now() / 1000) * 1000; for (const id of ruleIds) setBoundedMapValue(pendingRuleSync, id, since, 20_000); });
export function freshForwardGroupRuleProbe(stat: any, now: Date) {
  const at = toDate(stat?.recordedAt); if (!at) return null;
  const age = now.getTime() - at.getTime(); return age < -60_000 || age > FORWARD_GROUP_AGENT_HEALTH_FRESHNESS_TTL_MS ? null : stat;
}

export async function resolveMemberAgentLiveness(member: any, nowMs = Date.now()): Promise<MemberAgentLiveness> {
  const hostId = await memberEntryHostId(member).catch(() => 0), host = hostId > 0 ? await getHostById(hostId).catch(() => null) : null;
  let trafficExcluded = hostTrafficExcluded(host);
  if (member.memberType === "tunnel") {
    const t = await getTunnelById(Number(member.tunnelId));
    if (t) {
      const [hops, exits, excluded] = await Promise.all([getTunnelHops(Number(t.id)), getTunnelExitNodes(Number(t.id)), getTrafficExcludedHostIds()]);
      const plan = planTunnelTrafficParticipation(t, hops, exits, [Number(t.entryHostId)], excluded);
      trafficExcluded ||= (!dbBool(plan.tunnel.isEnabled) && dbBool(t.isEnabled)) || (!Number(t.exitGroupId) && !dbBool(t.loadBalanceEnabled) && excluded.has(Number(t.exitHostId))) || (!isTunnelRelayFailover(t, hops) && hops.slice(1, -1).some((h: any) => excluded.has(Number(h.hostId))));
    }
  }
  const fast = hostId > 0 ? getPresenceCapableHostLivenessSnapshot(hostId) : null;
  const lastSeen = fast ? Number(fast.lastSeenAt || 0) : Math.max(hostId > 0 ? getLastAuthenticatedAgentActivity(hostId) || 0 : 0, toDate((host as any)?.lastHeartbeat)?.getTime() || 0);
  const lifeAt = toDate((host as any)?.createdAt)?.getTime() || toDate((host as any)?.updatedAt)?.getTime() || nowMs, confirmedOffline = fast?.confirmedOffline === true;
  const available = !!host && !trafficExcluded && (fast ? !confirmedOffline : lastSeen > 0 && nowMs - Math.min(lastSeen, nowMs) <= HOST_ONLINE_TTL_MS), lastOfflineAt = Number(fast?.lastOfflineAt || 0) || null;
  return { hostId, available, trafficExcluded, lastOfflineAt, failureSince: available ? null : new Date(lastSeen > 0 ? Math.min(lastSeen, nowMs) : Math.min(lifeAt, nowMs)), signature: [hostId, available ? 1 : 0, trafficExcluded ? 1 : 0, confirmedOffline ? 1 : 0, Number(fast?.transitionEpoch || 0), lastOfflineAt || 0].join(":") };
}

export const agentHealthSampleIsCurrent = (l: MemberAgentLiveness, sampleAt: unknown) => !l.lastOfflineAt || (toDate(sampleAt)?.getTime() || 0) > l.lastOfflineAt;
const memberLivenessStillCurrent = async (m: any) => !m?.agentLivenessSignature || (await resolveMemberAgentLiveness(m)).signature === String(m.agentLivenessSignature);
export const recordTypeRequirementLabel = (rt: ForwardGroupRecordType) => rt === "BOTH" ? "IPv4 或 IPv6" : rt === "AAAA" ? "IPv6" : rt === "CNAME" ? "入口域名或 DDNS 域名" : "IPv4";
export const groupModeOf = (g: any): ForwardGroupMode => { const m = String(g?.groupMode || "failover"); return m === "port" || m === "chain" || m === "entry" || m === "exit" ? m : "failover"; };
export const describeDdnsTarget = (g: any, val: string, provider?: string) => `${provider ? `provider=${provider}` : "provider=disabled"} domain=${String(g.domain || "-")} type=${String(g.recordType || "A")} value=${val}`;
export const sortedMembers = (g: any, enabledOnly = false) => { const ms = [...((g as any)?.members || [])].sort((a, b) => Number(a.priority) - Number(b.priority)); return enabledOnly ? ms.filter((m: any) => dbBool(m?.isEnabled)) : ms; };
const resolveChainConnectHost = (m: any, host: any) => { const s = String(m?.connectHost || "").trim(); return matchAltAddr(s, host) || entryAddr(host) || s; };

async function forwardChainTargetLabel(tpl: any) {
  const ip = String(tpl?.targetIp || "").trim(), port = Number(tpl?.targetPort || 0), k = addrKey(ip);
  const h = k ? ((await getHosts().catch(() => [] as any[])) as any[]).find((x) => [x?.entryIp, x?.ipv4, x?.ipv6, x?.ip, x?.tunnelEntryIp].map(addrKey).includes(k)) : null;
  return hostLabel(h) || String(tpl?.name || "").trim() || (ip && port > 0 ? `目标 ${ip}:${port}` : "目标");
}
function assertPortMembers(groupType: unknown, ms: Array<{ memberType?: string }>) {
  if (ms.length < 1 || ms.length > MAX_FORWARD_GROUP_MEMBERS) throw new Error(`端口转发需要配置 1-${MAX_FORWARD_GROUP_MEMBERS} 台主机`);
  if (String(groupType || "host") !== "host" || ms.some((m) => m.memberType !== "host")) throw new Error("端口转发仅支持主机成员");
}
function assertChainCount(count: number, hasExt: boolean, enabledOnly: boolean) {
  const min = hasExt ? 1 : 2;
  if (count < min || count > MAX_FORWARD_GROUP_MEMBERS) throw new Error(`Port forwarding chain requires ${min}-${MAX_FORWARD_GROUP_MEMBERS}${enabledOnly ? " enabled" : ""} hosts`);
}
function validateModeMembers(mode: ForwardGroupMode, groupType: string, ms: ForwardGroupMemberInput[], opts: { externalEntry?: boolean } = {}) {
  if (mode === "port") assertPortMembers(groupType, ms);
  else if (mode === "chain") { assertChainCount(ms.length, !!opts.externalEntry, false); if (groupType !== "host" || ms.some((m) => m.memberType !== "host")) throw new Error("Port forwarding chain only supports host members"); }
  else if (isCollectionMode(mode)) {
    const label = mode === "entry" ? "入口组" : "出口组";
    if (ms.length < 1 || ms.length > MAX_FORWARD_GROUP_MEMBERS) throw new Error(`${label}需要配置 1-${MAX_FORWARD_GROUP_MEMBERS} 台主机`);
    if (groupType !== "host" || ms.some((m) => m.memberType !== "host")) throw new Error(`${label}仅支持主机成员`);
  }
}
async function normalizeMemberInput(mode: ForwardGroupMode, m: ForwardGroupMemberInput, i: number, opts: { externalEntry?: boolean } = {}): Promise<ForwardGroupMemberInput> {
  if (mode === "port") return { ...m, memberType: "host", tunnelId: null, connectHost: null, isEnabled: opts.externalEntry ? dbBool(m.isEnabled, true) : true };
  if ((mode === "exit" || mode === "chain") && m.memberType === "host" && m.hostId) {
    const h = await getHostById(Number(m.hostId)); if (!h) throw new Error("Host does not exist");
    const raw = String(m.connectHost || "").trim();
    if (mode === "exit") return { ...m, connectHost: matchAltAddr(raw, h) };
    if (i === 0 && !opts.externalEntry || !raw) return { ...m, connectHost: null };
    if (!isSafeAddr(raw)) throw new Error("Chain host connect address is invalid");
    const alt = matchAltAddr(raw, h);
    if (alt) return { ...m, connectHost: alt };
    if ((entryAddr(h) && raw === entryAddr(h)) || (!privAddr(h) && !ipv6Addr(h))) return { ...m, connectHost: null };
    throw new Error("Chain host connect address must use entry address, configured private IP or IPv6");
  }
  return { ...m, connectHost: null };
}
async function chainEntryMembers(group: any, includeDisabled = false) {
  const egId = Number((group as any)?.entryGroupId || 0); if (!egId) return [] as any[];
  const eg = await getForwardGroupById(egId) as any;
  return eg && groupModeOf(eg) === "entry" && (includeDisabled || dbBool(eg.isEnabled)) ? sortedMembers(eg, true).filter((m: any) => m.memberType === "host") : [];
}
const dependentChainGroupIds = async (entryGroupId: number) => {
  const id = Number(entryGroupId || 0), db = id > 0 ? await getDb() : null;
  return db ? uniquePositiveIds(((await db.select({ id: forwardGroups.id }).from(forwardGroups).where(and(inArray(forwardGroups.groupMode, ["chain", "port"]), eq(forwardGroups.entryGroupId, id)))) as any[]).map((r) => r.id)) : [];
};
const groupHostIds = async (groupId: unknown) => {
  const id = Number(groupId || 0), g = Number.isFinite(id) && id > 0 ? await getForwardGroupById(id) as any : null;
  return g ? uniquePositiveIds(sortedMembers(g).filter((m: any) => m?.memberType === "host").map((m: any) => m.hostId)) : [];
};

async function refreshControlledTunnelRuntime(tunnel: any, reason: string, opts: { resetRules?: boolean; extraHostIds?: number[] } = {}) {
  const tid = Number(tunnel?.id || 0); if (!Number.isFinite(tid) || tid <= 0) return;
  clearTunnelRuntimeStatus(tid); await updateTunnel(tid, { isRunning: false } as any);
  if (opts.resetRules) await resetForwardRulesByTunnel(tid);
  const [eIds, xIds, hops, extraExits] = await Promise.all([groupHostIds(tunnel?.entryGroupId), groupHostIds(tunnel?.exitGroupId), getTunnelHops(tid).catch(() => []), getTunnelExitNodes(tid).catch(() => [])]);
  for (const hid of uniquePositiveIds([...(opts.extraHostIds || []), tunnel?.entryHostId, tunnel?.exitHostId, ...eIds, ...xIds, ...(hops as any[]).map((h) => h?.hostId), ...(extraExits as any[]).map((n) => n?.hostId)])) pushAgentRefresh(hid, `${reason}-tunnel-${tid}`, { urgent: true });
}
async function refreshTunnelsUsingGroup(groupId: number, mode: "entry" | "exit", reason: string, prevHostIds: number[] = []) {
  const id = Number(groupId); if (!Number.isFinite(id) || id <= 0) return;
  const affected = ((await getTunnels()) as any[]).filter((t) => Number(t?.[mode === "entry" ? "entryGroupId" : "exitGroupId"] || 0) === id);
  if (!affected.length) return;
  const refHids = uniquePositiveIds([...prevHostIds, ...(await groupHostIds(id))]), g = mode === "exit" ? await getForwardGroupById(id) as any : null;
  const strat = mode === "exit" ? normalizeExitGroupStrategy(g?.exitStrategy) : null, exitMs = g ? sortedMembers(g) : [], hasExit = exitMs.some((m: any) => m?.memberType === "host" && dbBool(m?.isEnabled));
  for (const t of affected) {
    if (strat && g && hasExit) Object.assign(t, (await syncTunnelExitGroupEndpoints(t, exitMs, strat)).tunnel);
    else if (strat && dbBool(g?.isEnabled)) throw new Error("Enabled exit group must contain at least one enabled host");
    await refreshControlledTunnelRuntime(t, reason, { resetRules: true, extraHostIds: refHids });
  }
}
export async function refreshForwardGroupReferences(groupId: number, opts: { reason?: string; previousHostIds?: number[]; syncDependentChains?: boolean } = {}) {
  const id = Number(groupId), mode = groupModeOf(await getForwardGroupById(id));
  if (mode !== "entry" && mode !== "exit") return;
  if (mode === "entry" && opts.syncDependentChains !== false) for (const cgid of await dependentChainGroupIds(id)) await syncForwardGroupRules(cgid, { preserveRuntime: true });
  await refreshTunnelsUsingGroup(id, mode, opts.reason || `${mode}-group-updated`, opts.previousHostIds || []);
}

async function loadTunnelEntryHostMap(db: any, members: any[]) {
  const tids = uniquePositiveIds(members.filter((m) => m?.memberType === "tunnel").map((m) => m?.tunnelId));
  return tids.length ? new Map<number, number>(((await chunkedQuery(tids, (c) => db.select({ id: tunnels.id, entryHostId: tunnels.entryHostId }).from(tunnels).where(inArray(tunnels.id, c)))) as any[]).map((t) => [Number(t.id), Number(t.entryHostId || 0)])) : new Map<number, number>();
}
async function hydrateGroupRows(db: any, groupRows: any[], opts: { includeRuntime?: boolean; full?: boolean }) {
  const ids = groupRows.map((g) => Number(g.id)), relIds = opts.full ? uniquePositiveIds([...ids, ...(opts.includeRuntime ? groupRows.map((g) => g.entryGroupId) : [])]) : ids;
  const [rawMembers, templateRules, childRules] = await Promise.all([
    chunkedQuery(relIds, (c) => db.select().from(forwardGroupMembers).where(inArray(forwardGroupMembers.groupId, c)).orderBy(...(opts.full ? [asc(forwardGroupMembers.priority)] : [asc(forwardGroupMembers.priority), asc(forwardGroupMembers.id)]))),
    opts.includeRuntime || opts.full ? chunkedQuery(ids, (c) => db.select({ id: forwardRules.id, userId: forwardRules.userId, forwardGroupId: forwardRules.forwardGroupId, isEnabled: forwardRules.isEnabled, pendingDelete: forwardRules.pendingDelete, name: forwardRules.name, sourcePort: forwardRules.sourcePort }).from(forwardRules).where(and(inArray(forwardRules.forwardGroupId, c), eq(forwardRules.isForwardGroupTemplate, true), eq(forwardRules.pendingDelete, false)))) : Promise.resolve([]),
    opts.includeRuntime ? chunkedQuery(ids, (c) => db.select({ id: forwardRules.id, hostId: forwardRules.hostId, forwardGroupId: forwardRules.forwardGroupId, forwardGroupRuleId: forwardRules.forwardGroupRuleId, forwardGroupMemberId: forwardRules.forwardGroupMemberId, isEnabled: forwardRules.isEnabled, isRunning: forwardRules.isRunning, pendingDelete: forwardRules.pendingDelete, runtimeDiagnostic: forwardRules.runtimeDiagnostic }).from(forwardRules).where(and(inArray(forwardRules.forwardGroupId, c), eq(forwardRules.isForwardGroupTemplate, false), isNotNull(forwardRules.forwardGroupRuleId), eq(forwardRules.pendingDelete, false)))) : Promise.resolve([]),
  ]);
  const members = relIds.length > 400
    ? (rawMembers as any[]).sort((a, b) => Number(a.priority || 0) - Number(b.priority || 0) || (opts.full ? 0 : Number(a.id || 0) - Number(b.id || 0)))
    : rawMembers;
  let depEnabled = new Map<number, boolean>(), latestLat = new Map<number, any>();
  if (opts.full) {
    const depIds = relIds.filter((id) => !ids.includes(id));
    const deps = depIds.length ? await chunkedQuery(depIds, (c) => db.select({ id: forwardGroups.id, isEnabled: forwardGroups.isEnabled }).from(forwardGroups).where(inArray(forwardGroups.id, c))) : [];
    depEnabled = new Map([...groupRows, ...deps].map((g: any) => [Number(g.id), dbBool(g.isEnabled)]));
    const latRows = await chunkedQuery(ids, (c) => queryRaw<any>(`SELECT s.${q("groupId")}, s.${q("latencyMs")}, s.${q("isTimeout")}, s.${q("recordedAt")} FROM ${q("forward_group_latency_stats")} s INNER JOIN (SELECT ${q("groupId")}, MAX(${q("recordedAt")}) AS ${q("recordedAt")} FROM ${q("forward_group_latency_stats")} WHERE ${q("groupId")} IN ${inList(c).sql} GROUP BY ${q("groupId")}) latest ON latest.${q("groupId")} = s.${q("groupId")} AND latest.${q("recordedAt")} = s.${q("recordedAt")}`, c).catch(() => []));
    latestLat = new Map<number, any>((latRows as any[]).map((r) => [Number(r.groupId), r]));
  }
  const groupById = new Map(groupRows.map((g) => [Number(g.id), g]));
  let hydrated = await hydrateMemberEntryAddresses(members as any[], { includePortRange: !!opts.full });
  if (opts.full) hydrated = hydrated.map((m: any) => ({ ...m, ddnsValue: forwardGroupDdnsHostValue(m.host, normalizeForwardGroupRecordType(groupById.get(Number(m.groupId))?.recordType)) }));
  const membersByGid = groupByNum(hydrated, (m: any) => Number(m.groupId || 0)), templatesByGid = groupByNum(templateRules as any[], (r: any) => Number(r.forwardGroupId || 0)), childrenByGid = groupByNum(childRules as any[], (r: any) => Number(r.forwardGroupId || 0));
  return groupRows.map((g) => {
    const gid = Number(g.id), gm = membersByGid.get(gid) || [], gt = templatesByGid.get(gid) || [], gc = childrenByGid.get(gid) || [];
    const em = opts.full && Number(g.entryGroupId || 0) > 0 ? membersByGid.get(Number(g.entryGroupId)) || [] : undefined;
    const ownerById = new Map<number, number>(gt.map((r: any) => [Number(r.id), Number(r.userId || 0)]));
    const rt = opts.includeRuntime ? summarizeForwardGroupRuntime({ group: g, members: gm, ...(em ? { entryMembers: em } : {}), templateRules: gt, childRules: gc }) : null;
    const entryRuntime = opts.full && opts.includeRuntime && groupModeOf(g) === "port" ? summarizePortEntryRuntime({ group: g, members: gm, templates: gt, children: gc, dependencyEnabled: Number(g.entryGroupId) > 0 ? depEnabled.get(Number(g.entryGroupId)) === true : true }) : null;
    const lat = opts.full ? latestLat.get(gid) : null;
    return {
      ...g, groupMode: groupModeOf(g), templateRuleCount: gt.length,
      ...(rt ? { runtimeStatus: rt.status, runtimeExpectedRuleCount: rt.expectedRuleCount, runtimeConfiguredRuleCount: rt.configuredRuleCount, runtimeRunningRuleCount: rt.runningRuleCount, runtimeFailedRuleCount: rt.failedRuleCount, ruleRuntimeStatuses: rt.ruleStatuses.map((s) => ({ ...s, userId: ownerById.get(Number(s.templateRuleId)) ?? 0 })) } : {}),
      ...(entryRuntime ? { entryRuntime } : {}),
      ...(opts.full ? { latestLatencyMs: lat?.latencyMs != null ? Number(lat.latencyMs) : null, latestLatencyIsTimeout: dbBool(lat?.isTimeout), latestLatencyAt: lat?.recordedAt ?? null } : {}),
      members: gm,
    };
  });
}

export async function getForwardGroups(userId?: number, opts: { includeRuntime?: boolean; ids?: number[]; full?: boolean } = {}) {
  const db = await getDb(); if (!db) return [];
  const conds: any[] = [];
  if (userId) conds.push(eq(forwardGroups.userId, userId));
  let rows: any[];
  if (opts.ids !== undefined) {
    const ids = uniquePositiveIds(opts.ids); if (!ids.length) return [];
    if (ids.length <= 400) {
      rows = await db.select().from(forwardGroups).where(and(...conds, inArray(forwardGroups.id, ids))).orderBy(...FORWARD_GROUP_ORDER);
    } else {
      rows = await chunkedQuery(ids, (c) => db.select().from(forwardGroups).where(and(...conds, inArray(forwardGroups.id, c))));
      rows.sort((a: any, b: any) => Number(a.sortOrder || 0) - Number(b.sortOrder || 0) || (rowDate(b.createdAt).getTime() - rowDate(a.createdAt).getTime()) || Number(b.id || 0) - Number(a.id || 0));
    }
  } else {
    const base = db.select().from(forwardGroups);
    rows = await (conds.length ? base.where(and(...conds)) : base).orderBy(...FORWARD_GROUP_ORDER);
  }
  return rows.length ? hydrateGroupRows(db, rows, { includeRuntime: opts.includeRuntime, full: opts.full ?? true }) : [];
}

function forwardGroupListCondition(input: { allowedGroupIds?: number[]; groupMode?: ForwardGroupMode; search?: string }) {
  const conds: any[] = [];
  if (input.allowedGroupIds !== undefined) { const ids = uniquePositiveIds(input.allowedGroupIds.map((v) => Math.floor(Number(v)))); conds.push(ids.length ? inArray(forwardGroups.id, ids) : eq(forwardGroups.id, -1)); }
  if (input.groupMode) conds.push(input.groupMode === "failover" ? or(isNull(forwardGroups.groupMode), notInArray(forwardGroups.groupMode, ["port", "chain", "entry", "exit"])) : eq(forwardGroups.groupMode, input.groupMode));
  for (const token of searchTokens(input.search)) {
    const pat = likePattern(token), like = (col: any) => likeExpr(col, pat), n = validInt32Token(token), ea = "entry_group_search";
    conds.push(or(
      ...[forwardGroups.name, forwardGroups.remark, forwardGroups.groupType, forwardGroups.groupMode, forwardGroups.forwardType, forwardGroups.domain, forwardGroups.recordType, forwardGroups.targetIp, forwardGroups.lastDdnsValue, forwardGroups.lastStatus, forwardGroups.lastMessage].map(like),
      ...(n ? [eq(forwardGroups.id, n), ...(n <= 65535 ? [eq(forwardGroups.sourcePort, n), eq(forwardGroups.targetPort, n)] : [])] : []),
      sql`EXISTS (SELECT 1 FROM ${forwardGroupMembers} INNER JOIN ${hosts} ON ${hosts.id} = ${forwardGroupMembers.hostId} WHERE ${forwardGroupMembers.groupId} = ${forwardGroups.id} AND (${like(hosts.name)} OR ${like(hosts.ip)} OR ${like(hosts.ipv4)} OR ${like(hosts.ipv6)} OR ${like(forwardGroupMembers.connectHost)}))`,
      sql`EXISTS (SELECT 1 FROM ${forwardGroupMembers} INNER JOIN ${tunnels} ON ${tunnels.id} = ${forwardGroupMembers.tunnelId} WHERE ${forwardGroupMembers.groupId} = ${forwardGroups.id} AND (${like(tunnels.name)} OR ${like(tunnels.mode)} OR ${like(tunnels.connectHost)} OR ${like(forwardGroupMembers.connectHost)}))`,
      sql`EXISTS (SELECT 1 FROM ${sql.raw(q("forward_groups"))} ${sql.raw(ea)} WHERE ${sql.raw(`${ea}.${q("id")}`)} = ${forwardGroups.entryGroupId} AND (${like(sql.raw(`${ea}.${q("name")}`))} OR ${like(sql.raw(`${ea}.${q("remark")}`))}))`,
    ));
  }
  return conds.length ? and(...conds) : undefined;
}

export async function getForwardGroupModeCounts(input: { allowedGroupIds?: number[]; search?: string }) {
  const counts = { port: 0, chain: 0, failover: 0, entry: 0, exit: 0 }, db = await getDb(); if (!db) return counts;
  const mode = sql<string>`CASE WHEN ${forwardGroups.groupMode} IN ('port', 'chain', 'entry', 'exit') THEN ${forwardGroups.groupMode} ELSE 'failover' END`, cond = forwardGroupListCondition(input), query = db.select({ mode, total: sql<number>`COUNT(*)` }).from(forwardGroups);
  for (const r of await (cond ? query.where(cond) : query).groupBy(mode)) if (Object.hasOwn(counts, r.mode)) counts[r.mode as keyof typeof counts] = Number(r.total || 0);
  return counts;
}
export async function getForwardGroupsPage(input: ForwardGroupListQuery) {
  const db = await getDb(); if (!db) return { ...pageResult([], 0, input), scopeTotalItems: 0, enabledItems: 0 };
  const cond = forwardGroupListCondition(input), agg = db.select({ totalItems: sql<number>`COUNT(*)`, enabledItems: sql<number>`COALESCE(SUM(CASE WHEN ${forwardGroups.isEnabled} = ${sqlBool(true)} THEN 1 ELSE 0 END), 0)` }).from(forwardGroups);
  const [totals] = await (cond ? agg.where(cond) : agg), totalItems = Number(totals?.totalItems || 0), enabledItems = Number(totals?.enabledItems || 0);
  let scopeTotalItems = totalItems;
  if (String(input.search || "").trim()) {
    const sc = forwardGroupListCondition({ allowedGroupIds: input.allowedGroupIds, groupMode: input.groupMode }), sq = db.select({ count: sql<number>`COUNT(*)` }).from(forwardGroups);
    scopeTotalItems = Number((await (sc ? sq.where(sc) : sq))[0]?.count || 0);
  }
  const win = pageWindowForTotal(input, totalItems), idQ = db.select({ id: forwardGroups.id }).from(forwardGroups);
  const ids = ((await (cond ? idQ.where(cond) : idQ).orderBy(...FORWARD_GROUP_ORDER).limit(win.pageSize).offset(win.offset)) as any[]).map((r) => Number(r.id));
  const byId = new Map(((ids.length ? await getForwardGroups(undefined, { includeRuntime: true, ids }) : []) as any[]).map((g) => [Number(g.id), g]));
  return { ...pageResult(ids.map((id) => byId.get(id)).filter(Boolean), totalItems, win), scopeTotalItems, enabledItems };
}
export async function getForwardGroupOptions(allowedGroupIds?: number[]) {
  const db = await getDb(); if (!db) return [];
  const cond = forwardGroupListCondition({ allowedGroupIds, groupMode: "port" }), query = db.select().from(forwardGroups);
  const rows = await (cond ? query.where(cond) : query).orderBy(...FORWARD_GROUP_ORDER);
  return rows.length ? hydrateGroupRows(db, rows as any[], { includeRuntime: true, full: false }) : [];
}
export async function getForwardGroupById(id: number) {
  const db = await getDb(); if (!db) return undefined;
  const g = (await db.select().from(forwardGroups).where(eq(forwardGroups.id, id)).limit(1))[0]; if (!g) return undefined;
  const ms = await db.select().from(forwardGroupMembers).where(eq(forwardGroupMembers.groupId, id)).orderBy(asc(forwardGroupMembers.priority)), rt = normalizeForwardGroupRecordType(g.recordType);
  return { ...g, groupMode: groupModeOf(g), members: (await hydrateMemberEntryAddresses(ms as any[])).map(({ host, ...m }: any) => ({ ...m, ddnsValue: host ? forwardGroupDdnsHostValue(host, rt) : "" })) };
}
export async function getForwardGroupsBasicByIds(ids: number[]) {
  const unique = uniquePositiveIds(ids), db = unique.length ? await getDb() : null;
  if (!db) return [];
  const rows: any[] = [];
  for (let i = 0; i < unique.length; i += 400) {
    const chunk = unique.slice(i, i + 400);
    for (const g of await db.select().from(forwardGroups).where(inArray(forwardGroups.id, chunk))) rows.push({ ...g, groupMode: groupModeOf(g) });
  }
  return rows;
}
export const getForwardGroupEvents = async (groupId: number, limit = 50) => { const db = await getDb(); return db ? db.select().from(forwardGroupEvents).where(eq(forwardGroupEvents.groupId, groupId)).orderBy(desc(forwardGroupEvents.createdAt)).limit(limit) : []; };
export const cleanOldForwardGroupEvents = (retainHours = 72) => deleteExpiredHistoryRows("forward_group_events", "createdAt", Math.floor((Date.now() - retainHours * 3600 * 1000) / 1000));
export const getForwardGroupPrimaryTemplateRule = async (groupId: number) => ((await getForwardGroupTemplateRules(groupId)) as any[]).find((r) => dbBool(r?.isEnabled, true)) || null;

async function withForwardChainTargetLabel(test: any, tpl: any) {
  const ip = String(tpl?.targetIp || "").trim(), port = Number(tpl?.targetPort || 0);
  if (!test?.message || !tpl || !ip || port <= 0) return test;
  const label = await forwardChainTargetLabel(tpl), old = `目标 ${ip}:${port}`;
  if (!label || label === old || !String(test.message).includes(old)) return test;
  try {
    const p = JSON.parse(String(test.message));
    if (Array.isArray(p?.details)) {
      p.details = p.details.map((d: any) => ({ ...d, routeLabel: typeof d?.routeLabel === "string" ? d.routeLabel.replace(old, label) : d?.routeLabel, hopLabel: typeof d?.hopLabel === "string" ? d.hopLabel.replace(old, label) : d?.hopLabel }));
      if (typeof p.message === "string") p.message = p.message.replaceAll(old, label);
      return { ...test, message: JSON.stringify(p) };
    }
  } catch { /* plain text fallback */ }
  return { ...test, message: String(test.message).replaceAll(old, label) };
}
export async function getLatestForwardGroupTest(groupId: number, opts: { includeActive?: boolean } = {}) {
  const tpls = await getForwardGroupTemplateRules(groupId) as any[], tplIds = uniquePositiveIds(tpls.map((r) => r.id)), table = q("forward_tests"), gid = Number(groupId), n1 = `%"groupId":${gid},%`, n2 = `%"groupId":${gid}}%`;
  const tpl = tpls[0] || null;
  const materialize = async (row: any) => {
    if (!row) return undefined;
    const bid = String(row.batchId || ""), agg = bid.startsWith("fc-") ? buildForwardChainProbeResult(await queryRaw<any>(`SELECT * FROM ${table} WHERE ${q("batchId")} = ? ORDER BY ${q("id")} ASC`, [bid])) : null;
    return withForwardChainTargetLabel(agg || row, tpl);
  };
  const queryTests = async (statusesSql: string, orderSql: string, limit: number) => {
    const msgCond = `${q("message")} LIKE ? OR ${q("message")} LIKE ? OR ${q("requestMessage")} LIKE ? OR ${q("requestMessage")} LIKE ?`;
    if (tplIds.length <= 400) {
      const filterSql = `(${tplIds.length ? `${q("ruleId")} IN ${inList(tplIds).sql} OR ` : ""}${msgCond})`;
      return queryRaw<any>(`SELECT * FROM ${table} WHERE ${filterSql} AND ${q("status")} IN ${statusesSql} ORDER BY ${orderSql} LIMIT ${limit}`, [...tplIds, n1, n2, n1, n2]);
    }
    const [msgRows, ruleRows] = await Promise.all([
      queryRaw<any>(`SELECT * FROM ${table} WHERE (${msgCond}) AND ${q("status")} IN ${statusesSql} ORDER BY ${orderSql} LIMIT ${limit}`, [n1, n2, n1, n2]),
      chunkedQuery(tplIds, (c) => queryRaw<any>(`SELECT * FROM ${table} WHERE ${q("ruleId")} IN ${inList(c).sql} AND ${q("status")} IN ${statusesSql} ORDER BY ${orderSql} LIMIT ${limit}`, c), 400),
    ]);
    const byId = new Map<number, any>();
    for (const r of [...msgRows, ...ruleRows]) byId.set(Number(r.id), r);
    const ts = (v: unknown) => rowDate(v).getTime();
    const hasSummary = (r: any) => (String(r?.message || "").includes("forward-chain-hop-summary") ? 0 : 1);
    return Array.from(byId.values()).sort((a, b) => ts(b.updatedAt) - ts(a.updatedAt) || (limit > 1 ? hasSummary(a) - hasSummary(b) : 0) || ts(b.createdAt) - ts(a.createdAt) || Number(b.id || 0) - Number(a.id || 0)).slice(0, limit);
  };
  if (opts.includeActive !== false) {
    const pending = await queryTests("('pending', 'running')", `${q("updatedAt")} DESC, ${q("createdAt")} DESC, ${q("id")} DESC`, 1);
    if (pending[0]) return materialize(pending[0]);
  }
  const seen = new Set<string>();
  for (const row of await queryTests("('success', 'failed', 'timeout')", `${q("updatedAt")} DESC, CASE WHEN ${q("message")} LIKE '%forward-chain-hop-summary%' THEN 0 ELSE 1 END, ${q("createdAt")} DESC, ${q("id")} DESC`, 10)) {
    const bid = String(row.batchId || "");
    if (bid.startsWith("fc-")) { if (seen.has(bid)) continue; seen.add(bid); }
    const res = await materialize(row); if (res && !(opts.includeActive === false && res.status === "running")) return res;
  }
  return undefined;
}

const chainListenerPort = (ports: ReadonlyMap<string, number> | undefined, m: any, fb: number) => Number(ports?.get(chainListenerKey(m?.id, m?.hostId)) || 0) || fb;
function addChainListenerPorts(map: Map<string, number>, children: any[], requireEnabled: boolean) {
  for (const c of children) if (!dbBool(c?.pendingDelete) && (!requireEnabled || dbBool(c?.isEnabled, true))) { const k = chainListenerKey(c?.forwardGroupMemberId, c?.hostId), p = Number(c?.sourcePort || 0); if (p > 0 && !map.has(k)) map.set(k, p); }
}
async function buildChainProbes(groupId: number, group: any, entryMembers: any[], hostById: Map<number, any>, opts: ForwardGroupChainProbeOptions = {}) {
  const tpl = opts.templateRule as any, ms = sortedMembers(group, true) as any[], hasExt = entryMembers.length > 0;
  if (ms.length < (hasExt ? 1 : 2)) return [] as ForwardGroupChainProbe[];
  const probes: ForwardGroupChainProbe[] = [], srcPort = Number(opts.sourcePort ?? tpl?.sourcePort ?? 0), hopMethod: LinkProbeMethod = opts.method || (tpl ? linkProbeMethodForProtocol(tpl?.protocol) : "connect");
  const hasFinal = !!opts.includeFinalTarget && !!tpl && !!String(tpl.targetIp || "").trim() && Number(tpl.targetPort || 0) > 0, hopCount = (hasExt ? 1 : 0) + Math.max(0, ms.length - 1) + (hasFinal ? 1 : 0);
  let hopIndex = 0;
  const pushHop = (fromHostId: number, toHostId: number, targetIp: string, lp: number) => {
    const method: LinkProbeMethod = lp <= 0 && hopMethod === "tcp" ? "connect" : hopMethod;
    probes.push({ groupId, fromHostId, targetIp, targetPort: lp <= 0 || method === "ping" ? 0 : lp, method, hopIndex, hopCount, hopLabel: `${hopIndex + 1}/${hopCount} ${fromHostId}->${toHostId}`, routeLabel: `${String(hostById.get(fromHostId)?.name || `主机${fromHostId}`)} -> ${String(hostById.get(toHostId)?.name || `主机${toHostId}`)}`, runtimeDependent: true });
  };
  if (hasExt) {
    const first = ms[0], fHid = Number(first.hostId || 0), tip = resolveChainConnectHost(first, hostById.get(fHid)), fp = chainListenerPort(opts.listenerPorts, first, srcPort);
    if (tip) for (const em of entryMembers) if (Number(em.hostId || 0)) pushHop(Number(em.hostId), fHid, tip, fp);
    hopIndex += 1;
  }
  for (let i = 0; i < ms.length - 1; i++) {
    const curHid = Number(ms[i].hostId || 0), next = ms[i + 1], nextHid = Number(next.hostId || 0), tip = resolveChainConnectHost(next, hostById.get(nextHid));
    if (curHid && tip) { pushHop(curHid, nextHid, tip, chainListenerPort(opts.listenerPorts, next, srcPort)); hopIndex += 1; }
  }
  if (hasFinal) {
    const lastHid = Number(ms[ms.length - 1].hostId || 0), tip = String(tpl.targetIp || "").trim(), tport = Number(tpl.targetPort || 0), fm = linkProbeMethodForProtocol(tpl?.protocol);
    if (lastHid > 0 && tip && tport > 0) probes.push({ groupId, fromHostId: lastHid, targetIp: tip, targetPort: fm === "ping" ? 0 : tport, method: fm, hopIndex, hopCount, hopLabel: `${hopIndex + 1}/${hopCount} ${lastHid}->target`, routeLabel: `${hostLabel(hostById.get(lastHid), `主机${lastHid}`)} -> ${await forwardChainTargetLabel(tpl)}`, runtimeDependent: false });
  }
  return probes;
}
export async function getForwardGroupChainProbes(groupId: number, opts: ForwardGroupChainProbeOptions = {}) {
  const g = await getForwardGroupById(groupId) as any; if (!g || groupModeOf(g) !== "chain") return [] as ForwardGroupChainProbe[];
  const tpl = opts.templateRule || await getForwardGroupPrimaryTemplateRule(groupId) as any, ms = sortedMembers(g, true) as any[], entryMs = await chainEntryMembers(g), lps = new Map<string, number>();
  if (Number(tpl?.id || 0) > 0) addChainListenerPorts(lps, (await getForwardGroupChildRulesForTemplate(Number(tpl.id))) as any[], !opts.templateRule);
  const hostById = new Map((await getHostsByIds(uniquePositiveIds([...entryMs, ...ms].map((m) => m.hostId)))).map((h) => [Number(h.id), h]));
  return buildChainProbes(groupId, g, entryMs, hostById, { ...opts, templateRule: tpl, listenerPorts: lps });
}

export async function getForwardGroupProbeTopologyForHost(hostId: number): Promise<ForwardGroupProbeTopologyForHost> {
  const empty: ForwardGroupProbeTopologyForHost = { chainGroups: [], chinaHealthProbes: [], entryHealthProbes: [] };
  const curHid = Number(hostId || 0), db = Number.isInteger(curHid) && curHid > 0 ? await getDb() : null; if (!db) return empty;
  const groupRows = await db.select({ id: forwardGroups.id, groupMode: forwardGroups.groupMode, entryGroupId: forwardGroups.entryGroupId, chinaHealthCheckEnabled: forwardGroups.chinaHealthCheckEnabled, chinaHealthCheckTarget: forwardGroups.chinaHealthCheckTarget, failoverSeconds: forwardGroups.failoverSeconds, recoverSeconds: forwardGroups.recoverSeconds, isEnabled: forwardGroups.isEnabled })
    .from(forwardGroups).where(and(eq(forwardGroups.isEnabled, true), or(eq(forwardGroups.groupMode, "chain"), eq(forwardGroups.groupMode, "entry"), and(eq(forwardGroups.chinaHealthCheckEnabled, true), or(isNull(forwardGroups.groupMode), notInArray(forwardGroups.groupMode, ["port", "chain", "exit"])))))).orderBy(...FORWARD_GROUP_ORDER);
  if (!groupRows.length) return empty;
  const groupIds = (groupRows as any[]).map((g) => Number(g.id));
  const rawMemberRows = await chunkedQuery(groupIds, (c) => db.select().from(forwardGroupMembers).where(inArray(forwardGroupMembers.groupId, c)).orderBy(asc(forwardGroupMembers.groupId), asc(forwardGroupMembers.priority)));
  const memberRows = groupIds.length > 400 ? (rawMemberRows as any[]).sort((a, b) => Number(a.groupId || 0) - Number(b.groupId || 0) || Number(a.priority || 0) - Number(b.priority || 0)) : rawMemberRows;
  const tunnelEntryHostById = await loadTunnelEntryHostMap(db, memberRows as any[]), hids = uniquePositiveIds([...(memberRows as any[]).map((m) => m?.hostId), ...tunnelEntryHostById.values()]);
  const hostById = new Map<number, any>((hids.length ? await chunkedQuery(hids, (c) => db.select({ id: hosts.id, name: hosts.name, entryIp: hosts.entryIp, tunnelEntryIp: hosts.tunnelEntryIp, ipv4: hosts.ipv4, ipv6: hosts.ipv6, ip: hosts.ip }).from(hosts).where(inArray(hosts.id, c))) : [] as any[]).map((h: any) => [Number(h.id), h]));
  const membersByGid = groupByNum(memberRows as any[], (m) => Number(m.groupId || 0)), groups = (groupRows as any[]).map((g) => ({ ...g, groupMode: groupModeOf(g), members: membersByGid.get(Number(g.id)) || [] })), groupById = new Map(groups.map((g) => [Number(g.id), g]));
  const chainGids = uniquePositiveIds(groups.filter((g) => g.groupMode === "chain").map((g) => g.id)), primaryTplByGid = new Map<number, any>(), listenerPortsByTpl = new Map<number, Map<string, number>>();
  if (chainGids.length) {
    const chainTpls = await chunkedQuery(chainGids, (c) => db.select({ id: forwardRules.id, forwardGroupId: forwardRules.forwardGroupId, protocol: forwardRules.protocol, sourcePort: forwardRules.sourcePort, targetIp: forwardRules.targetIp, targetPort: forwardRules.targetPort, createdAt: forwardRules.createdAt }).from(forwardRules).where(and(inArray(forwardRules.forwardGroupId, c), sql`COALESCE(${forwardRules.isForwardGroupTemplate}, ${sqlBool(false)}) = ${sqlBool(true)}`, sql`COALESCE(${forwardRules.pendingDelete}, ${sqlBool(false)}) = ${sqlBool(false)}`, sql`COALESCE(${forwardRules.isEnabled}, ${sqlBool(true)}) = ${sqlBool(true)}`)).orderBy(desc(forwardRules.createdAt)));
    if (chainGids.length > 400) (chainTpls as any[]).sort((a, b) => rowDate(b.createdAt).getTime() - rowDate(a.createdAt).getTime());
    for (const r of chainTpls as any[]) {
      const gid = Number(r?.forwardGroupId || 0); if (gid > 0 && !primaryTplByGid.has(gid)) primaryTplByGid.set(gid, r);
    }
    const pIds = uniquePositiveIds(Array.from(primaryTplByGid.values()).map((r) => r?.id));
    if (pIds.length) {
      const childRows = await chunkedQuery(pIds, (c) => db.select({ forwardGroupRuleId: forwardRules.forwardGroupRuleId, forwardGroupMemberId: forwardRules.forwardGroupMemberId, hostId: forwardRules.hostId, sourcePort: forwardRules.sourcePort, isEnabled: forwardRules.isEnabled, pendingDelete: forwardRules.pendingDelete, createdAt: forwardRules.createdAt }).from(forwardRules).where(inArray(forwardRules.forwardGroupRuleId, c)).orderBy(desc(forwardRules.createdAt)));
      if (pIds.length > 400) (childRows as any[]).sort((a, b) => rowDate(b.createdAt).getTime() - rowDate(a.createdAt).getTime());
      for (const [tid, list] of groupByNum(childRows as any[], (c) => Number(c?.forwardGroupRuleId || 0))) if (tid > 0) { const m = new Map<string, number>(); addChainListenerPorts(m, list, true); listenerPortsByTpl.set(tid, m); }
    }
  }
  const chainGroups: ForwardGroupProbeTopologyForHost["chainGroups"] = [], chinaHealthProbes: ForwardGroupChinaHealthProbe[] = [], entryHealthProbes: ForwardGroupEntryHealthProbe[] = [];
  for (const g of groups) {
    const mode = g.groupMode, failoverSeconds = Math.max(10, Number(g.failoverSeconds || 60)), recoverSeconds = Math.max(10, Number(g.recoverSeconds || 120));
    if (mode === "chain") {
      const eg = groupById.get(Number(g.entryGroupId || 0)), em = eg && eg.groupMode === "entry" && dbBool(eg.isEnabled) ? sortedMembers(eg, true).filter((m: any) => m.memberType === "host") : [], tpl = primaryTplByGid.get(Number(g.id)) || null;
      const probes = await buildChainProbes(Number(g.id), g, em, hostById, { templateRule: tpl, listenerPorts: tpl ? listenerPortsByTpl.get(Number(tpl.id)) : undefined });
      if (probes.some((p) => Number(p.fromHostId) === curHid)) chainGroups.push({ groupId: Number(g.id), probes });
    } else if (mode === "entry" && !dbBool(g.chinaHealthCheckEnabled)) {
      for (const m of sortedMembers(g, true) as any[]) if (m.memberType === "host" && Number(m.hostId || 0) === curHid) entryHealthProbes.push({ groupId: Number(g.id), memberId: Number(m.id), fromHostId: curHid, targetIp: "", targetPort: 0, method: "self", probeType: "entry", failoverSeconds, recoverSeconds });
    } else if (supportsChinaHealth(mode) && dbBool(g.chinaHealthCheckEnabled)) {
      let target; try { target = normalizeChinaHealthTarget(g.chinaHealthCheckTarget); } catch (err) { appendPanelLog("warn", `[ForwardGroup] china health target invalid group=${g.id} target=${String(g.chinaHealthCheckTarget || "-")}: ${err instanceof Error ? err.message : String(err)}`); continue; }
      for (const m of sortedMembers(g, true) as any[]) { const ehid = m.memberType === "host" ? Number(m.hostId || 0) : tunnelEntryHostById.get(Number(m.tunnelId || 0)) || 0; if (ehid === curHid) chinaHealthProbes.push({ groupId: Number(g.id), memberId: Number(m.id), fromHostId: ehid, targetIp: target.host, targetPort: target.port, method: "tcp", probeType: "china", failoverSeconds, recoverSeconds }); }
    }
  }
  return { chainGroups, chinaHealthProbes, entryHealthProbes };
}
export const getForwardGroupChinaHealthProbesForHost = async (hostId: number) => (await getForwardGroupProbeTopologyForHost(hostId)).chinaHealthProbes;

const healthWindowPatch = (st: string | null | undefined, g: any, now: Date) => st === "unhealthy" ? { failureSince: new Date(now.getTime() - forwardGroupFailoverDelayMs(g)), healthySince: null } : st === "healthy" ? { failureSince: null, healthySince: new Date(now.getTime() - forwardGroupRecoverDelayMs(g)) } : {};
export async function updateForwardGroupMemberChinaHealth(input: { groupId: number; memberId: number; hostId: number; latencyMs: number | null; isTimeout: boolean; healthStatus?: "unknown" | "healthy" | "unhealthy" }) {
  const g = await getForwardGroupById(Number(input.groupId)) as any; if (!g || !dbBool(g.chinaHealthCheckEnabled) || !supportsChinaHealth(groupModeOf(g))) return false;
  const m = (g.members || []).find((i: any) => Number(i.id) === Number(input.memberId)); if (!m || Number(await memberEntryHostId(m)) !== Number(input.hostId)) return false;
  const dec = input.healthStatus === "healthy" || input.healthStatus === "unhealthy" || input.healthStatus === "unknown" ? input.healthStatus : null, next = dec || (input.isTimeout ? "unhealthy" : "healthy"), now = nowDate();
  await (await getDb()).update(forwardGroupMembers).set({ chinaHealthStatus: next, chinaHealthLatencyMs: next === "healthy" ? input.latencyMs : null, chinaHealthCheckedAt: now, ...healthWindowPatch(dec, g, now), updatedAt: now } as any).where(eq(forwardGroupMembers.id, Number(input.memberId)));
  scheduleForwardGroupFailover([Number(input.groupId)]); return true;
}
export async function updateForwardGroupMemberAgentHealth(input: { groupId: number; memberId: number; hostId: number; healthStatus: "unknown" | "healthy" | "unhealthy" }) {
  const g = await getForwardGroupById(Number(input.groupId)) as any; if (!g || groupModeOf(g) !== "entry" || dbBool(g.chinaHealthCheckEnabled)) return false;
  const m = (g.members || []).find((i: any) => Number(i.id) === Number(input.memberId)); if (!m || m.memberType !== "host" || Number(m.hostId || 0) !== Number(input.hostId)) return false;
  const now = nowDate();
  await (await getDb()).update(forwardGroupMembers).set({ healthStatus: input.healthStatus, lastCheckedAt: now, ...healthWindowPatch(input.healthStatus, g, now), updatedAt: now } as any).where(eq(forwardGroupMembers.id, Number(input.memberId)));
  scheduleForwardGroupFailover([Number(input.groupId)]); return true;
}
export async function insertForwardGroupEvent(groupId: number, memberId: number | null, type: string, message: string) {
  if (type.startsWith("ddns-")) {
    const truncated = message.slice(0, 500), key = `${groupId}:${memberId ?? "-"}:${type}`;
    if (lastDdnsEventByKey.get(key) === truncated) return;
    setBoundedMapValue(lastDdnsEventByKey, key, truncated, 2_000); message = truncated;
  }
  appendPanelLog(type.includes("error") ? "error" : type.includes("skip") ? "warn" : "info", `[DDNS] group=${groupId} member=${memberId ?? "-"} type=${type} ${message}`);
  await insertAndGetId("forward_group_events", { groupId, memberId, type, message: message.slice(0, 500), createdAt: nowDate() });
}

async function hydrateMemberEntryAddresses(members: any[], opts: { includePortRange?: boolean } = {}) {
  const db = members.length ? await getDb() : null; if (!db) return members.length ? members : [];
  const tEntryHost = await loadTunnelEntryHostMap(db, members), mHid = (m: any) => m?.memberType === "host" ? Number(m?.hostId || 0) : tEntryHost.get(Number(m?.tunnelId || 0)) || 0, hids = uniquePositiveIds(members.map(mHid));
  const hRows = hids.length ? await chunkedQuery(hids, (c) => db.select({ id: hosts.id, name: hosts.name, entryIp: hosts.entryIp, ipv4: hosts.ipv4, ipv6: hosts.ipv6, ip: hosts.ip, tunnelEntryIp: hosts.tunnelEntryIp, ddnsEnabled: hosts.ddnsEnabled, ddnsDomain: hosts.ddnsDomain, isOnline: hosts.isOnline, trafficFailoverEnabled: hosts.trafficFailoverEnabled, trafficFailoverExcluded: hosts.trafficFailoverExcluded, trafficLimit: hosts.trafficLimit, lastHeartbeat: hosts.lastHeartbeat, ...(opts.includePortRange ? { portRangeStart: hosts.portRangeStart, portRangeEnd: hosts.portRangeEnd } : {}) }).from(hosts).where(inArray(hosts.id, c))) : [];
  const hostById = new Map((hRows as any[]).map((h) => [Number(h.id), h]));
  return members.map((m) => { const hid = mHid(m), h = hostById.get(hid); return { ...m, entryAddress: entryAddr(h), host: h ? { ...h, isOnline: !!h.isOnline && isFreshHostHeartbeat(h.lastHeartbeat) && !isPresenceCapableHostConfirmedOffline(hid) } : null }; });
}

export async function memberDdnsValue(member: any, rt: ForwardGroupRecordType) { const hid = await memberEntryHostId(member); return hid > 0 ? forwardGroupDdnsHostValue(await getHostById(hid), rt) : ""; }
const ddnsSelectionSig = (g: any) => JSON.stringify([groupModeOf(g), dbBool(g?.isEnabled), String(g?.domain || ""), normalizeForwardGroupRecordType(g?.recordType), Number(g?.activeMemberId || 0), g?.ddnsAutoResolveEnabled, (g?.members || []).map((m: any) => [Number(m.id), m.memberType, Number(m.hostId || 0), Number(m.tunnelId || 0), dbBool(m.isEnabled), Number(m.priority || 0)]).sort((a: any[], b: any[]) => Number(a[0]) - Number(b[0]))]);
export async function forwardGroupDdnsSelectionStillCurrent(group: any) { const latest = await getForwardGroupById(Number(group?.id || 0)).catch(() => null); return !!latest && ddnsSelectionSig(latest) === ddnsSelectionSig(group); }
export async function failoverAgentSelectionStillCurrent(group: any, active: any, next: any) {
  const latest = await getForwardGroupById(Number(group?.id || 0)).catch(() => null) as any;
  if (!latest || ddnsSelectionSig(latest) !== ddnsSelectionSig(group)) return false;
  const enabled = new Set((latest.members || []).filter((m: any) => dbBool(m?.isEnabled)).map((m: any) => Number(m.id || 0)));
  if ((active && !enabled.has(Number(active.id || 0))) || (next && !enabled.has(Number(next.id || 0)))) return false;
  if ((active && !(await memberLivenessStillCurrent(active))) || (next && !(await memberLivenessStillCurrent(next)))) return false;
  return !(next && Number(next.id || 0) !== Number(active?.id || 0) && !(await resolveMemberAgentLiveness(next)).available);
}
export async function firstAvailableResolvableMember(members: any[], group: any, rt: ForwardGroupRecordType) {
  const chinaOn = dbBool(group?.chinaHealthCheckEnabled), now = Date.now(), failMs = forwardGroupFailoverDelayMs(group), activeId = Number(group?.activeMemberId || 0);
  let pendingChinaHealth = false;
  for (const m of members) {
    if (!dbBool(m?.isEnabled, true)) continue;
    const value = await memberDdnsValue(m, rt).catch(() => ""); if (!value) continue;
    const live = await resolveMemberAgentLiveness(m, now); if (live.trafficExcluded) continue;
    if (!live.available) {
      const failoverAt = (live.failureSince?.getTime() || now) + failMs;
      if (Number(m.id || 0) === activeId && now < failoverAt) return { member: { ...m, agentLivenessSignature: live.signature }, value, pendingChinaHealth, agentFailurePending: true, agentLivenessRecheckAt: failoverAt };
      continue;
    }
    if (chinaOn) {
      const st = agentHealthSampleIsCurrent(live, m.chinaHealthCheckedAt) ? forwardGroupChinaHealthStateAt(m, now) : "pending";
      if (st === "pending") { pendingChinaHealth = true; continue; } if (st !== "healthy") continue;
    }
    return { member: { ...m, agentLivenessSignature: live.signature }, value, pendingChinaHealth, agentFailurePending: false, agentLivenessRecheckAt: null };
  }
  return { member: null, value: "", pendingChinaHealth, agentFailurePending: false, agentLivenessRecheckAt: null };
}
export async function validateForwardGroupRecordMembers(group: any, members: ForwardGroupMemberInput[] | any[]) {
  const mode = groupModeOf(group); if (mode !== "failover" && mode !== "entry") return;
  const rt = normalizeForwardGroupRecordType((group as any)?.recordType), missing: string[] = [];
  for (const m of members || []) {
    if (!dbBool(m?.isEnabled, true) || await memberDdnsValue(m, rt).catch(() => "")) continue;
    const ent = m.memberType === "host" ? await getHostById(Number(m.hostId)).catch(() => null) : await getTunnelById(Number(m.tunnelId)).catch(() => null);
    missing.push(String((ent as any)?.name || (m.memberType === "host" ? `主机 #${m.hostId}` : `隧道 #${m.tunnelId}`)));
  }
  if (missing.length) throw new Error(`${mode === "entry" ? "入口组" : "转发组"}使用 ${rt} 记录时，所有启用成员都需要配置${recordTypeRequirementLabel(rt)}：${missing.slice(0, 5).join("、")}`);
}

async function targetHostIdForMember(m: ForwardGroupMemberInput) {
  if (m.memberType === "host") { if (!m.hostId) throw new Error("Forward group member host is required"); const h = await getHostById(Number(m.hostId)); if (!h) throw new Error("Host does not exist"); return Number(h.id); }
  if (!m.tunnelId) throw new Error("Forward group member tunnel is required");
  const t = await getTunnelById(Number(m.tunnelId)); if (!t) throw new Error("Tunnel does not exist");
  if (t.connectionDirection === "reverse") throw new Error("反向隧道暂不支持加入转发组");
  return Number(t.entryHostId);
}
async function memberEntryHostId(m: any, res?: ForwardGroupSyncResources) {
  if (m.memberType === "host") return Number(m.hostId || 0);
  return m.memberType === "tunnel" ? Number((res ? res.tunnels.get(Number(m.tunnelId)) : await getTunnelById(Number(m.tunnelId)))?.entryHostId || 0) : 0;
}
async function defaultHostIdForGroup(g: any, metadataOnly = false) {
  const mode = groupModeOf(g); if (isCollectionMode(mode)) throw new Error("Entry/exit groups cannot be used directly as forwarding rules");
  const ms = sortedMembers(g);
  for (const m of [...(mode === "chain" ? await chainEntryMembers(g, metadataOnly) : []), ...ms.filter((x: any) => dbBool(x?.isEnabled)), ...ms]) { const hid = await memberEntryHostId(m); if (hid) return hid; }
  if (metadataOnly) return 0; throw new Error("Forward group has no valid entry agent");
}
export async function getForwardGroupDefaultHostId(groupId: number) { const g = await getForwardGroupById(groupId); if (!g) throw new Error("Forward group does not exist"); return defaultHostIdForGroup(g); }
export async function getForwardGroupRuleForSelfTest(tpl: any, g: any) {
  if (!g || !dbBool(g.isEnabled)) throw new Error("转发组不存在或已停用");
  if (!["port", "failover"].includes(groupModeOf(g))) throw new Error("此转发组不支持单入口链路测试");
  const ms = forwardGroupRouteMembers(g), activeId = Number(g.activeMemberId || 0), cands = activeId > 0 ? ms.filter((m) => Number(m.id) === activeId) : g.domain ? [] : ms, children = await getForwardGroupChildRulesForTemplate(Number(tpl.id)) as any[];
  for (const m of cands) {
    const live = await resolveMemberAgentLiveness(m); if (!live.available) continue;
    const tid = m.memberType === "tunnel" ? Number(m.tunnelId || 0) : 0;
    const child = children.find((r) => !dbBool(r.pendingDelete) && dbBool(r.isEnabled) && Number(r.forwardGroupId) === Number(g.id) && Number(r.forwardGroupMemberId) === Number(m.id) && Number(r.hostId) === live.hostId && Number(r.tunnelId || 0) === tid);
    if (child) return { rule: child, memberId: Number(m.id), groupId: Number(g.id) };
  }
  throw new Error("转发组当前没有可测试的活动入口，请等待故障切换完成后重试");
}
async function syncTemplateHostReferences(g: any, templates: any[]) {
  if (!templates.length) return;
  const gid = Number(g.id), hostId = await defaultHostIdForGroup(g, true); if (!hostId) return;
  const desiredFt = groupModeOf(g) === "port" ? normFt((g as any)?.forwardType) : null, changed = templates.filter((r) => Number(r.hostId) !== hostId || (desiredFt !== null && normFt(r.forwardType) !== desiredFt));
  if (!changed.length) return;
  const db = await getDb(), now = nowDate();
  for (const chunk of inChunks(changed.map((r) => Number(r.id)), 400)) {
    await db.update(forwardRules).set({ hostId, updatedAt: now, ...(desiredFt !== null ? { forwardType: desiredFt } : {}) } as any).where(and(inArray(forwardRules.id, chunk), eq(forwardRules.forwardGroupId, gid), eq(forwardRules.isForwardGroupTemplate, true), eq(forwardRules.pendingDelete, false)));
  }
  for (const r of changed) { r.hostId = hostId; if (desiredFt !== null) r.forwardType = desiredFt; }
  touchTopology(); appendPanelLog("info", `[ForwardGroup] template references synchronized group=${gid} host=${hostId}${desiredFt ? ` forwardType=${desiredFt}` : ""} count=${changed.length}`);
}
export async function repairForwardGroupTemplateHostReferencesForHost(hostId: number) {
  const db = await getDb(); if (!db) throw new Error("Database unavailable");
  for (const row of await db.selectDistinct({ groupId: forwardRules.forwardGroupId }).from(forwardRules).where(and(eq(forwardRules.hostId, hostId), eq(forwardRules.isForwardGroupTemplate, true), eq(forwardRules.pendingDelete, false), isNotNull(forwardRules.forwardGroupId)))) {
    const gid = Number(row.groupId);
    await withKeyedTaskLock(`forward-group-sync:${gid}`, async () => { const g = await getForwardGroupById(gid); if (g && !isCollectionMode(groupModeOf(g))) await syncTemplateHostReferences(g, await getForwardGroupTemplateRules(gid) as any[]); });
  }
}
export async function getForwardGroupRuleEntryHostIds(groupId: number) {
  const g = await getForwardGroupById(groupId); if (!g) throw new Error("Forward group does not exist");
  const ms = sortedMembers(g), mode = groupModeOf(g), ce = mode === "chain" ? await chainEntryMembers(g) : [], pms = mode === "chain" ? (ce.length ? ce : ms.filter((m: any) => dbBool(m?.isEnabled)).slice(0, 1)) : ms;
  return uniquePositiveIds(await Promise.all(pms.filter((m: any) => dbBool(m?.isEnabled, true)).map((m: any) => memberEntryHostId(m)))).sort((a, b) => a - b);
}

const existingChildRule = async (tplId: number, memberId: number, hostId?: number | null) =>
  (await (await getDb()).select().from(forwardRules).where(and(eq(forwardRules.forwardGroupRuleId, tplId), eq(forwardRules.forwardGroupMemberId, memberId), eq(forwardRules.pendingDelete, false), ...(hostId ? [eq(forwardRules.hostId, Number(hostId))] : []))).limit(1))[0];
const isPortUsedForChild = (hid: number, port: number, ignore: number[], proto?: unknown) => isPortUsedOnHost(hid, port, ignore, proto, undefined, false);
const intersectGroupRange = (policy: PortPolicy, g: any) => g ? combinePortPolicies(policy, portPolicyFrom({ portRangeStart: g.portRangeStart, portRangeEnd: g.portRangeEnd })) : policy;
async function entryPortPolicyForMember(m: any, res?: ForwardGroupSyncResources): Promise<{ hostId: number; policy: PortPolicy }> {
  if (m.memberType === "tunnel") {
    const t = res ? res.tunnels.get(Number(m.tunnelId)) : await getTunnelById(Number(m.tunnelId)); if (!t) throw new Error("Tunnel does not exist");
    const eh = await syncHostById(Number((t as any).entryHostId || 0), res); if (!eh) throw new Error("Tunnel entry host does not exist");
    return { hostId: Number((t as any).entryHostId || 0), policy: combineHostPortPolicyWithRange(eh as any, (t as any).portRangeStart, (t as any).portRangeEnd) };
  }
  const h = await syncHostById(Number(m.hostId), res); if (!h) throw new Error("Host does not exist");
  return { hostId: Number(h.id || 0), policy: portPolicyFrom(h as any) };
}
async function assertEntryPortAllowed(m: any, port: number, res?: ForwardGroupSyncResources, g?: any) {
  const policy = intersectGroupRange((await entryPortPolicyForMember(m, res)).policy, g);
  if (!isPortAllowedByPolicy(port, policy)) throw new PortEntryConfigurationError(portPolicyErrorMessage(policy, "入口端口"));
}
function candidatePortsForGroup(policy: PortPolicy) {
  if (policy.denyAll) return [];
  const ports: number[] = [], seen = new Set<number>(), add = (s: number, e: number) => { for (let p = s; p <= e; p++) if (!seen.has(p)) { seen.add(p); ports.push(p); } };
  if (!(policy.rangeStart !== null && policy.rangeEnd !== null) && !(policy.ranges?.length || 0) && !policy.allowlist.length) { add(10000, 65535); return ports; }
  if (policy.rangeStart !== null && policy.rangeEnd !== null) add(policy.rangeStart, policy.rangeEnd);
  for (const r of policy.ranges || []) add(r.start, r.end);
  for (const p of policy.allowlist) if (!seen.has(p)) { seen.add(p); ports.push(p); }
  return ports.filter((p) => isPortAllowedByPolicy(p, policy));
}
async function resolveGroupPortPolicy(groupId: number, excludeTplId?: number | null) {
  const g = await getForwardGroupById(groupId); if (!g) throw new Error("Forward group does not exist");
  const members = sortedMembers(g, true), mode = groupModeOf(g);
  if (!members.length) throw new Error("Forward group has no enabled members");
  if (isCollectionMode(mode)) throw new Error("Entry/exit groups cannot be used directly as forwarding rules");
  const entryMembers = mode === "chain" ? await chainEntryMembers(g) : [];
  if (mode === "chain" && (members.length < (entryMembers.length ? 1 : 2) || members.length > MAX_FORWARD_GROUP_MEMBERS)) throw new Error(entryMembers.length ? `Port forwarding chain requires 1-${MAX_FORWARD_GROUP_MEMBERS} enabled hosts` : "Port forwarding chain requires at least two enabled hosts");
  const targetMembers = mode === "chain" ? (entryMembers.length ? entryMembers : members.slice(0, 1)) : members;
  const exclChildren = excludeTplId ? uniquePositiveIds((await getForwardGroupChildRulesForTemplate(Number(excludeTplId))).map((r: any) => r.id)) : [], entries: Array<{ hostId: number; ignoreRuleIds: number[] }> = [];
  let policy = portPolicyFrom(null);
  for (const m of targetMembers) {
    const e = await entryPortPolicyForMember(m); if (!e.hostId) throw new Error("Forward group member has no valid entry agent");
    if (excludeTplId !== undefined) {
      const ex = excludeTplId ? await existingChildRule(Number(excludeTplId), mode === "chain" && entryMembers.length ? Number(members[0]?.id || 0) : Number(m.id), e.hostId) : null;
      entries.push({ hostId: e.hostId, ignoreRuleIds: [Number(excludeTplId || 0), ...exclChildren, Number(ex?.id || 0)].filter(Boolean) });
    }
    policy = combinePortPolicies(policy, e.policy);
  }
  return { policy: intersectGroupRange(policy, g), entries };
}
async function throwPortUsedError(hid: number, port: number, proto?: unknown): Promise<never> {
  if (isHostPortExternallyOccupied(hid, port, proto)) throw new Error(`入口主机 ${(await getHostById(hid) as any)?.name || `#${hid}`} 的端口 ${port} 已被主机上的其他服务或 Agent 占用`);
  throw new Error(`Entry agent port ${port} is already used`);
}

export const getForwardGroupEntryPortPolicy = async (groupId: number): Promise<PortPolicy> => (await resolveGroupPortPolicy(groupId)).policy;
export async function findAvailableForwardGroupPort(groupId: number, excludeTplId?: number | null, allowedRange?: { start: number; end: number; ranges?: Array<{ start: number; end: number }> } | null, protocol?: unknown, unavailablePorts: Iterable<number> = [], opts?: { sequential?: boolean; preferExcludePorts?: Iterable<number> }) {
  let { policy, entries } = await resolveGroupPortPolicy(groupId, excludeTplId ?? null);
  if (allowedRange) policy = combinePortPolicies(policy, portPolicyFrom(allowedRange.ranges?.length ? { portRanges: allowedRange.ranges } : { portRangeStart: allowedRange.start, portRangeEnd: allowedRange.end }));
  const candidates = candidatePortsForGroup(policy); if (!candidates.length) return null;
  const usedSets = await Promise.all(entries.map((e) => getUsedPortsOnHost(e.hostId, e.ignoreRuleIds, protocol, undefined, false))), unavailable = new Set(uniquePositiveIds(unavailablePorts)), prefExcl = new Set(uniquePositiveIds(opts?.preferExcludePorts)), db = await getDb();
  if (db) {
    const ehids = uniquePositiveIds(entries.map((e) => e.hostId)), ignoreSet = new Set(uniquePositiveIds([...entries.flatMap((e) => e.ignoreRuleIds), excludeTplId]));
    for (const r of await db.select({ id: forwardRules.id, forwardGroupRuleId: forwardRules.forwardGroupRuleId, port: forwardRules.sourcePort }).from(forwardRules).where(and(eq(forwardRules.isEnabled, false), eq(forwardRules.pendingDelete, false), ehids.length ? or(eq(forwardRules.forwardGroupId, groupId), inArray(forwardRules.hostId, ehids)) : eq(forwardRules.forwardGroupId, groupId))) as any[]) {
      const rid = Number(r.id || 0), tid = Number(r.forwardGroupRuleId || 0), p = Number(r.port);
      if (!ignoreSet.has(rid) && !(tid > 0 && ignoreSet.has(tid)) && Number.isInteger(p) && p > 0 && p <= 65535) prefExcl.add(p);
    }
  }
  const avail = (p: number, skip = false) => !unavailable.has(p) && (!skip || !prefExcl.has(p)) && usedSets.every((s) => !s.has(p));
  const pick = (skip: boolean, rand: boolean) => { if (rand) for (let i = 0; i < Math.min(120, candidates.length); i++) { const p = candidates[Math.floor(Math.random() * candidates.length)]; if (avail(p, skip)) return p; } return candidates.find((p) => avail(p, skip)) ?? null; };
  const rand = !(opts?.sequential ?? true);
  return (prefExcl.size ? pick(true, rand) : null) ?? pick(false, rand);
}

export async function validateForwardGroupRuleConfig(groupId: number, config: ForwardGroupRuleConfig) {
  const g = await getForwardGroupById(groupId); if (!g) throw new Error("Forward group does not exist");
  if (!(await runtimeDepsEnabled(g))) throw new Error("转发资源未启用或关联入口组已停用");
  const sourcePort = Number(config.sourcePort || 0), protocol = normProto(config.protocol);
  if (!Number.isInteger(sourcePort) || sourcePort < 1 || sourcePort > 65535) throw new Error("Forward group entry port must be 1-65535");
  const ms = sortedMembers(g), mode = groupModeOf(g);
  if (!ms.length) throw new Error("Forward group has no members");
  if (isCollectionMode(mode)) throw new Error("Entry/exit groups cannot be used directly as forwarding rules");
  if (mode === "port") assertPortMembers(g.groupType, ms);
  const enabledMs = ms.filter((m: any) => dbBool(m?.isEnabled)), ce = mode === "chain" ? await chainEntryMembers(g) : [];
  if (mode === "chain") {
    const hasExt = ce.length > 0;
    if (String((g as any).groupType || "host") !== "host") throw new Error("Port forwarding chain only supports host members");
    assertChainCount(enabledMs.length, hasExt, true);
    for (const [i, m] of enabledMs.entries()) {
      if (m.memberType !== "host") throw new Error("Port forwarding chain only supports host members");
      const h = await getHostById(Number(m.hostId)); if (!h) throw new Error("Host does not exist");
      if (i === 0 && !hasExt) { if (!entryAddr(h)) throw new Error("Port forwarding chain entry host has no entry address"); }
      else if (!resolveChainConnectHost(m, h)) throw new Error("Port forwarding chain host has no usable connect address");
    }
    const chids = new Set(enabledMs.map((m: any) => Number(m.hostId || 0)));
    for (const em of ce) {
      const h = await getHostById(Number(em.hostId)); if (!h || !entryAddr(h)) throw new Error("Entry group host has no entry address");
      if (chids.has(Number(em.hostId || 0))) throw new Error("Entry group host cannot also be used inside the port forwarding chain");
    }
  }
  const checkMs = mode === "chain" ? (ce.length ? ce : enabledMs.slice(0, 1)) : ms, firstChain = mode === "chain" ? enabledMs[0] || null : null;
  const exclChildren = config.excludeTemplateRuleId ? uniquePositiveIds((await getForwardGroupChildRulesForTemplate(Number(config.excludeTemplateRuleId))).map((r: any) => r.id)) : [], portHosts: any[] = [];
  for (const m of checkMs) {
    if (!dbBool(m?.isEnabled)) continue;
    const hid = await memberEntryHostId(m); if (!hid) throw new Error("Forward group member has no valid entry agent");
    await assertEntryPortAllowed(m, sourcePort, undefined, g);
    if (mode === "port") { const h = await getHostById(hid); if (h) portHosts.push(h); }
    const ex = config.excludeTemplateRuleId ? await existingChildRule(Number(config.excludeTemplateRuleId), mode === "chain" && ce.length && firstChain ? Number(firstChain.id) : Number(m.id), hid) : null;
    if (await isPortUsedForChild(hid, sourcePort, [Number(config.excludeTemplateRuleId || 0), ...exclChildren, Number(ex?.id || 0)].filter(Boolean), protocol)) await throwPortUsedError(hid, sourcePort, protocol);
  }
  const toolMsg = missingPortForwardToolMessage(portForwardToolPreflight(portHosts, g.forwardType), g.forwardType);
  if (toolMsg) throw new MissingPortForwardToolError(toolMsg);
  return g;
}

export function filterForwardGroupFieldsForUse(groups: any[], scope?: { hostIds: ReadonlySet<number>; tunnelIds: ReadonlySet<number>; groupHostIds?: ReadonlyMap<number, ReadonlySet<number>>; groupTunnelIds?: ReadonlyMap<number, ReadonlySet<number>> }, callerUserId?: number) {
  const uid = Math.floor(Number(callerUserId || 0)), sum = (l: any[], k: string) => l.reduce((a, s) => a + Number(s[k] || 0), 0);
  const projectRt = (g: any) => {
    if (!Array.isArray(g.ruleRuntimeStatuses)) return { templateRuleCount: g.templateRuleCount !== undefined ? 0 : undefined, runtimeStatus: g.runtimeStatus, runtimeExpectedRuleCount: g.runtimeExpectedRuleCount, runtimeConfiguredRuleCount: g.runtimeConfiguredRuleCount, runtimeRunningRuleCount: g.runtimeRunningRuleCount, runtimeFailedRuleCount: g.runtimeFailedRuleCount, ruleRuntimeStatuses: undefined };
    const scoped = uid > 0 ? g.ruleRuntimeStatuses.filter((i: any) => Number(i?.userId || 0) === uid).map(({ userId: _u, ...s }: any) => s) : [], dis = !dbBool(g.isEnabled, true), active = scoped.filter((s: any) => s.status !== "disabled"), cfg = sum(dis || !active.length ? scoped : active, "configuredRuleCount");
    if (dis || !active.length) return { templateRuleCount: scoped.length, runtimeStatus: (dis ? "disabled" : "idle") as "disabled" | "idle", runtimeExpectedRuleCount: 0, runtimeConfiguredRuleCount: cfg, runtimeRunningRuleCount: 0, runtimeFailedRuleCount: 0, ruleRuntimeStatuses: scoped };
    const exp = sum(active, "expectedRuleCount"), run = sum(active, "runningRuleCount");
    return { templateRuleCount: scoped.length, runtimeStatus: (exp > 0 && active.every((i: any) => i.status === "running") ? "running" : run > 0 ? "degraded" : "pending") as "running" | "degraded" | "pending", runtimeExpectedRuleCount: exp, runtimeConfiguredRuleCount: cfg, runtimeRunningRuleCount: run, runtimeFailedRuleCount: Math.max(0, exp - run), ruleRuntimeStatuses: scoped };
  };
  const memVis = (g: any, m: any) => { if (!scope) return true; const gid = Number(g?.id || 0), gh = scope.groupHostIds?.get(gid), gt = scope.groupTunnelIds?.get(gid), isT = m?.memberType === "tunnel"; return (gh || gt) ? !!(isT ? gt?.has(Number(m.tunnelId || 0)) : gh?.has(Number(m.hostId || 0))) : (isT ? scope.tunnelIds.has(Number(m.tunnelId || 0)) : scope.hostIds.has(Number(m.hostId || 0))); };
  const hostVis = (g: any, m: any) => !scope || scope.hostIds.has(Number(m?.host?.id || m?.hostId || 0)) || !!scope.groupHostIds?.get(Number(g?.id || 0))?.has(Number(m?.host?.id || m?.hostId || 0));
  return groups.map((g: any) => ({
    id: g.id, name: g.name, remark: g.remark || null, groupType: g.groupType, groupMode: groupModeOf(g), exitStrategy: normalizeExitGroupStrategy(g.exitStrategy), entryGroupId: g.entryGroupId ?? null, forwardType: g.forwardType, justforwardTcpMode: g.justforwardTcpMode || "sockmap", domain: g.domain, recordType: g.recordType, rateLimitMbps: Math.max(0, Math.floor(Number(g.rateLimitMbps || 0))), trafficMultiplier: g.trafficMultiplier, portRangeStart: g.portRangeStart ?? null, portRangeEnd: g.portRangeEnd ?? null, failoverSeconds: g.failoverSeconds, recoverSeconds: g.recoverSeconds, chinaHealthCheckEnabled: dbBool(g.chinaHealthCheckEnabled), chinaHealthCheckTarget: g.chinaHealthCheckTarget || null, telegramSwitchNotifyEnabled: !!g.telegramSwitchNotifyEnabled, ddnsAutoResolveEnabled: g.ddnsAutoResolveEnabled !== false, autoFailback: g.autoFailback, isEnabled: dbBool(g.isEnabled, true), lastStatus: g.lastStatus, lastDdnsValue: g.lastDdnsValue, lastFailoverAt: g.lastFailoverAt, lastRecoverAt: g.lastRecoverAt, ...projectRt(g), availability: g.availability ?? null,
    members: (g.members || []).filter((m: any) => memVis(g, m)).map((m: any) => {
      const hv = hostVis(g, m);
      return { id: m.id, groupId: m.groupId, memberType: m.memberType, hostId: m.hostId ?? null, tunnelId: m.tunnelId ?? null, connectHost: hv ? m.connectHost ?? null : null, entryAddress: hv ? m.entryAddress ?? null : null, healthStatus: m.healthStatus, lastLatencyMs: m.lastLatencyMs, chinaHealthStatus: m.chinaHealthStatus, chinaHealthLatencyMs: m.chinaHealthLatencyMs, chinaHealthCheckedAt: m.chinaHealthCheckedAt, priority: m.priority, isEnabled: dbBool(m.isEnabled, true), host: m.host && hv ? { id: m.host.id, name: m.host.name, ip: m.host.ip, ipv4: m.host.ipv4, ipv6: m.host.ipv6, entryIp: m.host.entryIp, tunnelEntryIp: m.host.tunnelEntryIp, ddnsEnabled: m.host.ddnsEnabled, ddnsDomain: m.host.ddnsDomain, isOnline: !!m.host.isOnline, lastHeartbeat: m.host.lastHeartbeat ?? null, ...(m.host.portRangeStart !== undefined ? { portRangeStart: m.host.portRangeStart ?? null } : {}), ...(m.host.portRangeEnd !== undefined ? { portRangeEnd: m.host.portRangeEnd ?? null } : {}) } : null };
    }),
  }));
}

async function refreshRuleEndpoints(rule: any, reason: string) {
  if (!rule) return;
  const hid = Number(rule.hostId), t = (rule as any).tunnelId ? await getTunnelById(Number((rule as any).tunnelId)) : null, eh = Number(t?.entryHostId || 0), xh = Number(t?.exitHostId || 0);
  await afterDatabaseCommit(() => { const push = (id: number, tag: string) => { invalidateAgentDesiredStateCache(id); pushAgentRefresh(id, tag, { urgent: true }); }; push(hid, reason); if (eh > 0) push(eh, `${reason}-entry`); if (xh > 0) push(xh, `${reason}-exit`); });
}
async function refreshForwardChainRuntime(groupId: number, reason: string) {
  const g = await getForwardGroupById(groupId); if (!g || groupModeOf(g) !== "chain") return;
  const mhids = await Promise.all((sortedMembers(g, true) as any[]).map((m) => memberEntryHostId(m).catch(() => 0)));
  const hids = uniquePositiveIds([...(await chainEntryMembers(g)).map((m: any) => m?.hostId), ...mhids, ...((await getForwardGroupChildRules(groupId)) as any[]).map((r) => r?.hostId)]);
  for (const hid of hids) { invalidateAgentDesiredStateCache(hid); pushAgentRefresh(hid, `${reason}-chain-${groupId}`, { urgent: true }); }
  if (hids.length) appendPanelLog("info", `[ForwardChain] refresh group=${groupId} reason=${reason} hosts=${hids.join(",")}`);
}
async function runtimeDepsEnabled(g: any) {
  if (!dbBool(g?.isEnabled)) return false;
  const mode = groupModeOf(g), egId = Number(g?.entryGroupId || 0); if ((mode !== "chain" && mode !== "port") || egId <= 0) return true;
  const eg = await getForwardGroupById(egId) as any; return dbBool(eg?.isEnabled) && groupModeOf(eg) === "entry";
}
async function refreshControlledRules(rules: any[], reason: string) {
  const nonTpls = rules.filter((r) => !r?.isForwardGroupTemplate), hids = uniquePositiveIds(nonTpls.map((r) => r?.hostId)), tids = uniquePositiveIds(nonTpls.map((r) => r?.tunnelId));
  await afterDatabaseCommit(async () => { for (const hid of hids) pushAgentRefresh(hid, reason, { urgent: true }); for (const tid of tids) { const t = await getTunnelById(tid); if (t) await refreshControlledTunnelRuntime(t, reason); } });
}
export async function refreshForwardGroupRuntime(groupId: number, reason = "forward-group-runtime-updated") {
  const rules = ((await getForwardGroupChildRules(Number(groupId))) as any[]).filter((r) => !dbBool(r?.pendingDelete));
  await refreshControlledRules(rules, reason); return rules.length;
}
async function disableRulesByGroupIds(groupIds: number[], reason: string) {
  const ids = uniquePositiveIds(groupIds), db = ids.length ? await getDb() : null; if (!db) return 0;
  const controlled = ((await chunkedQuery(ids, (c) => db.select().from(forwardRules).where(and(inArray(forwardRules.forwardGroupId, c), eq(forwardRules.pendingDelete, false))))) as any[]).filter((r) => dbBool(r.isEnabled) || dbBool(r.disabledByTunnel) || dbBool(r.disabledByGroup)), cids = uniquePositiveIds(controlled.map((r) => r.id));
  if (cids.length) {
    const now = nowDate();
    for (const chunk of inChunks(cids, 400)) await db.update(forwardRules).set({ isEnabled: false, isRunning: false, disabledByGroup: true, updatedAt: now } as any).where(inArray(forwardRules.id, chunk));
    touchTopology(); await refreshControlledRules(controlled, reason);
  }
  return cids.length;
}
async function restoreRulesByGroupId(groupId: number, reason: string) {
  const g = await getForwardGroupById(groupId) as any, db = g && await runtimeDepsEnabled(g) ? await getDb() : null; if (!db) return 0;
  const rules = await db.select().from(forwardRules).where(and(eq(forwardRules.forwardGroupId, groupId), eq(forwardRules.disabledByGroup, true), eq(forwardRules.pendingDelete, false)));
  for (const r of rules as any[]) await db.update(forwardRules).set({ isEnabled: dbBool(r.isForwardGroupTemplate) && !dbBool(r.disabledByTunnel) && !dbBool(r.disabledByUser) && !String(r.protocolBlockReason || "").trim(), isRunning: false, disabledByGroup: false, updatedAt: nowDate() } as any).where(eq(forwardRules.id, Number(r.id)));
  if (rules.length) touchTopology();
  await syncForwardGroupRules(groupId); await refreshControlledRules(rules as any[], reason); return rules.length;
}
async function setTunnelsEnabledByGroup(groupId: number, mode: "entry" | "exit", isEnabled: boolean) {
  const db = await getDb(); if (!db) return 0;
  let changed = 0;
  for (const row of await db.select().from(tunnels).where(mode === "entry" ? eq(tunnels.entryGroupId, groupId) : eq(tunnels.exitGroupId, groupId)) as any[]) {
    const tid = Number(row.id || 0); if (tid <= 0) continue;
    await withKeyedTaskLock(`tunnel:${tid}`, async () => {
      const t = await getTunnelById(tid) as any;
      if (!t || (!isEnabled && !dbBool(t.isEnabled) && !dbBool(t.disabledByGroup))) return;
      if (isEnabled) {
        if (!dbBool(t.disabledByGroup)) return;
        for (const [id, gm] of [[Number(t.entryGroupId || 0), "entry"], [Number(t.exitGroupId || 0), "exit"]] as const) if (id > 0) { const g = await getForwardGroupById(id) as any; if (!dbBool(g?.isEnabled) || groupModeOf(g) !== gm) return; }
      }
      const patch = { isEnabled, isRunning: false, disabledByGroup: !isEnabled };
      await updateTunnel(tid, patch as any);
      if (isEnabled) await restoreForwardRulesByTunnel(tid); else await disableForwardRulesByTunnel(tid);
      await refreshControlledTunnelRuntime({ ...t, ...patch }, `${mode}-group-${isEnabled ? "enabled" : "disabled"}`, { resetRules: true });
      changed += 1;
    });
  }
  return changed;
}
export async function setForwardGroupEnabled(groupId: number, isEnabled: boolean) {
  const g = await getForwardGroupById(groupId) as any; if (!g) throw new Error("转发资源不存在");
  const mode = groupModeOf(g), wasEnabled = dbBool(g.isEnabled);
  if (isEnabled && mode === "exit" && !sortedMembers(g, true).some((m: any) => m?.memberType === "host")) throw new Error("Enabled exit group must contain at least one enabled host");
  if (isEnabled && (mode === "chain" || mode === "port") && Number(g.entryGroupId || 0) > 0) { const eg = await getForwardGroupById(Number(g.entryGroupId)) as any; if (!dbBool(eg?.isEnabled) || groupModeOf(eg) !== "entry") throw new Error("关联入口组未启用，请先开启入口组"); }
  const ruleGids = mode === "entry" ? await dependentChainGroupIds(groupId) : isCollectionMode(mode) ? [] : [groupId], db = await getDb();
  if (!db) throw new Error("Database not available");
  await db.update(forwardGroups).set({ isEnabled, updatedAt: nowDate() } as any).where(eq(forwardGroups.id, groupId)); touchTopology();
  let affectedRules = 0, affectedTunnels = 0;
  const disableAll = async (reason: string) => { affectedRules = await disableRulesByGroupIds(ruleGids, reason); for (const id of ruleGids) await syncForwardGroupRules(id); if (mode === "entry" || mode === "exit") affectedTunnels = await setTunnelsEnabledByGroup(groupId, mode, false); };
  try {
    if (!isEnabled) await disableAll(`${mode}-group-disabled`);
    else {
      for (const id of ruleGids) affectedRules += await restoreRulesByGroupId(id, `${mode}-group-enabled`);
      if (mode === "entry" || mode === "exit") affectedTunnels = await setTunnelsEnabledByGroup(groupId, mode, true);
      if (mode === "failover" || mode === "entry" || mode === "exit") await runForwardGroupFailover(groupId, { manual: true, forceSync: true });
    }
  } catch (err) {
    if (isEnabled && !wasEnabled) {
      try { await db.update(forwardGroups).set({ isEnabled: false, updatedAt: nowDate() } as any).where(eq(forwardGroups.id, groupId)); touchTopology(); await disableAll(`${mode}-group-enable-rollback`); }
      catch (rbErr) { appendPanelLog("warn", `[ForwardGroup] enable rollback failed group=${groupId}: ${rbErr instanceof Error ? rbErr.message : String(rbErr)}`); }
    }
    throw err;
  }
  await insertForwardGroupEvent(groupId, null, isEnabled ? "enabled" : "disabled", isEnabled ? "链路资源已启用。" : "链路资源已停用，关联规则已受控关闭。");
  return { success: true, affectedRules, affectedTunnels };
}

async function preferredSharedListenPort(t: any, ruleId: number, enabled: boolean) {
  if (!usesSharedTunnelPrimaryListener(t)) return null;
  const tid = Number(t?.id || 0), lp = Number(t?.listenPort || 0);
  if (tid <= 0 || lp <= 0 || (!usesSharedGostTunnelListener(t) && !dbBool(enabled, true))) return null;
  if (usesSharedGostTunnelListener(t)) return lp;
  const activeIds = uniquePositiveIds(((await getForwardRulesByTunnel(tid)) as any[]).filter((c) => c && !dbBool(c.isForwardGroupTemplate) && !dbBool(c.pendingDelete) && dbBool(c.isEnabled) && String(c.forwardType || "").trim().toLowerCase() === "gost" && Number(c.id || 0) !== Number(ruleId || 0)).map((c) => c.id)), cid = Number(ruleId || 0);
  return cid <= 0 ? (activeIds.length === 0 ? lp : null) : (Math.min(...activeIds, cid) === cid ? lp : null);
}
function baseChildPayload(g: any, tpl: any, m: any, ex: any) {
  const disabledByUser = dbBool(tpl?.disabledByUser), disabledByTunnel = dbBool(tpl?.disabledByTunnel) || dbBool(ex?.disabledByTunnel), protocolBlockReason = strOrNull(tpl?.protocolBlockReason) ?? strOrNull(ex?.protocolBlockReason);
  return { gostMode: "direct", gostRelayHost: null, gostRelayPort: null, tunnelId: null as number | null, tunnelExitPort: null as number | null, forwardGroupId: Number(g.id), forwardGroupRuleId: Number(tpl.id), forwardGroupMemberId: Number(m.id), isForwardGroupTemplate: false, telegramErrorNotifyEnabled: dbBool((tpl as any).telegramErrorNotifyEnabled), blockHttp: false, blockSocks: false, blockTls: false, proxyProtocolExitReceive: false, proxyProtocolExitSend: false, tcpFastOpen: false, zeroCopy: false, udpOverTcp: false, udpOverTcpPort: null, failoverEnabled: false, failoverStrategy: "fallback", failoverTargets: null as any, failoverSeconds: 60, recoverSeconds: 120, autoFailback: true, isEnabled: !disabledByUser && !disabledByTunnel && !protocolBlockReason, disabledByGroup: false, disabledByTunnel, disabledByUser, protocolBlockReason, isRunning: false, pendingDelete: false, userId: Number(tpl.userId) };
}
const runtimeKeyEq = (k: string, l: unknown, r: unknown) => k === "forwardType" ? normFt(l) === normFt(r) : k.startsWith("proxyProtocol") && k !== "proxyProtocolVersion" ? dbBool(l) === dbBool(r) : numOrNull(l) === numOrNull(r);
async function disableExistingChild(ex: any, reason: string, defer = false) { if (ex && (dbBool(ex.isEnabled) || dbBool(ex.isRunning))) { await updateForwardRule(Number(ex.id), { isEnabled: false, isRunning: false } as any); if (!defer) await refreshRuleEndpoints(ex, reason); } }
async function upsertChildRule(ex: any, payload: any, hid: number, opts: SyncForwardGroupRulesOptions, res?: ForwardGroupSyncResources, clearDiag = false, isPortMode = false) {
  if (ex) {
    if (canPreserveChildRuntime(ex, payload, opts, await syncHostById(hid, res), isPortMode)) {
      const patch: Record<string, unknown> = {};
      if (String(ex?.name || "") !== String(payload?.name || "")) patch.name = payload.name;
      if (Number(ex?.userId || 0) !== Number(payload?.userId || 0)) patch.userId = Number(payload.userId);
      if (dbBool(ex?.telegramErrorNotifyEnabled) !== dbBool(payload?.telegramErrorNotifyEnabled)) patch.telegramErrorNotifyEnabled = dbBool(payload?.telegramErrorNotifyEnabled);
      if (Object.keys(patch).length) await updateForwardRule(Number(ex.id), patch as any);
      return { ruleId: Number(ex.id), preserved: true };
    }
    await updateForwardRule(Number(ex.id), clearDiag ? { ...payload, runtimeDiagnostic: null } : payload);
    return { ruleId: Number(ex.id), preserved: false };
  }
  return { ruleId: await createForwardRule(payload), preserved: false };
}

async function ensureMemberRuleForTemplate(g: any, tpl: any, m: any, opts: SyncForwardGroupRulesOptions = {}, res?: ForwardGroupSyncResources) {
  const ex = res?.childByMemberTemplate ? res.childByMemberTemplate.get(`${Number(tpl.id)}:${Number(m.id)}`) : await existingChildRule(Number(tpl.id), Number(m.id)), enabled = dbBool(g?.isEnabled) && dbBool(tpl?.isEnabled) && dbBool(m?.isEnabled);
  if (!enabled) { await disableExistingChild(ex, "forward-group-child-disabled"); return null; }
  const hid = await memberEntryHostId(m, res); if (!hid) throw new Error("Forward group member has no valid entry agent");
  await assertEntryPortAllowed(m, Number(tpl.sourcePort), res, g);
  const mode = groupModeOf(g), sameListener = mode === "failover" && ex && dbBool(ex.isEnabled) && Number(ex.hostId) === hid && Number(ex.sourcePort) === Number(tpl.sourcePort) && String(ex.protocol) === String(tpl.protocol);
  if (!sameListener && await isPortUsedForChild(hid, Number(tpl.sourcePort), [Number(tpl.id), Number(ex?.id || 0)].filter(Boolean), tpl.protocol)) throw new PortEntryConfigurationError(`Entry agent port ${tpl.sourcePort} is already used`);
  if (mode === "port" && Number(g.entryGroupId || 0) > 0) {
    const h = await syncHostById(hid, res), toolMsg = h ? missingPortForwardToolMessage(portForwardToolPreflight([h], g.forwardType), g.forwardType) : null;
    if (toolMsg) throw new PortEntryConfigurationError(toolMsg);
    try { assertNoDirectSelfForwardLoop({ host: h, sourcePort: Number(tpl.sourcePort), targetIp: tpl.targetIp, targetPort: Number(tpl.targetPort) }); } catch (err) { throw new PortEntryConfigurationError(err instanceof Error ? err.message : String(err)); }
  }
  let exitRes: HostPortReservation | null = null;
  try {
    let tunnelId: number | null = null, tunnelExitPort: number | null = null, t: any = null;
    if (m.memberType === "tunnel") {
      tunnelId = Number(m.tunnelId); t = await getTunnelById(tunnelId); if (!t) throw new Error("Tunnel does not exist");
      if (!dbBool(t.isEnabled)) { await disableExistingChild(ex, "forward-group-tunnel-disabled"); return null; }
      const exit = await syncHostById(Number(t.exitHostId), res), sharedP = usesSharedTunnelPrimaryListener(t), repair = sharedP ? await ensureTunnelListenerPortPolicy(t, { hostId: Number(t.exitHostId), syncSharedPrimaryRule: true }) : null;
      if (sharedP && !repair) throw new Error("Tunnel exit agent has no available listener port");
      const sharedLp = await preferredSharedListenPort(t, Number(ex?.id || 0), enabled);
      if (repair?.reservation && Number(sharedLp || 0) === repair.port) exitRes = repair.reservation; else repair?.reservation.release();
      if (!exitRes) exitRes = await reserveTunnelExitPort({ hostId: Number(t.exitHostId), preferredStart: (exit as any)?.portRangeStart, preferredEnd: (exit as any)?.portRangeEnd, currentPort: sharedLp ?? Number(ex?.tunnelExitPort || 0), excludeRuleIds: [Number(tpl.id), Number(ex?.id || 0)].filter(Boolean), allowSameTunnelListener: Number(sharedLp || 0) > 0, excludeTunnelId: Number(t.id), protocol: "both" });
      if (!exitRes) throw new Error("Tunnel exit agent has no available port");
      tunnelExitPort = exitRes.port;
    }
    const proto = String(tpl.protocol || "both"), tcp = proto === "tcp" || proto === "both", udp = proto === "udp" || proto === "both", gFt = String((g as any)?.forwardType || "").trim().toLowerCase(), isT = m.memberType === "tunnel", tMode = String(t?.mode || "").toLowerCase();
    const dSrc = mode === "port" || (mode === "failover" && dbBool((g as any)?.failoverRuntimeInheritanceEnabled) && (gFt === "gost" || gFt === "realm" || gFt === "justforward")) ? g : tpl, dFt = normFt((dSrc as any).forwardType), dJfMode = String((dSrc as any).justforwardTcpMode || "sockmap").trim().toLowerCase() === "tc_l4" ? "tc_l4" : "sockmap", dProxy = tcp && (dFt === "gost" || dFt === "realm" || (dFt === "justforward" && dJfMode === "sockmap")), tProxy = isT && !!t && isProxyProtocolTunnelMode(tMode), tJf = isT && tMode === "justforward", childFo = dbBool((tpl as any).failoverEnabled) && (isT ? MAIN_BACKUP_GOST_MODES.has(tMode) : (dFt === "gost" || dFt === "realm" || dFt === "justforward"));
    const payload: any = {
      ...baseChildPayload(g, tpl, m, ex), hostId: hid, name: `[Group:${g.name}] ${tpl.name}`, forwardType: isT ? "gost" : dFt, justforwardTcpMode: dJfMode, protocol: proto, tunnelId, tunnelExitPort, sourcePort: Number(tpl.sourcePort), targetIp: tpl.targetIp, targetPort: Number(tpl.targetPort),
      proxyProtocolReceive: isT ? tProxy && tcp && dbBool(t.proxyProtocolReceive) : dProxy && dbBool((dSrc as any).proxyProtocolReceive), proxyProtocolSend: isT ? tProxy && tcp && dbBool(t.proxyProtocolSend) : dProxy && dbBool((dSrc as any).proxyProtocolSend),
      proxyProtocolExitReceive: isT ? tProxy && tcp && dbBool(t.proxyProtocolExitReceive) : false, proxyProtocolExitSend: isT ? tProxy && tcp && dbBool(t.proxyProtocolExitSend) : false,
      proxyProtocolVersion: (isT ? tProxy && Number(t.proxyProtocolVersion) === 2 : dProxy && Number((dSrc as any).proxyProtocolVersion) === 2) ? 2 : 1,
      tcpFastOpen: isT && tJf && tcp && dbBool(t.tcpFastOpen), udpOverTcp: isT && tJf && udp && dbBool(t.udpOverTcp), failoverEnabled: childFo, failoverStrategy: (tpl as any).failoverStrategy || "fallback", failoverTargets: childFo ? (tpl as any).failoverTargets || null : null, failoverSeconds: Number((tpl as any).failoverSeconds || 60), recoverSeconds: Number((tpl as any).recoverSeconds || 120), autoFailback: dbBool((tpl as any).autoFailback, true),
    };
    if (ex && mode === "failover" && !dbBool((g as any)?.failoverRuntimeInheritanceEnabled)) for (const k of ["forwardType", "proxyProtocolReceive", "proxyProtocolSend", "proxyProtocolVersion"]) if (runtimeKeyEq(k, ex?.[k], (g as any)?.[k]) && !runtimeKeyEq(k, (g as any)?.[k], tpl?.[k])) payload[k] = ex[k];
    const { ruleId, preserved } = await upsertChildRule(ex, payload, hid, opts, res, true, mode === "port"); if (preserved) return ruleId;
    if (mode === "failover") await markForwardGroupRulesSyncPending([ruleId]);
    const rec = ex ? { ...ex, ...payload, id: ruleId } : { ...payload, id: ruleId };
    if (isT) { const rt = await getTunnelById(Number(tunnelId || 0)); exitRes?.release(); exitRes = null; if (rt) await reconcileForwardRuleTunnelExits(rec, rt); }
    await refreshRuleEndpoints(rec, ex ? "forward-group-child-updated" : "forward-group-child-created");
    return ruleId;
  } finally { exitRes?.release(); }
}

async function reserveChainListenerPort(tpl: any, m: any, hid: number, opts: Pick<SyncForwardGroupRulesOptions, "createMissing"> = {}, res?: ForwardGroupSyncResources) {
  const ex = await existingChildRule(Number(tpl.id), Number(m.id), hid); if (!dbBool(tpl?.isEnabled) || (!ex && opts.createMissing === false)) return null;
  const entry = await entryPortPolicyForMember(m, res); if (entry.hostId !== hid) throw new Error("Port forwarding chain member host changed during allocation");
  const ignore = [Number(tpl.id), Number(ex?.id || 0)].filter(Boolean), proto = normProto(tpl.protocol), pref = Number(ex?.sourcePort || 0), isUsed = (p: number) => isPortUsedOnHost(hid, p, ignore, proto, undefined, false);
  if (pref > 0 && isPortAllowedByPolicy(pref, entry.policy)) { const preserved = await reserveSpecificHostPort({ hostId: hid, port: pref, protocol: proto, isUsed }); if (preserved) return preserved; }
  const r = await reserveAvailableHostPort({ hostId: hid, protocol: proto, isUsed, findPort: (rp) => findAvailablePort(hid, null, null, proto, rp) });
  if (!r) throw new Error(`转发链成员主机 ${hid} 的端口区间内已无可用监听端口`); return r;
}
async function ensureChainRuleForTemplate(g: any, tpl: any, m: any, nextM: any | null, idx: number, total: number, opts: SyncForwardGroupRulesOptions = {}, ov: { sourceMember?: any | null; sourceHost?: any | null; sourcePort?: number | null; targetIp?: string | null; targetPort?: number | null; namePrefix?: string; isEntryHop?: boolean } = {}, res?: ForwardGroupSyncResources) {
  const srcM = ov.sourceMember || m; if (srcM.memberType !== "host") throw new Error("Port forwarding chain only supports host members");
  const srcHid = Number(ov.sourceHost?.id || srcM.hostId || 0), ex = await existingChildRule(Number(tpl.id), Number(m.id), srcHid);
  if (!ex && opts.createMissing === false) return null;
  if (!(dbBool(g?.isEnabled) && dbBool(tpl?.isEnabled) && dbBool(m?.isEnabled) && dbBool(srcM?.isEnabled))) { await disableExistingChild(ex, "forward-chain-child-disabled", !!opts.deferRefresh); return null; }
  if (m.memberType !== "host") throw new Error("Port forwarding chain only supports host members");
  const hid = srcHid || await memberEntryHostId(srcM, res); if (!hid) throw new Error("Port forwarding chain member has no valid entry agent");
  const srcPort = Number(ov.sourcePort || tpl.sourcePort);
  if (opts.validatePorts !== false) { await assertEntryPortAllowed(srcM, srcPort, res, g); if (await isPortUsedForChild(hid, srcPort, [Number(tpl.id), Number(ex?.id || 0)].filter(Boolean), tpl.protocol)) await throwPortUsedError(hid, srcPort, tpl.protocol); }
  let targetIp = String(tpl.targetIp || "").trim(), targetPort = Number(tpl.targetPort);
  if (ov.targetIp) { targetIp = String(ov.targetIp).trim(); targetPort = Number(ov.targetPort || tpl.sourcePort); }
  else if (nextM) {
    if (nextM.memberType !== "host") throw new Error("Port forwarding chain only supports host members");
    targetIp = resolveChainConnectHost(nextM, await syncHostById(Number(nextM.hostId), res)); targetPort = Number(ov.targetPort || tpl.sourcePort);
    if (!targetIp) throw new Error("Next chain host has no usable connect address");
  }
  const ft = normFt((g as any).forwardType || tpl.forwardType), proto = String(tpl.protocol || "both"), proxyOk = (proto === "tcp" || proto === "both") && (ft === "gost" || ft === "realm"), gSend = dbBool((g as any).proxyProtocolSend);
  const payload: any = { ...baseChildPayload(g, tpl, m, ex), hostId: hid, name: `[Chain:${g.name}] ${ov.namePrefix || `${idx + 1}/${total}`} ${tpl.name}`, forwardType: ft, protocol: proto, sourcePort: srcPort, targetIp, targetPort, proxyProtocolReceive: proxyOk && ((ov.isEntryHop ?? idx === 0) ? dbBool((g as any).proxyProtocolReceive) : gSend), proxyProtocolSend: proxyOk && gSend, proxyProtocolVersion: proxyOk && Number((g as any).proxyProtocolVersion) === 2 ? 2 : 1 };
  const { ruleId, preserved } = await upsertChildRule(ex, payload, hid, opts, res);
  if (!preserved && !opts.deferRefresh) await refreshRuleEndpoints(ex ? { ...ex, ...payload, id: ruleId } : { ...payload, id: ruleId }, ex ? "forward-chain-child-updated" : "forward-chain-child-created");
  return ruleId;
}

async function removeManagedRule(ruleId: number, opts: Pick<SyncForwardGroupRulesOptions, "deferRefresh"> = {}) {
  const rule = await getForwardRuleById(ruleId); if (!rule || dbBool(rule.pendingDelete)) return;
  await markForwardRulePendingDelete(Number(rule.id));
  if (opts.deferRefresh) await afterDatabaseCommit(() => refreshRuleEndpoints(rule, "forward-group-child-deleted")); else await refreshRuleEndpoints(rule, "forward-group-child-deleted");
}
async function clearLegacyMemberRules(db: any, members: any[], opts: Pick<SyncForwardGroupRulesOptions, "deferRefresh"> = {}) {
  for (const m of members) if (m.ruleId) { await removeManagedRule(Number(m.ruleId), opts); await db.update(forwardGroupMembers).set({ ruleId: null, updatedAt: nowDate() } as any).where(eq(forwardGroupMembers.id, m.id)); }
}

async function syncForwardGroupRulesUnlocked(groupId: number, opts: SyncForwardGroupRulesOptions = {}) {
  let g = await getForwardGroupById(groupId); if (!g) return;
  const db = await getDb();
  if (groupModeOf(g) === "port" && Number(g.entryGroupId || 0) > 0) {
    const entry = await getForwardGroupById(Number(g.entryGroupId));
    if (!entry || groupModeOf(entry) !== "entry" || Number(entry.userId) !== Number(g.userId)) throw new Error("入口组不存在或无权使用该入口组");
    const desired = sortedMembers(entry).map((m: any) => ({ memberType: "host" as const, hostId: Number(m.hostId), priority: Number(m.priority), isEnabled: dbBool(m.isEnabled) }));
    const sig = (l: any[]) => JSON.stringify(l.map((m) => [Number(m.hostId), Number(m.priority), dbBool(m.isEnabled)]));
    if (sig(sortedMembers(g)) !== sig(desired)) { await replaceForwardGroupMembers(groupId, desired, { skipSync: true, deferRefresh: true }); g = (await getForwardGroupById(groupId))!; }
    opts = { ...opts, preserveRuntime: true };
  }
  const ms = sortedMembers(g) as any[], mode = groupModeOf(g);
  if ((mode === "failover" || mode === "port") && opts.preserveRuntime) opts = { ...opts, preservePendingRuntime: true };
  const preserveRuntime = !!opts.preserveRuntime, activeChain = mode === "chain" ? ms.filter((m) => dbBool(m?.isEnabled)) : ms;
  if (mode === "port") { assertPortMembers(g.groupType, ms); await repairPortForwardRuleHostReferences(groupId); }
  const allTpls = await getForwardGroupTemplateRules(groupId) as any[], scoped = mode === "failover" && Number(opts.templateRuleId) > 0, tpls = scoped ? allTpls.filter((r) => Number(r.id) === Number(opts.templateRuleId)) : allTpls;
  if (scoped && !tpls.length) return;
  if (isCollectionMode(mode)) { for (const c of (await getForwardGroupChildRules(groupId)) as any[]) await removeManagedRule(Number(c.id)); for (const t of tpls) await markForwardRulePendingDelete(Number(t.id)); await clearLegacyMemberRules(db, ms); return; }

  await syncTemplateHostReferences(g, tpls);
  const rtEnabled = await runtimeDepsEnabled(g), hasEnabledTpls = allTpls.some((t) => dbBool(t?.isEnabled)), activeEntries = mode === "chain" ? await chainEntryMembers(g) : [], topoEntries = mode === "chain" ? await chainEntryMembers(g, true) : [];
  const allMs = [...ms, ...topoEntries], ts = await getTunnelsByIds(allMs.filter((m) => m.memberType === "tunnel").map((m) => Number(m.tunnelId)));
  const res: ForwardGroupSyncResources = { hosts: new Map((await getHostsByIds([...allMs.filter((m) => m.memberType === "host").map((m) => Number(m.hostId)), ...ts.flatMap((t) => [Number(t.entryHostId), Number(t.exitHostId)])])).map((h) => [Number(h.id), h])), tunnels: new Map(ts.map((t) => [Number(t.id), t])) };
  const scopedChildren = mode === "failover" ? (scoped ? await getForwardGroupChildRulesForTemplate(Number(opts.templateRuleId)) : await getForwardGroupChildRules(groupId)) : null;
  if (rtEnabled && hasEnabledTpls && mode === "chain" && activeEntries.length) { const chids = new Set(activeChain.map((m) => Number(m.hostId || 0))); for (const em of activeEntries) if (chids.has(await memberEntryHostId(em, res))) throw new Error("Entry group host cannot also be used inside the port forwarding chain"); }

  const liveMids = new Set((mode === "chain" ? activeChain : ms).map((m) => Number(m.id))), liveTids = new Set(tpls.map((r) => Number(r.id)));
  if (mode === "chain") {
    const liveKeys = new Set<string>(), first = activeChain[0] || null;
    for (const t of tpls) {
      if (first && topoEntries.length) for (const em of topoEntries) { const eh = await memberEntryHostId(em, res); if (eh > 0) liveKeys.add(`${Number(t.id)}:${Number(first.id)}:${eh}`); }
      for (const m of activeChain) { const h = await memberEntryHostId(m, res); if (h > 0) liveKeys.add(`${Number(t.id)}:${Number(m.id)}:${h}`); }
    }
    for (const c of (await getForwardGroupChildRules(groupId)) as any[]) if (!liveMids.has(Number(c.forwardGroupMemberId)) || !liveTids.has(Number(c.forwardGroupRuleId)) || !liveKeys.has(`${Number(c.forwardGroupRuleId)}:${Number(c.forwardGroupMemberId)}:${Number(c.hostId)}`)) await removeManagedRule(Number(c.id), opts);
  } else {
    const expH = new Map(await Promise.all(ms.map(async (m) => [Number(m.id), await memberEntryHostId(m, res)] as const))), expT = new Map(ms.map((m) => [Number(m.id), m.memberType === "tunnel" ? Number(m.tunnelId || 0) : 0]));
    const isLive = (c: any) => liveMids.has(Number(c.forwardGroupMemberId)) && liveTids.has(Number(c.forwardGroupRuleId)) && expH.get(Number(c.forwardGroupMemberId)) === Number(c.hostId) && expT.get(Number(c.forwardGroupMemberId)) === Number(c.tunnelId || 0);
    const children = (scopedChildren ?? await getForwardGroupChildRules(groupId)) as any[];
    for (const c of children) if (!isLive(c)) await removeManagedRule(Number(c.id), opts);
    if (scopedChildren) res.childByMemberTemplate = new Map(children.filter((c) => !dbBool(c.pendingDelete) && isLive(c)).map((c) => [`${Number(c.forwardGroupRuleId)}:${Number(c.forwardGroupMemberId)}`, c]));
  }
  await clearLegacyMemberRules(db, ms, opts);

  if (!rtEnabled || !hasEnabledTpls) {
    if (mode === "port" && Number(g.entryGroupId)) {
      for (const m of ms) if (m.syncDiagnostic) await db.update(forwardGroupMembers).set({ syncDiagnostic: null }).where(eq(forwardGroupMembers.id, Number(m.id)));
      if (String(g.lastMessage || "").startsWith("[PortEntrySync]")) await db.update(forwardGroups).set({ lastMessage: null }).where(eq(forwardGroups.id, groupId));
    }
    const activeCh = ((await getForwardGroupChildRules(groupId)) as any[]).filter((r) => !dbBool(r?.pendingDelete) && (dbBool(r.isEnabled) || dbBool(r.isRunning))), cids = uniquePositiveIds(activeCh.map((r) => r.id));
    if (cids.length) {
      const now = nowDate();
      for (const chunk of inChunks(cids, 400)) await db.update(forwardRules).set({ isEnabled: false, isRunning: false, updatedAt: now } as any).where(inArray(forwardRules.id, chunk));
      touchTopology(); if (!opts.deferRefresh) await refreshControlledRules(activeCh, "forward-group-runtime-disabled");
    }
    const runTids = uniquePositiveIds(tpls.filter((t) => dbBool(t.isRunning)).map((t) => t.id));
    if (runTids.length) {
      const now = nowDate();
      for (const chunk of inChunks(runTids, 400)) await db.update(forwardRules).set({ isRunning: false, updatedAt: now } as any).where(inArray(forwardRules.id, chunk));
    }
    return;
  }

  const markStopped = async (rid: number | null) => { if (rid && !preserveRuntime) await db.update(forwardRules).set({ isRunning: false, updatedAt: nowDate() }).where(eq(forwardRules.id, rid)); };
  const peFails: string[] = [], peFailsByM = new Map<number, Array<{ ruleId: number; message: string }>>();
  for (const tpl of tpls) {
    if (mode === "chain") {
      assertChainCount(activeChain.length, activeEntries.length > 0, true);
      if (opts.createMissing === false && (await Promise.all(activeChain.map(async (m) => { const h = await memberEntryHostId(m, res); return h > 0 ? existingChildRule(Number(tpl.id), Number(m.id), h) : null; }))).some((l) => !l)) continue;
      const chainRes: HostPortReservation[] = [];
      try {
        const ports: number[] = [];
        for (const [i, m] of activeChain.entries()) {
          if (i === 0 && !activeEntries.length) { ports.push(Number(tpl.sourcePort)); continue; }
          const hid = await memberEntryHostId(m, res); if (!hid) throw new Error("Port forwarding chain member has no valid entry agent");
          const r = await reserveChainListenerPort(tpl, m, hid, opts, res); if (r) chainRes.push(r); ports.push(r?.port || Number(tpl.sourcePort));
        }
        for (let i = activeChain.length - 1; i >= 0; i--) { const next = activeChain[i + 1] || null; await markStopped(await ensureChainRuleForTemplate(g, tpl, activeChain[i], next, i, activeChain.length, opts, { sourcePort: ports[i], targetPort: next ? ports[i + 1] : null, isEntryHop: !activeEntries.length && i === 0 }, res)); }
        if (activeEntries.length) {
          const first = activeChain[0], tip = resolveChainConnectHost(first, await syncHostById(Number(first.hostId), res)); if (!tip) throw new Error("First chain host has no usable connect address");
          for (const [ei, em] of activeEntries.entries()) {
            const ehid = await memberEntryHostId(em, res); if (activeChain.some((m) => Number(m.hostId || 0) === ehid)) throw new Error("Entry group host cannot also be used inside the port forwarding chain");
            await markStopped(await ensureChainRuleForTemplate(g, tpl, first, null, ei, activeEntries.length, opts, { sourceMember: em, sourceHost: await syncHostById(ehid, res), sourcePort: Number(tpl.sourcePort), targetIp: tip, targetPort: ports[0], namePrefix: `entry ${ei + 1}/${activeEntries.length}`, isEntryHop: true }, res));
          }
        }
      } finally { await afterDatabaseTransactionSettled(() => releaseHostPortReservations(chainRes)); }
    } else {
      for (const m of ms) {
        try { await markStopped(await ensureMemberRuleForTemplate(g, tpl, m, opts, res)); }
        catch (err) {
          if (mode !== "port" || !Number(g.entryGroupId) || !(err instanceof PortEntryConfigurationError)) throw err;
          peFails.push(`rule=${tpl.id} host=${m.hostId}: ${err.message}`);
          const list = peFailsByM.get(Number(m.id)) || []; list.push({ ruleId: Number(tpl.id), message: err.message }); peFailsByM.set(Number(m.id), list);
        }
      }
    }
    await markStopped(Number(tpl.id));
  }
  if (mode === "port" && Number(g.entryGroupId)) {
    for (const m of ms) { const diag = nextPortEntrySyncDiagnostic(m.syncDiagnostic, peFailsByM.get(Number(m.id)) || [], Date.now()); if (diag || m.syncDiagnostic) await db.update(forwardGroupMembers).set({ syncDiagnostic: diag ? JSON.stringify(diag) : null }).where(eq(forwardGroupMembers.id, Number(m.id))); }
    const msg = peFails.length ? `[PortEntrySync] ${peFails.slice(0, 10).join("; ").slice(0, 1800)}; retry=60s` : null;
    if (msg !== (g.lastMessage || null)) { await db.update(forwardGroups).set({ lastMessage: msg, updatedAt: nowDate() }).where(eq(forwardGroups.id, groupId)); await afterDatabaseCommit(() => appendPanelLog(msg ? "warn" : "info", msg ? `[PortEntrySync] group=${groupId} failures=${peFails.length} ${msg}` : `[PortEntrySync] group=${groupId} synchronized`)); }
    await afterDatabaseCommit(() => {
      if (peFails.length && Date.now() - (portEntryRetryLogs.get(groupId) || 0) >= 15 * 60_000) { setBoundedMapValue(portEntryRetryLogs, groupId, Date.now(), 10_000); appendPanelLog("warn", `[PortEntryRetry] group=${groupId} pendingHosts=${peFailsByM.size} failedRules=${peFails.length} retryNotBefore=${new Date(Date.now() + 60_000).toISOString()} healthyListenersPreserved=true; inspect node details for attempts and reasons`); }
      else if (!peFails.length) portEntryRetryLogs.delete(groupId);
    });
  }
  if (!preserveRuntime) for (const m of ms) if (m.memberType === "tunnel" && m.tunnelId && await getTunnelById(Number(m.tunnelId))) await updateTunnel(Number(m.tunnelId), { isRunning: false } as any);
}

async function syncGroupRulesLocked(groupId: number, opts: SyncForwardGroupRulesOptions = {}) {
  const g = await getForwardGroupById(groupId); if (!g) return;
  const mode = groupModeOf(g);
  if (mode === "port") await withDatabaseTransaction(() => syncForwardGroupRulesUnlocked(groupId, { preserveRuntime: true, ...opts }));
  else if (mode !== "chain") await syncForwardGroupRulesUnlocked(groupId, opts);
  else await withDatabaseTransaction(async () => { await syncForwardGroupRulesUnlocked(groupId, { ...opts, deferRefresh: true }); await afterDatabaseCommit(() => refreshForwardChainRuntime(groupId, "forward-chain-synced")); });
}
export async function withForwardGroupSyncTransaction<T>(groupId: number, work: () => Promise<T>, opts: SyncForwardGroupRulesOptions | ((result: T) => SyncForwardGroupRulesOptions) = {}): Promise<T> {
  if (isDatabaseTransactionActive()) throw new Error("Forward group sync transaction must start before a database transaction");
  return withKeyedTaskLock(`forward-group-sync:${groupId}`, () => withDatabaseTransaction(async () => { const r = await work(); await syncGroupRulesLocked(groupId, typeof opts === "function" ? opts(r) : opts); return r; }));
}
export async function syncForwardGroupRules(groupId: number, opts: SyncForwardGroupRulesOptions = {}) {
  if (isDatabaseTransactionActive()) throw new Error("Forward group sync lock must be acquired before starting a database transaction");
  return withKeyedTaskLock(`forward-group-sync:${groupId}`, () => syncGroupRulesLocked(groupId, opts));
}
export async function syncForwardGroupTemplateRule(templateRuleId: number) {
  const tpl = await getForwardRuleById(templateRuleId); if (tpl && (tpl as any).forwardGroupId) await syncForwardGroupRules(Number((tpl as any).forwardGroupId), { preserveRuntime: true, templateRuleId });
}

const insertMemberRow = (groupId: number, m: ForwardGroupMemberInput, i: number) => insertAndGetId("forward_group_members", { groupId, memberType: m.memberType, hostId: m.memberType === "host" ? m.hostId : null, tunnelId: m.memberType === "tunnel" ? m.tunnelId : null, connectHost: m.connectHost ?? null, priority: m.priority ?? i, isEnabled: dbBool(m.isEnabled, true), createdAt: nowDate(), updatedAt: nowDate() });
export async function createForwardGroup(data: InsertForwardGroup, members: ForwardGroupMemberInput[]) {
  if (!members.length) throw new Error("转发组至少需要一个成员");
  const mode = groupModeOf(data), ext = (mode === "chain" || mode === "port") && Number((data as any).entryGroupId || 0) > 0;
  validateModeMembers(mode, String((data as any).groupType || "host"), members, { externalEntry: ext });
  if (mode === "entry" && !String((data as any).domain || "").trim()) throw new Error("入口组需要指定入口域名");
  for (const m of members) await targetHostIdForMember(m);
  const norm = await Promise.all(members.map((m, i) => normalizeMemberInput(mode, m, i, { externalEntry: ext })));
  await validateForwardGroupRecordMembers({ ...data, groupMode: mode }, norm as any);
  const uid = Number((data as any).userId || 0);
  const sortOrder = (data as any).sortOrder === undefined ? Math.max(0, Math.floor(Number((await queryRaw<{ nextSortOrder: number }>(`SELECT COALESCE(MAX(${q("sortOrder")}), -1) + 1 AS ${q("nextSortOrder")} FROM ${q("forward_groups")} WHERE ${q("groupMode")} = ?${uid > 0 ? ` AND ${q("userId")} = ?` : ""}`, [mode, ...(uid > 0 ? [uid] : [])]).catch(() => []))[0]?.nextSortOrder || 0)) || 0) : Math.max(0, Math.floor(Number((data as any).sortOrder) || 0));
  return withDatabaseTransaction(async () => {
    const id = await insertAndGetId("forward_groups", { ...data, failoverRuntimeInheritanceEnabled: (data as any).failoverRuntimeInheritanceEnabled ?? true, groupMode: mode, sortOrder, forwardType: (data as any).forwardType || "iptables", sourcePort: Number((data as any).sourcePort || 1), protocol: (data as any).protocol || "both", targetIp: (data as any).targetIp || "0.0.0.0", targetPort: Number((data as any).targetPort || 1), createdAt: nowDate(), updatedAt: nowDate() } as any);
    for (const [i, m] of norm.entries()) await insertMemberRow(id, m, i);
    await insertForwardGroupEvent(id, null, "created", mode === "chain" ? "Port forwarding chain created; rules will generate hop routes when this chain is selected." : mode === "entry" ? "入口组已创建；开启自动解析后会把入口主机同步到同一个入口域名。" : mode === "exit" ? "出口组已创建；可在隧道中作为出口组选择。" : "Forward group created; use it from forwarding rules to generate member routes.");
    touchTopology(); return id;
  });
}
export async function reorderForwardGroups(groupMode: ForwardGroupMode, ids: number[], startIndex = 0) {
  const db = await getDb(); if (!db) throw new Error("Database not available");
  const mode = groupModeOf({ groupMode }), ordered = ids.map((id) => Math.floor(Number(id))).filter((id) => Number.isInteger(id) && id > 0);
  if (!ordered.length || new Set(ordered).size !== ordered.length) throw new Error("排序数据无效");
  const rows = await chunkedQuery(ordered, (c) => db.select({ id: forwardGroups.id, groupMode: forwardGroups.groupMode }).from(forwardGroups).where(inArray(forwardGroups.id, c)));
  if (rows.length !== ordered.length) throw new Error("排序中包含不存在的转发项目");
  if ((rows as any[]).some((r) => groupModeOf(r) !== mode)) throw new Error("排序项目类型不一致");
  const base = Math.max(0, Math.floor(Number(startIndex) || 0));
  await withDatabaseTransaction(async () => { for (const [i, id] of ordered.entries()) await executeRaw(`UPDATE ${q("forward_groups")} SET ${q("sortOrder")} = ? WHERE ${q("id")} = ?`, [base + i, id]); touchTopology(); });
}
export async function updateForwardGroup(id: number, data: Partial<InsertForwardGroup>, opts: { skipSync?: boolean } = {}) {
  await (await getDb()).update(forwardGroups).set({ ...data, updatedAt: nowDate() }).where(eq(forwardGroups.id, id)); touchTopology();
  if (!opts.skipSync) { await syncForwardGroupRules(id); if (isCollectionMode(groupModeOf(await getForwardGroupById(id)))) await refreshForwardGroupReferences(id); }
}
export async function replaceForwardGroupMembers(groupId: number, members: ForwardGroupMemberInput[], opts: { skipSync?: boolean; deferRefresh?: boolean } = {}) {
  if (!members.length) throw new Error("转发组至少需要一个成员");
  const g = await getForwardGroupById(groupId), mode = groupModeOf(g), ext = (mode === "chain" || mode === "port") && Number((g as any)?.entryGroupId || 0) > 0;
  validateModeMembers(mode, String((g as any)?.groupType || "host"), members, { externalEntry: ext });
  const norm = await Promise.all(members.map((m, i) => normalizeMemberInput(mode, m, i, { externalEntry: ext })));
  await validateForwardGroupRecordMembers(g, norm as any);
  for (const m of norm) await targetHostIdForMember(m);
  const mKey = (m: any) => `${m.memberType}:${m.memberType === "host" ? Number(m.hostId) : Number(m.tunnelId)}`;
  const previousHostIds = await withDatabaseTransaction(async () => {
    const db = await getDb(), existing = await db.select().from(forwardGroupMembers).where(eq(forwardGroupMembers.groupId, groupId)) as any[], prevHids = uniquePositiveIds(existing.filter((m) => m.memberType === "host").map((m) => m.hostId)), keepKeys = new Set(norm.map(mKey));
    for (const old of existing) if (!keepKeys.has(mKey(old))) {
      for (const r of (await getForwardGroupChildRulesForMember(Number(old.id))) as any[]) await removeManagedRule(Number(r.id), opts);
      if (old.ruleId) await removeManagedRule(Number(old.ruleId), opts);
      await db.delete(forwardGroupMembers).where(eq(forwardGroupMembers.id, old.id));
    }
    const curByKey = new Map(((await db.select().from(forwardGroupMembers).where(eq(forwardGroupMembers.groupId, groupId))) as any[]).map((r) => [mKey(r), r]));
    for (const [i, m] of norm.entries()) {
      const found = curByKey.get(mKey(m));
      if (found) await db.update(forwardGroupMembers).set({ priority: m.priority ?? i, isEnabled: dbBool(m.isEnabled, true), connectHost: m.connectHost ?? null, updatedAt: nowDate() } as Partial<InsertForwardGroupMember> as any).where(eq(forwardGroupMembers.id, found.id));
      else await insertMemberRow(groupId, m, i);
    }
    const activeId = Number((g as any)?.activeMemberId || 0);
    if (activeId > 0 && !((await db.select({ id: forwardGroupMembers.id, isEnabled: forwardGroupMembers.isEnabled }).from(forwardGroupMembers).where(eq(forwardGroupMembers.groupId, groupId))) as any[]).some((m) => Number(m.id) === activeId && dbBool(m.isEnabled))) {
      await db.update(forwardGroups).set({ activeMemberId: null, updatedAt: nowDate() }).where(and(eq(forwardGroups.id, groupId), eq(forwardGroups.activeMemberId, activeId)));
    }
    touchTopology(); return prevHids;
  });
  if (opts.skipSync) return;
  if (isCollectionMode(mode)) { await runForwardGroupFailover(groupId, { forceSync: true, manual: true }); await refreshForwardGroupReferences(groupId, { reason: `${mode}-group-members-updated`, previousHostIds }); }
  else await syncForwardGroupRules(groupId, { preserveRuntime: true });
}
export async function deleteForwardGroup(id: number) {
  await withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) return;
    if ((await db.select({ id: forwardGroups.id }).from(forwardGroups).where(eq(forwardGroups.entryGroupId, id))).length) throw new Error("入口组仍被端口转发或转发链引用，请先修改或删除关联转发组");
    if ((await db.select({ id: tunnels.id }).from(tunnels).where(or(eq(tunnels.entryGroupId, id), eq(tunnels.exitGroupId, id)))).length) throw new Error("转发组仍被隧道引用，请先修改或删除关联隧道");
    for (const r of (await getForwardGroupChildRules(id)) as any[]) await removeManagedRule(Number(r.id));
    for (const t of (await getForwardGroupTemplateRules(id)) as any[]) await markForwardRulePendingDelete(Number(t?.id || 0));
    for (const m of (await db.select().from(forwardGroupMembers).where(eq(forwardGroupMembers.groupId, id))) as any[]) if (m.ruleId) await removeManagedRule(Number(m.ruleId));
    await db.delete(forwardGroupEvents).where(eq(forwardGroupEvents.groupId, id));
    await db.delete(forwardGroupMembers).where(eq(forwardGroupMembers.groupId, id));
    await db.delete(userForwardGroupPermissions).where(eq(userForwardGroupPermissions.forwardGroupId, id));
    await db.delete(forwardGroupLatencyStats).where(eq(forwardGroupLatencyStats.groupId, id));
    await executeRaw(`DELETE FROM ${q("resource_traffic_baselines")} WHERE ${q("groupId")} = ?`, [id]);
    await db.delete(forwardGroups).where(eq(forwardGroups.id, id));
    touchTopology();
    await afterDatabaseCommit(() => { healthRechecks.replace(id, null); portEntryRetryLogs.delete(id); clearLinkAccessScopeCache(); displayQueries.invalidate(); dashboardSummaries.clear(); });
  });
}
export async function reorderForwardGroupMembers(groupId: number, memberIds: number[]) {
  await withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) return;
    for (const [i, mid] of memberIds.entries()) await db.update(forwardGroupMembers).set({ priority: i, updatedAt: nowDate() }).where(and(eq(forwardGroupMembers.groupId, groupId), eq(forwardGroupMembers.id, mid)));
    await insertForwardGroupEvent(groupId, null, "reorder", "Member priority updated."); touchTopology();
  });
}
export async function syncForwardChainsForHost(hostId: number, prevHost?: any) {
  const db = await getDb(); if (!db) return;
  const curHost = await getHostById(hostId), rows = await db.select({ groupId: forwardGroupMembers.groupId }).from(forwardGroupMembers).where(and(eq(forwardGroupMembers.memberType, "host"), eq(forwardGroupMembers.hostId, hostId)));
  for (const gid of uniquePositiveIds((rows as any[]).map((r) => r.groupId))) {
    const g = await getForwardGroupById(gid), mode = groupModeOf(g);
    if (mode === "entry") await runForwardGroupFailover(gid);
    if (mode !== "chain") continue;
    const hasExt = (await chainEntryMembers(g)).length > 0, curPriv = privAddr(curHost), curV6 = ipv6Addr(curHost), prevPub = entryAddr(prevHost), prevPriv = privAddr(prevHost), prevV6 = ipv6Addr(prevHost);
    let touched = false;
    for (const [i, m] of (sortedMembers(g) as any[]).entries()) {
      if (Number(m.hostId || 0) !== Number(hostId)) continue;
      const stored = String(m.connectHost || "").trim(), next = (i === 0 && !hasExt) ? null : prevPriv && stored === prevPriv ? (curPriv || null) : prevV6 && stored === prevV6 ? (curV6 || null) : prevPub && stored === prevPub ? null : undefined;
      if (next !== undefined && (stored || null) !== next) { await db.update(forwardGroupMembers).set({ connectHost: next, updatedAt: nowDate() } as any).where(eq(forwardGroupMembers.id, m.id)); touched = true; }
    }
    if (touched) touchTopology();
    await syncForwardGroupRules(gid, { validatePorts: false, createMissing: false });
  }
}
export async function runForwardGroupsForHostAddressChange(hostId: number, reason = "host-address-changed") {
  const id = Number(hostId || 0), db = Number.isInteger(id) && id > 0 ? await getDb() : null; if (!db) return 0;
  const [directRows, tunnelRows] = await Promise.all([
    db.select({ groupId: forwardGroupMembers.groupId }).from(forwardGroupMembers).where(and(eq(forwardGroupMembers.memberType, "host"), eq(forwardGroupMembers.hostId, id), eq(forwardGroupMembers.isEnabled, true))),
    db.select({ groupId: forwardGroupMembers.groupId }).from(forwardGroupMembers).innerJoin(tunnels, eq(forwardGroupMembers.tunnelId, tunnels.id)).where(and(eq(forwardGroupMembers.memberType, "tunnel"), eq(tunnels.entryHostId, id), eq(forwardGroupMembers.isEnabled, true))),
  ]);
  const gids = uniquePositiveIds([...(directRows as any[]), ...(tunnelRows as any[])].map((r) => r.groupId)); if (!gids.length) return 0;
  const activeGids = ((await chunkedQuery(gids, (c) => db.select({ id: forwardGroups.id, groupMode: forwardGroups.groupMode, isEnabled: forwardGroups.isEnabled }).from(forwardGroups).where(inArray(forwardGroups.id, c)))) as any[]).filter((g) => dbBool(g?.isEnabled) && supportsChinaHealth(groupModeOf(g))).map((g) => Number(g.id || 0));
  if (!activeGids.length) return 0;
  appendPanelLog("info", `[HostAddress] host=${id} refreshing ${activeGids.length} DDNS group(s) reason=${reason}`);
  await runForwardGroupFailoverByIds(activeGids, { forceSync: true, suppressSwitchNotify: true });
  return activeGids.length;
}
export { runForwardGroupFailover, runForwardGroupFailoverSweep } from "./forwardGroupFailoverDdns";
