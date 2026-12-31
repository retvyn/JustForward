import { isIP } from "node:net";
import { and, asc, desc, eq, inArray, isNotNull, isNull, notInArray, or, sql } from "drizzle-orm";
import { forwardGroupEvents, forwardGroupLatencyStats, forwardGroupMembers, forwardGroups, forwardRules, forwardRuleTunnelExits, hosts, tunnels, userForwardGroupPermissions, type InsertForwardGroup } from "../../drizzle/schema";
import { pushAgentRefresh } from "../agentEvents";
import { getLastAuthenticatedAgentActivity, getPresenceCapableHostLivenessSnapshot, isHostPortExternallyOccupied, isPresenceCapableHostConfirmedOffline } from "../agentRuntimeState";
import { invalidateAgentDesiredStateCache } from "../agentHeartbeatRoute";
import { appendPanelLog } from "../_core/panelLogger";
import { MAX_FORWARD_GROUP_MEMBERS, forwardGroupDdnsHostValue, forwardGroupRouteMembers, normalizeForwardGroupRecordType, splitForwardGroupDdnsValues, type ForwardGroupRecordType } from "../../shared/forwardGroup";
import { afterDatabaseCommit, afterDatabaseTransactionSettled, boolValue, executeRaw, getDb, inList, insertAndGetId, isDatabaseTransactionActive, nowDate, queryRaw, quoteIdentifier as q, rawAffectedRows, registerDatabaseCloseHook, withDatabaseTransaction } from "../dbRuntime";
import { clearLinkAccessScopeCache } from "../linkAccessView";
import { displayQueries } from "../displayQueryCache";
import { dashboardSummaries } from "../backgroundSummaryCache";
import { pageResult, pageWindowForTotal, type PageRequest } from "../../shared/const";
import { chunkedQuery, deleteExpiredHistoryRows, groupByNum, inChunks, likeExpr, likePattern, optDate, parseOrderedIds, posInt, recordConfigAuditEvent, requireDb, rowBool as dbBool, rowDate, searchTokens, sortByOrderAndCreatedAt, sqlBool, touchTopology, uniquePositiveIds, validInt32Token, writeSortOrder } from "./repositoryUtils";
import { createForwardRule, getForwardGroupChildRules, getForwardGroupChildRulesForMember, getForwardGroupChildRulesForTemplate, getForwardGroupTemplateRules, getForwardRuleById, markForwardRulePendingDelete, markOrphanedForwardGroupTemplatesPendingDelete, settlePendingForwardGroupTemplates, updateForwardRule } from "./forwardRuleRepository";
import { getHostById, getHosts, getHostsByIds, HOST_ONLINE_TTL_MS, isFreshHostHeartbeat, repairPortForwardRuleHostReferences } from "./hostRepository";
import { acquireRuleTunnelExitPort, disableForwardRulesByTunnel, findAvailablePort, getTunnelById, getTunnelExitNodes, getTunnelHops, getTunnels, getTunnelsByIds, getUsedPortsOnHost, isPortUsedOnHost, reconcileForwardRuleTunnelExits, resetForwardRulesByTunnel, resolveTunnelAffectedHostIds, restoreForwardRulesByTunnel, syncTunnelExitGroupEndpoints, updateTunnel } from "./tunnelRepository";
import { combineHostPortPolicyWithRange, combinePortPolicies, isPortAllowedByPolicy, portPolicyErrorMessage, portPolicyFrom, releaseHostPortReservations, reserveAvailableHostPort, reserveSpecificHostPort, type HostPortReservation, type PortPolicy } from "../portReservations";
import { buildForwardChainProbeResult, clearTunnelRuntimeStatus } from "../linkLatencyState";
import { linkProbeMethodForProtocol, nextPortEntrySyncDiagnostic, parsePortEntrySyncDiagnostic, parseRuleRuntimeDiagnostic, type LinkProbeMethod, type PortEntryNodeRuntime, type PortEntryRuntimeSummary } from "../../shared/diagnostics";
import { setBoundedMapValue, withKeyedTaskLock } from "../boundedCache";
import { assertNoDirectSelfForwardLoop, missingPortForwardToolMessage, MissingPortForwardToolError, portForwardToolPreflight } from "../routers/helpers";
import { isJustForwardTunnelProtocol, isTunnelRelayFailover, normalizeExitGroupStrategy } from "../../shared/forwardTypes";
import { isProxyProtocolTunnelMode } from "../forwardProtocols";
import { hostPolicyBool, hostTrafficExcluded } from "../../shared/hostMeta";
import { getTrafficExcludedHostIds, queryLatestHistoryRows } from "./metricsRepository";

type ForwardGroupMemberInput = { memberType: "host" | "tunnel"; hostId?: number | null; tunnelId?: number | null; connectHost?: string | null; priority?: number; isEnabled?: boolean };
type SyncOpts = { validatePorts?: boolean; createMissing?: boolean; preserveRuntime?: boolean; deferRefresh?: boolean; templateRuleId?: number; preservePendingRuntime?: boolean };
type SyncRes = { hosts: Map<number, any>; tunnels: Map<number, any>; childByMemberTemplate?: Map<string, any> };
type ForwardGroupMode = "port" | "failover" | "chain" | "entry" | "exit";
type FailoverOpts = { forcePriority?: boolean; forceSync?: boolean; manual?: boolean; suppressSwitchNotify?: boolean; skipRuleSync?: boolean };
type MemberAgentLiveness = { hostId: number; available: boolean; trafficExcluded: boolean; failureSince: Date | null; lastOfflineAt: number | null; signature: string };
type ForwardGroupChainProbe = { groupId: number; fromHostId: number; targetIp: string; targetPort: number; method: LinkProbeMethod; hopIndex: number; hopCount: number; hopLabel: string; routeLabel: string; runtimeDependent: boolean };
type ChainProbeOpts = { includeFinalTarget?: boolean; templateRule?: any; method?: LinkProbeMethod; sourcePort?: number; listenerPorts?: ReadonlyMap<string, number> };
type ForwardGroupChinaHealthProbe = { groupId: number; memberId: number; fromHostId: number; targetIp: string; targetPort: number; method: "tcp"; probeType: "china"; failoverSeconds: number; recoverSeconds: number };
type ForwardGroupEntryHealthProbe = { groupId: number; memberId: number; fromHostId: number; targetIp: ""; targetPort: 0; method: "self"; probeType: "entry"; failoverSeconds: number; recoverSeconds: number };
type ForwardGroupProbeTopologyForHost = { chainGroups: Array<{ groupId: number; probes: ForwardGroupChainProbe[] }>; chinaHealthProbes: ForwardGroupChinaHealthProbe[]; entryHealthProbes: ForwardGroupEntryHealthProbe[] };
class PortEntryConfigurationError extends Error {}
const GROUP_ORDER = [asc(forwardGroups.sortOrder), desc(forwardGroups.createdAt), desc(forwardGroups.id)] as const;
const MAIN_BACKUP_GOST_MODES = new Set(["tls", "wss", "tcp", "mtls", "mwss", "mtcp", "realm_tls", "realm_wss", "realm_ws", "realm_tcp", "jf_sockmap", "jf_tc_l4"]);
const CHILD_NUM_KEYS = ["hostId", "sourcePort", "targetPort", "tunnelId", "tunnelExitPort", "forwardGroupId", "forwardGroupRuleId", "forwardGroupMemberId", "proxyProtocolVersion", "failoverSeconds", "recoverSeconds", "gostRelayPort", "udpOverTcpPort"] as const;
const CHILD_STR_KEYS = ["forwardType", "justforwardTcpMode", "protocol", "gostMode", "gostRelayHost", "targetIp", "failoverStrategy", "failoverTargets", "protocolBlockReason"] as const;
const CHILD_BOOL_KEYS = ["proxyProtocolReceive", "proxyProtocolSend", "proxyProtocolExitReceive", "proxyProtocolExitSend", "tcpFastOpen", "zeroCopy", "udpOverTcp", "failoverEnabled", "autoFailback", "udpExpectReply", "isEnabled", "disabledByGroup", "disabledByTunnel", "disabledByUser", "isForwardGroupTemplate", "blockHttp", "blockSocks", "blockTls"] as const;
const HEALTH_FRESH_MS = 5 * 60_000, RECHECK_MAX_GROUPS = 4096, MAX_TIMER_DELAY_MS = 2_147_483_647;
const numOrNull = (v: unknown) => posInt(v) || null, strOrNull = (v: unknown) => String(v || "").trim() || null;
const tsMs = (v: unknown) => optDate(v)?.getTime() ?? 0, sameTime = (a: unknown, b: Date | null) => (optDate(a)?.getTime() ?? null) === (b?.getTime() ?? null);
const normFt = (v: unknown, fb: "iptables" | "nftables" | "realm" | "socat" | "gost" | "justforward" = "iptables"): "iptables" | "nftables" | "realm" | "socat" | "gost" | "justforward" => { const s = String(v || "").trim().toLowerCase(); return s === "iptables" || s === "nftables" || s === "realm" || s === "socat" || s === "gost" || s === "justforward" ? s : fb; };
const normProto = (p: unknown): "tcp" | "udp" | "both" => { const t = String(p || "both").toLowerCase(); return t === "tcp" || t === "udp" ? t : "both"; };
const groupModeOf = (g: any): ForwardGroupMode => { const m = String(g?.groupMode || "failover"); return m === "port" || m === "chain" || m === "entry" || m === "exit" ? m : "failover"; };
const isCollectionMode = (m: ForwardGroupMode) => m === "entry" || m === "exit", supportsChinaHealth = (m: ForwardGroupMode) => m === "failover" || m === "entry";
const entryAddr = (h: any) => String(h?.entryIp || h?.ipv4 || h?.ipv6 || h?.ip || "").trim(), privAddr = (h: any) => String(h?.tunnelEntryIp || "").trim(), ipv6Addr = (h: any) => String(h?.ipv6 || "").trim();
const hostLabel = (h: any, fb = "") => String(h?.name || fb || (posInt(h?.id) ? `主机${posInt(h.id)}` : "")).trim();
const stripBrackets = (v: unknown) => { const t = String(v || "").trim(); return t.startsWith("[") && t.endsWith("]") ? t.slice(1, -1).trim() : t; };
const addrKey = (v: unknown) => stripBrackets(v).toLowerCase(), chainListenerKey = (mid: unknown, hid: unknown) => `${posInt(mid)}:${posInt(hid)}`;
const delayMs = (raw: unknown, fb: number) => Math.max(10, Number.isFinite(Number(raw || fb)) ? Number(raw || fb) : fb) * 1000;
const failoverDelayMs = (g: any) => delayMs(g?.failoverSeconds, 60), recoverDelayMs = (g: any) => delayMs(g?.recoverSeconds, 120);
const syncHostById = (hid: number, res?: SyncRes) => (res ? res.hosts.get(hid) : getHostById(hid));
const matchAltAddr = (raw: string, h: any) => (raw && privAddr(h) === raw ? privAddr(h) : raw && ipv6Addr(h) === raw ? ipv6Addr(h) : null);
const resolveChainConnectHost = (m: any, h: any) => { const s = String(m?.connectHost || "").trim(); return matchAltAddr(s, h) || entryAddr(h) || s; };
const sortedMembers = (g: any, enabledOnly = false) => { const ms = [...((g as any)?.members || [])].sort((a, b) => Number(a.priority) - Number(b.priority)); return enabledOnly ? ms.filter((m: any) => dbBool(m?.isEnabled)) : ms; };
const recordTypeLabel = (rt: ForwardGroupRecordType) => rt === "BOTH" ? "IPv4 或 IPv6" : rt === "AAAA" ? "IPv6" : rt === "CNAME" ? "入口域名或 DDNS 域名" : "IPv4";
const runtimeFieldEq = (cur: unknown, next: unknown) => next === null ? (cur == null || cur === "") : typeof next === "number" ? Number(cur || 0) === next : typeof next === "boolean" ? dbBool(cur) === next : next instanceof Date ? optDate(cur)?.getTime() === next.getTime() : String(cur ?? "") === String(next ?? "");
const childConfigEqual = (a: any, b: any) => CHILD_NUM_KEYS.every((k) => numOrNull(a?.[k]) === numOrNull(b?.[k])) && CHILD_STR_KEYS.every((k) => strOrNull(a?.[k]) === strOrNull(b?.[k])) && CHILD_BOOL_KEYS.every((k) => dbBool(a?.[k]) === dbBool(b?.[k]));
const canPreserveChildRuntime = (ex: any, payload: any, opts: SyncOpts, host?: any, isPortMode = false) => !!opts.preserveRuntime && !dbBool(ex?.pendingDelete) && childConfigEqual(ex, payload) && (!!opts.preservePendingRuntime || (!dbBool(payload.isEnabled) ? !dbBool(ex.isRunning) : dbBool(ex.isRunning) || (!!host && (!dbBool(host.isOnline) || (!isPortMode && hostTrafficExcluded(host))))));
const earliestFuture = (nowMs: number, ...vals: Array<number | null | undefined>) => vals.filter((v): v is number => typeof v === "number" && v > nowMs).sort((a, b) => a - b)[0] ?? null;
const recheckBound = (v: unknown, fb: number, min: number) => { const n = Number(v); return Number.isFinite(n) ? Math.max(min, n) : fb; };
const patchGroupRow = (db: any, id: number, patch: Record<string, unknown>) => db.update(forwardGroups).set({ ...patch, updatedAt: nowDate() } as any).where(eq(forwardGroups.id, id));
const patchMemberRow = (db: any, id: number, patch: Record<string, unknown>) => db.update(forwardGroupMembers).set({ ...patch, updatedAt: nowDate() } as any).where(eq(forwardGroupMembers.id, id));
type TimerHandle = ReturnType<typeof setTimeout>;
type SetTimer = (callback: () => void, delayMs: number) => TimerHandle;
type ClearTimer = (timer: TimerHandle) => void;
const startTimer = (setT: SetTimer, fn: () => void, ms: number) => { const t = setT(fn, Number.isFinite(ms) ? Math.min(MAX_TIMER_DELAY_MS, Math.max(0, Math.ceil(ms))) : 0); t?.unref?.(); return t; };
const evictOldest = <K>(col: { size: number; keys(): IterableIterator<K> }, max: number, del: (k: K) => void) => { while (col.size >= max) { const k = col.keys().next().value; if (k === undefined) break; del(k); } };
export class ForwardGroupEvaluationQueue {
  private readonly pending = new Set<number>(); private readonly retryTimers = new Map<number, TimerHandle>(); private readonly fails = new Map<number, number>();
  private readonly debounceMs: number; private readonly retryBaseMs: number; private readonly retryMaxMs: number; private readonly maxGroups: number;
  private readonly setT: SetTimer; private readonly clearT: ClearTimer; private readonly onErr: (e: unknown, ms: number) => void;
  private timer: TimerHandle | null = null; private running = false; private gen = 0;
  constructor(private readonly evaluate: (ids: number[]) => void | Promise<void>, o: { debounceMs?: number; retryBaseMs?: number; retryMaxMs?: number; maxGroups?: number; setTimer?: SetTimer; clearTimer?: ClearTimer; onError?: (e: unknown, ms: number) => void } = {}) {
    this.debounceMs = recheckBound(o.debounceMs, 250, 0); this.retryBaseMs = recheckBound(o.retryBaseMs, 1_000, 1);
    this.retryMaxMs = Math.max(this.retryBaseMs, recheckBound(o.retryMaxMs, 30_000, this.retryBaseMs)); this.maxGroups = Math.floor(recheckBound(o.maxGroups, RECHECK_MAX_GROUPS, 1));
    this.setT = o.setTimer ?? setTimeout; this.clearT = o.clearTimer ?? clearTimeout; this.onErr = o.onError ?? (() => {});
  }
  private addPending(id: number) { if (!this.pending.has(id)) { evictOldest(this.pending, this.maxGroups, (k) => this.pending.delete(k)); this.pending.add(id); } }
  enqueue(groupIds: Iterable<unknown>) { for (const v of groupIds) { const id = posInt(v); if (id) this.addPending(id); } this.arm(this.debounceMs); return this.pending.size; }
  clear() { this.gen++; if (this.timer) { this.clearT(this.timer); this.timer = null; } for (const t of this.retryTimers.values()) this.clearT(t); this.retryTimers.clear(); this.fails.clear(); this.pending.clear(); }
  stats() { return { pending: this.pending.size, retryTimers: this.retryTimers.size, consecutiveFailures: this.fails.size }; }
  private arm(ms: number) { if (!this.timer && !this.running && this.pending.size) { const g = this.gen; this.timer = startTimer(this.setT, () => { this.timer = null; if (this.gen === g) void this.flush(); }, ms); } }
  private clearRetry(gid: number) { this.fails.delete(gid); const t = this.retryTimers.get(gid); if (t) this.clearT(t); this.retryTimers.delete(gid); }
  private scheduleRetry(gid: number) {
    const prev = this.retryTimers.get(gid); if (prev) { this.clearT(prev); this.retryTimers.delete(gid); }
    for (const m of [this.retryTimers, this.fails] as Map<number, any>[]) if (!m.has(gid)) evictOldest(m, this.maxGroups, (k) => this.clearRetry(k));
    const n = (this.fails.get(gid) || 0) + 1; this.fails.delete(gid); this.fails.set(gid, n);
    const ms = Math.min(this.retryMaxMs, this.retryBaseMs * (2 ** Math.min(Math.max(0, n - 1), 30))), g = this.gen;
    const t = startTimer(this.setT, () => { if (this.gen !== g || this.retryTimers.get(gid) !== t) return; this.retryTimers.delete(gid); this.addPending(gid); this.arm(0); }, ms);
    this.retryTimers.set(gid, t); return ms;
  }
  private async flush() {
    if (this.running || !this.pending.size) return;
    const g = this.gen, ids = Array.from(this.pending); this.pending.clear(); this.running = true;
    try { await this.evaluate(ids); if (this.gen === g) for (const id of ids) this.clearRetry(id); }
    catch (err: any) {
      if (this.gen !== g) return;
      const batch = new Set(ids), req = Array.isArray(err?.retryGroupIds) ? (err.retryGroupIds as number[]).filter((id) => batch.has(id)) : ids, retryIds = req.length ? req : ids, retrySet = new Set(retryIds);
      for (const id of ids) if (!retrySet.has(id)) this.clearRetry(id);
      try { this.onErr(err, Math.min(...retryIds.map((id) => this.scheduleRetry(id)))); } catch {}
    } finally { this.running = false; if (this.pending.size) this.arm(this.debounceMs); }
  }
}
export class ForwardGroupHealthRecheckScheduler {
  private readonly pending = new Map<number, { dueAt: number; timer: TimerHandle }>(); private readonly maxEntries: number; private gen = 0;
  constructor(private readonly evaluate: (gid: number) => void | Promise<void>, private readonly now: () => number = Date.now, private readonly setT: SetTimer = setTimeout, private readonly clearT: ClearTimer = clearTimeout, private readonly onErr: (e: unknown) => void = () => {}, maxEntries = RECHECK_MAX_GROUPS) { this.maxEntries = Math.floor(recheckBound(maxEntries, RECHECK_MAX_GROUPS, 1)); }
  private drop(k: number) { const e = this.pending.get(k); if (e) this.clearT(e.timer); this.pending.delete(k); }
  replace(gidVal: unknown, dueAtVal: unknown) {
    const gid = posInt(gidVal), dueAt = Number(dueAtVal); if (!gid) return false; const cur = this.pending.get(gid);
    if (!Number.isFinite(dueAt) || dueAt <= 0) { this.drop(gid); return false; }
    if (cur?.dueAt === dueAt) return true;
    this.drop(gid); evictOldest(this.pending, this.maxEntries, (k) => this.drop(k));
    const g = this.gen, t = startTimer(this.setT, () => { if (this.gen !== g || this.pending.get(gid)?.timer !== t) return; this.pending.delete(gid); void Promise.resolve(this.evaluate(gid)).catch(this.onErr); }, dueAt + 25 - this.now());
    this.pending.set(gid, { dueAt, timer: t }); return true;
  }
  dueAt(v: unknown) { const gid = posInt(v); return gid ? (this.pending.get(gid)?.dueAt ?? null) : null; }
  clear() { this.gen++; for (const e of this.pending.values()) this.clearT(e.timer); this.pending.clear(); }
  stats() { return { pending: this.pending.size }; }
}
let _evalQueue: ForwardGroupEvaluationQueue | null = null, _healthRechecks: ForwardGroupHealthRecheckScheduler | null = null;
const getEvalQueue = () => (_evalQueue ??= new ForwardGroupEvaluationQueue((ids) => runForwardGroupFailoverByIds(ids, { skipRuleSync: true }), { onError: (e, ms) => console.warn(`[ForwardGroup] queued health evaluation failed; retrying in ${ms}ms: ${e instanceof Error ? e.message : String(e)}`) }));
const getHealthRechecks = () => (_healthRechecks ??= new ForwardGroupHealthRecheckScheduler((gid) => { scheduleForwardGroupFailover([gid]); }, Date.now, setTimeout, clearTimeout, (e) => console.warn(`[ForwardGroup] delayed health evaluation failed: ${e instanceof Error ? e.message : String(e)}`)));
const pendingRuleSync = new Map<number, number>(), portEntryRetryLogs = new Map<number, number>();
registerDatabaseCloseHook(() => { _evalQueue?.clear(); _healthRechecks?.clear(); pendingRuleSync.clear(); portEntryRetryLogs.clear(); });
export const scheduleForwardGroupFailover = (groupIds: number[]) => getEvalQueue().enqueue(groupIds);
export const getForwardGroupFailoverRuntime = () => ({ forwardGroupHealthRechecks: getHealthRechecks(), pendingRuleSync });
export const markForwardGroupRulesSyncPending = (ruleIds: number[]) => afterDatabaseCommit(() => { const since = Math.floor(Date.now() / 1000) * 1000; for (const id of ruleIds) setBoundedMapValue(pendingRuleSync, id, since, 20_000); });
export const isActivityFreshAt = (lastSeen: unknown, timeout: unknown, nowVal = Date.now()) => { const ls = Number(lastSeen), t = Number(timeout), now = Number(nowVal); return Number.isFinite(ls) && ls > 0 && Number.isFinite(t) && t >= 0 && Number.isFinite(now) && ls <= now + 60_000 && now - ls < t; };
async function updateRuntimeIfChanged(db: any, group: any, patch: Record<string, unknown>) {
  if (!db || Object.entries(patch).every(([k, v]) => runtimeFieldEq(group?.[k], v))) return false;
  await patchGroupRow(db, group.id, patch); Object.assign(group, patch);
  if ("activeMemberId" in patch || "isEnabled" in patch) touchTopology();
  return true;
}
function normalizeChinaHealthTarget(raw: unknown) {
  const s = (String(raw || "").trim() || "www.189.cn:80").replace(/^tcp:\/\//i, "").replace(/：/g, ":").trim();
  let host = s, port = 80;
  const bm = s.match(/^\[([^\]]+)\](?::(\d+))?$/);
  if (bm) { host = bm[1]; port = bm[2] ? Number(bm[2]) : 80; }
  else { const i = s.lastIndexOf(":"), mh = i > 0 ? s.slice(0, i).trim() : "", mpt = i > 0 ? s.slice(i + 1) : "", mp = Number(mpt); if (i > 0 && (s.indexOf(":") === i || isIP(mh) === 6) && /^\d+$/.test(mpt) && Number.isInteger(mp) && mp >= 1 && mp <= 65535) { host = mh; port = mp; } }
  host = stripBrackets(host).trim();
  if (host.includes(":") && isIP(host) !== 6) throw new Error("China health IPv6 target format is invalid");
  if (!host || host.length > 253 || /[\s'"<>/]/.test(host)) throw new Error("China health target format is invalid");
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("China health target port must be 1-65535");
  return { host, port, text: `${isIP(host) === 6 ? `[${host}]` : host}:${port}` };
}
function memberHealthStateAt(rawStatus: unknown, rawCheckedAt: unknown, nowVal: number): "healthy" | "unhealthy" | "pending" | "stale" {
  const s = String(rawStatus || "unknown").trim().toLowerCase(); if (s === "unknown") return "pending"; if (s !== "healthy" && s !== "unhealthy") return "stale";
  const now = Number(nowVal), at = tsMs(rawCheckedAt); return !Number.isFinite(now) || at <= 0 || at > now + 60_000 ? "stale" : now - at < HEALTH_FRESH_MS ? s : "stale";
}
const chinaHealthStateAt = (m: any, now = Date.now()) => memberHealthStateAt(m?.chinaHealthStatus, m?.chinaHealthCheckedAt, now);
const agentHealthStateAt = (m: any, now = Date.now()) => memberHealthStateAt(m?.healthStatus, m?.lastCheckedAt, now);
const nextChinaExpiryAt = (enabled: boolean, ms: any[], now = Date.now()) => { if (!enabled) return null; const d = ms.filter((m) => dbBool(m?.isEnabled, true) && chinaHealthStateAt(m, now) === "healthy").map((m) => tsMs(m?.chinaHealthCheckedAt) + HEALTH_FRESH_MS); return d.length ? Math.min(...d) : null; };
const nextWindowRecheckAt = (ms: Array<{ healthy?: boolean; failureSince?: Date | null; healthySince?: Date | null; failedLongEnough?: boolean; recoveredLongEnough?: boolean }>, failMs: number, recMs: number, now = Date.now()) => {
  const d: number[] = []; for (const m of ms) { if (!m.healthy && !m.failedLongEnough && m.failureSince) d.push(tsMs(m.failureSince) + Math.max(0, failMs)); if (m.healthy && !m.recoveredLongEnough && m.healthySince) d.push(tsMs(m.healthySince) + Math.max(0, recMs)); }
  return d.length ? Math.max(now, Math.min(...d)) : null;
};
const freshRuleProbe = (stat: any, now: Date) => { const at = optDate(stat?.recordedAt); if (!at) return null; const age = now.getTime() - at.getTime(); return age < -60_000 || age > HEALTH_FRESH_MS ? null : stat; };
export async function resolveMemberAgentLiveness(member: any, nowMs = Date.now()): Promise<MemberAgentLiveness> {
  const hostId = await memberEntryHostId(member).catch(() => 0), host = hostId > 0 ? await getHostById(hostId).catch(() => null) : null;
  let trafficExcluded = hostTrafficExcluded(host);
  if (member.memberType === "tunnel") {
    const t = await getTunnelById(Number(member.tunnelId));
    if (t) {
      const [hops, exits, excluded] = await Promise.all([getTunnelHops(Number(t.id)), getTunnelExitNodes(Number(t.id)), getTrafficExcludedHostIds()]), transit = hops.slice(1, -1);
      const relayFailover = isTunnelRelayFailover(t, hops);
      const tBlocked = excluded.has(Number(t.entryHostId)) || (excluded.has(Number(t.exitHostId)) && !exits.some((n: any) => hostPolicyBool(n.isEnabled ?? true) && !excluded.has(Number(n.hostId)))) || (transit.length > 0 && (relayFailover ? transit.every((h: any) => excluded.has(Number(h.hostId))) : transit.some((h: any) => excluded.has(Number(h.hostId)))));
      trafficExcluded ||= (tBlocked && dbBool(t.isEnabled)) || (!Number(t.exitGroupId) && !dbBool(t.loadBalanceEnabled) && excluded.has(Number(t.exitHostId))) || (!relayFailover && transit.some((h: any) => excluded.has(Number(h.hostId))));
    }
  }
  const fast = hostId > 0 ? getPresenceCapableHostLivenessSnapshot(hostId) : null;
  const lastSeen = fast ? Number(fast.lastSeenAt || 0) : Math.max(hostId > 0 ? getLastAuthenticatedAgentActivity(hostId) || 0 : 0, tsMs((host as any)?.lastHeartbeat));
  const lifeAt = tsMs((host as any)?.createdAt) || tsMs((host as any)?.updatedAt) || nowMs, confirmedOffline = fast?.confirmedOffline === true;
  const available = !!host && !trafficExcluded && (fast ? !confirmedOffline : lastSeen > 0 && nowMs - Math.min(lastSeen, nowMs) <= HOST_ONLINE_TTL_MS), lastOfflineAt = Number(fast?.lastOfflineAt || 0) || null;
  return { hostId, available, trafficExcluded, lastOfflineAt, failureSince: available ? null : new Date(lastSeen > 0 ? Math.min(lastSeen, nowMs) : Math.min(lifeAt, nowMs)), signature: [hostId, available ? 1 : 0, trafficExcluded ? 1 : 0, confirmedOffline ? 1 : 0, Number(fast?.transitionEpoch || 0), lastOfflineAt || 0].join(":") };
}
const sampleIsCurrent = (l: MemberAgentLiveness, sampleAt: unknown) => !l.lastOfflineAt || tsMs(sampleAt) > l.lastOfflineAt;
async function forwardChainTargetLabel(tpl: any) {
  const ip = String(tpl?.targetIp || "").trim(), port = Number(tpl?.targetPort || 0), k = addrKey(ip);
  const h = k ? ((await getHosts().catch(() => [] as any[])) as any[]).find((x) => [x?.entryIp, x?.ipv4, x?.ipv6, x?.ip, x?.tunnelEntryIp].map(addrKey).includes(k)) : null;
  return hostLabel(h) || String(tpl?.name || "").trim() || (ip && port > 0 ? `目标 ${ip}:${port}` : "目标");
}
const assertPortMembers = (gt: unknown, ms: Array<{ memberType?: string }>) => { if (ms.length < 1 || ms.length > MAX_FORWARD_GROUP_MEMBERS) throw new Error(`端口转发需要配置 1-${MAX_FORWARD_GROUP_MEMBERS} 台主机`); if (String(gt || "host") !== "host" || ms.some((m) => m.memberType !== "host")) throw new Error("端口转发仅支持主机成员"); };
const assertChainCount = (n: number, ext: boolean, enOnly: boolean) => { const min = ext ? 1 : 2; if (n < min || n > MAX_FORWARD_GROUP_MEMBERS) throw new Error(`Port forwarding chain requires ${min}-${MAX_FORWARD_GROUP_MEMBERS}${enOnly ? " enabled" : ""} hosts`); };
function validateModeMembers(mode: ForwardGroupMode, gt: string, ms: ForwardGroupMemberInput[], ext = false) {
  if (mode === "port") assertPortMembers(gt, ms);
  else if (mode === "chain") { assertChainCount(ms.length, ext, false); if (gt !== "host" || ms.some((m) => m.memberType !== "host")) throw new Error("Port forwarding chain only supports host members"); }
  else if (isCollectionMode(mode)) { const lbl = mode === "entry" ? "入口组" : "出口组"; if (ms.length < 1 || ms.length > MAX_FORWARD_GROUP_MEMBERS) throw new Error(`${lbl}需要配置 1-${MAX_FORWARD_GROUP_MEMBERS} 台主机`); if (gt !== "host" || ms.some((m) => m.memberType !== "host")) throw new Error(`${lbl}仅支持主机成员`); }
}
async function normalizeMemberInput(mode: ForwardGroupMode, m: ForwardGroupMemberInput, i: number, ext = false): Promise<ForwardGroupMemberInput> {
  if (mode === "port") return { ...m, memberType: "host", tunnelId: null, connectHost: null, isEnabled: ext ? dbBool(m.isEnabled, true) : true };
  if ((mode === "exit" || mode === "chain") && m.memberType === "host" && m.hostId) {
    const h = await getHostById(Number(m.hostId)); if (!h) throw new Error("Host does not exist"); const raw = String(m.connectHost || "").trim();
    if (mode === "exit") return { ...m, connectHost: matchAltAddr(raw, h) };
    if ((i === 0 && !ext) || !raw) return { ...m, connectHost: null };
    if (raw.length > 253 || /[\s'"<>]/.test(raw)) throw new Error("Chain host connect address is invalid");
    const alt = matchAltAddr(raw, h); if (alt) return { ...m, connectHost: alt };
    if ((entryAddr(h) && raw === entryAddr(h)) || (!privAddr(h) && !ipv6Addr(h))) return { ...m, connectHost: null };
    throw new Error("Chain host connect address must use entry address, configured private IP or IPv6");
  }
  return { ...m, connectHost: null };
}
async function chainEntryMembers(group: any, includeDisabled = false) {
  const egId = posInt(group?.entryGroupId), eg = egId ? await getForwardGroupById(egId) as any : null;
  return eg && groupModeOf(eg) === "entry" && (includeDisabled || dbBool(eg.isEnabled)) ? sortedMembers(eg, true).filter((m: any) => m.memberType === "host") : [];
}
const dependentChainGroupIds = async (egId: number) => { const id = posInt(egId), db = id ? await getDb() : null; return db ? uniquePositiveIds(((await db.select({ id: forwardGroups.id }).from(forwardGroups).where(and(inArray(forwardGroups.groupMode, ["chain", "port"]), eq(forwardGroups.entryGroupId, id)))) as any[]).map((r) => r.id)) : []; };
const groupHostIds = async (gid: unknown) => { const id = posInt(gid), g = id ? await getForwardGroupById(id) as any : null; return g ? uniquePositiveIds(sortedMembers(g).filter((m: any) => m?.memberType === "host").map((m: any) => m.hostId)) : []; };
async function refreshControlledTunnelRuntime(tunnel: any, reason: string, opts: { resetRules?: boolean; extraHostIds?: number[] } = {}) {
  const tid = posInt(tunnel?.id); if (!tid) return;
  clearTunnelRuntimeStatus(tid); await updateTunnel(tid, { isRunning: false } as any);
  if (opts.resetRules) await resetForwardRulesByTunnel(tid);
  for (const hid of uniquePositiveIds([...(opts.extraHostIds || []), ...(await resolveTunnelAffectedHostIds(tunnel))])) pushAgentRefresh(hid, `${reason}-tunnel-${tid}`, { urgent: true });
}
export async function refreshForwardGroupReferences(groupId: number, opts: { reason?: string; previousHostIds?: number[]; syncDependentChains?: boolean } = {}) {
  const id = posInt(groupId), g = id ? await getForwardGroupById(id) as any : null, mode = groupModeOf(g); if (!g || !isCollectionMode(mode)) return;
  if (mode === "entry" && opts.syncDependentChains !== false) for (const cgid of await dependentChainGroupIds(id)) await syncForwardGroupRules(cgid, { preserveRuntime: true });
  const affected = ((await getTunnels()) as any[]).filter((t) => posInt(t?.[mode === "entry" ? "entryGroupId" : "exitGroupId"]) === id); if (!affected.length) return;
  const refHids = uniquePositiveIds([...(opts.previousHostIds || []), ...(await groupHostIds(id))]), strat = mode === "exit" ? normalizeExitGroupStrategy(g.exitStrategy) : null, exitMs = sortedMembers(g), hasExit = exitMs.some((m: any) => m?.memberType === "host" && dbBool(m?.isEnabled));
  for (const t of affected) {
    if (strat && hasExit) Object.assign(t, (await syncTunnelExitGroupEndpoints(t, exitMs, strat)).tunnel);
    else if (strat && dbBool(g.isEnabled)) throw new Error("Enabled exit group must contain at least one enabled host");
    await refreshControlledTunnelRuntime(t, opts.reason || `${mode}-group-updated`, { resetRules: true, extraHostIds: refHids });
  }
}
const loadTunnelEntryHostMap = async (db: any, members: any[]) => {
  const tids = uniquePositiveIds(members.filter((m) => m?.memberType === "tunnel").map((m) => m?.tunnelId));
  return tids.length ? new Map<number, number>(((await chunkedQuery(tids, (c) => db.select({ id: tunnels.id, entryHostId: tunnels.entryHostId }).from(tunnels).where(inArray(tunnels.id, c)))) as any[]).map((t) => [Number(t.id), Number(t.entryHostId || 0)])) : new Map<number, number>();
};
async function hydrateMemberEntryAddresses(members: any[], includePortRange = false) {
  const db = members.length ? await getDb() : null; if (!db) return members;
  const tMap = await loadTunnelEntryHostMap(db, members), mHid = (m: any) => m?.memberType === "host" ? posInt(m?.hostId) : tMap.get(posInt(m?.tunnelId)) || 0, hids = uniquePositiveIds(members.map(mHid));
  const hRows = hids.length ? await chunkedQuery(hids, (c) => db.select({ id: hosts.id, name: hosts.name, entryIp: hosts.entryIp, ipv4: hosts.ipv4, ipv6: hosts.ipv6, ip: hosts.ip, tunnelEntryIp: hosts.tunnelEntryIp, ddnsEnabled: hosts.ddnsEnabled, ddnsDomain: hosts.ddnsDomain, isOnline: hosts.isOnline, trafficFailoverEnabled: hosts.trafficFailoverEnabled, trafficFailoverExcluded: hosts.trafficFailoverExcluded, trafficLimit: hosts.trafficLimit, lastHeartbeat: hosts.lastHeartbeat, ...(includePortRange ? { portRangeStart: hosts.portRangeStart, portRangeEnd: hosts.portRangeEnd } : {}) }).from(hosts).where(inArray(hosts.id, c))) : [];
  const hostById = new Map((hRows as any[]).map((h) => [Number(h.id), h]));
  return members.map((m) => { const hid = mHid(m), h = hostById.get(hid); return { ...m, entryAddress: entryAddr(h), host: h ? { ...h, isOnline: !!h.isOnline && isFreshHostHeartbeat(h.lastHeartbeat) && !isPresenceCapableHostConfirmedOffline(hid) } : null }; });
}
async function hydrateGroupRows(db: any, groupRows: any[], opts: { includeRuntime?: boolean; full?: boolean }) {
  const ids = groupRows.map((g) => Number(g.id)), relIds = opts.full ? uniquePositiveIds([...ids, ...(opts.includeRuntime ? groupRows.map((g) => g.entryGroupId) : [])]) : ids;
  const [rawMembers, templateRules, childRules] = await Promise.all([
    chunkedQuery(relIds, (c) => db.select().from(forwardGroupMembers).where(inArray(forwardGroupMembers.groupId, c)).orderBy(...(opts.full ? [asc(forwardGroupMembers.priority)] : [asc(forwardGroupMembers.priority), asc(forwardGroupMembers.id)]))),
    opts.includeRuntime || opts.full ? chunkedQuery(ids, (c) => db.select({ id: forwardRules.id, userId: forwardRules.userId, forwardGroupId: forwardRules.forwardGroupId, isEnabled: forwardRules.isEnabled, pendingDelete: forwardRules.pendingDelete, name: forwardRules.name, sourcePort: forwardRules.sourcePort }).from(forwardRules).where(and(inArray(forwardRules.forwardGroupId, c), eq(forwardRules.isForwardGroupTemplate, true), eq(forwardRules.pendingDelete, false)))) : Promise.resolve([]),
    opts.includeRuntime ? chunkedQuery(ids, (c) => db.select({ id: forwardRules.id, hostId: forwardRules.hostId, forwardGroupId: forwardRules.forwardGroupId, forwardGroupRuleId: forwardRules.forwardGroupRuleId, forwardGroupMemberId: forwardRules.forwardGroupMemberId, isEnabled: forwardRules.isEnabled, isRunning: forwardRules.isRunning, pendingDelete: forwardRules.pendingDelete, runtimeDiagnostic: forwardRules.runtimeDiagnostic }).from(forwardRules).where(and(inArray(forwardRules.forwardGroupId, c), eq(forwardRules.isForwardGroupTemplate, false), isNotNull(forwardRules.forwardGroupRuleId), eq(forwardRules.pendingDelete, false)))) : Promise.resolve([]),
  ]);
  const members = relIds.length > 400 ? (rawMembers as any[]).sort((a, b) => Number(a.priority || 0) - Number(b.priority || 0) || (opts.full ? 0 : Number(a.id || 0) - Number(b.id || 0))) : rawMembers;
  let depEnabled = new Map<number, boolean>(), latestLat = new Map<number, any>();
  if (opts.full) {
    const depIds = relIds.filter((id) => !ids.includes(id)), deps = depIds.length ? await chunkedQuery(depIds, (c) => db.select({ id: forwardGroups.id, isEnabled: forwardGroups.isEnabled }).from(forwardGroups).where(inArray(forwardGroups.id, c))) : [];
    depEnabled = new Map([...groupRows, ...deps].map((g: any) => [Number(g.id), dbBool(g.isEnabled)]));
    latestLat = new Map<number, any>((await queryLatestHistoryRows("forward_group_latency_stats", "groupId", ids, { orderByTime: true })).map((r) => [Number(r.groupId), r]));
  }
  const groupById = new Map(groupRows.map((g) => [Number(g.id), g]));
  let hydrated = await hydrateMemberEntryAddresses(members as any[], !!opts.full);
  if (opts.full) hydrated = hydrated.map((m: any) => ({ ...m, ddnsValue: forwardGroupDdnsHostValue(m.host, normalizeForwardGroupRecordType(groupById.get(Number(m.groupId))?.recordType)) }));
  const membersByGid = groupByNum(hydrated, (m: any) => posInt(m.groupId)), templatesByGid = groupByNum(templateRules as any[], (r: any) => posInt(r.forwardGroupId)), childrenByGid = groupByNum(childRules as any[], (r: any) => posInt(r.forwardGroupId));
  return groupRows.map((g) => {
    const gid = Number(g.id), gm = membersByGid.get(gid) || [], gt = templatesByGid.get(gid) || [], gc = childrenByGid.get(gid) || [], em = opts.full && posInt(g.entryGroupId) ? membersByGid.get(posInt(g.entryGroupId)) || [] : undefined;
    const ownerById = new Map<number, number>(gt.map((r: any) => [Number(r.id), posInt(r.userId)])), rt = opts.includeRuntime ? summarizeForwardGroupRuntime({ group: g, members: gm, ...(em ? { entryMembers: em } : {}), templateRules: gt, childRules: gc }) : null;
    const entryRuntime = opts.full && opts.includeRuntime && groupModeOf(g) === "port" ? summarizePortEntryRuntime({ group: g, members: gm, templates: gt, children: gc, dependencyEnabled: posInt(g.entryGroupId) ? depEnabled.get(posInt(g.entryGroupId)) === true : true }) : null;
    const lat = opts.full ? latestLat.get(gid) : null;
    return { ...g, groupMode: groupModeOf(g), templateRuleCount: gt.length, ...(rt ? { runtimeStatus: rt.status, runtimeExpectedRuleCount: rt.expectedRuleCount, runtimeConfiguredRuleCount: rt.configuredRuleCount, runtimeRunningRuleCount: rt.runningRuleCount, runtimeFailedRuleCount: rt.failedRuleCount, ruleRuntimeStatuses: rt.ruleStatuses.map((s) => ({ ...s, userId: ownerById.get(Number(s.templateRuleId)) ?? 0 })) } : {}), ...(entryRuntime ? { entryRuntime } : {}), ...(opts.full ? { latestLatencyMs: lat?.latencyMs != null ? Number(lat.latencyMs) : null, latestLatencyIsTimeout: dbBool(lat?.isTimeout), latestLatencyAt: lat?.recordedAt ?? null } : {}), members: gm };
  });
}
export async function getForwardGroups(userId?: number, opts: { includeRuntime?: boolean; ids?: number[]; full?: boolean } = {}) {
  const db = await requireDb(), conds: any[] = userId ? [eq(forwardGroups.userId, userId)] : [];
  let rows: any[];
  if (opts.ids !== undefined) {
    const ids = uniquePositiveIds(opts.ids); if (!ids.length) return [];
    rows = ids.length <= 400 ? await db.select().from(forwardGroups).where(and(...conds, inArray(forwardGroups.id, ids))).orderBy(...GROUP_ORDER) : sortByOrderAndCreatedAt(await chunkedQuery(ids, (c) => db.select().from(forwardGroups).where(and(...conds, inArray(forwardGroups.id, c)))));
  } else { const b = db.select().from(forwardGroups); rows = await (conds.length ? b.where(and(...conds)) : b).orderBy(...GROUP_ORDER); }
  return rows.length ? hydrateGroupRows(db, rows, { includeRuntime: opts.includeRuntime, full: opts.full ?? true }) : [];
}
function forwardGroupListCondition(input: { allowedGroupIds?: number[]; groupMode?: ForwardGroupMode; search?: string }) {
  const conds: any[] = [];
  if (input.allowedGroupIds !== undefined) { const ids = uniquePositiveIds(input.allowedGroupIds.map((v) => Math.floor(Number(v)))); conds.push(ids.length ? inArray(forwardGroups.id, ids) : eq(forwardGroups.id, -1)); }
  if (input.groupMode) conds.push(input.groupMode === "failover" ? or(isNull(forwardGroups.groupMode), notInArray(forwardGroups.groupMode, ["port", "chain", "entry", "exit"])) : eq(forwardGroups.groupMode, input.groupMode));
  for (const token of searchTokens(input.search)) {
    const pat = likePattern(token), like = (col: any) => likeExpr(col, pat), n = validInt32Token(token);
    conds.push(or(
      ...[forwardGroups.name, forwardGroups.remark, forwardGroups.groupType, forwardGroups.groupMode, forwardGroups.forwardType, forwardGroups.domain, forwardGroups.recordType, forwardGroups.targetIp, forwardGroups.lastDdnsValue, forwardGroups.lastStatus, forwardGroups.lastMessage].map(like),
      ...(n ? [eq(forwardGroups.id, n), ...(n <= 65535 ? [eq(forwardGroups.sourcePort, n), eq(forwardGroups.targetPort, n)] : [])] : []),
      sql`EXISTS (SELECT 1 FROM ${forwardGroupMembers} INNER JOIN ${hosts} ON ${hosts.id} = ${forwardGroupMembers.hostId} WHERE ${forwardGroupMembers.groupId} = ${forwardGroups.id} AND (${like(hosts.name)} OR ${like(hosts.ip)} OR ${like(hosts.ipv4)} OR ${like(hosts.ipv6)} OR ${like(forwardGroupMembers.connectHost)}))`,
      sql`EXISTS (SELECT 1 FROM ${forwardGroupMembers} INNER JOIN ${tunnels} ON ${tunnels.id} = ${forwardGroupMembers.tunnelId} WHERE ${forwardGroupMembers.groupId} = ${forwardGroups.id} AND (${like(tunnels.name)} OR ${like(tunnels.mode)} OR ${like(tunnels.connectHost)} OR ${like(forwardGroupMembers.connectHost)}))`,
      sql`EXISTS (SELECT 1 FROM ${sql.raw(q("forward_groups"))} eg_s WHERE ${sql.raw(`eg_s.${q("id")}`)} = ${forwardGroups.entryGroupId} AND (${like(sql.raw(`eg_s.${q("name")}`))} OR ${like(sql.raw(`eg_s.${q("remark")}`))}))`,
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
export async function getForwardGroupsPage(input: PageRequest & { allowedGroupIds?: number[]; groupMode: ForwardGroupMode; search?: string }) {
  const db = await requireDb(), cond = forwardGroupListCondition(input), agg = db.select({ totalItems: sql<number>`COUNT(*)`, enabledItems: sql<number>`COALESCE(SUM(CASE WHEN ${forwardGroups.isEnabled} = ${sqlBool(true)} THEN 1 ELSE 0 END), 0)` }).from(forwardGroups);
  const [totals] = await (cond ? agg.where(cond) : agg), totalItems = Number(totals?.totalItems || 0), enabledItems = Number(totals?.enabledItems || 0);
  let scopeTotalItems = totalItems;
  if (String(input.search || "").trim()) { const sc = forwardGroupListCondition({ allowedGroupIds: input.allowedGroupIds, groupMode: input.groupMode }), sq = db.select({ count: sql<number>`COUNT(*)` }).from(forwardGroups); scopeTotalItems = Number((await (sc ? sq.where(sc) : sq))[0]?.count || 0); }
  const win = pageWindowForTotal(input, totalItems), idQ = db.select({ id: forwardGroups.id }).from(forwardGroups);
  const ids = ((await (cond ? idQ.where(cond) : idQ).orderBy(...GROUP_ORDER).limit(win.pageSize).offset(win.offset)) as any[]).map((r) => Number(r.id));
  const byId = new Map(((ids.length ? await getForwardGroups(undefined, { includeRuntime: true, ids }) : []) as any[]).map((g) => [Number(g.id), g]));
  return { ...pageResult(ids.map((id) => byId.get(id)).filter(Boolean), totalItems, win), scopeTotalItems, enabledItems };
}
export async function getForwardGroupOptions(allowedGroupIds?: number[]) {
  const db = await requireDb(), cond = forwardGroupListCondition({ allowedGroupIds, groupMode: "port" }), q0 = db.select().from(forwardGroups), rows = await (cond ? q0.where(cond) : q0).orderBy(...GROUP_ORDER);
  return rows.length ? hydrateGroupRows(db, rows as any[], { includeRuntime: true, full: false }) : [];
}
export async function getForwardGroupById(id: number) {
  const db = await requireDb(), g = (await db.select().from(forwardGroups).where(eq(forwardGroups.id, id)).limit(1))[0]; if (!g) return undefined;
  const ms = await db.select().from(forwardGroupMembers).where(eq(forwardGroupMembers.groupId, id)).orderBy(asc(forwardGroupMembers.priority)), rt = normalizeForwardGroupRecordType(g.recordType);
  return { ...g, groupMode: groupModeOf(g), members: (await hydrateMemberEntryAddresses(ms as any[])).map(({ host, ...m }: any) => ({ ...m, ddnsValue: host ? forwardGroupDdnsHostValue(host, rt) : "" })) };
}
export async function getForwardGroupsBasicByIds(ids: number[]) { const u = uniquePositiveIds(ids), db = u.length ? await getDb() : null; return db ? (await chunkedQuery(u, (c) => db.select().from(forwardGroups).where(inArray(forwardGroups.id, c)))).map((g: any) => ({ ...g, groupMode: groupModeOf(g) })) : []; }
export const getForwardGroupEvents = async (groupId: number, limit = 50) => { const db = await getDb(); return db ? db.select().from(forwardGroupEvents).where(eq(forwardGroupEvents.groupId, groupId)).orderBy(desc(forwardGroupEvents.createdAt)).limit(limit) : []; };
export const cleanOldForwardGroupEvents = (retainHours = 72) => deleteExpiredHistoryRows("forward_group_events", "createdAt", Math.floor((Date.now() - retainHours * 3_600_000) / 1000));
async function withForwardChainTargetLabel(test: any, tpl: any) {
  const ip = String(tpl?.targetIp || "").trim(), port = posInt(tpl?.targetPort); if (!test?.message || !tpl || !ip || !port) return test;
  const label = await forwardChainTargetLabel(tpl), old = `目标 ${ip}:${port}`; if (!label || label === old || !String(test.message).includes(old)) return test;
  try { const p = JSON.parse(String(test.message)); if (Array.isArray(p?.details)) { p.details = p.details.map((d: any) => ({ ...d, routeLabel: typeof d?.routeLabel === "string" ? d.routeLabel.replace(old, label) : d?.routeLabel, hopLabel: typeof d?.hopLabel === "string" ? d.hopLabel.replace(old, label) : d?.hopLabel })); if (typeof p.message === "string") p.message = p.message.replaceAll(old, label); return { ...test, message: JSON.stringify(p) }; } } catch {}
  return { ...test, message: String(test.message).replaceAll(old, label) };
}
export async function getLatestForwardGroupTest(groupId: number, opts: { includeActive?: boolean } = {}) {
  const tpls = await getForwardGroupTemplateRules(groupId) as any[], tplIds = uniquePositiveIds(tpls.map((r) => r.id)), table = q("forward_tests"), gid = Number(groupId), n1 = `%"groupId":${gid},%`, n2 = `%"groupId":${gid}}%`, tpl = tpls[0] || null;
  const materialize = async (row: any) => { if (!row) return undefined; const bid = String(row.batchId || ""), agg = bid.startsWith("fc-") ? buildForwardChainProbeResult(await queryRaw<any>(`SELECT * FROM ${table} WHERE ${q("batchId")} = ? ORDER BY ${q("id")} ASC`, [bid])) : null; return withForwardChainTargetLabel(agg || row, tpl); };
  const queryTests = async (statusesSql: string, orderSql: string, limit: number) => {
    const msgCond = `${q("message")} LIKE ? OR ${q("message")} LIKE ? OR ${q("requestMessage")} LIKE ? OR ${q("requestMessage")} LIKE ?`;
    const [msgRows, ruleRows] = await Promise.all([queryRaw<any>(`SELECT * FROM ${table} WHERE (${msgCond}) AND ${q("status")} IN ${statusesSql} ORDER BY ${orderSql} LIMIT ${limit}`, [n1, n2, n1, n2]), tplIds.length ? chunkedQuery(tplIds, (c) => queryRaw<any>(`SELECT * FROM ${table} WHERE ${q("ruleId")} IN ${inList(c).sql} AND ${q("status")} IN ${statusesSql} ORDER BY ${orderSql} LIMIT ${limit}`, c), 400) : Promise.resolve([])]);
    const byId = new Map<number, any>(); for (const r of [...msgRows, ...ruleRows]) byId.set(Number(r.id), r);
    return Array.from(byId.values()).sort((a, b) => rowDate(b.updatedAt).getTime() - rowDate(a.updatedAt).getTime() || (limit > 1 ? Number(!String(a?.message || "").includes("forward-chain-hop-summary")) - Number(!String(b?.message || "").includes("forward-chain-hop-summary")) : 0) || rowDate(b.createdAt).getTime() - rowDate(a.createdAt).getTime() || Number(b.id || 0) - Number(a.id || 0)).slice(0, limit);
  };
  if (opts.includeActive !== false) { const p = await queryTests("('pending', 'running')", `${q("updatedAt")} DESC, ${q("createdAt")} DESC, ${q("id")} DESC`, 1); if (p[0]) return materialize(p[0]); }
  const seen = new Set<string>();
  for (const row of await queryTests("('success', 'failed', 'timeout')", `${q("updatedAt")} DESC, CASE WHEN ${q("message")} LIKE '%forward-chain-hop-summary%' THEN 0 ELSE 1 END, ${q("createdAt")} DESC, ${q("id")} DESC`, 10)) {
    const bid = String(row.batchId || ""); if (bid.startsWith("fc-")) { if (seen.has(bid)) continue; seen.add(bid); }
    const res = await materialize(row); if (res && !(opts.includeActive === false && res.status === "running")) return res;
  }
  return undefined;
}
const chainListenerPort = (ports: ReadonlyMap<string, number> | undefined, m: any, fb: number) => Number(ports?.get(chainListenerKey(m?.id, m?.hostId)) || 0) || fb;
function addChainListenerPorts(map: Map<string, number>, children: any[], requireEnabled: boolean) { for (const c of children) if (!dbBool(c?.pendingDelete) && (!requireEnabled || dbBool(c?.isEnabled, true))) { const k = chainListenerKey(c?.forwardGroupMemberId, c?.hostId), p = posInt(c?.sourcePort); if (p && !map.has(k)) map.set(k, p); } }
async function buildChainProbes(groupId: number, group: any, entryMembers: any[], hostById: Map<number, any>, opts: ChainProbeOpts = {}) {
  const tpl = opts.templateRule as any, ms = sortedMembers(group, true) as any[], hasExt = entryMembers.length > 0; if (ms.length < (hasExt ? 1 : 2)) return [] as ForwardGroupChainProbe[];
  const probes: ForwardGroupChainProbe[] = [], srcPort = Number(opts.sourcePort ?? tpl?.sourcePort ?? 0), hopMethod: LinkProbeMethod = opts.method || (tpl ? linkProbeMethodForProtocol(tpl?.protocol) : "connect");
  const hasFinal = !!opts.includeFinalTarget && !!tpl && !!String(tpl.targetIp || "").trim() && posInt(tpl.targetPort) > 0, hopCount = (hasExt ? 1 : 0) + Math.max(0, ms.length - 1) + (hasFinal ? 1 : 0);
  let hopIndex = 0;
  const pushHop = (f: number, t: number, tip: string, lp: number) => { const method: LinkProbeMethod = lp <= 0 && hopMethod === "tcp" ? "connect" : hopMethod; probes.push({ groupId, fromHostId: f, targetIp: tip, targetPort: lp <= 0 || method === "ping" ? 0 : lp, method, hopIndex, hopCount, hopLabel: `${hopIndex + 1}/${hopCount} ${f}->${t}`, routeLabel: `${String(hostById.get(f)?.name || `主机${f}`)} -> ${String(hostById.get(t)?.name || `主机${t}`)}`, runtimeDependent: true }); };
  if (hasExt) { const first = ms[0], fh = posInt(first.hostId), tip = resolveChainConnectHost(first, hostById.get(fh)), fp = chainListenerPort(opts.listenerPorts, first, srcPort); if (tip) for (const em of entryMembers) if (posInt(em.hostId)) pushHop(posInt(em.hostId), fh, tip, fp); hopIndex++; }
  for (let i = 0; i < ms.length - 1; i++) { const ch = posInt(ms[i].hostId), next = ms[i + 1], nh = posInt(next.hostId), tip = resolveChainConnectHost(next, hostById.get(nh)); if (ch && tip) { pushHop(ch, nh, tip, chainListenerPort(opts.listenerPorts, next, srcPort)); hopIndex++; } }
  if (hasFinal) { const lh = posInt(ms[ms.length - 1].hostId), tip = String(tpl.targetIp || "").trim(), tp = posInt(tpl.targetPort), fm = linkProbeMethodForProtocol(tpl?.protocol); if (lh && tip && tp) probes.push({ groupId, fromHostId: lh, targetIp: tip, targetPort: fm === "ping" ? 0 : tp, method: fm, hopIndex, hopCount, hopLabel: `${hopIndex + 1}/${hopCount} ${lh}->target`, routeLabel: `${hostLabel(hostById.get(lh), `主机${lh}`)} -> ${await forwardChainTargetLabel(tpl)}`, runtimeDependent: false }); }
  return probes;
}
export async function getForwardGroupChainProbes(groupId: number, opts: ChainProbeOpts = {}) {
  const g = await getForwardGroupById(groupId) as any; if (!g || groupModeOf(g) !== "chain") return [] as ForwardGroupChainProbe[];
  const tpl = opts.templateRule || ((await getForwardGroupTemplateRules(groupId)) as any[]).find((r) => dbBool(r?.isEnabled, true)) || null, ms = sortedMembers(g, true) as any[], entryMs = await chainEntryMembers(g), lps = new Map<string, number>();
  if (posInt(tpl?.id)) addChainListenerPorts(lps, (await getForwardGroupChildRulesForTemplate(posInt(tpl.id))) as any[], !opts.templateRule);
  return buildChainProbes(groupId, g, entryMs, new Map((await getHostsByIds(uniquePositiveIds([...entryMs, ...ms].map((m) => m.hostId)))).map((h) => [Number(h.id), h])), { ...opts, templateRule: tpl, listenerPorts: lps });
}
export async function getForwardGroupProbeTopologyForHost(hostId: number): Promise<ForwardGroupProbeTopologyForHost> {
  const empty: ForwardGroupProbeTopologyForHost = { chainGroups: [], chinaHealthProbes: [], entryHealthProbes: [] }, curHid = posInt(hostId), db = curHid ? await getDb() : null; if (!db) return empty;
  const groupRows = await db.select({ id: forwardGroups.id, groupMode: forwardGroups.groupMode, entryGroupId: forwardGroups.entryGroupId, chinaHealthCheckEnabled: forwardGroups.chinaHealthCheckEnabled, chinaHealthCheckTarget: forwardGroups.chinaHealthCheckTarget, failoverSeconds: forwardGroups.failoverSeconds, recoverSeconds: forwardGroups.recoverSeconds, isEnabled: forwardGroups.isEnabled }).from(forwardGroups).where(and(eq(forwardGroups.isEnabled, true), or(eq(forwardGroups.groupMode, "chain"), eq(forwardGroups.groupMode, "entry"), and(eq(forwardGroups.chinaHealthCheckEnabled, true), or(isNull(forwardGroups.groupMode), notInArray(forwardGroups.groupMode, ["port", "chain", "exit"])))))).orderBy(...GROUP_ORDER);
  if (!groupRows.length) return empty;
  const groupIds = (groupRows as any[]).map((g) => Number(g.id)), rawMembers = await chunkedQuery(groupIds, (c) => db.select().from(forwardGroupMembers).where(inArray(forwardGroupMembers.groupId, c)).orderBy(asc(forwardGroupMembers.groupId), asc(forwardGroupMembers.priority)));
  const memberRows = groupIds.length > 400 ? (rawMembers as any[]).sort((a, b) => Number(a.groupId || 0) - Number(b.groupId || 0) || Number(a.priority || 0) - Number(b.priority || 0)) : rawMembers;
  const tMap = await loadTunnelEntryHostMap(db, memberRows as any[]), hids = uniquePositiveIds([...(memberRows as any[]).map((m) => m?.hostId), ...tMap.values()]);
  const hostById = new Map<number, any>((hids.length ? await chunkedQuery(hids, (c) => db.select({ id: hosts.id, name: hosts.name, entryIp: hosts.entryIp, tunnelEntryIp: hosts.tunnelEntryIp, ipv4: hosts.ipv4, ipv6: hosts.ipv6, ip: hosts.ip }).from(hosts).where(inArray(hosts.id, c))) : [] as any[]).map((h: any) => [Number(h.id), h]));
  const membersByGid = groupByNum(memberRows as any[], (m) => posInt(m.groupId)), groups = (groupRows as any[]).map((g) => ({ ...g, groupMode: groupModeOf(g), members: membersByGid.get(Number(g.id)) || [] })), groupById = new Map(groups.map((g) => [Number(g.id), g]));
  const chainGids = uniquePositiveIds(groups.filter((g) => g.groupMode === "chain").map((g) => g.id)), primaryTplByGid = new Map<number, any>(), lpsByTpl = new Map<number, Map<string, number>>();
  if (chainGids.length) {
    const chainTpls = await chunkedQuery(chainGids, (c) => db.select({ id: forwardRules.id, forwardGroupId: forwardRules.forwardGroupId, protocol: forwardRules.protocol, sourcePort: forwardRules.sourcePort, targetIp: forwardRules.targetIp, targetPort: forwardRules.targetPort, createdAt: forwardRules.createdAt }).from(forwardRules).where(and(inArray(forwardRules.forwardGroupId, c), sql`COALESCE(${forwardRules.isForwardGroupTemplate}, ${sqlBool(false)}) = ${sqlBool(true)}`, sql`COALESCE(${forwardRules.pendingDelete}, ${sqlBool(false)}) = ${sqlBool(false)}`, sql`COALESCE(${forwardRules.isEnabled}, ${sqlBool(true)}) = ${sqlBool(true)}`)).orderBy(desc(forwardRules.createdAt)));
    if (chainGids.length > 400) (chainTpls as any[]).sort((a, b) => rowDate(b.createdAt).getTime() - rowDate(a.createdAt).getTime());
    for (const r of chainTpls as any[]) { const gid = posInt(r?.forwardGroupId); if (gid && !primaryTplByGid.has(gid)) primaryTplByGid.set(gid, r); }
    const pIds = uniquePositiveIds(Array.from(primaryTplByGid.values()).map((r) => r?.id));
    if (pIds.length) {
      const childRows = await chunkedQuery(pIds, (c) => db.select({ forwardGroupRuleId: forwardRules.forwardGroupRuleId, forwardGroupMemberId: forwardRules.forwardGroupMemberId, hostId: forwardRules.hostId, sourcePort: forwardRules.sourcePort, isEnabled: forwardRules.isEnabled, pendingDelete: forwardRules.pendingDelete, createdAt: forwardRules.createdAt }).from(forwardRules).where(inArray(forwardRules.forwardGroupRuleId, c)).orderBy(desc(forwardRules.createdAt)));
      if (pIds.length > 400) (childRows as any[]).sort((a, b) => rowDate(b.createdAt).getTime() - rowDate(a.createdAt).getTime());
      for (const [tid, list] of groupByNum(childRows as any[], (c) => posInt(c?.forwardGroupRuleId))) if (tid) { const m = new Map<string, number>(); addChainListenerPorts(m, list, true); lpsByTpl.set(tid, m); }
    }
  }
  const chainGroups: ForwardGroupProbeTopologyForHost["chainGroups"] = [], chinaHealthProbes: ForwardGroupChinaHealthProbe[] = [], entryHealthProbes: ForwardGroupEntryHealthProbe[] = [];
  for (const g of groups) {
    const mode = g.groupMode, failoverSeconds = Math.max(10, Number(g.failoverSeconds || 60)), recoverSeconds = Math.max(10, Number(g.recoverSeconds || 120));
    if (mode === "chain") {
      const eg = groupById.get(posInt(g.entryGroupId)), em = eg && eg.groupMode === "entry" && dbBool(eg.isEnabled) ? sortedMembers(eg, true).filter((m: any) => m.memberType === "host") : [], tpl = primaryTplByGid.get(Number(g.id)) || null;
      const probes = await buildChainProbes(Number(g.id), g, em, hostById, { templateRule: tpl, listenerPorts: tpl ? lpsByTpl.get(Number(tpl.id)) : undefined });
      if (probes.some((p) => Number(p.fromHostId) === curHid)) chainGroups.push({ groupId: Number(g.id), probes });
    } else if (mode === "entry" && !dbBool(g.chinaHealthCheckEnabled)) {
      for (const m of sortedMembers(g, true) as any[]) if (m.memberType === "host" && posInt(m.hostId) === curHid) entryHealthProbes.push({ groupId: Number(g.id), memberId: Number(m.id), fromHostId: curHid, targetIp: "", targetPort: 0, method: "self", probeType: "entry", failoverSeconds, recoverSeconds });
    } else if (supportsChinaHealth(mode) && dbBool(g.chinaHealthCheckEnabled)) {
      let target; try { target = normalizeChinaHealthTarget(g.chinaHealthCheckTarget); } catch (err) { appendPanelLog("warn", `[ForwardGroup] china health target invalid group=${g.id} target=${String(g.chinaHealthCheckTarget || "-")}: ${err instanceof Error ? err.message : String(err)}`); continue; }
      for (const m of sortedMembers(g, true) as any[]) { const ehid = m.memberType === "host" ? posInt(m.hostId) : tMap.get(posInt(m.tunnelId)) || 0; if (ehid === curHid) chinaHealthProbes.push({ groupId: Number(g.id), memberId: Number(m.id), fromHostId: ehid, targetIp: target.host, targetPort: target.port, method: "tcp", probeType: "china", failoverSeconds, recoverSeconds }); }
    }
  }
  return { chainGroups, chinaHealthProbes, entryHealthProbes };
}
const healthWindowPatch = (st: string | null | undefined, g: any, now: Date) => st === "unhealthy" ? { failureSince: new Date(now.getTime() - failoverDelayMs(g)), healthySince: null } : st === "healthy" ? { failureSince: null, healthySince: new Date(now.getTime() - recoverDelayMs(g)) } : {};
async function writeMemberHealth(gid: number, mid: number, patch: Record<string, unknown>) { const db = await getDb(); if (!db) return false; await patchMemberRow(db, mid, patch); scheduleForwardGroupFailover([gid]); return true; }
async function loadHealthTarget(gid: number, mid: number, checkGroup: (g: any) => boolean) { const g = await getForwardGroupById(gid) as any; return !g || !checkGroup(g) ? null : { g, m: (g.members || []).find((i: any) => Number(i.id) === mid) }; }
export async function updateForwardGroupMemberChinaHealth(input: { groupId: number; memberId: number; hostId: number; latencyMs: number | null; isTimeout: boolean; healthStatus?: "unknown" | "healthy" | "unhealthy" }) {
  const t = await loadHealthTarget(Number(input.groupId), Number(input.memberId), (g) => dbBool(g.chinaHealthCheckEnabled) && supportsChinaHealth(groupModeOf(g)));
  if (!t?.m || Number(await memberEntryHostId(t.m)) !== Number(input.hostId)) return false;
  const dec = input.healthStatus === "healthy" || input.healthStatus === "unhealthy" || input.healthStatus === "unknown" ? input.healthStatus : null, next = dec || (input.isTimeout ? "unhealthy" : "healthy"), now = nowDate();
  return writeMemberHealth(Number(input.groupId), Number(input.memberId), { chinaHealthStatus: next, chinaHealthLatencyMs: next === "healthy" ? input.latencyMs : null, chinaHealthCheckedAt: now, ...healthWindowPatch(dec, t.g, now) });
}
export async function updateForwardGroupMemberAgentHealth(input: { groupId: number; memberId: number; hostId: number; healthStatus: "unknown" | "healthy" | "unhealthy" }) {
  const t = await loadHealthTarget(Number(input.groupId), Number(input.memberId), (g) => groupModeOf(g) === "entry" && !dbBool(g.chinaHealthCheckEnabled));
  if (!t?.m || t.m.memberType !== "host" || posInt(t.m.hostId) !== Number(input.hostId)) return false;
  const now = nowDate(); return writeMemberHealth(Number(input.groupId), Number(input.memberId), { healthStatus: input.healthStatus, lastCheckedAt: now, ...healthWindowPatch(input.healthStatus, t.g, now) });
}
async function insertEvent(groupId: number, memberId: number | null, type: string, message: string) {
  const msg = message.slice(0, 500); appendPanelLog(type.includes("error") ? "error" : type.includes("skip") ? "warn" : "info", `[DDNS] group=${groupId} member=${memberId ?? "-"} type=${type} ${msg}`);
  await insertAndGetId("forward_group_events", { groupId, memberId, type, message: msg, createdAt: nowDate() });
}
const memberDdnsValue = async (m: any, rt: ForwardGroupRecordType) => { const hid = await memberEntryHostId(m); return hid > 0 ? forwardGroupDdnsHostValue(await getHostById(hid), rt) : ""; };
async function validateRecordMembers(group: any, members: ForwardGroupMemberInput[] | any[]) {
  const mode = groupModeOf(group); if (!supportsChinaHealth(mode)) return; const rt = normalizeForwardGroupRecordType(group?.recordType), missing: string[] = [];
  for (const m of members || []) {
    if (!dbBool(m?.isEnabled, true) || await memberDdnsValue(m, rt).catch(() => "")) continue;
    const ent = m.memberType === "host" ? await getHostById(Number(m.hostId)).catch(() => null) : await getTunnelById(Number(m.tunnelId)).catch(() => null);
    missing.push(String((ent as any)?.name || (m.memberType === "host" ? `主机 #${m.hostId}` : `隧道 #${m.tunnelId}`)));
  }
  if (missing.length) throw new Error(`${mode === "entry" ? "入口组" : "转发组"}使用 ${rt} 记录时，所有启用成员都需要配置${recordTypeLabel(rt)}：${missing.slice(0, 5).join("、")}`);
}
async function targetHostIdForMember(m: ForwardGroupMemberInput) {
  if (m.memberType === "host") { if (!m.hostId) throw new Error("Forward group member host is required"); const h = await getHostById(Number(m.hostId)); if (!h) throw new Error("Host does not exist"); return Number(h.id); }
  if (!m.tunnelId) throw new Error("Forward group member tunnel is required");
  const t = await getTunnelById(Number(m.tunnelId)); if (!t) throw new Error("Tunnel does not exist");
  if (t.connectionDirection === "reverse") throw new Error("反向隧道暂不支持加入转发组");
  return Number(t.entryHostId);
}
const memberEntryHostId = async (m: any, res?: SyncRes) => m.memberType === "host" ? posInt(m.hostId) : m.memberType === "tunnel" ? posInt((res ? res.tunnels.get(Number(m.tunnelId)) : await getTunnelById(Number(m.tunnelId)))?.entryHostId) : 0;
async function defaultHostIdForGroup(g: any, metadataOnly = false) {
  const mode = groupModeOf(g); if (isCollectionMode(mode)) throw new Error("Entry/exit groups cannot be used directly as forwarding rules"); const ms = sortedMembers(g);
  for (const m of [...(mode === "chain" ? await chainEntryMembers(g, metadataOnly) : []), ...ms.filter((x: any) => dbBool(x?.isEnabled)), ...ms]) { const hid = await memberEntryHostId(m); if (hid) return hid; }
  if (metadataOnly) return 0; throw new Error("Forward group has no valid entry agent");
}
export async function getForwardGroupDefaultHostId(groupId: number) { const g = await getForwardGroupById(groupId); if (!g) throw new Error("Forward group does not exist"); return defaultHostIdForGroup(g); }
export async function getForwardGroupRuleForSelfTest(tpl: any, g: any) {
  if (!g || !dbBool(g.isEnabled)) throw new Error("转发组不存在或已停用");
  if (!["port", "failover"].includes(groupModeOf(g))) throw new Error("此转发组不支持单入口链路测试");
  const ms = forwardGroupRouteMembers(g), activeId = posInt(g.activeMemberId), cands = activeId > 0 ? ms.filter((m) => Number(m.id) === activeId) : g.domain ? [] : ms, children = await getForwardGroupChildRulesForTemplate(Number(tpl.id)) as any[];
  for (const m of cands) {
    const live = await resolveMemberAgentLiveness(m); if (!live.available) continue;
    const tid = m.memberType === "tunnel" ? posInt(m.tunnelId) : 0, child = children.find((r) => !dbBool(r.pendingDelete) && dbBool(r.isEnabled) && Number(r.forwardGroupId) === Number(g.id) && Number(r.forwardGroupMemberId) === Number(m.id) && Number(r.hostId) === live.hostId && posInt(r.tunnelId) === tid);
    if (child) return { rule: child, memberId: Number(m.id), groupId: Number(g.id) };
  }
  throw new Error("转发组当前没有可测试的活动入口，请等待故障切换完成后重试");
}
async function syncTemplateHostReferences(g: any, templates: any[]) {
  if (!templates.length) return;
  const gid = Number(g.id), hostId = await defaultHostIdForGroup(g, true); if (!hostId) return;
  const desiredFt = groupModeOf(g) === "port" ? normFt(g?.forwardType) : null, changed = templates.filter((r) => Number(r.hostId) !== hostId || (desiredFt !== null && normFt(r.forwardType) !== desiredFt)), db = changed.length ? await getDb() : null;
  if (!db) return;
  const now = nowDate();
  for (const ch of inChunks(changed.map((r) => Number(r.id)), 400)) await db.update(forwardRules).set({ hostId, updatedAt: now, ...(desiredFt !== null ? { forwardType: desiredFt } : {}) } as any).where(and(inArray(forwardRules.id, ch), eq(forwardRules.forwardGroupId, gid), eq(forwardRules.isForwardGroupTemplate, true), eq(forwardRules.pendingDelete, false)));
  for (const r of changed) { r.hostId = hostId; if (desiredFt !== null) r.forwardType = desiredFt; }
  touchTopology();
}
export async function repairForwardGroupTemplateHostReferencesForHost(hostId: number) {
  const db = await requireDb();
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
const existingChildRule = async (tplId: number, memberId: number, hostId?: number | null) => { const db = await getDb(); return db ? (await db.select().from(forwardRules).where(and(eq(forwardRules.forwardGroupRuleId, tplId), eq(forwardRules.forwardGroupMemberId, memberId), eq(forwardRules.pendingDelete, false), ...(hostId ? [eq(forwardRules.hostId, Number(hostId))] : []))).limit(1))[0] : undefined; };
const isPortUsedForChild = (hid: number, port: number, ignore: number[], proto?: unknown) => isPortUsedOnHost(hid, port, ignore, proto, undefined, false);
const intersectGroupRange = (policy: PortPolicy, g: any) => (g ? combinePortPolicies(policy, portPolicyFrom({ portRangeStart: g.portRangeStart, portRangeEnd: g.portRangeEnd })) : policy);
async function entryPortPolicyForMember(m: any, res?: SyncRes): Promise<{ hostId: number; policy: PortPolicy }> {
  if (m.memberType === "tunnel") {
    const t = res ? res.tunnels.get(Number(m.tunnelId)) : await getTunnelById(Number(m.tunnelId)); if (!t) throw new Error("Tunnel does not exist");
    const eh = await syncHostById(posInt(t.entryHostId), res); if (!eh) throw new Error("Tunnel entry host does not exist");
    return { hostId: posInt(t.entryHostId), policy: combineHostPortPolicyWithRange(eh as any, t.portRangeStart, t.portRangeEnd) };
  }
  const h = await syncHostById(Number(m.hostId), res); if (!h) throw new Error("Host does not exist");
  return { hostId: posInt(h.id), policy: portPolicyFrom(h as any) };
}
async function assertEntryPortAllowed(m: any, port: number, res?: SyncRes, g?: any) { const policy = intersectGroupRange((await entryPortPolicyForMember(m, res)).policy, g); if (!isPortAllowedByPolicy(port, policy)) throw new PortEntryConfigurationError(portPolicyErrorMessage(policy, "入口端口")); }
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
  const allMembers = sortedMembers(g), members = allMembers.filter((m: any) => dbBool(m?.isEnabled)), mode = groupModeOf(g);
  if (!allMembers.length) throw new Error("Forward group has no members");
  if (isCollectionMode(mode)) throw new Error("Entry/exit groups cannot be used directly as forwarding rules");
  if (!members.length) throw new Error("Forward group has no enabled members");
  const entryMembers = mode === "chain" ? await chainEntryMembers(g) : [];
  if (mode === "chain" && (members.length < (entryMembers.length ? 1 : 2) || members.length > MAX_FORWARD_GROUP_MEMBERS)) throw new Error(entryMembers.length ? `Port forwarding chain requires 1-${MAX_FORWARD_GROUP_MEMBERS} enabled hosts` : "Port forwarding chain requires at least two enabled hosts");
  const targetMembers = mode === "chain" ? (entryMembers.length ? entryMembers : members.slice(0, 1)) : members;
  const exclChildren = excludeTplId ? uniquePositiveIds((await getForwardGroupChildRulesForTemplate(Number(excludeTplId))).map((r: any) => r.id)) : [], entries: Array<{ member: any; hostId: number; ignoreRuleIds: number[] }> = [];
  let policy = portPolicyFrom(null);
  for (const m of targetMembers) {
    const e = await entryPortPolicyForMember(m); if (!e.hostId) throw new Error("Forward group member has no valid entry agent");
    if (excludeTplId !== undefined) { const ex = excludeTplId ? await existingChildRule(Number(excludeTplId), mode === "chain" && entryMembers.length ? posInt(members[0]?.id) : Number(m.id), e.hostId) : null; entries.push({ member: m, hostId: e.hostId, ignoreRuleIds: [posInt(excludeTplId), ...exclChildren, posInt(ex?.id)].filter(Boolean) }); }
    policy = combinePortPolicies(policy, e.policy);
  }
  return { group: g, mode, allMembers, members, entryMembers, policy: intersectGroupRange(policy, g), entries };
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
      const rid = posInt(r.id), tid = posInt(r.forwardGroupRuleId), p = Number(r.port);
      if (!ignoreSet.has(rid) && !(tid > 0 && ignoreSet.has(tid)) && Number.isInteger(p) && p > 0 && p <= 65535) prefExcl.add(p);
    }
  }
  const avail = (p: number, skip = false) => !unavailable.has(p) && (!skip || !prefExcl.has(p)) && usedSets.every((s) => !s.has(p));
  const pick = (skip: boolean, rand: boolean) => { if (rand) for (let i = 0; i < Math.min(120, candidates.length); i++) { const p = candidates[Math.floor(Math.random() * candidates.length)]; if (avail(p, skip)) return p; } return candidates.find((p) => avail(p, skip)) ?? null; };
  const rand = !(opts?.sequential ?? true);
  return (prefExcl.size ? pick(true, rand) : null) ?? pick(false, rand);
}
export async function validateForwardGroupRuleConfig(groupId: number, config: { sourcePort: number; protocol?: string | null; excludeTemplateRuleId?: number | null }) {
  const sourcePort = Number(config.sourcePort || 0), protocol = normProto(config.protocol);
  if (!Number.isInteger(sourcePort) || sourcePort < 1 || sourcePort > 65535) throw new Error("Forward group entry port must be 1-65535");
  const { group: g, mode, allMembers, members: enabledMs, entryMembers: ce, entries } = await resolveGroupPortPolicy(groupId, config.excludeTemplateRuleId ?? null);
  if (!(await runtimeDepsEnabled(g))) throw new Error("转发资源未启用或关联入口组已停用");
  if (mode === "port") assertPortMembers(g.groupType, allMembers);
  if (mode === "chain") {
    const hasExt = ce.length > 0; if (String((g as any).groupType || "host") !== "host") throw new Error("Port forwarding chain only supports host members");
    assertChainCount(enabledMs.length, hasExt, true);
    for (const [i, m] of enabledMs.entries()) {
      if (m.memberType !== "host") throw new Error("Port forwarding chain only supports host members");
      const h = await getHostById(Number(m.hostId)); if (!h) throw new Error("Host does not exist");
      if (i === 0 && !hasExt) { if (!entryAddr(h)) throw new Error("Port forwarding chain entry host has no entry address"); }
      else if (!resolveChainConnectHost(m, h)) throw new Error("Port forwarding chain host has no usable connect address");
    }
    const chids = new Set(enabledMs.map((m: any) => posInt(m.hostId)));
    for (const em of ce) { const h = await getHostById(Number(em.hostId)); if (!h || !entryAddr(h)) throw new Error("Entry group host has no entry address"); if (chids.has(posInt(em.hostId))) throw new Error("Entry group host cannot also be used inside the port forwarding chain"); }
  }
  const portHosts: any[] = [];
  for (const e of entries) {
    await assertEntryPortAllowed(e.member, sourcePort, undefined, g);
    if (mode === "port") { const h = await getHostById(e.hostId); if (h) portHosts.push(h); }
    if (await isPortUsedForChild(e.hostId, sourcePort, e.ignoreRuleIds, protocol)) await throwPortUsedError(e.hostId, sourcePort, protocol);
  }
  const portFt = normFt(g.forwardType), toolMsg = missingPortForwardToolMessage(portForwardToolPreflight(portHosts, portFt), portFt);
  if (toolMsg) throw new MissingPortForwardToolError(toolMsg);
  return g;
}
const aggregateRuntimeStatuses = (disabled: boolean, statuses: Array<{ status: string; expectedRuleCount: number; configuredRuleCount: number; runningRuleCount: number }>, configuredFallback = 0) => {
  const sum = (l: typeof statuses, k: "expectedRuleCount" | "configuredRuleCount" | "runningRuleCount") => l.reduce((a, s) => a + Number(s[k] || 0), 0);
  const active = disabled ? [] : statuses.filter((s) => s.status !== "disabled");
  if (!active.length) return { status: (disabled ? "disabled" : "idle") as RuntimeStatus, expectedRuleCount: 0, configuredRuleCount: configuredFallback || sum(statuses, "configuredRuleCount"), runningRuleCount: 0, failedRuleCount: 0 };
  const expectedRuleCount = sum(active, "expectedRuleCount"), runningRuleCount = sum(active, "runningRuleCount");
  return { status: (expectedRuleCount > 0 && active.every((x) => x.status === "running") ? "running" : runningRuleCount > 0 ? "degraded" : "pending") as RuntimeStatus, expectedRuleCount, configuredRuleCount: sum(active, "configuredRuleCount"), runningRuleCount, failedRuleCount: Math.max(0, expectedRuleCount - runningRuleCount) };
};
export function filterForwardGroupFieldsForUse(groups: any[], scope?: { hostIds: ReadonlySet<number>; tunnelIds: ReadonlySet<number>; groupHostIds?: ReadonlyMap<number, ReadonlySet<number>>; groupTunnelIds?: ReadonlyMap<number, ReadonlySet<number>> }, callerUserId?: number) {
  const uid = posInt(callerUserId);
  const projectRt = (g: any) => {
    if (!Array.isArray(g.ruleRuntimeStatuses)) return { templateRuleCount: g.templateRuleCount !== undefined ? 0 : undefined, runtimeStatus: g.runtimeStatus, runtimeExpectedRuleCount: g.runtimeExpectedRuleCount, runtimeConfiguredRuleCount: g.runtimeConfiguredRuleCount, runtimeRunningRuleCount: g.runtimeRunningRuleCount, runtimeFailedRuleCount: g.runtimeFailedRuleCount, ruleRuntimeStatuses: undefined };
    const scoped = uid > 0 ? g.ruleRuntimeStatuses.filter((i: any) => posInt(i?.userId) === uid).map(({ userId: _u, ...s }: any) => s) : [], agg = aggregateRuntimeStatuses(!dbBool(g.isEnabled, true), scoped);
    return { templateRuleCount: scoped.length, runtimeStatus: agg.status, runtimeExpectedRuleCount: agg.expectedRuleCount, runtimeConfiguredRuleCount: agg.configuredRuleCount, runtimeRunningRuleCount: agg.runningRuleCount, runtimeFailedRuleCount: agg.failedRuleCount, ruleRuntimeStatuses: scoped };
  };
  const memVis = (g: any, m: any) => { if (!scope) return true; const gid = posInt(g?.id), gh = scope.groupHostIds?.get(gid), gt = scope.groupTunnelIds?.get(gid), isT = m?.memberType === "tunnel"; return (gh || gt) ? !!(isT ? gt?.has(posInt(m.tunnelId)) : gh?.has(posInt(m.hostId))) : (isT ? scope.tunnelIds.has(posInt(m.tunnelId)) : scope.hostIds.has(posInt(m.hostId))); };
  const hostVis = (g: any, m: any) => !scope || scope.hostIds.has(posInt(m?.host?.id || m?.hostId)) || !!scope.groupHostIds?.get(posInt(g?.id))?.has(posInt(m?.host?.id || m?.hostId));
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
  const hid = Number(rule.hostId), t = rule.tunnelId ? await getTunnelById(Number(rule.tunnelId)) : null, eh = posInt(t?.entryHostId), xh = posInt(t?.exitHostId);
  await afterDatabaseCommit(() => { const push = (id: number, tag: string) => { invalidateAgentDesiredStateCache(id); pushAgentRefresh(id, tag, { urgent: true }); }; push(hid, reason); if (eh) push(eh, `${reason}-entry`); if (xh) push(xh, `${reason}-exit`); });
}
async function refreshForwardChainRuntime(groupId: number, reason: string) {
  const g = await getForwardGroupById(groupId); if (!g || groupModeOf(g) !== "chain") return;
  for (const hid of uniquePositiveIds([...(await chainEntryMembers(g)).map((m: any) => m?.hostId), ...(await Promise.all((sortedMembers(g, true) as any[]).map((m) => memberEntryHostId(m).catch(() => 0)))), ...((await getForwardGroupChildRules(groupId)) as any[]).map((r) => r?.hostId)])) { invalidateAgentDesiredStateCache(hid); pushAgentRefresh(hid, `${reason}-chain-${groupId}`, { urgent: true }); }
}
async function runtimeDepsEnabled(g: any) {
  if (!dbBool(g?.isEnabled)) return false;
  const mode = groupModeOf(g), egId = posInt(g?.entryGroupId);
  if ((mode !== "chain" && mode !== "port") || !egId) return true;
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
  if (cids.length) { const now = nowDate(); for (const ch of inChunks(cids, 400)) await db.update(forwardRules).set({ isEnabled: false, isRunning: false, disabledByGroup: true, updatedAt: now } as any).where(inArray(forwardRules.id, ch)); touchTopology(); await refreshControlledRules(controlled, reason); }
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
  const db = await requireDb(); let changed = 0;
  for (const row of await db.select().from(tunnels).where(mode === "entry" ? eq(tunnels.entryGroupId, groupId) : eq(tunnels.exitGroupId, groupId)) as any[]) {
    const tid = posInt(row.id); if (!tid) continue;
    await withKeyedTaskLock(`tunnel:${tid}`, async () => {
      const t = await getTunnelById(tid) as any; if (!t || (!isEnabled && !dbBool(t.isEnabled) && !dbBool(t.disabledByGroup))) return;
      if (isEnabled) { if (!dbBool(t.disabledByGroup)) return; for (const [id, gm] of [[posInt(t.entryGroupId), "entry"], [posInt(t.exitGroupId), "exit"]] as const) if (id > 0) { const g = await getForwardGroupById(id) as any; if (!dbBool(g?.isEnabled) || groupModeOf(g) !== gm) return; } }
      const patch = { isEnabled, isRunning: false, disabledByGroup: !isEnabled };
      await updateTunnel(tid, patch as any);
      if (isEnabled) await restoreForwardRulesByTunnel(tid); else await disableForwardRulesByTunnel(tid);
      await refreshControlledTunnelRuntime({ ...t, ...patch }, `${mode}-group-${isEnabled ? "enabled" : "disabled"}`, { resetRules: true }); changed++;
    });
  }
  return changed;
}
export async function setForwardGroupEnabled(groupId: number, isEnabled: boolean) {
  const g = await getForwardGroupById(groupId) as any; if (!g) throw new Error("转发资源不存在"); const mode = groupModeOf(g), wasEnabled = dbBool(g.isEnabled);
  if (wasEnabled === Boolean(isEnabled)) return { success: true, affectedRules: 0, affectedTunnels: 0, noop: true };
  if (isEnabled && mode === "exit" && !sortedMembers(g, true).some((m: any) => m?.memberType === "host")) throw new Error("Enabled exit group must contain at least one enabled host");
  if (isEnabled && (mode === "chain" || mode === "port") && posInt(g.entryGroupId)) { const eg = await getForwardGroupById(posInt(g.entryGroupId)) as any; if (!dbBool(eg?.isEnabled) || groupModeOf(eg) !== "entry") throw new Error("关联入口组未启用，请先开启入口组"); }
  const ruleGids = mode === "entry" ? await dependentChainGroupIds(groupId) : isCollectionMode(mode) ? [] : [groupId], db = await requireDb();
  await patchGroupRow(db, groupId, { isEnabled }); touchTopology();
  let affectedRules = 0, affectedTunnels = 0;
  const disableAll = async (reason: string) => { affectedRules = await disableRulesByGroupIds(ruleGids, reason); for (const id of ruleGids) await syncForwardGroupRules(id); if (isCollectionMode(mode)) affectedTunnels = await setTunnelsEnabledByGroup(groupId, mode, false); };
  try {
    if (!isEnabled) await disableAll(`${mode}-group-disabled`);
    else { for (const id of ruleGids) affectedRules += await restoreRulesByGroupId(id, `${mode}-group-enabled`); if (isCollectionMode(mode)) affectedTunnels = await setTunnelsEnabledByGroup(groupId, mode, true); if (mode === "failover" || isCollectionMode(mode)) await runForwardGroupFailover(groupId, { manual: true, forceSync: true }); }
  } catch (err) {
    if (isEnabled && !wasEnabled) try { await patchGroupRow(db, groupId, { isEnabled: false }); touchTopology(); await disableAll(`${mode}-group-enable-rollback`); } catch (rb) { appendPanelLog("warn", `[ForwardGroup] enable rollback failed group=${groupId}: ${rb instanceof Error ? rb.message : String(rb)}`); }
    throw err;
  }
  await insertEvent(groupId, null, isEnabled ? "enabled" : "disabled", isEnabled ? "链路资源已启用。" : "链路资源已停用，关联规则已受控关闭。");
  return { success: true, affectedRules, affectedTunnels };
}
function baseChildPayload(g: any, tpl: any, m: any, ex: any) {
  const du = dbBool(tpl?.disabledByUser), dt = dbBool(tpl?.disabledByTunnel) || dbBool(ex?.disabledByTunnel), pb = strOrNull(tpl?.protocolBlockReason) ?? strOrNull(ex?.protocolBlockReason);
  return { gostMode: "direct", gostRelayHost: null, gostRelayPort: null, tunnelId: null as number | null, tunnelExitPort: null as number | null, forwardGroupId: Number(g.id), forwardGroupRuleId: Number(tpl.id), forwardGroupMemberId: Number(m.id), isForwardGroupTemplate: false, telegramErrorNotifyEnabled: dbBool(tpl.telegramErrorNotifyEnabled), blockHttp: false, blockSocks: false, blockTls: false, proxyProtocolExitReceive: false, proxyProtocolExitSend: false, tcpFastOpen: false, zeroCopy: false, udpOverTcp: false, udpOverTcpPort: null, failoverEnabled: false, failoverStrategy: "fallback", failoverTargets: null as any, failoverSeconds: 60, recoverSeconds: 120, autoFailback: true, udpExpectReply: false, isEnabled: !du && !dt && !pb, disabledByGroup: false, disabledByTunnel: dt, disabledByUser: du, protocolBlockReason: pb, isRunning: false, pendingDelete: false, userId: Number(tpl.userId) };
}
const runtimeKeyEq = (k: string, l: unknown, r: unknown) => (k === "forwardType" ? normFt(l) === normFt(r) : k.startsWith("proxyProtocol") && k !== "proxyProtocolVersion" ? dbBool(l) === dbBool(r) : numOrNull(l) === numOrNull(r));
const disableExistingChild = async (ex: any, reason: string, defer = false) => { if (ex && (dbBool(ex.isEnabled) || dbBool(ex.isRunning))) { await updateForwardRule(Number(ex.id), { isEnabled: false, isRunning: false } as any); if (!defer) await refreshRuleEndpoints(ex, reason); } };
async function upsertChildRule(ex: any, payload: any, hid: number, opts: SyncOpts, res?: SyncRes, clearDiag = false, isPortMode = false) {
  if (!ex) return { ruleId: await createForwardRule(payload), preserved: false };
  if (canPreserveChildRuntime(ex, payload, opts, await syncHostById(hid, res), isPortMode)) {
    const patch: Record<string, unknown> = {};
    if (String(ex?.name || "") !== String(payload?.name || "")) patch.name = payload.name;
    if (Number(ex?.userId || 0) !== Number(payload?.userId || 0)) patch.userId = Number(payload.userId);
    if (dbBool(ex?.telegramErrorNotifyEnabled) !== dbBool(payload?.telegramErrorNotifyEnabled)) patch.telegramErrorNotifyEnabled = dbBool(payload?.telegramErrorNotifyEnabled);
    if (Object.keys(patch).length) await updateForwardRule(Number(ex.id), patch as any);
    return { ruleId: Number(ex.id), preserved: true };
  }
  await updateForwardRule(Number(ex.id), clearDiag ? { ...payload, runtimeDiagnostic: null } : payload); return { ruleId: Number(ex.id), preserved: false };
}
async function ensureMemberRuleForTemplate(g: any, tpl: any, m: any, opts: SyncOpts = {}, res?: SyncRes) {
  const ex = res?.childByMemberTemplate ? res.childByMemberTemplate.get(`${Number(tpl.id)}:${Number(m.id)}`) : await existingChildRule(Number(tpl.id), Number(m.id)), enabled = dbBool(g?.isEnabled) && dbBool(tpl?.isEnabled) && dbBool(m?.isEnabled);
  if (!enabled) { await disableExistingChild(ex, "forward-group-child-disabled"); return null; }
  const hid = await memberEntryHostId(m, res); if (!hid) throw new Error("Forward group member has no valid entry agent");
  await assertEntryPortAllowed(m, Number(tpl.sourcePort), res, g);
  const mode = groupModeOf(g), sameListener = mode === "failover" && ex && dbBool(ex.isEnabled) && Number(ex.hostId) === hid && Number(ex.sourcePort) === Number(tpl.sourcePort) && String(ex.protocol) === String(tpl.protocol);
  if (!sameListener && await isPortUsedForChild(hid, Number(tpl.sourcePort), [Number(tpl.id), posInt(ex?.id)].filter(Boolean), tpl.protocol)) throw new PortEntryConfigurationError(`Entry agent port ${tpl.sourcePort} is already used`);
  if (mode === "port" && posInt(g.entryGroupId)) {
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
      const acq = await acquireRuleTunnelExitPort(t, { ruleId: posInt(ex?.id), isEnabled: enabled, currentPort: posInt(ex?.tunnelExitPort), excludeRuleIds: [Number(tpl.id), posInt(ex?.id)].filter(Boolean), exitHost: await syncHostById(Number(t.exitHostId), res), noListenerMsg: "Tunnel exit agent has no available listener port", noPortMsg: "Tunnel exit agent has no available port" });
      exitRes = acq.reservation; tunnelExitPort = acq.port;
    }
    const proto = String(tpl.protocol || "both"), tcp = proto === "tcp" || proto === "both", udp = proto === "udp" || proto === "both", gFt = String(g?.forwardType || "").trim().toLowerCase(), isT = m.memberType === "tunnel", tMode = String(t?.mode || "").toLowerCase();
    const dSrc = mode === "port" || (mode === "failover" && dbBool(g?.failoverRuntimeInheritanceEnabled) && (gFt === "gost" || gFt === "realm" || gFt === "justforward")) ? g : tpl, dFt = normFt(dSrc.forwardType), dJfMode = String(dSrc.justforwardTcpMode || "sockmap").trim().toLowerCase() === "tc_l4" ? "tc_l4" : "sockmap", dProxy = tcp && (dFt === "gost" || dFt === "realm" || dFt === "justforward"), tProxy = isT && !!t && isProxyProtocolTunnelMode(tMode), tJf = isT && isJustForwardTunnelProtocol(tMode), childFo = dbBool(tpl.failoverEnabled) && (isT ? MAIN_BACKUP_GOST_MODES.has(tMode) : (dFt === "gost" || dFt === "realm" || dFt === "justforward"));
    const payload: any = {
      ...baseChildPayload(g, tpl, m, ex), hostId: hid, name: `[Group:${g.name}] ${tpl.name}`, forwardType: isT ? "gost" : dFt, justforwardTcpMode: dJfMode, protocol: proto, tunnelId, tunnelExitPort, sourcePort: Number(tpl.sourcePort), targetIp: tpl.targetIp, targetPort: Number(tpl.targetPort),
      proxyProtocolReceive: isT ? tProxy && tcp && dbBool(t.proxyProtocolReceive) : dProxy && dbBool(dSrc.proxyProtocolReceive), proxyProtocolSend: isT ? tProxy && tcp && dbBool(t.proxyProtocolSend) : dProxy && dbBool(dSrc.proxyProtocolSend),
      proxyProtocolExitReceive: isT ? tProxy && tcp && dbBool(t.proxyProtocolExitReceive) : false, proxyProtocolExitSend: isT ? tProxy && tcp && dbBool(t.proxyProtocolExitSend) : false,
      proxyProtocolVersion: (isT ? tProxy && Number(t.proxyProtocolVersion) === 2 : dProxy && Number(dSrc.proxyProtocolVersion) === 2) ? 2 : 1,
      tcpFastOpen: isT && tJf && tcp && dbBool(t.tcpFastOpen), udpOverTcp: isT && tJf && udp && dbBool(t.udpOverTcp), failoverEnabled: childFo, failoverStrategy: tpl.failoverStrategy || "fallback", failoverTargets: childFo ? tpl.failoverTargets || null : null, failoverSeconds: Number(tpl.failoverSeconds || 60), recoverSeconds: Number(tpl.recoverSeconds || 120), autoFailback: dbBool(tpl.autoFailback, true), udpExpectReply: childFo && (isT ? tJf : dFt === "justforward") && udp && String(tpl.failoverStrategy || "fallback").trim().toLowerCase() === "fallback" && dbBool(tpl.udpExpectReply),
    };
    if (ex && mode === "failover" && !dbBool(g?.failoverRuntimeInheritanceEnabled)) for (const k of ["forwardType", "proxyProtocolReceive", "proxyProtocolSend", "proxyProtocolVersion"]) if (runtimeKeyEq(k, ex?.[k], g?.[k]) && !runtimeKeyEq(k, g?.[k], tpl?.[k])) payload[k] = ex[k];
    const { ruleId, preserved } = await upsertChildRule(ex, payload, hid, opts, res, true, mode === "port"); if (preserved) return ruleId;
    if (mode === "failover") await markForwardGroupRulesSyncPending([ruleId]);
    const rec = ex ? { ...ex, ...payload, id: ruleId } : { ...payload, id: ruleId };
    if (isT) { const rt = await getTunnelById(posInt(tunnelId)); exitRes?.release(); exitRes = null; if (rt) await reconcileForwardRuleTunnelExits(rec, rt); }
    await refreshRuleEndpoints(rec, ex ? "forward-group-child-updated" : "forward-group-child-created");
    return ruleId;
  } finally { exitRes?.release(); }
}
async function reserveChainListenerPort(tpl: any, m: any, hid: number, opts: Pick<SyncOpts, "createMissing"> = {}, res?: SyncRes) {
  const ex = await existingChildRule(Number(tpl.id), Number(m.id), hid); if (!dbBool(tpl?.isEnabled) || (!ex && opts.createMissing === false)) return null;
  const entry = await entryPortPolicyForMember(m, res); if (entry.hostId !== hid) throw new Error("Port forwarding chain member host changed during allocation");
  const ignore = [Number(tpl.id), posInt(ex?.id)].filter(Boolean), proto = normProto(tpl.protocol), pref = posInt(ex?.sourcePort), isUsed = (p: number) => isPortUsedOnHost(hid, p, ignore, proto, undefined, false);
  if (pref > 0 && isPortAllowedByPolicy(pref, entry.policy)) { const p = await reserveSpecificHostPort({ hostId: hid, port: pref, protocol: proto, isUsed }); if (p) return p; }
  const r = await reserveAvailableHostPort({ hostId: hid, protocol: proto, isUsed, findPort: (rp) => findAvailablePort(hid, null, null, proto, rp) });
  if (!r) throw new Error(`转发链成员主机 ${hid} 的端口区间内已无可用监听端口`); return r;
}
async function ensureChainRuleForTemplate(g: any, tpl: any, m: any, nextM: any | null, idx: number, total: number, opts: SyncOpts = {}, ov: { sourceMember?: any | null; sourceHost?: any | null; sourcePort?: number | null; targetIp?: string | null; targetPort?: number | null; namePrefix?: string; isEntryHop?: boolean } = {}, res?: SyncRes) {
  const srcM = ov.sourceMember || m; if (srcM.memberType !== "host") throw new Error("Port forwarding chain only supports host members");
  const srcHid = posInt(ov.sourceHost?.id || srcM.hostId), ex = await existingChildRule(Number(tpl.id), Number(m.id), srcHid);
  if (!ex && opts.createMissing === false) return null;
  if (!(dbBool(g?.isEnabled) && dbBool(tpl?.isEnabled) && dbBool(m?.isEnabled) && dbBool(srcM?.isEnabled))) { await disableExistingChild(ex, "forward-chain-child-disabled", !!opts.deferRefresh); return null; }
  if (m.memberType !== "host") throw new Error("Port forwarding chain only supports host members");
  const hid = srcHid || await memberEntryHostId(srcM, res); if (!hid) throw new Error("Port forwarding chain member has no valid entry agent");
  const srcPort = Number(ov.sourcePort || tpl.sourcePort);
  if (opts.validatePorts !== false) { await assertEntryPortAllowed(srcM, srcPort, res, g); if (await isPortUsedForChild(hid, srcPort, [Number(tpl.id), posInt(ex?.id)].filter(Boolean), tpl.protocol)) await throwPortUsedError(hid, srcPort, tpl.protocol); }
  let targetIp = String(tpl.targetIp || "").trim(), targetPort = Number(tpl.targetPort);
  if (ov.targetIp) { targetIp = String(ov.targetIp).trim(); targetPort = Number(ov.targetPort || tpl.sourcePort); }
  else if (nextM) { if (nextM.memberType !== "host") throw new Error("Port forwarding chain only supports host members"); targetIp = resolveChainConnectHost(nextM, await syncHostById(Number(nextM.hostId), res)); targetPort = Number(ov.targetPort || tpl.sourcePort); if (!targetIp) throw new Error("Next chain host has no usable connect address"); }
  const ft = normFt(g.forwardType || tpl.forwardType), proto = String(tpl.protocol || "both"), proxyOk = (proto === "tcp" || proto === "both") && (ft === "gost" || ft === "realm"), gSend = dbBool(g.proxyProtocolSend);
  const payload: any = { ...baseChildPayload(g, tpl, m, ex), hostId: hid, name: `[Chain:${g.name}] ${ov.namePrefix || `${idx + 1}/${total}`} ${tpl.name}`, forwardType: ft, protocol: proto, sourcePort: srcPort, targetIp, targetPort, proxyProtocolReceive: proxyOk && ((ov.isEntryHop ?? idx === 0) ? dbBool(g.proxyProtocolReceive) : gSend), proxyProtocolSend: proxyOk && gSend, proxyProtocolVersion: proxyOk && Number(g.proxyProtocolVersion) === 2 ? 2 : 1 };
  const { ruleId, preserved } = await upsertChildRule(ex, payload, hid, opts, res);
  if (!preserved && !opts.deferRefresh) await refreshRuleEndpoints(ex ? { ...ex, ...payload, id: ruleId } : { ...payload, id: ruleId }, ex ? "forward-chain-child-updated" : "forward-chain-child-created");
  return ruleId;
}
async function removeManagedRule(ruleId: number, opts: Pick<SyncOpts, "deferRefresh"> = {}) {
  const rule = await getForwardRuleById(ruleId); if (!rule || dbBool(rule.pendingDelete)) return;
  await markForwardRulePendingDelete(Number(rule.id));
  if (opts.deferRefresh) await afterDatabaseCommit(() => refreshRuleEndpoints(rule, "forward-group-child-deleted")); else await refreshRuleEndpoints(rule, "forward-group-child-deleted");
}
const clearLegacyMemberRules = async (db: any, members: any[], opts: Pick<SyncOpts, "deferRefresh"> = {}) => { for (const m of members) if (m.ruleId) { await removeManagedRule(Number(m.ruleId), opts); await patchMemberRow(db, m.id, { ruleId: null }); } };
async function syncForwardGroupRulesUnlocked(groupId: number, opts: SyncOpts = {}) {
  let g = await getForwardGroupById(groupId); if (!g) return;
  const db = await requireDb();
  if (groupModeOf(g) === "port" && posInt(g.entryGroupId)) {
    const entry = await getForwardGroupById(posInt(g.entryGroupId));
    if (!entry || groupModeOf(entry) !== "entry" || Number(entry.userId) !== Number(g.userId)) throw new Error("入口组不存在或无权使用该入口组");
    const desired = sortedMembers(entry).map((m: any) => ({ memberType: "host" as const, hostId: Number(m.hostId), priority: Number(m.priority), isEnabled: dbBool(m.isEnabled) })), sig = (l: any[]) => JSON.stringify(l.map((m) => [Number(m.hostId), Number(m.priority), dbBool(m.isEnabled)]));
    if (sig(sortedMembers(g)) !== sig(desired)) { await replaceForwardGroupMembers(groupId, desired, { skipSync: true, deferRefresh: true }); g = (await getForwardGroupById(groupId))!; }
    opts = { ...opts, preserveRuntime: true };
  }
  const ms = sortedMembers(g) as any[], mode = groupModeOf(g);
  if ((mode === "failover" || mode === "port") && opts.preserveRuntime) opts = { ...opts, preservePendingRuntime: true };
  const preserveRuntime = !!opts.preserveRuntime, activeChain = mode === "chain" ? ms.filter((m) => dbBool(m?.isEnabled)) : ms;
  if (mode === "port") { assertPortMembers(g.groupType, ms); await repairPortForwardRuleHostReferences(groupId); }
  const allTpls = await getForwardGroupTemplateRules(groupId) as any[], scoped = mode === "failover" && posInt(opts.templateRuleId) > 0, tpls = scoped ? allTpls.filter((r) => Number(r.id) === Number(opts.templateRuleId)) : allTpls;
  if (scoped && !tpls.length) return;
  if (isCollectionMode(mode)) { for (const c of (await getForwardGroupChildRules(groupId)) as any[]) await removeManagedRule(Number(c.id)); for (const t of tpls) await markForwardRulePendingDelete(Number(t.id)); await clearLegacyMemberRules(db, ms); return; }
  await syncTemplateHostReferences(g, tpls);
  const rtEnabled = await runtimeDepsEnabled(g), hasEnabledTpls = allTpls.some((t) => dbBool(t?.isEnabled)), activeEntries = mode === "chain" ? await chainEntryMembers(g) : [], topoEntries = mode === "chain" ? await chainEntryMembers(g, true) : [];
  const allMs = [...ms, ...topoEntries], ts = await getTunnelsByIds(allMs.filter((m) => m.memberType === "tunnel").map((m) => Number(m.tunnelId)));
  const res: SyncRes = { hosts: new Map((await getHostsByIds([...allMs.filter((m) => m.memberType === "host").map((m) => Number(m.hostId)), ...ts.flatMap((t) => [Number(t.entryHostId), Number(t.exitHostId)])])).map((h) => [Number(h.id), h])), tunnels: new Map(ts.map((t) => [Number(t.id), t])) };
  if (rtEnabled && hasEnabledTpls && mode === "chain" && activeEntries.length) { const chids = new Set(activeChain.map((m) => posInt(m.hostId))); for (const em of activeEntries) if (chids.has(await memberEntryHostId(em, res))) throw new Error("Entry group host cannot also be used inside the port forwarding chain"); }
  const liveMids = new Set((mode === "chain" ? activeChain : ms).map((m) => Number(m.id))), liveTids = new Set(tpls.map((r) => Number(r.id)));
  if (mode === "chain") {
    const liveKeys = new Set<string>(), first = activeChain[0] || null;
    for (const t of tpls) {
      if (first && topoEntries.length) for (const em of topoEntries) { const eh = await memberEntryHostId(em, res); if (eh) liveKeys.add(`${Number(t.id)}:${Number(first.id)}:${eh}`); }
      for (const m of activeChain) { const h = await memberEntryHostId(m, res); if (h) liveKeys.add(`${Number(t.id)}:${Number(m.id)}:${h}`); }
    }
    for (const c of (await getForwardGroupChildRules(groupId)) as any[]) if (!liveMids.has(Number(c.forwardGroupMemberId)) || !liveTids.has(Number(c.forwardGroupRuleId)) || !liveKeys.has(`${Number(c.forwardGroupRuleId)}:${Number(c.forwardGroupMemberId)}:${Number(c.hostId)}`)) await removeManagedRule(Number(c.id), opts);
  } else {
    const expH = new Map(await Promise.all(ms.map(async (m) => [Number(m.id), await memberEntryHostId(m, res)] as const))), expT = new Map(ms.map((m) => [Number(m.id), m.memberType === "tunnel" ? posInt(m.tunnelId) : 0]));
    const isLive = (c: any) => liveMids.has(Number(c.forwardGroupMemberId)) && liveTids.has(Number(c.forwardGroupRuleId)) && expH.get(Number(c.forwardGroupMemberId)) === Number(c.hostId) && expT.get(Number(c.forwardGroupMemberId)) === posInt(c.tunnelId);
    const children = (mode === "failover" && scoped ? await getForwardGroupChildRulesForTemplate(Number(opts.templateRuleId)) : await getForwardGroupChildRules(groupId)) as any[];
    for (const c of children) if (!isLive(c)) await removeManagedRule(Number(c.id), opts);
    res.childByMemberTemplate = new Map(children.filter((c) => !dbBool(c.pendingDelete) && isLive(c)).map((c) => [`${Number(c.forwardGroupRuleId)}:${Number(c.forwardGroupMemberId)}`, c]));
  }
  await clearLegacyMemberRules(db, ms, opts);
  if (!rtEnabled || !hasEnabledTpls) {
    if (mode === "port" && posInt(g.entryGroupId)) { for (const m of ms) if (m.syncDiagnostic) await db.update(forwardGroupMembers).set({ syncDiagnostic: null }).where(eq(forwardGroupMembers.id, Number(m.id))); if (String(g.lastMessage || "").startsWith("[PortEntrySync]")) await db.update(forwardGroups).set({ lastMessage: null }).where(eq(forwardGroups.id, groupId)); }
    const activeCh = ((await getForwardGroupChildRules(groupId)) as any[]).filter((r) => !dbBool(r?.pendingDelete) && (dbBool(r.isEnabled) || dbBool(r.isRunning))), cids = uniquePositiveIds(activeCh.map((r) => r.id)), now = nowDate();
    if (cids.length) { for (const ch of inChunks(cids, 400)) await db.update(forwardRules).set({ isEnabled: false, isRunning: false, updatedAt: now } as any).where(inArray(forwardRules.id, ch)); touchTopology(); if (!opts.deferRefresh) await refreshControlledRules(activeCh, "forward-group-runtime-disabled"); }
    for (const ch of inChunks(uniquePositiveIds(tpls.filter((t) => dbBool(t.isRunning)).map((t) => t.id)), 400)) await db.update(forwardRules).set({ isRunning: false, updatedAt: now } as any).where(inArray(forwardRules.id, ch));
    return;
  }
  const markStopped = async (rid: number | null) => { if (rid && !preserveRuntime) await db.update(forwardRules).set({ isRunning: false, updatedAt: nowDate() }).where(eq(forwardRules.id, rid)); };
  const peFails: string[] = [], peFailsByM = new Map<number, Array<{ ruleId: number; message: string }>>();
  for (const tpl of tpls) {
    if (mode === "chain") {
      assertChainCount(activeChain.length, activeEntries.length > 0, true);
      if (opts.createMissing === false && (await Promise.all(activeChain.map(async (m) => { const h = await memberEntryHostId(m, res); return h ? existingChildRule(Number(tpl.id), Number(m.id), h) : null; }))).some((l) => !l)) continue;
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
            const ehid = await memberEntryHostId(em, res); if (activeChain.some((m) => posInt(m.hostId) === ehid)) throw new Error("Entry group host cannot also be used inside the port forwarding chain");
            await markStopped(await ensureChainRuleForTemplate(g, tpl, first, null, ei, activeEntries.length, opts, { sourceMember: em, sourceHost: await syncHostById(ehid, res), sourcePort: Number(tpl.sourcePort), targetIp: tip, targetPort: ports[0], namePrefix: `entry ${ei + 1}/${activeEntries.length}`, isEntryHop: true }, res));
          }
        }
      } finally { await afterDatabaseTransactionSettled(() => releaseHostPortReservations(chainRes)); }
    } else {
      for (const m of ms) {
        try { await markStopped(await ensureMemberRuleForTemplate(g, tpl, m, opts, res)); }
        catch (err) {
          if (mode !== "port" || !posInt(g.entryGroupId) || !(err instanceof PortEntryConfigurationError)) throw err;
          peFails.push(`rule=${tpl.id} host=${m.hostId}: ${err.message}`); (peFailsByM.get(Number(m.id)) || (peFailsByM.set(Number(m.id), []), peFailsByM.get(Number(m.id))!)).push({ ruleId: Number(tpl.id), message: err.message });
        }
      }
    }
    await markStopped(Number(tpl.id));
  }
  if (mode === "port" && posInt(g.entryGroupId)) {
    for (const m of ms) { const diag = nextPortEntrySyncDiagnostic(m.syncDiagnostic, peFailsByM.get(Number(m.id)) || [], Date.now()); if (diag || m.syncDiagnostic) await db.update(forwardGroupMembers).set({ syncDiagnostic: diag ? JSON.stringify(diag) : null }).where(eq(forwardGroupMembers.id, Number(m.id))); }
    const msg = peFails.length ? `[PortEntrySync] ${peFails.slice(0, 10).join("; ").slice(0, 1800)}; retry=60s` : null;
    if (msg !== (g.lastMessage || null)) { await patchGroupRow(db, groupId, { lastMessage: msg }); await afterDatabaseCommit(() => appendPanelLog(msg ? "warn" : "info", msg ? `[PortEntrySync] group=${groupId} failures=${peFails.length} ${msg}` : `[PortEntrySync] group=${groupId} synchronized`)); }
    await afterDatabaseCommit(() => {
      if (peFails.length && Date.now() - (portEntryRetryLogs.get(groupId) || 0) >= 15 * 60_000) { setBoundedMapValue(portEntryRetryLogs, groupId, Date.now(), 10_000); appendPanelLog("warn", `[PortEntryRetry] group=${groupId} pendingHosts=${peFailsByM.size} failedRules=${peFails.length} retryNotBefore=${new Date(Date.now() + 60_000).toISOString()} healthyListenersPreserved=true`); }
      else if (!peFails.length) portEntryRetryLogs.delete(groupId);
    });
  }
  if (!preserveRuntime) for (const m of ms) if (m.memberType === "tunnel" && m.tunnelId && await getTunnelById(Number(m.tunnelId))) await updateTunnel(Number(m.tunnelId), { isRunning: false } as any);
}
async function syncGroupRulesLocked(groupId: number, opts: SyncOpts = {}) {
  const g = await getForwardGroupById(groupId); if (!g) return; const mode = groupModeOf(g);
  if (mode === "port") await withDatabaseTransaction(() => syncForwardGroupRulesUnlocked(groupId, { preserveRuntime: true, ...opts }));
  else if (mode !== "chain") await syncForwardGroupRulesUnlocked(groupId, opts);
  else await withDatabaseTransaction(async () => { await syncForwardGroupRulesUnlocked(groupId, { ...opts, deferRefresh: true }); await afterDatabaseCommit(() => refreshForwardChainRuntime(groupId, "forward-chain-synced")); });
}
export async function withForwardGroupSyncTransaction<T>(groupId: number, work: () => Promise<T>, opts: SyncOpts | ((result: T) => SyncOpts) = {}): Promise<T> {
  if (isDatabaseTransactionActive()) throw new Error("Forward group sync transaction must start before a database transaction");
  return withKeyedTaskLock(`forward-group-sync:${groupId}`, () => withDatabaseTransaction(async () => { const r = await work(); await syncGroupRulesLocked(groupId, typeof opts === "function" ? opts(r) : opts); return r; }));
}
export async function syncForwardGroupRules(groupId: number, opts: SyncOpts = {}) {
  if (isDatabaseTransactionActive()) throw new Error("Forward group sync lock must be acquired before starting a database transaction");
  return withKeyedTaskLock(`forward-group-sync:${groupId}`, () => syncGroupRulesLocked(groupId, opts));
}
export async function syncForwardGroupTemplateRule(templateRuleId: number) { const tpl = await getForwardRuleById(templateRuleId); if (tpl && (tpl as any).forwardGroupId) await syncForwardGroupRules(Number((tpl as any).forwardGroupId), { preserveRuntime: true, templateRuleId }); }
const insertMemberRow = (groupId: number, m: ForwardGroupMemberInput, i: number) => insertAndGetId("forward_group_members", { groupId, memberType: m.memberType, hostId: m.memberType === "host" ? m.hostId : null, tunnelId: m.memberType === "tunnel" ? m.tunnelId : null, connectHost: m.connectHost ?? null, priority: m.priority ?? i, isEnabled: dbBool(m.isEnabled, true), createdAt: nowDate(), updatedAt: nowDate() });
async function prepareGroupMembers(group: any, mode: ForwardGroupMode, members: ForwardGroupMemberInput[]) {
  if (!members.length) throw new Error("转发组至少需要一个成员");
  const ext = (mode === "chain" || mode === "port") && posInt(group?.entryGroupId) > 0;
  validateModeMembers(mode, String(group?.groupType || "host"), members, ext);
  for (const m of members) await targetHostIdForMember(m);
  const norm = await Promise.all(members.map((m, i) => normalizeMemberInput(mode, m, i, ext)));
  await validateRecordMembers({ ...group, groupMode: mode }, norm as any);
  return norm;
}
export async function createForwardGroup(data: InsertForwardGroup, members: ForwardGroupMemberInput[]) {
  const mode = groupModeOf(data);
  if (mode === "entry" && !String((data as any).domain || "").trim()) throw new Error("入口组需要指定入口域名");
  const norm = await prepareGroupMembers(data, mode, members), uid = posInt((data as any).userId);
  const sortOrder = (data as any).sortOrder === undefined ? Math.max(0, Math.floor(Number((await queryRaw<{ nextSortOrder: number }>(`SELECT COALESCE(MAX(${q("sortOrder")}), -1) + 1 AS ${q("nextSortOrder")} FROM ${q("forward_groups")} WHERE ${q("groupMode")} = ?${uid > 0 ? ` AND ${q("userId")} = ?` : ""}`, [mode, ...(uid > 0 ? [uid] : [])]).catch(() => []))[0]?.nextSortOrder || 0)) || 0) : Math.max(0, Math.floor(Number((data as any).sortOrder) || 0));
  return withDatabaseTransaction(async () => {
    const id = await insertAndGetId("forward_groups", { ...data, failoverRuntimeInheritanceEnabled: (data as any).failoverRuntimeInheritanceEnabled ?? true, groupMode: mode, sortOrder, forwardType: (data as any).forwardType || "iptables", sourcePort: Number((data as any).sourcePort || 1), protocol: (data as any).protocol || "both", targetIp: (data as any).targetIp || "0.0.0.0", targetPort: Number((data as any).targetPort || 1), createdAt: nowDate(), updatedAt: nowDate() } as any);
    for (const [i, m] of norm.entries()) await insertMemberRow(id, m, i);
    await insertEvent(id, null, "created", mode === "chain" ? "Port forwarding chain created; rules will generate hop routes when this chain is selected." : mode === "entry" ? "入口组已创建；开启自动解析后会把入口主机同步到同一个入口域名。" : mode === "exit" ? "出口组已创建；可在隧道中作为出口组选择。" : "Forward group created; use it from forwarding rules to generate member routes.");
    touchTopology(); return id;
  });
}
export async function reorderForwardGroups(groupMode: ForwardGroupMode, ids: number[], startIndex = 0) {
  const db = await requireDb(), mode = groupModeOf({ groupMode }), ordered = parseOrderedIds(ids);
  const rows = await chunkedQuery(ordered, (c) => db.select({ id: forwardGroups.id, groupMode: forwardGroups.groupMode }).from(forwardGroups).where(inArray(forwardGroups.id, c)));
  if (rows.length !== ordered.length) throw new Error("排序中包含不存在的转发项目");
  if ((rows as any[]).some((r) => groupModeOf(r) !== mode)) throw new Error("排序项目类型不一致");
  await writeSortOrder("forward_groups", ordered, startIndex, { touch: true });
}
export async function updateForwardGroup(id: number, data: Partial<InsertForwardGroup>, opts: { skipSync?: boolean } = {}) {
  await patchGroupRow(await requireDb(), id, data as Record<string, unknown>); touchTopology();
  if (!opts.skipSync) { await syncForwardGroupRules(id); if (isCollectionMode(groupModeOf(await getForwardGroupById(id)))) await refreshForwardGroupReferences(id); }
}
export async function replaceForwardGroupMembers(groupId: number, members: ForwardGroupMemberInput[], opts: { skipSync?: boolean; deferRefresh?: boolean } = {}) {
  const g = await getForwardGroupById(groupId), mode = groupModeOf(g), norm = await prepareGroupMembers(g, mode, members);
  const mKey = (m: any) => `${m.memberType}:${m.memberType === "host" ? Number(m.hostId) : Number(m.tunnelId)}`;
  const previousHostIds = await withDatabaseTransaction(async () => {
    const db = await requireDb(), existing = await db.select().from(forwardGroupMembers).where(eq(forwardGroupMembers.groupId, groupId)) as any[], prevHids = uniquePositiveIds(existing.filter((m) => m.memberType === "host").map((m) => m.hostId)), keepKeys = new Set(norm.map(mKey));
    for (const old of existing) if (!keepKeys.has(mKey(old))) { for (const r of (await getForwardGroupChildRulesForMember(Number(old.id))) as any[]) await removeManagedRule(Number(r.id), opts); if (old.ruleId) await removeManagedRule(Number(old.ruleId), opts); await db.delete(forwardGroupMembers).where(eq(forwardGroupMembers.id, old.id)); }
    const curByKey = new Map(((await db.select().from(forwardGroupMembers).where(eq(forwardGroupMembers.groupId, groupId))) as any[]).map((r) => [mKey(r), r]));
    for (const [i, m] of norm.entries()) { const found = curByKey.get(mKey(m)); if (found) await patchMemberRow(db, found.id, { priority: m.priority ?? i, isEnabled: dbBool(m.isEnabled, true), connectHost: m.connectHost ?? null }); else await insertMemberRow(groupId, m, i); }
    const activeId = posInt((g as any)?.activeMemberId);
    if (activeId > 0 && !((await db.select({ id: forwardGroupMembers.id, isEnabled: forwardGroupMembers.isEnabled }).from(forwardGroupMembers).where(eq(forwardGroupMembers.groupId, groupId))) as any[]).some((m) => Number(m.id) === activeId && dbBool(m.isEnabled))) await db.update(forwardGroups).set({ activeMemberId: null, updatedAt: nowDate() }).where(and(eq(forwardGroups.id, groupId), eq(forwardGroups.activeMemberId, activeId)));
    touchTopology(); return prevHids;
  });
  if (opts.skipSync) return;
  if (isCollectionMode(mode)) { await runForwardGroupFailover(groupId, { forceSync: true, manual: true }); await refreshForwardGroupReferences(groupId, { reason: `${mode}-group-members-updated`, previousHostIds }); }
  else await syncForwardGroupRules(groupId, { preserveRuntime: true });
}
export async function deleteForwardGroup(id: number) {
  await withDatabaseTransaction(async () => {
    const db = await requireDb();
    if ((await db.select({ id: forwardGroups.id }).from(forwardGroups).where(eq(forwardGroups.entryGroupId, id))).length) throw new Error("入口组仍被端口转发或转发链引用，请先修改或删除关联转发组");
    if ((await db.select({ id: tunnels.id }).from(tunnels).where(or(eq(tunnels.entryGroupId, id), eq(tunnels.exitGroupId, id)))).length) throw new Error("转发组仍被隧道引用，请先修改或删除关联隧道");
    for (const r of (await getForwardGroupChildRules(id)) as any[]) await removeManagedRule(Number(r.id));
    for (const t of (await getForwardGroupTemplateRules(id)) as any[]) await markForwardRulePendingDelete(posInt(t?.id));
    for (const m of (await db.select().from(forwardGroupMembers).where(eq(forwardGroupMembers.groupId, id))) as any[]) if (m.ruleId) await removeManagedRule(Number(m.ruleId));
    for (const [tbl, col] of [[forwardGroupEvents, forwardGroupEvents.groupId], [forwardGroupMembers, forwardGroupMembers.groupId], [userForwardGroupPermissions, userForwardGroupPermissions.forwardGroupId], [forwardGroupLatencyStats, forwardGroupLatencyStats.groupId]] as const) await db.delete(tbl as any).where(eq(col as any, id));
    await executeRaw(`DELETE FROM ${q("resource_traffic_baselines")} WHERE ${q("groupId")} = ?`, [id]);
    await db.delete(forwardGroups).where(eq(forwardGroups.id, id)); touchTopology();
    await afterDatabaseCommit(() => { _healthRechecks?.replace(id, null); portEntryRetryLogs.delete(id); clearLinkAccessScopeCache(); displayQueries.invalidate(); dashboardSummaries.clear(); });
  });
}
export async function reorderForwardGroupMembers(groupId: number, memberIds: number[]): Promise<boolean> {
  return withDatabaseTransaction(async () => {
    const db = await requireDb(), existing = await db.select({ id: forwardGroupMembers.id, priority: forwardGroupMembers.priority }).from(forwardGroupMembers).where(eq(forwardGroupMembers.groupId, groupId)).orderBy(asc(forwardGroupMembers.priority), asc(forwardGroupMembers.id)) as Array<{ id: number; priority: number }>;
    if (existing.length === memberIds.length && existing.every((m, idx) => Number(m.id) === Number(memberIds[idx]) && Number(m.priority) === idx)) return false;
    for (const [i, mid] of memberIds.entries()) await db.update(forwardGroupMembers).set({ priority: i, updatedAt: nowDate() }).where(and(eq(forwardGroupMembers.groupId, groupId), eq(forwardGroupMembers.id, mid)));
    await insertEvent(groupId, null, "reorder", "Member priority updated."); touchTopology(); return true;
  });
}
export async function syncForwardChainsForHost(hostId: number, prevHost?: any) {
  const db = await requireDb(), curHost = await getHostById(hostId), rows = await db.select({ groupId: forwardGroupMembers.groupId }).from(forwardGroupMembers).where(and(eq(forwardGroupMembers.memberType, "host"), eq(forwardGroupMembers.hostId, hostId)));
  for (const gid of uniquePositiveIds((rows as any[]).map((r) => r.groupId))) {
    const g = await getForwardGroupById(gid), mode = groupModeOf(g);
    if (mode === "entry") await runForwardGroupFailover(gid);
    if (mode !== "chain") continue;
    const hasExt = (await chainEntryMembers(g)).length > 0, curPriv = privAddr(curHost), curV6 = ipv6Addr(curHost), prevPub = entryAddr(prevHost), prevPriv = privAddr(prevHost), prevV6 = ipv6Addr(prevHost);
    let touched = false;
    for (const [i, m] of (sortedMembers(g) as any[]).entries()) {
      if (posInt(m.hostId) !== Number(hostId)) continue;
      const stored = String(m.connectHost || "").trim(), next = (i === 0 && !hasExt) ? null : prevPriv && stored === prevPriv ? (curPriv || null) : prevV6 && stored === prevV6 ? (curV6 || null) : prevPub && stored === prevPub ? null : undefined;
      if (next !== undefined && (stored || null) !== next) { await patchMemberRow(db, m.id, { connectHost: next }); touched = true; }
    }
    if (touched) touchTopology();
    await syncForwardGroupRules(gid, { validatePorts: false, createMissing: false });
  }
}
export async function runForwardGroupsForHostAddressChange(hostId: number, reason = "host-address-changed") {
  const id = posInt(hostId), db = id ? await getDb() : null; if (!db) return 0;
  const [directRows, tunnelRows] = await Promise.all([
    db.select({ groupId: forwardGroupMembers.groupId }).from(forwardGroupMembers).where(and(eq(forwardGroupMembers.memberType, "host"), eq(forwardGroupMembers.hostId, id), eq(forwardGroupMembers.isEnabled, true))),
    db.select({ groupId: forwardGroupMembers.groupId }).from(forwardGroupMembers).innerJoin(tunnels, eq(forwardGroupMembers.tunnelId, tunnels.id)).where(and(eq(forwardGroupMembers.memberType, "tunnel"), eq(tunnels.entryHostId, id), eq(forwardGroupMembers.isEnabled, true))),
  ]);
  const gids = uniquePositiveIds([...(directRows as any[]), ...(tunnelRows as any[])].map((r) => r.groupId)); if (!gids.length) return 0;
  const activeGids = ((await chunkedQuery(gids, (c) => db.select({ id: forwardGroups.id, groupMode: forwardGroups.groupMode, isEnabled: forwardGroups.isEnabled }).from(forwardGroups).where(inArray(forwardGroups.id, c)))) as any[]).filter((g) => dbBool(g?.isEnabled) && supportsChinaHealth(groupModeOf(g))).map((g) => posInt(g.id));
  if (!activeGids.length) return 0;
  appendPanelLog("info", `[HostAddress] host=${id} refreshing ${activeGids.length} DDNS group(s) reason=${reason}`);
  await runForwardGroupFailoverByIds(activeGids, { forceSync: true, suppressSwitchNotify: true }); return activeGids.length;
}
type RuntimeStatus = "disabled" | "idle" | "pending" | "degraded" | "running";
function summarizeForwardGroupRuntime(input: { group: any; members?: any[]; entryMembers?: any[]; templateRules?: any[]; childRules?: any[] }) {
  const group = input.group || {}, templates = (input.templateRules || []).filter((r) => !dbBool(r?.pendingDelete)), children = (input.childRules || []).filter((r) => !dbBool(r?.pendingDelete));
  const groupDisabled = !dbBool(group?.isEnabled), mode = groupModeOf(group), activeMem = (input.members || []).filter((m) => dbBool(m?.isEnabled) && posInt(m?.id) > 0), expected = new Set<string>();
  if (!isCollectionMode(mode)) {
    if (mode !== "chain") for (const m of activeMem) expected.add(`m:${posInt(m.id)}`);
    else { for (const m of activeMem) expected.add(`m:${posInt(m.id)}:h:${posInt(m.hostId)}`); const fid = posInt(activeMem[0]?.id); if (posInt(group?.entryGroupId) && fid) for (const em of input.entryMembers || []) if (dbBool(em?.isEnabled) && posInt(em?.hostId)) expected.add(`m:${fid}:h:${posInt(em.hostId)}`); }
  }
  const childId = (c: any) => { const mid = posInt(c?.forwardGroupMemberId); return !mid ? "" : mode === "chain" ? `m:${mid}:h:${posInt(c?.hostId)}` : `m:${mid}`; };
  const ruleStatuses = templates.map((t) => {
    const tid = posInt(t?.id), dis = groupDisabled || !dbBool(t?.isEnabled), exp = dis ? 0 : expected.size, matching = children.filter((r) => posInt(r?.forwardGroupRuleId) === tid);
    const configured = new Set(matching.map(childId).filter((id) => expected.has(id))), running = new Set(matching.filter((r) => dbBool(r?.isEnabled) && dbBool(r?.isRunning)).map(childId).filter((id) => expected.has(id)));
    return { templateRuleId: tid, status: (dis ? "disabled" : exp <= 0 ? "pending" : running.size >= exp ? "running" : running.size > 0 ? "degraded" : "pending") as RuntimeStatus, expectedRuleCount: exp, configuredRuleCount: configured.size, runningRuleCount: running.size, failedRuleCount: Math.max(0, exp - running.size) };
  });
  return { ...aggregateRuntimeStatuses(groupDisabled, ruleStatuses, children.length), ruleStatuses };
}
function summarizePortEntryRuntime(input: { group: any; members: any[]; templates: any[]; children: any[]; dependencyEnabled?: boolean }): PortEntryRuntimeSummary {
  const disabled = !hostPolicyBool(input.group?.isEnabled) || input.dependencyEnabled === false, templates = input.templates.filter((r) => hostPolicyBool(r.isEnabled) && !hostPolicyBool(r.pendingDelete)), templateIds = new Set(templates.map((r) => Number(r.id))), childrenByMember = new Map<string, any[]>();
  for (const c of input.children) if (!hostPolicyBool(c.pendingDelete) && templateIds.has(Number(c.forwardGroupRuleId))) { const k = `${Number(c.forwardGroupMemberId)}:${Number(c.hostId)}`; (childrenByMember.get(k) || (childrenByMember.set(k, []), childrenByMember.get(k)!)).push(c); }
  const nodes = input.members.filter((m) => m.memberType === "host" && Number(m.hostId) > 0).map((m) => {
    const hostId = Number(m.hostId), nodeDisabled = disabled || !hostPolicyBool(m.isEnabled), expectedRuleCount = nodeDisabled ? 0 : templateIds.size, children = childrenByMember.get(`${Number(m.id)}:${hostId}`) || [];
    const running = new Set(children.filter((c) => hostPolicyBool(c.isEnabled) && hostPolicyBool(c.isRunning)).map((c) => Number(c.forwardGroupRuleId))), runningRuleCount = nodeDisabled ? 0 : running.size, configuredRuleCount = new Set(children.map((c) => Number(c.forwardGroupRuleId))).size;
    const syncDiagnostic = nodeDisabled ? null : parsePortEntrySyncDiagnostic(m.syncDiagnostic), online = hostPolicyBool(m.host?.isOnline);
    const runtimeErrors = children.filter((c) => !hostPolicyBool(c.isRunning) && hostPolicyBool(c.isEnabled)).map((c) => ({ ruleId: Number(c.forwardGroupRuleId), runtimeRuleId: Number(c.id), ...parseRuleRuntimeDiagnostic(c.runtimeDiagnostic) })).filter((e) => !!e.message).sort((a, b) => Number(b.reportedAt || 0) - Number(a.reportedAt || 0)).slice(0, 3);
    const unconfirmedRules = nodeDisabled ? [] : templates.filter((t) => !running.has(Number(t.id))).slice(0, 3).map((t) => { const c = children.find((x) => Number(x.forwardGroupRuleId) === Number(t.id)); return { ruleId: Number(t.id), name: String(t.name || ""), sourcePort: Number(t.sourcePort || 0), state: !c ? "not-synced" as const : !hostPolicyBool(c.isEnabled) ? "disabled" as const : "unconfirmed" as const }; });
    const status: PortEntryNodeRuntime["status"] = nodeDisabled ? "disabled" : expectedRuleCount === 0 ? "idle" : !online ? "offline" : runningRuleCount === expectedRuleCount && !syncDiagnostic ? "running" : runningRuleCount > 0 ? "degraded" : "pending";
    return { memberId: Number(m.id), hostId, hostName: String(m.host?.name || ""), status, online, expectedRuleCount, runningRuleCount, configuredRuleCount, syncDiagnostic, runtimeErrors, unconfirmedRules };
  });
  return { expectedHostCount: nodes.filter((n) => n.status !== "disabled").length, runningHostCount: nodes.filter((n) => n.status === "running").length, nodes };
}
async function syncMemberHealthRow(db: any, member: any, nextStatus: string, failureSince: Date | null, healthySince: Date | null, now: Date, extra: Record<string, unknown> = {}, force = false) {
  if (db && (force || String(member.healthStatus || "unknown") !== nextStatus || !sameTime(member.failureSince, failureSince) || !sameTime(member.healthySince, healthySince)))
    await db.update(forwardGroupMembers).set({ healthStatus: nextStatus, failureSince, healthySince, ...extra, updatedAt: now } as any).where(eq(forwardGroupMembers.id, member.id));
}
async function evaluateMemberHealth(member: any, group: any, snap: { children: any[]; enabledTemplateIds: Set<number>; probes: Map<number, any> }) {
  const db = await getDb(), now = nowDate(), nowMs = now.getTime(), live = await resolveMemberAgentLiveness(member, nowMs);
  const childRules = snap.children.filter((r) => Number(r.forwardGroupMemberId) === Number(member.id) && !dbBool(r.pendingDelete));
  let healthy = false, chinaPending = false, latencyMs: number | null = null, message = "", obsFail: Date | null = null, agentPending = false, agentFailFinal = false, allAgentFinal = false, nextExpiry: number | null = null, ruleFail = false;
  const trackExp = (ts: number) => { nextExpiry = nextExpiry === null ? ts : Math.min(nextExpiry, ts); };
  if (live.trafficExcluded) { message = "主机流量达到故障转移阈值，已暂停组调度"; agentFailFinal = true; obsFail = now; }
  else if (!dbBool(member?.isEnabled)) message = "Member disabled";
  else if (!childRules.length) message = "No forwarding rule is using this group yet";
  else {
    const active = childRules.filter((r) => snap.enabledTemplateIds.has(posInt(r.forwardGroupRuleId)));
    if (!active.length) message = "No enabled forwarding rule is using this group member";
    else if (!live.available) { obsFail = live.failureSince || now; message = "Member Agent offline"; }
    else {
      healthy = true; allAgentFinal = true; const lats: number[] = [];
      for (const rule of active) {
        if (!dbBool(rule.isEnabled) || dbBool(rule.pendingDelete)) { healthy = false; ruleFail = true; message = "Member rule disabled"; break; }
        const rid = Number(rule.id), latest = snap.probes.get(rid), syncSince = pendingRuleSync.get(rid);
        if (syncSince !== undefined) {
          const isNew = tsMs(latest?.recordedAt) >= syncSince;
          if ((!dbBool(rule.isRunning) || !isNew) && !(!!rule.runtimeDiagnostic || (isNew && String(latest?.healthStatus) === "unhealthy"))) {
            healthy = false; allAgentFinal = false; const exp = syncSince + HEALTH_FRESH_MS;
            if (nowMs < exp) { agentPending = true; trackExp(exp); message = "Waiting for Agent rule sync and health result"; continue; }
            ruleFail = true; obsFail = new Date(exp); message = "Agent rule sync confirmation expired"; break;
          }
          pendingRuleSync.delete(rid);
        }
        if (!dbBool(rule.isRunning)) { healthy = false; ruleFail = true; message = "Member rule not running yet"; break; }
        if (!sampleIsCurrent(live, latest?.recordedAt)) { healthy = false; allAgentFinal = false; agentPending = true; message = "Waiting for Agent health result after reconnect"; continue; }
        const stat = freshRuleProbe(latest, now);
        if (!stat) {
          healthy = false; allAgentFinal = false; const recAt = optDate(latest?.recordedAt);
          if (recAt) { agentFailFinal = true; ruleFail = true; obsFail = new Date(recAt.getTime() + HEALTH_FRESH_MS); message = "Agent health result expired"; break; }
          const exp = (optDate(member.lastCheckedAt) || optDate(group.updatedAt) || optDate(group.createdAt) || now).getTime() + HEALTH_FRESH_MS;
          if (nowMs >= exp) { agentFailFinal = true; ruleFail = true; obsFail = new Date(exp); message = "Agent health result missing for 5 minutes"; break; }
          agentPending = true; trackExp(exp); message = "Waiting for Agent health result"; continue;
        }
        const recAt = optDate(stat.recordedAt); if (recAt) trackExp(recAt.getTime() + HEALTH_FRESH_MS); const st = String(stat.healthStatus || "").trim().toLowerCase();
        if (st === "unknown") { healthy = false; allAgentFinal = false; agentPending = true; message = "Waiting for Agent health decision"; continue; }
        if (st === "unhealthy") { healthy = false; agentFailFinal = true; ruleFail = true; message = "Agent health check failed"; break; }
        if (st !== "healthy") { allAgentFinal = false; if (dbBool(stat.isTimeout)) { healthy = false; ruleFail = true; message = "Latency probe timeout"; break; } }
        if (stat.latencyMs != null) lats.push(Number(stat.latencyMs));
      }
      if (healthy && dbBool(group.chinaHealthCheckEnabled)) {
        const cs = sampleIsCurrent(live, member.chinaHealthCheckedAt) ? chinaHealthStateAt(member, nowMs) : "pending";
        if (cs === "unhealthy") { healthy = false; message = "国内健康度检测超时"; }
        else if (cs === "stale") { healthy = false; message = "国内健康度检测数据已过期"; const ca = optDate(member.chinaHealthCheckedAt); if (ca) obsFail = new Date(ca.getTime() + HEALTH_FRESH_MS); }
        else if (cs !== "healthy") { healthy = false; chinaPending = true; message = "等待国内健康度检测数据"; }
        else if (typeof member.chinaHealthLatencyMs === "number") lats.push(Number(member.chinaHealthLatencyMs));
      }
      if (healthy) { latencyMs = lats.length ? Math.round(lats.reduce((s, v) => s + v, 0) / lats.length) : null; message = lats.length ? "Latency probe normal" : "Rule is running, waiting for latency probe data"; }
    }
  }
  const healthPending = !ruleFail && (agentPending || chinaPending);
  let failureSince = healthy || healthPending ? null : (optDate(member.failureSince) || obsFail || now);
  if (failureSince && obsFail && obsFail.getTime() < failureSince.getTime()) failureSince = obsFail;
  const healthySince = healthy ? (optDate(member.healthySince) || now) : null, nextStatus = healthy ? "healthy" : healthPending ? "unknown" : "unhealthy", lastChecked = optDate(member.lastCheckedAt);
  await syncMemberHealthRow(db, member, nextStatus, failureSince, healthySince, now, { lastLatencyMs: latencyMs, ...(live.available ? { lastCheckedAt: now } : {}) }, live.available && (!lastChecked || nowMs - lastChecked.getTime() >= 300_000));
  return { ...member, healthy, healthPending, chinaHealthPending: chinaPending, latencyMs, message, failureSince, healthySince, failedLongEnough: agentFailFinal || (!!failureSince && Date.now() - failureSince.getTime() >= failoverDelayMs(group)), recoveredLongEnough: (healthy && allAgentFinal) || (!!healthySince && Date.now() - healthySince.getTime() >= recoverDelayMs(group)), nextProbeExpiryAt: nextExpiry };
}
async function ddnsFallbackValue(group: any, rt: ForwardGroupRecordType) {
  const prev = new Set(splitForwardGroupDdnsValues(String(group?.lastDdnsValue || ""))), cands: Array<{ value: string; available: boolean }> = [];
  for (const m of sortedMembers(group, true) as any[]) { const value = await memberDdnsValue(m, rt).catch(() => ""); if (!value) continue; const live = await resolveMemberAgentLiveness(m); if (live.trafficExcluded) continue; if (splitForwardGroupDdnsValues(value).some((a) => prev.has(a))) return value; cands.push({ value, available: live.available }); }
  return cands.find((c) => c.available)?.value || cands[0]?.value || "";
}
async function preserveDdns(group: any, reason: string) {
  const db = await getDb(), rt = normalizeForwardGroupRecordType(group.recordType), enabled = sortedMembers(group, true), blocked = await Promise.all(enabled.map(async (m: any) => (await resolveMemberAgentLiveness(m)).trafficExcluded));
  if ((await getTrafficExcludedHostIds()).size > 0 && blocked.some(Boolean)) {
    const allowed = new Set<string>(); for (const [i, m] of enabled.entries()) if (!blocked[i]) for (const v of splitForwardGroupDdnsValues(await memberDdnsValue(m, rt))) allowed.add(v);
    const kept = String(group.lastDdnsValue || "").split(",").map((v) => v.trim()).filter((v) => v && allowed.has(v));
    await updateRuntimeIfChanged(db, group, { activeMemberId: null, lastDdnsValue: kept.join(",") || null, lastStatus: "down", lastMessage: kept.length ? `${reason}；保留未超量入口，等待恢复` : "没有可用成员，超量主机已暂停参与；等待流量重置或关闭流量故障转移" });
    return;
  }
  const retained = await ddnsFallbackValue(group, rt);
  await updateRuntimeIfChanged(db, group, { lastDdnsValue: retained || null, lastStatus: "down", lastMessage: retained ? `${reason}；保留最后一条解析 ${retained}，系统 DDNS 未启用` : `${reason}；无法确定保底地址，未修改解析` });
}
async function syncEntryGroupState(group: any) {
  const db = await getDb(); if (!db) return;
  const members = sortedMembers(group, true) as any[], rt = normalizeForwardGroupRecordType(group.recordType), prevVal = String(group.lastDdnsValue || "").trim(), prevSet = new Set(prevVal.split(",").map((v) => v.trim()).filter(Boolean));
  const values: string[] = [], excluded: string[] = [], windows: any[] = [], liveMap = new Map<number, MemberAgentLiveness>(), pendingExps: number[] = [];
  const chinaOn = dbBool(group.chinaHealthCheckEnabled), nowMs = Date.now(), now = new Date(nowMs), failMs = failoverDelayMs(group), recMs = recoverDelayMs(group);
  let activeMemberId: number | null = null, pendingAgent = false, trafficExclCount = 0;
  const includeMem = (m: any, val: string) => { for (const a of splitForwardGroupDdnsValues(val)) if (!values.includes(a)) values.push(a); if (!activeMemberId) activeMemberId = posInt(m.id) || null; };
  for (const m of members) {
    if (m.memberType !== "host") continue;
    const val = await memberDdnsValue(m, rt).catch(() => ""); if (!val) continue;
    const prevInc = splitForwardGroupDdnsValues(val).some((a) => prevSet.has(a)), live = await resolveMemberAgentLiveness(m, nowMs); liveMap.set(Number(m.id), live);
    if (live.trafficExcluded) { trafficExclCount++; if (!excluded.includes(val)) excluded.push(val); continue; }
    const checkedAt = chinaOn ? m.chinaHealthCheckedAt : m.lastCheckedAt;
    let obsFail: Date | null = live.available ? null : (live.failureSince || now), st = !live.available ? "offline" : !sampleIsCurrent(live, checkedAt) ? "pending" : chinaOn ? chinaHealthStateAt(m, nowMs) : agentHealthStateAt(m, nowMs);
    if (st === "pending" && (!optDate(checkedAt) || !sampleIsCurrent(live, checkedAt))) { const exp = (live.lastOfflineAt ? new Date(live.lastOfflineAt) : optDate(m.updatedAt) || optDate(m.createdAt) || optDate(group.updatedAt) || optDate(group.createdAt) || now).getTime() + HEALTH_FRESH_MS; if (nowMs >= exp) { st = "stale"; obsFail = new Date(exp); } else pendingExps.push(exp); }
    if (st === "pending") { pendingAgent = true; if (prevInc) includeMem(m, val); if (rt === "CNAME" && prevInc) break; continue; }
    const healthy = st === "healthy";
    if (!healthy && !obsFail) { const oa = optDate(checkedAt); if (oa) obsFail = new Date(Math.min(nowMs, oa.getTime() + (st === "stale" ? HEALTH_FRESH_MS : 0))); }
    const pFail = optDate(m.failureSince), pHeal = optDate(m.healthySince), wasBad = String(m.healthStatus || "unknown") === "unhealthy" || !!pFail;
    const failureSince = healthy ? null : (pFail && (!obsFail || pFail.getTime() <= obsFail.getTime()) ? pFail : obsFail || now), healthySince = healthy ? (pHeal || now) : null;
    const failedLongEnough = !healthy && nowMs - failureSince!.getTime() >= failMs, recoveredLongEnough = healthy && nowMs - healthySince!.getTime() >= recMs;
    const inc = healthy ? (prevInc || !wasBad || recoveredLongEnough) : (prevInc && !failedLongEnough);
    await syncMemberHealthRow(db, m, healthy ? "healthy" : "unhealthy", failureSince, healthySince, now);
    if (inc) includeMem(m, val); else if (!excluded.includes(val)) excluded.push(val);
    windows.push({ healthy, failureSince, healthySince, failedLongEnough, recoveredLongEnough });
    if (rt === "CNAME" && inc) break;
  }
  const elig = members.filter((m: any) => { const l = liveMap.get(Number(m.id)); return !!l?.available && sampleIsCurrent(l, chinaOn ? m.chinaHealthCheckedAt : m.lastCheckedAt); });
  const expAt = chinaOn ? nextChinaExpiryAt(true, elig, nowMs) : earliestFuture(nowMs, ...elig.filter((m: any) => agentHealthStateAt(m, nowMs) === "healthy").map((m: any) => tsMs(m.lastCheckedAt) + HEALTH_FRESH_MS));
  getHealthRechecks().replace(Number(group.id), earliestFuture(nowMs, nextWindowRecheckAt(windows, failMs, recMs, nowMs), expAt, ...pendingExps));
  const joined = values.join(","), exclSfx = excluded.length ? `；已临时剔除 ${excluded.length} 个不健康入口` : "";
  if (trafficExclCount === 0 && pendingAgent && (!values.length || joined === prevVal)) { await updateRuntimeIfChanged(db, group, { lastStatus: "unknown", lastMessage: "等待 Agent 健康度检测结果；暂不变更现有 DDNS 解析" }); return; }
  if (!String(group.domain || "").trim()) { await updateRuntimeIfChanged(db, group, { lastStatus: "error", lastMessage: "入口组需要指定入口域名。" }); return; }
  if (!values.length) { const reason = excluded.length ? `入口组没有健康的${recordTypeLabel(rt)}` : `入口组没有可用${recordTypeLabel(rt)}`; if (group.ddnsAutoResolveEnabled === false) await updateRuntimeIfChanged(db, group, { activeMemberId: null, lastStatus: "down", lastMessage: `${reason}；自动解析已关闭，请手动清理解析` }); else await preserveDdns(group, reason); return; }
  const off = group.ddnsAutoResolveEnabled === false;
  if (await updateRuntimeIfChanged(db, group, { activeMemberId, lastDdnsValue: joined, lastStatus: "healthy", lastMessage: off ? `自动解析已关闭；请手动将 ${String(group.domain || "-")} 解析到 ${values.join(", ")}${exclSfx}` : `系统 DDNS 未启用；建议入口 ${values.join(", ")}${exclSfx}` })) await insertEvent(group.id, null, "ddns-skip", `${off ? "入口组自动解析已关闭" : "入口组 DDNS 未启用"}；domain=${String(group.domain || "-")} values=${joined}${exclSfx}`);
}
async function runFailoverForGroup(group: any, options: FailoverOpts = {}) {
  if (!dbBool(group?.isEnabled)) return;
  const mode = groupModeOf(group); if (mode === "chain" || mode === "port") return;
  if (mode === "entry") { await syncEntryGroupState(group); return; }
  const db = await getDb();
  if (mode === "exit") { const excl = await getTrafficExcludedHostIds(), ms = (sortedMembers(group, true) as any[]).filter((m) => !excl.has(Number(m.hostId))); await updateRuntimeIfChanged(db, group, { activeMemberId: posInt(ms[0]?.id) || null, lastStatus: ms.length ? "healthy" : "down", lastMessage: ms.length ? "出口组已保存，可在隧道中作为出口组选择。" : "出口组没有可用主机，超量成员已暂停参与。" }); return; }
  const gid = Number(group.id), rt = normalizeForwardGroupRecordType(group.recordType), members = sortedMembers(group) as any[]; if (!members.length) return;
  const chinaExp = nextChinaExpiryAt(dbBool(group.chinaHealthCheckEnabled), members), templates = await getForwardGroupTemplateRules(gid);
  const recordSuggestion = async (m: any, val: string) => { const mid = posInt(m?.id) || null; if (await updateRuntimeIfChanged(db, group, { activeMemberId: mid, lastDdnsValue: val, lastStatus: "healthy", lastMessage: `系统 DDNS 未启用；建议入口 ${val}` })) await insertEvent(gid, mid, "ddns-skip", `系统 DDNS 未启用，解析记录未更新；provider=disabled domain=${String(group.domain || "-")} type=${String(group.recordType || "A")} value=${val}`); };
  if (!templates.length) {
    const chinaOn = dbBool(group.chinaHealthCheckEnabled), now = Date.now(), failMs = failoverDelayMs(group), activeId = posInt(group.activeMemberId);
    let fm: any = null, fv = "", pCh = false, aFailP = false, aRec: number | null = null;
    for (const m of members) {
      if (!dbBool(m?.isEnabled, true)) continue;
      const val = await memberDdnsValue(m, rt).catch(() => ""); if (!val) continue; const live = await resolveMemberAgentLiveness(m, now); if (live.trafficExcluded) continue;
      if (!live.available) { const fAt = (live.failureSince?.getTime() || now) + failMs; if (posInt(m.id) === activeId && now < fAt) { fm = m; fv = val; aFailP = true; aRec = fAt; break; } continue; }
      if (chinaOn) { const st = sampleIsCurrent(live, m.chinaHealthCheckedAt) ? chinaHealthStateAt(m, now) : "pending"; if (st === "pending") { pCh = true; continue; } if (st !== "healthy") continue; }
      fm = m; fv = val; break;
    }
    getHealthRechecks().replace(gid, earliestFuture(now, chinaExp, aRec));
    if (group.domain) {
      if (fm && fv && !aFailP) await recordSuggestion(fm, fv);
      else if (aFailP) await updateRuntimeIfChanged(db, group, { lastStatus: "unknown", lastMessage: "活动 Agent 已离线，等待故障转移观察时间" });
      else if (pCh) await updateRuntimeIfChanged(db, group, { lastStatus: "unknown", lastMessage: "等待国内健康度检测结果；暂不变更现有 DDNS 解析" });
      else await preserveDdns(group, `没有在线且具备${recordTypeLabel(rt)}的成员`);
    } else await updateRuntimeIfChanged(db, group, { activeMemberId: posInt(fm?.id) || null, lastDdnsValue: fv || null, lastStatus: aFailP ? "unknown" : fv ? "healthy" : "unknown", lastMessage: "当前还没有转发规则使用这个组。" });
    return;
  }
  if (!options.skipRuleSync) await syncForwardGroupRules(gid, { preserveRuntime: true });
  const evaluated = await withKeyedTaskLock(`forward-group-sync:${gid}`, async () => {
    const curTpls = await getForwardGroupTemplateRules(gid), children = (await getForwardGroupChildRules(gid) as any[]).filter((r) => !dbBool(r.pendingDelete)), enabledTpls = new Set((curTpls as any[]).filter((r) => dbBool(r.isEnabled)).map((r) => Number(r.id)));
    const probes = new Map((await queryLatestHistoryRows("tcping_stats", "ruleId", children.filter((r) => enabledTpls.has(Number(r.forwardGroupRuleId))).map((r) => Number(r.id)), { orderByTime: true })).map((r) => [Number(r.ruleId), r]));
    const out = []; for (const m of members) out.push(await evaluateMemberHealth(m, group, { children, enabledTemplateIds: enabledTpls, probes })); return out;
  });
  const cands = [nextWindowRecheckAt(evaluated, failoverDelayMs(group), recoverDelayMs(group)), chinaExp, earliestFuture(Date.now(), ...evaluated.map((m: any) => Number(m.nextProbeExpiryAt || 0)))].filter((v): v is number => typeof v === "number" && Number.isFinite(v) && v > 0);
  getHealthRechecks().replace(gid, cands.length ? Math.min(...cands) : null);
  const anyPending = evaluated.some((m) => m.healthPending);
  if (!group.domain) { await updateRuntimeIfChanged(db, group, { lastStatus: evaluated.some((m) => m.healthy) ? "healthy" : anyPending ? "unknown" : "down", lastMessage: anyPending ? "等待国内健康度检测结果；未配置 DDNS 域名，仅更新成员健康状态。" : "未配置 DDNS 域名，仅更新成员健康状态。" }); return; }
  const active = evaluated.find((m) => Number(m.id) === Number(group.activeMemberId)), healthy = evaluated.filter((m) => m.healthy).sort((a, b) => (Number(a.priority) - Number(b.priority)) || (Number(a.id) - Number(b.id))), firstHealthy = healthy[0], pub = String(group.lastDdnsValue || "").trim();
  if ((active?.healthPending && pub) || (!active && !firstHealthy && anyPending)) {
    if (pub && await ddnsFallbackValue(group, rt) !== pub) { await preserveDdns(group, "等待成员健康确认，旧解析地址已失效"); return; }
    await updateRuntimeIfChanged(db, group, { lastStatus: "unknown", lastMessage: "等待国内健康度检测结果；暂不变更现有 DDNS 解析" }); return;
  }
  const fbCand = healthy.find((m) => m.recoveredLongEnough), next = options.forcePriority ? firstHealthy : (dbBool(group.autoFailback) && !!active && !!fbCand && Number(fbCand.priority) < Number(active.priority)) ? fbCand : (!active || (!active.healthy && active.failedLongEnough)) ? firstHealthy : active;
  if (!next) { await preserveDdns(group, "没有可用于 DDNS 故障转移的健康成员"); return; }
  const val = await memberDdnsValue(next, rt);
  if (!val) { await insertEvent(gid, next.id, "ddns-error", `健康成员没有可用${recordTypeLabel(rt)}。`); return; }
  await recordSuggestion(next, val);
}
async function runForwardGroupFailoverByIds(groupIds: number[], options: FailoverOpts = {}) {
  const ids = uniquePositiveIds(groupIds); if (!ids.length) return;
  const failures: Array<{ groupId: number; error: unknown }> = [];
  for (const gid of ids) { try { await withKeyedTaskLock(`forward-group-failover:${gid}`, async () => { const g = await getForwardGroupById(gid); if (g) await runFailoverForGroup(g, options); }); } catch (error) { failures.push({ groupId: gid, error }); } }
  if (failures.length) throw Object.assign(new Error(`Forward group evaluation failed for ${failures.map((f) => `${f.groupId}: ${f.error instanceof Error ? f.error.message : String(f.error)}`).join("; ")}`), { retryGroupIds: uniquePositiveIds(failures.map((f) => f.groupId)) });
}
export const runForwardGroupFailover = (groupId: number, options: FailoverOpts = {}) => runForwardGroupFailoverByIds([groupId], options);
export async function runForwardGroupFailoverSweep(options: FailoverOpts = {}) {
  const db = await getDb(); if (!db) return;
  const groups = await db.select({ id: forwardGroups.id }).from(forwardGroups).where(and(eq(forwardGroups.isEnabled, true), or(isNull(forwardGroups.groupMode), notInArray(forwardGroups.groupMode, ["port", "chain", "exit"])))).orderBy(...GROUP_ORDER);
  await runForwardGroupFailoverByIds((groups as any[]).map((g) => posInt(g.id)), options);
}
export async function repairForwardGroupRuleIntegrity(hostId?: number) {
  const scoped = posInt(hostId), hostSql = scoped > 0 ? ` AND (r.${q("hostId")} = ? OR p.${q("hostId")} = ?)` : "", hp = scoped > 0 ? [scoped, scoped] : [];
  let orphanRules = 0, legacyRules = 0, legacyPointers = 0;
  const retireRule = async (rid: number, source: string) => withKeyedTaskLock(`rule:${rid}`, async () => {
    const before = await getForwardRuleById(rid) as any; if (!before || dbBool(before.pendingDelete)) return false;
    const claimed = await withDatabaseTransaction(async () => {
      if (rawAffectedRows(await executeRaw(`UPDATE ${q("forward_rules")} SET ${q("isEnabled")} = ?, ${q("isRunning")} = ?, ${q("pendingDelete")} = ?, ${q("updatedAt")} = ? WHERE ${q("id")} = ? AND ${q("pendingDelete")} = ?`, [boolValue(false), boolValue(true), boolValue(true), nowDate(), rid, boolValue(false)])) <= 0) return false;
      const db = await getDb(); if (db) await db.delete(forwardRuleTunnelExits).where(eq(forwardRuleTunnelExits.ruleId, rid)); return true;
    });
    if (!claimed) return false;
    await recordConfigAuditEvent({ resourceType: "forward_rule", resourceId: rid, hostId: posInt(before.hostId) || null, action: "delete", before, source });
    if (posInt(before.hostId)) pushAgentRefresh(posInt(before.hostId), source, { urgent: true });
    const tid = posInt(before.tunnelId), db = tid ? await getDb() : null;
    if (db) { const [t] = await db.select({ entryHostId: tunnels.entryHostId, exitHostId: tunnels.exitHostId }).from(tunnels).where(eq(tunnels.id, tid)).limit(1); for (const id of uniquePositiveIds([t?.entryHostId, t?.exitHostId])) pushAgentRefresh(id, `${source}-tunnel`, { urgent: true }); }
    return true;
  });
  const orphanRows = await queryRaw<{ id: number }>(`SELECT r.${q("id")} AS ${q("id")} FROM ${q("forward_rules")} r LEFT JOIN ${q("forward_groups")} g ON g.${q("id")} = r.${q("forwardGroupId")} LEFT JOIN ${q("forward_rules")} p ON p.${q("id")} = r.${q("forwardGroupRuleId")} LEFT JOIN ${q("forward_group_members")} m ON m.${q("id")} = r.${q("forwardGroupMemberId")} WHERE r.${q("pendingDelete")} = ? AND r.${q("isForwardGroupTemplate")} = ? AND (r.${q("forwardGroupRuleId")} IS NOT NULL OR r.${q("forwardGroupMemberId")} IS NOT NULL) AND (g.${q("id")} IS NULL OR g.${q("groupMode")} IN ('entry', 'exit') OR p.${q("id")} IS NULL OR p.${q("isForwardGroupTemplate")} = ? OR p.${q("pendingDelete")} = ? OR p.${q("forwardGroupId")} <> r.${q("forwardGroupId")} OR m.${q("id")} IS NULL OR m.${q("groupId")} <> r.${q("forwardGroupId")})${hostSql}`, [boolValue(false), boolValue(false), boolValue(false), boolValue(true), ...hp]);
  for (const row of orphanRows) { const rid = posInt(row.id); if (rid && await retireRule(rid, "forward-group-integrity-repair")) orphanRules++; }
  const legRows = await queryRaw<{ mid: number; rid: number; rName: string; gName: string }>(`SELECT m.${q("id")} AS ${q("mid")}, m.${q("ruleId")} AS ${q("rid")}, r.${q("name")} AS ${q("rName")}, g.${q("name")} AS ${q("gName")} FROM ${q("forward_group_members")} m LEFT JOIN ${q("forward_groups")} g ON g.${q("id")} = m.${q("groupId")} LEFT JOIN ${q("forward_rules")} r ON r.${q("id")} = m.${q("ruleId")} WHERE m.${q("ruleId")} IS NOT NULL${scoped > 0 ? ` AND (m.${q("hostId")} = ? OR r.${q("hostId")} = ?)` : ""}`, hp);
  for (const row of legRows) {
    const mid = posInt(row.mid), rid = posInt(row.rid); if (!mid) continue;
    if (rid && String(row.rName || "").trim() === `[组] ${String(row.gName || "").trim()}` && await retireRule(rid, "legacy-forward-group-member-repair")) legacyRules++;
    if (rawAffectedRows(await executeRaw(`UPDATE ${q("forward_group_members")} SET ${q("ruleId")} = NULL, ${q("updatedAt")} = ? WHERE ${q("id")} = ? AND ${q("ruleId")} IS NOT NULL`, [nowDate(), mid])) > 0) legacyPointers++;
  }
  const orphanTemplates = await markOrphanedForwardGroupTemplatesPendingDelete(scoped || undefined);
  await settlePendingForwardGroupTemplates(scoped || undefined);
  return { orphanRules, legacyRules, legacyPointers, orphanTemplates };
}
