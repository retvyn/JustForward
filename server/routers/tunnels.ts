import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { TRPCError } from "@trpc/server";
import { z } from "zod";
import crypto from "crypto";
import * as db from "../db";
import { afterDatabaseCommit, afterDatabaseTransactionSettled, registerDatabaseCloseHook } from "../dbRuntime";
import { appendPanelLog } from "../_core/panelLogger";
import { pushAgentRefresh } from "../agentEvents";
import { invalidateAgentDesiredStateCache } from "../agentHeartbeatRoute";
import { pushTunnelEndpointRefresh } from "./helpers";
import { requireTunnelProtocolEnabled } from "../forwardProtocolSettings";
import * as hopRepo from "../repositories/tunnelRepository";
import { rowBool as dbBool, uniquePositiveIds } from "../repositories/repositoryUtils";
import { planManualTunnelProbes, queueManualTunnelProbeBatch } from "../tunnelManualProbe";
import { clearTunnelRuntimeStatus } from "../tunnelRuntimeStatus";
import { clearTunnelAutoHopLatencyState } from "../tunnelAutoLatencyState";
import { clearTunnelMultiEntryLatencyState } from "../tunnelMultiEntryLatencyState";
import { createQueryCache } from "../queryCache";
import { displayQueries } from "../displayQueryCache";
import { hostGeoForDisplay } from "../hostGeoDisplay";
import { latencyHistoryQueryCache } from "../ruleLatencyQueryCache";
import { latencyChartBucketSeconds } from "../../shared/latencyHistory";
import { latencyHistoryWindowInput, resolveLatencyHistoryWindow } from "../latencyHistoryWindow";
import { combineHostPortPolicyWithRange, combinePortPolicies, describePortPolicy, isPortAllowedByPolicy, normalizePortRange, portPolicyFrom } from "../portPolicy";
import { normalizeTrafficMultiplier } from "../../shared/trafficMultiplier";
import { releaseHostPortReservations, tryReserveHostPort, type HostPortReservation } from "../portReservations";
import { isHostPortExternallyOccupied } from "../hostOccupiedPorts";
import { withKeyedTaskLock } from "../keyedTaskLock";
import { clearReverseTunnelConnection, getReverseTunnelConnectionStatus } from "../reverseTunnelStatus";
import { defaultTunnelHostAddress, selectTunnelDialAddress } from "../tunnelAddressSelection";
import { filterTunnelFieldsForUser, getLinkAccessScope, type LinkAccessScope } from "../linkAccessView";
import { buildLinkAvailabilitySummaryIndex, publicLinkAvailabilitySummary } from "../linkAvailabilitySummary";
import { isJustForwardTunnelProtocol, TUNNEL_PROTOCOLS } from "@shared/forwardTypes";
import { exitGroupUsesMultipleExits } from "../../shared/exitStrategy";
import { isRealmTunnelMode, realmTunnelSupportsUdp, sanitizeRealmTunnelDomain } from "../realmTunnelProtocol";
import { missingPortForwardToolMessage, portForwardToolPreflight } from "../portForwardToolPreflight";
import { buildTunnelLinkLatencies } from "../tunnelLatencyDetails";
import { hostTrafficExcluded } from "../../shared/hostTrafficPolicy";

const tunnelQueryCache = createQueryCache(300);
registerDatabaseCloseHook(() => tunnelQueryCache.clear());
const tunnelCommonFields = {
  entryGroupId: z.null().optional(), exitGroupId: z.null().optional(), entryHostId: z.number().int().positive().optional(), exitHostId: z.number().int().positive().optional(),
  entryHostIds: z.array(z.number().int().positive()).min(1).max(32).optional(), exitHostIds: z.array(z.number().int().positive()).min(1).max(32).optional(),
  portRangeStart: z.number().int().min(1).max(65535).nullable().optional(), portRangeEnd: z.number().int().min(1).max(65535).nullable().optional(),
  certDomain: z.string().trim().max(128).nullable().optional(), hopHostIds: z.array(z.number().int().positive()).max(32).optional(),
};
const tunnelModeInputSchema = z.enum([...TUNNEL_PROTOCOLS, "jf_sockmap"]);
const canonicalTunnelMode = (mode: unknown): (typeof TUNNEL_PROTOCOLS)[number] => {
  const raw = String(mode ?? "").trim().toLowerCase();
  if (isJustForwardTunnelProtocol(raw)) return "jf_tc_l4";
  return (TUNNEL_PROTOCOLS as readonly string[]).includes(raw) ? (raw as (typeof TUNNEL_PROTOCOLS)[number]) : "tls";
};
const tunnelBaseCreateSchema = z.object({
  ...tunnelCommonFields, name: z.string().trim().min(1).max(128), loadBalanceStrategy: z.enum(["round_robin", "fallback", "random", "ip_hash"]).optional().default("round_robin"),
  mode: tunnelModeInputSchema.default("tls"), rateLimitMbps: z.number().int().min(0).max(1_000_000).optional().default(0), trafficMultiplier: z.number().int().min(1).max(5000).optional().default(100),
  networkType: z.enum(["public", "private"]).optional().default("public"), proxyProtocolReceive: z.boolean().optional().default(false), proxyProtocolSend: z.boolean().optional().default(false),
  proxyProtocolExitReceive: z.boolean().optional().default(false), proxyProtocolExitSend: z.boolean().optional().default(false), proxyProtocolVersion: z.union([z.literal(1), z.literal(2)]).optional().default(1),
  tcpFastOpen: z.boolean().optional().default(false), blockHttp: z.boolean().optional().default(false), blockSocks: z.boolean().optional().default(false), blockTls: z.boolean().optional().default(false),
});
const tunnelUpdateSchema = z.object({
  ...tunnelCommonFields, id: z.number().int().positive(), name: z.string().trim().min(1).max(128).optional(), loadBalanceStrategy: z.enum(["round_robin", "fallback", "random", "ip_hash"]).optional(),
  mode: tunnelModeInputSchema.optional(), rateLimitMbps: z.number().int().min(0).max(1_000_000).optional(), trafficMultiplier: z.number().int().min(1).max(5000).optional(),
  networkType: z.enum(["public", "private"]).optional(), proxyProtocolReceive: z.boolean().optional(), proxyProtocolSend: z.boolean().optional(),
  proxyProtocolExitReceive: z.boolean().optional(), proxyProtocolExitSend: z.boolean().optional(), proxyProtocolVersion: z.union([z.literal(1), z.literal(2)]).optional(),
  tcpFastOpen: z.boolean().optional(), blockHttp: z.boolean().optional(), blockSocks: z.boolean().optional(), blockTls: z.boolean().optional(), isEnabled: z.boolean().optional(),
});
const DIRECT_UPDATE_KEYS = ["name", "portRangeStart", "portRangeEnd", "proxyProtocolReceive", "proxyProtocolSend", "proxyProtocolExitReceive", "proxyProtocolExitSend", "proxyProtocolVersion", "tcpFastOpen", "blockHttp", "blockSocks", "blockTls", "isEnabled"] as const;

const needsPerRuleTunnelExitPort = (mode: unknown) => isRealmTunnelMode(mode) || isJustForwardTunnelProtocol(mode);
function assertJustForwardTunnelConstraints(input: { mode: unknown; entryHostIds: number[]; exitHostIds: number[]; hostById: Map<number, any> }) {
  if (!isJustForwardTunnelProtocol(input.mode)) return;
  const allHosts = uniquePositiveIds([...input.entryHostIds, ...input.exitHostIds]).map((hid) => input.hostById.get(hid)).filter(Boolean);
  const missingMsg = missingPortForwardToolMessage(portForwardToolPreflight(allHosts, "justforward"), "justforward");
  if (missingMsg) throw new Error(missingMsg);
}
const assertSupportedTunnelInput = (i: { hopHostIds?: number[]; proxyProtocolExitReceive?: boolean; proxyProtocolExitSend?: boolean }) => {
  if (i.proxyProtocolExitReceive === true || i.proxyProtocolExitSend === true) throw new TRPCError({ code: "BAD_REQUEST", message: "隧道出口独立 PROXY Protocol 已不支持，请使用入口或转发端 PROXY Protocol 配置" });
  if (Array.isArray(i.hopHostIds) && i.hopHostIds.length > 2) throw new TRPCError({ code: "BAD_REQUEST", message: "多跳中转隧道已停用，请改用转发链" });
};
const normalizeUniqueHostIds = (ids?: number[] | null, fallback?: number | null) => uniquePositiveIds((Array.isArray(ids) && ids.length > 0 ? ids : (fallback && Number(fallback) > 0 ? [Number(fallback)] : [])).map((v) => Math.floor(Number(v || 0))));
const pushTunnelHostRefreshes = (hostIds: Iterable<number>, reason: string) => { for (const hid of hostIds) { invalidateAgentDesiredStateCache(hid); pushAgentRefresh(hid, reason, { urgent: true }); } };
const clearTunnelTransientState = (tid: number, includeReverse = false) => { clearTunnelRuntimeStatus(tid); clearTunnelAutoHopLatencyState(tid); clearTunnelMultiEntryLatencyState(tid); if (includeReverse) clearReverseTunnelConnection(tid); };

async function syncInternalEntryGroup(tunnelId: number, existingId: number | null | undefined, entryHostIds: number[], userId: number): Promise<number | null> {
  if (entryHostIds.length <= 1) return null;
  const prevId = Number(existingId || 0), members = entryHostIds.map((hostId, priority) => ({ memberType: "host" as const, hostId, tunnelId: null, connectHost: null, priority, isEnabled: true }));
  if (prevId > 0) { const prev = await db.getForwardGroupById(prevId) as any; if (prev && String(prev.groupMode || "") === "entry") { await db.replaceForwardGroupMembers(prevId, members as any, { skipSync: true, deferRefresh: true }); return prevId; } }
  return db.createForwardGroup({ name: `__tunnel_entry_${tunnelId}`, remark: "Internal multi-entry hosts for tunnel", groupMode: "entry", groupType: "host", domain: `tunnel-${tunnelId}.entry.internal`, recordType: "A", forwardType: "gost", protocol: "both", sourcePort: 1, targetIp: "0.0.0.0", targetPort: 1, ddnsAutoResolveEnabled: false, chinaHealthCheckEnabled: false, autoFailback: false, isEnabled: true, userId } as any, members as any);
}
async function cleanupInternalEntryGroup(entryGroupId: number | null | undefined) {
  const id = Number(entryGroupId || 0); if (id <= 0) return;
  const g = await db.getForwardGroupById(id) as any;
  if (g && String(g.groupMode || "") === "entry" && String(g.name || "").startsWith("__tunnel_entry_")) await db.deleteForwardGroup(id);
}
async function validateTunnelEndpoints(entryHostIds: number[], exitHostIds: number[], pStart: number | null | undefined, pEnd: number | null | undefined) {
  if (!entryHostIds.length) throw new Error("请至少选择 1 台入口主机"); if (!exitHostIds.length) throw new Error("请至少选择 1 台出口主机");
  if (exitHostIds.some((h) => entryHostIds.includes(h))) throw new Error("入口主机和出口主机不能重叠");
  const allHostIds = Array.from(new Set([...entryHostIds, ...exitHostIds])), hostById = new Map<number, any>((await db.getHostsByIds(allHostIds) as any[]).map((h) => [Number(h.id), h]));
  for (const h of entryHostIds) if (!hostById.has(h)) throw new Error("所选入口主机不存在");
  for (const h of exitHostIds) if (!hostById.has(h)) throw new Error("所选出口主机不存在");
  const combined = combinePortPolicies(...entryHostIds.map((hid) => { const eh = hostById.get(hid), p = combineHostPortPolicyWithRange(eh, pStart, pEnd); if (p.denyAll) throw new Error(`端口范围 ${pStart}-${pEnd} 与入口主机「${eh?.name || `#${hid}`}」允许端口无交集`); return p; }));
  if (combined.denyAll) throw new Error(pStart != null && pEnd != null ? `端口范围 ${pStart}-${pEnd} 与所选入口主机的共同允许端口无交集` : "所选入口主机之间没有共同可用的端口区间");
  for (const hid of exitHostIds) { const h = hostById.get(hid); if (!defaultTunnelHostAddress(h)) throw new Error(`出口主机「${h?.name || `#${hid}`}」缺少可用连接地址，请先接入 Agent 或在主机监控配置入口 IP`); }
  return { allHostIds, hostById };
}
async function reserveExitPorts(exitHostIds: number[], hostById: Map<number, any>, held: HostPortReservation[], o?: { prevPortByHost?: Map<number, number>; sameRes?: (hid: number, p: number) => any }) {
  const reserveOne = async (hostId: number) => {
    const host = hostById.get(hostId), currentPort = o?.prevPortByHost?.get(hostId) || 0;
    const res = await hopRepo.reserveTunnelExitPort({ hostId, preferredStart: host?.portRangeStart, preferredEnd: host?.portRangeEnd, ...(currentPort > 0 ? { currentPort, sameTunnelResource: o?.sameRes?.(hostId, currentPort) } : {}), protocol: "both" });
    if (!res) throw new Error(`出口主机「${host?.name || `#${hostId}`}」已无可用隧道端口`);
    held.push(res); return res.port;
  };
  const listenPort = await reserveOne(exitHostIds[0]), extraExitNodes: Array<{ seq: number; hostId: number; listenPort: number; mimicPort: number; connectHost: string | null; isEnabled: boolean }> = [];
  for (let i = 1; i < exitHostIds.length; i++) extraExitNodes.push({ seq: i, hostId: exitHostIds[i], listenPort: await reserveOne(exitHostIds[i]), mimicPort: 0, connectHost: null, isEnabled: true });
  return { listenPort, extraExitNodes };
}
async function hydrateTunnelsForResponse(rows: any[], accessScope: LinkAccessScope | null, options: { includeLatencySeries?: boolean; compact?: boolean } = {}) {
  const tids = uniquePositiveIds(rows.map((t) => t.id)), egIds = uniquePositiveIds(rows.map((t) => t.entryGroupId));
  const [extraRows, egRows, latestLat, latestSeries] = await Promise.all([
    hopRepo.getTunnelExitNodesByTunnelIds(tids), egIds.length > 0 ? db.getForwardGroups(undefined, { includeRuntime: false, ids: egIds }) as Promise<any[]> : Promise.resolve([] as any[]),
    db.getLatestTunnelLatencies(tids), options.includeLatencySeries === false ? Promise.resolve(new Map<number, any[]>()) : db.getLatestTunnelLatencySeries(tids),
  ]);
  const extraByT = new Map<number, any[]>();
  for (const r of extraRows as any[]) { const tid = Number(r.tunnelId || 0); (extraByT.get(tid) ?? (extraByT.set(tid, []), extraByT.get(tid)!)).push(r); }
  const egById = new Map<number, any>((egRows as any[]).map((g) => [Number(g.id), g])), hostIds = new Set<number>(), addH = (v: unknown) => { const n = Number(v || 0); if (n > 0) hostIds.add(n); };
  for (const t of rows) { addH(t.entryHostId); addH(t.exitHostId); for (const m of egById.get(Number(t.entryGroupId || 0))?.members || []) addH(m?.hostId); for (const e of extraByT.get(Number(t.id)) || []) addH(e?.hostId); }
  const hostMap = new Map<number, any>((hostIds.size ? await db.getHostsByIds([...hostIds]) as any[] : []).map((h) => [Number(h.id), hostGeoForDisplay(h)]));
  const hSum = (h: any) => h ? {
    id: h.id, name: h.name, ip: h.ip, ipv4: h.ipv4, ipv6: h.ipv6, entryIp: h.entryIp, tunnelEntryIp: h.tunnelEntryIp,
    geoCountryCode: h.geoCountryCode ?? null, geoCountryName: h.geoCountryName ?? null, geoRegion: h.geoRegion ?? null, geoEmoji: h.geoEmoji ?? null,
    isOnline: !!h.isOnline, lastHeartbeat: h.lastHeartbeat ?? null, portRangeStart: h.portRangeStart, portRangeEnd: h.portRangeEnd, portAllowlist: h.portAllowlist,
    trafficLimit: Number(h.trafficLimit || 0), trafficMeasureMode: String(h.trafficMeasureMode || "both"), trafficFailoverEnabled: !!h.trafficFailoverEnabled,
    trafficFailoverExcluded: !!h.trafficFailoverExcluded, trafficAutoReset: !!h.trafficAutoReset, trafficResetDay: Number(h.trafficResetDay || 1),
  } : null;
  const attached = rows.map((t) => {
    const tid = Number(t.id), lat = latestLat.get(tid), fbLat = typeof t.lastLatencyMs === "number" && Number.isFinite(t.lastLatencyMs) ? Number(t.lastLatencyMs) : null, eg = egById.get(Number(t.entryGroupId || 0));
    const egMemberIds = Array.isArray(eg?.members) ? eg.members.filter((m: any) => m?.memberType === "host" && dbBool(m?.isEnabled, true) && Number(m?.hostId || 0) > 0).map((m: any) => Number(m.hostId)) : [];
    const entryHostIds = normalizeUniqueHostIds(egMemberIds, Number(t.entryHostId || 0)), entryHosts = entryHostIds.map((h) => hSum(hostMap.get(h))).filter(Boolean), entryHost = entryHosts[0] || hSum(hostMap.get(Number(t.entryHostId || 0)));
    const extraExits = (extraByT.get(tid) || []).filter((n: any) => dbBool(n?.isEnabled, true) && Number(n?.hostId || 0) > 0).sort((a: any, b: any) => Number(a?.seq || 0) - Number(b?.seq || 0)).map((n: any) => ({ id: Number(n.id), seq: Number(n.seq), hostId: Number(n.hostId), listenPort: Number(n.listenPort || 0), connectHost: n.connectHost ?? null, isEnabled: true, host: hSum(hostMap.get(Number(n.hostId))) }));
    const exitHostIds = normalizeUniqueHostIds([Number(t.exitHostId || 0), ...extraExits.map((n) => n.hostId)], Number(t.exitHostId || 0)), exitHosts = exitHostIds.map((h) => hSum(hostMap.get(h))).filter(Boolean), exitHost = exitHosts[0] || hSum(hostMap.get(Number(t.exitHostId || 0)));
    const effectiveDialAddresses: Array<{ hostId: number; hostName: string; address: string; isPrivate: boolean; primary: boolean }> = [];
    const pushDial = (hRaw: any, dialT: any, primary: boolean) => { if (!hRaw) return; const address = selectTunnelDialAddress(dialT, hRaw); if (!address) return; const priv = String(hRaw.tunnelEntryIp || "").trim(); effectiveDialAddresses.push({ hostId: Number(hRaw.id), hostName: String(hRaw.name || ""), address, isPrivate: Boolean(priv && address === priv), primary }); };
    const pExitId = Number(t.exitHostId || 0); pushDial(hostMap.get(pExitId), t, true);
    if (dbBool(t.loadBalanceEnabled) && exitGroupUsesMultipleExits(t.loadBalanceStrategy)) {
      const seen = new Set<number>(pExitId > 0 ? [pExitId] : []);
      for (const e of extraExits) { if (seen.has(e.hostId)) continue; seen.add(e.hostId); pushDial(hostMap.get(e.hostId), { ...t, connectHost: e.connectHost }, false); }
    }
    const latestLatencyMs = lat ? (lat.isTimeout ? null : lat.latencyMs) : fbLat;
    const latestLatencyIsTimeout = lat ? lat.isTimeout : (!lat && t.lastTestStatus === "failed" && fbLat === null);
    const latestLatencyAt = lat?.recordedAt ?? t.lastTestAt ?? null;
    const series = latestSeries.get(tid) || [];
    const linkLatencies = buildTunnelLinkLatencies({ tunnel: t, entryHosts, exitHosts, latestLatencySeries: series, lastTestMessage: t.lastTestMessage, latestLatencyMs, latestLatencyIsTimeout, latestLatencyAt });
    return { ...t, latestLatencyMs, latestLatencyIsTimeout, latestLatencyAt, latestLatencySeries: series, linkLatencies, hopHostIds: [Number(t.entryHostId || 0), Number(t.exitHostId || 0)].filter((id) => id > 0), hopConnectHosts: [null, t.connectHost || null], hopHosts: [entryHost, exitHost].filter(Boolean), entryHostIds, entryHosts, exitHostIds, exitHosts, effectiveDialAddresses, loadBalanceExits: extraExits, entryHost, exitHost, entryGroup: eg ? { ...eg, members: (eg.members || []).map((m: any) => ({ ...m, host: hSum(hostMap.get(Number(m?.hostId || 0))) })) } : null, exitGroup: null };
  });
  const availIdx = buildLinkAvailabilitySummaryIndex({ tunnels: attached, groups: [] });
  return attached.map(({ reverseCertPem, reverseKeyPem, ...t }) => {
    const item = { ...t, reverseConnectionStatus: getReverseTunnelConnectionStatus(t), availability: publicLinkAvailabilitySummary(availIdx.tunnelAvailabilityById.get(Number(t.id))) };
    if (accessScope) return filterTunnelFieldsForUser(item, accessScope);
    if (options.compact) { const { certPem, certKeyPem, secret, ...rest } = item as any; return rest; }
    return item;
  });
}
const getTunnelDeleteImpact = async (tid: number) => {
  const rules = ((await db.getForwardRulesByTunnel(tid)) as any[]).filter((r) => !dbBool(r?.pendingDelete));
  return { forwardRuleCount: rules.length, forwardRules: rules.slice(0, 8).map((r) => ({ id: Number(r.id), name: String(r.name || `规则 #${r.id}`), sourcePort: Number(r.sourcePort || 0), targetIp: String(r.targetIp || ""), targetPort: Number(r.targetPort || 0) })) };
};
const visibleTunnelScope = (user: { id: number; role: string }, s: LinkAccessScope | null) => user.role === "admin" ? ({} as { ownerUserId?: number; allowedTunnelIds?: number[] }) : { ownerUserId: user.id, allowedTunnelIds: Array.from(s?.useTunnelIds || s?.tunnelIds || []) };
const canAccessTunnel = async (t: any, user: { id: number; role: string }) => {
  if (user.role === "admin") return true;
  if (String(t?.connectionDirection || "forward") === "reverse") return false;
  if (Number(t?.userId) === Number(user.id)) return true;
  const s = await getLinkAccessScope(user); return !!(s?.useTunnelIds || s?.tunnelIds)?.has(Number(t?.id));
};
const requireTunnelView = async (tid: number, user: { id: number; role: string }) => { const t = await db.getTunnelById(tid); if (!t) throw new Error("Tunnel not found"); if (!(await canAccessTunnel(t, user))) throw new Error("No permission to view this tunnel"); return t; };

export const tunnelsRouter = router({
  sectionCounts: protectedProcedure.input(z.object({ search: z.string().trim().max(200).optional().default("") })).query(async ({ input, ctx }) => {
    const s = await getLinkAccessScope(ctx.user);
    const [tunnels, groups] = await Promise.all([db.getTunnelListCount({ ...visibleTunnelScope(ctx.user, s), search: input.search }), db.getForwardGroupModeCounts({ allowedGroupIds: s ? Array.from(s.useGroupIds || s.groupIds) : undefined, search: input.search })]);
    return { tunnels, ports: groups.port };
  }),
  list: protectedProcedure.query(async ({ ctx }) => {
    const s = await getLinkAccessScope(ctx.user), sc = visibleTunnelScope(ctx.user, s);
    return hydrateTunnelsForResponse(await db.getTunnelOptionRows(sc.ownerUserId, sc.allowedTunnelIds) as any[], s);
  }),
  options: protectedProcedure.query(async ({ ctx }) => {
    const s = await getLinkAccessScope(ctx.user), sc = visibleTunnelScope(ctx.user, s), rows = await db.getTunnelOptionRows(sc.ownerUserId, sc.allowedTunnelIds) as any[];
    const usable = s?.useTunnelIds || s?.tunnelIds;
    return hydrateTunnelsForResponse(usable ? rows.filter((t) => usable.has(Number(t.id))) : rows, s, { includeLatencySeries: false, compact: true });
  }),
  listPage: protectedProcedure.input(z.object({ page: z.number().int().positive().max(100_000).default(1), pageSize: z.number().int().min(1).max(100).default(12), search: z.string().trim().max(200).optional().default("") })).query(async ({ input, ctx }) => {
    const s = await getLinkAccessScope(ctx.user), pageData = await db.getTunnelsPage({ ...input, ...visibleTunnelScope(ctx.user, s) });
    const items = await hydrateTunnelsForResponse(pageData.items as any[], s), ids = items.map((t: any) => Number(t.id)).sort((a, b) => a - b);
    const traffic = await displayQueries.get(ctx.user, "tunnels.traffic", [ids, Math.floor((Date.now() + 8 * 3600_000) / 86_400_000)], () => db.getTunnelTrafficSummaries(ids, ctx.user.role === "admin" ? undefined : ctx.user.id));
    return { ...pageData, items: items.map((t: any) => ({ ...t, trafficSummary: traffic.get(Number(t.id)) })), relatedGroups: [] };
  }),
  getById: protectedProcedure.input(z.object({ id: z.number().int().positive() })).query(async ({ input, ctx }) => {
    const t = await db.getTunnelById(input.id);
    if (!t || !(await canAccessTunnel(t, ctx.user))) return null;
    return (await hydrateTunnelsForResponse([t], await getLinkAccessScope(ctx.user)))[0] || null;
  }),
  listAll: adminProcedure.query(async () => hydrateTunnelsForResponse(await db.getTunnels() as any[], null)),
  reorder: adminProcedure.input(z.object({ ids: z.array(z.number().int().positive()).min(1).max(2000), startIndex: z.number().int().min(0).max(1_000_000).optional().default(0) })).mutation(async ({ input }) => { await db.reorderTunnels(input.ids, input.startIndex); return { success: true }; }),
  probeStatistics: protectedProcedure.input(z.object({ tunnelId: z.number().int().positive(), ...latencyHistoryWindowInput })).query(async ({ input, ctx }) => {
    await requireTunnelView(input.tunnelId, ctx.user);
    const w = resolveLatencyHistoryWindow(input);
    return (w.longHistory ? latencyHistoryQueryCache : tunnelQueryCache).get(`tunnelProbeStatistics:${ctx.user.id}:${input.tunnelId}:${w.cacheKey}`, w.cacheOptions, () => db.getProbeCounterStatistics("tunnel", input.tunnelId, w.since, w.until));
  }),
  latencySeries: protectedProcedure.input(z.object({ tunnelId: z.number(), ...latencyHistoryWindowInput })).query(async ({ input, ctx }) => {
    await requireTunnelView(input.tunnelId, ctx.user);
    const w = resolveLatencyHistoryWindow(input);
    const rows = await (w.longHistory ? latencyHistoryQueryCache : tunnelQueryCache).get(`tunnelLatencySeries:${ctx.user.id}:${input.tunnelId}:${w.cacheKey}`, w.cacheOptions, () => db.getTunnelLatencySeries(input.tunnelId, { ...w, bucketSeconds: latencyChartBucketSeconds(w.hours) }));
    return ctx.user.role === "admin" ? rows : (rows as any[]).map(({ seriesLabel: _, ...r }) => r);
  }),
  create: adminProcedure.input(tunnelBaseCreateSchema).mutation(({ input, ctx }) => db.withDatabaseTransaction(async () => {
    assertSupportedTunnelInput(input);
    const held: HostPortReservation[] = []; await afterDatabaseTransactionSettled(() => releaseHostPortReservations(held));
    const entryHostIds = normalizeUniqueHostIds(input.entryHostIds, input.entryHostId), exitHostIds = normalizeUniqueHostIds(input.exitHostIds, input.exitHostId);
    const { portRangeStart, portRangeEnd } = normalizePortRange(input.portRangeStart, input.portRangeEnd);
    const { allHostIds, hostById } = await validateTunnelEndpoints(entryHostIds, exitHostIds, portRangeStart, portRangeEnd);
    const createMode = canonicalTunnelMode(input.mode);
    await requireTunnelProtocolEnabled({ mode: createMode });
    assertJustForwardTunnelConstraints({ mode: createMode, entryHostIds, exitHostIds, hostById });
    const { listenPort, extraExitNodes } = await reserveExitPorts(exitHostIds, hostById, held);
    const id = await db.createTunnel({
      name: input.name, entryGroupId: null, exitGroupId: null, entryHostId: entryHostIds[0], exitHostId: exitHostIds[0], mode: createMode,
      relayMode: "chain", protocolVersion: "v1", connectionDirection: "forward", reverseConnectHost: null, reverseListenPort: 0, listenPort, mimicPort: 0,
      rateLimitMbps: Math.max(0, Math.floor(Number(input.rateLimitMbps) || 0)), trafficMultiplier: normalizeTrafficMultiplier(input.trafficMultiplier), portRangeStart, portRangeEnd,
      networkType: input.networkType, connectHost: null, certDomain: input.certDomain ? sanitizeRealmTunnelDomain(input.certDomain) : null, secret: crypto.randomBytes(24).toString("hex"),
      proxyProtocolReceive: !!input.proxyProtocolReceive, proxyProtocolSend: !!input.proxyProtocolSend, proxyProtocolExitReceive: !!input.proxyProtocolExitReceive, proxyProtocolExitSend: !!input.proxyProtocolExitSend,
      proxyProtocolVersion: input.proxyProtocolVersion === 2 ? 2 : 1, tcpFastOpen: !!input.tcpFastOpen, udpOverTcp: false, blockHttp: !!input.blockHttp, blockSocks: !!input.blockSocks, blockTls: !!input.blockTls,
      loadBalanceEnabled: extraExitNodes.length > 0, loadBalanceStrategy: input.loadBalanceStrategy || "round_robin", isEnabled: true, isRunning: false, userId: ctx.user.id,
    } as any);
    const entryGroupId = await syncInternalEntryGroup(id, null, entryHostIds, ctx.user.id);
    if (entryGroupId) await db.updateTunnel(id, { entryGroupId } as any);
    if (extraExitNodes.length > 0) await hopRepo.replaceTunnelExitNodes(id, extraExitNodes);
    await hopRepo.createTunnelHops(id, [{ hostId: entryHostIds[0], listenPort: 0, connectHost: null }, { hostId: exitHostIds[0], listenPort, connectHost: null }]);
    await afterDatabaseCommit(async () => pushTunnelHostRefreshes(allHostIds, "tunnel-created"));
    return { id, listenPort };
  })),
  update: adminProcedure.input(tunnelUpdateSchema).mutation(({ input, ctx }) => withKeyedTaskLock(`tunnel:${input.id}`, () => db.withDatabaseTransaction(async () => {
    assertSupportedTunnelInput(input);
    const held: HostPortReservation[] = []; await afterDatabaseTransactionSettled(() => releaseHostPortReservations(held));
    const current = await db.getTunnelById(input.id) as any; if (!current) throw new Error("隧道不存在");
    const [prevEntries, prevExtraExits, prevHops] = await Promise.all([hopRepo.resolveTunnelEntryHostIds(current), hopRepo.getTunnelExitNodes(input.id), db.getTunnelHops(input.id)]);
    const prevExits = normalizeUniqueHostIds([Number(current.exitHostId || 0), ...(prevExtraExits as any[]).map((n) => Number(n.hostId || 0))], Number(current.exitHostId || 0));
    const nextEntries = input.entryHostIds ? normalizeUniqueHostIds(input.entryHostIds) : input.entryHostId ? [input.entryHostId] : prevEntries;
    const nextExits = input.exitHostIds ? normalizeUniqueHostIds(input.exitHostIds) : input.exitHostId ? [input.exitHostId] : prevExits;
    const { portRangeStart: nextStart, portRangeEnd: nextEnd } = normalizePortRange(input.portRangeStart !== undefined ? input.portRangeStart : current.portRangeStart, input.portRangeEnd !== undefined ? input.portRangeEnd : current.portRangeEnd);
    const { hostById } = await validateTunnelEndpoints(nextEntries, nextExits, nextStart, nextEnd);
    const nextEntryId = nextEntries[0], nextExitId = nextExits[0], exitHost = hostById.get(nextExitId);
    const nextMode = canonicalTunnelMode(input.mode ?? current.mode);
    await requireTunnelProtocolEnabled({ mode: nextMode });
    assertJustForwardTunnelConstraints({
      mode: nextMode, entryHostIds: nextEntries, exitHostIds: nextExits, hostById,
    });
    const prevPortByHost = new Map<number, number>(), prevExtraByHost = new Map<number, any>();
    if (Number(current.exitHostId || 0) > 0 && Number(current.listenPort || 0) > 0) prevPortByHost.set(Number(current.exitHostId), Number(current.listenPort));
    for (const n of prevExtraExits as any[]) { const hid = Number(n.hostId || 0), p = Number(n.listenPort || 0); if (hid > 0 && !prevExtraByHost.has(hid)) prevExtraByHost.set(hid, n); if (hid > 0 && p > 0 && !prevPortByHost.has(hid)) prevPortByHost.set(hid, p); }
    const sameRes = (hid: number, port: number) => {
      if (port <= 0) return undefined;
      if (Number(current.exitHostId) === hid && Number(current.listenPort || 0) === port) {
        const res: Array<{ kind: "primary" | "extra" | "hop"; tunnelId: number; resourceId?: number; port: number }> = [{ kind: "primary", tunnelId: input.id, resourceId: input.id, port }];
        const fh = (prevHops as any[]).filter((h) => Number(h?.hostId || 0) === hid).sort((a, b) => Number(b?.seq || 0) - Number(a?.seq || 0))[0];
        if (fh && Number(fh.listenPort || 0) === port && Number(fh.id || 0) > 0) res.push({ kind: "hop", tunnelId: input.id, resourceId: Number(fh.id), port });
        return res;
      }
      const ex = prevExtraByHost.get(hid); return ex && Number(ex.listenPort || 0) === port ? { kind: "extra" as const, tunnelId: input.id, resourceId: Number(ex.id || 0) || undefined, port } : undefined;
    };
    const { listenPort: nextListenPort, extraExitNodes: nextExtras } = await reserveExitPorts(nextExits, hostById, held, { prevPortByHost, sameRes });
    const exitHostChanged = nextExitId !== Number(current.exitHostId), curPort = Number(current.listenPort || 0), exitPolicy = portPolicyFrom(exitHost);
    const nextCertDomain = input.certDomain !== undefined ? (input.certDomain ? sanitizeRealmTunnelDomain(input.certDomain) : null) : (current.certDomain ?? null);
    const nextLbOn = nextExtras.length > 0, nextLbStrat = input.loadBalanceStrategy ?? (current.loadBalanceStrategy || "round_robin");
    const nextRate = input.rateLimitMbps !== undefined ? Math.max(0, Math.floor(Number(input.rateLimitMbps) || 0)) : Math.max(0, Math.floor(Number(current.rateLimitMbps || 0)));
    const nextEnabled = input.isEnabled !== undefined ? input.isEnabled : dbBool(current.isEnabled, true), curNet = String(current.networkType || "public") === "private" ? "private" : "public", nextNet = input.networkType ?? curNet, netChanged = nextNet !== curNet;
    const entriesChanged = JSON.stringify(prevEntries) !== JSON.stringify(nextEntries), exitsChanged = JSON.stringify(prevExits) !== JSON.stringify(nextExits);
    const rangeChanged = (current.portRangeStart ?? null) !== (nextStart ?? null) || (current.portRangeEnd ?? null) !== (nextEnd ?? null);
    const keyChanged = entriesChanged || exitsChanged || nextMode !== current.mode || nextListenPort !== curPort || (current.connectHost ?? null) !== null || netChanged || nextCertDomain !== (current.certDomain ?? null) || nextLbOn !== dbBool(current.loadBalanceEnabled) || nextLbStrat !== String(current.loadBalanceStrategy || "round_robin") || nextRate !== Math.max(0, Math.floor(Number(current.rateLimitMbps || 0))) || nextEnabled !== dbBool(current.isEnabled, true);
    const rules = ((await db.getForwardRulesByTunnel(input.id)) as any[]).filter((r) => !dbBool(r.pendingDelete)), disallowsUdp = isRealmTunnelMode(nextMode) && !realmTunnelSupportsUdp(nextMode);
    if (disallowsUdp) { const u = rules.find((r) => String(r.protocol || "").trim().toLowerCase() === "udp"); if (u) throw new Error(`规则「${u.name || `#${u.id}`}」为纯 UDP 协议，请先修改协议后再切换到 Realm TLS/WS/WSS 隧道`); }
    if (entriesChanged || rangeChanged) {
      const ruleIds = uniquePositiveIds(rules.map((r) => r.id)), added = new Set(nextEntries.filter((h) => !prevEntries.includes(h)));
      for (const hid of nextEntries) {
        const ch = hostById.get(hid), ep = combineHostPortPolicyWithRange(ch, nextStart, nextEnd);
        for (const r of rules) {
          const sp = Number(r.sourcePort || 0); if (sp <= 0) continue;
          if (!isPortAllowedByPolicy(sp, ep)) throw new Error(`规则「${r.name || `#${r.id}`}」的入口端口 ${sp} 不在更新后的允许范围（${describePortPolicy(ep)}）内`);
          if (added.has(hid) && await db.isPortUsedOnHost(hid, sp, ruleIds, String(r.protocol || "both"), undefined, false)) throw new Error(`规则 ${r.name || `#${r.id}`} 的入口端口 ${sp} 在入口主机「${ch?.name || `#${hid}`}」已被占用`);
        }
      }
    }
    const nextEgId = await syncInternalEntryGroup(input.id, current.entryGroupId, nextEntries, Number(current.userId || ctx.user.id));
    const patch: Record<string, any> = {
      entryGroupId: nextEgId, exitGroupId: null, entryHostId: nextEntryId, exitHostId: nextExitId, mode: nextMode, listenPort: nextListenPort, connectHost: null, networkType: nextNet, loadBalanceEnabled: nextLbOn, loadBalanceStrategy: nextLbStrat,
      ...(input.certDomain !== undefined ? { certDomain: nextCertDomain } : {}), ...(netChanged ? { lastLatencyMs: null, lastTestStatus: null, lastTestMessage: null, lastTestAt: null } : {}),
      ...(input.rateLimitMbps !== undefined ? { rateLimitMbps: nextRate } : {}), ...(input.trafficMultiplier !== undefined ? { trafficMultiplier: normalizeTrafficMultiplier(input.trafficMultiplier) } : {}), ...(keyChanged ? { isRunning: false } : {}),
    };
    for (const k of DIRECT_UPDATE_KEYS) if (input[k] !== undefined) patch[k] = input[k];
    await db.updateTunnel(input.id, patch as any);
    if (Number(current.entryGroupId || 0) > 0 && Number(current.entryGroupId || 0) !== Number(nextEgId || 0)) await cleanupInternalEntryGroup(current.entryGroupId);
    if (nextExtras.length > 0) await hopRepo.replaceTunnelExitNodes(input.id, nextExtras); else await hopRepo.clearTunnelExitNodes(input.id);
    await hopRepo.createTunnelHops(input.id, [{ hostId: nextEntryId, listenPort: 0, connectHost: null }, { hostId: nextExitId, listenPort: nextListenPort, connectHost: null }]);
    const perRuleExit = needsPerRuleTunnelExitPort(nextMode);
    const realmOut = perRuleExit && rules.some((r) => { const p = Number(r.tunnelExitPort || 0); return p <= 0 || p === nextListenPort || !isPortAllowedByPolicy(p, exitPolicy); });
    const reenabled = !dbBool(current.isEnabled, true) && nextEnabled;
    if (entriesChanged || exitsChanged || nextListenPort !== curPort || nextMode !== current.mode || realmOut || (reenabled && perRuleExit)) {
      const prevRuleExitPort = new Map<string, number>();
      if (perRuleExit && exitHostChanged && rules.length > 0) {
        const prevMaps = await hopRepo.getForwardRuleTunnelExitsByRuleIds(rules.map((r) => Number(r.id))) as any[];
        for (const m of prevMaps) {
          const k = `${Number(m.ruleId)}:${Number(m.exitHostId)}`, p = Number(m.tunnelExitPort || 0);
          if (p > 0) prevRuleExitPort.set(k, p);
        }
      }
      for (const r of rules) {
        let ruleExitPort = nextListenPort;
        if (perRuleExit) {
          const ex = exitHostChanged ? Number(prevRuleExitPort.get(`${Number(r.id)}:${nextExitId}`) || 0) : Number(r.tunnelExitPort || 0);
          const blocked = reenabled && ex > 0 && isHostPortExternallyOccupied(nextExitId, ex, "both");
          const rr = await hopRepo.reserveTunnelExitPort({ hostId: nextExitId, preferredStart: exitHost?.portRangeStart, preferredEnd: exitHost?.portRangeEnd, currentPort: (ex > 0 && ex !== nextListenPort && !blocked) ? ex : 0, reservedPorts: blocked ? [ex] : undefined, excludeRuleIds: [Number(r.id)], excludeTunnelId: undefined, protocol: "both" });
          if (!rr) throw new Error(isJustForwardTunnelProtocol(nextMode) ? "出口主机已无可用 JustForward 隧道规则端口" : "出口主机已无可用 Realm 隧道规则端口");
          held.push(rr); ruleExitPort = rr.port;
        }
        await db.updateForwardRule(Number(r.id), { hostId: nextEntryId, forwardType: "gost", ...(disallowsUdp && String(r.protocol || "").trim().toLowerCase() !== "tcp" ? { protocol: "tcp" } : {}), tunnelExitPort: ruleExitPort, isRunning: false } as any);
      }
      if (nextExtras.length > 0 && rules.length > 0) { if (reenabled && perRuleExit) await hopRepo.clearForwardRuleTunnelExitsByTunnel(input.id); await hopRepo.reconcileTunnelRuleExitMappings(input.id); }
      else if (!nextExtras.length) await hopRepo.clearForwardRuleTunnelExitsByTunnel(input.id);
    }
    const affected = uniquePositiveIds([...prevEntries, ...prevExits, ...nextEntries, ...nextExits, ...rules.map((r) => r.hostId)]);
    await afterDatabaseCommit(async () => { if (keyChanged) clearTunnelTransientState(input.id); else clearTunnelRuntimeStatus(input.id); tunnelQueryCache.clear(); pushTunnelHostRefreshes(affected, "tunnel-updated"); });
    const updated = await db.getTunnelById(input.id);
    return { success: true, reset: keyChanged, syncedRuleCount: keyChanged ? rules.length : 0, tunnel: updated ? (await hydrateTunnelsForResponse([updated], await getLinkAccessScope(ctx.user)))[0] || null : null };
  }))),
  deleteImpact: adminProcedure.input(z.object({ id: z.number() })).query(async ({ input }) => { if (!await db.getTunnelById(input.id)) throw new Error("隧道不存在"); return getTunnelDeleteImpact(input.id); }),
  delete: adminProcedure.input(z.object({ id: z.number().int().positive(), confirmRules: z.boolean().optional(), migrateToTunnelId: z.number().int().positive().optional() })).mutation(({ input }) => withKeyedTaskLock(`tunnel:${input.id}`, async () => {
    const tunnel = await db.getTunnelById(input.id) as any; if (!tunnel) throw new Error("隧道不存在");
    const impact = await getTunnelDeleteImpact(input.id);
    const finishDelete = (hostIds: number[], reason: string, extraClearTid?: number) => {
      clearTunnelTransientState(input.id, true); if (extraClearTid) clearTunnelRuntimeStatus(extraClearTid);
      displayQueries.invalidate(); tunnelQueryCache.clear(); pushTunnelHostRefreshes(uniquePositiveIds(hostIds), reason);
    };
    if (input.migrateToTunnelId !== undefined) {
      if (input.migrateToTunnelId === input.id) throw new Error("目标迁移隧道不能是当前要删除的隧道");
      const target = await db.getTunnelById(input.migrateToTunnelId) as any;
      if (!target) throw new Error("目标迁移隧道不存在");
      if (!dbBool(target.isEnabled, true)) throw new Error("目标迁移隧道已停用，请先启用后再迁移");
      const [srcEntries, dstEntries, dstExits, srcExits, srcHops, dstHops] = await Promise.all([hopRepo.resolveTunnelEntryHostIds(tunnel), hopRepo.resolveTunnelEntryHostIds(target), hopRepo.getTunnelExitNodes(Number(target.id)), hopRepo.getTunnelExitNodes(Number(tunnel.id)), db.getTunnelHops(input.id), db.getTunnelHops(Number(target.id))]);
      const dstEntryId = dstEntries[0] || Number(target.entryHostId), dstExitId = Number(target.exitHostId), dstPort = Number(target.listenPort || 0);
      const dstEntryById = new Map<number, any>((await db.getHostsByIds(dstEntries) as any[]).map((h) => [Number(h.id), h]));
      if (!dstEntryById.has(dstEntryId)) throw new Error("目标隧道的入口主机不存在");
      const rules = ((await db.getForwardRulesByTunnel(input.id)) as any[]).filter((r) => !dbBool(r.pendingDelete)), migIds = uniquePositiveIds(rules.map((r) => r.id)), seenPorts = new Set<number>();
      for (const r of rules) {
        const p = Number(r.sourcePort || 0); if (seenPorts.has(p)) throw new Error(`迁移规则中存在重复入口端口 ${p}`); seenPorts.add(p);
        for (const hid of dstEntries) if (!isPortAllowedByPolicy(p, combineHostPortPolicyWithRange(dstEntryById.get(hid), target.portRangeStart, target.portRangeEnd))) throw new Error(`规则「${r.name}」的入口端口 ${p} 不在目标隧道入口主机允许范围内`);
      }
      const dstIsRealm = isRealmTunnelMode(target.mode), dstNeedsExitPort = needsPerRuleTunnelExitPort(target.mode), dstNoUdp = dstIsRealm && !realmTunnelSupportsUdp(target.mode);
      if (dstNoUdp) { const u = rules.find((r) => String(r.protocol || "").trim().toLowerCase() === "udp"); if (u) throw new Error(`规则「${u.name}」为纯 UDP 协议，无法迁移到 Realm TLS/WS/WSS 隧道`); }
      const dstExitHost = await db.getHostById(dstExitId);
      await db.withDatabaseTransaction(async () => {
        const held: HostPortReservation[] = []; await afterDatabaseTransactionSettled(() => releaseHostPortReservations(held));
        const resKeys = new Set<string>();
        for (const r of rules) {
          if (r.isEnabled === false || Number(r.isEnabled) === 0) continue;
          const p = Number(r.sourcePort || 0), proto = String(r.protocol || "both");
          for (const hid of dstEntries) {
            const k = `${hid}:${p}`;
            if (!resKeys.has(k)) { const er = tryReserveHostPort(hid, p, proto); if (!er) throw new Error(`目标隧道入口主机的端口 ${p} 已被占用，无法迁移规则「${r.name}」`); held.push(er); resKeys.add(k); }
            if (await db.isPortUsedOnHost(hid, p, migIds, proto, input.id)) throw new Error(`目标隧道入口主机的端口 ${p} 已被占用，无法迁移规则「${r.name}」`);
          }
        }
        for (const r of rules) await db.updateForwardRule(Number(r.id), { tunnelId: target.id, hostId: dstEntryId, forwardType: "gost", ...(dstNoUdp && String(r.protocol || "").trim().toLowerCase() !== "tcp" ? { protocol: "tcp" } : {}), tunnelExitPort: dstPort, isRunning: false } as any);
        await hopRepo.clearForwardRuleTunnelExitsByTunnel(input.id); await db.deleteTunnel(input.id);
        if (dstNeedsExitPort) {
          for (const r of rules) {
            const res = await hopRepo.reserveTunnelExitPort({ hostId: dstExitId, preferredStart: (dstExitHost as any)?.portRangeStart, preferredEnd: (dstExitHost as any)?.portRangeEnd, excludeRuleIds: migIds, protocol: "both" });
            if (!res) throw new Error(isJustForwardTunnelProtocol(target.mode) ? "目标隧道出口主机已无可用 JustForward 规则端口" : "目标隧道出口主机已无可用 Realm 规则端口");
            held.push(res); await db.updateForwardRule(Number(r.id), { tunnelExitPort: res.port } as any);
          }
        }
        if ((dstExits as any[]).length > 0 && rules.length > 0) await hopRepo.reconcileTunnelRuleExitMappings(Number(target.id));
        await cleanupInternalEntryGroup(tunnel.entryGroupId);
      });
      finishDelete([...srcEntries, tunnel.entryHostId, tunnel.exitHostId, ...(srcHops as any[]).map((h) => h.hostId), ...(srcExits as any[]).map((n) => n.hostId), ...dstEntries, target.entryHostId, dstExitId, ...(dstHops as any[]).map((h) => h.hostId), ...(dstExits as any[]).map((n) => n.hostId)], "tunnel-delete-migrated", target.id);
      appendPanelLog("info", `[Tunnel] deleted tunnel=${input.id} migratedRules=${rules.length} targetTunnel=${target.id}`);
      return { success: true, migratedRuleCount: rules.length };
    }
    if (impact.forwardRuleCount > 0 && !input.confirmRules) throw new Error(`此隧道仍有关联转发规则 ${impact.forwardRuleCount} 条，请选择迁移目标隧道或确认连同规则一并删除`);
    const [srcEntries, srcHops, srcExits, assocRules] = await Promise.all([hopRepo.resolveTunnelEntryHostIds(tunnel), db.getTunnelHops(input.id), hopRepo.getTunnelExitNodes(input.id), db.getForwardRulesByTunnel(input.id)]);
    let delRes: { deletedRuleCount?: number; affectedHostIds?: number[] } | undefined;
    await db.withDatabaseTransaction(async () => { delRes = await db.deleteTunnel(input.id); await cleanupInternalEntryGroup(tunnel.entryGroupId); });
    finishDelete([...srcEntries, tunnel.entryHostId, tunnel.exitHostId, ...(srcHops as any[]).map((h) => h.hostId), ...(srcExits as any[]).map((n) => n.hostId), ...(assocRules as any[]).map((r) => r.hostId), ...(delRes?.affectedHostIds || [])], "tunnel-deleted");
    appendPanelLog("info", `[Tunnel] deleted tunnel=${input.id} deletedRules=${impact.forwardRuleCount}`);
    return { success: true, migratedRuleCount: 0 };
  })),
  test: adminProcedure.input(z.object({ id: z.number(), entryHostId: z.number().int().positive().optional(), exitHostId: z.number().int().positive().optional() })).mutation(({ input }) => withKeyedTaskLock(`tunnel:${input.id}`, async () => {
    const tunnel = await db.getTunnelById(input.id); if (!tunnel) throw new Error("Tunnel not found");
    await requireTunnelProtocolEnabled(tunnel);
    const [entryHostIds, extraExits, tunnelHops] = await Promise.all([hopRepo.resolveTunnelEntryHostIds(tunnel), hopRepo.getTunnelExitNodes(Number(tunnel.id)), db.getTunnelHops(tunnel.id)]);
    const enabledExtras = (extraExits as any[]).filter((n) => dbBool(n.isEnabled, true));
    const allIds = uniquePositiveIds([...entryHostIds, tunnel.exitHostId, ...enabledExtras.map((n) => n.hostId), ...(tunnelHops as any[]).map((h) => h.hostId)]);
    const hostMap = new Map<number, any>((await db.getHostsByIds(allIds) as any[]).map((h) => [Number(h.id), h]));
    const entry = hostMap.get(entryHostIds[0] || Number(tunnel.entryHostId)), exit = hostMap.get(Number(tunnel.exitHostId));
    if (!entry) throw new Error("Entry Agent not found"); if (!exit) throw new Error("Exit Agent not found");
    const target = selectTunnelDialAddress(tunnel, exit); let targetPort = Number(tunnel.listenPort) || 0;
    if (targetPort <= 0) {
      const res = await hopRepo.reserveTunnelExitPort({ hostId: Number(tunnel.exitHostId), preferredStart: exit.portRangeStart, preferredEnd: exit.portRangeEnd, currentPort: 0, protocol: "both" });
      if (res) { try { targetPort = res.port; await db.updateTunnel(tunnel.id, { listenPort: targetPort, isRunning: false } as any); await pushTunnelEndpointRefresh(tunnel as any, "tunnel-test-port-repair"); } finally { res.release(); } }
    }
    if (!target || !targetPort) {
      const message = `TUNNEL_TEST_TARGET_INVALID target=${target || "-"} port=${targetPort || "-"}`;
      await db.updateTunnelTestResult(tunnel.id, { status: "failed", latencyMs: null, message });
      await db.insertTunnelLatencyStat({ tunnelId: tunnel.id, latencyMs: null, isTimeout: true }, { message });
      return { success: false, latencyMs: null, message };
    }
    const allExitEndpoints = [
      { hostId: Number(tunnel.exitHostId), listenPort: targetPort, connectHost: tunnel.connectHost ?? null, isEnabled: true, primary: true },
      ...enabledExtras.map((n) => ({ ...n, hostId: Number(n.hostId), listenPort: Number(n.listenPort || 0), connectHost: n.connectHost ?? null, primary: false })),
    ];
    let probeEntryIds = entryHostIds.filter((hid) => !hostTrafficExcluded(hostMap.get(hid)));
    let probeExits = allExitEndpoints.filter((ep) => !hostTrafficExcluded(hostMap.get(ep.hostId)));
    if (input.entryHostId) {
      if (!entryHostIds.includes(input.entryHostId)) throw new Error("所选入口主机不属于当前隧道");
      if (hostTrafficExcluded(hostMap.get(input.entryHostId))) throw new Error("所选入口主机月流量已达限，已在隧道中自动禁用");
      probeEntryIds = [input.entryHostId];
    }
    if (input.exitHostId) {
      const picked = allExitEndpoints.find((ep) => ep.hostId === input.exitHostId);
      if (!picked) throw new Error("所选出口主机不属于当前隧道");
      if (hostTrafficExcluded(hostMap.get(input.exitHostId))) throw new Error("所选出口主机月流量已达限，已在隧道中自动禁用");
      probeExits = [picked];
    }
    if (!probeEntryIds.length || !probeExits.length) {
      const message = "隧道入口或出口主机月流量已达限，已在隧道中自动禁用";
      await db.updateTunnelTestResult(tunnel.id, { status: "failed", latencyMs: null, message });
      await db.insertTunnelLatencyStat({ tunnelId: tunnel.id, latencyMs: null, isTimeout: true }, { message });
      return { success: false, latencyMs: null, message };
    }
    const primaryProbeExit = probeExits[0];
    const probeTunnel = {
      ...tunnel,
      entryHostId: probeEntryIds[0],
      exitHostId: primaryProbeExit.hostId,
      listenPort: primaryProbeExit.listenPort,
      connectHost: primaryProbeExit.connectHost,
      loadBalanceEnabled: probeExits.length > 1 ? tunnel.loadBalanceEnabled : false,
    };
    const probes = planManualTunnelProbes({ tunnel: probeTunnel, hops: tunnelHops as any[], exits: probeExits.slice(1), entryHostIds: probeEntryIds, hosts: hostMap });
    const queued = await queueManualTunnelProbeBatch(tunnel, probes);
    for (const hid of new Set(probes.map((p) => p.fromHostId))) pushAgentRefresh(hid, "tunnel-selftest", { urgent: true });
    return queued;
  })),
});
