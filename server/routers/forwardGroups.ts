import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import * as db from "../db";
import { registerDatabaseCloseHook } from "../dbRuntime";
import { createQueryCache } from "../queryCache";
import { displayQueries } from "../displayQueryCache";
import { latencyHistoryQueryCache } from "../ruleLatencyQueryCache";
import { latencyChartBucketSeconds } from "../../shared/latencyHistory";
import { latencyHistoryWindowInput, resolveLatencyHistoryWindow } from "../latencyHistoryWindow";
import { createForwardGroupFromInput, deleteForwardGroupWithImpact, getForwardGroupDeleteImpact, runForwardGroupChainSelfTest, updateForwardGroupFromInput } from "../services/forwardGroupService";
import { withKeyedTaskLock } from "../keyedTaskLock";
import { EXIT_GROUP_STRATEGIES } from "../../shared/exitStrategy";
import { FORWARD_TYPES, JUSTFORWARD_TCP_MODES } from "../../shared/forwardTypes";
import { MAX_FORWARD_GROUP_MEMBERS } from "../../shared/forwardGroup";
import { portForwardToolPreflight } from "../portForwardToolPreflight";
import { appendPanelLog } from "../_core/panelLogger";
import { getLinkAccessScope, visibleForwardGroupMemberIds, type LinkAccessScope } from "../linkAccessView";
import { buildForwardGroupAvailabilitySummaryIndex, publicLinkAvailabilitySummary, type LinkAvailabilitySummaryIndex } from "../linkAvailabilitySummary";

const forwardGroupQueryCache = createQueryCache(300);
registerDatabaseCloseHook(() => forwardGroupQueryCache.clear());
const forwardTypeSchema = z.enum(FORWARD_TYPES);
const justforwardTcpModeSchema = z.enum(JUSTFORWARD_TCP_MODES);
const memberSchema = z.object({ memberType: z.enum(["host", "tunnel"]), hostId: z.number().nullable().optional(), tunnelId: z.number().nullable().optional(), connectHost: z.string().max(253).nullable().optional(), priority: z.number().int().min(0).optional(), isEnabled: z.boolean().optional() });
const baseSchema = z.object({
  name: z.string().min(1).max(128), remark: z.string().max(255).nullable().optional(), groupMode: z.literal("port").default("port"), exitStrategy: z.enum(EXIT_GROUP_STRATEGIES).optional().default("round_robin"),
  entryGroupId: z.null().optional(), groupType: z.literal("host").default("host"), protocol: z.enum(["tcp", "udp", "both"]).optional().default("both"), forwardType: forwardTypeSchema.optional().default("iptables"), justforwardTcpMode: justforwardTcpModeSchema.optional().default("sockmap"),
  proxyProtocolReceive: z.boolean().optional(), proxyProtocolSend: z.boolean().optional(), proxyProtocolExitReceive: z.boolean().optional(), proxyProtocolExitSend: z.boolean().optional(), proxyProtocolVersion: z.number().int().min(1).max(2).optional(),
  tcpFastOpen: z.boolean().optional(), zeroCopy: z.boolean().optional(), udpOverTcp: z.boolean().optional(), udpOverTcpPort: z.number().int().min(0).max(65535).nullable().optional(),
  failoverEnabled: z.boolean().optional(), failoverStrategy: z.enum(["fallback", "round_robin", "random", "ip_hash"]).optional(),
  failoverTargets: z.array(z.object({ targetIp: z.string().min(1).max(253), targetPort: z.number().int().min(1).max(65535) })).max(10).optional(),
  domain: z.string().max(255).nullable().optional(), recordType: z.enum(["A", "AAAA", "BOTH", "CNAME"]).default("A"), failoverSeconds: z.number().int().min(10).max(3600).default(60), recoverSeconds: z.number().int().min(10).max(3600).default(120),
  rateLimitMbps: z.number().int().min(0).max(1_000_000).optional().default(0), trafficMultiplier: z.number().int().min(1).max(5000).optional().default(100),
  portRangeStart: z.number().int().min(1).max(65535).nullable().optional(), portRangeEnd: z.number().int().min(1).max(65535).nullable().optional(),
  chinaHealthCheckEnabled: z.boolean().default(false), chinaHealthCheckTarget: z.string().max(253).nullable().optional(), autoFailback: z.boolean().default(false), isEnabled: z.boolean().default(true),
  members: z.array(memberSchema).min(1, "请至少选择 1 台入口主机").max(MAX_FORWARD_GROUP_MEMBERS, `端口转发最多支持 ${MAX_FORWARD_GROUP_MEMBERS} 台入口主机`),
});
// Partial patch schema without .default() so omitted fields never overwrite existing persisted values.
const updateFieldsSchema = z.object({
  id: z.number().int().positive(),
  name: z.string().min(1).max(128).optional(), remark: z.string().max(255).nullable().optional(), groupMode: z.literal("port").optional(), exitStrategy: z.enum(EXIT_GROUP_STRATEGIES).optional(),
  entryGroupId: z.null().optional(), groupType: z.literal("host").optional(), protocol: z.enum(["tcp", "udp", "both"]).optional(), forwardType: forwardTypeSchema.optional(), justforwardTcpMode: justforwardTcpModeSchema.optional(),
  proxyProtocolReceive: z.boolean().optional(), proxyProtocolSend: z.boolean().optional(), proxyProtocolExitReceive: z.boolean().optional(), proxyProtocolExitSend: z.boolean().optional(), proxyProtocolVersion: z.number().int().min(1).max(2).optional(),
  tcpFastOpen: z.boolean().optional(), zeroCopy: z.boolean().optional(), udpOverTcp: z.boolean().optional(), udpOverTcpPort: z.number().int().min(0).max(65535).nullable().optional(),
  failoverEnabled: z.boolean().optional(), failoverStrategy: z.enum(["fallback", "round_robin", "random", "ip_hash"]).optional(),
  failoverTargets: z.array(z.object({ targetIp: z.string().min(1).max(253), targetPort: z.number().int().min(1).max(65535) })).max(10).optional(),
  domain: z.string().max(255).nullable().optional(), recordType: z.enum(["A", "AAAA", "BOTH", "CNAME"]).optional(), failoverSeconds: z.number().int().min(10).max(3600).optional(), recoverSeconds: z.number().int().min(10).max(3600).optional(),
  rateLimitMbps: z.number().int().min(0).max(1_000_000).optional(), trafficMultiplier: z.number().int().min(1).max(5000).optional(),
  portRangeStart: z.number().int().min(1).max(65535).nullable().optional(), portRangeEnd: z.number().int().min(1).max(65535).nullable().optional(),
  chinaHealthCheckEnabled: z.boolean().optional(), chinaHealthCheckTarget: z.string().max(253).nullable().optional(), autoFailback: z.boolean().optional(), isEnabled: z.boolean().optional(),
  members: z.array(memberSchema).min(1, "请至少选择 1 台入口主机").max(MAX_FORWARD_GROUP_MEMBERS, `端口转发最多支持 ${MAX_FORWARD_GROUP_MEMBERS} 台入口主机`).optional(),
}).strict();

async function assertGroupAccess(groupId: number, user: { id: number; role: string }, opts: { allowNull?: boolean; silentUnauthorized?: boolean } = {}) {
  const group = await db.getForwardGroupById(groupId) as any;
  if (!group) { if (opts.allowNull) return null; throw new Error("转发组不存在"); }
  if (user.role !== "admin" && Number(group.userId) !== Number(user.id) && !(await db.checkUserForwardGroupPermission(user.id, groupId))) {
    if (opts.silentUnauthorized) return null;
    throw new Error("无权访问此转发组");
  }
  return group;
}
const attachAvail = (groups: any[], idx: LinkAvailabilitySummaryIndex, s: LinkAccessScope | null) => groups.map((g) => ({ ...g, availability: publicLinkAvailabilitySummary(idx.groupAvailabilityById.get(Number(g.id)), visibleForwardGroupMemberIds(g, s)) }));
async function hydrateGroups(groups: any[], s: LinkAccessScope | null, userId: number) {
  const ids = new Set(groups.map((g) => Number(g.id))), relatedIds = Array.from(new Set(groups.map((g) => Number(g.entryGroupId || 0)).filter((id) => id > 0 && !ids.has(id))));
  const supporting = relatedIds.length ? await db.getForwardGroups(undefined, { includeRuntime: false, ids: relatedIds }) as any[] : [];
  const idx = await buildForwardGroupAvailabilitySummaryIndex(groups, supporting);
  const hydrate = (rows: any[]) => { const w = attachAvail(rows, idx, s); return s ? db.filterForwardGroupFieldsForUse(w, s, userId) : w; };
  return { visibleGroups: hydrate(groups), visibleSupporting: hydrate(s ? supporting.filter((g) => s.groupIds.has(Number(g?.id || 0))) : supporting), hasSupporting: supporting.length > 0 };
}
const withGroupLock = <T>(id: number, fn: () => Promise<T>) => withKeyedTaskLock(`forward-group:${id}`, fn);
export function parseForwardGroupFailoverTargets(raw: unknown): Array<{ targetIp: string; targetPort: number }> {
  let list: unknown = raw;
  if (typeof raw === "string") {
    try { list = JSON.parse(raw); } catch { return []; }
  }
  if (!Array.isArray(list)) return [];
  return list
    .map((t: any) => ({ targetIp: String(t?.targetIp || "").trim(), targetPort: Math.floor(Number(t?.targetPort || 0)) }))
    .filter((t) => t.targetIp.length > 0 && t.targetIp.length <= 253 && Number.isInteger(t.targetPort) && t.targetPort >= 1 && t.targetPort <= 65535)
    .slice(0, 10);
}

export const forwardGroupsRouter = router({
  toolPreflight: adminProcedure.input(z.object({ hostIds: z.array(z.number().int().positive()).max(MAX_FORWARD_GROUP_MEMBERS).default([]), forwardType: forwardTypeSchema })).query(async ({ input }) => {
    const ids = Array.from(new Set<number>(input.hostIds));
    const hosts = ids.length ? (await db.getHostsByIds(ids) as any[]) : [];
    return portForwardToolPreflight(hosts, input.forwardType);
  }),
  list: protectedProcedure.query(async ({ ctx }) => {
    const [all, s] = await Promise.all([db.getForwardGroups(undefined, { includeRuntime: true }) as Promise<any[]>, getLinkAccessScope(ctx.user)]);
    const groups = all.filter((g: any) => String(g.groupMode || "") === "port"), idx = await buildForwardGroupAvailabilitySummaryIndex(groups);
    if (!s) return attachAvail(groups, idx, null);
    const visIds = s.useGroupIds || s.groupIds;
    return db.filterForwardGroupFieldsForUse(attachAvail(groups.filter((g: any) => visIds.has(Number(g.id))), idx, s), s, ctx.user.id);
  }),
  options: protectedProcedure.query(async ({ ctx }) => {
    const s = await getLinkAccessScope(ctx.user), allowed = s ? Array.from(s.useGroupIds || s.groupIds) : undefined;
    const { visibleGroups, visibleSupporting, hasSupporting } = await hydrateGroups(await db.getForwardGroupOptions(allowed) as any[], s, ctx.user.id);
    if (!s || !hasSupporting) return visibleGroups;
    const byId = new Map(visibleSupporting.map((g: any) => [Number(g.id), g]));
    return visibleGroups.map((g: any) => { const eg = Number(g?.entryGroupId || 0) > 0 ? byId.get(Number(g.entryGroupId)) : null; return eg ? { ...g, entryGroup: eg } : g; });
  }),
  listPage: protectedProcedure.input(z.object({ page: z.number().int().positive().max(100_000).default(1), pageSize: z.number().int().min(1).max(100).default(12), groupMode: z.literal("port").default("port"), search: z.string().trim().max(200).optional().default("") })).query(async ({ input, ctx }) => {
    const s = await getLinkAccessScope(ctx.user), result = await db.getForwardGroupsPage({ ...input, allowedGroupIds: s ? Array.from(s.useGroupIds || s.groupIds) : undefined });
    const { visibleGroups, visibleSupporting } = await hydrateGroups(result.items as any[], s, ctx.user.id), ids = visibleGroups.map((g: any) => Number(g.id)).sort((a, b) => a - b);
    const traffic = await displayQueries.get(ctx.user, "groups.traffic", [ids, Math.floor((Date.now() + 8 * 3600_000) / 86_400_000)], () => db.getForwardGroupTrafficSummaries(ids, ctx.user.role === "admin" ? undefined : ctx.user.id));
    return { ...result, items: visibleGroups.map((g: any) => ({ ...g, trafficSummary: traffic.get(Number(g.id)) })), relatedGroups: visibleSupporting };
  }),
  reorderGroups: adminProcedure.input(z.object({ groupMode: z.literal("port").default("port"), ids: z.array(z.number().int().positive()).min(1).max(2000), startIndex: z.number().int().min(0).max(1_000_000).optional().default(0) })).mutation(async ({ input }) => { await db.reorderForwardGroups(input.groupMode, input.ids, input.startIndex); return { success: true }; }),
  probeStatistics: protectedProcedure.input(z.object({ groupId: z.number().int().positive(), ...latencyHistoryWindowInput })).query(async ({ input, ctx }) => {
    const g = await assertGroupAccess(input.groupId, ctx.user);
    if (String(g.groupMode || "failover") !== "chain") throw new Error("仅转发链支持链路探测统计");
    const w = resolveLatencyHistoryWindow(input);
    return (w.longHistory ? latencyHistoryQueryCache : forwardGroupQueryCache).get(`groupProbeStatistics:${ctx.user.id}:${input.groupId}:${w.cacheKey}`, w.cacheOptions, () => db.getProbeCounterStatistics("forwardGroup", input.groupId, w.since, w.until));
  }),
  latencySeries: protectedProcedure.input(z.object({ groupId: z.number(), ...latencyHistoryWindowInput })).query(async ({ input, ctx }) => {
    const g = await assertGroupAccess(input.groupId, ctx.user);
    if (String(g.groupMode || "failover") !== "chain") throw new Error("仅转发链支持链路延迟图表");
    const w = resolveLatencyHistoryWindow(input);
    const rows = await (w.longHistory ? latencyHistoryQueryCache : forwardGroupQueryCache).get(`groupLatencySeries:${ctx.user.id}:${input.groupId}:${w.cacheKey}`, w.cacheOptions, () => db.getForwardGroupLatencySeries(input.groupId, { ...w, bucketSeconds: latencyChartBucketSeconds(w.hours) }));
    return ctx.user.role === "admin" ? rows : (rows as any[]).map(({ seriesLabel: _, ...r }) => r);
  }),
  latestTest: protectedProcedure.input(z.object({ groupId: z.number(), includeActive: z.boolean().optional().default(true) })).query(async ({ input, ctx }) => (await assertGroupAccess(input.groupId, ctx.user, { allowNull: true, silentUnauthorized: true })) ? (await db.getLatestForwardGroupTest(input.groupId, { includeActive: input.includeActive })) || null : null),
  test: adminProcedure.input(z.object({ groupId: z.number() })).mutation(async ({ input, ctx }) => {
    const g = await assertGroupAccess(input.groupId, ctx.user);
    if (String(g.groupMode || "failover") !== "chain") throw new Error("仅转发链支持链路自测");
    return runForwardGroupChainSelfTest(input.groupId);
  }),
  events: adminProcedure.input(z.object({ groupId: z.number(), limit: z.number().int().min(1).max(200).default(50) })).query(({ input }) => db.getForwardGroupEvents(input.groupId, input.limit)),
  create: adminProcedure.input(baseSchema).mutation(async ({ input, ctx }) => ({ id: await createForwardGroupFromInput(input, ctx.user.id) })),
  update: adminProcedure.input(baseSchema.extend({ id: z.number() })).mutation(({ input }) => withGroupLock(input.id, async () => { const group = await updateForwardGroupFromInput(input.id, input); forwardGroupQueryCache.clear(); return { success: true, group }; })),
  updateFields: adminProcedure.input(updateFieldsSchema).mutation(({ input }) => withGroupLock(input.id, async () => {
    const ex = await db.getForwardGroupById(input.id) as any; if (!ex) throw new Error("转发资源不存在");
    const cur = Object.fromEntries(Object.keys(baseSchema.shape).filter((k) => ex[k] !== undefined && ex[k] !== null).map((k) => [k, ex[k]]));
    if (cur.failoverTargets !== undefined) cur.failoverTargets = parseForwardGroupFailoverTargets(cur.failoverTargets);
    const patch = Object.fromEntries(Object.entries(input).filter(([k, v]) => k !== "id" && v !== undefined));
    const group = await updateForwardGroupFromInput(input.id, baseSchema.parse({ ...cur, ...patch }));
    forwardGroupQueryCache.clear(); return { success: true, group };
  })),
  toggle: adminProcedure.input(z.object({ id: z.number().int().positive(), isEnabled: z.boolean() })).mutation(({ input }) => withGroupLock(input.id, () => db.setForwardGroupEnabled(input.id, input.isEnabled))),
  deleteImpact: adminProcedure.input(z.object({ id: z.number() })).query(async ({ input }) => { if (!await db.getForwardGroupById(input.id)) throw new Error("转发组不存在"); return getForwardGroupDeleteImpact(input.id); }),
  delete: adminProcedure.input(z.object({ id: z.number(), confirmRules: z.boolean().optional() })).mutation(({ input }) => withGroupLock(input.id, async () => { const res = await deleteForwardGroupWithImpact(input.id, input.confirmRules); forwardGroupQueryCache.clear(); return res; })),
  reorder: adminProcedure.input(z.object({ groupId: z.number(), memberIds: z.array(z.number()).min(1).max(MAX_FORWARD_GROUP_MEMBERS) })).mutation(({ input }) => withGroupLock(input.groupId, async () => { await db.reorderForwardGroupMembers(input.groupId, input.memberIds); await db.runForwardGroupFailover(input.groupId, { forcePriority: true, forceSync: true }); return { success: true }; })),
  resetTraffic: adminProcedure.input(z.object({ id: z.number().int().positive() })).mutation(({ input, ctx }) => withGroupLock(input.id, async () => { const res = await db.resetPortForwardResourceTraffic(input.id); appendPanelLog("info", `[ResourceTraffic] reset group=${input.id} actor=${ctx.user.id} rules=${res.ruleCount} scope=display-only`); return res; })),
  sync: adminProcedure.input(z.object({ id: z.number() })).mutation(({ input }) => withGroupLock(input.id, async () => { await db.syncForwardGroupRules(input.id); await db.runForwardGroupFailover(input.id, { forcePriority: true, forceSync: true }); return { success: true }; })),
  runFailover: adminProcedure.mutation(async () => { await db.runForwardGroupFailoverSweep({ manual: true }); return { success: true }; }),
});
