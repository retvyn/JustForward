import { randomUUID } from "node:crypto";
import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/context";
import * as db from "../db";
import { withKeyedTaskLock } from "../boundedCache";
import { displayQueries } from "../displayQueryCache";
import { clearForwardGroupAutoHopLatencyState, latencyHistoryWindowInput, resolveLatencyHistoryWindow } from "../linkLatencyState";
import { latencyChartBucketSeconds } from "../../shared/diagnostics";
import { pushAgentRefresh } from "../agentEvents";
import { invalidateAgentDesiredStateCache } from "../agentHeartbeatRoute";
import { combinePortPolicies, describePortPolicy, isPortAllowedByPolicy, normalizePortRange, portPolicyFrom } from "../portReservations";
import { buildForwardGroupAvailabilitySummaryIndex, cachedLatencyQuery, clientRequestIdSchema, missingPortForwardToolMessage, pageInputShape, portForwardToolPreflight, publicLinkAvailabilitySummary, reorderInputShape, withApiIdempotency, type LinkAvailabilitySummaryIndex } from "./helpers";
import { EXIT_GROUP_STRATEGIES, FORWARD_TYPES, isLoadBalanceStrategySupported, JUSTFORWARD_TCP_MODES, LOAD_BALANCE_STRATEGY_LABELS, normalizeForwardRuleProtocol, normalizeJustForwardTcpMode, TUNNEL_ENGINE_LABELS, type ForwardType, type JustForwardTcpMode, type LoadBalanceStrategy } from "../../shared/forwardTypes";
import { MAX_FORWARD_GROUP_MEMBERS } from "../../shared/forwardGroup";
import { normalizeTrafficMultiplier } from "../../shared/trafficMultiplier";
import { appendPanelLog } from "../_core/panelLogger";
import { getLinkAccessScope, visibleForwardGroupMemberIds, type LinkAccessScope } from "../linkAccessView";
import { optDate, rowBool, uniquePositiveIds } from "../repositories/repositoryUtils";

export type ForwardGroupMode = "port";
type ForwardGroupMemberRequest = { memberType: "host" | "tunnel"; hostId?: number | null; tunnelId?: number | null; connectHost?: string | null; priority?: number; isEnabled?: boolean };
type ForwardGroupInput = z.infer<typeof baseSchema>;
const fgHostIdsOf = (members: ForwardGroupMemberRequest[]) => uniquePositiveIds(members.filter((m) => m.memberType === "host").map((m) => m.hostId));
function normalizeMembers(members: ForwardGroupMemberRequest[]) {
  if (!Array.isArray(members) || members.length < 1 || members.length > MAX_FORWARD_GROUP_MEMBERS) throw new Error(`端口转发需要选择 1-${MAX_FORWARD_GROUP_MEMBERS} 台入口主机`);
  const seen = new Set<number>(), out: Array<{ memberType: "host"; hostId: number; tunnelId: null; connectHost: null; priority: number; isEnabled: boolean }> = [];
  for (const m of members) {
    if (m.memberType !== "host") throw new Error("端口转发仅支持选择主机");
    const hostId = Number(m.hostId || 0); if (!Number.isInteger(hostId) || hostId <= 0) throw new Error("请选择有效的入口主机");
    if (seen.has(hostId)) continue; seen.add(hostId);
    out.push({ memberType: "host", hostId, tunnelId: null, connectHost: null, priority: out.length, isEnabled: true });
  }
  if (!out.length) throw new Error("请至少选择 1 台入口主机");
  return out;
}
const memberSig = (ms: ForwardGroupMemberRequest[]) => ms.map((m, i) => ({ k: `${m.memberType}:${m.memberType === "host" ? Number(m.hostId || 0) : Number(m.tunnelId || 0)}`, e: m.isEnabled !== false && Number(m.isEnabled as any) !== 0 ? 1 : 0, p: Number(m.priority ?? i), c: String(m.connectHost || "").trim() })).sort((a, b) => a.p - b.p).map((m) => `${m.k}:${m.e}:${m.c}`).join("|");
async function normalizeGroupInput(input: ForwardGroupInput, userId?: number) {
  if (String(input.groupMode || "port") !== "port") throw new Error("仅支持端口转发模式，不支持转发链/转发组/入口组/出口组");
  if (input.entryGroupId) throw new Error("端口转发不支持入口组，请直接选择入口主机");
  const members = normalizeMembers(input.members), { portRangeStart, portRangeEnd } = normalizePortRange(input.portRangeStart, input.portRangeEnd), protocol = normalizeForwardRuleProtocol(input.protocol, "both");
  if (input.forwardType && !(FORWARD_TYPES as readonly string[]).includes(input.forwardType)) throw new Error("不支持的转发方式，仅支持 JustForward、iptables、nftables、realm、socat、gost");
  const forwardType: ForwardType = (input.forwardType as ForwardType | undefined) || "iptables", justforwardTcpMode: JustForwardTcpMode = normalizeJustForwardTcpMode(input.justforwardTcpMode);
  const hostById = new Map<number, any>((await db.getHostsByIds(uniquePositiveIds(members.map((m) => m.hostId))) as any[]).map((h) => [Number(h.id), h]));
  const validHosts = members.map((m) => hostById.get(Number(m.hostId)));
  if (validHosts.some((h) => !h)) throw new Error("所选入口主机不存在");
  const groupRangePolicy = portPolicyFrom({ portRangeStart, portRangeEnd });
  const effectivePolicy = combinePortPolicies(...validHosts.map((host) => { const p = combinePortPolicies(portPolicyFrom(host), groupRangePolicy); if (p.denyAll) throw new Error(`端口范围 ${portRangeStart}-${portRangeEnd} 与入口主机「${host?.name || `#${host?.id}`}」允许端口无交集`); return p; }));
  if (effectivePolicy.denyAll) throw new Error(portRangeStart != null && portRangeEnd != null ? `端口范围 ${portRangeStart}-${portRangeEnd} 与所选入口主机的共同允许端口无交集` : "所选入口主机之间没有共同可用的端口区间");
  if (input.isEnabled !== false) { const msg = missingPortForwardToolMessage(portForwardToolPreflight(validHosts, forwardType), forwardType); if (msg) throw new Error(msg); }
  const ppOk = protocol !== "udp" && (forwardType === "gost" || forwardType === "realm" || forwardType === "justforward");
  const commonData = { name: input.name, remark: input.remark?.trim() || null, groupMode: "port" as const, exitStrategy: "round_robin" as const, entryGroupId: null, groupType: "host" as const, protocol, forwardType, justforwardTcpMode, failoverRuntimeInheritanceEnabled: true, proxyProtocolReceive: ppOk && !!input.proxyProtocolReceive, proxyProtocolSend: ppOk && !!input.proxyProtocolSend, proxyProtocolExitReceive: false, proxyProtocolExitSend: false, proxyProtocolVersion: ppOk && Number(input.proxyProtocolVersion) === 2 ? 2 : 1, tcpFastOpen: false, zeroCopy: false, udpOverTcp: false, udpOverTcpPort: null, failoverEnabled: false, failoverStrategy: "fallback", failoverTargets: null, domain: null, recordType: "A" as const, rateLimitMbps: Math.max(0, Math.floor(Number(input.rateLimitMbps) || 0)), trafficMultiplier: normalizeTrafficMultiplier(input.trafficMultiplier), portRangeStart, portRangeEnd, failoverSeconds: input.failoverSeconds, recoverSeconds: input.recoverSeconds, chinaHealthCheckEnabled: false, chinaHealthCheckTarget: null, telegramSwitchNotifyEnabled: false, ddnsAutoResolveEnabled: false, autoFailback: false, isEnabled: input.isEnabled };
  return { data: { ...commonData, ...(userId ? { userId } : {}) }, createData: { ...commonData, sourcePort: 1, protocol, targetIp: "0.0.0.0", targetPort: 1, userId }, members, effectivePolicy };
}
async function updateGroupFromInput(id: number, input: ForwardGroupInput) {
  const existing = await db.getForwardGroupById(id) as any; if (!existing) throw new Error("转发资源不存在");
  const n = await normalizeGroupInput(input, Number(existing.userId)), desiredEnabled = !!n.data.isEnabled, enabledChanged = !!existing.isEnabled !== desiredEnabled;
  const existingMembers = (existing?.members || []) as ForwardGroupMemberRequest[], membersChanged = memberSig(existingMembers) !== memberSig(n.members);
  const portRangeChanged = (existing?.portRangeStart ?? null) !== (n.data.portRangeStart ?? null) || (existing?.portRangeEnd ?? null) !== (n.data.portRangeEnd ?? null);
  const forwardTypeChanged = String(existing?.forwardType || "") !== String(n.data.forwardType || "");
  if (portRangeChanged || membersChanged || forwardTypeChanged) {
    const nextFt = n.data.forwardType, checkStrat = nextFt === "gost" || nextFt === "realm" || nextFt === "justforward";
    for (const rule of ((await db.getForwardGroupTemplateRules(id)) as any[]).filter((r) => !rowBool(r?.pendingDelete))) {
      if (portRangeChanged || membersChanged) {
        const sp = Number(rule.sourcePort || 0);
        if (sp > 0 && !isPortAllowedByPolicy(sp, n.effectivePolicy)) throw new Error(`规则「${rule.name || `#${rule.id}`}」的入口端口 ${sp} 不在更新后的允许范围（${describePortPolicy(n.effectivePolicy)}）内`);
      }
      if (checkStrat && rowBool(rule.failoverEnabled) && !isLoadBalanceStrategySupported(nextFt, rule.failoverStrategy || "fallback")) {
        const lbl = LOAD_BALANCE_STRATEGY_LABELS[String(rule.failoverStrategy || "") as LoadBalanceStrategy] || String(rule.failoverStrategy || "");
        throw new Error(`规则「${rule.name || `#${rule.id}`}」使用了「${lbl}」策略，${TUNNEL_ENGINE_LABELS[nextFt]} 引擎不支持该策略，请先修改规则负载策略`);
      }
    }
  }
  const rateLimitChanged = Number(existing?.rateLimitMbps || 0) !== Number(n.data.rateLimitMbps || 0);
  const previousHostIds = fgHostIdsOf(existingMembers), affectedHostIds = uniquePositiveIds([...previousHostIds, ...fgHostIdsOf(n.members)]);
  const notifyHosts = (reason: string) => { for (const hid of affectedHostIds) { invalidateAgentDesiredStateCache(hid); pushAgentRefresh(hid, reason, { urgent: true }); } };
  const persist = async (opts: { deferRefresh?: boolean; skipMemberSync?: boolean } = {}) => {
    await db.updateForwardGroup(id, { ...n.data, isEnabled: enabledChanged ? !!existing.isEnabled : desiredEnabled } as any, { skipSync: true });
    if (membersChanged) await db.replaceForwardGroupMembers(id, n.members as any, { skipSync: enabledChanged || opts.skipMemberSync, deferRefresh: opts.deferRefresh });
  };
  if (!enabledChanged) {
    await db.withForwardGroupSyncTransaction(id, () => persist({ deferRefresh: true, skipMemberSync: true }), { preserveRuntime: true });
    if (rateLimitChanged) await db.refreshForwardGroupRuntime(id, "forward-group-rate-limit-updated");
    notifyHosts("port-forward-updated"); return db.getForwardGroupById(id);
  }
  await persist(); await db.setForwardGroupEnabled(id, desiredEnabled);
  if (membersChanged) await db.refreshForwardGroupReferences(id, { reason: "port-group-members-and-state-updated", previousHostIds });
  notifyHosts("port-forward-state-updated"); return db.getForwardGroupById(id);
}
async function getDeleteImpact(groupId: number) {
  const tpl = ((await db.getForwardGroupTemplateRules(groupId)) as any[]).filter((r) => !r.pendingDelete), children = ((await db.getForwardGroupChildRules(groupId)) as any[]).filter((r) => !r.pendingDelete);
  return { templateRuleCount: tpl.length, childRuleCount: children.length, forwardRuleCount: tpl.length + children.length, forwardRules: [...tpl, ...children].slice(0, 8).map((r) => ({ id: Number(r.id), name: String(r.name || `规则 #${r.id}`), sourcePort: Number(r.sourcePort || 0), targetIp: String(r.targetIp || ""), targetPort: Number(r.targetPort || 0), managed: !r.isForwardGroupTemplate })) };
}
const forwardTypeSchema = z.enum(FORWARD_TYPES), justforwardTcpModeSchema = z.enum(JUSTFORWARD_TCP_MODES), portOpt = z.number().int().min(1).max(65535).nullable().optional(), optBool = () => z.boolean().optional();
const memberSchema = z.object({ memberType: z.enum(["host", "tunnel"]), hostId: z.number().nullable().optional(), tunnelId: z.number().nullable().optional(), connectHost: z.string().max(253).nullable().optional(), priority: z.number().int().min(0).optional(), isEnabled: optBool() });
const membersArray = z.array(memberSchema).min(1, "请至少选择 1 台入口主机").max(MAX_FORWARD_GROUP_MEMBERS, `端口转发最多支持 ${MAX_FORWARD_GROUP_MEMBERS} 台入口主机`);
const rawFieldShapes = {
  remark: z.string().max(255).nullable().optional(), entryGroupId: z.null().optional(), proxyProtocolReceive: optBool(), proxyProtocolSend: optBool(), proxyProtocolExitReceive: optBool(), proxyProtocolExitSend: optBool(), proxyProtocolVersion: z.number().int().min(1).max(2).optional(),
  tcpFastOpen: optBool(), zeroCopy: optBool(), udpOverTcp: optBool(), udpOverTcpPort: z.number().int().min(0).max(65535).nullable().optional(), failoverEnabled: optBool(), failoverStrategy: z.enum(["fallback", "round_robin", "random", "ip_hash", "latency"]).optional(),
  failoverTargets: z.array(z.object({ targetIp: z.string().min(1).max(253), targetPort: z.number().int().min(1).max(65535) })).max(10).optional(),
  domain: z.string().max(255).nullable().optional(), portRangeStart: portOpt, portRangeEnd: portOpt, chinaHealthCheckTarget: z.string().max(253).nullable().optional(),
  name: z.string().min(1).max(128), groupMode: z.literal("port"), exitStrategy: z.enum(EXIT_GROUP_STRATEGIES), groupType: z.literal("host"), protocol: z.enum(["tcp", "udp", "both"]), forwardType: forwardTypeSchema, justforwardTcpMode: justforwardTcpModeSchema, recordType: z.enum(["A", "AAAA", "BOTH", "CNAME"]),
  failoverSeconds: z.number().int().min(10).max(3600), recoverSeconds: z.number().int().min(10).max(3600), rateLimitMbps: z.number().int().min(0).max(1_000_000), trafficMultiplier: z.number().int().min(1).max(5000), chinaHealthCheckEnabled: z.boolean(), autoFailback: z.boolean(), isEnabled: z.boolean(), members: membersArray,
};
const baseSchema = z.object({ ...rawFieldShapes, groupMode: rawFieldShapes.groupMode.default("port"), exitStrategy: rawFieldShapes.exitStrategy.optional().default("round_robin"), groupType: rawFieldShapes.groupType.default("host"), protocol: rawFieldShapes.protocol.optional().default("both"), forwardType: rawFieldShapes.forwardType.optional().default("iptables"), justforwardTcpMode: rawFieldShapes.justforwardTcpMode.optional().default("sockmap"), recordType: rawFieldShapes.recordType.default("A"), failoverSeconds: rawFieldShapes.failoverSeconds.default(60), recoverSeconds: rawFieldShapes.recoverSeconds.default(120), rateLimitMbps: rawFieldShapes.rateLimitMbps.optional().default(0), trafficMultiplier: rawFieldShapes.trafficMultiplier.optional().default(100), chinaHealthCheckEnabled: rawFieldShapes.chinaHealthCheckEnabled.default(false), autoFailback: rawFieldShapes.autoFailback.default(false), isEnabled: rawFieldShapes.isEnabled.default(true) });
const updateFieldsSchema = z.object(rawFieldShapes).partial().extend({ id: z.number().int().positive() }).strict();
async function assertGroupAccess(groupId: number, user: { id: number; role: string }, opts: { allowNull?: boolean; silentUnauthorized?: boolean } = {}) {
  const group = await db.getForwardGroupById(groupId) as any;
  if (!group) { if (opts.allowNull) return null; throw new Error("转发组不存在"); }
  if (user.role !== "admin" && Number(group.userId) !== Number(user.id) && !(await db.checkUserForwardGroupPermission(user.id, groupId))) { if (opts.silentUnauthorized) return null; throw new Error("无权访问此转发组"); }
  return group;
}
const attachAvail = (groups: any[], idx: LinkAvailabilitySummaryIndex, s: LinkAccessScope | null) => groups.map((g) => ({ ...g, availability: publicLinkAvailabilitySummary(idx.groupAvailabilityById.get(Number(g.id)), visibleForwardGroupMemberIds(g, s)) }));
async function hydrateGroups(groups: any[], s: LinkAccessScope | null, userId: number) {
  const ids = new Set(groups.map((g) => Number(g.id))), relatedIds = uniquePositiveIds(groups.map((g) => g.entryGroupId)).filter((id) => !ids.has(id));
  const supporting = relatedIds.length ? await db.getForwardGroups(undefined, { includeRuntime: false, ids: relatedIds }) as any[] : [];
  const idx = await buildForwardGroupAvailabilitySummaryIndex(groups, supporting);
  const hydrate = (rows: any[]) => { const w = attachAvail(rows, idx, s); return s ? db.filterForwardGroupFieldsForUse(w, s, userId) : w; };
  return { visibleGroups: hydrate(groups), visibleSupporting: hydrate(s ? supporting.filter((g) => s.groupIds.has(Number(g?.id || 0))) : supporting), hasSupporting: supporting.length > 0 };
}
const withGroupLock = <T>(id: number, fn: () => Promise<T>) => withKeyedTaskLock(`forward-group:${id}`, fn);
export function parseForwardGroupFailoverTargets(raw: unknown): Array<{ targetIp: string; targetPort: number }> {
  let list: unknown = raw;
  if (typeof raw === "string") { try { list = JSON.parse(raw); } catch { return []; } }
  return Array.isArray(list) ? list.map((t: any) => ({ targetIp: String(t?.targetIp || "").trim(), targetPort: Math.floor(Number(t?.targetPort || 0)) })).filter((t) => t.targetIp.length > 0 && t.targetIp.length <= 253 && Number.isInteger(t.targetPort) && t.targetPort >= 1 && t.targetPort <= 65535).slice(0, 10) : [];
}
const assertChainGroup = async (groupId: number, user: { id: number; role: string }, msg: string) => { const g = await assertGroupAccess(groupId, user); if (String(g.groupMode || "failover") !== "chain") throw new Error(msg); return g; };
export const forwardGroupsRouter = router({
  toolPreflight: adminProcedure.input(z.object({ hostIds: z.array(z.number().int().positive()).max(MAX_FORWARD_GROUP_MEMBERS).default([]), forwardType: forwardTypeSchema })).query(async ({ input }) => { const ids = uniquePositiveIds(input.hostIds); return portForwardToolPreflight(ids.length ? (await db.getHostsByIds(ids) as any[]) : [], input.forwardType); }),
  list: protectedProcedure.query(async ({ ctx }) => {
    const [all, s] = await Promise.all([db.getForwardGroups(undefined, { includeRuntime: true }) as Promise<any[]>, getLinkAccessScope(ctx.user)]), groups = all.filter((g: any) => String(g.groupMode || "") === "port"), idx = await buildForwardGroupAvailabilitySummaryIndex(groups);
    if (!s) return attachAvail(groups, idx, null);
    const visIds = s.useGroupIds || s.groupIds;
    return db.filterForwardGroupFieldsForUse(attachAvail(groups.filter((g: any) => visIds.has(Number(g.id))), idx, s), s, ctx.user.id);
  }),
  options: protectedProcedure.query(async ({ ctx }) => {
    const s = await getLinkAccessScope(ctx.user), { visibleGroups, visibleSupporting, hasSupporting } = await hydrateGroups(await db.getForwardGroupOptions(s ? Array.from(s.useGroupIds || s.groupIds) : undefined) as any[], s, ctx.user.id);
    if (!s || !hasSupporting) return visibleGroups;
    const byId = new Map(visibleSupporting.map((g: any) => [Number(g.id), g]));
    return visibleGroups.map((g: any) => { const eg = Number(g?.entryGroupId || 0) > 0 ? byId.get(Number(g.entryGroupId)) : null; return eg ? { ...g, entryGroup: eg } : g; });
  }),
  listPage: protectedProcedure.input(z.object({ ...pageInputShape, groupMode: z.literal("port").default("port"), search: z.string().trim().max(200).optional().default("") })).query(async ({ input, ctx }) => {
    const s = await getLinkAccessScope(ctx.user), result = await db.getForwardGroupsPage({ ...input, allowedGroupIds: s ? Array.from(s.useGroupIds || s.groupIds) : undefined }), { visibleGroups, visibleSupporting } = await hydrateGroups(result.items as any[], s, ctx.user.id), ids = visibleGroups.map((g: any) => Number(g.id)).sort((a, b) => a - b);
    const traffic = await displayQueries.get(ctx.user, "groups.traffic", [ids, Math.floor((Date.now() + 8 * 3600_000) / 86_400_000)], () => db.getForwardGroupTrafficSummaries(ids, ctx.user.role === "admin" ? undefined : ctx.user.id));
    return { ...result, items: visibleGroups.map((g: any) => ({ ...g, trafficSummary: traffic.get(Number(g.id)) })), relatedGroups: visibleSupporting };
  }),
  reorderGroups: adminProcedure.input(z.object({ groupMode: z.literal("port").default("port"), ...reorderInputShape })).mutation(async ({ input }) => { await db.reorderForwardGroups(input.groupMode, input.ids, input.startIndex); return { success: true }; }),
  probeStatistics: protectedProcedure.input(z.object({ groupId: z.number().int().positive(), ...latencyHistoryWindowInput })).query(async ({ input, ctx }) => { await assertChainGroup(input.groupId, ctx.user, "仅转发链支持链路探测统计"); const w = resolveLatencyHistoryWindow(input); return cachedLatencyQuery(ctx.user, input.groupId, w, { longPrefix: "groupProbeStatistics", shortKey: "group.probeStats" }, () => db.getProbeCounterStatistics("forwardGroup", input.groupId, w.since, w.until)); }),
  latencySeries: protectedProcedure.input(z.object({ groupId: z.number(), ...latencyHistoryWindowInput })).query(async ({ input, ctx }) => { await assertChainGroup(input.groupId, ctx.user, "仅转发链支持链路延迟图表"); const w = resolveLatencyHistoryWindow(input); const rows = await cachedLatencyQuery(ctx.user, input.groupId, w, { longPrefix: "groupLatencySeries", shortKey: "group.latSeries" }, () => db.getForwardGroupLatencySeries(input.groupId, { ...w, bucketSeconds: latencyChartBucketSeconds(w.hours) })); return ctx.user.role === "admin" ? rows : (rows as any[]).map(({ seriesLabel: _, ...r }) => r); }),
  latestTest: protectedProcedure.input(z.object({ groupId: z.number(), includeActive: z.boolean().optional().default(true) })).query(async ({ input, ctx }) => (await assertGroupAccess(input.groupId, ctx.user, { allowNull: true, silentUnauthorized: true })) ? (await db.getLatestForwardGroupTest(input.groupId, { includeActive: input.includeActive })) || null : null),
  test: adminProcedure.input(z.object({ groupId: z.number() })).mutation(async ({ input, ctx }) => {
    const g = await assertChainGroup(input.groupId, ctx.user, "仅转发链支持链路自测");
    return withKeyedTaskLock(`forward-group-selftest:${input.groupId}`, async () => {
      const active = await db.getLatestForwardGroupTest(input.groupId, { includeActive: true }) as any, activeAt = optDate(active?.createdAt ?? active?.updatedAt)?.getTime() ?? 0;
      if (active && (active.status === "pending" || active.status === "running") && activeAt > 0 && Date.now() - activeAt < 30_000) return { success: false, pending: true, queued: Math.max(1, Number(active.hopCount || 1)), coalesced: true };
      const probes = await db.getForwardGroupChainProbes(input.groupId, { includeFinalTarget: false }); if (!probes.length) throw new Error("转发链没有可测试的有效链路");
      const batchId = `fc-${randomUUID()}`, testHostIds = new Set<number>();
      await db.withDatabaseTransaction(async () => {
        for (const p of probes) {
          await db.createForwardTest({ ruleId: 0, hostId: p.fromHostId, userId: Number(g.userId), status: "pending", listenOk: false, targetReachable: false, forwardOk: false, message: null, batchId, requestMessage: JSON.stringify({ kind: "forward-chain", groupId: input.groupId, entryIp: p.targetIp, entrySourcePort: p.targetPort, targetIp: p.targetIp, targetPort: p.targetPort, method: p.method, hopLabel: p.hopLabel, routeLabel: p.routeLabel, batchId, runtimeDependent: p.runtimeDependent }) } as any);
          testHostIds.add(p.fromHostId);
        }
      });
      appendPanelLog("info", `[SelfTest] forward-chain=${input.groupId} batch=${batchId} queued segments=${probes.length} sourceHosts=${testHostIds.size}`);
      for (const hostId of testHostIds) pushAgentRefresh(hostId, "forward-chain-selftest", { urgent: true });
      return { success: false, pending: true, queued: probes.length };
    });
  }),
  events: adminProcedure.input(z.object({ groupId: z.number(), limit: z.number().int().min(1).max(200).default(50) })).query(({ input }) => db.getForwardGroupEvents(input.groupId, input.limit)),
  create: adminProcedure.input(baseSchema.extend({ clientRequestId: clientRequestIdSchema })).mutation(({ input: { clientRequestId, ...input }, ctx }) => withApiIdempotency({ scope: `forwardGroups.create:${ctx.user.id}`, userId: ctx.user.id, clientRequestId, payload: input, execute: async () => { const n = await normalizeGroupInput(input, ctx.user.id), id = await db.createForwardGroup(n.createData as any, n.members as any); await db.syncForwardGroupRules(id); return { id }; } })),
  update: adminProcedure.input(baseSchema.extend({ id: z.number() })).mutation(({ input }) => withGroupLock(input.id, async () => { const group = await updateGroupFromInput(input.id, input); displayQueries.invalidate(); return { success: true, group }; })),
  updateFields: adminProcedure.input(updateFieldsSchema).mutation(({ input }) => withGroupLock(input.id, async () => {
    const ex = await db.getForwardGroupById(input.id) as any; if (!ex) throw new Error("转发资源不存在");
    const cur = Object.fromEntries(Object.keys(baseSchema.shape).filter((k) => ex[k] !== undefined && ex[k] !== null).map((k) => [k, ex[k]]));
    if (cur.failoverTargets !== undefined) cur.failoverTargets = parseForwardGroupFailoverTargets(cur.failoverTargets);
    const patch = Object.fromEntries(Object.entries(input).filter(([k, v]) => k !== "id" && v !== undefined));
    const group = await updateGroupFromInput(input.id, baseSchema.parse({ ...cur, ...patch }));
    displayQueries.invalidate(); return { success: true, group };
  })),
  toggle: adminProcedure.input(z.object({ id: z.number().int().positive(), isEnabled: z.boolean() })).mutation(({ input }) => withGroupLock(input.id, () => db.setForwardGroupEnabled(input.id, input.isEnabled))),
  deleteImpact: adminProcedure.input(z.object({ id: z.number() })).query(async ({ input }) => { if (!await db.getForwardGroupById(input.id)) throw new Error("转发组不存在"); return getDeleteImpact(input.id); }),
  delete: adminProcedure.input(z.object({ id: z.number(), confirmRules: z.boolean().optional() })).mutation(({ input }) => withGroupLock(input.id, async () => {
    if (!await db.getForwardGroupById(input.id)) throw new Error("转发组不存在");
    const impact = await getDeleteImpact(input.id);
    if (impact.forwardRuleCount > 0 && !input.confirmRules) throw new Error(`此转发组仍有关联转发规则 ${impact.forwardRuleCount} 条，请确认后再删除`);
    await db.deleteForwardGroup(input.id); clearForwardGroupAutoHopLatencyState(input.id); displayQueries.invalidate(); return { success: true };
  })),
  reorder: adminProcedure.input(z.object({ groupId: z.number(), memberIds: z.array(z.number()).min(1).max(MAX_FORWARD_GROUP_MEMBERS) })).mutation(({ input }) => withGroupLock(input.groupId, async () => { const changed = await db.reorderForwardGroupMembers(input.groupId, input.memberIds); if (changed) await db.runForwardGroupFailover(input.groupId, { forcePriority: true, forceSync: true }); return { success: true, ...(changed ? {} : { noop: true }) }; })),
  resetTraffic: adminProcedure.input(z.object({ id: z.number().int().positive() })).mutation(({ input, ctx }) => withGroupLock(input.id, async () => { const res = await db.resetPortForwardResourceTraffic(input.id); appendPanelLog("info", `[ResourceTraffic] reset group=${input.id} actor=${ctx.user.id} rules=${res.ruleCount} scope=display-only`); return res; })),
  sync: adminProcedure.input(z.object({ id: z.number() })).mutation(({ input }) => withGroupLock(input.id, async () => { await db.syncForwardGroupRules(input.id); await db.runForwardGroupFailover(input.id, { forcePriority: true, forceSync: true }); return { success: true }; })),
  runFailover: adminProcedure.mutation(async () => { await db.runForwardGroupFailoverSweep({ manual: true }); return { success: true }; }),
});
