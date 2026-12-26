import { createHash, randomUUID } from "node:crypto";
import { TRPCError } from "@trpc/server";
import { z } from "zod";
import { protectedProcedure, router, type TrpcContext } from "../_core/context";
import { appendPanelLog } from "../_core/panelLogger";
import * as db from "../db";
import { crudRulesRouter } from "./rules.crud";
import { cachedLatencyQuery, MissingPortForwardToolError, pageInputShape, reorderInputShape, requireHostUseAccess, requireRuleAccess, requireTunnelUseOrTrafficBillingAccess } from "./helpers";
import { canUseForwardRuleResource, getLinkAccessScope } from "../linkAccessView";
import { assertRuleWritable, isAdminManagedRule } from "../../shared/forwardTypes";
import { displayQueries } from "../displayQueryCache";
import type { User } from "../../drizzle/schema";
import { combineHostPortPolicyWithRange, combinePortPolicies, describePortPolicy, isPortAllowedByPolicy, pickAvailablePort, portPolicyErrorMessage, portPolicyFrom, reservedHostPorts } from "../portReservations";
import { isHostPortExternallyOccupied } from "../agentRuntimeState";
import { enqueueRuleTaskSchema, isRuleTaskPortConflict, type RuleTaskAction, type RuleTaskResult, type RuleTaskSnapshot } from "../../shared/agentDtos";
import { getAuthSessionIdentity } from "../repositories/sessionRepository";
import { hasOtherUserSessionLease, type SessionKind } from "../session";
import { DEV_ADMIN_USERNAME, isDevPanelMode } from "../env";
import { databaseHealth, isDatabaseBusyError } from "../databaseHealthState";
import { lookupAddressGeo } from "../hostGeo";
import { latencyHistoryWindowInput, planManualTunnelProbes, queueChainedRuleTunnelProbeBatch, queueRuleTunnelProbeBatch, resolveLatencyHistoryWindow, ruleTrafficQueryCache } from "../linkLatencyState";
import { createLazySweep, withKeyedTaskLock } from "../boundedCache";
import { pushAgentRefresh } from "../agentEvents";
import { registerDatabaseCloseHook } from "../dbRuntime";
import { resolveRuleChainedPlan } from "../ruleChainedTopology";
import { requireRuleProtocolEnabled } from "../forwardProtocols";
import { latencyChartBucketSeconds, linkProbeMethodForRule } from "../../shared/diagnostics";
import { posInt, rowBool as isEnabledFlag, uniquePositiveIds } from "../repositories/repositoryUtils";

type RuleTaskActor = { userId: number; sid: string | null; kind: SessionKind; dev: boolean; requestId: string };
type Job = { actor: RuleTaskActor; hash: string; actions: RuleTaskAction[]; snapshot: RuleTaskSnapshot; results: RuleTaskResult[]; cancel: boolean; payloadBytes: number };
type QueueOpts = { maxJobs?: number; maxPendingItems?: number; maxUserJobs?: number; retentionMs?: number };
const RULE_TASK_INSTANCE_ID = randomUUID();
class RuleTaskStopError extends Error {}
class RuleTaskAuthorizationError extends RuleTaskStopError {}
export class RuleTaskQueue {
  private jobs = new Map<string, Job>(); private ready: string[] = []; private active: string | null = null; private draining = false;
  private sweep = createLazySweep(60_000, () => !this.jobs.size, () => this.prune());
  constructor(private execute: (actor: RuleTaskActor, action: RuleTaskAction) => Promise<RuleTaskResult["value"]>, private options: QueueOpts = {}) {}
  private prune(now = Date.now()) {
    const retention = this.options.retentionMs ?? 900_000;
    for (const [id, j] of this.jobs) if (j.snapshot.finishedAt && (now - j.snapshot.finishedAt > retention || now < j.snapshot.finishedAt - 60_000)) this.jobs.delete(id);
    this.sweep.sync();
  }
  clear() { for (const j of this.jobs.values()) j.cancel = true; this.ready.length = 0; this.jobs.clear(); this.active = null; this.sweep.sync(); }
  size() { return this.jobs.size; }
  hasPruneTimer() { return this.sweep.active(); }
  enqueue(actor: RuleTaskActor, request: { requestId: string; title: string; actions: RuleTaskAction[] }) {
    this.prune();
    const payloadBytes = Buffer.byteLength(JSON.stringify(request));
    if (payloadBytes > 2 * 1024 * 1024 || !request.actions.length || request.actions.length > 5000) throw Error("批量任务过大，请拆分后提交");
    const contentHash = createHash("sha256").update(JSON.stringify({ title: request.title, actions: request.actions })).digest("hex");
    for (const j of this.jobs.values()) if (j.actor.userId === actor.userId && j.snapshot.requestId === request.requestId) { if (j.hash !== contentHash) throw Error("同一提交标识不能用于不同任务"); return this.snapshot(j); }
    // S-02: coalesce duplicate active batch submissions for the same user & payload.
    for (const j of this.jobs.values()) if (j.actor.userId === actor.userId && !j.snapshot.finishedAt && !j.cancel && j.hash === contentHash) return this.snapshot(j);
    let pending = 0, own = 0, pendingBytes = 0, retained = 0;
    for (const j of this.jobs.values()) { retained += j.snapshot.total; if (!j.snapshot.finishedAt) { pending += j.snapshot.total - j.snapshot.completed; pendingBytes += j.payloadBytes; if (j.actor.userId === actor.userId) own++; } }
    if (own >= (this.options.maxUserJobs ?? 3) || pending + request.actions.length > (this.options.maxPendingItems ?? 20_000) || pendingBytes + payloadBytes > 8 * 1024 * 1024) throw Error("执行队列已满，请等待现有任务完成");
    const maxJobs = this.options.maxJobs ?? 100;
    for (const [id, j] of this.jobs) { if (this.jobs.size < maxJobs && retained + request.actions.length <= 20_000) break; if (j.snapshot.finishedAt) { this.jobs.delete(id); retained -= j.snapshot.total; } }
    if (this.jobs.size >= maxJobs || retained + request.actions.length > 20_000) throw Error("执行队列已满，请稍后再试");
    const id = randomUUID(), job: Job = { actor: { ...actor }, hash: contentHash, actions: structuredClone(request.actions), results: [], cancel: false, payloadBytes, snapshot: { id, requestId: request.requestId, title: request.title, state: "queued", total: request.actions.length, completed: 0, succeeded: 0, failed: 0, skipped: 0, cancelled: 0, queuePosition: 0, createdAt: Date.now() } };
    this.jobs.set(id, job); this.ready.push(id); this.sweep.sync();
    setImmediate(() => { void this.drain(); }); return this.snapshot(job);
  }
  private snapshot(j: Job): RuleTaskSnapshot { return { ...j.snapshot, queuePosition: j.snapshot.finishedAt || this.active === j.snapshot.id ? 0 : this.ready.indexOf(j.snapshot.id) + 1, ...(j.snapshot.finishedAt ? { results: j.results.map((r) => ({ ...r, ...(r.value ? { value: { ...r.value } } : {}) })) } : {}) }; }
  get(userId: number, id: string) { this.prune(); const j = this.jobs.get(id); return j?.actor.userId === userId ? this.snapshot(j) : null; }
  lookup(userId: number, requestId: string) { this.prune(); for (const j of this.jobs.values()) if (j.actor.userId === userId && j.snapshot.requestId === requestId) return this.snapshot(j); return null; }
  cancel(userId: number, id: string) { const j = this.jobs.get(id); if (!j || j.actor.userId !== userId) return null; if (!j.snapshot.finishedAt) { j.cancel = true; setImmediate(() => { void this.drain(); }); } return this.snapshot(j); }
  private async drain() {
    if (this.draining) return;
    this.draining = true;
    try {
      while (this.ready.length) {
        const id = this.ready.shift()!, job = this.jobs.get(id); if (!job || job.snapshot.finishedAt) { this.active = null; continue; }
        this.active = id;
        if (!job.cancel) {
          const idx = job.snapshot.completed; job.snapshot.state = "running"; let res: RuleTaskResult;
          try { const val = await this.execute(job.actor, job.actions[idx]); res = { index: idx, status: val?.skipped ? "skipped" : "succeeded", value: val }; }
          catch (err) { res = { index: idx, status: "failed", error: (err instanceof Error ? err.message : "执行失败").slice(0, 300) }; if (err instanceof RuleTaskStopError) job.cancel = true; }
          job.results.push(res); job.snapshot.completed++;
          if (res.status === "failed") job.snapshot.failed++; else if (res.status === "skipped") job.snapshot.skipped++; else job.snapshot.succeeded++;
          job.actions[idx] = undefined as any;
        }
        if (job.cancel) while (job.snapshot.completed < job.snapshot.total) { job.results.push({ index: job.snapshot.completed++, status: "cancelled" }); job.snapshot.cancelled++; }
        if (job.snapshot.completed === job.snapshot.total) { job.snapshot.state = job.snapshot.cancelled > 0 ? "cancelled" : "completed"; job.snapshot.finishedAt = Date.now(); job.actions = []; job.payloadBytes = 0; }
        else if (this.jobs.get(id) === job) this.ready.push(id);
        this.active = null; await new Promise<void>((r) => setImmediate(r));
      }
    } finally { this.active = null; this.draining = false; }
  }
}
const isManagedChild = (rule: any) => posInt(rule?.forwardGroupRuleId) > 0 || posInt(rule?.forwardGroupMemberId) > 0;
export async function resolveRuleOperationOwner(actor: User, requestedUserId?: number): Promise<User> {
  if (requestedUserId === undefined || requestedUserId === actor.id) return actor;
  if (actor.role !== "admin") throw new Error("无权操作其他用户的规则");
  const owner = await db.getUserById(requestedUserId);
  if (!owner) throw new Error("所选用户不存在");
  if (owner.accountEnabled === false) throw new Error("所选用户已被禁用");
  return owner;
}
const TRAFFIC_RETENTION_HOURS = 72;
const ruleListFilterShape = { userId: z.number().optional(), scope: z.enum(["self", "all"]).optional(), entryHostId: z.number().int().positive().nullable().optional(), resourceType: z.enum(["local", "tunnel", "chain", "group"]).nullable().optional(), resourceId: z.number().int().positive().nullable().optional(), category: z.enum(["all", "local", "tunnel", "chain", "group"]).default("all"), search: z.string().trim().max(200).optional().default("") };
async function withRuleResourceAccess<T>(value: T, user: { id: number; role: string }): Promise<T> {
  if (user.role === "admin" || !value) return value;
  const scope = await getLinkAccessScope(user), dec = (r: any) => ({ ...r, resourceAccessAllowed: canUseForwardRuleResource(r, scope) });
  return (Array.isArray(value) ? value.map(dec) : Array.isArray((value as any).items) ? { ...value, items: (value as any).items.map(dec) } : dec(value)) as T;
}
async function getRuleListRepoInput(input: { userId?: number; scope?: "self" | "all"; entryHostId?: number | null; resourceType?: "local" | "tunnel" | "chain" | "group" | null; resourceId?: number | null; category: "all" | "local" | "tunnel" | "chain" | "group"; search: string }, user: { id: number; role: string }) {
  const isAdmin = user.role === "admin", s = isAdmin ? null : await getLinkAccessScope(user);
  return { ownerUserId: isAdmin ? (input.scope === "all" ? undefined : input.userId ?? user.id) : user.id, searchVisibleHostIds: s ? Array.from(s.useHostIds || s.hostIds) : undefined, searchVisibleTunnelIds: s ? Array.from(s.useTunnelIds || s.tunnelIds) : undefined, searchVisibleForwardGroupIds: s ? Array.from(s.useGroupIds || s.groupIds) : undefined, entryHostId: input.entryHostId, resourceType: input.resourceType, resourceId: input.resourceId, category: input.category, search: input.search };
}
const requireGroupPortAccess = async (ctx: { user: { id: number; role: string } }, groupId: number) => { if (ctx.user.role !== "admin" && !(await db.checkUserForwardGroupPermission(ctx.user.id, groupId))) throw new Error("无权使用该端口转发"); };
const resolveExcludeRuleIds = async (excludeRuleId?: number) => excludeRuleId ? [excludeRuleId, ...((await db.getForwardGroupChildRulesForTemplate(excludeRuleId)) as any[]).map((r) => Number(r.id))] : [];
async function resolveHostOrTunnelPortScope(ctx: { user: { id: number; role: string } }, hostId: number, tunnelId?: number | null, loadEntryHosts = true) {
  const hostById = new Map<number, any>();
  if (tunnelId) {
    const { tunnel } = await requireTunnelUseOrTrafficBillingAccess(ctx, tunnelId), checkHostIds = await db.resolveTunnelEntryHostIds(tunnel);
    if (!checkHostIds.includes(hostId)) throw new Error("隧道入口主机与规则主机不一致");
    const rangeStart = (tunnel as any).portRangeStart, rangeEnd = (tunnel as any).portRangeEnd;
    if (!loadEntryHosts && checkHostIds.length <= 1) return { checkHostIds, hostById, rangeStart, rangeEnd, policy: portPolicyFrom(null) };
    const entryHosts = await db.getHostsByIds(checkHostIds); for (const h of entryHosts) hostById.set(Number(h.id), h);
    return { checkHostIds, hostById, rangeStart, rangeEnd, policy: combinePortPolicies(...entryHosts.map((h) => combineHostPortPolicyWithRange(h as any, rangeStart, rangeEnd))) };
  }
  const { host } = await requireHostUseAccess(ctx, hostId); hostById.set(hostId, host);
  return { checkHostIds: [hostId], hostById, rangeStart: undefined as number | null | undefined, rangeEnd: undefined as number | null | undefined, policy: portPolicyFrom(host as any) };
}
async function getOwnedRule(ruleId: number, user: { id: number; role: string }, forbiddenMsg?: string) {
  const rule = await db.getForwardRuleById(ruleId);
  if (!rule) { if (forbiddenMsg) throw new Error("规则不存在"); return null; }
  if (user.role !== "admin" && rule.userId !== user.id) { if (forbiddenMsg) throw new Error(forbiddenMsg); return null; }
  return rule;
}
async function taskExecutionContext(actor: RuleTaskActor): Promise<TrpcContext> {
  for (let attempt = 0; ; attempt++) {
    try {
      if (databaseHealth.snapshot().state === "unavailable") throw new TRPCError({ code: "SERVICE_UNAVAILABLE", message: "数据库暂不可用" });
      const identity = actor.sid ? await getAuthSessionIdentity(actor.userId, actor.sid, actor.kind) : null;
      const user = identity?.session ? identity.user : actor.dev && isDevPanelMode() ? await db.getUserById(actor.userId) : null;
      if (!user || (user as any).accountEnabled === false || (user as any).mustChangePassword || (actor.dev && user.username !== DEV_ADMIN_USERNAME)) throw new RuleTaskAuthorizationError("登录或账号已失效，任务未继续执行");
      if (actor.sid && hasOtherUserSessionLease(user as any, actor.sid)) throw new RuleTaskAuthorizationError("登录已被替换，任务未继续执行");
      return { user, authSession: null, authFailureReason: null, req: { headers: { "x-request-id": actor.requestId }, protocol: "http" } as any, res: { clearCookie() {} } as any };
    } catch (error) {
      if (!(isDatabaseBusyError(error) || (error as any)?.code === "SERVICE_UNAVAILABLE")) throw error;
      if (attempt >= 29) throw new RuleTaskStopError("数据库持续繁忙或不可用，任务已停止，请核对已完成项目后再操作");
      await new Promise<void>((r) => { const t = setTimeout(r, 1000); t.unref?.(); });
    }
  }
}
export const queuedRuleTasks = new RuleTaskQueue(async (actor, action) => {
  const caller = crudRulesRouter.createCaller(await taskExecutionContext(actor)), invoke = (inp: Record<string, unknown>) => (caller as any)[action.operation](inp);
  let value: any;
  try { value = await invoke(action.input); }
  catch (err) {
    if (!["create", "update"].includes(action.operation) || action.conflictStrategy === "error" || !isRuleTaskPortConflict(err)) throw err;
    if (action.conflictStrategy === "skip") return { skipped: true };
    value = await invoke({ ...action.input, sourcePort: 0 });
  }
  return { ...(Number(value?.id) > 0 ? { id: Number(value.id) } : {}), ...(Number(value?.sourcePort) > 0 ? { sourcePort: Number(value.sourcePort) } : {}), ...(value?.skipped ? { skipped: true } : {}) };
});
registerDatabaseCloseHook(() => queuedRuleTasks.clear());
export const rulesRouter = router({
  list: protectedProcedure.input(z.object({ hostId: z.number().optional(), userId: z.number().optional(), scope: z.enum(["self", "all"]).optional(), tunnelId: z.number().nullable().optional() }).optional()).query(async ({ input, ctx }) => {
    const rules = await db.getForwardRules(ctx.user.role === "admin" ? (input?.scope === "all" ? undefined : input?.userId ?? ctx.user.id) : ctx.user.id, input?.hostId);
    const filtered = input?.tunnelId === undefined ? rules : input.tunnelId === null ? rules.filter((r: any) => !r.tunnelId) : rules.filter((r: any) => Number(r.tunnelId || 0) === Number(input.tunnelId));
    return withRuleResourceAccess(filtered, ctx.user);
  }),
  listPage: protectedProcedure.input(z.object({ ...pageInputShape, ...ruleListFilterShape })).query(async ({ input, ctx }) => {
    const query = { ...(await getRuleListRepoInput(input, ctx.user)), page: input.page, pageSize: input.pageSize };
    return withRuleResourceAccess(await displayQueries.get(ctx.user, "rules.page", query, () => db.getForwardRulesPage(query), { ttlMs: 2000, staleMs: 0 }), ctx.user);
  }),
  listSummary: protectedProcedure.input(z.object(ruleListFilterShape)).query(async ({ input, ctx }) => {
    const repoInput = await getRuleListRepoInput(input, ctx.user);
    return displayQueries.get(ctx.user, "rules.summary", repoInput, async () => {
      const sel = await db.getForwardRuleSummarySelection(repoInput), uid = ctx.user.role === "admin" ? undefined : ctx.user.id;
      const [totalRows, dailyRows] = sel.ruleIds.length ? await Promise.all([db.getTrafficCounterSummaryByRule({ userId: uid, ruleIds: sel.ruleIds }), db.getTrafficSummaryByRule({ userId: uid, ruleIds: sel.ruleIds, since: new Date(Date.now() - 86_400_000), includeLatency: false })]) : [[], []];
      const sum = (rows: any[]) => rows.reduce((t, r) => ({ bytesIn: t.bytesIn + Math.max(0, Number(r?.bytesIn) || 0), bytesOut: t.bytesOut + Math.max(0, Number(r?.bytesOut) || 0), connections: t.connections + Math.max(0, Number(r?.connections) || 0) }), { bytesIn: 0, bytesOut: 0, connections: 0 });
      return { totalItems: sel.totalItems, activeItems: sel.activeItems, totalTraffic: sum(totalRows as any[]), dailyTraffic: sum(dailyRows as any[]) };
    });
  }),
  getById: protectedProcedure.input(z.object({ id: z.number() })).query(async ({ input, ctx }) => {
    const rule = await db.getForwardRuleById(input.id);
    if (!rule || (ctx.user.role !== "admin" && (rule.userId !== ctx.user.id || isManagedChild(rule)))) return null;
    return withRuleResourceAccess(rule, ctx.user);
  }),
  reorder: protectedProcedure.input(z.object({ category: z.enum(["local", "tunnel", "chain", "group"]), ...reorderInputShape })).mutation(async ({ input, ctx }) => {
    if (ctx.user.role !== "admin") {
      const byId = new Map<number, any>((await db.getForwardRulesByIds(input.ids) as any[]).map((r) => [Number(r.id), r]));
      for (const id of input.ids) { const r = byId.get(id); if (!r) throw new Error("规则不存在"); assertRuleWritable(ctx.user, r); }
    }
    await db.reorderForwardRules(input.category, input.ids, ctx.user.role === "admin" ? undefined : ctx.user.id, input.startIndex);
    return { success: true };
  }),
  effectivePortPolicy: protectedProcedure.input(z.object({ userId: z.number().int().positive().optional(), hostId: z.number().int().positive().optional(), forwardGroupId: z.number().int().positive().optional(), tunnelId: z.number().int().positive().nullable().optional() }).refine((i) => !!i.hostId !== !!i.forwardGroupId, { message: "请选择一个主机、隧道或端口转发" })).query(async ({ input, ctx }) => {
    ctx = { ...ctx, user: await resolveRuleOperationOwner(ctx.user, input.userId) };
    if (input.forwardGroupId) { await requireGroupPortAccess(ctx, input.forwardGroupId); return { rangeText: describePortPolicy(await db.getForwardGroupEntryPortPolicy(input.forwardGroupId)) }; }
    return { rangeText: describePortPolicy((await resolveHostOrTunnelPortScope(ctx, Number(input.hostId), input.tunnelId)).policy) };
  }),
  checkPort: protectedProcedure.input(z.object({ userId: z.number().int().positive().optional(), hostId: z.number().int().positive().optional(), forwardGroupId: z.number().int().positive().optional(), tunnelId: z.number().nullable().optional(), sourcePort: z.number().int().min(1).max(65535), excludeRuleId: z.number().optional(), protocol: z.enum(["tcp", "udp", "both"]).optional().default("both") }).refine((i) => !!i.hostId !== !!i.forwardGroupId, { message: "请选择一个主机、隧道或端口转发" })).query(async ({ input, ctx }): Promise<{ used: boolean; reason?: string; configurationError?: string }> => {
    ctx = { ...ctx, user: await resolveRuleOperationOwner(ctx.user, input.userId) };
    if (input.excludeRuleId) await requireRuleAccess(ctx, input.excludeRuleId);
    if (input.forwardGroupId) {
      await requireGroupPortAccess(ctx, input.forwardGroupId);
      try { await db.validateForwardGroupRuleConfig(input.forwardGroupId, { sourcePort: input.sourcePort, protocol: input.protocol, excludeTemplateRuleId: input.excludeRuleId }); return { used: false }; }
      catch (err) { if (err instanceof MissingPortForwardToolError) return { used: false, configurationError: err.message }; const reason = err instanceof Error ? err.message : ""; return { used: true, ...(reason ? { reason } : {}) }; }
    }
    const { checkHostIds, hostById, policy } = await resolveHostOrTunnelPortScope(ctx, Number(input.hostId), input.tunnelId);
    if (!isPortAllowedByPolicy(input.sourcePort, policy)) return { used: true, reason: portPolicyErrorMessage(policy) };
    const excludeIds = await resolveExcludeRuleIds(input.excludeRuleId);
    for (const hid of checkHostIds) {
      if (!(await db.isPortUsedOnHost(hid, input.sourcePort, excludeIds, input.protocol, undefined, false))) continue;
      const ext = isHostPortExternallyOccupied(hid, input.sourcePort, input.protocol);
      if (checkHostIds.length > 1) return { used: true, reason: `入口主机 ${hostById.get(hid)?.name || `#${hid}`} 的端口 ${input.sourcePort} 已被${ext ? "主机上的其他服务或 Agent " : ""}占用` };
      return ext ? { used: true, reason: `端口 ${input.sourcePort} 已被主机上的其他服务或 Agent 占用` } : { used: true };
    }
    return { used: false };
  }),
  randomPort: protectedProcedure.input(z.object({ userId: z.number().int().positive().optional(), hostId: z.number().optional(), tunnelId: z.number().nullable().optional(), forwardGroupId: z.number().optional(), excludeRuleId: z.number().optional(), excludePort: z.number().int().min(0).max(65535).optional(), protocol: z.enum(["tcp", "udp", "both"]).optional().default("both") })).query(async ({ input, ctx }) => {
    ctx = { ...ctx, user: await resolveRuleOperationOwner(ctx.user, input.userId) };
    if (input.excludeRuleId) await requireRuleAccess(ctx, input.excludeRuleId);
    const excludePorts = input.excludePort ? [input.excludePort] : undefined;
    if (input.forwardGroupId) {
      await requireGroupPortAccess(ctx, input.forwardGroupId);
      const port = await db.findAvailableForwardGroupPort(input.forwardGroupId, input.excludeRuleId, null, input.protocol, [], { sequential: false, preferExcludePorts: excludePorts });
      if (!port) throw new Error("端口转发入口端口区间内已无可用端口");
      return { port };
    }
    if (!input.hostId) throw new Error("请选择主机");
    const { checkHostIds, rangeStart, rangeEnd, policy } = await resolveHostOrTunnelPortScope(ctx, input.hostId, input.tunnelId, false), excludeIds = await resolveExcludeRuleIds(input.excludeRuleId);
    if (checkHostIds.length <= 1) { const port = await db.findAvailablePort(input.hostId, rangeStart, rangeEnd, input.protocol, [], excludeIds, [], { sequential: false, excludePorts }); if (!port) throw new Error("该主机端口区间内已无可用端口"); return { port }; }
    if (policy.denyAll) throw new Error("所有入口主机的共同端口区间内已无可用端口");
    const unionUsed = new Set<number>([...(await Promise.all(checkHostIds.map((hid) => db.getUsedPortsOnHost(hid, excludeIds, input.protocol, undefined, false)))).flatMap((s) => [...s]), ...checkHostIds.flatMap((hid) => reservedHostPorts(hid, input.protocol))]);
    const picked = (excludePorts?.length ? pickAvailablePort(policy, new Set([...unionUsed, ...excludePorts]), { start: 10000, end: 65535 }, { sequential: false }) : null) ?? pickAvailablePort(policy, unionUsed, { start: 10000, end: 65535 }, { sequential: false });
    if (!picked) throw new Error("所有入口主机的共同端口区间内已无可用端口");
    return { port: picked };
  }),
  enqueueTask: protectedProcedure.input(enqueueRuleTaskSchema).mutation(({ ctx, input }) => {
    const sid = ctx.authSession?.sid || null, isDev = isDevPanelMode() && ctx.user.username === DEV_ADMIN_USERNAME && (!sid || sid === "dev-panel");
    if (!sid && !isDev) throw new TRPCError({ code: "UNAUTHORIZED", message: "请重新登录后提交任务" });
    try { return { instanceId: RULE_TASK_INSTANCE_ID, task: queuedRuleTasks.enqueue({ userId: ctx.user.id, sid: isDev ? null : sid, kind: ctx.authSession?.kind || "browser", dev: isDev, requestId: input.requestId }, input) }; }
    catch (cause) { throw new TRPCError({ code: "TOO_MANY_REQUESTS", message: (cause as Error).message, cause }); }
  }),
  taskStatus: protectedProcedure.input(z.object({ ids: z.array(z.string().uuid()).max(20) })).query(({ ctx, input }) => ({ instanceId: RULE_TASK_INSTANCE_ID, tasks: input.ids.map((id) => queuedRuleTasks.get(ctx.user.id, id)) })),
  taskLookup: protectedProcedure.input(z.object({ requestId: z.string().min(8).max(80) })).query(({ ctx, input }) => ({ instanceId: RULE_TASK_INSTANCE_ID, task: queuedRuleTasks.lookup(ctx.user.id, input.requestId) })),
  cancelTask: protectedProcedure.input(z.object({ id: z.string().uuid() })).mutation(({ ctx, input }) => { const task = queuedRuleTasks.cancel(ctx.user.id, input.id); if (!task) throw new TRPCError({ code: "NOT_FOUND", message: "任务不存在或已过期" }); return task; }),
  resetTraffic: protectedProcedure.input(z.object({ scope: z.enum(["rule", "all"]), ruleId: z.number().optional(), ruleIds: z.array(z.number()).max(5000).optional(), userId: z.number().int().positive().optional() })).mutation(async ({ input, ctx }) => {
    let targetIds: number[] = [];
    if (input.scope === "rule") { const ruleId = posInt(input.ruleId); if (!ruleId) throw new Error("请选择要重置的规则"); await requireRuleAccess(ctx, ruleId); targetIds = [ruleId]; }
    else {
      const reqIds = uniquePositiveIds(input.ruleIds);
      if (ctx.user.role !== "admin" && input.userId !== undefined && input.userId !== ctx.user.id) throw new Error("无权重置其他用户的规则");
      const visible = new Set(uniquePositiveIds(((await db.getForwardRules(ctx.user.role === "admin" ? input.userId : ctx.user.id)) || []).filter((r: any) => ctx.user.role === "admin" || reqIds.length > 0 || !isAdminManagedRule(r)).map((r: any) => r.id)));
      targetIds = reqIds.length ? reqIds.filter((id) => visible.has(id)) : Array.from(visible);
    }
    targetIds = uniquePositiveIds(targetIds).sort((a, b) => a - b); if (!targetIds.length) throw new Error("没有可重置的规则流量");
    let prefetchedById: Map<number, any> | null = null;
    if (ctx.user.role !== "admin") {
      const rows = await db.getForwardRulesByIds(targetIds), policies = await db.getRuleLimitPolicies(rows.map((r) => Number(r.forwardGroupRuleId || r.id)));
      prefetchedById = new Map(rows.map((r) => [Number(r.id), r]));
      for (const r of [...rows, ...policies]) assertRuleWritable(ctx.user, r);
      if (policies.some((r: any) => Number(r.trafficLimit) > 0)) throw new Error("有单条规则流量额度时，仅管理员可重置流量");
    }
    const sample = prefetchedById ? targetIds.slice(0, 20).map((id) => prefetchedById!.get(id)).filter(Boolean) : await db.getForwardRulesByIds(targetIds.slice(0, 20)).catch(() => [] as any[]);
    appendPanelLog("info", `[RuleTraffic] reset scope=${input.scope} count=${targetIds.length} rules=${sample.map((r: any) => `${posInt(r?.id) || "-"}:${String(r?.name || "").trim() || "-"}`).join(" | ") || "-"}`);
    const result = await db.withDatabaseTransaction(async () => { const reset = await db.resetRuleTrafficStats(targetIds); if (ctx.user.role === "admin") await db.resetRuleQuotaCounters(targetIds); return reset; });
    await db.reconcileRuleLimits(targetIds, true); ruleTrafficQueryCache.clear(); return result;
  }),
  traffic: protectedProcedure.input(z.object({ ruleId: z.number(), limit: z.number().int().min(1).max(1440).default(60) })).query(async ({ input, ctx }) => { await requireRuleAccess(ctx, input.ruleId); return ruleTrafficQueryCache.get(`traffic:${ctx.user.id}:${input.ruleId}:${input.limit}`, { ttlMs: 10_000, staleMs: 60_000 }, () => db.getTrafficStats(input.ruleId, input.limit)); }),
  targetGeoBatch: protectedProcedure.input(z.object({ targets: z.array(z.string().trim().min(1).max(253)).max(100) })).query(async ({ input, ctx }) => {
    const allowed = new Set((await db.getForwardRules(ctx.user.role === "admin" ? undefined : ctx.user.id)).map((r: any) => String(r.targetIp || "").trim().toLowerCase()).filter(Boolean));
    const visible = Array.from(new Set(input.targets.map((t) => t.trim()).filter(Boolean))).filter((t) => allowed.has(t.toLowerCase()));
    const rows: Array<{ target: string; geo: Awaited<ReturnType<typeof lookupAddressGeo>> }> = [];
    for (let i = 0; i < visible.length; i += 4) rows.push(...await Promise.all(visible.slice(i, i + 4).map(async (target) => ({ target, geo: await lookupAddressGeo(target) }))));
    return rows;
  }),
  trafficSummary: protectedProcedure.input(z.object({ hours: z.number().min(1).max(TRAFFIC_RETENTION_HOURS).default(24), range: z.enum(["24h", "total"]).default("24h"), hostId: z.number().optional(), ruleIds: z.array(z.number()).max(1000).optional() })).query(async ({ input, ctx }) => {
    const hours = input.range === "total" ? 0 : Math.min(input.hours, TRAFFIC_RETENTION_HOURS), uid = ctx.user.role === "admin" ? undefined : ctx.user.id, ruleIds = uniquePositiveIds(input.ruleIds).sort((a, b) => a - b);
    return ruleTrafficQueryCache.get(`summary:${ctx.user.id}:${input.range}:${hours}:${input.hostId || 0}:${ruleIds.join(",")}`, { ttlMs: 5_000, staleMs: 0 }, () => input.range === "total" ? db.getTrafficCounterSummaryByRule({ userId: uid, hostId: input.hostId, ruleIds }) : db.getTrafficSummaryByRule({ userId: uid, hostId: input.hostId, since: new Date(Date.now() - hours * 3600_000), ruleIds }));
  }),
  trafficSeries: protectedProcedure.input(z.object({ ruleId: z.number(), hours: z.number().min(1).max(TRAFFIC_RETENTION_HOURS).default(1), bucketMinutes: z.number().min(1).max(60).default(1) })).query(async ({ input, ctx }) => {
    await getOwnedRule(input.ruleId, ctx.user, "无权查看此规则"); const hours = Math.min(input.hours, TRAFFIC_RETENTION_HOURS);
    return ruleTrafficQueryCache.get(`series:${ctx.user.id}:${input.ruleId}:${hours}:${input.bucketMinutes}`, { ttlMs: 15_000, staleMs: 120_000 }, () => db.getTrafficSeriesByRule(input.ruleId, { bucketMinutes: input.bucketMinutes, since: new Date(Date.now() - hours * 3600_000) }));
  }),
  probeStatistics: protectedProcedure.input(z.object({ ruleId: z.number().int().positive(), ...latencyHistoryWindowInput })).query(async ({ input, ctx }) => { await getOwnedRule(input.ruleId, ctx.user, "无权查看此规则"); const w = resolveLatencyHistoryWindow(input); return cachedLatencyQuery(ctx.user, input.ruleId, w, { longPrefix: "ruleProbeStatistics" }, () => db.getTcpingProbeStatisticsByRule(input.ruleId, w.since, w.until)); }),
  tcpingSeries: protectedProcedure.input(z.object({ ruleId: z.number(), ...latencyHistoryWindowInput })).query(async ({ input, ctx }) => { await getOwnedRule(input.ruleId, ctx.user, "无权查看此规则"); const w = resolveLatencyHistoryWindow(input); return cachedLatencyQuery(ctx.user, input.ruleId, w, { longPrefix: "tcpingSeries" }, () => db.getTcpingSeriesByRule(input.ruleId, { ...w, bucketSeconds: latencyChartBucketSeconds(w.hours) })); }),
  startSelfTest: protectedProcedure.input(z.object({ ruleId: z.number() })).mutation(({ input, ctx }) => withKeyedTaskLock(`rule-selftest:${input.ruleId}`, async () => {
    const rule = (await getOwnedRule(input.ruleId, ctx.user, "无权操作此规则"))!; await requireRuleProtocolEnabled(rule);
    const active = await db.getActiveForwardTestByRule(rule.id, 30); if (active) return { id: active.id, ...(active.queued > 1 ? { queued: active.queued } : {}), coalesced: true };
    let hostId = rule.hostId, runtimeRule: any = rule, requestMessage: string | null = null;
    if ((rule as any).isForwardGroupTemplate && (rule as any).forwardGroupId) {
      const group = await db.getForwardGroupById(Number((rule as any).forwardGroupId)) as any;
      if (group?.groupMode === "port") {
        if (!group.isEnabled) throw new Error("转发组不存在或已停用");
        if (Number(group.entryGroupId) > 0 && !(await db.getForwardGroupById(Number(group.entryGroupId)))?.isEnabled) throw new Error("入口组不存在或已停用");
        const members = (group.members || []).filter((m: any) => m.memberType === "host" && isEnabledFlag(m.isEnabled)); if (!members.length) throw new Error("端口转发没有可测试的入口");
        const children = await db.getForwardGroupChildRulesForTemplate(Number(rule.id)) as any[], batchId = `pe-${randomUUID()}`, testHostIds = new Set<number>();
        const memberHostById = new Map<number, any>((await db.getHostsByIds(uniquePositiveIds(members.map((m: any) => m.hostId))) as any[]).map((h) => [Number(h.id), h]));
        let firstTestId = 0;
        await db.withDatabaseTransaction(async () => {
          for (const member of members) {
            const ehid = Number(member.hostId), srcHost = memberHostById.get(ehid), liveness = await db.resolveMemberAgentLiveness(member);
            const child = children.find((c) => Number(c.forwardGroupMemberId) === Number(member.id) && Number(c.hostId) === ehid && !isEnabledFlag(c.pendingDelete) && isEnabledFlag(c.isEnabled));
            const error = liveness.trafficExcluded ? "入口主机流量达量，已暂停参与转发" : !liveness.available ? "入口主机离线，无法执行探测" : !child ? "入口规则尚未同步，请检查节点运行详情" : null;
            if (child) await requireRuleProtocolEnabled(child);
            const snap = child || rule, id = await db.createForwardTest({ ruleId: rule.id, hostId: ehid, userId: rule.userId, batchId, message: error, status: error ? "failed" : "pending", listenOk: false, targetReachable: false, forwardOk: false, requestMessage: JSON.stringify({ kind: "forward-group", groupId: group.id, memberId: member.id, runtimeRuleId: child?.id || 0, forwardType: snap.forwardType, sourcePort: snap.sourcePort, targetIp: snap.targetIp, targetPort: snap.targetPort, method: linkProbeMethodForRule(snap), sourceLabel: srcHost?.name || `主机 #${ehid}`, targetLabel: rule.name }) });
            firstTestId ||= Number(id); if (!error) testHostIds.add(ehid);
          }
        });
        for (const id of testHostIds) pushAgentRefresh(id, "port-entry-selftest", { urgent: true });
        return { id: firstTestId, queued: members.length };
      }
      if (String(group?.groupMode || "failover") === "chain") {
        await db.syncForwardGroupRules(Number(group.id));
        const probes = await db.getForwardGroupChainProbes(Number(group.id), { includeFinalTarget: true, templateRule: rule }); if (!probes.length) throw new Error("转发链没有可测试的有效链路");
        const latencyMode = probes.some((p) => p.method === "tcp") && ["iptables", "nftables"].includes(String(group.forwardType || "").trim().toLowerCase()) ? (Number(group.entryGroupId || 0) > 0 ? "multi-source-remaining-path" : "remaining-path") : "sum";
        const batchId = `fc-${randomUUID()}`, testHostIds = new Set<number>(); let firstTestId = 0;
        await db.withDatabaseTransaction(async () => {
          for (const p of probes) { const tid = await db.createForwardTest({ ruleId: rule.id, hostId: p.fromHostId, userId: rule.userId, status: "pending", listenOk: false, targetReachable: false, forwardOk: false, batchId, requestMessage: JSON.stringify({ kind: "forward-chain", groupId: group.id, ruleId: rule.id, entryIp: p.targetIp, entrySourcePort: p.targetPort, targetIp: p.targetIp, targetPort: p.targetPort, method: p.method, hopLabel: p.hopLabel, routeLabel: p.routeLabel, batchId, latencyMode, runtimeDependent: p.runtimeDependent }) }); firstTestId ||= Number(tid); testHostIds.add(p.fromHostId); }
        });
        for (const id of testHostIds) pushAgentRefresh(id, "forward-chain-rule-selftest", { urgent: true });
        return { id: firstTestId, queued: probes.length };
      }
      const sel = await db.getForwardGroupRuleForSelfTest(rule, group); runtimeRule = sel.rule; await requireRuleProtocolEnabled(runtimeRule); hostId = runtimeRule.hostId;
      requestMessage = JSON.stringify({ kind: "forward-group", groupId: sel.groupId, memberId: sel.memberId, runtimeRuleId: runtimeRule.id, forwardType: runtimeRule.forwardType, sourcePort: runtimeRule.sourcePort, targetIp: runtimeRule.targetIp, targetPort: runtimeRule.targetPort, method: linkProbeMethodForRule(runtimeRule), sourceLabel: (await db.getHostById(hostId))?.name || `主机 #${hostId}`, targetLabel: rule.name });
    }
    if (runtimeRule.tunnelId) {
      const tunnel = await db.getTunnelById(runtimeRule.tunnelId); if (!tunnel) throw new Error("隧道不存在"); if (!runtimeRule.targetIp) throw new Error("目标地址不可用，请检查规则目标地址");
      const chained = await resolveRuleChainedPlan(rule, ctx.user, { runtimeRule }), qInput = { ...runtimeRule, id: rule.id, userId: rule.userId };
      if (chained.isChained) { const q = await queueChainedRuleTunnelProbeBatch(qInput, tunnel, chained); for (const id of q.hostIds) pushAgentRefresh(id, "forward-selftest-via-tunnel", { urgent: true }); return { id: q.id, queued: q.queued }; }
      const [hops, exits, entryHostIds] = await Promise.all([db.getTunnelHops(Number(tunnel.id)), db.getTunnelExitNodes(Number(tunnel.id)), db.resolveTunnelEntryHostIds(tunnel)]);
      const hosts = new Map<number, any>((await db.getHostsByIds(uniquePositiveIds([...entryHostIds, tunnel.exitHostId, ...hops.map((h: any) => h.hostId), ...exits.map((e: any) => e.hostId)])) as any[]).map((h) => [Number(h.id), h]));
      const q = await queueRuleTunnelProbeBatch(qInput, tunnel, planManualTunnelProbes({ tunnel, hops, exits, entryHostIds, hosts }), hosts);
      for (const id of q.hostIds) pushAgentRefresh(id, "forward-selftest-via-tunnel", { urgent: true });
      return { id: q.id, queued: q.queued };
    }
    const targetHost = await db.getHostById(hostId);
    if (targetHost && !targetHost.isOnline) return { id: await db.createForwardTest({ ruleId: rule.id, hostId, userId: rule.userId, status: "failed", listenOk: false, targetReachable: false, forwardOk: false, requestMessage, message: "入口主机离线，无法执行探测" }) };
    const id = await db.createForwardTest({ ruleId: rule.id, hostId, userId: rule.userId, status: "pending", listenOk: false, targetReachable: false, forwardOk: false, requestMessage, message: null });
    pushAgentRefresh(hostId, "forward-selftest", { urgent: true });
    return { id };
  })),
  linkTopology: protectedProcedure.input(z.object({ ruleId: z.number().int().positive() })).query(async ({ input, ctx }) => { const rule = await getOwnedRule(input.ruleId, ctx.user); if (!rule) return null; const { isChained, chainItems, finalTarget, finalTargetIp, sourceLabel, targetLabel, nodeMeta, nodeTooltips, plannedSegments } = await resolveRuleChainedPlan(rule, ctx.user); return { isChained, chainItems, finalTarget, finalTargetIp, sourceLabel, targetLabel, nodeMeta, nodeTooltips, plannedSegments }; }),
  latestTest: protectedProcedure.input(z.object({ ruleId: z.number(), includeActive: z.boolean().optional().default(true) })).query(async ({ input, ctx }) => (await getOwnedRule(input.ruleId, ctx.user)) ? (await db.getLatestForwardTest(input.ruleId, { includeActive: input.includeActive })) || null : null),
  ...crudRulesRouter._def.procedures,
});
