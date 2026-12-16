import { protectedProcedure, adminProcedure, router } from "../_core/trpc";
import { z } from "zod";
import * as db from "../db";
import { FORWARD_TYPES } from "../../shared/forwardTypes";
import { isValidAvatarValue } from "../../shared/avatar";
import { ensureAdminOrSelf, maskIdentifier, refreshUserForwardEndpoints } from "./helpers";
import { onlyPortAccessLimitChanged } from "../portAccessLimits";
import { clearLinkAccessScopeCache } from "../linkAccessView";
import { displayQueries } from "../displayQueryCache";
import { invalidateAgentDesiredStateCache } from "../agentHeartbeatRoute";
import { resetUserTrafficCommand, setUserAccountEnabledCommand, setUserForwardAccessCommand } from "../services/userCommandService";
import { withKeyedTaskLock } from "../keyedTaskLock";
import { reconcileUserRuleResourceAuthorization } from "../ruleResourceAuthorization";

const actorLabel = (ctx: { user?: { id: number; username?: string } | null }) => (ctx.user ? `adminId=${ctx.user.id}` : "adminId=unknown");
const userIdInput = z.object({ userId: z.number() });
const RESOURCE_PERM_OPS = {
  host: { find: db.getHostById, get: db.getUserAllowedHostIds, set: db.setUserHostPermissions },
  tunnel: { find: db.getTunnelById, get: db.getUserAllowedTunnelIds, set: db.setUserTunnelPermissions },
  group: { find: db.getForwardGroupById, get: db.getUserManualAllowedForwardGroupIds, set: db.setUserForwardGroupPermissions },
} as const;
const MANUAL_NUMERIC_ENTITLEMENTS: ReadonlyArray<readonly [string, string]> = [
  ["trafficLimit", "manualTrafficLimit"], ["gostRateLimitIn", "manualGostRateLimitIn"], ["gostRateLimitOut", "manualGostRateLimitOut"],
  ["maxRules", "manualMaxRules"], ["maxPorts", "manualMaxPorts"], ["maxConnections", "manualMaxConnections"], ["maxIPs", "manualMaxIPs"],
];
async function setUserResourcePerms(userId: number, setter: (id: number, ids: number[]) => Promise<unknown>, ids: number[], label: string, ctx: any) {
  await withKeyedTaskLock(`user-resource-permissions:${userId}`, async () => { await setter(userId, ids); clearLinkAccessScopeCache(); await reconcileUserRuleResourceAuthorization(userId); });
  console.info(`[Users] Updated ${label} permissions userId=${userId} count=${ids.length} ${actorLabel(ctx)}`);
  return { success: true };
}

export const usersRouter = router({
  list: adminProcedure.query(() => db.getAllUsers()),
  options: adminProcedure.query(() => db.getUserOptions()),
  optionsPage: adminProcedure.input(z.object({ search: z.string().trim().max(128).default(""), cursor: z.number().int().positive().optional(), limit: z.number().int().min(1).max(50).default(20), excludeUserId: z.number().int().positive().optional() })).query(({ input }) => db.getUserOptionsPage(input)),
  optionsByIds: adminProcedure.input(z.object({ ids: z.array(z.number().int().positive()).max(100) })).query(({ input }) => db.getUserOptionsByIds(input.ids)),
  listPage: adminProcedure.input(z.object({ page: z.number().int().positive().max(100_000).default(1), pageSize: z.number().int().min(1).max(100).default(12), search: z.string().trim().max(128).default("") })).query(({ input }) => db.getUsersPage(input)),
  summary: adminProcedure.query(async () => {
    const [counts, stats] = await Promise.all([db.getUserManagementCounts(), db.getDashboardStats()]);
    return { ...counts, totalRules: stats.totalRules, activeRules: stats.activeRules, totalTrafficIn: stats.totalTrafficIn, totalTrafficOut: stats.totalTrafficOut };
  }),
  create: adminProcedure.input(z.object({ username: z.string().min(1).max(64), password: z.string().min(6).max(128), name: z.string().trim().max(24).optional(), email: z.string().email().max(320).optional(), canAddRules: z.boolean().default(false) })).mutation(async ({ input, ctx }) => {
    if (await db.getUserByUsername(input.username)) { console.warn(`[Users] Create user rejected duplicate username=${maskIdentifier(input.username)} ${actorLabel(ctx)}`); throw new Error("用户名已存在"); }
    const id = await db.createUser({ ...input, role: "user" });
    console.info(`[Users] Created user userId=${id} username=${maskIdentifier(input.username)} ${actorLabel(ctx)}`);
    return { id };
  }),
  updateRole: adminProcedure.input(z.object({ userId: z.number(), role: z.enum(["user", "admin"]) })).mutation(async ({ input, ctx }) => {
    if (input.role === "admin") { console.warn(`[Users] Role update rejected userId=${input.userId} requestedRole=admin ${actorLabel(ctx)}`); throw new Error("出于安全考虑，不允许将用户提升为管理员"); }
    if ((await db.getUserById(input.userId))?.role === "admin") { console.warn(`[Users] Role update rejected target is admin userId=${input.userId} ${actorLabel(ctx)}`); throw new Error("不允许修改管理员账户的角色"); }
    await db.updateUserRole(input.userId, input.role); await db.setUserForwardAccess(input.userId, false); await refreshUserForwardEndpoints(input.userId, "user-role-updated");
    console.info(`[Users] Updated role userId=${input.userId} role=${input.role} ${actorLabel(ctx)}`);
    return { success: true };
  }),
  resetPassword: adminProcedure.input(z.object({ userId: z.number(), username: z.string().trim().min(1).max(64).optional(), name: z.string().trim().max(24).nullable().optional(), avatar: z.string().max(90 * 1024).optional(), newPassword: z.string().max(128).optional() })).mutation(async ({ input, ctx }) => {
    const target = await db.getUserById(input.userId); if (!target) throw new Error("用户不存在");
    const username = input.username?.trim(), password = input.newPassword?.trim() || "";
    if (username && username !== target.username) { const ex = await db.getUserByUsername(username); if (ex && ex.id !== input.userId) throw new Error("账号已存在"); }
    if (password && password.length < 6) throw new Error("密码至少6个字符");
    if (input.avatar !== undefined && !isValidAvatarValue(input.avatar)) throw new Error("头像格式不支持或超过 50K");
    if (!username && input.name === undefined && input.avatar === undefined && !password) throw new Error("没有需要保存的修改");
    await db.updateUserAccount(input.userId, { username, name: input.name, avatar: input.avatar, password: password || undefined });
    console.info(`[Users] Updated account userId=${input.userId} usernameChanged=${!!username && username !== target.username} passwordChanged=${!!password} ${actorLabel(ctx)}`);
    return { success: true };
  }),
  updateAvatar: protectedProcedure.input(z.object({ userId: z.number().optional(), avatar: z.string().max(90 * 1024) })).mutation(async ({ input, ctx }) => {
    const userId = input.userId ?? ctx.user.id; ensureAdminOrSelf(ctx, userId);
    if (!isValidAvatarValue(input.avatar)) throw new Error("头像格式不支持或超过 50K");
    if (!await db.getUserById(userId)) throw new Error("用户不存在");
    const quota = await db.updateUserAvatarWithQuota(userId, input.avatar, { actorRole: ctx.user.role, countQuota: userId === ctx.user.id });
    console.info(`[Users] Updated avatar userId=${userId} ${actorLabel(ctx)}`);
    return { success: true, quota };
  }),
  randomAvatar: protectedProcedure.input(z.object({ userId: z.number().optional() }).optional()).mutation(async ({ input, ctx }) => {
    const userId = input?.userId ?? ctx.user.id; ensureAdminOrSelf(ctx, userId);
    if (!await db.getUserById(userId)) throw new Error("用户不存在");
    const result = await db.updateUserAvatarRandomWithQuota(userId, { actorRole: ctx.user.role, countQuota: userId === ctx.user.id });
    console.info(`[Users] Randomized avatar userId=${userId} ${actorLabel(ctx)}`);
    return { success: true, ...result };
  }),
  avatarQuota: protectedProcedure.input(z.object({ userId: z.number().optional() }).optional()).query(({ input, ctx }) => {
    const userId = input?.userId ?? ctx.user.id; ensureAdminOrSelf(ctx, userId); return db.getUserAvatarQuota(userId);
  }),
  delete: adminProcedure.input(userIdInput).mutation(async ({ input, ctx }) => {
    if (input.userId === ctx.user.id) throw new Error("不能删除当前登录账户");
    await db.deleteUserPermissions(input.userId);
    const deleted = await db.deleteUser(input.userId);
    clearLinkAccessScopeCache(); displayQueries.invalidate();
    console.info(`[Users] Deleted user userId=${input.userId} deletedRules=${deleted?.deletedRuleCount ?? 0} ${actorLabel(ctx)}`);
    return { success: true };
  }),
  getHostPermissions: adminProcedure.input(userIdInput).query(({ input }) => db.getUserAllowedHostIds(input.userId)),
  setHostPermissions: adminProcedure.input(z.object({ userId: z.number(), hostIds: z.array(z.number()).max(5000) })).mutation(({ input, ctx }) => setUserResourcePerms(input.userId, db.setUserHostPermissions, input.hostIds, "host", ctx)),
  getForwardGroupPermissions: adminProcedure.input(userIdInput).query(({ input }) => db.getUserManualAllowedForwardGroupIds(input.userId)),
  setForwardGroupPermissions: adminProcedure.input(z.object({ userId: z.number(), forwardGroupIds: z.array(z.number()).max(5000) })).mutation(({ input, ctx }) => setUserResourcePerms(input.userId, db.setUserForwardGroupPermissions, input.forwardGroupIds, "forward group", ctx)),
  changeResourcePermissions: adminProcedure.input(z.object({ userId: z.number().int().positive(), resource: z.enum(["host", "tunnel", "group"]), operation: z.enum(["add", "remove"]), resourceIds: z.array(z.number().int().positive()).min(1).max(100) })).mutation(({ input, ctx }) => withKeyedTaskLock(`user-resource-permissions:${input.userId}`, async () => {
    if (!(await db.getUserById(input.userId))) throw new Error("用户不存在");
    const ops = RESOURCE_PERM_OPS[input.resource];
    if (input.operation === "add") for (const id of input.resourceIds) if (!(await ops.find(id))) throw new Error(`资源不存在：${input.resource} #${id}`);
    const prev = await ops.get(input.userId), next = input.operation === "add" ? Array.from(new Set([...prev, ...input.resourceIds])) : prev.filter((id) => !input.resourceIds.includes(id));
    await ops.set(input.userId, next); clearLinkAccessScopeCache(); await reconcileUserRuleResourceAuthorization(input.userId);
    console.info(`[Users] Changed resource permissions userId=${input.userId} resource=${input.resource} operation=${input.operation} count=${input.resourceIds.length} ${actorLabel(ctx)}`);
    return { success: true, userId: input.userId, count: next.length };
  })),
  allHostPermissions: adminProcedure.query(() => db.getAllUserHostPermissions()),
  getTunnelPermissions: adminProcedure.input(userIdInput).query(({ input }) => db.getUserAllowedTunnelIds(input.userId)),
  setTunnelPermissions: adminProcedure.input(z.object({ userId: z.number(), tunnelIds: z.array(z.number()).max(5000) })).mutation(({ input, ctx }) => setUserResourcePerms(input.userId, db.setUserTunnelPermissions, input.tunnelIds, "tunnel", ctx)),
  allTunnelPermissions: adminProcedure.query(() => db.getAllUserTunnelPermissions()),
  getUserQuotaUsage: protectedProcedure.input(userIdInput).query(async ({ input, ctx }) => {
    ensureAdminOrSelf(ctx, input.userId);
    const [ruleCount, portCount] = await Promise.all([db.getUserRuleCount(input.userId), db.getUserPortCount(input.userId)]);
    return { ruleCount, portCount };
  }),
  updateTrafficSettings: adminProcedure.input(z.object({
    userId: z.number(), trafficLimit: z.number().min(0).optional(), gostRateLimitIn: z.number().int().min(0).max(1_000_000).optional(), gostRateLimitOut: z.number().int().min(0).max(1_000_000).optional(),
    expiresAt: z.string().max(64).nullable().optional(), trafficAutoReset: z.boolean().optional(), trafficResetDay: z.number().min(1).max(28).optional(), canAddRules: z.boolean().optional(),
    displayRemark: z.string().trim().max(24).nullable().optional(), maxRules: z.number().min(0).optional(), maxPorts: z.number().min(0).optional(), maxConnections: z.number().min(0).optional(), maxIPs: z.number().min(0).optional(), allowedForwardTypes: z.string().max(256).nullable().optional(),
  })).mutation(async ({ input, ctx }) => {
    const { userId, expiresAt, allowedForwardTypes, ...rest } = input, data: any = { ...rest };
    for (const [src, dst] of MANUAL_NUMERIC_ENTITLEMENTS) if (data[src] !== undefined) { data[dst] = Math.max(0, Math.floor(Number(data[src]) || 0)); delete data[src]; }
    if (expiresAt !== undefined) {
      if (expiresAt) {
        const parsed = new Date(expiresAt);
        if (!Number.isFinite(parsed.getTime())) throw new Error("到期时间格式无效");
        data.manualExpiresAt = parsed;
      } else {
        data.manualExpiresAt = null;
      }
    }
    if (allowedForwardTypes !== undefined) {
      const set = new Set((allowedForwardTypes ?? "").split(",").map((s) => s.trim()).filter(Boolean)), valid = FORWARD_TYPES.filter((t) => set.has(t));
      data.allowedForwardTypes = allowedForwardTypes === null || valid.length === FORWARD_TYPES.length ? null : valid.join(",");
    }
    if (input.displayRemark !== undefined) data.displayRemark = input.displayRemark?.trim() || null;
    if (input.canAddRules !== undefined) { data.manualCanAddRules = input.canAddRules; data.forwardAccessPauseReason = input.canAddRules ? null : "manual"; delete data.canAddRules; }
    const shouldRefresh = ["manualGostRateLimitIn", "manualGostRateLimitOut", "manualMaxConnections", "manualMaxIPs"].some((k) => Object.prototype.hasOwnProperty.call(data, k));
    const beforeUser = await db.getUserById(userId), eff = await db.updateUserManualEntitlements(userId, data);
    if (shouldRefresh && !(!eff.canAddRules && (Boolean(beforeUser?.canAddRules) || Number(eff.disabledRuleCount || 0) > 0))) {
      for (const rule of (await db.getForwardRulesForUserSync(userId)) as any[]) { const hid = Number(rule.hostId || 0); if (hid > 0) invalidateAgentDesiredStateCache(hid); }
      await refreshUserForwardEndpoints(userId, "user-runtime-limits-updated", { urgent: true, preserveOrdinaryRuntime: onlyPortAccessLimitChanged(beforeUser, eff) });
    }
    displayQueries.invalidate();
    console.info(`[Users] Updated traffic settings userId=${userId} keys=${Object.keys(data).join(",") || "none"} ${actorLabel(ctx)}`);
    return { success: true };
  }),
  setForwardAccess: adminProcedure.input(z.object({ userId: z.number(), enabled: z.boolean() })).mutation(async ({ input, ctx }) => {
    await setUserForwardAccessCommand({ actor: ctx.user, targetUserId: input.userId, enabled: input.enabled });
    console.info(`[Users] Forward access ${input.enabled ? "enabled" : "disabled"} userId=${input.userId} ${actorLabel(ctx)}`);
    return { success: true };
  }),
  setAccountEnabled: adminProcedure.input(z.object({ userId: z.number(), enabled: z.boolean() })).mutation(async ({ input, ctx }) => {
    const result = await setUserAccountEnabledCommand({ actor: ctx.user, targetUserId: input.userId, enabled: input.enabled });
    console.info(`[Users] Account ${input.enabled ? "enabled" : "disabled"} userId=${input.userId} ${actorLabel(ctx)}`);
    return { success: true, forwardAccessRestored: result.forwardAccessRestored };
  }),
  resetTraffic: adminProcedure.input(userIdInput).mutation(async ({ input, ctx }) => {
    const result = await resetUserTrafficCommand({ actor: ctx.user, targetUserId: input.userId });
    console.info(`[Users] Reset traffic userId=${input.userId} ${actorLabel(ctx)}`);
    return { success: true, forwardAccessRestored: result.forwardAccessRestored };
  }),
});
