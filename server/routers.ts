import crypto from "node:crypto";
import dns from "node:dns";
import net from "node:net";
import { TRPCError } from "@trpc/server";
import { z } from "zod";
import type { User } from "../drizzle/schema";
import { ACCOUNT_DISABLED_ERR_MSG, COOKIE_NAME, SESSION_REPLACED_ERR_MSG } from "../shared/const";
import { isValidAvatarValue } from "../shared/avatar";
import { operationsRange } from "../shared/billingTime";
import { FORWARD_TYPES } from "../shared/forwardTypes";
import { hostTableLayoutSchema, normalizeHostTableLayout, normalizeRuleTableLayout, ruleTableLayoutSchema } from "../shared/tableLayout";
import { adminProcedure, authenticatedProcedure, protectedProcedure, publicProcedure, router } from "./_core/context";
import { clearRequestSessionCookie, getSessionCookieName, setSessionCookie } from "./_core/cookies";
import { appendPanelLog } from "./_core/panelLogger";
import { systemRouter } from "./_core/systemRouter";
import * as db from "./db";
import { DEV_PANEL_LOGGED_OUT_COOKIE, ENV, getDevPanelLogoutCookieOptions, isDevPanelMode } from "./env";
import { posInt, rowBool } from "./repositories/repositoryUtils";
import { revokeAuthSession } from "./repositories/sessionRepository";
import { dashboardSummaries, operationsSummaries } from "./backgroundSummaryCache";
import { displayQueries } from "./displayQueryCache";
import { canUseForwardRuleResource, clearLinkAccessScopeCache, getLinkAccessScope } from "./linkAccessView";
import { AUTO_IPERF3_SERVER_PORT, buildLinkSpeedPlan, cancelLinkSpeedJob, createLinkSpeedJob, diagnoseNetwork, enqueueIperf3AgentTask, enqueueLookingGlassAgentTask, getIperf3Status, getLinkSpeedJob, getLookingGlassAgentTaskStatus, hasActiveIperf3Task, hasActiveLookingGlassTask, latestLinkSpeedJob, linkSpeedHostSupported, type Iperf3Status, type LookingGlassTaskStatus } from "./agentDiagTasks";
import { pushAgentRefresh } from "./agentEvents";
import { invalidateAgentDesiredStateCache, onlyPortAccessLimitChanged } from "./agentHeartbeatRoute";
import { authCaptcha, authRateLimitState, CaptchaRefreshRateLimitError, clearAuthAccountFailures, getAuthCaptchaConfig, recordPasswordFailure, toPublicAuthCaptchaConfig } from "./authCaptcha";
import { getClientIp, isRestrictedIp } from "./backendListener";
import { mapWithConcurrency, trafficBillingUserLockKey, withKeyedTaskLock } from "./boundedCache";
import { isPortAllowedByPolicy, portPolicyErrorMessage, portPolicyFrom, releaseHostPortReservations } from "./portReservations";
import { createLoginAuthSession, getSessionKindField, parseSessionLease, randomId, resolveRequestedSessionKind, SESSION_TOKEN_TTL_MS, SESSION_TOKEN_TTL_SECONDS, signHs256Jwt, stripSessionSensitiveFields, verifyHs256Jwt, type SessionKind } from "./session";
import { ensureAdminOrSelf, maskIdentifier, pageInputShape, pushTunnelEndpointRefresh, refreshUserForwardEndpoints, requireHostAccess } from "./routers/helpers";
import { forwardGroupsRouter } from "./routers/forwardGroups";
import { hostsRouter } from "./routers/hosts";
import { rulesRouter } from "./routers/rules";
import { tunnelsRouter } from "./routers/tunnels";

const captchaTypeSchema = z.enum(["slider", "word_click", "rotate", "concat"]);
const recordPasswordFail = (ip: string, u: string) => { recordPasswordFailure(ip, u); authCaptcha.recordLoginFailure(ip, u); };
const clearLoginFail = (ip: string, u: string) => { clearAuthAccountFailures(ip, u); authCaptcha.clearLoginCaptchaRequirement(ip, u); };
const assertNotRateLimited = (ip: string, u: string, subject: string) => { const lim = authRateLimitState(ip, u); if (lim.limited) { console.warn(`[Auth] Login rate limited ${subject} ip=${ip} retryAfter=${lim.retryAfterSeconds}s`); throw new TRPCError({ code: "TOO_MANY_REQUESTS", message: `LOGIN_RATE_LIMITED:${Math.ceil(lim.retryAfterSeconds / 60)}` }); } };
const retireOwnLegacyCookie = (ctx: any) => { const legacy = typeof ctx?.req?.cookies?.[COOKIE_NAME] === "string" ? ctx.req.cookies[COOKIE_NAME].trim() : ""; if (legacy && ENV.cookieSecret && typeof ctx?.res?.clearCookie === "function") try { verifyHs256Jwt(legacy, ENV.cookieSecret); clearRequestSessionCookie(ctx.res, ctx.req, COOKIE_NAME); } catch {} };
async function issueLoginSession(ctx: any, user: User, sessionKind: SessionKind, mobile?: boolean) {
  if (user?.accountEnabled === false) throw new TRPCError({ code: "UNAUTHORIZED", message: ACCOUNT_DISABLED_ERR_MSG });
  const sid = randomId(24);
  await createLoginAuthSession({ userId: user.id, sid, kind: sessionKind, expiresAt: new Date(Date.now() + SESSION_TOKEN_TTL_MS) });
  const token = signHs256Jwt({ userId: user.id, sid, kind: sessionKind, scope: getSessionCookieName(ctx.req) }, ENV.cookieSecret, SESSION_TOKEN_TTL_SECONDS);
  setSessionCookie(ctx.res, ctx.req, token); retireOwnLegacyCookie(ctx);
  if (isDevPanelMode() && typeof ctx.res?.clearCookie === "function") ctx.res.clearCookie(DEV_PANEL_LOGGED_OUT_COOKIE, { ...getDevPanelLogoutCookieOptions(ctx.req), maxAge: -1 });
  return { ...stripSessionSensitiveFields(user), mobileToken: mobile ? token : null };
}
const createLoginSession = (ctx: any, user: User, mobile?: boolean) => issueLoginSession(ctx, user, resolveRequestedSessionKind(ctx.req, mobile), mobile);
const authRouter = router({
  me: publicProcedure.query(({ ctx }) => {
    if (!ctx.user) {
      if (ctx.authFailureReason === "session_replaced" || ctx.authFailureReason === "account_disabled") {
        if (ctx.authFailureCookieName) clearRequestSessionCookie(ctx.res, ctx.req, ctx.authFailureCookieName);
        throw new TRPCError({ code: "UNAUTHORIZED", message: ctx.authFailureReason === "session_replaced" ? SESSION_REPLACED_ERR_MSG : ACCOUNT_DISABLED_ERR_MSG });
      }
      return null;
    }
    if ((ctx.user as any).accountEnabled === false) { clearRequestSessionCookie(ctx.res, ctx.req, ctx.authSession?.cookieName || undefined); retireOwnLegacyCookie(ctx); throw new TRPCError({ code: "UNAUTHORIZED", message: ACCOUNT_DISABLED_ERR_MSG }); }
    return stripSessionSensitiveFields(ctx.user);
  }),
  createCaptcha: publicProcedure.input(z.object({ purpose: z.enum(["login"]).default("login"), type: captchaTypeSchema.optional() }).optional()).mutation(async ({ input, ctx }) => {
    const cfg = await getAuthCaptchaConfig(); if (!cfg.enabled || cfg.mode !== "local") throw new TRPCError({ code: "BAD_REQUEST", message: "验证码方式已更改，请刷新页面" });
    ctx.res.setHeader?.("Cache-Control", "no-store");
    try { return authCaptcha.createLocalChallenge(cfg.provider, getClientIp(ctx.req), input?.purpose ?? "login", input?.type); }
    catch (err) {
      if (err instanceof CaptchaRefreshRateLimitError) throw new TRPCError({ code: "TOO_MANY_REQUESTS", message: `CAPTCHA_REFRESH_RATE_LIMITED:${err.retryAfterSeconds}` });
      if (err instanceof Error && err.message === "CAPTCHA_PROVIDER_MISMATCH") throw new TRPCError({ code: "BAD_REQUEST", message: "验证码方式已更改，请刷新页面" });
      throw err;
    }
  }),
  verifyCaptcha: publicProcedure.input(z.object({ purpose: z.enum(["login"]).default("login"), captchaId: z.string().trim().min(1).max(64), captchaType: captchaTypeSchema, sliderValue: z.number().finite().optional(), clickPoints: z.array(z.object({ x: z.number().finite(), y: z.number().finite() })).max(6).optional() })).mutation(async ({ input, ctx }) => { const cfg = await getAuthCaptchaConfig(); if (!cfg.enabled || cfg.mode !== "local") throw new TRPCError({ code: "BAD_REQUEST", message: "验证码方式已更改，请刷新页面" }); ctx.res.setHeader?.("Cache-Control", "no-store"); return { verified: authCaptcha.preverifyLocalChallenge(cfg.provider, input, getClientIp(ctx.req), input.purpose) }; }),
  needsCaptcha: publicProcedure.input(z.object({ username: z.string().max(256).optional().default("") }).optional()).query(async ({ input, ctx }) => { const cfg = await getAuthCaptchaConfig(); return { ...toPublicAuthCaptchaConfig(cfg), required: cfg.enabled && authCaptcha.requiresLoginCaptcha(getClientIp(ctx.req), input?.username ?? "") }; }),
  login: publicProcedure.input(z.object({ username: z.string().min(1, "请输入用户名").max(256), password: z.string().min(1, "请输入密码").max(1024), turnstileToken: z.string().trim().min(1).max(2048).optional(), captchaId: z.string().trim().min(1).max(64).optional(), captchaType: captchaTypeSchema.optional(), sliderValue: z.number().finite().optional(), clickPoints: z.array(z.object({ x: z.number().finite(), y: z.number().finite() })).max(6).optional(), mobile: z.boolean().optional() })).mutation(async ({ input, ctx }) => {
    const ip = getClientIp(ctx.req); assertNotRateLimited(ip, input.username, `username=${maskIdentifier(input.username)}`);
    const captcha = await getAuthCaptchaConfig(); let captchaVerified = false;
    if (captcha.enabled && authCaptcha.requiresLoginCaptcha(ip, input.username)) {
      if (!authCaptcha.hasAnyResponsePayload(input)) throw new TRPCError({ code: "BAD_REQUEST", message: "CAPTCHA_REQUIRED" });
      if (!(await authCaptcha.verifyResponse(captcha, input, ip, "login"))) { recordPasswordFail(ip, input.username); throw new TRPCError({ code: "BAD_REQUEST", message: "CAPTCHA_INVALID" }); }
      captchaVerified = true;
    }
    const user = await db.authenticateUser(input.username, input.password);
    if (!user) { recordPasswordFail(ip, input.username); throw new TRPCError({ code: "UNAUTHORIZED", message: captcha.enabled && !captchaVerified && authCaptcha.requiresLoginCaptcha(ip, input.username) ? "CAPTCHA_REQUIRED_AFTER_FAIL" : "用户名或密码错误" }); }
    if ((user as any).accountEnabled === false) throw new TRPCError({ code: "UNAUTHORIZED", message: ACCOUNT_DISABLED_ERR_MSG });
    assertNotRateLimited(ip, user.username, `userId=${user.id}`);
    clearLoginFail(ip, input.username); if (input.username !== user.username) clearLoginFail(ip, user.username);
    console.info(`[Auth] Login success userId=${user.id} username=${maskIdentifier(user.username)} ip=${ip}`);
    return createLoginSession(ctx, user, input.mobile);
  }),
  logout: publicProcedure.mutation(async ({ ctx }) => {
    clearRequestSessionCookie(ctx.res, ctx.req, ctx.authSession?.cookieName || ctx.authFailureCookieName || undefined); retireOwnLegacyCookie(ctx);
    if (isDevPanelMode() && typeof ctx.res?.cookie === "function") ctx.res.cookie(DEV_PANEL_LOGGED_OUT_COOKIE, "1", getDevPanelLogoutCookieOptions(ctx.req));
    if (ctx.user && ctx.authSession?.sid && ctx.authSession.sid !== "dev-panel") {
      const { id: uid } = ctx.user, { sid, kind } = ctx.authSession;
      await revokeAuthSession(uid, sid, kind, "logout");
      await withKeyedTaskLock(`auth-session-lease:${uid}`, async () => { const latest = await db.getUserById(uid); if (latest && parseSessionLease(String((latest as any)[getSessionKindField(kind)] || ""))?.sid === sid) await db.clearUserSessionToken(uid, kind); });
    }
    return { success: true } as const;
  }),
  completeInitialPassword: authenticatedProcedure.input(z.object({ username: z.string().trim().max(64).optional(), newPassword: z.string().min(8, "新密码至少 8 个字符").max(128, "新密码最多 128 个字符") })).mutation(async ({ input, ctx }) => { try { const updated = await db.completeInitialPasswordChange(ctx.user.id, input); console.info(`[Auth] Initial password updated userId=${updated.id} username=${maskIdentifier(updated.username)}`); return createLoginSession(ctx, updated); } catch (err) { if (err instanceof TRPCError) throw err; throw new TRPCError({ code: "BAD_REQUEST", message: err instanceof Error ? err.message : "密码修改失败" }); } }),
  changePassword: protectedProcedure.input(z.object({ oldPassword: z.string().min(1, "请输入当前密码").max(1024), newPassword: z.string().min(8, "新密码至少 8 个字符").max(128, "新密码最多 128 个字符") })).mutation(async ({ input, ctx }) => { if (!await db.changeUserPassword(ctx.user.id, input.oldPassword, input.newPassword)) throw new TRPCError({ code: "BAD_REQUEST", message: "当前密码错误" }); if (typeof ctx.res?.cookie === "function") { const refreshed = await db.getUserById(ctx.user.id); if (refreshed && (refreshed as any).accountEnabled !== false) await issueLoginSession(ctx, refreshed, ctx.authSession?.kind || resolveRequestedSessionKind(ctx.req)); } return { success: true }; }),
  updateRuleTableLayout: protectedProcedure.input(z.object({ accountId: z.number().int().positive(), layout: ruleTableLayoutSchema }).strict()).mutation(async ({ input, ctx }) => { if (input.accountId !== ctx.user.id) throw new TRPCError({ code: "FORBIDDEN" }); await db.updateUserProfile(ctx.user.id, { ruleTableLayout: JSON.stringify(normalizeRuleTableLayout(input.layout)) }); return { success: true }; }),
  updateHostTableLayout: protectedProcedure.input(z.object({ accountId: z.number().int().positive(), layout: hostTableLayoutSchema }).strict()).mutation(async ({ input, ctx }) => { if (input.accountId !== ctx.user.id) throw new TRPCError({ code: "FORBIDDEN" }); await db.updateUserProfile(ctx.user.id, { hostTableLayout: JSON.stringify(normalizeHostTableLayout(input.layout)) }); return { success: true }; }),
  updateProfile: protectedProcedure.input(z.object({ name: z.string().trim().min(1).max(24).optional(), email: z.string().email().max(320).optional(), displayRemark: z.string().trim().max(24).nullable().optional() })).mutation(async ({ input, ctx }) => { await db.updateUserProfile(ctx.user.id, { ...input, name: input.name === undefined ? undefined : input.name.trim(), displayRemark: input.displayRemark === undefined ? undefined : input.displayRemark?.trim() || null }); return { success: true }; }),
});
const REVOKED_REASON = "资源授权已失效，请编辑规则并选择当前有权限的端口转发或隧道";
const actorLabel = (ctx: { user?: { id: number } | null }) => `adminId=${ctx.user?.id ?? "unknown"}`, userIdInput = z.object({ userId: z.number() });
const RESOURCE_PERM_OPS = { host: { find: db.getHostById, get: db.getUserAllowedHostIds, set: db.setUserHostPermissions }, tunnel: { find: db.getTunnelById, get: db.getUserAllowedTunnelIds, set: db.setUserTunnelPermissions }, group: { find: db.getForwardGroupById, get: db.getUserManualAllowedForwardGroupIds, set: db.setUserForwardGroupPermissions } } as const;
const MANUAL_ENT_KEYS = [["trafficLimit", "manualTrafficLimit"], ["gostRateLimitIn", "manualGostRateLimitIn"], ["gostRateLimitOut", "manualGostRateLimitOut"], ["maxRules", "manualMaxRules"], ["maxPorts", "manualMaxPorts"], ["maxConnections", "manualMaxConnections"], ["maxIPs", "manualMaxIPs"]] as const;
async function reconcileUserRuleAuth(userId: number) {
  const [rules, user] = await Promise.all([db.getForwardRules(userId), db.getUserById(userId)]); if (!user) throw new Error("用户不存在");
  const access = await getLinkAccessScope({ id: Number(user.id), role: String(user.role || "user") }), revoked = (rules as any[]).filter((r) => !canUseForwardRuleResource(r, access));
  const changed = revoked.filter((r) => rowBool(r.isEnabled) || rowBool(r.isRunning) || String(r.protocolBlockReason || "") !== REVOKED_REASON);
  await mapWithConcurrency(changed, 8, (r) => db.updateForwardRule(Number(r.id), { isEnabled: false, isRunning: false, disabledByUser: false, disabledByTunnel: false, disabledByGroup: false, protocolBlockReason: REVOKED_REASON } as any));
  await mapWithConcurrency([...new Set(revoked.map((r) => posInt(r.forwardGroupId)).filter(Boolean))], 4, async (gid) => { await db.syncForwardGroupRules(gid); await db.runForwardGroupFailover(gid); });
  await mapWithConcurrency([...new Set(changed.filter((r) => !posInt(r.forwardGroupId)).map((r) => posInt(r.tunnelId)).filter(Boolean))], 4, async (tid) => { const t = await db.getTunnelById(tid); if (t) await pushTunnelEndpointRefresh(t, "rule-resource-authorization-revoked", { urgent: true }); });
  for (const hid of new Set(changed.filter((r) => !posInt(r.forwardGroupId) && !posInt(r.tunnelId)).map((r) => posInt(r.hostId)).filter(Boolean))) pushAgentRefresh(hid, "rule-resource-authorization-revoked", { urgent: true });
}
const requireTargetUser = async (userId: number) => { const t = await db.getUserById(userId); if (!t) throw new Error("用户不存在"); return t; };
const recoverForwardAccess = async (userId: number, prefix: string) => { const rec = await db.recoverUserForwardAccessIfEligible(userId); if (rec.restored) await refreshUserForwardEndpoints(userId, `${prefix}-forward-restored`); return rec; };
async function setUserResourcePerms(userId: number, setter: (id: number, ids: number[]) => Promise<unknown>, ids: number[], label: string, ctx: any) {
  await withKeyedTaskLock(`user-resource-permissions:${userId}`, async () => { await setter(userId, ids); clearLinkAccessScopeCache(); await reconcileUserRuleAuth(userId); });
  console.info(`[Users] Updated ${label} permissions userId=${userId} count=${ids.length} ${actorLabel(ctx)}`); return { success: true };
}
const usersRouter = router({
  list: adminProcedure.query(() => db.getAllUsers()),
  options: adminProcedure.query(() => db.getUserOptions()),
  optionsPage: adminProcedure.input(z.object({ search: z.string().trim().max(128).default(""), cursor: z.number().int().positive().optional(), limit: z.number().int().min(1).max(50).default(20), excludeUserId: z.number().int().positive().optional() })).query(({ input }) => db.getUserOptionsPage(input)),
  optionsByIds: adminProcedure.input(z.object({ ids: z.array(z.number().int().positive()).max(100) })).query(({ input }) => db.getUserOptionsByIds(input.ids)),
  listPage: adminProcedure.input(z.object({ ...pageInputShape, search: z.string().trim().max(128).default("") })).query(({ input }) => db.getUsersPage(input)),
  summary: adminProcedure.query(async () => { const [c, s] = await Promise.all([db.getUserManagementCounts(), db.getDashboardStats()]); return { ...c, totalRules: s.totalRules, activeRules: s.activeRules, totalTrafficIn: s.totalTrafficIn, totalTrafficOut: s.totalTrafficOut }; }),
  create: adminProcedure.input(z.object({ username: z.string().min(1).max(64), password: z.string().min(6).max(128), name: z.string().trim().max(24).optional(), email: z.string().email().max(320).optional(), canAddRules: z.boolean().default(false) })).mutation(async ({ input, ctx }) => { if (await db.getUserByUsername(input.username)) { console.warn(`[Users] Create user rejected duplicate username=${maskIdentifier(input.username)} ${actorLabel(ctx)}`); throw new Error("用户名已存在"); } const id = await db.createUser({ ...input, role: "user" }); console.info(`[Users] Created user userId=${id} username=${maskIdentifier(input.username)} ${actorLabel(ctx)}`); return { id }; }),
  updateRole: adminProcedure.input(z.object({ userId: z.number(), role: z.enum(["user", "admin"]) })).mutation(async ({ input, ctx }) => { if (input.role === "admin") throw new Error("出于安全考虑，不允许将用户提升为管理员"); if ((await db.getUserById(input.userId))?.role === "admin") throw new Error("不允许修改管理员账户的角色"); await db.updateUserRole(input.userId, input.role); await db.setUserForwardAccess(input.userId, false); await refreshUserForwardEndpoints(input.userId, "user-role-updated"); console.info(`[Users] Updated role userId=${input.userId} role=${input.role} ${actorLabel(ctx)}`); return { success: true }; }),
  resetPassword: adminProcedure.input(z.object({ userId: z.number(), username: z.string().trim().min(1).max(64).optional(), name: z.string().trim().max(24).nullable().optional(), avatar: z.string().max(90 * 1024).optional(), newPassword: z.string().max(128).optional() })).mutation(async ({ input, ctx }) => {
    const target = await requireTargetUser(input.userId), username = input.username?.trim(), password = input.newPassword?.trim() || "";
    if (username && username !== target.username) { const dup = await db.getUserByUsername(username); if (dup && dup.id !== input.userId) throw new Error("账号已存在"); }
    if (password && password.length < 6) throw new Error("密码至少6个字符");
    if (input.avatar !== undefined && !isValidAvatarValue(input.avatar)) throw new Error("头像格式不支持或超过 50K");
    if (!username && input.name === undefined && input.avatar === undefined && !password) throw new Error("没有需要保存的修改");
    await db.updateUserAccount(input.userId, { username, name: input.name, avatar: input.avatar, password: password || undefined });
    console.info(`[Users] Updated account userId=${input.userId} usernameChanged=${!!username && username !== target.username} passwordChanged=${!!password} ${actorLabel(ctx)}`); return { success: true };
  }),
  updateAvatar: protectedProcedure.input(z.object({ userId: z.number().optional(), avatar: z.string().max(90 * 1024) })).mutation(async ({ input, ctx }) => { const uid = input.userId ?? ctx.user.id; ensureAdminOrSelf(ctx, uid); if (!isValidAvatarValue(input.avatar)) throw new Error("头像格式不支持或超过 50K"); await requireTargetUser(uid); return { success: true, quota: await db.updateUserAvatarWithQuota(uid, input.avatar, { actorRole: ctx.user.role, countQuota: uid === ctx.user.id }) }; }),
  randomAvatar: protectedProcedure.input(z.object({ userId: z.number().optional() }).optional()).mutation(async ({ input, ctx }) => { const uid = input?.userId ?? ctx.user.id; ensureAdminOrSelf(ctx, uid); await requireTargetUser(uid); return { success: true, ...(await db.updateUserAvatarRandomWithQuota(uid, { actorRole: ctx.user.role, countQuota: uid === ctx.user.id })) }; }),
  avatarQuota: protectedProcedure.input(z.object({ userId: z.number().optional() }).optional()).query(({ input, ctx }) => { const uid = input?.userId ?? ctx.user.id; ensureAdminOrSelf(ctx, uid); return db.getUserAvatarQuota(uid); }),
  delete: adminProcedure.input(userIdInput).mutation(async ({ input, ctx }) => { if (input.userId === ctx.user.id) throw new Error("不能删除当前登录账户"); await db.deleteUserPermissions(input.userId); const deleted = await db.deleteUser(input.userId); clearLinkAccessScopeCache(); displayQueries.invalidate(); console.info(`[Users] Deleted user userId=${input.userId} deletedRules=${deleted?.deletedRuleCount ?? 0} ${actorLabel(ctx)}`); return { success: true }; }),
  getHostPermissions: adminProcedure.input(userIdInput).query(({ input }) => db.getUserAllowedHostIds(input.userId)),
  setHostPermissions: adminProcedure.input(z.object({ userId: z.number(), hostIds: z.array(z.number()).max(5000) })).mutation(({ input, ctx }) => setUserResourcePerms(input.userId, db.setUserHostPermissions, input.hostIds, "host", ctx)),
  getForwardGroupPermissions: adminProcedure.input(userIdInput).query(({ input }) => db.getUserManualAllowedForwardGroupIds(input.userId)),
  setForwardGroupPermissions: adminProcedure.input(z.object({ userId: z.number(), forwardGroupIds: z.array(z.number()).max(5000) })).mutation(({ input, ctx }) => setUserResourcePerms(input.userId, db.setUserForwardGroupPermissions, input.forwardGroupIds, "forward group", ctx)),
  changeResourcePermissions: adminProcedure.input(z.object({ userId: z.number().int().positive(), resource: z.enum(["host", "tunnel", "group"]), operation: z.enum(["add", "remove"]), resourceIds: z.array(z.number().int().positive()).min(1).max(100) })).mutation(({ input, ctx }) => withKeyedTaskLock(`user-resource-permissions:${input.userId}`, async () => {
    await requireTargetUser(input.userId); const ops = RESOURCE_PERM_OPS[input.resource];
    if (input.operation === "add") for (const id of input.resourceIds) if (!(await ops.find(id))) throw new Error(`资源不存在：${input.resource} #${id}`);
    const prev = await ops.get(input.userId), next = input.operation === "add" ? [...new Set([...prev, ...input.resourceIds])] : prev.filter((id) => !input.resourceIds.includes(id));
    await ops.set(input.userId, next); clearLinkAccessScopeCache(); await reconcileUserRuleAuth(input.userId);
    console.info(`[Users] Changed resource permissions userId=${input.userId} resource=${input.resource} operation=${input.operation} count=${input.resourceIds.length} ${actorLabel(ctx)}`);
    return { success: true, userId: input.userId, count: next.length };
  })),
  allHostPermissions: adminProcedure.query(() => db.getAllUserHostPermissions()),
  getTunnelPermissions: adminProcedure.input(userIdInput).query(({ input }) => db.getUserAllowedTunnelIds(input.userId)),
  setTunnelPermissions: adminProcedure.input(z.object({ userId: z.number(), tunnelIds: z.array(z.number()).max(5000) })).mutation(({ input, ctx }) => setUserResourcePerms(input.userId, db.setUserTunnelPermissions, input.tunnelIds, "tunnel", ctx)),
  allTunnelPermissions: adminProcedure.query(() => db.getAllUserTunnelPermissions()),
  getUserQuotaUsage: protectedProcedure.input(userIdInput).query(async ({ input, ctx }) => { ensureAdminOrSelf(ctx, input.userId); const [ruleCount, portCount] = await Promise.all([db.getUserRuleCount(input.userId), db.getUserPortCount(input.userId)]); return { ruleCount, portCount }; }),
  updateTrafficSettings: adminProcedure.input(z.object({
    userId: z.number(), trafficLimit: z.number().min(0).optional(), gostRateLimitIn: z.number().int().min(0).max(1_000_000).optional(), gostRateLimitOut: z.number().int().min(0).max(1_000_000).optional(),
    expiresAt: z.string().max(64).nullable().optional(), trafficAutoReset: z.boolean().optional(), trafficResetDay: z.number().min(1).max(28).optional(), canAddRules: z.boolean().optional(),
    displayRemark: z.string().trim().max(24).nullable().optional(), maxRules: z.number().min(0).optional(), maxPorts: z.number().min(0).optional(), maxConnections: z.number().min(0).optional(), maxIPs: z.number().min(0).optional(), allowedForwardTypes: z.string().max(256).nullable().optional(),
  })).mutation(async ({ input, ctx }) => {
    const { userId, expiresAt, allowedForwardTypes, ...rest } = input, data: any = { ...rest };
    for (const [src, dst] of MANUAL_ENT_KEYS) if (data[src] !== undefined) { data[dst] = Math.max(0, Math.floor(Number(data[src]) || 0)); delete data[src]; }
    if (expiresAt !== undefined) { if (expiresAt) { const parsed = new Date(expiresAt); if (!Number.isFinite(parsed.getTime())) throw new Error("到期时间格式无效"); data.manualExpiresAt = parsed; } else data.manualExpiresAt = null; }
    if (allowedForwardTypes !== undefined) { const set = new Set((allowedForwardTypes ?? "").split(",").map((s) => s.trim()).filter(Boolean)), valid = FORWARD_TYPES.filter((t) => set.has(t)); data.allowedForwardTypes = allowedForwardTypes === null || valid.length === FORWARD_TYPES.length ? null : valid.join(","); }
    if (input.displayRemark !== undefined) data.displayRemark = input.displayRemark?.trim() || null;
    if (input.canAddRules !== undefined) { data.manualCanAddRules = input.canAddRules; data.forwardAccessPauseReason = input.canAddRules ? null : "manual"; delete data.canAddRules; }
    const shouldRefresh = ["manualGostRateLimitIn", "manualGostRateLimitOut", "manualMaxConnections", "manualMaxIPs"].some((k) => Object.prototype.hasOwnProperty.call(data, k));
    const beforeUser = await db.getUserById(userId), eff = await db.updateUserManualEntitlements(userId, data);
    if (shouldRefresh && !(!eff.canAddRules && (Boolean(beforeUser?.canAddRules) || Number(eff.disabledRuleCount || 0) > 0))) {
      for (const rule of (await db.getForwardRulesForUserSync(userId)) as any[]) if (posInt(rule.hostId)) invalidateAgentDesiredStateCache(posInt(rule.hostId));
      await refreshUserForwardEndpoints(userId, "user-runtime-limits-updated", { urgent: true, preserveOrdinaryRuntime: onlyPortAccessLimitChanged(beforeUser, eff) });
    }
    displayQueries.invalidate(); console.info(`[Users] Updated traffic settings userId=${userId} keys=${Object.keys(data).join(",") || "none"} ${actorLabel(ctx)}`); return { success: true };
  }),
  setForwardAccess: adminProcedure.input(z.object({ userId: z.number(), enabled: z.boolean() })).mutation(async ({ input, ctx }) => {
    const target = await requireTargetUser(input.userId); if (String(target.role) === "admin") throw new Error("管理员默认拥有全部转发权限");
    await db.updateUserManualEntitlements(input.userId, { manualCanAddRules: input.enabled, forwardAccessPauseReason: input.enabled ? null : "manual" });
    if (!input.enabled) await db.disableAllUserRules(input.userId);
    await refreshUserForwardEndpoints(input.userId, `user-forward-${input.enabled ? "enabled" : "disabled"}`);
    appendPanelLog("info", `[UserCommand] action=forward.${input.enabled ? "enable" : "disable"} actor=${ctx.user.id} target=${input.userId}`); return { success: true };
  }),
  setAccountEnabled: adminProcedure.input(z.object({ userId: z.number(), enabled: z.boolean() })).mutation(async ({ input, ctx }) => {
    if (!input.enabled && input.userId === ctx.user.id) throw new Error("不能禁用当前登录账户");
    const target = await requireTargetUser(input.userId); if (!input.enabled && String(target.role) === "admin") throw new Error("不能禁用管理员账户");
    await db.setUserAccountEnabled(input.userId, input.enabled);
    const forwardAccessRestored = input.enabled ? (await recoverForwardAccess(input.userId, "user-account-enabled")).restored : (await refreshUserForwardEndpoints(input.userId, "user-account-disabled"), false);
    console.info(`[Users] Account ${input.enabled ? "enabled" : "disabled"} userId=${input.userId} ${actorLabel(ctx)}`); return { success: true, forwardAccessRestored };
  }),
  resetTraffic: adminProcedure.input(userIdInput).mutation(async ({ input, ctx }) => { await requireTargetUser(input.userId); await withKeyedTaskLock(trafficBillingUserLockKey(input.userId), () => db.resetUserTrafficAndBillingUsage(input.userId)); const recovery = await recoverForwardAccess(input.userId, "user-traffic-reset"); console.info(`[Users] Reset traffic userId=${input.userId} ${actorLabel(ctx)}`); return { success: true, forwardAccessRestored: recovery.restored }; }),
});
const lgMethodSchema = z.enum(["ping", "ping6", "traceroute", "traceroute6", "mtr", "mtr6", "tcp"]);
const LG_LABELS: Record<string, string> = { ping6: "Ping IPv6", traceroute6: "Traceroute IPv6", mtr6: "MTR IPv6" };
const stripHost = (raw: string, stripPlainPort = false) => { const v = raw.replace(/^https?:\/\//i, "").split(/[/?#]/)[0].trim(); if (v.startsWith("[") && v.includes("]")) return v.slice(1, v.indexOf("]")); return stripPlainPort && !net.isIP(v) && v.includes(":") ? v.split(":")[0] : v; };
const agentPublicAddr = (host: any) => { const raw = String(host?.ipv4 || host?.ipv6 || host?.ip || host?.entryIp || "").trim(), v = raw && raw.toLowerCase() !== "unknown" ? stripHost(raw, true) : ""; if (!v || v.toLowerCase() === "unknown") throw new Error("该主机缺少可用于 iperf3 测试的公网地址"); return v; };
const decorateLg = (s: LookingGlassTaskStatus, h: any) => ({ ...s, sourceHostId: Number(h.id), sourceHostName: String(h.name || `Host #${h.id}`) });
const decorateIperf3 = (s: Iperf3Status, h: any) => { const address = agentPublicAddr(h), port = Number(s.port || AUTO_IPERF3_SERVER_PORT); return { ...s, port, hostId: Number(h.id), hostName: String(h.name || `Host #${h.id}`), hostAddress: address, commands: { upload: port > 0 ? `iperf3 -c ${address} -p ${port}` : "", download: port > 0 ? `iperf3 -c ${address} -p ${port} -R` : "" } }; };
async function resolveLgTarget(target: string, method: z.infer<typeof lgMethodSchema>) {
  const family = method.endsWith("6") ? 6 : method === "tcp" ? 0 : 4, literal = net.isIP(target);
  let resolved: Array<{ address: string; family: number }>, timer: ReturnType<typeof setTimeout> | undefined;
  try { resolved = literal ? [{ address: target, family: literal }] : await Promise.race([dns.promises.lookup(target, { all: true, family, verbatim: true }), new Promise<never>((_, rej) => { timer = setTimeout(() => rej(new Error("DNS 查询超时")), 8_000); timer.unref?.(); })]); }
  catch (err: any) { throw new Error(method.endsWith("6") ? `目标 ${target} 没有可用 IPv6 地址，无法执行 IPv6 网络测试` : `目标 ${target} 无法解析：${err?.message || "DNS 查询失败"}`); }
  finally { if (timer) clearTimeout(timer); }
  if (!resolved.length) throw new Error("目标无法解析");
  const bad = resolved.find((e) => isRestrictedIp(e.address, false)); if (bad) throw new Error(`目标解析到内网或保留地址，已拒绝执行：${bad.address}`);
  const pref = resolved.find((e) => family === 0 || e.family === family) || resolved[0];
  return { address: pref.address, family: pref.family, addresses: resolved.map((e) => e.address) };
}
const lookingGlassRouter = router({
  diagnose: adminProcedure.input(z.object({ hostId: z.number().int().positive().optional(), ruleId: z.number().int().positive().optional() }).strict().refine((i) => Number(!!i.hostId) + Number(!!i.ruleId) === 1, "请选择一台主机或一条规则")).query(({ ctx, input }) => diagnoseNetwork(ctx.user, input)),
  hosts: adminProcedure.query(() => db.getHostOptions()),
  clientInfo: adminProcedure.query(({ ctx }) => ({ ip: (String(ctx.req.headers?.["cf-connecting-ip"] || "").trim() || String(ctx.req.headers?.["x-real-ip"] || "").trim() || String(ctx.req.headers?.["x-forwarded-for"] || "").split(",")[0]?.trim() || String(ctx.req.ip || ctx.req.socket?.remoteAddress || "").trim() || "unknown").replace(/^::ffff:/, "") })),
  start: adminProcedure.input(z.object({ method: lgMethodSchema, target: z.string().min(1).max(253), port: z.number().int().min(1).max(65535).optional(), hostId: z.number().int().positive() })).mutation(async ({ input, ctx }) => {
    const raw = input.target.trim(); if (!raw || raw.length > 253) throw new Error("请输入有效的目标地址"); if (/[\s'"`<>|;&$\\%]/.test(raw)) throw new Error("目标地址包含不支持的字符");
    const target = raw.replace(/^\[|\]$/g, ""), host = await requireHostAccess(ctx, input.hostId) as any;
    if (!host.isOnline) throw new Error("所选主机当前离线，无法执行网络测试");
    if (hasActiveIperf3Task(input.hostId)) throw new Error("该测试主机已有 iperf3 服务端测试正在执行，请停止或等待结束后再开始新的网络测试");
    if (input.method.endsWith("6") && ![host?.ipv6, host?.ip, host?.entryIp, host?.tunnelEntryIp].map((v) => String(v || "").trim()).filter(Boolean).some((v) => net.isIP(stripHost(v)) === 6)) throw new Error(`测试主机「${host.name || `Host #${input.hostId}`}」未检测到 IPv6 地址，无法执行 ${LG_LABELS[input.method] ?? input.method} 测试`);
    const resolved = await resolveLgTarget(target, input.method);
    const { task, status } = enqueueLookingGlassAgentTask(input.hostId, { method: input.method, target, resolvedAddress: resolved.address, resolvedAddresses: resolved.addresses, family: resolved.family, ...(input.method === "tcp" ? { port: input.port || 443 } : {}) });
    pushAgentRefresh(input.hostId, "looking-glass"); return decorateLg({ ...status, taskId: task.taskId }, host);
  }),
  status: adminProcedure.input(z.object({ hostId: z.number().int().positive(), taskId: z.string().min(8).max(128) })).query(async ({ input, ctx }) => { const host = await requireHostAccess(ctx, input.hostId), status = getLookingGlassAgentTaskStatus(input.hostId, input.taskId); if (!status) throw new TRPCError({ code: "NOT_FOUND", message: "网络测试任务不存在或已过期" }); return decorateLg(status, host); }),
  iperf3Start: adminProcedure.input(z.object({ hostId: z.number().int().positive(), port: z.number().int().min(1).max(65535).optional() })).mutation(async ({ input, ctx }) => {
    const host = await requireHostAccess(ctx, input.hostId) as any;
    if (!String(host?.agentToken || "")) throw new Error("该主机未绑定 Agent，无法启动 iperf3 服务端");
    if (!host?.isOnline) throw new Error("所选主机当前离线，无法启动 iperf3 服务端");
    if (hasActiveLookingGlassTask(input.hostId)) throw new Error("该测试主机已有网络测试正在执行，请等待完成后再启动 iperf3 服务端");
    agentPublicAddr(host); const policy = portPolicyFrom(host); let port = input.port;
    if (port !== undefined) { if (!isPortAllowedByPolicy(port, policy)) throw new Error(portPolicyErrorMessage(policy, "iperf3 端口")); if (await db.isPortUsedOnHost(input.hostId, port, undefined, "both")) throw new Error(`端口 ${port} 已被占用，请更换其他端口`); }
    else { const alloc = await db.findAvailablePort(input.hostId, null, null, "both", [], [], [], { sequential: false }); if (!alloc) throw new Error("该主机允许端口区间内已无可用于 iperf3 的端口"); port = alloc; }
    const { status } = enqueueIperf3AgentTask(input.hostId, { op: "start", port }); pushAgentRefresh(input.hostId, "iperf3-start"); return decorateIperf3(status, host);
  }),
  iperf3Stop: adminProcedure.input(z.object({ hostId: z.number().int().positive() })).mutation(async ({ input, ctx }) => { const host = await requireHostAccess(ctx, input.hostId) as any; if (!String(host?.agentToken || "")) throw new Error("该主机未绑定 Agent，无法停止 iperf3 服务端"); const { status } = enqueueIperf3AgentTask(input.hostId, { op: "stop", port: getIperf3Status(input.hostId).port || AUTO_IPERF3_SERVER_PORT }); pushAgentRefresh(input.hostId, "iperf3-stop"); return decorateIperf3(status, host); }),
  iperf3Status: adminProcedure.input(z.object({ hostId: z.number().int().positive() })).query(async ({ input, ctx }) => decorateIperf3(getIperf3Status(input.hostId), await requireHostAccess(ctx, input.hostId))),
});
const hoursSchema = z.number().min(0.5).max(72).default(24), bucketSchema = (def: number) => z.object({ hours: hoursSchema, bucketMinutes: z.number().min(1).max(60).default(def) }).optional();
const dashboardRouter = router({
  stats: protectedProcedure.query(({ ctx }) => dashboardSummaries.get(`${ctx.user.id}:stats`, async () => ({ ...await db.getDashboardStats(ctx.user.id, { includeTraffic: false }), summaryUpdatedAt: new Date() }))),
  quickStart: adminProcedure.query(({ ctx }) => displayQueries.get(ctx.user, "dashboard:quickStart", undefined, () => db.getAdminQuickStartStats())),
  trafficTotals: protectedProcedure.query(({ ctx }) => dashboardSummaries.get(`${ctx.user.id}:trafficTotals`, async () => { const t = await db.getTotalTraffic(ctx.user.id); return { totalTrafficIn: t.totalIn, totalTrafficOut: t.totalOut }; })),
  trafficSeries: protectedProcedure.input(bucketSchema(60)).query(({ input, ctx }) => { const h = input?.hours ?? 24, b = input?.bucketMinutes ?? 60; return dashboardSummaries.get(`${ctx.user.id}:trafficSeries:${h}:${b}`, () => db.getGlobalTrafficSeries({ bucketMinutes: b, since: new Date(Date.now() - h * 3600_000), userId: ctx.user.id })); }),
  trafficBreakdown: protectedProcedure.input(z.object({ hours: hoursSchema, limit: z.number().min(1).max(100).default(30) }).optional()).query(({ input, ctx }) => { const h = input?.hours ?? 24, l = input?.limit ?? 30; return dashboardSummaries.get(`${ctx.user.id}:trafficBreakdown:${h}:${l}`, () => db.getDashboardTrafficBreakdown({ userId: ctx.user.id, since: new Date(Date.now() - h * 3600_000), limit: l })); }),
  tcpingSeries: protectedProcedure.input(bucketSchema(1)).query(({ input, ctx }) => { const h = input?.hours ?? 24, b = input?.bucketMinutes ?? 1; return dashboardSummaries.get(`${ctx.user.id}:tcpingSeries:${h}:${b}`, () => db.getGlobalTcpingSeries({ bucketMinutes: b, since: new Date(Date.now() - h * 3600_000), userId: ctx.user.id })); }),
  userTraffic: protectedProcedure.query(({ ctx }) => { const u = ctx.user; return [{ id: u.id, username: u.username, name: u.name, avatar: u.avatar, role: u.role, trafficLimit: u.trafficLimit, trafficUsed: u.trafficUsed, manualCanAddRules: u.manualCanAddRules, manualTrafficLimit: u.manualTrafficLimit, canAddRules: u.canAddRules, gostRateLimitIn: u.gostRateLimitIn, gostRateLimitOut: u.gostRateLimitOut, expiresAt: u.expiresAt, trafficAutoReset: u.trafficAutoReset, trafficResetDay: u.trafficResetDay }]; }),
});
const operationsRouter = router({
  overview: adminProcedure.input(z.object({ from: z.string().length(10), to: z.string().length(10), userId: z.union([z.literal("self"), z.literal("all"), z.number().int().positive()]).default("self") })).query(({ input, ctx }) => {
    let start: number, end: number; try { ({ start, end } = operationsRange(input.from, input.to)); } catch (err) { throw new TRPCError({ code: "BAD_REQUEST", message: String((err as Error).message) }); }
    const userId = input.userId === "all" ? undefined : input.userId === "self" ? ctx.user.id : input.userId;
    return operationsSummaries.get(`${ctx.user.id}:overview:${start}:${end}:${userId ?? "all"}`, () => db.getOperationsOverview(start, end, userId));
  }),
});
const speedRef = { resourceType: z.enum(["tunnel", "chain"]), resourceId: z.number().int().positive() };
const linkSpeedRouter = router({
  start: adminProcedure.input(z.object({ ...speedRef, protocol: z.enum(["tcp", "udp"]).default("tcp"), duration: z.number().int().min(3).max(30).default(10), rateMbps: z.number().min(1).max(1000).default(100), entryHostId: z.number().int().positive().optional(), exitHostId: z.number().int().positive().optional() })).mutation(({ input, ctx }) => withKeyedTaskLock("link-speed-start", async () => {
    const resource = input.resourceType === "tunnel" ? await db.getTunnelById(input.resourceId) : await db.getForwardGroupById(input.resourceId); if (!resource) throw new Error("链路不存在");
    const scope = await getLinkAccessScope(ctx.user); if (scope && !(input.resourceType === "tunnel" ? scope.tunnelIds : scope.groupIds).has(input.resourceId)) throw new Error("无权使用此链路");
    const token = crypto.randomBytes(32).toString("hex"), plan = await buildLinkSpeedPlan(resource, input.resourceType, input.protocol, token, { entryHostId: input.entryHostId, exitHostId: input.exitHostId });
    try {
      const missing = plan.route.filter((n) => !linkSpeedHostSupported(n.hostId)); if (missing.length) throw new Error(`请更新链路中所有 Agent 后重试：${missing.map((n) => n.name).join("、")}`);
      const user = await db.getUserById(ctx.user.id), limits = [Number(user?.gostRateLimitIn), Number(user?.gostRateLimitOut)].filter((n) => Number.isFinite(n) && n > 0);
      if (limits.length) plan.limitMbps = Math.min(plan.limitMbps || Infinity, ...limits);
      return createLinkSpeedJob(ctx.user.id, { resourceType: input.resourceType, resourceId: input.resourceId, name: resource.name, protocol: input.protocol, duration: input.duration, rateMbps: input.protocol === "udp" ? Math.min(input.rateMbps, plan.limitMbps || Infinity) : plan.limitMbps }, plan, token);
    } catch (err) { releaseHostPortReservations(plan.reservations); throw err; }
  })),
  status: adminProcedure.input(z.object({ id: z.string().uuid() })).query(({ input, ctx }) => getLinkSpeedJob(input.id, ctx.user).status),
  latest: adminProcedure.input(z.object(speedRef)).query(({ input, ctx }) => latestLinkSpeedJob(input.resourceType, input.resourceId, ctx.user.id)),
  cancel: adminProcedure.input(z.object({ id: z.string().uuid() })).mutation(({ input, ctx }) => cancelLinkSpeedJob(input.id, ctx.user)),
});
export const appRouter = router({ system: systemRouter, auth: authRouter, dashboard: dashboardRouter, operations: operationsRouter, users: usersRouter, hosts: hostsRouter, lookingGlass: lookingGlassRouter, linkSpeed: linkSpeedRouter, rules: rulesRouter, forwardGroups: forwardGroupsRouter, tunnels: tunnelsRouter });
export type AppRouter = typeof appRouter;
