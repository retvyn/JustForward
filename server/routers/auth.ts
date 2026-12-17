import { z } from "zod";
import { nanoid } from "nanoid";
import jwt from "jsonwebtoken";
import { TRPCError } from "@trpc/server";
import { ACCOUNT_DISABLED_ERR_MSG, COOKIE_NAME, SESSION_REPLACED_ERR_MSG } from "../../shared/const";
import { clearRequestSessionCookie, getSessionCookieName, setSessionCookie } from "../_core/cookies";
import { authenticatedProcedure, publicProcedure, protectedProcedure, router } from "../_core/trpc";
import { ENV } from "../env";
import * as db from "../db";
import { DEV_PANEL_LOGGED_OUT_COOKIE, getDevPanelLogoutCookieOptions, isDevPanelMode } from "../devPanel";
import { getSessionKindField, parseSessionLease, resolveRequestedSessionKind, SESSION_TOKEN_TTL_MS, SESSION_TOKEN_TTL_SECONDS, stripSessionSensitiveFields, type SessionKind } from "../session";
import { withKeyedTaskLock } from "../keyedTaskLock";
import { revokeAuthSession } from "../repositories/sessionRepository";
import { createLoginAuthSession } from "../loginSessionService";
import { authCaptcha, CaptchaRefreshRateLimitError } from "../authCaptcha";
import { getAuthCaptchaConfig, toPublicAuthCaptchaConfig } from "../authCaptchaConfig";
import { getClientIp } from "../trustProxy";
import { authRateLimitState, clearAuthAccountFailures, recordPasswordFailure } from "../authRateLimit";
import { normalizeRuleTableLayout, ruleTableLayoutSchema } from "../../shared/ruleTableLayout";
import { normalizeHostTableLayout, hostTableLayoutSchema } from "../../shared/hostTableLayout";
import { maskIdentifier } from "./helpers";

const captchaTypeSchema = z.enum(["slider", "word_click", "rotate", "concat"]);
const recordPasswordFail = (ip: string, u: string) => { recordPasswordFailure(ip, u); authCaptcha.recordLoginFailure(ip, u); };
const clearLoginFail = (ip: string, u: string) => { clearAuthAccountFailures(ip, u); authCaptcha.clearLoginCaptchaRequirement(ip, u); };
const assertNotRateLimited = (ip: string, u: string, subject: string) => {
  const lim = authRateLimitState(ip, u);
  if (!lim.limited) return;
  console.warn(`[Auth] Login rate limited ${subject} ip=${ip} retryAfter=${lim.retryAfterSeconds}s`);
  throw new TRPCError({ code: "TOO_MANY_REQUESTS", message: `LOGIN_RATE_LIMITED:${Math.ceil(lim.retryAfterSeconds / 60)}` });
};
const retireOwnLegacyCookie = (ctx: any) => {
  const legacy = typeof ctx?.req?.cookies?.[COOKIE_NAME] === "string" ? ctx.req.cookies[COOKIE_NAME].trim() : "";
  if (!legacy || !ENV.cookieSecret || typeof ctx?.res?.clearCookie !== "function") return;
  try { jwt.verify(legacy, ENV.cookieSecret, { algorithms: ["HS256"] }); clearRequestSessionCookie(ctx.res, ctx.req, COOKIE_NAME); } catch {}
};
export async function issueLoginSession(ctx: any, user: any, sessionKind: SessionKind, mobile?: boolean) {
  if (user?.accountEnabled === false) throw new TRPCError({ code: "UNAUTHORIZED", message: ACCOUNT_DISABLED_ERR_MSG });
  const sid = nanoid(24);
  await createLoginAuthSession({ userId: user.id, sid, kind: sessionKind, expiresAt: new Date(Date.now() + SESSION_TOKEN_TTL_MS) });
  const token = jwt.sign({ userId: user.id, sid, kind: sessionKind, scope: getSessionCookieName(ctx.req) }, ENV.cookieSecret, { algorithm: "HS256", expiresIn: SESSION_TOKEN_TTL_SECONDS });
  setSessionCookie(ctx.res, ctx.req, token); retireOwnLegacyCookie(ctx);
  if (isDevPanelMode() && typeof ctx.res?.clearCookie === "function") ctx.res.clearCookie(DEV_PANEL_LOGGED_OUT_COOKIE, { ...getDevPanelLogoutCookieOptions(ctx.req), maxAge: -1 });
  return { ...stripSessionSensitiveFields(user), mobileToken: mobile ? token : null };
}
export const createLoginSession = (ctx: any, user: any, mobile?: boolean) => issueLoginSession(ctx, user, resolveRequestedSessionKind(ctx.req, mobile), mobile);
export const authRouter = router({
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
    const cfg = await getAuthCaptchaConfig();
    if (!cfg.enabled || cfg.mode !== "local") throw new TRPCError({ code: "BAD_REQUEST", message: "验证码方式已更改，请刷新页面" });
    ctx.res.setHeader?.("Cache-Control", "no-store");
    try { return authCaptcha.createLocalChallenge(cfg.provider, getClientIp(ctx.req), input?.purpose ?? "login", input?.type); }
    catch (err) {
      if (err instanceof CaptchaRefreshRateLimitError) throw new TRPCError({ code: "TOO_MANY_REQUESTS", message: `CAPTCHA_REFRESH_RATE_LIMITED:${err.retryAfterSeconds}` });
      if (err instanceof Error && err.message === "CAPTCHA_PROVIDER_MISMATCH") throw new TRPCError({ code: "BAD_REQUEST", message: "验证码方式已更改，请刷新页面" });
      throw err;
    }
  }),
  verifyCaptcha: publicProcedure.input(z.object({
    purpose: z.enum(["login"]).default("login"),
    captchaId: z.string().trim().min(1).max(64),
    captchaType: captchaTypeSchema,
    sliderValue: z.number().finite().optional(),
    clickPoints: z.array(z.object({ x: z.number().finite(), y: z.number().finite() })).max(6).optional(),
  })).mutation(async ({ input, ctx }) => {
    const cfg = await getAuthCaptchaConfig();
    if (!cfg.enabled || cfg.mode !== "local") throw new TRPCError({ code: "BAD_REQUEST", message: "验证码方式已更改，请刷新页面" });
    ctx.res.setHeader?.("Cache-Control", "no-store");
    return { verified: authCaptcha.preverifyLocalChallenge(cfg.provider, input, getClientIp(ctx.req), input.purpose) };
  }),
  needsCaptcha: publicProcedure.input(z.object({ username: z.string().max(256).optional().default("") }).optional()).query(async ({ input, ctx }) => {
    const cfg = await getAuthCaptchaConfig();
    return { ...toPublicAuthCaptchaConfig(cfg), required: cfg.enabled && authCaptcha.requiresLoginCaptcha(getClientIp(ctx.req), input?.username ?? "") };
  }),
  login: publicProcedure.input(z.object({
    username: z.string().min(1, "请输入用户名").max(256), password: z.string().min(1, "请输入密码").max(1024), turnstileToken: z.string().trim().min(1).max(2048).optional(),
    captchaId: z.string().trim().min(1).max(64).optional(), captchaType: captchaTypeSchema.optional(), sliderValue: z.number().finite().optional(),
    clickPoints: z.array(z.object({ x: z.number().finite(), y: z.number().finite() })).max(6).optional(), mobile: z.boolean().optional(),
  })).mutation(async ({ input, ctx }) => {
    const ip = getClientIp(ctx.req); assertNotRateLimited(ip, input.username, `username=${maskIdentifier(input.username)}`);
    const captcha = await getAuthCaptchaConfig(); let captchaVerified = false;
    if (captcha.enabled && authCaptcha.requiresLoginCaptcha(ip, input.username)) {
      if (!authCaptcha.hasAnyResponsePayload(input)) { console.warn(`[Auth] Login requires captcha username=${maskIdentifier(input.username)} ip=${ip}`); throw new TRPCError({ code: "BAD_REQUEST", message: "CAPTCHA_REQUIRED" }); }
      if (!(await authCaptcha.verifyResponse(captcha, input, ip, "login"))) { recordPasswordFail(ip, input.username); console.warn(`[Auth] Login captcha failed username=${maskIdentifier(input.username)} ip=${ip}`); throw new TRPCError({ code: "BAD_REQUEST", message: "CAPTCHA_INVALID" }); }
      captchaVerified = true;
    }
    const user = await db.authenticateUser(input.username, input.password);
    if (!user) {
      recordPasswordFail(ip, input.username); console.warn(`[Auth] Login failed username=${maskIdentifier(input.username)} ip=${ip}`);
      throw new TRPCError({ code: "UNAUTHORIZED", message: captcha.enabled && !captchaVerified && authCaptcha.requiresLoginCaptcha(ip, input.username) ? "CAPTCHA_REQUIRED_AFTER_FAIL" : "用户名或密码错误" });
    }
    if ((user as any).accountEnabled === false) { console.warn(`[Auth] Login rejected disabled userId=${user.id} username=${maskIdentifier(user.username)} ip=${ip}`); throw new TRPCError({ code: "UNAUTHORIZED", message: ACCOUNT_DISABLED_ERR_MSG }); }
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
      await withKeyedTaskLock(`auth-session-lease:${uid}`, async () => {
        const latest = await db.getUserById(uid);
        if (latest && parseSessionLease(String((latest as any)[getSessionKindField(kind)] || ""))?.sid === sid) await db.clearUserSessionToken(uid, kind);
      });
    }
    if (ctx.user) console.info(`[Auth] Logout userId=${ctx.user.id} username=${maskIdentifier(ctx.user.username)} ip=${getClientIp(ctx.req)}`);
    return { success: true } as const;
  }),
  completeInitialPassword: authenticatedProcedure.input(z.object({ username: z.string().trim().max(64).optional(), newPassword: z.string().min(8, "新密码至少 8 个字符").max(128, "新密码最多 128 个字符") })).mutation(async ({ input, ctx }) => {
    try {
      const updated = await db.completeInitialPasswordChange(ctx.user.id, input);
      console.info(`[Auth] Initial password updated userId=${updated.id} username=${maskIdentifier(updated.username)}`);
      return createLoginSession(ctx, updated);
    } catch (err) { if (err instanceof TRPCError) throw err; throw new TRPCError({ code: "BAD_REQUEST", message: err instanceof Error ? err.message : "密码修改失败" }); }
  }),
  changePassword: protectedProcedure.input(z.object({ oldPassword: z.string().min(1, "请输入当前密码").max(1024), newPassword: z.string().min(8, "新密码至少 8 个字符").max(128, "新密码最多 128 个字符") })).mutation(async ({ input, ctx }) => {
    if (!await db.changeUserPassword(ctx.user.id, input.oldPassword, input.newPassword)) { console.warn(`[Auth] Change password failed userId=${ctx.user.id}`); throw new TRPCError({ code: "BAD_REQUEST", message: "当前密码错误" }); }
    if (typeof ctx.res?.cookie === "function") {
      const refreshed = await db.getUserById(ctx.user.id);
      if (refreshed && (refreshed as any).accountEnabled !== false) await issueLoginSession(ctx, refreshed, ctx.authSession?.kind || resolveRequestedSessionKind(ctx.req));
    }
    console.info(`[Auth] Password changed userId=${ctx.user.id}`);
    return { success: true };
  }),
  updateRuleTableLayout: protectedProcedure.input(z.object({ accountId: z.number().int().positive(), layout: ruleTableLayoutSchema }).strict()).mutation(async ({ input, ctx }) => {
    if (input.accountId !== ctx.user.id) throw new TRPCError({ code: "FORBIDDEN" });
    await db.updateUserProfile(ctx.user.id, { ruleTableLayout: JSON.stringify(normalizeRuleTableLayout(input.layout)) }); return { success: true };
  }),
  updateHostTableLayout: protectedProcedure.input(z.object({ accountId: z.number().int().positive(), layout: hostTableLayoutSchema }).strict()).mutation(async ({ input, ctx }) => {
    if (input.accountId !== ctx.user.id) throw new TRPCError({ code: "FORBIDDEN" });
    await db.updateUserProfile(ctx.user.id, { hostTableLayout: JSON.stringify(normalizeHostTableLayout(input.layout)) }); return { success: true };
  }),
  updateProfile: protectedProcedure.input(z.object({ name: z.string().trim().min(1).max(24).optional(), email: z.string().email().max(320).optional(), displayRemark: z.string().trim().max(24).nullable().optional() })).mutation(async ({ input, ctx }) => {
    await db.updateUserProfile(ctx.user.id, { ...input, name: input.name === undefined ? undefined : input.name.trim(), displayRemark: input.displayRemark === undefined ? undefined : input.displayRemark?.trim() || null });
    console.info(`[Auth] Profile updated userId=${ctx.user.id}`); return { success: true };
  }),
});
