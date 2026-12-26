import type { Request, Response } from "express";
import type { CreateExpressContextOptions } from "@trpc/server/adapters/express";
import { initTRPC, TRPCError } from "@trpc/server";
import superjson from "superjson";
import { ACCOUNT_DISABLED_ERR_MSG, COOKIE_NAME, DATABASE_UNAVAILABLE_MESSAGE, NOT_ADMIN_ERR_MSG, PASSWORD_CHANGE_REQUIRED_ERR_MSG, SERVICE_BUSY_MESSAGE, SESSION_REPLACED_ERR_MSG, UNAUTHED_ERR_MSG } from "../../shared/const";
import type { User } from "../../drizzle/schema";
import { DEV_ADMIN_USERNAME, ENV, isDevPanelLoggedOut, isDevPanelMode } from "../env";
import * as db from "../db";
import { clearRequestSessionCookie, getSessionCookieName, resolveRequestSessionCookie } from "./cookies";
import { encodeSessionLease, getSessionKindField, hasOtherUserSessionLease, normalizeSessionKind, parseSessionLease, shouldRefreshSessionLease, verifyHs256Jwt, type SessionKind } from "../session";
import { getAuthSessionIdentity, revokeAuthSession, touchAuthSession } from "../repositories/sessionRepository";
import { runWithConfigAuditContext } from "../repositories/repositoryUtils";
import { getCurrentRequestId } from "../backendListener";
import { createRequestWorkPool, withKeyedTaskLock } from "../boundedCache";
import { databaseHealth, describeDatabaseError, isDatabaseBusyError, isDatabaseGuardRequestError } from "../databaseHealthState";
import { displayQueries } from "../displayQueryCache";
import { registerDatabaseCloseHook, withDatabaseTransaction } from "../dbRuntime";

declare global {
  namespace Express {
    interface Request { cookies: Record<string, any>; rawBodyBuffer?: Buffer; agentToken?: string; agentInstallationId?: string; agentAuthVersion?: string; agentSignedAuthAttempted?: boolean; agentTunneledPath?: string; }
    interface Response { sendPreSerializedAgentJson?: (jsonText: string) => void; }
  }
}
export interface AuthSession { kind: SessionKind; sid: string | null; token: string; legacy: boolean; source: "cookie" | "bearer"; cookieName?: string | null; }
export interface TrpcContext { req: Request; res: Response; user: User | null; authSession: AuthSession | null; authFailureReason: "session_replaced" | "account_disabled" | null; authFailureCookieName?: string | null; }
type FailureReason = TrpcContext["authFailureReason"];
type ResolveResult = { user: User; authSession: AuthSession; failureReason?: never; failureCookieName?: never } | { user: null; authSession: null; failureReason: FailureReason; failureCookieName: string | null };
type LeaseOutcome = { ok: true } | { ok: false; reason: FailureReason; revokeConflict?: boolean };
const authReads = createRequestWorkPool({ concurrency: 8, maxQueued: 256, queueTimeoutMs: 2000 });
registerDatabaseCloseHook(authReads.clear);
const failResult = (failureReason: FailureReason = null, failureCookieName: string | null = null): ResolveResult => ({ user: null, authSession: null, failureReason, failureCookieName });
function getRequestToken(req: Request) {
  const auth = req.headers.authorization, bearer = auth?.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (bearer) return { token: bearer, source: "bearer" as const, cookieName: null as string | null, isLegacyCookie: false };
  const m = resolveRequestSessionCookie(req);
  return m ? { token: m.token, source: "cookie" as const, cookieName: m.cookieName, isLegacyCookie: m.isLegacy } : { token: "", source: null, cookieName: null, isLegacyCookie: false };
}
async function claimSessionLease(user: User, kind: SessionKind, sid: string): Promise<LeaseOutcome> {
  if (hasOtherUserSessionLease(user as any, sid)) return { ok: false, reason: "session_replaced", revokeConflict: true };
  const field = getSessionKindField(kind), needsRefresh = (u: any) => shouldRefreshSessionLease(parseSessionLease(String(u[field] || "")), sid);
  if (!needsRefresh(user)) return { ok: true };
  return withKeyedTaskLock(`auth-session-lease:${user.id}`, () => withDatabaseTransaction(async (): Promise<LeaseOutcome> => {
    const latest = await getAuthSessionIdentity(user.id, sid, kind);
    if (!latest?.user) return { ok: false, reason: null };
    if (latest.user.accountEnabled === false) return { ok: false, reason: "account_disabled" };
    if (!latest.session) return { ok: false, reason: "session_replaced" };
    if (hasOtherUserSessionLease(latest.user as any, sid)) return { ok: false, reason: "session_replaced", revokeConflict: true };
    if (needsRefresh(latest.user)) await db.setUserSessionToken(user.id, kind, encodeSessionLease(sid), { touchUserUpdatedAt: false });
    return { ok: true };
  }));
}
async function resolveSessionFromToken(req: Request, res: Response, token: string, source: "cookie" | "bearer", cookieName: string | null, isLegacyCookie: boolean): Promise<ResolveResult> {
  if (!ENV.cookieSecret) return failResult();
  const clearCookie = (name?: string) => { if (source === "cookie") clearRequestSessionCookie(res, req, name ?? (cookieName || undefined)); };
  let payload: unknown;
  try { payload = verifyHs256Jwt(token, ENV.cookieSecret); } catch (err) {
    if (!isLegacyCookie) clearCookie(); else if ((err as Error)?.message !== "invalid signature") clearCookie(COOKIE_NAME);
    return failResult();
  }
  try {
    const d = payload && typeof payload === "object" ? (payload as Record<string, any>) : null, userId = Number(d?.userId);
    if (!d || !Number.isFinite(userId) || userId <= 0) return failResult();
    const sid = String(d.sid || "").trim() || null, kind = normalizeSessionKind(d.kind, "browser"), scope = typeof d.scope === "string" && d.scope.trim() ? d.scope.trim() : null;
    const expectedScope = getSessionCookieName(req), failureCookieName = source === "cookie" ? (cookieName || expectedScope) : null;
    if (source === "cookie" && scope && scope !== expectedScope) { if (!isLegacyCookie && cookieName === expectedScope) clearCookie(cookieName); return failResult(); }
    if (!sid) return failResult("session_replaced", failureCookieName);
    const identity = await authReads.run(() => getAuthSessionIdentity(userId, sid, kind)), found = identity?.user;
    if (!found) return failResult();
    if (found.accountEnabled === false) return failResult("account_disabled", failureCookieName);
    if (!identity?.session) return failResult("session_replaced", failureCookieName);
    const lease = await claimSessionLease(found, kind, sid);
    if (!lease.ok) {
      if (lease.revokeConflict) await revokeAuthSession(found.id, sid, kind, "lease_replaced").catch((e) => console.warn(`[Auth] conflicting session cleanup failed userId=${found.id} kind=${kind}: ${e instanceof Error ? e.message : String(e)}`));
      return failResult(lease.reason, failureCookieName);
    }
    await touchAuthSession(found.id, sid, kind, identity.session).catch((e) => console.warn(`[Auth] session touch failed userId=${found.id} kind=${kind}: ${e instanceof Error ? e.message : String(e)}`));
    return { user: found, authSession: { kind, sid, token, legacy: false, source, cookieName: source === "cookie" ? (cookieName || expectedScope) : null } };
  } catch (error) {
    if (error instanceof TRPCError) throw error;
    if (isDatabaseBusyError(error) || isDatabaseGuardRequestError(error)) throw new TRPCError({ code: "SERVICE_UNAVAILABLE", message: SERVICE_BUSY_MESSAGE, cause: error });
    if (describeDatabaseError(error) || databaseHealth.snapshot().state === "unavailable") { databaseHealth.unavailable(error); throw new TRPCError({ code: "SERVICE_UNAVAILABLE", message: DATABASE_UNAVAILABLE_MESSAGE }); }
    throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "登录验证暂时失败，请稍后重试", cause: error });
  }
}
export async function createContext({ req, res }: CreateExpressContextOptions): Promise<TrpcContext> {
  if (databaseHealth.snapshot().state === "unavailable") throw new TRPCError({ code: "SERVICE_UNAVAILABLE", message: DATABASE_UNAVAILABLE_MESSAGE });
  const s = getRequestToken(req);
  if (s.token) {
    const r = await resolveSessionFromToken(req, res, s.token, s.source || "cookie", s.cookieName, s.isLegacyCookie);
    if (r.user) return { req, res, user: r.user, authSession: r.authSession, authFailureReason: null, authFailureCookieName: null };
    if (r.failureReason || !isDevPanelMode() || isDevPanelLoggedOut(req)) return { req, res, user: null, authSession: null, authFailureReason: r.failureReason ?? null, authFailureCookieName: r.failureCookieName ?? null };
  }
  if (isDevPanelMode() && !isDevPanelLoggedOut(req)) {
    const devUser = await db.getUserByUsername(DEV_ADMIN_USERNAME).catch(() => null);
    if (devUser) return { req, res, user: devUser, authFailureReason: null, authFailureCookieName: null, authSession: { kind: "browser", sid: "dev-panel", token: "dev-panel", legacy: false, source: "cookie", cookieName: getSessionCookieName(req) } };
  }
  return { req, res, user: null, authSession: null, authFailureReason: null, authFailureCookieName: null };
}
const t = initTRPC.context<TrpcContext>().create({ transformer: superjson });
export const router = t.router;
export const publicProcedure = t.procedure.use(async ({ next, type, ctx, path }) => {
  if (databaseHealth.snapshot().state === "unavailable") throw new TRPCError({ code: "SERVICE_UNAVAILABLE", message: DATABASE_UNAVAILABLE_MESSAGE });
  const inv = type === "mutation" && !!ctx.user && path !== "hosts.watchMetrics";
  if (inv) displayQueries.invalidate(ctx.user!);
  let result; try { result = await next(); } finally { if (inv) displayQueries.invalidate(ctx.user!); }
  if (!result.ok && (isDatabaseBusyError(result.error) || isDatabaseGuardRequestError(result.error))) throw new TRPCError({ code: "SERVICE_UNAVAILABLE", message: SERVICE_BUSY_MESSAGE, cause: result.error });
  if (!result.ok && databaseHealth.snapshot().state === "unavailable") throw new TRPCError({ code: "SERVICE_UNAVAILABLE", message: DATABASE_UNAVAILABLE_MESSAGE });
  return result;
});
export const authenticatedProcedure = publicProcedure.use(async ({ ctx, next, path }) => {
  const user = ctx.user;
  if (!user) {
    if ((ctx.authFailureReason === "session_replaced" || ctx.authFailureReason === "account_disabled") && ctx.authFailureCookieName) clearRequestSessionCookie(ctx.res, ctx.req, ctx.authFailureCookieName);
    throw new TRPCError({ code: "UNAUTHORIZED", message: ctx.authFailureReason === "session_replaced" ? SESSION_REPLACED_ERR_MSG : ctx.authFailureReason === "account_disabled" ? ACCOUNT_DISABLED_ERR_MSG : UNAUTHED_ERR_MSG });
  }
  if (user.accountEnabled === false) { clearRequestSessionCookie(ctx.res, ctx.req, ctx.authSession?.cookieName || undefined); throw new TRPCError({ code: "UNAUTHORIZED", message: ACCOUNT_DISABLED_ERR_MSG }); }
  return runWithConfigAuditContext({ actorUserId: Number(user.id), actorName: String(user.username || user.name || ""), source: "panel:trpc", requestId: getCurrentRequestId(), requestPath: path }, () => next({ ctx: { ...ctx, user } }));
});
export const protectedProcedure = authenticatedProcedure.use(async ({ ctx, next }) => { if (ctx.user.mustChangePassword) throw new TRPCError({ code: "FORBIDDEN", message: PASSWORD_CHANGE_REQUIRED_ERR_MSG }); return next(); });
export const adminProcedure = protectedProcedure.use(async ({ ctx, next }) => { if (ctx.user.role !== "admin") throw new TRPCError({ code: "FORBIDDEN", message: NOT_ADMIN_ERR_MSG }); return next(); });
