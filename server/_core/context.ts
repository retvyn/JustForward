import type { Request, Response } from "express";
import type { CreateExpressContextOptions } from "@trpc/server/adapters/express";
import jwt from "jsonwebtoken";
import { TRPCError } from "@trpc/server";
import { COOKIE_NAME } from "../../shared/const";
import type { User } from "../../drizzle/schema";
import { ENV } from "../env";
import * as db from "../db";
import { clearRequestSessionCookie, getSessionCookieName, resolveRequestSessionCookie } from "./cookies";
import {
  encodeSessionLease, getSessionKindField, hasOtherUserSessionLease,
  normalizeSessionKind, parseSessionLease, shouldRefreshSessionLease, type SessionKind,
} from "../session";
import { DEV_ADMIN_USERNAME, isDevPanelLoggedOut, isDevPanelMode } from "../devPanel";
import { getAuthSessionIdentity, revokeAuthSession, touchAuthSession } from "../repositories/sessionRepository";
import { withKeyedTaskLock } from "../keyedTaskLock";
import { databaseHealth, describeDatabaseError, isDatabaseBusyError } from "../databaseHealthState";
import { DATABASE_UNAVAILABLE_MESSAGE, SERVICE_BUSY_MESSAGE } from "../../shared/databaseHealth";
import { isDatabaseGuardRequestError } from "../databaseNetworkGuard";
import { createRequestWorkPool } from "../requestWorkPool";
import { registerDatabaseCloseHook } from "../dbRuntime";

export interface AuthSession {
  kind: SessionKind; sid: string | null; token: string; legacy: boolean;
  source: "cookie" | "bearer"; cookieName?: string | null;
}
export interface TrpcContext {
  req: Request; res: Response; user: User | null; authSession: AuthSession | null;
  authFailureReason: "session_replaced" | "account_disabled" | null;
  authFailureCookieName?: string | null;
}

type TokenSource = "cookie" | "bearer";
type FailureReason = TrpcContext["authFailureReason"];
type ResolveResult =
  | { user: User; authSession: AuthSession; failureReason?: never; failureCookieName?: never }
  | { user: null; authSession: null; failureReason: FailureReason; failureCookieName: string | null };

const authReads = createRequestWorkPool({ concurrency: 8, maxQueued: 256, queueTimeoutMs: 2000 });
registerDatabaseCloseHook(authReads.clear);
const failResult = (failureReason: FailureReason = null, failureCookieName: string | null = null): ResolveResult => ({
  user: null, authSession: null, failureReason, failureCookieName,
});

function getRequestToken(req: Request): { token: string; source: TokenSource | null; cookieName: string | null; isLegacyCookie: boolean } {
  const auth = req.headers.authorization;
  const bearer = auth?.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (bearer) return { token: bearer, source: "bearer", cookieName: null, isLegacyCookie: false };
  const matched = resolveRequestSessionCookie(req);
  return matched
    ? { token: matched.token, source: "cookie", cookieName: matched.cookieName, isLegacyCookie: matched.isLegacy }
    : { token: "", source: null, cookieName: null, isLegacyCookie: false };
}

function normalizeSessionPayload(payload: unknown) {
  if (!payload || typeof payload !== "object") return null;
  const d = payload as Record<string, any>;
  const userId = Number(d.userId);
  if (!Number.isFinite(userId) || userId <= 0) return null;
  return {
    userId, sid: String(d.sid || "").trim() || null, kind: normalizeSessionKind(d.kind, "browser"),
    scope: typeof d.scope === "string" && d.scope.trim() ? d.scope.trim() : null,
  };
}

async function claimSessionLease(user: User, kind: SessionKind, sid: string) {
  if (hasOtherUserSessionLease(user as any, sid)) return false;
  const field = getSessionKindField(kind);
  const needsRefresh = (u: any) => shouldRefreshSessionLease(parseSessionLease(String(u[field] || "")), sid);
  if (!needsRefresh(user)) return true;
  return withKeyedTaskLock(`auth-session-lease:${user.id}`, async () => {
    const latest = await db.getUserById(user.id);
    if (!latest || hasOtherUserSessionLease(latest as any, sid)) return false;
    if (needsRefresh(latest)) await db.setUserSessionToken(user.id, kind, encodeSessionLease(sid), { touchUserUpdatedAt: false });
    return true;
  });
}

async function resolveSessionFromToken(
  req: Request, res: Response, token: string, source: TokenSource, cookieName: string | null, isLegacyCookie: boolean,
): Promise<ResolveResult> {
  if (!ENV.cookieSecret) return failResult();
  const clearCookie = (name?: string) => { if (source === "cookie") clearRequestSessionCookie(res, req, name ?? (cookieName || undefined)); };
  let payload: unknown;
  try { payload = jwt.verify(token, ENV.cookieSecret, { algorithms: ["HS256"] }); }
  catch (err) {
    if (!isLegacyCookie) clearCookie();
    else if ((err as Error)?.message !== "invalid signature") clearCookie(COOKIE_NAME);
    return failResult();
  }
  try {
    const n = normalizeSessionPayload(payload);
    if (!n) return failResult();
    const expectedScope = getSessionCookieName(req);
    const failureCookieName = source === "cookie" ? (cookieName || expectedScope) : null;
    if (source === "cookie" && n.scope && n.scope !== expectedScope) {
      if (!isLegacyCookie && cookieName === expectedScope) clearCookie(cookieName);
      return failResult();
    }
    if (!n.sid) return failResult("session_replaced", failureCookieName);
    const identity = await authReads.run(() => getAuthSessionIdentity(n.userId, n.sid!, n.kind));
    const found = identity?.user;
    if (!found) return failResult();
    if ((found as any).accountEnabled === false) return failResult("account_disabled", failureCookieName);
    if (!identity?.session) return failResult("session_replaced", failureCookieName);
    if (!(await claimSessionLease(found, n.kind, n.sid))) {
      await revokeAuthSession(found.id, n.sid, n.kind, "lease_replaced").catch((e) => console.warn(`[Auth] conflicting session cleanup failed userId=${found.id} kind=${n.kind}: ${e instanceof Error ? e.message : String(e)}`));
      return failResult("session_replaced", failureCookieName);
    }
    await touchAuthSession(found.id, n.sid, n.kind, identity.session).catch((e) => console.warn(`[Auth] session touch failed userId=${found.id} kind=${n.kind}: ${e instanceof Error ? e.message : String(e)}`));
    return {
      user: found,
      authSession: { kind: n.kind, sid: n.sid, token, legacy: false, source, cookieName: source === "cookie" ? (cookieName || expectedScope) : null },
    };
  } catch (error) {
    if (error instanceof TRPCError) throw error;
    if (isDatabaseBusyError(error) || isDatabaseGuardRequestError(error)) throw new TRPCError({ code: "SERVICE_UNAVAILABLE", message: SERVICE_BUSY_MESSAGE, cause: error });
    if (describeDatabaseError(error) || databaseHealth.snapshot().state === "unavailable") {
      databaseHealth.unavailable(error);
      throw new TRPCError({ code: "SERVICE_UNAVAILABLE", message: DATABASE_UNAVAILABLE_MESSAGE });
    }
    throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "登录验证暂时失败，请稍后重试", cause: error });
  }
}

export async function createContext({ req, res }: CreateExpressContextOptions): Promise<TrpcContext> {
  if (databaseHealth.snapshot().state === "unavailable") throw new TRPCError({ code: "SERVICE_UNAVAILABLE", message: DATABASE_UNAVAILABLE_MESSAGE });
  const s = getRequestToken(req);
  if (s.token) {
    const r = await resolveSessionFromToken(req, res, s.token, s.source || "cookie", s.cookieName, s.isLegacyCookie);
    if (r.user) return { req, res, user: r.user, authSession: r.authSession, authFailureReason: null, authFailureCookieName: null };
    if (r.failureReason || !isDevPanelMode() || isDevPanelLoggedOut(req)) {
      return { req, res, user: null, authSession: null, authFailureReason: r.failureReason ?? null, authFailureCookieName: r.failureCookieName ?? null };
    }
  }
  if (isDevPanelMode() && !isDevPanelLoggedOut(req)) {
    const devUser = await db.getUserByUsername(DEV_ADMIN_USERNAME).catch(() => null);
    if (devUser) return { req, res, user: devUser, authFailureReason: null, authFailureCookieName: null, authSession: { kind: "browser", sid: "dev-panel", token: "dev-panel", legacy: false, source: "cookie", cookieName: getSessionCookieName(req) } };
  }
  return { req, res, user: null, authSession: null, authFailureReason: null, authFailureCookieName: null };
}
