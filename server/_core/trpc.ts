import {
  ACCOUNT_DISABLED_ERR_MSG, NOT_ADMIN_ERR_MSG, PASSWORD_CHANGE_REQUIRED_ERR_MSG,
  SESSION_REPLACED_ERR_MSG, UNAUTHED_ERR_MSG,
} from "../../shared/const";
import { initTRPC, TRPCError } from "@trpc/server";
import superjson from "superjson";
import type { TrpcContext } from "./context";
import { clearRequestSessionCookie } from "./cookies";
import { runWithConfigAuditContext } from "../configAudit";
import { getCurrentRequestId } from "../requestContext";
import { databaseHealth, isDatabaseBusyError } from "../databaseHealthState";
import { DATABASE_UNAVAILABLE_MESSAGE, SERVICE_BUSY_MESSAGE } from "../../shared/databaseHealth";
import { displayQueries } from "../displayQueryCache";
import { isDatabaseGuardRequestError } from "../databaseNetworkGuard";

const t = initTRPC.context<TrpcContext>().create({ transformer: superjson });
export const router = t.router;

const databaseSafeProcedure = t.procedure.use(async ({ next, type, ctx, path }) => {
  if (databaseHealth.snapshot().state === "unavailable") {
    throw new TRPCError({ code: "SERVICE_UNAVAILABLE", message: DATABASE_UNAVAILABLE_MESSAGE });
  }
  const invalidatesDisplay = type === "mutation" && !!ctx.user && path !== "hosts.watchMetrics";
  if (invalidatesDisplay) displayQueries.invalidate(ctx.user!);
  let result;
  try { result = await next(); }
  finally { if (invalidatesDisplay) displayQueries.invalidate(ctx.user!); }
  if (!result.ok && (isDatabaseBusyError(result.error) || isDatabaseGuardRequestError(result.error))) {
    throw new TRPCError({ code: "SERVICE_UNAVAILABLE", message: SERVICE_BUSY_MESSAGE, cause: result.error });
  }
  if (!result.ok && databaseHealth.snapshot().state === "unavailable") {
    throw new TRPCError({ code: "SERVICE_UNAVAILABLE", message: DATABASE_UNAVAILABLE_MESSAGE });
  }
  return result;
});

export const publicProcedure = databaseSafeProcedure;

export const authenticatedProcedure = databaseSafeProcedure.use(async ({ ctx, next, path }) => {
  const user = ctx.user;
  if (!user) {
    if ((ctx.authFailureReason === "session_replaced" || ctx.authFailureReason === "account_disabled") && ctx.authFailureCookieName) {
      clearRequestSessionCookie(ctx.res, ctx.req, ctx.authFailureCookieName);
    }
    const message = ctx.authFailureReason === "session_replaced"
      ? SESSION_REPLACED_ERR_MSG
      : ctx.authFailureReason === "account_disabled" ? ACCOUNT_DISABLED_ERR_MSG : UNAUTHED_ERR_MSG;
    throw new TRPCError({ code: "UNAUTHORIZED", message });
  }
  if (user.accountEnabled === false) {
    clearRequestSessionCookie(ctx.res, ctx.req, ctx.authSession?.cookieName || undefined);
    throw new TRPCError({ code: "UNAUTHORIZED", message: ACCOUNT_DISABLED_ERR_MSG });
  }
  return runWithConfigAuditContext({
    actorUserId: Number(user.id),
    actorName: String(user.username || user.name || ""),
    source: "panel:trpc",
    requestId: getCurrentRequestId(),
    requestPath: path,
  }, () => next({ ctx: { ...ctx, user } }));
});

export const protectedProcedure = authenticatedProcedure.use(async ({ ctx, next }) => {
  if (ctx.user.mustChangePassword) throw new TRPCError({ code: "FORBIDDEN", message: PASSWORD_CHANGE_REQUIRED_ERR_MSG });
  return next();
});

export const adminProcedure = protectedProcedure.use(async ({ ctx, next }) => {
  if (ctx.user.role !== "admin") throw new TRPCError({ code: "FORBIDDEN", message: NOT_ADMIN_ERR_MSG });
  return next();
});
