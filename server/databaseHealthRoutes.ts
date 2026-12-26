import type { ErrorRequestHandler, Express, Request, RequestHandler, Response } from "express";
import { DATABASE_UNAVAILABLE_MESSAGE, SERVICE_BUSY_MESSAGE, type DatabaseHealth } from "../shared/const";
import { databaseHealth, isDatabaseBusyError, isDatabaseGuardRequestError } from "./databaseHealthState";
import { readDatabaseConfig } from "./dbRuntime";
import { normalizeRoutePath } from "./backendListener";
import { ENV } from "./env";
import { parseCookieHeader, resolveRequestSessionCookie } from "./_core/cookies";
import { verifyHs256Jwt } from "./session";

function hasValidHealthViewerAuth(req: Request): boolean {
  if (["127.0.0.1", "::1", "::ffff:127.0.0.1"].includes(String(req.socket?.remoteAddress || "")) && String(req.query?.probe || "").trim().toLowerCase() === "container") return true;
  if (!ENV.cookieSecret) return false;
  const auth = req.headers.authorization, token = (auth?.startsWith("Bearer ") ? auth.slice(7).trim() : "") || resolveRequestSessionCookie(req.cookies ? req : { ...req, cookies: parseCookieHeader(req.headers.cookie) })?.token || "";
  if (!token) return false;
  try { verifyHs256Jwt(token, ENV.cookieSecret); return true; } catch { return false; }
}
const redactHealth = (s: DatabaseHealth): DatabaseHealth => ({ state: s.state, databaseType: null, checkedAt: s.checkedAt, unavailableSince: s.unavailableSince, restartRequired: s.restartRequired, reason: s.state === "unavailable" ? { code: "DATABASE_UNAVAILABLE", message: DATABASE_UNAVAILABLE_MESSAGE, suggestion: "请联系管理员检查数据库服务和面板日志。" } : null });
export function registerDatabaseHealthRoutes(app: Express) {
  app.get("/api/database-health", (req, res) => {
    const s = databaseHealth.snapshot(), container = String(req.query?.probe || "").trim().toLowerCase() === "container", payload = hasValidHealthViewerAuth(req) ? s : redactHealth(s);
    res.setHeader("Cache-Control", "no-store, max-age=0");
    if (container && (s.databaseType !== null || readDatabaseConfig() !== null) && s.state === "unavailable") { res.setHeader("Retry-After", "15"); res.status(503).json(payload); return; }
    res.json(payload);
  });
}
export const databaseUnavailableApiGuard: RequestHandler = (req, res, next) => {
  const p = normalizeRoutePath(req.path);
  if (databaseHealth.snapshot().state !== "unavailable" || !p.startsWith("/api/") || p === "/api/trpc" || p.startsWith("/api/trpc/")) return next();
  res.setHeader("Retry-After", "15"); res.status(503).json({ error: DATABASE_UNAVAILABLE_MESSAGE, code: "DATABASE_UNAVAILABLE" });
};
function sendDbErr(res: Response, busy: boolean, includeSuccess: boolean) {
  if (res.headersSent) { res.destroy(); return true; }
  res.setHeader("Retry-After", busy ? "5" : "15");
  res.status(503).json({ ...(includeSuccess ? { success: false } : {}), error: busy ? SERVICE_BUSY_MESSAGE : DATABASE_UNAVAILABLE_MESSAGE, code: busy ? "SERVICE_UNAVAILABLE" : "DATABASE_UNAVAILABLE" });
  return true;
}
export const respondIfDatabaseUnavailable = (error: unknown, res: Response) => isDatabaseBusyError(error) || isDatabaseGuardRequestError(error) ? sendDbErr(res, true, true) : databaseHealth.unavailable(error) ? sendDbErr(res, false, true) : false;
export const databaseRequestErrorHandler: ErrorRequestHandler = (error, _req, res, next) => {
  if (isDatabaseBusyError(error) || isDatabaseGuardRequestError(error)) { sendDbErr(res, true, false); return; }
  if (!databaseHealth.unavailable(error)) return next(error);
  sendDbErr(res, false, false);
};
