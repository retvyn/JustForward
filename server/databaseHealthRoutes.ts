import type { Express, ErrorRequestHandler, RequestHandler, Response } from "express";
import { databaseHealth, isDatabaseBusyError } from "./databaseHealthState";
import { DATABASE_UNAVAILABLE_MESSAGE, SERVICE_BUSY_MESSAGE } from "../shared/databaseHealth";
import { isDatabaseGuardRequestError } from "./databaseNetworkGuard";
import { readDatabaseConfig } from "./dbRuntime";
import { normalizeRoutePath } from "./routePath";

export function registerDatabaseHealthRoutes(app: Express) {
  // No auth context or DB query here: this endpoint must remain usable even
  // when login/session resolution and all business queries are unavailable.
  // Default callers (browser DatabaseHealthGate) receive HTTP 200 JSON; Docker
  // HEALTHCHECK passes ?probe=container so configured database outages return
  // HTTP 503.
  app.get("/api/database-health", (req, res) => {
    const snapshot = databaseHealth.snapshot();
    const probe = typeof req.query?.probe === "string" ? req.query.probe.trim().toLowerCase() : "";
    const containerProbe = probe === "container";
    const configured = snapshot.databaseType !== null || readDatabaseConfig() !== null;
    res.setHeader("Cache-Control", "no-store, max-age=0");
    if (containerProbe && configured && snapshot.state === "unavailable") {
      res.setHeader("Retry-After", "15");
      res.status(503).json(snapshot);
      return;
    }
    res.json(snapshot);
  });
}

export const databaseUnavailableApiGuard: RequestHandler = (req, res, next) => {
  const normPath = normalizeRoutePath(req.path);
  if (databaseHealth.snapshot().state !== "unavailable" || !normPath.startsWith("/api/") || normPath === "/api/trpc" || normPath.startsWith("/api/trpc/")) return next();
  res.setHeader("Retry-After", "15");
  res.status(503).json({ error: DATABASE_UNAVAILABLE_MESSAGE, code: "DATABASE_UNAVAILABLE" });
};

export function respondIfDatabaseUnavailable(error: unknown, res: Response): boolean {
  if (isDatabaseBusyError(error) || isDatabaseGuardRequestError(error)) {
    if (res.headersSent) { res.destroy(); return true; }
    res.setHeader("Retry-After", "5");
    res.status(503).json({ success: false, error: SERVICE_BUSY_MESSAGE, code: "SERVICE_UNAVAILABLE" });
    return true;
  }
  if (!databaseHealth.unavailable(error)) return false;
  if (res.headersSent) { res.destroy(); return true; }
  res.setHeader("Retry-After", "15");
  res.status(503).json({ success: false, error: DATABASE_UNAVAILABLE_MESSAGE, code: "DATABASE_UNAVAILABLE" });
  return true;
}

export const databaseRequestErrorHandler: ErrorRequestHandler = (error, _req, res, next) => {
  if (isDatabaseBusyError(error) || isDatabaseGuardRequestError(error)) {
    if (res.headersSent) { res.destroy(); return; }
    res.setHeader("Retry-After", "5");
    res.status(503).json({ error: SERVICE_BUSY_MESSAGE, code: "SERVICE_UNAVAILABLE" });
    return;
  }
  if (!databaseHealth.unavailable(error)) return next(error);
  if (res.headersSent) { res.destroy(); return; }
  res.setHeader("Retry-After", "15");
  res.status(503).json({ error: DATABASE_UNAVAILABLE_MESSAGE, code: "DATABASE_UNAVAILABLE" });
};
