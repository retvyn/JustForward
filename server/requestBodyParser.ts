import express, { type Request, type RequestHandler, type Response } from "express";
import { setBoundedMapValue } from "./boundedCache";
import { getClientIp } from "./trustProxy";

const MB = 1024 * 1024;

export function isAgentBypassPath(req: Pick<Request, "path" | "originalUrl">) {
  const p = String(req.path || req.originalUrl || "").split("?")[0];
  return p === "/api/sync" || p.startsWith("/api/sync/") || p.startsWith("/api/agent/");
}

export function rejectRequestBody(req: Request, res: Response, status: number, code: string) {
  if (res.headersSent || res.destroyed) return;
  if (status === 429) res.setHeader("Retry-After", "60");
  res.setHeader("Connection", "close");
  res.once("finish", () => {
    if (req.complete || req.destroyed) return;
    req.resume(); req.socket.end();
    const t = setTimeout(() => req.destroy(), 1000); t.unref();
    req.socket.once("close", () => clearTimeout(t));
  });
  res.status(status).json({ error: code });
}

export function createBoundedBodyParser(opts: {
  maxConcurrent?: number; maxPerIp?: number; timeoutMs?: number; jsonLimitBytes?: number;
  largeBodyLimit?: number; globalLargeBodyLimit?: number; maxLargeRequests?: number; maxLargeRequestsPerIp?: number; now?: () => number;
} = {}): RequestHandler {
  const maxConcurrent = opts.maxConcurrent ?? 64, maxPerIp = opts.maxPerIp ?? 16, timeoutMs = opts.timeoutMs ?? 20_000, jsonLimit = opts.jsonLimitBytes ?? 10 * MB;
  const largeLimit = opts.largeBodyLimit ?? 12, globalLargeLimit = opts.globalLargeBodyLimit ?? 120, maxLarge = opts.maxLargeRequests ?? 4, maxLargePerIp = opts.maxLargeRequestsPerIp ?? 2;
  const now = opts.now ?? Date.now, activeByIp = new Map<string, number>(), largeActiveByIp = new Map<string, number>(), largeByIp = new Map<string, { start: number; count: number }>();
  let active = 0, largeActive = 0, globalWin = { start: now(), count: 0 };
  const dec = (m: Map<string, number>, k: string) => { const n = (m.get(k) || 1) - 1; if (n > 0) m.set(k, n); else m.delete(k); };
  const winFor = (ip: string) => {
    const t = now();
    if (t - globalWin.start >= 60_000) globalWin = { start: t, count: 0 };
    let e = largeByIp.get(ip);
    if (!e || t - e.start >= 60_000) e = { start: t, count: 0 };
    setBoundedMapValue(largeByIp, ip, e, 4096);
    return e;
  };

  return (req, res, next) => {
    const json = Boolean(req.is("application/json")), form = Boolean(req.is("application/x-www-form-urlencoded"));
    if ((!json && !form) || (req.headers["transfer-encoding"] === undefined && !(Number(req.headers["content-length"]) > 0))) return next();
    const agentBypass = isAgentBypassPath(req), ip = getClientIp(req), len = Number(req.headers["content-length"] || 0);
    if (len > (json ? jsonLimit : MB)) return rejectRequestBody(req, res, 413, "REQUEST_BODY_TOO_LARGE");

    if (!agentBypass) {
      if (len > MB || req.headers["transfer-encoding"] !== undefined || (req.headers["content-encoding"] && req.headers["content-encoding"] !== "identity")) {
        if (winFor(ip).count >= largeLimit || globalWin.count >= globalLargeLimit) return rejectRequestBody(req, res, 429, "REQUEST_BODY_RATE_LIMITED");
      }
      if (active >= maxConcurrent || (activeByIp.get(ip) || 0) >= maxPerIp) return rejectRequestBody(req, res, 429, "REQUEST_BODY_BUSY");
    } else if (active >= maxConcurrent) return rejectRequestBody(req, res, 429, "REQUEST_BODY_BUSY");

    let charged = false, largeHeld = false, released = false;
    const releaseLarge = () => { if (!largeHeld) return; largeHeld = false; largeActive--; dec(largeActiveByIp, ip); res.off("finish", releaseLarge); res.off("close", releaseLarge); };
    const chargeLarge = () => {
      if (agentBypass || charged) return;
      const e = winFor(ip);
      if (e.count >= largeLimit || globalWin.count >= globalLargeLimit || largeActive >= maxLarge || (largeActiveByIp.get(ip) || 0) >= maxLargePerIp) throw Object.assign(new Error("REQUEST_BODY_RATE_LIMITED"), { status: 429 });
      e.count++; globalWin.count++; charged = true; largeHeld = true; largeActive++;
      largeActiveByIp.set(ip, (largeActiveByIp.get(ip) || 0) + 1);
      res.once("finish", releaseLarge); res.once("close", releaseLarge);
    };
    if (!agentBypass && len > MB) { try { chargeLarge(); } catch { return rejectRequestBody(req, res, 429, "REQUEST_BODY_RATE_LIMITED"); } }

    active++; if (!agentBypass) activeByIp.set(ip, (activeByIp.get(ip) || 0) + 1);
    const release = () => { if (released) return; released = true; clearTimeout(timer); req.off("aborted", release); req.socket.off("close", release); active--; if (!agentBypass) dec(activeByIp, ip); };
    const timer = setTimeout(() => rejectRequestBody(req, res, 408, "REQUEST_BODY_TIMEOUT"), timeoutMs); timer.unref();
    req.once("aborted", release); req.socket.once("close", release);
    const verify = (r: Request, _res: Response, buf: Buffer) => { if (agentBypass) (r as any).rawBodyBuffer = buf; else if (buf.length > MB) chargeLarge(); };
    (json ? express.json({ limit: jsonLimit, verify }) : express.urlencoded({ limit: "1mb", extended: true, parameterLimit: 1000 }))(req, res, (err?: { status?: number }) => {
      if (released) return;
      release();
      if (res.headersSent || res.destroyed) return;
      if (err) { const st = err.status || 400; rejectRequestBody(req, res, st, st === 429 ? "REQUEST_BODY_RATE_LIMITED" : st === 413 ? "REQUEST_BODY_TOO_LARGE" : "INVALID_REQUEST_BODY"); return; }
      next();
    });
  };
}
