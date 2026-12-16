import { performance } from "node:perf_hooks";
import express, { type Request, type RequestHandler, type Response } from "express";
import { setBoundedMapValue } from "./boundedCache";
import { getClientIp } from "./trustProxy";
import { normalizeRoutePath } from "./routePath";

const MB = 1024 * 1024;
const MAX_TIMER_DELAY_MS = 2_147_483_647;
const MAX_LARGE_BY_IP_ENTRIES = 4096;

export function isAgentBypassPath(req: Pick<Request, "path" | "originalUrl">) {
  const p = normalizeRoutePath(req.path || req.originalUrl || "");
  return p === "/api/sync" || p.startsWith("/api/sync/") || p === "/api/agent" || p.startsWith("/api/agent/");
}

export function rejectRequestBody(req: Request, res: Response, status: number, code: string) {
  if (res.headersSent || res.destroyed) return;
  if (status === 429) res.setHeader("Retry-After", "60");
  res.setHeader("Connection", "close");
  res.once("finish", () => {
    if (req.complete || req.destroyed) return;
    req.resume(); req.socket?.end();
    const t = setTimeout(() => req.destroy(), 1000); t.unref?.();
    req.socket?.once("close", () => clearTimeout(t));
  });
  res.status(status).json({ error: code });
}

export function createBoundedBodyParser(opts: {
  maxConcurrent?: number; maxPerIp?: number; timeoutMs?: number; jsonLimitBytes?: number;
  largeBodyLimit?: number; globalLargeBodyLimit?: number; maxLargeRequests?: number; maxLargeRequestsPerIp?: number; now?: () => number;
} = {}): RequestHandler {
  const posInt = (v: number | undefined, fb: number, min = 1) => {
    const n = Number(v);
    return v !== undefined && Number.isFinite(n) ? Math.max(min, Math.floor(n)) : fb;
  };
  const maxConcurrent = posInt(opts.maxConcurrent, 64), maxPerIp = posInt(opts.maxPerIp, 16);
  const timeoutMs = Math.min(MAX_TIMER_DELAY_MS, posInt(opts.timeoutMs, 20_000, 10));
  const jsonLimit = posInt(opts.jsonLimitBytes, 10 * MB);
  const largeLimit = posInt(opts.largeBodyLimit, 12), globalLargeLimit = posInt(opts.globalLargeBodyLimit, 120);
  const maxLarge = posInt(opts.maxLargeRequests, 4), maxLargePerIp = posInt(opts.maxLargeRequestsPerIp, 2);
  const now = opts.now ?? (() => performance.now());
  const activeByIp = new Map<string, number>(), largeActiveByIp = new Map<string, number>(), largeByIp = new Map<string, { start: number; count: number }>();
  const verifyHooks = new WeakMap<Request, (r: Request, buf: Buffer) => void>();
  const jsonParser = express.json({ limit: jsonLimit, verify: (r, _res, buf) => { verifyHooks.get(r as Request)?.(r as Request, buf); } });
  const urlencodedParser = express.urlencoded({ limit: "1mb", extended: true, parameterLimit: 1000 });
  let active = 0, largeActive = 0, globalWin = { start: now(), count: 0 };
  const dec = (m: Map<string, number>, k: string) => { const n = (m.get(k) || 1) - 1; if (n > 0) m.set(k, n); else m.delete(k); };
  const windowExpired = (start: number, t: number) => t < start || t - start >= 60_000;
  const winFor = (ip: string) => {
    const t = now();
    if (windowExpired(globalWin.start, t)) globalWin = { start: t, count: 0 };
    let e = largeByIp.get(ip);
    if (!e || windowExpired(e.start, t)) e = { start: t, count: 0 };
    if (!largeByIp.has(ip) && largeByIp.size >= MAX_LARGE_BY_IP_ENTRIES) {
      for (const [k, v] of largeByIp) if (windowExpired(v.start, t)) largeByIp.delete(k);
    }
    setBoundedMapValue(largeByIp, ip, e, MAX_LARGE_BY_IP_ENTRIES);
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
    const releaseLarge = () => { if (!largeHeld) return; largeHeld = false; largeActive = Math.max(0, largeActive - 1); dec(largeActiveByIp, ip); res.off("finish", releaseLarge); res.off("close", releaseLarge); };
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
    const release = () => { if (released) return; released = true; clearTimeout(timer); verifyHooks.delete(req); req.off("aborted", release); req.socket?.off("close", release); active = Math.max(0, active - 1); if (!agentBypass) dec(activeByIp, ip); };
    const timer = setTimeout(() => rejectRequestBody(req, res, 408, "REQUEST_BODY_TIMEOUT"), timeoutMs); timer.unref?.();
    req.once("aborted", release); req.socket?.once("close", release);
    if (json) {
      verifyHooks.set(req, (r, buf) => { if (agentBypass) (r as any).rawBodyBuffer = buf; else if (buf.length > MB) chargeLarge(); });
    }
    (json ? jsonParser : urlencodedParser)(req, res, (err?: { status?: number }) => {
      if (released) return;
      release();
      if (res.headersSent || res.destroyed) return;
      if (err) { const st = err.status || 400; rejectRequestBody(req, res, st, st === 429 ? "REQUEST_BODY_RATE_LIMITED" : st === 413 ? "REQUEST_BODY_TOO_LARGE" : "INVALID_REQUEST_BODY"); return; }
      next();
    });
  };
}
