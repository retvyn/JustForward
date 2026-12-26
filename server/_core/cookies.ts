import crypto from "node:crypto";
import path from "node:path";
import type { CookieOptions, NextFunction, Request, Response } from "express";
import { COOKIE_NAME, TEN_DAYS_MS } from "../../shared/const";
import { ENV } from "../env";
import { isProxyTrustedForRequest } from "../backendListener";

type CookieRequest = Partial<Pick<Request, "headers" | "protocol" | "secure" | "app" | "ips" | "socket" | "cookies">> & { get?: (name: string) => string | undefined };
const firstHdr = (v: unknown) => String((Array.isArray(v) ? v[0] : v) ?? "").split(",")[0]?.trim() || "";
const normAuthority = (raw: string, https: boolean) => { const h = raw.trim().toLowerCase(); return !h || /[\s/?#\\@]/.test(h) ? "" : https && h.endsWith(":443") ? h.slice(0, -4) : !https && h.endsWith(":80") ? h.slice(0, -3) : h; };
export function resolveCookieAuthority(req?: CookieRequest): string {
  const trusted = Boolean(req && isProxyTrustedForRequest(req as Pick<Request, "app" | "ips" | "socket">));
  const isHttps = req?.secure === true || req?.protocol === "https" || (trusted && firstHdr(req?.headers?.["x-forwarded-proto"]).toLowerCase() === "https");
  let rawHost = "";
  if (trusted) {
    const fh = firstHdr(req?.headers?.["x-forwarded-host"]);
    if (fh) { const hasPort = /^\[[^\]]+\]:\d+$/.test(fh) || /^[^:]+:\d+$/.test(fh), fp = firstHdr(req?.headers?.["x-forwarded-port"]), port = /^\d{1,5}$/.test(fp) && +fp >= 1 && +fp <= 65535 ? fp : ""; rawHost = !hasPort && port && !((isHttps && port === "443") || (!isHttps && port === "80")) ? `${fh}:${port}` : fh; }
  }
  return normAuthority(rawHost || firstHdr(req?.headers?.host) || (typeof req?.get === "function" ? firstHdr(req.get("host")) : ""), isHttps) || `local:${ENV.port || 54321}`;
}
export const getSessionCookieName = (req?: CookieRequest) => `${COOKIE_NAME}_${crypto.createHmac("sha256", ENV.cookieSecret || "justforward-session").update(`${path.resolve(String(ENV.databaseConfigPath || ENV.sqlitePath || process.cwd()))}|${resolveCookieAuthority(req)}`).digest("hex").slice(0, 12)}`;
export function resolveRequestSessionCookie(req?: CookieRequest): { token: string; cookieName: string; isLegacy: boolean } | null {
  const cookies = req?.cookies; if (!cookies || typeof cookies !== "object") return null;
  for (const [cookieName, isLegacy] of [[getSessionCookieName(req), false], [COOKIE_NAME, true]] as const) { const t = cookies[cookieName]; if (typeof t === "string" && t.trim()) return { token: t.trim(), cookieName, isLegacy }; }
  return null;
}
export const getSessionCookieOptions = (req: Request): CookieOptions => ({ httpOnly: true, secure: req.secure === true || req.protocol === "https", sameSite: "lax", maxAge: TEN_DAYS_MS, path: "/" });
export function setSessionCookie(res: Pick<Response, "cookie">, req: Request, token: string): string { const name = getSessionCookieName(req); res.cookie(name, token, getSessionCookieOptions(req)); return name; }
export function parseCookieHeader(header?: string | string[] | null): Record<string, string> {
  const out: Record<string, string> = Object.create(null), raw = Array.isArray(header) ? header.join("; ") : String(header ?? "");
  if (!raw) return out;
  for (const part of raw.split(";")) {
    const eq = part.indexOf("="); if (eq <= 0) continue;
    const key = part.slice(0, eq).trim(); if (!key || key === "__proto__" || key === "constructor" || key === "prototype" || key in out) continue;
    let val = part.slice(eq + 1).trim(); if (val.length >= 2 && val.startsWith('"') && val.endsWith('"')) val = val.slice(1, -1);
    if (val.includes("%")) try { val = decodeURIComponent(val); } catch {}
    out[key] = val;
  }
  return out;
}
export const parseCookiesMiddleware = (req: Request, _res: Response, next: NextFunction) => { if (!req.cookies || typeof req.cookies !== "object") req.cookies = parseCookieHeader(req.headers.cookie); next(); };
export const clearRequestSessionCookie = (res: Pick<Response, "clearCookie">, req: Request, cookieName?: string) => { res.clearCookie(cookieName || getSessionCookieName(req), { ...getSessionCookieOptions(req), maxAge: -1 }); };
