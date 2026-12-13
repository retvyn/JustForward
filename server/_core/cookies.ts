import crypto from "node:crypto";
import path from "node:path";
import type { Request, Response, CookieOptions } from "express";
import { COOKIE_NAME, TEN_DAYS_MS } from "../../shared/const";
import { ENV } from "../env";
import { isProxyTrustedForRequest } from "../trustProxy";

type CookieRequest = Partial<Pick<Request, "headers" | "protocol" | "secure" | "app" | "ips" | "socket" | "cookies">> & {
  get?: (name: string) => string | undefined;
};

const firstHeader = (v: unknown) => String((Array.isArray(v) ? v[0] : v) ?? "").split(",")[0]?.trim() || "";

function normalizeAuthorityHost(rawHost: string, isHttps: boolean): string {
  const host = rawHost.trim().toLowerCase();
  if (!host || /[\s/?#\\@]/.test(host)) return "";
  if (isHttps && host.endsWith(":443")) return host.slice(0, -4);
  return !isHttps && host.endsWith(":80") ? host.slice(0, -3) : host;
}

export function resolveCookieAuthority(req?: CookieRequest): string {
  const trustedProxy = Boolean(req && isProxyTrustedForRequest(req as Pick<Request, "app" | "ips" | "socket">));
  const forwardedProto = trustedProxy ? firstHeader(req?.headers?.["x-forwarded-proto"]).toLowerCase() : "";
  const isHttps = req?.secure === true || req?.protocol === "https" || forwardedProto === "https";
  let rawHost = "";
  if (trustedProxy) {
    const fHost = firstHeader(req?.headers?.["x-forwarded-host"]);
    if (fHost) {
      const hasPort = /^\[[^\]]+\]:\d+$/.test(fHost) || /^[^:]+:\d+$/.test(fHost);
      const fPort = firstHeader(req?.headers?.["x-forwarded-port"]);
      const port = /^\d{1,5}$/.test(fPort) && +fPort >= 1 && +fPort <= 65535 ? fPort : "";
      const isDefault = (isHttps && port === "443") || (!isHttps && port === "80");
      rawHost = !hasPort && port && !isDefault ? `${fHost}:${port}` : fHost;
    }
  }
  if (!rawHost) rawHost = firstHeader(req?.headers?.host) || (typeof req?.get === "function" ? firstHeader(req.get("host")) : "");
  return normalizeAuthorityHost(rawHost, isHttps) || `local:${ENV.port || 54321}`;
}

export function getSessionCookieName(req?: CookieRequest): string {
  const dataScope = path.resolve(String(ENV.databaseConfigPath || ENV.sqlitePath || process.cwd()));
  const hash = crypto.createHmac("sha256", ENV.cookieSecret || "justforward-session")
    .update(`${dataScope}|${resolveCookieAuthority(req)}`).digest("hex").slice(0, 12);
  return `${COOKIE_NAME}_${hash}`;
}

export function resolveRequestSessionCookie(req?: CookieRequest): { token: string; cookieName: string; isLegacy: boolean } | null {
  const cookies = req?.cookies;
  if (!cookies || typeof cookies !== "object") return null;
  const scopedName = getSessionCookieName(req);
  for (const [cookieName, isLegacy] of [[scopedName, false], [COOKIE_NAME, true]] as const) {
    const token = cookies[cookieName];
    if (typeof token === "string" && token.trim()) return { token: token.trim(), cookieName, isLegacy };
  }
  return null;
}

export function getSessionCookieOptions(req: Request): CookieOptions {
  return { httpOnly: true, secure: req.secure === true || req.protocol === "https", sameSite: "lax", maxAge: TEN_DAYS_MS, path: "/" };
}

export function setSessionCookie(res: Pick<Response, "cookie">, req: Request, token: string): string {
  const scopedName = getSessionCookieName(req);
  res.cookie(scopedName, token, getSessionCookieOptions(req));
  return scopedName;
}

export function clearRequestSessionCookie(res: Pick<Response, "clearCookie">, req: Request, cookieName?: string): void {
  res.clearCookie(cookieName || getSessionCookieName(req), { ...getSessionCookieOptions(req), maxAge: -1 });
}
