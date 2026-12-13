import net from "node:net";
import type { Request } from "express";

export const DEFAULT_TRUST_PROXY = "loopback, linklocal, uniquelocal";

export function normalizeClientIp(value: unknown): string {
  const t = String((Array.isArray(value) ? value[0] : value) ?? "").split(",")[0]?.trim() || "";
  if (!t) return "unknown";
  return (/^::ffff:/i.test(t) && net.isIPv4(t.slice(7)) ? t.slice(7) : t).toLowerCase();
}
const candIp = (v: unknown) => { const ip = normalizeClientIp(v); return ip !== "unknown" && net.isIP(ip) ? ip : ""; };
const isPrivate = (addr: string | undefined | null) => {
  const ip = candIp(addr);
  return !!ip && (ip === "::1" || ip.startsWith("127.") || ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("169.254.") || /^172\.(1[6-9]|2\d|3[01])\./.test(ip) || ip.startsWith("fc") || ip.startsWith("fd") || ip.startsWith("fe80:"));
};
const parseItems = (s: unknown) => (Array.isArray(s) ? s : typeof s === "string" ? s.split(",").map((x) => x.trim()).filter(Boolean) : []);

export function isProxyTrustedForRequest(req: Pick<Request, "app" | "ips" | "socket">): boolean {
  const setting = req.app?.get?.("trust proxy");
  if (setting === false || setting === 0) return false;
  const trustFn = req.app?.get?.("trust proxy fn"), remoteIp = candIp(req.socket?.remoteAddress);
  if (typeof trustFn === "function") return Boolean(remoteIp && trustFn(remoteIp, 0));
  if (setting === true || (typeof setting === "number" && setting > 0) || (Array.isArray(req.ips) && req.ips.length > 0)) return true;
  const items = parseItems(setting);
  if (remoteIp && items.some((i) => candIp(i) === remoteIp)) return true;
  return items.some((i) => ["loopback", "linklocal", "uniquelocal"].includes(String(i).toLowerCase())) && isPrivate(remoteIp);
}

export function getClientIp(req: { headers?: Record<string, string | string[] | undefined>; ip?: string; ips?: string[]; socket?: { remoteAddress?: string }; app?: { get?: (key: string) => unknown } }): string {
  if (isProxyTrustedForRequest(req as Pick<Request, "app" | "ips" | "socket">)) {
    const realIp = candIp(req.headers?.["x-real-ip"]);
    if (realIp) return realIp;
  }
  return candIp(req.ip) || candIp(req.socket?.remoteAddress) || req.ip || req.socket?.remoteAddress || "unknown";
}
