import type { Request } from "express";
import * as db from "./db";
import { ENV } from "./env";
import { getPublicBackendPort, getPublicWebPort } from "./backendListener";

const firstHdr = (v: unknown) => String((Array.isArray(v) ? v[0] : v) || "").split(",")[0].trim();

export function normalizePanelUrl(value: string) {
  const raw = String(value || "").trim();
  if (!raw) return "";
  try {
    const u = new URL(raw);
    if ((u.protocol !== "http:" && u.protocol !== "https:") || u.username || u.password || u.search || u.hash) return "";
    u.pathname = u.pathname.replace(/\/+$/, "") || "/";
    return u.toString().replace(/\/$/, "");
  } catch { return ""; }
}

export async function getConfiguredPanelUrl(): Promise<string> {
  const c = normalizePanelUrl((await db.getSetting("panelPublicUrl")) || "");
  return c && /^https?:\/\//i.test(c) ? c : "";
}

const fwdProto = (req: Request) => { const p = firstHdr(req.headers["x-forwarded-proto"]).toLowerCase(); return p === "http" || p === "https" ? p : req.protocol === "https" ? "https" : "http"; };
const fwdHost = (req: Request) => { const h = firstHdr(req.headers["x-forwarded-host"]) || req.get("host") || ""; return !h || /[\s/?#\\@]/.test(h) ? "" : h; };
function fwdPrefix(req: Request) {
  const p = firstHdr(req.headers["x-forwarded-prefix"]);
  if (!p || p === "/" || !p.startsWith("/") || /[?#\\\s]/.test(p)) return "";
  try { if (decodeURIComponent(p).split("/").some((s) => s === "." || s === "..")) return ""; } catch { return ""; }
  return p.replace(/\/+$/, "");
}

export function resolveRequestPanelUrl(req: Request, configuredPanelUrl = "", backendPortOverride = 0): string {
  const cfg = normalizePanelUrl(configuredPanelUrl);
  if (cfg) return cfg;
  const proto = fwdProto(req), host = fwdHost(req);
  if (!host) return "";
  const fp = firstHdr(req.headers["x-forwarded-port"]), validFp = /^\d{1,5}$/.test(fp) && Number(fp) > 0 && Number(fp) <= 65535 ? fp : "";
  const hasPort = /^\[[^\]]+\]:\d+$/.test(host) || /^[^:]+:\d+$/.test(host);
  const defPort = (proto === "https" && validFp === "443") || (proto === "http" && validFp === "80");
  try {
    const u = new URL(`${proto}://${!hasPort && validFp && !defPort ? `${host}:${validFp}` : host}`);
    u.pathname = fwdPrefix(req) || "/";
    if (Number.isInteger(backendPortOverride) && backendPortOverride >= 1 && backendPortOverride <= 65535) {
      u.port = (u.protocol === "http:" && backendPortOverride === 80) || (u.protocol === "https:" && backendPortOverride === 443) ? "" : String(backendPortOverride);
    }
    return normalizePanelUrl(u.toString());
  } catch { return ""; }
}

export function resolvePanelUrlFromRequest(req: Request, configuredPanelUrl = ""): string {
  const cfg = normalizePanelUrl(configuredPanelUrl);
  if (cfg) return cfg;
  const pubB = getPublicBackendPort(), pubW = getPublicWebPort(req);
  const proxied = fwdProto(req) === "https" || Boolean(firstHdr(req.headers["x-forwarded-proto"]) || firstHdr(req.headers["x-forwarded-host"]) || firstHdr(req.headers["x-forwarded-port"]));
  return resolveRequestPanelUrl(req, "", (!proxied || ENV.publicBackendPort > 0) && pubB > 0 && pubB !== pubW ? pubB : 0);
}

export const resolvePanelUrl = async (req: Request, _host?: unknown) => resolvePanelUrlFromRequest(req, await getConfiguredPanelUrl());
