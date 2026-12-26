import { AsyncLocalStorage } from "node:async_hooks";
import crypto from "node:crypto";
import { lookup } from "node:dns/promises";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import net from "node:net";
import path from "node:path";
import { performance } from "node:perf_hooks";
import express, { type Express, type NextFunction, type Request, type RequestHandler, type Response } from "express";
import { createServer as createHttpServer, type Server as HttpServer } from "http";
import { ENV, isDockerRuntime, portManagementMode } from "./env";
import { setBoundedMapValue } from "./boundedCache";
import { cachedAddressCountry } from "./hostGeo";
import { databaseRequestErrorHandler, databaseUnavailableApiGuard, registerDatabaseHealthRoutes } from "./databaseHealthRoutes";
import { agentRouter } from "./agentRoutes";

export const DEFAULT_BACKEND_PORT = 54322, DOCKER_CONTAINER_BACKEND_PORT = DEFAULT_BACKEND_PORT, DEFAULT_TRUST_PROXY = "loopback, linklocal, uniquelocal";
export { isDockerRuntime } from "./env";
const AGENT_PREFIXES = ["/api/agent", "/api/sync", "/api/stream"] as const;
export const normalizeRoutePath = (raw: unknown) => String(raw || "").split("?")[0].split("#")[0].replace(/\/{2,}/g, "/").toLowerCase();
export const isAgentRoutePath = (p: string) => { const n = normalizeRoutePath(p); return AGENT_PREFIXES.some((pre) => n === pre || n.startsWith(`${pre}/`)); };
export function normalizeClientIp(v: unknown): string {
  const t = String((Array.isArray(v) ? v[0] : v) ?? "").split(",")[0]?.trim() || "";
  return !t ? "unknown" : (/^::ffff:/i.test(t) && net.isIPv4(t.slice(7)) ? t.slice(7) : t).toLowerCase();
}
const candIp = (v: unknown) => { const ip = normalizeClientIp(v); return ip !== "unknown" && net.isIP(ip) ? ip : ""; };
const isPrivateIp = (a: string | undefined | null) => { const ip = candIp(a); return !!ip && (ip === "::1" || ip.startsWith("127.") || ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("169.254.") || /^172\.(1[6-9]|2\d|3[01])\./.test(ip) || ip.startsWith("fc") || ip.startsWith("fd") || ip.startsWith("fe80:")); };
export function isProxyTrustedForRequest(req: Pick<Request, "app" | "ips" | "socket">): boolean {
  const s = req.app?.get?.("trust proxy"); if (s === false || s === 0) return false; const fn = req.app?.get?.("trust proxy fn"), rip = candIp(req.socket?.remoteAddress);
  if (typeof fn === "function") return Boolean(rip && fn(rip, 0));
  if (s === true || (typeof s === "number" && s > 0) || (Array.isArray(req.ips) && req.ips.length > 0)) return true;
  const items = Array.isArray(s) ? s : typeof s === "string" ? s.split(",").map((x) => x.trim()).filter(Boolean) : [];
  return (!!rip && items.some((i) => candIp(i) === rip)) || (items.some((i) => ["loopback", "linklocal", "uniquelocal"].includes(String(i).toLowerCase())) && isPrivateIp(rip));
}
export function getClientIp(req: { headers?: Record<string, string | string[] | undefined>; ip?: string; ips?: string[]; socket?: { remoteAddress?: string }; app?: { get?: (key: string) => unknown } }): string {
  if (isProxyTrustedForRequest(req as Pick<Request, "app" | "ips" | "socket">)) { const r = candIp(req.headers?.["x-real-ip"]); if (r) return r; }
  return candIp(req.ip) || candIp(req.socket?.remoteAddress) || req.ip || req.socket?.remoteAddress || "unknown";
}
type SafeOutboundOptions = { allowPrivate?: boolean; purpose?: string };
const ssrfBlocked = (purpose: string, host: string) => new Error(`${purpose} 不允许访问受限地址 ${host}`);
const toV4 = (hi: number, lo: number) => `${(hi >>> 8) & 0xff}.${hi & 0xff}.${(lo >>> 8) & 0xff}.${lo & 0xff}`;
function isRestrictedV4(value: string, allowPrivate: boolean) {
  const p = value.split(".").map(Number); if (p.length !== 4 || p.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return true;
  const [a, b, c] = p;
  if (a === 0 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 192 && (b === 0 || b === 2)) || (a === 192 && b === 88 && c === 99) || (a === 198 && (b === 18 || b === 19 || b === 51)) || (a === 203 && b === 0 && c === 113)) return true;
  return !allowPrivate && (a === 10 || (a === 100 && b >= 64 && b <= 127) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168));
}
function parseV6(raw: string): number[] | null {
  const s = raw.split("%")[0].trim().toLowerCase(), parts = s ? s.split("::") : []; if (!s || parts.length > 2) return null;
  const seg = (str: string): number[] | null => {
    if (!str) return []; const toks = str.split(":"), out: number[] = [];
    for (let i = 0; i < toks.length; i++) {
      const t = toks[i]; if (!t) return null;
      if (t.includes(".")) { if (i !== toks.length - 1) return null; const o = t.split(".").map(Number); if (o.length !== 4 || o.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return null; out.push((o[0] << 8) | o[1], (o[2] << 8) | o[3]); }
      else { if (!/^[0-9a-f]{1,4}$/.test(t)) return null; out.push(Number.parseInt(t, 16)); }
    }
    return out;
  };
  const h = seg(parts[0]); if (!h) return null;
  if (parts.length === 1) return h.length === 8 ? h : null;
  const t = seg(parts[1]); return !t || h.length + t.length >= 8 ? null : [...h, ...Array<number>(8 - h.length - t.length).fill(0), ...t];
}
function isRestrictedV6(value: string, allowPrivate: boolean) {
  const g = parseV6(value); if (!g) return true;
  const [g0, g1, g2, g3, g4, g5, g6, g7] = g;
  if (!g0 && !g1 && !g2 && !g3) { if (!g4 && !g5 && !g6 && (g7 === 0 || g7 === 1)) return true; if ((!g4 && (g5 === 0xffff || !g5)) || (g4 === 0xffff && !g5)) return isRestrictedV4(toV4(g6, g7), allowPrivate); }
  if (g0 === 0x0064 && g1 === 0xff9b) { if (!g2 && !g3 && !g4 && !g5) return isRestrictedV4(toV4(g6, g7), allowPrivate); if (g2 === 0x0001) return true; }
  if ((g0 === 0x0100 && !g1 && !g2 && !g3) || (g0 === 0x2001 && (!g1 || g1 === 0x0db8 || (g1 === 0x0002 && !g2) || (g1 & 0xfff0) === 0x0010 || (g1 & 0xfff0) === 0x0020)) || (g0 & 0xffc0) === 0xfe80 || (g0 & 0xffc0) === 0xfec0 || (g0 & 0xff00) === 0xff00) return true;
  if (g0 === 0x2002) return isRestrictedV4(toV4(g1, g2), allowPrivate);
  return (g0 & 0xfe00) === 0xfc00 ? !allowPrivate : false;
}
export function isRestrictedIp(value: string, allowPrivate = false) {
  const ip = String(value || "").trim().replace(/^\[|\]$/g, "").split("%")[0], v = net.isIP(ip);
  return v === 4 ? isRestrictedV4(ip, allowPrivate) : v === 6 ? isRestrictedV6(ip, allowPrivate) : true;
}
export async function assertSafeOutboundHost(rawHost: string, options: SafeOutboundOptions = {}) {
  const purpose = options.purpose || "此请求", host = String(rawHost || "").trim().replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase(), allowPrivate = options.allowPrivate === true;
  if (!host || host.length > 253 || host.includes("%") || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) throw ssrfBlocked(purpose, host || "-");
  if (net.isIP(host)) { if (isRestrictedIp(host, allowPrivate)) throw ssrfBlocked(purpose, host); return; }
  let records: Array<{ address: string }>, timer: ReturnType<typeof setTimeout> | undefined;
  try { records = await Promise.race([lookup(host, { all: true, verbatim: true }), new Promise<never>((_, rej) => { timer = setTimeout(() => rej(new Error("DNS timeout")), 8_000); timer.unref?.(); })]); }
  catch { throw new Error(`${purpose} 无法解析目标地址 ${host}`); } finally { if (timer) clearTimeout(timer); }
  if (!records.length || records.some((r) => isRestrictedIp(r.address, allowPrivate))) throw ssrfBlocked(purpose, host);
}
export async function assertSafeOutboundUrl(rawUrl: string, options: SafeOutboundOptions = {}) {
  const p = options.purpose || "此请求"; let url: URL;
  try { url = new URL(String(rawUrl || "").trim()); } catch { throw new Error(`${p} 地址无效`); }
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error(`${p} 仅支持 HTTP/HTTPS 地址`);
  if (url.username || url.password) throw new Error(`${p} 不允许 URL 内嵌账号信息`);
  await assertSafeOutboundHost(url.hostname, options); return url;
}
const reqCtx = new AsyncLocalStorage<{ requestId: string }>();
export const resolveRequestId = (raw: unknown) => { const s = String((Array.isArray(raw) ? raw[0] : raw) ?? "").trim(); return /^[A-Za-z0-9._-]{1,64}$/.test(s) ? s : crypto.randomUUID(); };
export const getCurrentRequestId = () => reqCtx.getStore()?.requestId;
export const runWithRequestContext = <T>(requestId: string, fn: () => T): T => reqCtx.run({ requestId }, fn);
export const requestIdMiddleware = (req: Request, res: Response, next: NextFunction) => { const requestId = resolveRequestId(req.headers["x-request-id"]); res.setHeader("X-Request-Id", requestId); reqCtx.run({ requestId }, () => next()); };
export const localeCountryHint = (c: string | null) => { const v = c ? c.trim().toUpperCase() : null; return v && /^[A-Z]{2}$/.test(v) && v !== "XX" ? v : null; };
export const requestLocaleHint = (req: Request) => ({ country: localeCountryHint(cachedAddressCountry(req.ip || "")) });
export const registerLocaleHintRoute = (app: Express) => { app.get("/api/locale", (req, res) => { res.setHeader("Cache-Control", "private, no-store"); res.json(requestLocaleHint(req)); }); };
export const inlineLocaleHint = (html: string, hint: { country: string | null }) => html.replace("<!--justforward-locale-->", `<script id="justforward-locale" type="application/json">${JSON.stringify(hint).replace(/</g, "\\u003c").replace(/>/g, "\\u003e").replace(/&/g, "\\u0026")}</script>`);
export function serveClient(app: Express, clientDist: string) {
  const rootDir = path.resolve(clientDist), indexFile = path.join(rootDir, "index.html"), html = existsSync(indexFile) ? readFileSync(indexFile, "utf8") : null;
  const assets = path.join(rootDir, "assets"), compressed = new Set(existsSync(assets) ? readdirSync(assets).filter((f) => /\.(br|gz)$/.test(f)) : []);
  app.use("/assets", (req, res, next) => {
    if (req.method !== "GET" && req.method !== "HEAD") return next();
    let decoded: string; try { decoded = decodeURIComponent(req.path); } catch { res.sendStatus(400); return; }
    if (decoded.includes("\\") || decoded.split("/").includes("..")) { res.sendStatus(404); return; }
    const name = req.path.slice(1); if (!/^(?!\.)[\w.-]+-[\w-]+\.(js|css)$/.test(name)) return next();
    res.vary("Accept-Encoding");
    const enc = req.acceptsEncodings("br", "gzip", "identity"), ext = enc === "br" ? ".br" : enc === "gzip" ? ".gz" : "";
    if (!ext || !compressed.has(name + ext) || !enc) return next();
    res.type(name.endsWith(".css") ? "text/css" : "application/javascript"); res.setHeader("Content-Encoding", enc); res.setHeader("Cache-Control", "public, max-age=31536000, immutable"); res.sendFile(name + ext, { root: assets });
  });
  app.use(express.static(rootDir, { index: false, setHeaders(res, file) { if (path.dirname(file) === assets && /-[\w-]+\.(js|css)$/.test(file)) { res.vary("Accept-Encoding"); res.setHeader("Cache-Control", "public, max-age=31536000, immutable"); } else res.setHeader("Cache-Control", "no-cache"); } }));
  app.use((req, res, next) => {
    if (req.method !== "GET" && req.method !== "HEAD") return next();
    const np = normalizeRoutePath(req.path); if (np === "/api" || np.startsWith("/api/") || np === "/assets" || np.startsWith("/assets/")) { res.sendStatus(404); return; }
    if (!html) { res.status(503).send("Client build unavailable"); return; }
    res.setHeader("Cache-Control", "private, no-store"); res.type("html").send(inlineLocaleHint(html, requestLocaleHint(req)));
  });
}
const MB = 1024 * 1024;
export const isAgentBypassPath = (req: Pick<Request, "path" | "originalUrl">) => { const p = normalizeRoutePath(req.path || req.originalUrl || ""); return p === "/api/sync" || p.startsWith("/api/sync/") || p === "/api/agent" || p.startsWith("/api/agent/"); };
export function rejectRequestBody(req: Request, res: Response, status: number, code: string) {
  if (res.headersSent || res.destroyed) return;
  if (status === 429) res.setHeader("Retry-After", "60");
  res.setHeader("Connection", "close");
  res.once("finish", () => { if (req.complete || req.destroyed) return; req.resume(); req.socket?.end(); const t = setTimeout(() => req.destroy(), 1000); t.unref?.(); req.socket?.once("close", () => clearTimeout(t)); });
  res.status(status).json({ error: code });
}
export function createBoundedBodyParser(opts: { maxConcurrent?: number; maxPerIp?: number; timeoutMs?: number; jsonLimitBytes?: number; largeBodyLimit?: number; globalLargeBodyLimit?: number; maxLargeRequests?: number; maxLargeRequestsPerIp?: number; now?: () => number } = {}): RequestHandler {
  const pi = (v: number | undefined, fb: number, min = 1) => { const n = Number(v); return v !== undefined && Number.isFinite(n) ? Math.max(min, Math.floor(n)) : fb; };
  const maxConc = pi(opts.maxConcurrent, 64), maxPerIp = pi(opts.maxPerIp, 16), timeoutMs = Math.min(2_147_483_647, pi(opts.timeoutMs, 20_000, 10));
  const jsonLim = pi(opts.jsonLimitBytes, 10 * MB), lgLim = pi(opts.largeBodyLimit, 12), gLgLim = pi(opts.globalLargeBodyLimit, 120), maxLg = pi(opts.maxLargeRequests, 4), maxLgIp = pi(opts.maxLargeRequestsPerIp, 2);
  const now = opts.now ?? (() => performance.now()), actIp = new Map<string, number>(), lgActIp = new Map<string, number>(), lgByIp = new Map<string, { start: number; count: number }>(), hooks = new WeakMap<Request, (r: Request, b: Buffer) => void>();
  const jsonP = express.json({ limit: jsonLim, verify: (r, _res, b) => { hooks.get(r as Request)?.(r as Request, b); } }), formP = express.urlencoded({ limit: "1mb", extended: true, parameterLimit: 1000 });
  let act = 0, lgAct = 0, gWin = { start: now(), count: 0 };
  const dec = (m: Map<string, number>, k: string) => { const n = (m.get(k) || 1) - 1; if (n > 0) m.set(k, n); else m.delete(k); }, exp = (s: number, t: number) => t < s || t - s >= 60_000;
  const winFor = (ip: string) => { const t = now(); if (exp(gWin.start, t)) gWin = { start: t, count: 0 }; let e = lgByIp.get(ip); if (!e || exp(e.start, t)) e = { start: t, count: 0 }; if (!lgByIp.has(ip) && lgByIp.size >= 4096) for (const [k, v] of lgByIp) if (exp(v.start, t)) lgByIp.delete(k); setBoundedMapValue(lgByIp, ip, e, 4096); return e; };
  return (req, res, next) => {
    const json = Boolean(req.is("application/json")), form = Boolean(req.is("application/x-www-form-urlencoded"));
    if ((!json && !form) || (req.headers["transfer-encoding"] === undefined && !(Number(req.headers["content-length"]) > 0))) return next();
    const bypass = isAgentBypassPath(req), ip = getClientIp(req), len = Number(req.headers["content-length"] || 0);
    if (len > (json ? jsonLim : MB)) return rejectRequestBody(req, res, 413, "REQUEST_BODY_TOO_LARGE");
    if (!bypass && (len > MB || req.headers["transfer-encoding"] !== undefined || (req.headers["content-encoding"] && req.headers["content-encoding"] !== "identity")) && (winFor(ip).count >= lgLim || gWin.count >= gLgLim)) return rejectRequestBody(req, res, 429, "REQUEST_BODY_RATE_LIMITED");
    if (act >= maxConc || (!bypass && (actIp.get(ip) || 0) >= maxPerIp)) return rejectRequestBody(req, res, 429, "REQUEST_BODY_BUSY");
    let charged = false, lgHeld = false, released = false;
    const relLg = () => { if (!lgHeld) return; lgHeld = false; lgAct = Math.max(0, lgAct - 1); dec(lgActIp, ip); res.off("finish", relLg); res.off("close", relLg); };
    const chgLg = () => {
      if (bypass || charged) return; const e = winFor(ip);
      if (e.count >= lgLim || gWin.count >= gLgLim || lgAct >= maxLg || (lgActIp.get(ip) || 0) >= maxLgIp) throw Object.assign(new Error("REQUEST_BODY_RATE_LIMITED"), { status: 429 });
      e.count++; gWin.count++; charged = true; lgHeld = true; lgAct++; lgActIp.set(ip, (lgActIp.get(ip) || 0) + 1); res.once("finish", relLg); res.once("close", relLg);
    };
    if (!bypass && len > MB) try { chgLg(); } catch { return rejectRequestBody(req, res, 429, "REQUEST_BODY_RATE_LIMITED"); }
    act++; if (!bypass) actIp.set(ip, (actIp.get(ip) || 0) + 1);
    const rel = () => { if (released) return; released = true; clearTimeout(timer); hooks.delete(req); req.off("aborted", rel); req.socket?.off("close", rel); act = Math.max(0, act - 1); if (!bypass) dec(actIp, ip); };
    const timer = setTimeout(() => rejectRequestBody(req, res, 408, "REQUEST_BODY_TIMEOUT"), timeoutMs); timer.unref?.();
    req.once("aborted", rel); req.socket?.once("close", rel);
    if (json) hooks.set(req, (r, buf) => { if (bypass) (r as any).rawBodyBuffer = buf; else if (buf.length > MB) chgLg(); });
    (json ? jsonP : formP)(req, res, (err?: { status?: number }) => { if (released) return; rel(); if (res.headersSent || res.destroyed) return; if (err) { const st = err.status || 400; rejectRequestBody(req, res, st, st === 429 ? "REQUEST_BODY_RATE_LIMITED" : st === 413 ? "REQUEST_BODY_TOO_LARGE" : "INVALID_REQUEST_BODY"); return; } next(); });
  };
}
const normPort = (v: unknown) => { const n = Math.floor(Number(v)); return Number.isFinite(n) && n >= 1 && n <= 65535 ? n : 0; };
export const canManageListenPorts = () => !(portManagementMode() === "docker" || isDockerRuntime()) && process.platform !== "win32";
let activeWebPort = normPort(ENV.port) || 54321, activeListenHost: string | undefined, configuredBackendPort = normPort(ENV.backendPort);
let activeBackendServer: HttpServer | null = null, activeBackendPort = 0, listenerChain: Promise<unknown> = Promise.resolve();
const hasHdr = (v: unknown) => String((Array.isArray(v) ? v[0] : v) || "").trim().length > 0;
export function extractDirectRequestPort(req?: Pick<Request, "headers">): number {
  const h = req?.headers; if (!h || hasHdr(h["x-forwarded-host"]) || hasHdr(h["x-forwarded-proto"]) || hasHdr(h["x-forwarded-port"])) return 0;
  const host = String((Array.isArray(h.host) ? h.host[0] : h.host) || "").split(",")[0].trim(), m = host.match(/^\[[^\]]+\]:(\d{1,5})$/) || host.match(/^[^:]+:(\d{1,5})$/);
  return m ? normPort(m[1]) : 0;
}
export function getPublicWebPort(req?: Pick<Request, "headers">) {
  if (isDockerRuntime()) { if (ENV.publicPort > 0) return ENV.publicPort; const dp = extractDirectRequestPort(req); if (dp > 0) return dp; if (ENV.port === 54321 || ENV.port === 3000) return 54321; }
  return activeWebPort || ENV.port || 54321;
}
export const getConfiguredBackendPort = () => configuredBackendPort, getActiveDedicatedBackendPort = () => activeBackendPort;
export const getPublicBackendPort = () => (isDockerRuntime() ? (ENV.publicBackendPort > 0 ? ENV.publicBackendPort : ENV.backendPort > 0 ? ENV.backendPort : 0) : configuredBackendPort);
export const getWebPortManagement = (opts?: { publicView?: boolean; req?: Pick<Request, "headers"> }) => { const docker = isDockerRuntime(), publicPort = getPublicWebPort(opts?.req); return { enabled: opts?.publicView ? false : canManageListenPorts(), docker, publicPort, containerPort: docker ? ENV.port : publicPort }; };
export const getBackendPortManagement = (opts?: { publicView?: boolean; req?: Pick<Request, "headers"> }) => { const docker = isDockerRuntime(), publicPort = getPublicBackendPort(); return { enabled: opts?.publicView ? false : canManageListenPorts(), docker, publicPort, containerPort: docker ? normPort(ENV.backendPort) : publicPort, sharedWithWebPort: publicPort === 0 || publicPort === getPublicWebPort(opts?.req) }; };
export function createBackendExpressApp(): express.Express {
  const app = express();
  app.set("trust proxy", DEFAULT_TRUST_PROXY); app.disable("x-powered-by"); app.use(requestIdMiddleware);
  app.use((req, res, next) => { res.setHeader("X-Content-Type-Options", "nosniff"); res.setHeader("X-Frame-Options", "DENY"); res.setHeader("Referrer-Policy", "no-referrer"); res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()"); if (req.secure) res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains"); next(); });
  registerDatabaseHealthRoutes(app);
  app.use((req, res, next) => { if (!isAgentRoutePath(req.path)) { res.status(404).json({ error: "Not Found" }); return; } next(); });
  app.use(databaseUnavailableApiGuard, createBoundedBodyParser(), agentRouter, databaseRequestErrorHandler);
  app.use((_req, res) => { res.status(404).json({ error: "Not Found" }); });
  return app;
}
export const closeHttpServer = (s: HttpServer | null) => (!s ? Promise.resolve() : new Promise<void>((r) => { s.close(() => r()); s.closeIdleConnections?.(); }));
const listenOn = (s: HttpServer, port: number, host?: string) => new Promise<void>((resolve, reject) => {
  const onErr = (e: NodeJS.ErrnoException) => { s.off("listening", onOk); reject(e?.code === "EADDRINUSE" ? new Error(`端口 ${port} 已被占用，请更换端口`) : e); }, onOk = () => { s.off("error", onErr); resolve(); };
  s.once("error", onErr); s.once("listening", onOk); if (host) s.listen(port, host); else s.listen(port);
});
const runSerialized = <T>(work: () => Promise<T>): Promise<T> => { const n = listenerChain.then(work, work); listenerChain = n.then(() => undefined, () => undefined); return n; };
export function configureBackendListenerRuntime(opts: { webPort: number; listenHost?: string }) { const vp = normPort(opts.webPort); if (vp > 0) activeWebPort = vp; activeListenHost = opts.listenHost; }
export const syncBackendListener = (nextPort: number | null) => runSerialized(async () => {
  const norm = nextPort === null ? 0 : normPort(nextPort);
  if (nextPort !== null && norm === 0) throw new Error("端口范围应为 1-65535");
  if (norm === 0 || norm === activeWebPort) {
    const prev = activeBackendServer, prevPort = activeBackendPort; activeBackendServer = null; activeBackendPort = 0; configuredBackendPort = norm;
    if (prev) { await closeHttpServer(prev); console.info(`[Server] Closed dedicated agent backend listener on port ${prevPort}; sharing Web port ${activeWebPort}`); }
    return { configuredPort: configuredBackendPort, activePort: activeBackendPort, sharedWithWebPort: true };
  }
  if (activeBackendServer && activeBackendPort === norm) { configuredBackendPort = norm; return { configuredPort: configuredBackendPort, activePort: activeBackendPort, sharedWithWebPort: false }; }
  const nextServer = createHttpServer(createBackendExpressApp()); await listenOn(nextServer, norm, activeListenHost);
  const prev = activeBackendServer; activeBackendServer = nextServer; activeBackendPort = norm; configuredBackendPort = norm;
  console.info(`[Server] JustForward agent backend listening on HTTP port ${norm}`);
  if (prev) await closeHttpServer(prev);
  return { configuredPort: configuredBackendPort, activePort: activeBackendPort, sharedWithWebPort: false };
});
export const closeBackendListener = () => runSerialized(async () => { const p = activeBackendServer; activeBackendServer = null; activeBackendPort = 0; await closeHttpServer(p); });
