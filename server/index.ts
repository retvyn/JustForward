import dotenv from "dotenv";
dotenv.config({ quiet: true });
import crypto from "node:crypto";
import fs from "node:fs";
import { createServer as createHttpServer } from "http";
import net from "net";
import path from "path";
import { fileURLToPath } from "url";
import express, { type NextFunction, type Request, type Response } from "express";
import { createExpressMiddleware } from "@trpc/server/adapters/express";
import { appRouter } from "./routers";
import { createContext } from "./_core/context";
import { parseCookiesMiddleware, resolveCookieAuthority } from "./_core/cookies";
import { installPanelLogger, stopPanelLoggerRetention } from "./_core/panelLogger";
import { agentRouter } from "./agentRoutes";
import { closeBackendListener, closeHttpServer, configureBackendListenerRuntime, createBoundedBodyParser, DEFAULT_TRUST_PROXY, getActiveDedicatedBackendPort, getConfiguredBackendPort, isAgentRoutePath, isDockerRuntime, registerLocaleHintRoute, requestIdMiddleware, serveClient, syncBackendListener } from "./backendListener";
import * as db from "./db";
import { closeDatabase } from "./dbRuntime";
import { startBackgroundServices, stopBackgroundServices } from "./scheduler";
import { initializePanelClock } from "./agentCrypto";
import { ENV } from "./env";
import { databaseRequestErrorHandler, databaseUnavailableApiGuard, registerDatabaseHealthRoutes } from "./databaseHealthRoutes";
import { databaseHealth, startDatabaseHealthMonitor } from "./databaseHealthState";
import { getHeartbeatFastPathStats } from "./agentHeartbeatRoute";
import { getTrafficIngestPipelineStats } from "./trafficIngestPipeline";

process.on("unhandledRejection", (r) => console.error("[Process] Unhandled promise rejection:", r instanceof Error ? r.stack || r.message : r));
process.on("uncaughtException", (err) => { process.stderr.write(`[Process] Uncaught exception: ${err instanceof Error ? err.stack || err.message : String(err)}\n`); process.exit(1); });
const serverDir = typeof __dirname !== "undefined" ? __dirname : path.dirname(fileURLToPath(import.meta.url));
const CSP = "default-src 'self'; base-uri 'self'; frame-ancestors 'none'; object-src 'none'; img-src 'self' data: blob: https: http:; font-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com; connect-src 'self' https: http: wss: ws:; worker-src 'self' blob:; child-src 'self' blob:; frame-src 'self' https://challenges.cloudflare.com data: https: http:; media-src 'self' data: blob: https: http:";
export function renderPrometheusMetrics(): string {
  const mem = process.memoryUsage(), hb = getHeartbeatFastPathStats(), ingest = getTrafficIngestPipelineStats();
  const rows: Array<[string, "gauge" | "counter", number]> = [["justforward_process_rss_bytes", "gauge", mem.rss], ["justforward_process_heap_used_bytes", "gauge", mem.heapUsed], ["justforward_process_uptime_seconds", "gauge", Math.floor(process.uptime())], ["justforward_database_healthy", "gauge", databaseHealth.snapshot().state === "healthy" ? 1 : 0], ["justforward_heartbeat_fastpath_hits_total", "counter", hb.hits], ["justforward_heartbeat_fastpath_misses_total", "counter", hb.misses], ["justforward_traffic_ingest_batches_total", "counter", ingest.batchesCommitted], ["justforward_traffic_ingest_coalesced_total", "counter", ingest.coalescedRequests], ["justforward_invariant_violations_total", "counter", 0]];
  return `${rows.map(([n, t, v]) => `# TYPE ${n} ${t}\n${n} ${v}`).join("\n")}\n`;
}
function isAuthorizedMetricsRequest(req: Request): boolean {
  if (ENV.metricsToken) { const exp = Buffer.from(`Bearer ${ENV.metricsToken}`, "utf8"), act = Buffer.from(String(req.headers.authorization || "").trim(), "utf8"); return act.length === exp.length && crypto.timingSafeEqual(act, exp); }
  return !req.headers["x-forwarded-for"] && !req.headers["forwarded"] && !req.headers["x-real-ip"] && ["127.0.0.1", "::1", "::ffff:127.0.0.1"].includes(String(req.socket?.remoteAddress || "").trim());
}
const isPortAvailable = (port: number, host?: string) => new Promise<boolean>((resolve) => { const s = net.createServer(), ok = () => s.close(() => resolve(true)); if (host) s.listen(port, host, ok); else s.listen(port, ok); s.on("error", () => resolve(false)); });
async function findAvailablePort(startPort = 54321, host?: string, excludePort = 0) { for (let p = startPort; p < startPort + 40; p++) if (p !== excludePort && await isPortAvailable(p, host)) return p; throw new Error(`No available port found starting from ${startPort}`); }
const MUTATING_HTTP_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const normOriginAuthority = (raw: string): string | null => {
  try {
    const u = new URL(raw);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    const h = u.host.toLowerCase();
    return u.protocol === "https:" && h.endsWith(":443") ? h.slice(0, -4) : u.protocol === "http:" && h.endsWith(":80") ? h.slice(0, -3) : h;
  } catch { return null; }
};
const normDirectHost = (raw: unknown, https: boolean): string => {
  const h = String((Array.isArray(raw) ? raw[0] : raw) || "").split(",")[0].trim().toLowerCase();
  return !h || /[\s/?#\\@]/.test(h) ? "" : https && h.endsWith(":443") ? h.slice(0, -4) : !https && h.endsWith(":80") ? h.slice(0, -3) : h;
};
export function trpcOriginCsrfGuard(req: Request, res: Response, next: NextFunction) {
  if (!MUTATING_HTTP_METHODS.has(req.method.toUpperCase())) return next();
  if (String(req.headers.authorization || "").startsWith("Bearer ")) return next();
  const origin = String(req.headers.origin || "").trim();
  const fetchSite = String(req.headers["sec-fetch-site"] || "").trim().toLowerCase();
  if (origin) {
    const originAuth = origin.toLowerCase() === "null" ? null : normOriginAuthority(origin);
    const reqAuth = resolveCookieAuthority(req);
    const directAuth = normDirectHost(req.headers.host, req.secure === true || req.protocol === "https");
    if (!originAuth || (originAuth !== reqAuth && (!directAuth || originAuth !== directAuth))) {
      res.status(403).json({ error: "Cross-origin request rejected" });
      return;
    }
  } else if (fetchSite === "cross-site") {
    res.status(403).json({ error: "Cross-site request rejected" });
    return;
  }
  next();
}
export function createPanelWebApp() {
  const app = express();
  app.set("trust proxy", DEFAULT_TRUST_PROXY); app.disable("x-powered-by"); app.use(requestIdMiddleware);
  app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff"); res.setHeader("X-Frame-Options", "DENY"); res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin"); res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()"); res.setHeader("Content-Security-Policy", CSP);
    if (req.secure) res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    next();
  });
  registerDatabaseHealthRoutes(app);
  app.get("/metrics", (req, res) => { if (!ENV.metricsEnabled) { res.status(404).end(); return; } if (!isAuthorizedMetricsRequest(req)) { res.status(403).json({ error: "Forbidden" }); return; } res.setHeader("Content-Type", "text/plain; version=0.0.4; charset=utf-8").setHeader("Cache-Control", "no-store").send(renderPrometheusMetrics()); });
  registerLocaleHintRoute(app);
  app.use((req, res, next) => { if (getActiveDedicatedBackendPort() > 0 && isAgentRoutePath(req.path)) { res.status(404).json({ error: "Not Found" }); return; } next(); });
  app.use(databaseUnavailableApiGuard, parseCookiesMiddleware, createBoundedBodyParser());
  app.use((req, res, next) => { if (!isAgentRoutePath(req.path)) return next(); agentRouter(req, res, next); });
  app.use("/api/trpc", trpcOriginCsrfGuard, createExpressMiddleware({ router: appRouter, createContext }));
  app.use(databaseRequestErrorHandler); serveClient(app, path.resolve(serverDir, "../client/dist")); return app;
}
async function startServer() {
  const t0 = Date.now(), step = async <T>(name: string, work: () => Promise<T> | T) => { const s = Date.now(); try { return await work(); } finally { const d = Date.now() - s; if (d >= 2_000) console.warn(`[Server] startup step slow step=${name} durationMs=${d}`); } };
  void step("panel-clock", () => initializePanelClock()).catch((e) => console.warn("[PanelClock] background initialization failed:", e instanceof Error ? e.message : String(e)));
  const dbStatus = await step("database", () => db.initDatabase()), server = createHttpServer(createPanelWebApp());
  const preferred = ENV.port, isDev = process.env.JUSTFORWARD_DEV_PANEL === "1", listenHost = isDev ? (process.env.JUSTFORWARD_DEV_SERVER_HOST || "127.0.0.1") : undefined, strict = process.env.NODE_ENV === "production" && !isDev;
  const port = strict ? preferred : await step("find-port", () => findAvailablePort(preferred, listenHost));
  if (strict && !(await isPortAvailable(preferred, listenHost))) throw new Error(`Port ${preferred} is already in use`);
  if (port !== preferred) console.warn(`[Server] Port ${preferred} is busy, using port ${port} instead`);
  configureBackendListenerRuntime({ webPort: port, listenHost });
  const syncStoredBackendPort = async () => {
    if (ENV.backendPort > 0 || isDockerRuntime() || getConfiguredBackendPort() > 0) return;
    const stored = Number.parseInt(String((await db.getSetting("backendPort").catch(() => null)) || "0"), 10);
    if (Number.isInteger(stored) && stored >= 1 && stored <= 65535) try { await syncBackendListener(stored); } catch (e) { console.error(`[Server] Failed to bind stored backendPort=${stored}:`, e); }
  };
  if (ENV.backendPort > 0) {
    if (strict) { if (ENV.backendPort === port) throw new Error(`BACKEND_PORT (${ENV.backendPort}) must differ from Web PORT (${port}) in dual-port mode`); await syncBackendListener(ENV.backendPort); }
    else { const devB = await step("find-backend-port", () => findAvailablePort(ENV.backendPort === port ? (port === 65535 ? 54322 : port + 1) : ENV.backendPort, listenHost, port)); if (devB !== ENV.backendPort) console.warn(`[Server] Agent backend port ${ENV.backendPort} is busy, using port ${devB} instead`); await syncBackendListener(devB); }
  } else if (dbStatus.ready) await syncStoredBackendPort();
  try {
    await new Promise<void>((resolve, reject) => {
      const onErr = (e: Error) => { server.off("listening", onListen); reject(e); };
      const onListen = () => {
        server.off("error", onErr);
        const ap = getActiveDedicatedBackendPort(), rtDir = String(process.env.JUSTFORWARD_PANEL_RUNTIME_DIR || (fs.existsSync("/data") ? "/data/.panel-runtime" : "")).trim();
        if (rtDir) try { fs.rmSync(path.join(rtDir, "boot-guard.json"), { force: true }); } catch {}
        console.info(`Server running on http://localhost:${port}/`);
        console.info(`[Server] JustForward panel started on HTTP port ${port}${ap > 0 ? ` agentPort=${ap}` : " agentPort=shared"} startupMs=${Date.now() - t0} database=${dbStatus.ready ? "ready" : "not-ready"}`);
        resolve();
      };
      server.once("error", onErr); server.once("listening", onListen);
      if (listenHost) server.listen(port, listenHost); else server.listen(port);
    });
  } catch (e) { await closeBackendListener().catch(() => {}); throw e; }
  if (dbStatus.ready) startBackgroundServices();
  else console.warn("[Server] Database is not ready; Web diagnostics remain available and background tasks will start after database recovery");
  const dbHealthMonitor = startDatabaseHealthMonitor({ initialized: dbStatus.ready, initialize: db.initDatabase, onReady: () => { startBackgroundServices(); void syncStoredBackendPort(); } });
  let shuttingDown = false;
  const shutdown = (sig: string) => {
    if (shuttingDown) return; shuttingDown = true; console.info(`[Server] Received ${sig}, shutting down gracefully...`);
    dbHealthMonitor.stop(); stopBackgroundServices(); stopPanelLoggerRetention();
    setTimeout(() => { console.warn("[Server] Forced exit after graceful shutdown timeout"); process.exit(0); }, 8_000).unref?.();
    void Promise.all([closeHttpServer(server), closeBackendListener().catch((e) => console.error("[Server] Error closing agent backend listener:", e))])
      .then(() => closeDatabase()).catch((e) => console.error("[Server] Error closing database:", e)).finally(() => process.exit(0));
  };
  process.once("SIGTERM", () => shutdown("SIGTERM")); process.once("SIGINT", () => shutdown("SIGINT"));
}
export async function runPanelServer() { installPanelLogger(); await startServer(); }
if (Boolean(process.argv[1]) && /(?:^|[\\/])index\.(?:[cm]?js|ts)$/.test(process.argv[1])) runPanelServer().catch((e) => { console.error(e); process.exitCode = 1; });
