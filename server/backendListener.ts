import express, { type Request } from "express";
import { createServer as createHttpServer, type Server as HttpServer } from "http";
import { ENV } from "./env";
import { isDockerRuntime, portManagementMode } from "./runtimeEnv";
import { DEFAULT_TRUST_PROXY } from "./trustProxy";
import { databaseRequestErrorHandler, databaseUnavailableApiGuard, registerDatabaseHealthRoutes } from "./databaseHealthRoutes";
import { createBoundedBodyParser } from "./requestBodyParser";
import { requestIdMiddleware } from "./requestContext";
import { agentRouter } from "./agentRoutes";

export const DEFAULT_WEB_PORT = 54321, DEFAULT_BACKEND_PORT = 54322;
export const DOCKER_CONTAINER_WEB_PORT = DEFAULT_WEB_PORT, DOCKER_CONTAINER_BACKEND_PORT = DEFAULT_BACKEND_PORT;
export { isDockerRuntime } from "./runtimeEnv";

const AGENT_PREFIXES = ["/api/agent", "/api/sync", "/api/stream"] as const;
export const isAgentRoutePath = (p: string) => AGENT_PREFIXES.some((pre) => p === pre || p.startsWith(`${pre}/`));
const normPort = (v: unknown) => { const n = Math.floor(Number(v)); return Number.isFinite(n) && n >= 1 && n <= 65535 ? n : 0; };
export const canManageListenPorts = () => !(portManagementMode() === "docker" || isDockerRuntime()) && process.platform !== "win32";

let activeWebPort = normPort(ENV.port) || 54321, activeListenHost: string | undefined, configuredBackendPort = normPort(ENV.backendPort);
let activeBackendServer: HttpServer | null = null, activeBackendPort = 0, listenerChain: Promise<unknown> = Promise.resolve();
const hasHdr = (v: unknown) => String((Array.isArray(v) ? v[0] : v) || "").trim().length > 0;

export function extractDirectRequestPort(req?: Pick<Request, "headers">): number {
  const h = req?.headers;
  if (!h || hasHdr(h["x-forwarded-host"]) || hasHdr(h["x-forwarded-proto"]) || hasHdr(h["x-forwarded-port"])) return 0;
  const host = String((Array.isArray(h.host) ? h.host[0] : h.host) || "").split(",")[0].trim();
  const m = host.match(/^\[[^\]]+\]:(\d{1,5})$/) || host.match(/^[^:]+:(\d{1,5})$/);
  return m ? normPort(m[1]) : 0;
}

export function getPublicWebPort(req?: Pick<Request, "headers">) {
  if (isDockerRuntime()) {
    if (ENV.publicPort > 0) return ENV.publicPort;
    const dp = extractDirectRequestPort(req);
    if (dp > 0) return dp;
    if (ENV.port === 54321 || ENV.port === 3000) return 54321;
  }
  return activeWebPort || ENV.port || 54321;
}

export const getConfiguredBackendPort = () => configuredBackendPort;
export const getActiveDedicatedBackendPort = () => activeBackendPort;
export const getPublicBackendPort = () => (isDockerRuntime() ? (ENV.publicBackendPort > 0 ? ENV.publicBackendPort : ENV.backendPort > 0 ? ENV.backendPort : 0) : configuredBackendPort);

export function getWebPortManagement(opts?: { publicView?: boolean; req?: Pick<Request, "headers"> }) {
  const docker = isDockerRuntime(), publicPort = getPublicWebPort(opts?.req);
  return { enabled: opts?.publicView ? false : canManageListenPorts(), docker, publicPort, containerPort: docker ? ENV.port : publicPort };
}

export function getBackendPortManagement(opts?: { publicView?: boolean; req?: Pick<Request, "headers"> }) {
  const docker = isDockerRuntime(), publicPort = getPublicBackendPort();
  return { enabled: opts?.publicView ? false : canManageListenPorts(), docker, publicPort, containerPort: docker ? normPort(ENV.backendPort) : publicPort, sharedWithWebPort: publicPort === 0 || publicPort === getPublicWebPort(opts?.req) };
}

export function createBackendExpressApp(): express.Express {
  const app = express();
  app.set("trust proxy", DEFAULT_TRUST_PROXY); app.disable("x-powered-by");
  app.use(requestIdMiddleware);
  app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff"); res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "no-referrer"); res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    if (req.secure) res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    next();
  });
  registerDatabaseHealthRoutes(app);
  app.use((req, res, next) => { if (!isAgentRoutePath(req.path)) { res.status(404).json({ error: "Not Found" }); return; } next(); });
  app.use(databaseUnavailableApiGuard);
  app.use(createBoundedBodyParser());
  app.use(agentRouter);
  app.use(databaseRequestErrorHandler);
  app.use((_req, res) => { res.status(404).json({ error: "Not Found" }); });
  return app;
}

const closeHttp = (s: HttpServer | null) => (!s ? Promise.resolve() : new Promise<void>((r) => { s.close(() => r()); s.closeIdleConnections?.(); }));
const listenOn = (s: HttpServer, port: number, host?: string) => new Promise<void>((resolve, reject) => {
  const onErr = (e: NodeJS.ErrnoException) => { s.off("listening", onOk); reject(e?.code === "EADDRINUSE" ? new Error(`端口 ${port} 已被占用，请更换端口`) : e); };
  const onOk = () => { s.off("error", onErr); resolve(); };
  s.once("error", onErr); s.once("listening", onOk);
  if (host) s.listen(port, host); else s.listen(port);
});
const runSerialized = <T>(work: () => Promise<T>): Promise<T> => { const n = listenerChain.then(work, work); listenerChain = n.then(() => undefined, () => undefined); return n; };

export function configureBackendListenerRuntime(opts: { webPort: number; listenHost?: string }) {
  const vp = normPort(opts.webPort);
  if (vp > 0) activeWebPort = vp;
  activeListenHost = opts.listenHost;
}

export function syncBackendListener(nextPort: number | null) {
  return runSerialized(async () => {
    const norm = nextPort === null ? 0 : normPort(nextPort);
    if (nextPort !== null && norm === 0) throw new Error("端口范围应为 1-65535");
    if (norm === 0 || norm === activeWebPort) {
      const prev = activeBackendServer, prevPort = activeBackendPort;
      activeBackendServer = null; activeBackendPort = 0; configuredBackendPort = norm;
      if (prev) { await closeHttp(prev); console.info(`[Server] Closed dedicated agent backend listener on port ${prevPort}; sharing Web port ${activeWebPort}`); }
      return { configuredPort: configuredBackendPort, activePort: activeBackendPort, sharedWithWebPort: true };
    }
    if (activeBackendServer && activeBackendPort === norm) { configuredBackendPort = norm; return { configuredPort: configuredBackendPort, activePort: activeBackendPort, sharedWithWebPort: false }; }
    const nextServer = createHttpServer(createBackendExpressApp());
    await listenOn(nextServer, norm, activeListenHost);
    const prev = activeBackendServer;
    activeBackendServer = nextServer; activeBackendPort = norm; configuredBackendPort = norm;
    console.info(`[Server] JustForward agent backend listening on HTTP port ${norm}`);
    if (prev) await closeHttp(prev);
    return { configuredPort: configuredBackendPort, activePort: activeBackendPort, sharedWithWebPort: false };
  });
}

export const closeBackendListener = () => runSerialized(async () => { const p = activeBackendServer; activeBackendServer = null; activeBackendPort = 0; await closeHttp(p); });
