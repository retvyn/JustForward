import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { createLogger, createServer } from "vite";

const root = process.cwd(), devDir = path.join(root, ".dev");
const sqlitePath = path.join(devDir, "justforward-dev.db"), databaseConfigPath = path.join(devDir, "database.json");
const serverPort = Number.parseInt(process.env.JUSTFORWARD_DEV_SERVER_PORT || "3000", 10);
const clientPort = Number.parseInt(process.env.JUSTFORWARD_DEV_CLIENT_PORT || "5173", 10);
const host = process.env.HOST || "127.0.0.1";
let shuttingDown = false, vite = null, backendPort = null, shutdownPromise = null;

export const devBackendArguments = (entry = "server/index.ts") => ["--watch", "--watch-preserve-output", "--import", "tsx", entry];
export const latestBackendPort = (output) => { const p = Number([...output.matchAll(/JustForward panel started on \S+ port (\d+)/g)].at(-1)?.[1]); return Number.isInteger(p) && p > 0 && p < 65_536 ? p : null; };
export function devBackendProxy(getPort) {
  let rt;
  return {
    target: `http://127.0.0.1:${getPort()}`,
    configure(proxy) { rt = proxy.options; },
    bypass(_req, _res, opts) { const t = `http://127.0.0.1:${getPort()}`; opts.target = t; if (rt) rt.target = t; },
  };
}

const viteLogger = createLogger("info"), defaultViteError = viteLogger.error.bind(viteLogger);
viteLogger.error = (msg, opts) => {
  const txt = `${msg}\n${opts?.error instanceof Error ? opts.error.stack || opts.error.message : ""}`;
  if (!/http proxy error:[\s\S]*ECONNRESET/i.test(txt)) defaultViteError(msg, opts);
};
const canConnect = (port) => new Promise((res) => { const s = net.createConnection({ host: "127.0.0.1", port }), d = (ok) => { s.destroy(); res(ok); }; s.once("connect", () => d(true)); s.once("error", () => d(false)); s.setTimeout(500, () => d(false)); });
const waitForServer = async (port, ms = 20_000) => { for (const end = Date.now() + ms; Date.now() < end;) { if (await canConnect(port)) return true; await new Promise((r) => setTimeout(r, 250)); } return false; };
async function killServerTree(child) {
  if (!child?.pid || child.exitCode !== null || child.signalCode !== null) return;
  if (process.platform !== "win32") child.kill("SIGTERM");
  else await new Promise((r) => { const k = spawn("taskkill", ["/pid", String(child.pid), "/t", "/f"], { stdio: "ignore", windowsHide: true }); k.once("exit", r); k.once("error", r); });
  if (child.exitCode === null && child.signalCode === null) await new Promise((r) => { const t = setTimeout(r, 2_000); child.once("exit", () => { clearTimeout(t); r(); }); });
}

fs.mkdirSync(devDir, { recursive: true });
fs.writeFileSync(databaseConfigPath, JSON.stringify({ type: "sqlite", sqlite: { path: sqlitePath } }, null, 2));
const server = spawn(process.execPath, devBackendArguments(), {
  cwd: root, stdio: ["ignore", "pipe", "pipe"], shell: false, windowsHide: true,
  env: { ...process.env, NODE_ENV: "development", JUSTFORWARD_DEV_PANEL: "1", DATABASE_TYPE: "sqlite", DATABASE_CONFIG_PATH: databaseConfigPath, SQLITE_PATH: sqlitePath, JUSTFORWARD_JWT_SECRET_PATH: path.join(devDir, "jwt.secret"), PORT: String(serverPort) },
});

let startupOutput = "", readyRes, readyRej;
const backendReady = new Promise((res, rej) => { readyRes = res; readyRej = rej; });
server.stdout.on("data", (chunk) => {
  const out = chunk.toString(); process.stdout.write(out); startupOutput = `${startupOutput}${out}`.slice(-8_192);
  const p = latestBackendPort(startupOutput); if (p && p !== backendPort) { backendPort = p; readyRes(p); }
});
server.stderr.on("data", (c) => process.stderr.write(c));
server.on("error", readyRej);
server.on("exit", (code, sig) => {
  if (shuttingDown) return;
  const err = new Error(`[JustForward] dev panel server exited: ${sig || code || 1}`);
  if (!backendPort) readyRej(err); else { console.error(err.message); void shutdown(typeof code === "number" && code !== 0 ? code : 1); }
});

async function shutdown(code = 0) {
  if (shutdownPromise) { await shutdownPromise; process.exitCode = process.exitCode || code; return; }
  shuttingDown = true;
  shutdownPromise = (async () => { if (vite) await vite.close().catch(() => undefined); await killServerTree(server); process.exitCode = code; })();
  await shutdownPromise;
}
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => void shutdown(0).then(() => process.exit(0)));

const readyTimer = setTimeout(() => readyRej(new Error(`[JustForward] dev panel server did not announce a listening port within 20s (preferred port ${serverPort})`)), 20_000);
try {
  backendPort = await backendReady;
  if (!await waitForServer(backendPort, 5_000)) throw new Error(`[JustForward] dev panel server announced port ${backendPort}, but it is not accepting connections`);
  vite = await createServer({
    configFile: "vite.config.ts", mode: "development", customLogger: viteLogger,
    server: { host, port: clientPort, strictPort: false, open: false, proxy: { "/api": devBackendProxy(() => backendPort) } },
    define: { "import.meta.env.VITE_JUSTFORWARD_DEV_PANEL": JSON.stringify("1") },
  });
  await vite.listen();
} catch (err) { console.error(err instanceof Error ? err.message : err); await shutdown(1); process.exit(1); }
finally { clearTimeout(readyTimer); }

const baseUrl = vite.resolvedUrls?.local?.[0] || `http://${host}:${clientPort}/`;
console.log(`\n[JustForward] 本地真实开发后台已启动\n[JustForward] 访问地址：${baseUrl}\n[JustForward] 本地 SQLite：${sqlitePath}\n[JustForward] 开发管理员：dev.admin@justforward.local / justforward-dev\n[JustForward] 该模式使用真实页面、真实路由和真实组件，只是数据为本地开发数据。\n[JustForward] 按 Ctrl+C 停止服务。\n`);
