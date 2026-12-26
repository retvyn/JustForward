import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import express from "express";
import * as db from "../db";
import { closeDatabase, connectDatabase, insertAndGetId, nowDate } from "../dbRuntime";
import { ensureDatabaseSchema } from "../dbSchema";
import { hashPassword } from "../repositories/userRepository";
import { resetTopologyEpoch } from "../agentHeartbeatGate";
import { invalidateTrafficRuleContextCache } from "../trafficIngestPipeline";
import { appRouter } from "../routers";
import { createBackendExpressApp } from "../backendListener";
import { agentRouter } from "../agentRoutes";
import { agentTokenFingerprint, decryptPayload, encryptPayload, resetAgentCryptoCaches, signAgentChallengeAuthProof } from "../agentCrypto";
import { resetAgentAuthChallengesForTests } from "../agentAuthChallenge";
import { resetHeartbeatFastPathStats } from "../agentHeartbeatRoute";
import { clearAuthRateLimitStateForTests } from "../authCaptcha";
import { ENV } from "../env";

export const TEST_ADMIN_USERNAME = "JustForward", TEST_ADMIN_PASSWORD = "AdminPassword!2026";
let cachedPasswordHash: string | null = null, templateDir: string | null = null, templateDbPath: string | null = null, templateAdminId = 1;
export const getTestAdminPasswordHash = () => (cachedPasswordHash ??= hashPassword(TEST_ADMIN_PASSWORD));

async function ensureTemplateSqlite() {
  if (templateDbPath && fs.existsSync(templateDbPath)) return { dbPath: templateDbPath, adminId: templateAdminId };
  templateDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-sqlite-tpl-"));
  const p = path.join(templateDir, "template.sqlite"), now = nowDate();
  await closeDatabase(); await connectDatabase({ type: "sqlite", sqlite: { path: p } }); await ensureDatabaseSchema();
  templateAdminId = await insertAndGetId("users", { username: TEST_ADMIN_USERNAME, password: getTestAdminPasswordHash(), name: "Administrator", role: "admin", accountEnabled: true, canAddRules: true, manualCanAddRules: true, mustChangePassword: false, trafficLimit: 0, trafficUsed: 0, createdAt: now, updatedAt: now, lastSignedIn: now });
  await closeDatabase(); templateDbPath = p;
  process.once("exit", () => { if (templateDir) try { fs.rmSync(templateDir, { recursive: true, force: true }); } catch {} });
  return { dbPath: p, adminId: templateAdminId };
}
export async function openClonedTestDb(prefix = "jf-test-", opts: { seedAdmin?: boolean } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix)), dbPath = path.join(dir, "test.sqlite"); let adminId = 0;
  if (opts.seedAdmin !== false) { const tpl = await ensureTemplateSqlite(); fs.copyFileSync(tpl.dbPath, dbPath); adminId = tpl.adminId; await closeDatabase(); resetTopologyEpoch(); invalidateTrafficRuleContextCache(); await connectDatabase({ type: "sqlite", sqlite: { path: dbPath } }); }
  else { await closeDatabase(); resetTopologyEpoch(); invalidateTrafficRuleContextCache(); await connectDatabase({ type: "sqlite", sqlite: { path: dbPath } }); await ensureDatabaseSchema(); }
  return { dir, dbPath, adminId, cleanup: async () => { await closeDatabase(); fs.rmSync(dir, { recursive: true, force: true }); } };
}

export const seedUser = (extra: Record<string, unknown>) => { const now = nowDate(); return insertAndGetId("users", { password: getTestAdminPasswordHash(), role: "user", accountEnabled: true, canAddRules: true, createdAt: now, updatedAt: now, lastSignedIn: now, ...extra }); };
export const seedHost = (userId: number, extra: Record<string, unknown>) => { const now = nowDate(); return insertAndGetId("hosts", { userId, isOnline: true, lastHeartbeat: now, createdAt: now, updatedAt: now, ...extra }); };
export const seedTunnel = (userId: number, entryHostId: number, exitHostId: number, extra: Record<string, unknown>) => { const now = nowDate(); return insertAndGetId("tunnels", { userId, entryHostId, exitHostId, mode: "tls", isEnabled: true, isRunning: true, createdAt: now, updatedAt: now, ...extra }); };
export const seedRule = (userId: number, hostId: number, extra: Record<string, unknown>) => { const now = nowDate(); return insertAndGetId("forward_rules", { userId, hostId, forwardType: "gost", protocol: "tcp", targetIp: "1.1.1.1", targetPort: 443, isEnabled: true, createdAt: now, updatedAt: now, ...extra }); };

export function mkCtx(user: any = null, extra: Record<string, unknown> = {}) {
  const cookiesOut: Record<string, string> = {};
  return { cookiesOut, ctx: { req: { headers: { host: "panel.example.com" }, cookies: {}, socket: { remoteAddress: "127.0.0.1" }, protocol: "http", get: (h: string) => (h.toLowerCase() === "host" ? "panel.example.com" : "") } as any, res: { cookie(name: string, val: string) { cookiesOut[name] = val; }, clearCookie() {}, setHeader() {} } as any, user, authSession: null, authFailureReason: null, ...extra } };
}
export const listenTemp = (app: http.RequestListener) => new Promise<{ server: http.Server; port: number }>((resolve, reject) => { const server = http.createServer(app); server.once("error", reject); server.listen(0, "127.0.0.1", () => { const a = server.address(); resolve({ server, port: typeof a === "object" && a ? a.port : 0 }); }); });
export const closeServer = (server: http.Server | null | undefined) => (server ? new Promise<void>((r) => server.close(() => r())) : Promise.resolve());
export async function withAgentRouter<T>(fn: (port: number) => Promise<T>): Promise<T> { const app = express(); app.use(express.json({ limit: "2mb" })); app.use(agentRouter); const srv = await listenTemp(app); try { return await fn(srv.port); } finally { await closeServer(srv.server); } }
export const httpRequest = (port: number, reqPath: string, opts: { method?: string; headers?: Record<string, string>; body?: string } = {}) => new Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }>((resolve, reject) => {
  const req = http.request({ hostname: "127.0.0.1", port, path: reqPath, method: opts.method || "GET", headers: opts.headers }, (res) => { const chunks: Buffer[] = []; res.on("data", (c) => chunks.push(Buffer.from(c))); res.on("end", () => resolve({ status: res.statusCode || 0, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") })); });
  req.on("error", reject); if (opts.body !== undefined) req.write(opts.body); req.end();
});
export const postEnc = (port: number, p: string, token: string, body: Record<string, unknown>) => httpRequest(port, p, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(encryptPayload(body, token)) });
export async function agentSignedPost(port: number, apiPath: string, token: string, payload: Record<string, unknown>) {
  const chRes = await httpRequest(port, "/api/agent/auth-challenge?count=1"); assert.equal(chRes.status, 200);
  const challenge = JSON.parse(chRes.body).challenges[0] as string, body = JSON.stringify(encryptPayload(payload, token)), nonce = Math.random().toString(16).slice(2).padEnd(16, "0").slice(0, 16);
  const sig = signAgentChallengeAuthProof({ token, method: "POST", path: apiPath, bodyText: body, challenge, nonce });
  const res = await httpRequest(port, apiPath, { method: "POST", headers: { "Content-Type": "application/json", "Content-Length": String(Buffer.byteLength(body)), Authorization: `Bearer v2.${agentTokenFingerprint(token)}.${challenge}.${nonce}.${sig}` }, body });
  return { status: res.status, data: res.status === 200 ? decryptPayload(JSON.parse(res.body), token) : JSON.parse(res.body) };
}

export type SendAgentFn = (token: string, p: string, body: Record<string, unknown>) => Promise<any>;
export const registerAgent = (send: SendAgentFn, host: { agentToken: string }, installationId: string, extra: Record<string, unknown> = {}) => send(host.agentToken, "/api/agent/register", { token: host.agentToken, installationId, osInfo: "Linux 6.6", cpuInfo: "x86_64", memoryTotal: 4096, agentVersion: "0.0.10", ...extra });
export const steadyHbFrom = (warm: any, base: Record<string, unknown>) => ({ ...base, agentLastReceivedRevision: warm.desiredState.configRevision, agentLastAppliedRevision: warm.desiredState.configRevision, agentLastReceivedHash: warm.desiredState.configHash, agentLastAppliedHash: warm.desiredState.configHash, stateSignatures: warm.stateSignatures });
export async function withAdminEnv<T>(prefix: string, opts: { withAgentServer?: boolean } = {}, fn: (ctx: { dir: string; admin: any; adminCaller: ReturnType<typeof appRouter.createCaller>; agentPort: number; sendAgent: SendAgentFn }) => Promise<T>): Promise<T> {
  const prevSqlite = ENV.sqlitePath, prevDbType = ENV.databaseType, prevDbCfg = ENV.databaseConfigPath, fx = await openClonedTestDb(prefix);
  ENV.sqlitePath = fx.dbPath; ENV.databaseType = "sqlite"; ENV.databaseConfigPath = path.join(fx.dir, "db.json");
  resetAgentCryptoCaches(); resetAgentAuthChallengesForTests(); clearAuthRateLimitStateForTests(); resetHeartbeatFastPathStats();
  let agentSrv: { server: http.Server; port: number } | null = null;
  try {
    if (opts.withAgentServer) agentSrv = await listenTemp(createBackendExpressApp());
    const admin = await db.getUserById(fx.adminId); assert.ok(admin);
    const adminCaller = appRouter.createCaller(mkCtx(admin).ctx), agentPort = agentSrv?.port ?? 0;
    const sendAgent: SendAgentFn = async (token, p, body) => { const r = await agentSignedPost(agentPort, p, token, body); assert.equal(r.status, 200, `${p} failed: ${JSON.stringify(r.data)}`); return r.data; };
    return await fn({ dir: fx.dir, admin, adminCaller, agentPort, sendAgent });
  } finally { await closeServer(agentSrv?.server); await fx.cleanup(); ENV.sqlitePath = prevSqlite; ENV.databaseType = prevDbType; ENV.databaseConfigPath = prevDbCfg; }
}

export function buildTarGz(entries: Array<{ name: string; content?: string; typeflag?: string; linkname?: string }>): Buffer {
  const blocks: Buffer[] = [];
  for (const e of entries) {
    const hdr = Buffer.alloc(512, 0), data = Buffer.from(e.content ?? "", "utf8");
    hdr.write(e.name, 0, Math.min(100, Buffer.byteLength(e.name)), "utf8"); hdr.write("0000644\0", 100, 8, "ascii"); hdr.write("0000000\0", 108, 8, "ascii"); hdr.write("0000000\0", 116, 8, "ascii");
    hdr.write(`${data.length.toString(8).padStart(11, "0")}\0`, 124, 12, "ascii"); hdr.write("00000000000\0", 136, 12, "ascii"); hdr.fill(0x20, 148, 156); hdr.write(e.typeflag ?? "0", 156, 1, "ascii");
    if (e.linkname) hdr.write(e.linkname, 157, Math.min(100, Buffer.byteLength(e.linkname)), "utf8");
    hdr.write("ustar\0", 257, 6, "ascii"); hdr.write("00", 263, 2, "ascii");
    let sum = 0; for (let i = 0; i < 512; i++) sum += hdr[i]; hdr.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
    blocks.push(hdr); if (data.length) { blocks.push(data); const rem = data.length % 512; if (rem) blocks.push(Buffer.alloc(512 - rem, 0)); }
  }
  blocks.push(Buffer.alloc(1024, 0)); return zlib.gzipSync(Buffer.concat(blocks));
}
export function parseGostCfg(hbData: any, index = 0) { const syncAct = (hbData.desiredState?.actions || []).find((a: any) => a.forwardType === "gost-runtime-sync"); assert.ok(syncAct, "expected gost-runtime-sync action"); return JSON.parse(Buffer.from(syncAct.managedConfigs[index].contentBase64, "base64").toString("utf8")); }
export async function withTempDir<T>(prefix: string, fn: (dir: string) => Promise<T> | T): Promise<T> { const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix)); try { return await fn(dir); } finally { fs.rmSync(dir, { recursive: true, force: true }); } }
export function mkMockSseRes(bp = false) {
  const ls = new Map<string, Set<Function>>();
  return { destroyed: false, writableEnded: false, writableFinished: false, ended: false, once(e: string, f: Function) { (ls.get(e) || (ls.set(e, new Set()), ls.get(e)!)).add(f); }, off(e: string, f: Function) { ls.get(e)?.delete(f); }, removeListener(e: string, f: Function) { ls.get(e)?.delete(f); }, write() { return !bp; }, destroy() { this.destroyed = true; }, end() { this.ended = true; this.writableEnded = true; } } as any;
}
