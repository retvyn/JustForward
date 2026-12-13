import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import http from "node:http";
import express from "express";
import jwt from "jsonwebtoken";
import { createPanelWebApp } from "../index";
import { closeBackendListener, configureBackendListenerRuntime, syncBackendListener } from "../backendListener";
import { agentTokenFingerprint, decryptPayload, encryptPayload, rememberEncryptedEnvelope, resetAgentCryptoCaches, signAgentAuthProof, signAgentChallengeAuthProof, verifyAgentAuthProofDetails } from "../agentCrypto";
import { consumeAgentAuthChallenge, issueAgentAuthChallenge, resetAgentAuthChallengesForTests } from "../agentAuthChallenge";
import { assertSafeOutboundHost, assertSafeOutboundUrl, isRestrictedIp } from "../ssrf";
import { DatabaseNetworkTimeoutError, guardDatabasePool } from "../databaseNetworkGuard";
import { createBoundedBodyParser } from "../requestBodyParser";
import { buildPortForwardSpec, sanitizeStructuredAgentAction } from "../agentActionCommands";
import { extractOciAppLayerTarGz } from "../dockerSelfUpgrade";
import { serveClient } from "../clientStatic";
import { setBoundedMapValue } from "../boundedCache";
import { AgentStatusOrderGuard } from "../agentStatusOrdering";
import { AgentTcpingReportGate } from "../agentTcpingReportGate";
import { authRateLimitState, authRateLimitStoreSizesForTests, clearAuthRateLimitStateForTests, recordAuthFailure } from "../authRateLimit";
import { withKeyedTaskLock, withTrafficBillingUserLock } from "../keyedTaskLock";
import { closeDatabase, connectDatabase, insertAndGetId, nowDate } from "../dbRuntime";
import { ensureDatabaseSchema } from "../dbSchema";
import { hashPassword } from "../password";
import { appRouter } from "../routers";
import { createContext } from "../_core/context";
import { createLoginAuthSession } from "../loginSessionService";
import { ENV } from "../env";
import * as db from "../db";
import { COOKIE_NAME, SESSION_REPLACED_ERR_MSG } from "../../shared/const";

function listenTemp(app: express.Express): Promise<{ server: http.Server; port: number }> {
  return new Promise((resolve, reject) => {
    const server = http.createServer(app);
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, port: typeof addr === "object" && addr ? addr.port : 0 });
    });
  });
}

function httpRequest(port: number, reqPath: string, opts: { method?: string; headers?: Record<string, string>; body?: string } = {}) {
  return new Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }>((resolve, reject) => {
    const req = http.request({ hostname: "127.0.0.1", port, path: reqPath, method: opts.method || "GET", headers: opts.headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c) => chunks.push(Buffer.from(c)));
      res.on("end", () => resolve({ status: res.statusCode || 0, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    if (opts.body !== undefined) req.write(opts.body);
    req.end();
  });
}

function buildTarGz(entries: Array<{ name: string; content?: string; typeflag?: string; linkname?: string }>): Buffer {
  const blocks: Buffer[] = [];
  for (const e of entries) {
    const hdr = Buffer.alloc(512, 0);
    const data = Buffer.from(e.content ?? "", "utf8");
    hdr.write(e.name, 0, Math.min(100, Buffer.byteLength(e.name)), "utf8");
    hdr.write("0000644\0", 100, 8, "ascii");
    hdr.write("0000000\0", 108, 8, "ascii");
    hdr.write("0000000\0", 116, 8, "ascii");
    hdr.write(`${data.length.toString(8).padStart(11, "0")}\0`, 124, 12, "ascii");
    hdr.write("00000000000\0", 136, 12, "ascii");
    hdr.fill(0x20, 148, 156);
    hdr.write(e.typeflag ?? "0", 156, 1, "ascii");
    if (e.linkname) hdr.write(e.linkname, 157, Math.min(100, Buffer.byteLength(e.linkname)), "utf8");
    hdr.write("ustar\0", 257, 6, "ascii");
    hdr.write("00", 263, 2, "ascii");
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += hdr[i];
    hdr.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
    blocks.push(hdr);
    if (data.length > 0) {
      blocks.push(data);
      const rem = data.length % 512;
      if (rem !== 0) blocks.push(Buffer.alloc(512 - rem, 0));
    }
  }
  blocks.push(Buffer.alloc(1024, 0));
  return zlib.gzipSync(Buffer.concat(blocks));
}

test("safety [BUG-010]: strict dual-port isolation between Web (54321) and Agent backend (54322) listeners + security headers", async () => {
  const web = await listenTemp(createPanelWebApp());
  const probe = await listenTemp(express());
  const backendPort = probe.port;
  await new Promise<void>((r) => probe.server.close(() => r()));
  try {
    configureBackendListenerRuntime({ webPort: web.port, listenHost: "127.0.0.1" });
    const synced = await syncBackendListener(backendPort);
    assert.equal(synced.activePort, backendPort);
    assert.equal(synced.sharedWithWebPort, false);

    // Web listener MUST reject all agent routes with 404 when dedicated backend port is active.
    for (const p of ["/api/agent/heartbeat", "/api/agent/register", "/api/agent/auth-challenge", "/api/sync", "/api/stream"]) {
      const r = await httpRequest(web.port, p, { method: p.includes("stream") || p.includes("challenge") ? "GET" : "POST" });
      assert.equal(r.status, 404, `Web listener leaked agent route ${p}: status=${r.status}`);
      assert.equal(r.headers["x-content-type-options"], "nosniff");
      assert.equal(r.headers["x-frame-options"], "DENY");
      assert.equal(r.headers["x-powered-by"], undefined);
    }

    // Dedicated agent backend listener MUST reject all Web/tRPC/UI routes with 404.
    for (const p of ["/", "/login", "/api/trpc/auth.me", "/api/trpc/system.status", "/assets/index-abc.js"]) {
      const r = await httpRequest(backendPort, p);
      assert.equal(r.status, 404, `Agent listener leaked web/tRPC route ${p}: status=${r.status}`);
      assert.equal(r.headers["x-content-type-options"], "nosniff");
      assert.equal(r.headers["x-frame-options"], "DENY");
    }

    // Agent backend listener DOES serve /api/agent/auth-challenge.
    const ch = await httpRequest(backendPort, "/api/agent/auth-challenge");
    assert.equal(ch.status, 200);
    assert.equal(JSON.parse(ch.body).v, 2);
  } finally {
    await closeBackendListener();
    await new Promise<void>((r) => web.server.close(() => r()));
  }
});

test("safety [BUG-013]: AES-256-CTR/HMAC tamper, replay, clock-skew & Z3 V2 challenge future-tolerance replay rejection", () => {
  resetAgentCryptoCaches();
  resetAgentAuthChallengesForTests();
  const token = "jf_safety_secret_token_0123456789abcdef";
  const nowMs = 1_750_000_000_000;

  // 1. Valid envelope roundtrip & single-bit tamper rejection (ct, iv, mac, wrong token).
  const env = encryptPayload({ hello: "world", seq: 1 }, token, { timestampMs: nowMs });
  assert.deepEqual(decryptPayload(env, token, { nowMs }), { hello: "world", seq: 1 });

  const flipHexByte = (h: string) => `${(parseInt(h.slice(0, 2), 16) ^ 0x01).toString(16).padStart(2, "0")}${h.slice(2)}`;
  assert.throws(() => decryptPayload({ ...env, ct: flipHexByte(env.ct) }, token, { nowMs }), /MAC verification failed/i);
  assert.throws(() => decryptPayload({ ...env, iv: flipHexByte(env.iv) }, token, { nowMs }), /MAC verification failed/i);
  assert.throws(() => decryptPayload({ ...env, mac: flipHexByte(env.mac) }, token, { nowMs }), /MAC verification failed/i);
  assert.throws(() => decryptPayload(env, `${token}-wrong`, { nowMs }), /MAC verification failed/i);

  // 2. Clock skew outside +-600s rejected; envelope replay rejected.
  assert.throws(() => decryptPayload(env, token, { nowMs: nowMs + 700_000 }), /timestamp out of window/i);
  assert.throws(() => decryptPayload(env, token, { nowMs: nowMs - 700_000 }), /timestamp out of window/i);
  rememberEncryptedEnvelope(env, nowMs);
  assert.throws(() => decryptPayload(env, token, { nowMs }), /replay detected/i);

  // 3. V1 proof replay & tamper rejection.
  const fp = agentTokenFingerprint(token);
  const v1Sig = signAgentAuthProof({ token, method: "POST", path: "/api/agent/heartbeat", bodyText: "{}", ts: nowMs, nonce: "0123456789abcdef" });
  const v1 = `v1.${fp}.${nowMs}.0123456789abcdef.${v1Sig}`;
  const ok1 = verifyAgentAuthProofDetails({ raw: v1, candidateTokens: [token], method: "POST", path: "/api/agent/heartbeat", bodyText: "{}", nowMs });
  assert.equal(ok1?.token, token);
  assert.throws(() => verifyAgentAuthProofDetails({ raw: v1, candidateTokens: [token], method: "POST", path: "/api/agent/heartbeat", bodyText: "{}", nowMs }), /replay detected/i);
  assert.equal(verifyAgentAuthProofDetails({ raw: v1, candidateTokens: [token], method: "POST", path: "/api/agent/heartbeat", bodyText: '{"tamper":1}', nowMs }), null);

  // 4. Z3 Counterexample #1 regression: V2 challenge consumed at (issuedAt - 999ms) must NOT be replayable at (issuedAt + 600_000ms).
  const issuedAt = 10_000_000;
  const challenge = issueAgentAuthChallenge(issuedAt);
  assert.equal(consumeAgentAuthChallenge(challenge, issuedAt - 999), true, "First consume within 1000ms future tolerance must succeed");
  assert.equal(consumeAgentAuthChallenge(challenge, issuedAt + 600_000), false, "Replay at issuedAt + VALIDITY_MS must still be rejected");

  // Full V2 signed proof single-use verification.
  const ch2 = issueAgentAuthChallenge();
  const v2Sig = signAgentChallengeAuthProof({ token, method: "POST", path: "/api/sync", bodyText: '{"a":1}', challenge: ch2, nonce: "fedcba9876543210" });
  const v2 = `v2.${fp}.${ch2}.fedcba9876543210.${v2Sig}`;
  assert.equal(verifyAgentAuthProofDetails({ raw: v2, candidateTokens: [token], method: "POST", path: "/api/sync", bodyText: '{"a":1}' })?.version, "v2");
  assert.equal(verifyAgentAuthProofDetails({ raw: v2, candidateTokens: [token], method: "POST", path: "/api/sync", bodyText: '{"a":1}' }), null, "V2 replay must fail");
});

test("safety [BUG-019]: RBAC, cross-tenant rule isolation, and account-disable immediate session revocation", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-safety-rbac-"));
  const dbPath = path.join(tmpDir, "rbac.sqlite");
  try {
    await closeDatabase();
    await connectDatabase({ type: "sqlite", sqlite: { path: dbPath } });
    await ensureDatabaseSchema();

    const now = nowDate();
    const adminId = await insertAndGetId("users", { username: "sec-admin", password: hashPassword("AdminPass123!"), role: "admin", accountEnabled: true, canAddRules: true, createdAt: now, updatedAt: now, lastSignedIn: now });
    const userAId = await insertAndGetId("users", { username: "tenant-a", password: hashPassword("UserAPass123!"), role: "user", accountEnabled: true, canAddRules: true, maxRules: 10, maxPorts: 10, createdAt: now, updatedAt: now, lastSignedIn: now });
    const userBId = await insertAndGetId("users", { username: "tenant-b", password: hashPassword("UserBPass123!"), role: "user", accountEnabled: true, canAddRules: true, maxRules: 10, maxPorts: 10, createdAt: now, updatedAt: now, lastSignedIn: now });
    const hostId = await insertAndGetId("hosts", { name: "edge-1", ip: "198.51.100.5", agentToken: "tok-rbac-1", userId: adminId, isOnline: true, portRangeStart: 10000, portRangeEnd: 20000, createdAt: now, updatedAt: now });
    await insertAndGetId("user_host_permissions", { userId: userAId, hostId, createdAt: now });
    await insertAndGetId("user_host_permissions", { userId: userBId, hostId, createdAt: now });
    const ruleBId = await insertAndGetId("forward_rules", { name: "b-secret-rule", hostId, userId: userBId, forwardType: "gost", protocol: "tcp", sourcePort: 12001, targetIp: "203.0.113.10", targetPort: 443, isEnabled: true, createdAt: now, updatedAt: now });

    const [admin, userA, userB] = await Promise.all([db.getUserById(adminId), db.getUserById(userAId), db.getUserById(userBId)]);
    const mkCtx = (user: any) => ({ req: { headers: {}, cookies: {}, socket: { remoteAddress: "127.0.0.1" } } as any, res: { clearCookie() {}, cookie() {}, setHeader() {} } as any, user, authSession: null, authFailureReason: null });

    const anonCaller = appRouter.createCaller(mkCtx(null));
    const userACaller = appRouter.createCaller(mkCtx(userA));
    const adminCaller = appRouter.createCaller(mkCtx(admin));

    // Unauthenticated rejected from protected & admin endpoints.
    await assert.rejects(() => anonCaller.rules.list(), (e: any) => e?.code === "UNAUTHORIZED");
    await assert.rejects(() => anonCaller.users.list(), (e: any) => e?.code === "UNAUTHORIZED");

    // Non-admin rejected from admin-only procedures across routers.
    await assert.rejects(() => userACaller.users.list(), (e: any) => e?.code === "FORBIDDEN");
    await assert.rejects(() => userACaller.hosts.create({ name: "rogue", ip: "198.51.100.99" }), (e: any) => e?.code === "FORBIDDEN");

    // Cross-tenant isolation: User A cannot view, modify, or delete User B's rule.
    const userARules = await userACaller.rules.list();
    assert.equal(userARules.some((r: any) => Number(r.id) === ruleBId), false);
    await assert.rejects(() => userACaller.rules.delete({ id: ruleBId }), (e: any) => e?.code === "FORBIDDEN" || e?.code === "NOT_FOUND");
    await assert.rejects(() => userACaller.rules.update({ id: ruleBId, name: "pwned" }), (e: any) => e?.code === "FORBIDDEN" || e?.code === "NOT_FOUND");

    // Account-disable immediate session revocation via real JWT + createContext.
    const sid = "sess-user-a-001";
    await createLoginAuthSession({ userId: userAId, sid, kind: "browser", expiresAt: new Date(Date.now() + 3600_000) });
    const jwtTok = jwt.sign({ userId: userAId, sid, kind: "browser" }, ENV.cookieSecret, { expiresIn: "1h" });
    const mkAuthReq = () => ({ headers: { authorization: `Bearer ${jwtTok}`, host: "panel.example.com" }, cookies: {}, socket: { remoteAddress: "127.0.0.1" }, protocol: "http", get: (h: string) => (h.toLowerCase() === "host" ? "panel.example.com" : "") }) as any;
    const mkRes = () => ({ clearCookie() {}, cookie() {}, setHeader() {} }) as any;

    const ctxBefore = await createContext({ req: mkAuthReq(), res: mkRes(), info: {} as any });
    assert.equal(ctxBefore.user?.id, userAId);

    // Admin disables User A -> session is immediately rejected by createContext!
    await adminCaller.users.setAccountEnabled({ userId: userAId, enabled: false });
    const ctxAfter = await createContext({ req: mkAuthReq(), res: mkRes(), info: {} as any });
    assert.equal(ctxAfter.user, null);
    assert.equal(ctxAfter.authFailureReason, "account_disabled");
    void userB;
  } finally {
    await closeDatabase();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("safety [BUG-021]: SSRF address/URL guard, DB pool timeout/queue guard & bounded body-parser DoS caps", async () => {
  // 1. SSRF: IPv4/IPv6 loopback, RFC1918, metadata, NAT64, 6to4, embedded credentials, non-HTTP schemes.
  for (const blocked of ["127.0.0.1", "0.0.0.0", "169.254.169.254", "10.0.0.1", "172.16.0.5", "192.168.1.1", "100.64.0.1", "224.0.0.1", "::1", "::", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::127.0.0.1", "2002:7f00:0001::1", "fe80::1", "fc00::1"]) {
    assert.equal(isRestrictedIp(blocked, false), true, `Expected restricted IP: ${blocked}`);
  }
  assert.equal(isRestrictedIp("1.1.1.1", false), false);
  assert.equal(isRestrictedIp("2606:4700:4700::1111", false), false);
  assert.equal(isRestrictedIp("10.0.0.1", true), false);
  assert.equal(isRestrictedIp("127.0.0.1", true), true, "Loopback remains restricted even when allowPrivate=true");

  for (const badHost of ["localhost", "foo.localhost", "db.internal", "printer.local", "169.254.169.254"]) {
    await assert.rejects(() => assertSafeOutboundHost(badHost, { purpose: "test" }));
  }
  for (const badUrl of ["file:///etc/passwd", "gopher://1.1.1.1:70/", "http://admin:pass@1.1.1.1/", "http://127.0.0.1:54321/"]) {
    await assert.rejects(() => assertSafeOutboundUrl(badUrl, { purpose: "test" }));
  }

  // 2. Database network guard enforces query timeout & queue limit.
  const fakePool = {
    connect: async () => ({
      query: () => new Promise(() => {}), // hangs forever
      release: () => {},
      connection: { stream: { destroy() {} } },
    }),
    end: async () => {},
  };
  const guarded = guardDatabasePool(fakePool, "postgresql", () => ({ maxOpen: 1, queueLimit: 0, connectTimeoutMillis: 100 }), { queryTimeoutMs: 40, closeTimeoutMs: 50 });
  await assert.rejects(() => (guarded as any).query("SELECT 1"), (err: any) => err instanceof DatabaseNetworkTimeoutError);
  await (guarded as any).end();

  // 3. Bounded body-size DoS caps & agent bypass.
  const app = express();
  app.use(createBoundedBodyParser({ jsonLimitBytes: 256, maxConcurrent: 4, maxPerIp: 2 }));
  app.post("/api/trpc/test", (_req, res) => res.json({ ok: true }));
  app.post("/api/agent/heartbeat", (_req, res) => res.json({ ok: true }));
  const srv = await listenTemp(app);
  try {
    const bigBody = JSON.stringify({ data: "x".repeat(512) });
    const r413 = await httpRequest(srv.port, "/api/trpc/test", { method: "POST", headers: { "Content-Type": "application/json", "Content-Length": String(Buffer.byteLength(bigBody)) }, body: bigBody });
    assert.equal(r413.status, 413);
    assert.equal(r413.headers.connection, "close");

    const okBody = JSON.stringify({ ok: 1 });
    const r200 = await httpRequest(srv.port, "/api/trpc/test", { method: "POST", headers: { "Content-Type": "application/json", "Content-Length": String(Buffer.byteLength(okBody)) }, body: okBody });
    assert.equal(r200.status, 200);
  } finally {
    await new Promise<void>((r) => srv.server.close(() => r()));
  }
});

test("safety [BUG-024]: path traversal, symlink tar escape, shell command injection & client static traversal rejected", async () => {
  // 1. Agent action shell sanitization & command-injection rejection.
  const sanitized = sanitizeStructuredAgentAction({
    action: "apply", ruleId: 1, commands: ["rm -rf /"], preCommands: ["id"], validateCommand: "sh -c pwn",
    managedConfigs: [
      { path: "/etc/justforward/runtime/ok.json", content: "{}", mode: 0o777, validateCommand: "evil" },
      { path: "/etc/passwd", content: "root::0:0", mode: 0o644 },
      { path: "/tmp/escape.sh", content: "sh", mode: 0o755 },
    ],
  });
  assert.equal("commands" in sanitized, false);
  assert.equal("preCommands" in sanitized, false);
  assert.equal("validateCommand" in sanitized, false);
  assert.equal(sanitized.managedConfigs.length, 1);
  assert.equal(sanitized.managedConfigs[0].path, "/etc/justforward/runtime/ok.json");
  assert.equal(sanitized.managedConfigs[0].mode, 0o600);
  assert.equal("validateCommand" in sanitized.managedConfigs[0], false);

  assert.throws(() => buildPortForwardSpec({ ruleId: 1, tool: "realm", listenPort: 8080, targetHost: "1.1.1.1; rm -rf /", targetPort: 443 }));
  assert.throws(() => buildPortForwardSpec({ ruleId: 1, tool: "realm", listenPort: 8080, targetHost: "1.1.1.1", targetPort: 443, listenTransport: "tls; $(id)" }));
  assert.throws(() => buildPortForwardSpec({ ruleId: 1, tool: "realm", listenPort: 8080, targetHost: "1.1.1.1", targetPort: 443, extraRemotes: ["1.1.1.1:443`id`"] }));

  // 2. OCI app-layer tar.gz extraction rejects path traversal, symlinks & hardlinks; accepts valid app/dist files.
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-tar-safety-"));
  try {
    const dest = path.join(tmpDir, "out");
    assert.throws(() => extractOciAppLayerTarGz(buildTarGz([{ name: "app/dist/../../escape.txt", content: "pwn" }]), dest), /traversal|unsafe|outside/i);
    assert.throws(() => extractOciAppLayerTarGz(buildTarGz([{ name: "app/dist/link", typeflag: "2", linkname: "/etc/passwd" }]), dest), /link|unsupported/i);
    assert.throws(() => extractOciAppLayerTarGz(buildTarGz([{ name: "app/dist/hlink", typeflag: "1", linkname: "/etc/passwd" }]), dest), /link|unsupported/i);
    const extracted = extractOciAppLayerTarGz(buildTarGz([{ name: "app/dist/index.js", content: "console.log(1);" }]), dest);
    assert.equal(extracted, 1);
    assert.equal(fs.readFileSync(path.join(dest, "dist/index.js"), "utf8"), "console.log(1);");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 3. Static client asset handler serves precompressed assets inside dot-prefixed
  // overlay directories (e.g. /data/.panel-runtime/releases/vX.Y.Z/client/dist) while
  // still rejecting dotfiles inside assets/, path traversal & backslashes.
  const tmpStaticRoot = fs.mkdtempSync(path.join(os.tmpdir(), "jf-static-safety-"));
  const distDir = path.join(tmpStaticRoot, ".panel-runtime", "releases", "v0.0.0-test", "client", "dist");
  const assetsDir = path.join(distDir, "assets");
  fs.mkdirSync(assetsDir, { recursive: true });
  fs.writeFileSync(path.join(distDir, "index.html"), "<html><!--justforward-locale--></html>");
  fs.writeFileSync(path.join(distDir, "favicon.svg"), "<svg/>");
  const jsBody = "console.log('ok');";
  const cssBody = "body{color:#fff}";
  fs.writeFileSync(path.join(assetsDir, "index-abc12345.js"), jsBody);
  fs.writeFileSync(path.join(assetsDir, "index-abc12345.js.br"), zlib.brotliCompressSync(jsBody));
  fs.writeFileSync(path.join(assetsDir, "index-abc12345.js.gz"), zlib.gzipSync(jsBody));
  fs.writeFileSync(path.join(assetsDir, "index-abc12345.css"), cssBody);
  fs.writeFileSync(path.join(assetsDir, "index-abc12345.css.br"), zlib.brotliCompressSync(cssBody));
  fs.writeFileSync(path.join(assetsDir, ".hidden-abc12345.js"), "secret");
  fs.writeFileSync(path.join(assetsDir, ".hidden-abc12345.js.br"), zlib.brotliCompressSync("secret"));
  const app = express();
  serveClient(app, distDir);
  const srv = await listenTemp(app);
  try {
    const jsBr = await httpRequest(srv.port, "/assets/index-abc12345.js", { headers: { "Accept-Encoding": "br, gzip" } });
    assert.equal(jsBr.status, 200);
    assert.equal(jsBr.headers["content-encoding"], "br");
    const jsBrowser = await httpRequest(srv.port, "/assets/index-abc12345.js", { headers: { "Accept-Encoding": "gzip, deflate, br" } });
    assert.equal(jsBrowser.status, 200);
    assert.ok(jsBrowser.headers["content-encoding"] === "br" || jsBrowser.headers["content-encoding"] === "gzip");
    const jsGz = await httpRequest(srv.port, "/assets/index-abc12345.js", { headers: { "Accept-Encoding": "gzip" } });
    assert.equal(jsGz.status, 200);
    assert.equal(jsGz.headers["content-encoding"], "gzip");
    const jsId = await httpRequest(srv.port, "/assets/index-abc12345.js", { headers: { "Accept-Encoding": "identity" } });
    assert.equal(jsId.status, 200);
    assert.equal(jsId.body, jsBody);
    const cssBr = await httpRequest(srv.port, "/assets/index-abc12345.css", { headers: { "Accept-Encoding": "br" } });
    assert.equal(cssBr.status, 200);
    assert.equal(cssBr.headers["content-encoding"], "br");
    assert.equal((await httpRequest(srv.port, "/favicon.svg")).status, 200);
    assert.equal((await httpRequest(srv.port, "/hosts")).status, 200);
    assert.equal((await httpRequest(srv.port, "/assets/.hidden-abc12345.js", { headers: { "Accept-Encoding": "br" } })).status, 404);
    assert.equal((await httpRequest(srv.port, "/assets/..%2findex.html")).status, 404);
    assert.equal((await httpRequest(srv.port, "/assets/foo%5cbar.js")).status, 404);
    assert.equal((await httpRequest(srv.port, "/api/nonexistent")).status, 404);
  } finally {
    await new Promise<void>((r) => srv.server.close(() => r()));
    fs.rmSync(tmpStaticRoot, { recursive: true, force: true });
  }
});

test("safety: single-session kick-out across locations preserves session_replaced reason across public endpoints", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-safety-session-"));
  const dbPath = path.join(tmpDir, "session.sqlite");
  const srv = await listenTemp(createPanelWebApp());
  try {
    await closeDatabase();
    await connectDatabase({ type: "sqlite", sqlite: { path: dbPath } });
    await ensureDatabaseSchema();
    await db.setSetting("authCaptchaEnabled", "false");

    const now = nowDate();
    const userId = await insertAndGetId("users", {
      username: "single-user", password: hashPassword("SinglePass123!"), role: "admin",
      accountEnabled: true, mustChangePassword: false, canAddRules: true,
      createdAt: now, updatedAt: now, lastSignedIn: now,
    });

    const base = `http://127.0.0.1:${srv.port}`;
    const loginAt = async (hostHeader: string) => {
      const res = await fetch(`${base}/api/trpc/auth.login`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Host: hostHeader },
        body: JSON.stringify({ json: { username: "single-user", password: "SinglePass123!" } }),
      });
      assert.equal(res.status, 200, `login failed at ${hostHeader}`);
      const cookie = res.headers.getSetCookie()[0]?.split(";")[0];
      assert.ok(cookie, "login must set session cookie");
      return cookie;
    };

    // Device A logs in at location/host A.
    const cookieA = await loginAt("panel-a.example.com");
    const meA1 = await fetch(`${base}/api/trpc/auth.me`, { headers: { Cookie: cookieA, Host: "panel-a.example.com" } });
    assert.equal(meA1.status, 200);
    assert.equal((await meA1.json() as any)?.result?.data?.json?.id, userId);

    // Device B logs in with the same account from a different location/host B -> kicks Device A.
    const cookieB = await loginAt("panel-b.example.com");
    const meB1 = await fetch(`${base}/api/trpc/auth.me`, { headers: { Cookie: cookieB, Host: "panel-b.example.com" } });
    assert.equal(meB1.status, 200);
    assert.equal((await meB1.json() as any)?.result?.data?.json?.id, userId);

    // Public endpoints (e.g. system.publicInfo fired on page refresh) MUST NOT prematurely clear Device A's replaced cookie.
    const pubA = await fetch(`${base}/api/trpc/system.publicInfo`, { headers: { Cookie: cookieA, Host: "panel-a.example.com" } });
    assert.equal(pubA.status, 200);
    assert.equal(pubA.headers.getSetCookie().length, 0, "publicProcedure must not clear replaced session cookie before auth.me");

    // Device A's auth.me reports SESSION_REPLACED_ERR_MSG and clears Device A's cookie.
    const meA2 = await fetch(`${base}/api/trpc/auth.me`, { headers: { Cookie: cookieA, Host: "panel-a.example.com" } });
    assert.equal(meA2.status, 401);
    const bodyA2 = await meA2.json() as any;
    assert.equal(bodyA2?.error?.json?.message, SESSION_REPLACED_ERR_MSG);
    assert.ok(meA2.headers.getSetCookie().some((c) => c.startsWith(`${cookieA.split("=")[0]}=;`)), "auth.me must clear replaced session cookie");

    // Legacy cookie from an older version is also cleanly kicked out with SESSION_REPLACED_ERR_MSG and cleared.
    const legacySid = "legacy-sid-before-upgrade";
    await createLoginAuthSession({ userId, sid: legacySid, kind: "browser", expiresAt: new Date(Date.now() + 3600_000) });
    const legacyJwt = jwt.sign({ userId, sid: legacySid, kind: "browser" }, ENV.cookieSecret, { expiresIn: "1h" });
    const cookieC = await loginAt("panel-c.example.com");
    const meLegacy = await fetch(`${base}/api/trpc/auth.me`, { headers: { Cookie: `${COOKIE_NAME}=${legacyJwt}`, Host: "panel-a.example.com" } });
    assert.equal(meLegacy.status, 401);
    assert.equal((await meLegacy.json() as any)?.error?.json?.message, SESSION_REPLACED_ERR_MSG);
    assert.ok(meLegacy.headers.getSetCookie().some((c) => c.startsWith(`${COOKIE_NAME}=;`)), "legacy replaced cookie must be cleared");

    // Latest session C stays valid.
    const meC = await fetch(`${base}/api/trpc/auth.me`, { headers: { Cookie: cookieC, Host: "panel-c.example.com" } });
    assert.equal(meC.status, 200);
    assert.equal((await meC.json() as any)?.result?.data?.json?.id, userId);
  } finally {
    await new Promise<void>((r) => srv.server.close(() => r()));
    await closeDatabase();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("safety [BUG-015, BUG-021]: bounded-cache adversarial flood bounds & concurrent quota lock serialization", async () => {
  // 1. Bounded map, status order guard, tcping report gate & auth rate limit stay strictly bounded under flood.
  const m = new Map<string, number>();
  for (let i = 0; i < 5000; i++) setBoundedMapValue(m, `k-${i}`, i, 128);
  assert.ok(m.size <= 128, `Bounded map exceeded cap: ${m.size}`);

  const guard = new AgentStatusOrderGuard(64);
  for (let i = 0; i < 500; i++) guard.accept(`host:${i}:rule:${i}`, 1000 + i);
  assert.ok(guard.size() <= 64);

  const gate = new AgentTcpingReportGate(60_000, 60_000, 32);
  for (let i = 0; i < 200; i++) {
    const plan = gate.plan({ hostId: 1, results: [{ ruleId: i + 1, latencyMs: 12, isTimeout: false } as any], tunnels: [], forwardGroups: [], services: [] }, 1_000_000 + i);
    plan.commit();
  }
  assert.ok(gate.size() <= 32);

  clearAuthRateLimitStateForTests();
  const baseT = 1_700_000_000_000;
  for (let i = 0; i < 10; i++) recordAuthFailure("198.51.100.2", "victim", baseT + i * 10);
  assert.equal(authRateLimitState("198.51.100.2", "victim", baseT + 200).limited, true);
  assert.ok(authRateLimitStoreSizesForTests().failures <= 3);
  clearAuthRateLimitStateForTests();

  // 2. Concurrent quota reservation via keyed lock never overshoots max quota & releases cleanly on throw.
  let used = 0;
  const maxQuota = 5;
  let granted = 0;
  await Promise.all(Array.from({ length: 25 }, (_, i) => withKeyedTaskLock("quota-user:99", async () => {
    if (i === 3) throw new Error("simulated failure");
    const snap = used;
    await new Promise((r) => setTimeout(r, 1));
    if (snap < maxQuota) { used = snap + 1; granted += 1; }
  }).catch(() => {})));
  assert.equal(used, maxQuota);
  assert.equal(granted, maxQuota);

  // Re-entrant billing lock does not deadlock.
  const reentrant = await withTrafficBillingUserLock(77, () => withTrafficBillingUserLock(77, async () => "ok"));
  assert.equal(reentrant, "ok");
});
