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
import { closeBackendListener, configureBackendListenerRuntime, isAgentRoutePath, normalizeRoutePath, syncBackendListener } from "../backendListener";
import { databaseUnavailableApiGuard, respondIfDatabaseUnavailable } from "../databaseHealthRoutes";
import { decryptMigrationSnapshotBackup, encryptMigrationSnapshot, createPlaintextPanelBackup, importMigrationSnapshot } from "../migration";
import { rowDate, rowEpochSec } from "../repositories/repositoryUtils";
import { refreshUserForwardEndpoints } from "../routers/helpers";
import { agentFastLivenessTracker, registerPresenceCapableHost } from "../agentFastLiveness";
import { getLastAuthenticatedAgentActivity, recordAuthenticatedAgentActivity } from "../agentActivity";
import { getAgentToolInventory, getAgentToolReasons, updateAgentToolInventory } from "../agentToolInventory";
import { missingPortForwardToolMessage, portForwardToolPreflight } from "../portForwardToolPreflight";
import { assertJustForwardRuleConstraints, normalizeProxyProtocolInput, requireMainBackupAllowed } from "../routers/rules.crud";
import { trafficAccountingHostIds } from "../trafficIngestPipeline";
import { SelfTestSweepActivity, startSelfTestSweepTimer } from "../selfTestTiming";
import { agentTokenFingerprint, decryptPayload, encryptPayload, getAgentCryptoCacheStats, rememberEncryptedEnvelope, resetAgentCryptoCaches, signAgentAuthProof, signAgentChallengeAuthProof, verifyAgentAuthProofDetails } from "../agentCrypto";
import { consumeAgentAuthChallenge, getAgentAuthChallengeStats, issueAgentAuthChallenge, resetAgentAuthChallengesForTests } from "../agentAuthChallenge";
import { resolveAgentTokenFromAuthorization } from "../agentAuth";
import { authCaptcha, AuthCaptchaService } from "../authCaptcha";
import { AgentHeartbeatGate } from "../agentHeartbeatGate";
import { agentProbeCounterReportGate, AgentProbeCounterReportGate } from "../agentProbeCounterReportGate";
import { agentUpgradeRolloutManager, AgentUpgradeRolloutManager, planAgentUpgradeWaves } from "../agentUpgradeRollout";
import { assertSafeOutboundHost, assertSafeOutboundUrl, isRestrictedIp } from "../ssrf";
import { DatabaseNetworkTimeoutError, guardDatabasePool } from "../databaseNetworkGuard";
import { createBoundedBodyParser } from "../requestBodyParser";
import { buildPortForwardSpec, sanitizeStructuredAgentAction } from "../agentActionCommands";
import { extractOciAppLayerTarGz, fetchBufferWithStallTimeout } from "../dockerSelfUpgrade";
import { serveClient } from "../clientStatic";
import { setBoundedMapValue } from "../boundedCache";
import { AgentStatusOrderGuard } from "../agentStatusOrdering";
import { AgentTcpingReportGate } from "../agentTcpingReportGate";
import { authRateLimitState, authRateLimitStoreSizesForTests, clearAuthRateLimitStateForTests, getAuthAttemptKey, hasAuthRateLimitPruneTimerForTests, pruneAuthRateLimitState, recordAuthFailure } from "../authRateLimit";
import { keyedTaskDepth, keyedTaskMapSize, withKeyedTaskLock, withTrafficBillingUserLock } from "../keyedTaskLock";
import { createQueryCache } from "../queryCache";
import { createBackgroundSummaryCache, dashboardSummaries, operationsSummaries } from "../backgroundSummaryCache";
import { isDashboardSummaryRefreshTimerArmed, startDashboardSummaryRefresh } from "../dashboardSummaryRefresh";
import { RuleTaskQueue } from "../ruleTaskQueue";
import { queuedRuleTasks } from "../routers/rules";
import { HostNetworkLive, hostNetworkLive } from "../hostNetworkLive";
import { deleteExpiredHistoryRows } from "../repositories/historyRetention";
import { closeDatabase, connectDatabase, executeRaw, insertAndGetId, nowDate } from "../dbRuntime";
import { parseForwardGroupFailoverTargets } from "../routers/forwardGroups";
import { getAgentReportLogCacheStats } from "../agentReportRoutes";
import { agentRouter } from "../agentRoutes";
import { ensureDatabaseSchema } from "../dbSchema";
import { hashPassword } from "../password";
import { appRouter } from "../routers";
import { createContext } from "../_core/context";
import { createLoginAuthSession } from "../loginSessionService";
import { ENV } from "../env";
import * as db from "../db";
import { COOKIE_NAME, SESSION_REPLACED_ERR_MSG } from "../../shared/const";
import { bumpTunnelRuntimeGeneration, getTunnelRuntimeCacheStats, recordTunnelRuntimeHostStatus } from "../tunnelRuntimeStatus";
import { cancelLinkSpeedJob, createLinkSpeedJob, getLinkSpeedCacheStats, pruneLinkSpeedTasks, recordLinkSpeedCapability, reportLinkSpeedTask, takeLinkSpeedTasks } from "../linkSpeedTasks";
import { clearHostPortReservationsForTest, reservedHostPorts, tryReserveHostPort } from "../portReservations";
import { startDatabaseHealthMonitor } from "../databaseHealthMonitor";
import { clearPanelUrlRollout, getPanelUrlFailureBackoffSize, getPanelUrlRolloutStatus, recordPanelUrlStatus, startPanelUrlRollout } from "../agentPanelUrlRollout";
import { clearLinkAccessScopeCache, gateForwardRulesForRuntime, getLinkAccessScope, loadLinkAccessScopesBatch } from "../linkAccessView";
import { completeLookingGlassAgentTask, enqueueLookingGlassAgentTask, getLookingGlassAgentTaskStatus, getLookingGlassCacheStats, hasQueuedLookingGlassAgentTasks, pruneLookingGlassAgentTaskStates } from "../lookingGlassAgentTasks";
import { clearAllAgentUninstallTombstones, clearHostTcpingRequest, closeAllAgentEventClients, getAgentEventHeartbeatTimerCount, getAgentEventQueueStats, isAgentEventMaintenanceTimerActive, registerAgentEventClient, requestHostTcping, setAgentEventLimitsForTest } from "../agentEvents";
import { createHopTestBatch, getHopTestStateStats, recordHopTestResult, registerHopTest } from "../hopTestState";
import { getTunnelMultiEntryLatencyStats, recordTunnelMultiEntryLatency } from "../tunnelMultiEntryLatencyState";
import { getForwardGroupAutoLatencyStats, recordForwardGroupAutoHopLatency } from "../forwardGroupAutoLatencyState";
import { getTunnelAutoLatencyStats, recordTunnelAutoHopLatency } from "../tunnelAutoLatencyState";
import { completeIperf3AgentTask, enqueueIperf3AgentTask, getIperf3CacheStats, getIperf3Status, hasQueuedIperf3AgentTasks, pruneIperf3AgentTaskStates } from "../iperf3AgentTasks";
import { getCachedTrafficRuleContext, getTrafficRuleContextCacheStats, resolveTrafficRuleContextsCached, shouldAccountForwardRuleTraffic } from "../trafficIngestPipeline";
import { databaseHealth } from "../databaseHealthState";
import { getProbeCounterStatistics } from "../repositories/probeCounterRepository";
import { queryLatencyChartBuckets } from "../repositories/latencyHistoryRepository";
import { getHostTrafficBaselineCacheSize } from "../repositories/hostMetricsRepository";
import { getPendingRuleQuotaReservationCount, reserveRuleCreateQuota } from "../ruleQuotaReservations";
import { computeNextMidnightDelayMs, isSchedulerRunning, startScheduler, stopScheduler } from "../scheduler";
import { startBackgroundServices, stopBackgroundServices } from "../backgroundServices";
import { selectResolvedTargetIp } from "../dnsTargetResolution";
import { cachedAddressCountry, clearHostGeoCache, getHostGeoCacheStats, lookupAddressGeo } from "../hostGeo";
import { createRequestWorkPool } from "../requestWorkPool";
import { ForwardGroupEvaluationQueue, ForwardGroupHealthRecheckScheduler, ForwardGroupHostSilenceScheduler, isActivityFreshAt } from "../forwardGroupHealthRecheck";
import { getForwardGroupFailoverRuntime } from "../repositories/forwardGroupRepository";
import { AgentRuntimeRecoveryCoordinator, agentRuntimeRecoveryCoordinator } from "../agentRuntimeRecovery";
import { appendJsonLog, flushJsonLogWrites, getLogFileStoreStats, pruneJsonLogFile } from "../logFileStore";
import { computeNextPanelLogRetentionDelayMs, isPanelLoggerRetentionActive, stopPanelLoggerRetention } from "../_core/panelLogger";
import { readBoundedResponseText } from "../_core/systemRouter";
import { resolveCookieSecret } from "../cookieSecret";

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

test("safety: decryptPayload validates iv/mac even with supplied ctBuffer and module caches stay bounded under 12k+ churn", () => {
  resetAgentCryptoCaches();
  const token = "a".repeat(48);
  const nowMs = Date.now();
  const env = encryptPayload({ hello: "world" }, token, { timestampMs: nowMs });
  const ctBuffer = Buffer.from(env.ct, "hex");

  // Valid envelope with supplied ctBuffer succeeds.
  assert.deepEqual(decryptPayload(env, token, { ctBuffer, nowMs, rememberReplay: false }), { hello: "world" });

  // Defense-in-depth: supplied ctBuffer without skipEnvelopeValidation must still reject malformed iv and mac.
  assert.throws(
    () => decryptPayload({ ...env, iv: `zz${env.iv.slice(2)}` }, token, { ctBuffer, nowMs, rememberReplay: false }),
    /Invalid IV format/,
  );
  assert.throws(
    () => decryptPayload({ ...env, iv: env.iv.slice(0, 16) }, token, { ctBuffer, nowMs, rememberReplay: false }),
    /Invalid IV format/,
  );
  assert.throws(
    () => decryptPayload({ ...env, mac: `zz${env.mac.slice(2)}` }, token, { ctBuffer, nowMs, rememberReplay: false }),
    /Invalid MAC format/,
  );
  assert.throws(
    () => decryptPayload({ ...env, mac: env.mac.slice(0, 16) }, token, { ctBuffer, nowMs, rememberReplay: false }),
    /Invalid MAC format/,
  );
  // Even with skipEnvelopeValidation: true, short/non-32-byte MAC must fail MAC_SCRATCH_A.write length check.
  assert.throws(
    () => decryptPayload({ ...env, mac: "aa".repeat(8) }, token, { ctBuffer, nowMs, rememberReplay: false, skipEnvelopeValidation: true }),
    /Invalid MAC format/,
  );

  // Bounded caches stay strictly capped under high-cardinality host/tunnel churn.
  for (let i = 1; i <= 12_500; i += 1) {
    recordTunnelRuntimeHostStatus(i, (i % 64) + 1, true);
    bumpTunnelRuntimeGeneration(i);
  }
  const rtStats = getTunnelRuntimeCacheStats();
  assert.ok(rtStats.tunnels <= 10_000, `tunnelRuntimeStatus exceeded cap: ${rtStats.tunnels}`);
  assert.ok(rtStats.generations <= 10_000, `tunnelRuntimeGeneration exceeded cap: ${rtStats.generations}`);

  for (let i = 1; i <= 21_000; i += 1) recordLinkSpeedCapability(i, true);
  assert.ok(getLinkSpeedCacheStats().capabilities <= 20_000, `linkSpeed capabilities exceeded cap: ${getLinkSpeedCacheStats().capabilities}`);

  clearPanelUrlRollout();
  try {
    for (let i = 1; i <= 21_000; i += 1) {
      recordPanelUrlStatus({
        host: { id: i, name: `h-${i}` },
        status: "failed",
        targetPanelUrl: "https://panel.example.com:54322",
        error: "dial timeout",
        now: nowMs,
        log: () => {},
      });
    }
    assert.ok(getPanelUrlFailureBackoffSize() <= 20_000, `panelUrl failureBackoff exceeded cap: ${getPanelUrlFailureBackoffSize()}`);
  } finally {
    clearPanelUrlRollout();
  }
});

test("safety: SQLite >999-parameter batch queries chunk cleanly without SQLITE_ERROR: too many SQL variables", async () => {
  const prevSqlite = ENV.sqlitePath, prevDbType = ENV.databaseType, prevDbCfg = ENV.databaseConfigPath;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-sqlite-999-"));
  try {
    await closeDatabase();
    ENV.databaseType = "sqlite";
    ENV.sqlitePath = path.join(tmpDir, "panel.sqlite");
    ENV.databaseConfigPath = path.join(tmpDir, "db.json");
    await db.initDatabase();

    const admin = await db.getUserByUsername(db.DEFAULT_ADMIN_USERNAME);
    assert.ok(admin);
    const ids1150 = Array.from({ length: 1150 }, (_, i) => i + 1);
    const ids350 = Array.from({ length: 350 }, (_, i) => i + 1);

    // Seed real host, rule, rule traffic & host traffic rows so chunked summary queries prove NON-EMPTY accuracy (not silently swallowed []).
    const hostId = await db.createHost({ name: "ChunkHost", ip: "198.51.100.99", entryIp: "198.51.100.99", userId: admin!.id, agentToken: "c".repeat(48) } as any);
    const ruleId = await db.createForwardRule({ name: "ChunkRule", userId: admin!.id, hostId, forwardType: "gost", protocol: "tcp", sourcePort: 23456, targetIp: "1.1.1.1", targetPort: 443, isEnabled: true } as any);
    await db.insertTrafficStatsBatch([{ stat: { ruleId, hostId, bytesIn: 12345, bytesOut: 67890, connections: 7 }, userId: admin!.id }]);
    await db.recordHostTrafficSample(hostId, { bytesIn: 1000, bytesOut: 2000 });
    await db.recordHostTrafficSample(hostId, { bytesIn: 1000 + 99999, bytesOut: 2000 + 55555 });

    const ruleIds1150 = [ruleId, ...ids1150.map((n) => n + 50_000)];
    const hostIds1150 = [hostId, ...ids1150.map((n) => n + 50_000)];

    // Every batch query below exceeded SQLite's 999 bind-parameter limit before chunking.
    assert.deepEqual(await db.getForwardRuleTunnelExitsByRuleIds(ids1150), []);
    assert.deepEqual(await db.getTunnelHopsByTunnelIds(ids1150), []);
    assert.deepEqual(await db.getTunnelExitNodesByTunnelIds(ids1150), []);
    assert.deepEqual(await db.getForwardGroups(undefined, { ids: ids1150, includeRuntime: true, full: true }), []);
    assert.equal((await db.getForwardGroupTrafficSummaries(ids350)).size, 350);

    const counterSummary = await db.getTrafficCounterSummaryByRule({ ruleIds: ruleIds1150, includeLatency: true });
    const counterHit = counterSummary.find((r) => r.ruleId === ruleId);
    assert.equal(counterHit?.bytesIn, 12345, "chunked getTrafficCounterSummaryByRule must preserve real traffic above 999 ruleIds");
    assert.equal(counterHit?.bytesOut, 67890);

    const periodSummary = await db.getTrafficSummaryByRule({ ruleIds: ruleIds1150, includeLatency: true });
    const periodHit = periodSummary.find((r) => r.ruleId === ruleId);
    assert.equal(periodHit?.bytesIn, 12345, "chunked getTrafficSummaryByRule must preserve real traffic above 999 ruleIds");

    const hostTrafficSummary = await db.getHostTrafficSummary(hostIds1150);
    assert.equal(hostTrafficSummary.length, hostIds1150.length);
    const hostHit = hostTrafficSummary.find((r) => r.hostId === hostId);
    assert.equal(hostHit?.bytesIn, 99999, "chunked getHostTrafficSummary must preserve real host counters above 999 hostIds");
    assert.equal(hostHit?.bytesOut, 55555);
    assert.ok(getHostTrafficBaselineCacheSize() >= 1);

    assert.equal((await db.getLatestTunnelLatencies(ids1150)).size, 0);
    assert.equal((await db.getLatestTunnelLatencySeries(ids1150)).size, 0);
    assert.equal((await getProbeCounterStatistics("rule", ids1150, new Date(Date.now() - 3600_000))).available, false);
    assert.deepEqual(await queryLatencyChartBuckets("tcping_stats", "ruleId", ids1150, new Date(Date.now() - 3600_000), 60), []);
    assert.equal((await db.getHostStatusRows({ hostIds: hostIds1150 })).some((h) => h.id === hostId), true);
    assert.equal(await db.markHostsOffline(ids1150), 1150);

    // gateForwardRulesForRuntime with 1,150 distinct userIds must chunk users IN (...) lookup.
    const gated = await gateForwardRulesForRuntime(
      ids1150.map((uid) => ({ id: uid, userId: uid, hostId: 1, isEnabled: true })),
    );
    assert.equal(gated.length, 1150);
    // Admin user (id=admin.id) remains enabled while nonexistent users are fail-closed.
    assert.equal(gated.find((r) => r.userId === admin!.id)?.isEnabled, true);
    assert.equal(gated.find((r) => r.userId === 1150)?.isEnabled, false);
  } finally {
    await closeDatabase();
    ENV.sqlitePath = prevSqlite;
    ENV.databaseType = prevDbType;
    ENV.databaseConfigPath = prevDbCfg;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("safety: SSE destroyed/sync-error cleanup, replay cleanup wedge resistance, chain single-billing & DB-outage 503 helper", () => {
  // 1. SSE registration on an already-destroyed response must not leak client entries or heartbeat timers.
  const clientsBefore = getAgentEventQueueStats().clients;
  const timersBefore = getAgentEventHeartbeatTimerCount();
  let closedCalled = false;
  const deadRes = { destroyed: true, writableEnded: true, write: () => false, end: () => undefined, once: () => undefined, off: () => undefined } as any;
  const deadHandle = registerAgentEventClient(990_001, "tok-dead", deadRes, { heartbeatIntervalMs: 1234 });
  deadHandle.onClose(() => { closedCalled = true; });
  assert.equal(closedCalled, true);
  assert.equal(deadHandle.writeEvent("ping", {}), false);
  assert.equal(getAgentEventQueueStats().clients, clientsBefore);
  assert.equal(getAgentEventHeartbeatTimerCount(), timersBefore);

  // 2. SSE synchronous write() error must NOT attach a leaked 'drain' listener after closeClient runs.
  const listeners = new Map<string, Set<Function>>();
  const syncErrRes: any = {
    destroyed: false, writableEnded: false,
    once(ev: string, fn: Function) { (listeners.get(ev) || (listeners.set(ev, new Set()), listeners.get(ev)!)).add(fn); },
    off(ev: string, fn: Function) { listeners.get(ev)?.delete(fn); },
    write() {
      this.destroyed = true;
      for (const fn of Array.from(listeners.get("error") || [])) fn(new Error("EPIPE"));
      return false;
    },
    destroy() { this.destroyed = true; },
    end() { this.writableEnded = true; },
  };
  const hErr = registerAgentEventClient(990_002, "tok-err", syncErrRes, { heartbeatIntervalMs: 25_000 });
  assert.equal(hErr.writeEvent("agent-refresh", { reason: "test" }), false);
  assert.equal(listeners.get("drain")?.size || 0, 0, "synchronous write error must not attach orphan drain listener");
  assert.equal(getAgentEventQueueStats().clients, clientsBefore);

  // 3. Slow/backpressured SSE client hitting 16-frame backlog cap is destroyed with zero pendingBytes leak.
  const bpListeners = new Map<string, Set<Function>>();
  let bpDestroyed = false;
  const bpRes: any = {
    destroyed: false, writableEnded: false,
    once(ev: string, fn: Function) { (bpListeners.get(ev) || (bpListeners.set(ev, new Set()), bpListeners.get(ev)!)).add(fn); },
    off(ev: string, fn: Function) { bpListeners.get(ev)?.delete(fn); },
    write() { return false; },
    destroy() { bpDestroyed = true; this.destroyed = true; },
    end() { this.writableEnded = true; },
  };
  const hBp = registerAgentEventClient(990_003, "tok-bp", bpRes, { heartbeatIntervalMs: 25_000 });
  assert.equal(hBp.writeEvent("e0", { n: 0 }), true);
  for (let i = 1; i <= 16; i += 1) assert.equal(hBp.writeEvent(`e${i}`, { n: i }), true);
  assert.equal(hBp.writeEvent("e17-overflow", { n: 17 }), false, "17th queued frame must trigger backlog eviction");
  assert.equal(bpDestroyed, true);
  assert.equal(getAgentEventQueueStats().pendingBytes, 0);
  assert.equal(getAgentEventQueueStats().clients, clientsBefore);

  // 4. Wall-clock rememberEncryptedEnvelope call must not wedge performance.now() replay cleanup sweeps.
  resetAgentCryptoCaches();
  const tok = "r".repeat(48);
  const env1 = encryptPayload({ seq: 1 }, tok);
  const env2 = encryptPayload({ seq: 2 }, tok);
  rememberEncryptedEnvelope(env1, 1_750_000_000_000);
  const sweepsAfterWall = getAgentCryptoCacheStats().replayCleanupSweeps;
  assert.deepEqual(decryptPayload(env2, tok), { seq: 2 });
  assert.ok(getAgentCryptoCacheStats().replayCleanupSweeps > sweepsAfterWall, "subsequent monotonic decrypt must not have cleanup wedged by future wall-clock timestamp");

  // 5. Multi-hop chain with external entry group bills ONLY the first enabled chain hop (never entry hosts or downstream hops).
  const chainGroup = {
    groupMode: "chain",
    members: [
      { id: 10, hostId: 101, priority: 1, isEnabled: true },
      { id: 11, hostId: 102, priority: 2, isEnabled: true },
    ],
  };
  assert.equal(shouldAccountForwardRuleTraffic({ forwardGroupId: 5, forwardGroupRuleId: 50, forwardGroupMemberId: 10, hostId: 101 }, chainGroup), true, "first chain hop must be billed");
  assert.equal(shouldAccountForwardRuleTraffic({ forwardGroupId: 5, forwardGroupRuleId: 50, forwardGroupMemberId: 10, hostId: 999 }, chainGroup), false, "external entry-group host sharing memberId=10 must not be double-billed");
  assert.equal(shouldAccountForwardRuleTraffic({ forwardGroupId: 5, forwardGroupRuleId: 50, forwardGroupMemberId: 11, hostId: 102 }, chainGroup), false, "downstream chain hop must not be double-billed");

  // 6. respondIfDatabaseUnavailable classifies SQLITE_BUSY (Retry-After: 5) and DB outage (Retry-After: 15) as 503.
  const mkMockRes = () => {
    const headers: Record<string, string> = {};
    let statusCode = 200, body: any = null;
    return {
      headersSent: false,
      setHeader(k: string, v: string) { headers[k] = v; },
      status(c: number) { statusCode = c; return this; },
      json(b: any) { body = b; return this; },
      destroy() {},
      snap: () => ({ statusCode, headers, body }),
    } as any;
  };
  try {
    const rBusy = mkMockRes();
    assert.equal(respondIfDatabaseUnavailable(Object.assign(new Error("database is locked"), { code: "SQLITE_BUSY" }), rBusy), true);
    assert.equal(rBusy.snap().statusCode, 503);
    assert.equal(rBusy.snap().headers["Retry-After"], "5");

    const rOutage = mkMockRes();
    assert.equal(respondIfDatabaseUnavailable(Object.assign(new Error("connect ECONNREFUSED 127.0.0.1:5432"), { code: "ECONNREFUSED" }), rOutage), true);
    assert.equal(rOutage.snap().statusCode, 503);
    assert.equal(rOutage.snap().headers["Retry-After"], "15");
    assert.equal(rOutage.snap().body?.code, "DATABASE_UNAVAILABLE");

    const rOther = mkMockRes();
    assert.equal(respondIfDatabaseUnavailable(new Error("ordinary validation error"), rOther), false);
  } finally {
    databaseHealth.healthy();
  }
});

test("safety: Wave 6 dual-port case/slash isolation, HS256 JWT pinning, DB-close hooks, backup validation & sweep error containment", async () => {
  // 1. Route path normalization closes case-variant & double-slash bypasses on Web port, Agent port, SPA fallback, and DB outage guard.
  assert.equal(normalizeRoutePath("//API///Agent/Auth-Challenge?x=1"), "/api/agent/auth-challenge");
  for (const p of ["/API/agent/auth-challenge", "//api/sync", "/Api/Stream", "///API/agent/heartbeat"]) {
    assert.equal(isAgentRoutePath(p), true, `expected agent route match for ${p}`);
  }
  for (const p of ["/API/trpc/auth.me", "//api/trpc/auth.me", "/hosts", "/"]) {
    assert.equal(isAgentRoutePath(p), false, `expected non-agent route for ${p}`);
  }

  const webApp = createPanelWebApp();
  const web = await listenTemp(webApp);
  configureBackendListenerRuntime({ webPort: web.port, listenHost: "127.0.0.1" });
  try {
    // Pick an ephemeral free port for dedicated backend listener
    const probe = await listenTemp(express());
    const backendPort = probe.port;
    await new Promise<void>((r) => probe.server.close(() => r()));
    await syncBackendListener(backendPort);

    for (const p of ["/API/agent/auth-challenge", "//api/sync", "/Api/Stream", "/API/unknown", "//api/unknown", "/ASSETS/missing.js"]) {
      const res = await httpRequest(web.port, p);
      assert.equal(res.status, 404, `Web port must return 404 (not SPA 200) for ${p}`);
    }
    for (const p of ["/API/trpc/auth.me", "//api/trpc/auth.me", "/"]) {
      const res = await httpRequest(backendPort, p);
      assert.equal(res.status, 404, `Agent port must return 404 for ${p}`);
    }
  } finally {
    await closeBackendListener();
    await new Promise<void>((r) => web.server.close(() => r()));
  }

  // databaseUnavailableApiGuard blocks case/double-slash API paths with 503 during DB outage.
  try {
    databaseHealth.unavailable(Object.assign(new Error("connect ECONNREFUSED 127.0.0.1:5432"), { code: "ECONNREFUSED" }));
    for (const reqPath of ["/API/agent/heartbeat", "//api/sync"]) {
      let status = 200, nextCalled = false;
      const headers: Record<string, string> = {};
      const res: any = { setHeader: (k: string, v: string) => { headers[k] = v; }, status: (c: number) => { status = c; return res; }, json: () => res };
      databaseUnavailableApiGuard({ path: reqPath } as any, res, () => { nextCalled = true; });
      assert.equal(nextCalled, false, `databaseUnavailableApiGuard must block ${reqPath}`);
      assert.equal(status, 503);
      assert.equal(headers["Retry-After"], "15");
    }
  } finally {
    databaseHealth.healthy();
  }

  // 2. JWT verification strictly pins HS256 (rejects HS384 even when signed with ENV.cookieSecret).
  const prevSecret = ENV.cookieSecret;
  ENV.cookieSecret = "wave6-jwt-pinning-test-secret-0123456789";
  try {
    const hs384Token = jwt.sign({ userId: 1, sid: "sid-hs384", kind: "web" }, ENV.cookieSecret, { algorithm: "HS384", expiresIn: 300 });
    const req: any = { headers: { authorization: `Bearer ${hs384Token}`, host: "127.0.0.1:54321" }, cookies: {}, protocol: "http", secure: false };
    const res: any = { clearCookie: () => undefined };
    const ctx = await createContext({ req, res } as any);
    assert.equal(ctx.user, null, "HS384 token must be rejected by HS256-pinned verifier");
  } finally {
    ENV.cookieSecret = prevSecret;
  }

  // 3. closeDatabase() clears agentFastLivenessTracker timers/hosts, agentActivity, and agentToolInventory.
  const now = Date.now();
  registerPresenceCapableHost(770_001, now);
  recordAuthenticatedAgentActivity(770_001, now);
  updateAgentToolInventory(770_001, { gost: true, realm: true }, now, now);
  assert.equal(agentFastLivenessTracker.hasHost(770_001), true);
  assert.ok(getLastAuthenticatedAgentActivity(770_001) !== null);
  assert.equal(getAgentToolInventory(770_001, now)?.gost, true);
  await closeDatabase();
  assert.equal(agentFastLivenessTracker.hasHost(770_001), false, "closeDatabase must clear fast liveness hosts/timers");
  assert.equal(getLastAuthenticatedAgentActivity(770_001), null, "closeDatabase must clear authenticated agent activity cache");
  assert.equal(getAgentToolInventory(770_001, now), undefined, "closeDatabase must clear agent tool inventory cache");

  // 4. startSelfTestSweepTimer catches synchronous/async sweep throws without unhandled rejections and re-arms.
  let sweepCalls = 0;
  const scheduled: Array<() => void | Promise<void>> = [];
  const activity = new SelfTestSweepActivity(() => 1000, true);
  const stopSweep = startSelfTestSweepTimer(async () => {
    sweepCalls += 1;
    if (sweepCalls === 1) throw new Error("transient sweep boom");
  }, {
    activity,
    intervalMs: 10,
    timers: { setTimeout: (cb) => { scheduled.push(cb); return 1; }, clearTimeout: () => { scheduled.length = 0; } },
  });
  try {
    assert.equal(scheduled.length, 1, "sweep timer must arm initially");
    const first = scheduled.shift()!;
    await first();
    assert.equal(sweepCalls, 1);
    assert.equal(scheduled.length, 1, "sweep timer must re-arm after catching sweep error");
  } finally {
    stopSweep();
  }

  // 5. decryptMigrationSnapshotBackup rejects malformed/prototype-polluting/oversized backup structures cleanly.
  const validSnap = { version: 1 as const, exportedAt: now, tables: { users: [{ id: 1, username: "admin" }] } };
  const plainRaw = JSON.stringify(createPlaintextPanelBackup(validSnap));
  assert.equal(decryptMigrationSnapshotBackup(plainRaw).tables.users?.length, 1);
  const encRaw = JSON.stringify(encryptMigrationSnapshot(validSnap, "StrongPass#2026"));
  assert.equal(decryptMigrationSnapshotBackup(encRaw, "StrongPass#2026").tables.users?.length, 1);

  assert.throws(() => decryptMigrationSnapshotBackup(""), /备份文件过大或格式无效/);
  assert.throws(() => decryptMigrationSnapshotBackup('{"format":"justforward-panel-backup","version":1,"encrypted":false,"snapshot":{"version":1,"exportedAt":1,"tables":{"__proto__":[]}}}'), /备份内容无效/);
  assert.throws(() => decryptMigrationSnapshotBackup('{"format":"justforward-panel-backup","version":1,"encrypted":false,"snapshot":{"version":1,"exportedAt":1,"tables":{"users":"not-an-array"}}}'), /备份内容无效/);
  assert.throws(() => decryptMigrationSnapshotBackup('{"format":"justforward-panel-backup","version":1,"encrypted":false,"snapshot":{"version":1,"exportedAt":1,"tables":{"users":[null]}}}'), /备份内容无效/);
  assert.throws(() => decryptMigrationSnapshotBackup(JSON.stringify({ format: "justforward-panel-backup", version: 1, encrypted: true, cipher: "aes-256-gcm", kdf: { name: "scrypt", salt: "A".repeat(128) }, iv: "AAAAAAAAAAAAAAAA", tag: "AAAAAAAAAAAAAAAAAAAAAA==", data: "AA==" }), "StrongPass#2026"), /备份密码错误或备份文件已损坏/);
});

test("safety: Wave 7 corrupt forwardGroup failoverTargets resilience, batched router lookups & agentReportRoutes DB-close hook", async () => {
  // 1. parseForwardGroupFailoverTargets handles corrupt JSON, primitives, and malformed items safely.
  assert.deepEqual(parseForwardGroupFailoverTargets("{corrupt-json"), []);
  assert.deepEqual(parseForwardGroupFailoverTargets("null"), []);
  assert.deepEqual(parseForwardGroupFailoverTargets("{}"), []);
  assert.deepEqual(
    parseForwardGroupFailoverTargets(JSON.stringify([
      null,
      123,
      { targetIp: " 1.1.1.1 ", targetPort: 443 },
      { targetIp: "2.2.2.2", targetPort: 70000 },
      { targetIp: "", targetPort: 80 },
    ])),
    [{ targetIp: "1.1.1.1", targetPort: 443 }],
  );

  // 2. End-to-end SQLite test for corrupt failoverTargets recovery, batched router lookups, and agentReportRoutes DB-close hook.
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-wave7-"));
  const prevSqlite = ENV.sqlitePath, prevDbType = ENV.databaseType, prevDbCfg = ENV.databaseConfigPath;
  ENV.sqlitePath = path.join(tmpDir, "wave7.sqlite");
  ENV.databaseType = "sqlite";
  ENV.databaseConfigPath = path.join(tmpDir, "db-config.json");
  await closeDatabase();
  try {
    await connectDatabase();
    await ensureDatabaseSchema();
    const adminId = await insertAndGetId("users", {
      username: "wave7admin",
      password: hashPassword("Wave7Pass#2026"),
      role: "admin",
      accountEnabled: true,
      canAddRules: true,
      createdAt: nowDate(),
      updatedAt: nowDate(),
    } as any);
    const admin = await db.getUserById(adminId);
    const caller = appRouter.createCaller({
      user: admin as any,
      req: { headers: { host: "127.0.0.1:54321" }, cookies: {}, protocol: "http", secure: false } as any,
      res: { setHeader: () => undefined, clearCookie: () => undefined } as any,
      authSession: { sid: "wave7-sid", kind: "browser", cookieName: COOKIE_NAME },
    } as any);

    const token1 = "w".repeat(48);
    const h1 = await insertAndGetId("hosts", {
      userId: adminId, name: "W7-Entry", ip: "198.51.100.11", ipv4: "198.51.100.11", agentToken: token1,
      agentVersion: "2.2.210", isOnline: true, lastHeartbeat: nowDate(), createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    const h2 = await insertAndGetId("hosts", {
      userId: adminId, name: "W7-Exit", ip: "198.51.100.12", ipv4: "198.51.100.12", agentToken: "x".repeat(48),
      agentVersion: "2.2.210", isOnline: true, lastHeartbeat: nowDate(), createdAt: nowDate(), updatedAt: nowDate(),
    } as any);

    // 2a. forwardGroups.toolPreflight & create/updateFields with corrupt failoverTargets row in DB.
    const preflight = await caller.forwardGroups.toolPreflight({ hostIds: [h1, h2], forwardType: "gost" });
    assert.equal(preflight.length, 2);
    assert.equal(preflight.every((item) => item.forwardType === "gost"), true);

    const { id: groupId } = await caller.forwardGroups.create({
      name: "W7-Group",
      groupMode: "port",
      groupType: "host",
      protocol: "tcp",
      forwardType: "gost",
      members: [{ memberType: "host", hostId: h1, priority: 0, isEnabled: true }],
    });
    await executeRaw(`UPDATE "forward_groups" SET "failoverTargets" = ? WHERE "id" = ?`, ["{corrupt-json", groupId]);
    const updated = await caller.forwardGroups.updateFields({ id: groupId, name: "W7-Group-Recovered" });
    assert.equal(updated.success, true);
    assert.equal((updated.group as any)?.name, "W7-Group-Recovered");

    // 2b. Tunnel rule startSelfTest uses batched getHostsByIds cleanly across entry + exit hosts.
    const tunnelId = await insertAndGetId("tunnels", {
      userId: adminId, name: "W7-Tunnel", mode: "tls", entryHostId: h1, exitHostId: h2, listenPort: 24443,
      isEnabled: true, isRunning: true, createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    const ruleId = await insertAndGetId("forward_rules", {
      userId: adminId, hostId: h1, tunnelId, name: "W7-Rule", forwardType: "gost", protocol: "tcp",
      sourcePort: 18080, targetIp: "1.1.1.1", targetPort: 443, isEnabled: true, isRunning: true,
      createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    const selfTest = await caller.rules.startSelfTest({ ruleId });
    assert.ok(Number(selfTest.id) > 0, "batched tunnel startSelfTest must queue test cleanly");

    // 2c. agentReportRoutes traffic summary populates reportLogTimes and closeDatabase() clears it via hook.
    const app = express();
    app.use(express.json());
    app.use(agentRouter);
    const srv = await listenTemp(app);
    try {
      const env = encryptPayload({ stats: [{ ruleId, bytesIn: 512, bytesOut: 1024, connections: 1 }] }, token1);
      const res = await httpRequest(srv.port, "/api/agent/traffic", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(env),
      });
      assert.equal(res.status, 200);
      assert.ok(getAgentReportLogCacheStats().reportLogTimes >= 1, "traffic report must populate reportLogTimes");
    } finally {
      await new Promise<void>((r) => srv.server.close(() => r()));
    }

    await closeDatabase();
    assert.deepEqual(getAgentReportLogCacheStats(), { trafficLogBuckets: 0, reportLogTimes: 0 }, "closeDatabase must clear agentReportRoutes log caches");
  } finally {
    await closeDatabase();
    ENV.sqlitePath = prevSqlite;
    ENV.databaseType = prevDbType;
    ENV.databaseConfigPath = prevDbCfg;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("safety: Wave 8 multi-dialect rowDate/rowEpochSec, >400-rule getLatestForwardGroupTest sort, batched tunnel refresh & essential backup export", async () => {
  // 1. rowDate & rowEpochSec handle SQLite epoch sec, epoch ms, Date, PostgreSQL/MySQL ISO strings, and malformed inputs cleanly.
  const iso = "2026-12-16T04:00:00.000Z";
  const isoMs = Date.parse(iso);
  assert.equal(rowDate(iso).getTime(), isoMs, "ISO timestamp string must parse cleanly (not coerce via Number() to 0)");
  assert.equal(rowEpochSec(iso), Math.floor(isoMs / 1000));
  assert.equal(rowDate(1_700_000_000).getTime(), 1_700_000_000_000);
  assert.equal(rowDate("1700000000").getTime(), 1_700_000_000_000);
  assert.equal(rowDate(1_700_000_000_123).getTime(), 1_700_000_000_123);
  assert.equal(rowDate(new Date(isoMs)).getTime(), isoMs);
  assert.equal(rowDate(null).getTime(), 0);
  assert.equal(rowDate("not-a-date").getTime(), 0);
  assert.equal(rowDate(new Date(Number.NaN)).getTime(), 0);

  // 2. Live SQLite verification for >400-template getLatestForwardGroupTest, batched refreshUserForwardEndpoints, exportPanelBackup essential scope, and direct importMigrationSnapshot validation.
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-wave8-"));
  const prevSqlite = ENV.sqlitePath, prevDbType = ENV.databaseType, prevDbCfg = ENV.databaseConfigPath;
  ENV.sqlitePath = path.join(tmpDir, "wave8.sqlite");
  ENV.databaseType = "sqlite";
  ENV.databaseConfigPath = path.join(tmpDir, "db-config.json");
  await closeDatabase();
  try {
    await connectDatabase();
    await ensureDatabaseSchema();
    const adminId = await insertAndGetId("users", {
      username: "wave8admin",
      password: hashPassword("Wave8Pass#2026"),
      role: "admin",
      accountEnabled: true,
      canAddRules: true,
      createdAt: nowDate(),
      updatedAt: nowDate(),
    } as any);
    const admin = await db.getUserById(adminId);
    const caller = appRouter.createCaller({
      user: admin as any,
      req: { headers: { host: "127.0.0.1:54321" }, cookies: {}, protocol: "http", secure: false } as any,
      res: { setHeader: () => undefined, clearCookie: () => undefined } as any,
      authSession: { sid: "wave8-sid", kind: "browser", cookieName: COOKIE_NAME },
    } as any);

    const h1 = await insertAndGetId("hosts", {
      userId: adminId, name: "W8-H1", ip: "198.51.100.21", ipv4: "198.51.100.21", agentToken: "a".repeat(48),
      agentVersion: "2.2.210", isOnline: true, lastHeartbeat: nowDate(), createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    const h2 = await insertAndGetId("hosts", {
      userId: adminId, name: "W8-H2", ip: "198.51.100.22", ipv4: "198.51.100.22", agentToken: "b".repeat(48),
      agentVersion: "2.2.210", isOnline: true, lastHeartbeat: nowDate(), createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    const t1 = await insertAndGetId("tunnels", {
      userId: adminId, name: "W8-T1", mode: "tls", entryHostId: h1, exitHostId: h2, listenPort: 24501,
      isEnabled: true, isRunning: true, createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    const t2 = await insertAndGetId("tunnels", {
      userId: adminId, name: "W8-T2", mode: "tls", entryHostId: h1, exitHostId: h2, listenPort: 24502,
      isEnabled: true, isRunning: true, createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    await insertAndGetId("forward_rules", {
      userId: adminId, hostId: h1, tunnelId: t1, name: "W8-R1", forwardType: "gost", protocol: "tcp",
      sourcePort: 19001, targetIp: "1.1.1.1", targetPort: 443, isEnabled: true, isRunning: true, createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    await insertAndGetId("forward_rules", {
      userId: adminId, hostId: h1, tunnelId: t2, name: "W8-R2", forwardType: "gost", protocol: "tcp",
      sourcePort: 19002, targetIp: "1.1.1.1", targetPort: 443, isEnabled: true, isRunning: true, createdAt: nowDate(), updatedAt: nowDate(),
    } as any);

    // 2a. Batched refreshUserForwardEndpoints clears isRunning across all user tunnels.
    await refreshUserForwardEndpoints(adminId, "wave8-batch-refresh");
    assert.equal(Boolean((await db.getTunnelById(t1))?.isRunning), false);
    assert.equal(Boolean((await db.getTunnelById(t2))?.isRunning), false);

    // 2b. getLatestForwardGroupTest with >400 template rules picks newest updatedAt across chunks.
    const fgId = await insertAndGetId("forward_groups", {
      userId: adminId, name: "W8-BigGroup", groupMode: "port", groupType: "host", forwardType: "gost", protocol: "tcp",
      sourcePort: 1, targetIp: "0.0.0.0", targetPort: 1, isEnabled: true, createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    let firstTplId = 0, lastTplId = 0;
    await db.withDatabaseTransaction(async () => {
      for (let i = 0; i < 405; i += 1) {
        const rid = await insertAndGetId("forward_rules", {
          userId: adminId, hostId: h1, forwardGroupId: fgId, isForwardGroupTemplate: true,
          name: `W8-Tpl-${i}`, forwardType: "gost", protocol: "tcp", sourcePort: 20000 + i,
          targetIp: "1.1.1.1", targetPort: 443, isEnabled: true, pendingDelete: false, createdAt: nowDate(), updatedAt: nowDate(),
        } as any);
        if (i === 0) firstTplId = rid;
        lastTplId = rid;
      }
    });
    const olderSec = Math.floor(Date.now() / 1000) - 120;
    const newerSec = olderSec + 60;
    await insertAndGetId("forward_tests", {
      ruleId: firstTplId, hostId: h1, userId: adminId, status: "success", listenOk: true, targetReachable: true, forwardOk: true,
      message: "older-chunk1", createdAt: olderSec, updatedAt: olderSec,
    } as any);
    const newerTestId = await insertAndGetId("forward_tests", {
      ruleId: lastTplId, hostId: h1, userId: adminId, status: "success", listenOk: true, targetReachable: true, forwardOk: true,
      message: "newer-chunk2", createdAt: newerSec, updatedAt: newerSec,
    } as any);
    const latestTest = await db.getLatestForwardGroupTest(fgId, { includeActive: false });
    assert.equal(Number(latestTest?.id), newerTestId, "multi-chunk getLatestForwardGroupTest must return newest test across >400 templates");

    // 2c. exportPanelBackup exports essential scope directly without loading/retaining omitted history tables.
    await insertAndGetId("host_metrics", { hostId: h1, cpuUsage: 12, memoryUsage: 34, recordedAt: nowDate() } as any);
    const backup = await caller.system.exportPanelBackup({ password: "" });
    const parsedBackup = JSON.parse(backup.content);
    assert.equal(parsedBackup.snapshot.dataScope, "essential");
    assert.equal(parsedBackup.snapshot.tables.host_metrics, undefined);
    assert.equal(parsedBackup.snapshot.tables.traffic_stats, undefined);

    // 2d. Direct importMigrationSnapshot rejects malformed & prototype-polluting snapshots before writing to DB.
    await assert.rejects(() => importMigrationSnapshot({ version: 1, exportedAt: Date.now(), tables: { users: "bad" as any } }), /迁移数据格式无效/);
    await assert.rejects(() => importMigrationSnapshot({ version: 1, exportedAt: Date.now(), tables: JSON.parse('{"__proto__":[]}') }), /迁移数据格式无效/);
  } finally {
    await closeDatabase();
    ENV.sqlitePath = prevSqlite;
    ENV.databaseType = prevDbType;
    ENV.databaseConfigPath = prevDbCfg;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("safety: Wave 9 batched multi-user linkAccessView scope isolation, batched /api/agent/tcping & bounded LookingGlass report caps", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-wave9-"));
  const prevSqlite = ENV.sqlitePath, prevDbType = ENV.databaseType, prevDbCfg = ENV.databaseConfigPath;
  ENV.sqlitePath = path.join(tmpDir, "wave9.sqlite");
  ENV.databaseType = "sqlite";
  ENV.databaseConfigPath = path.join(tmpDir, "db-config.json");
  await closeDatabase();
  try {
    await connectDatabase();
    await ensureDatabaseSchema();
    const adminId = await insertAndGetId("users", {
      username: "wave9admin", password: hashPassword("Wave9Pass#2026"), role: "admin", accountEnabled: true, canAddRules: true, createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    const u1 = await insertAndGetId("users", {
      username: "wave9u1", password: hashPassword("Wave9Pass#2026"), role: "user", accountEnabled: true, canAddRules: true, createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    const u2 = await insertAndGetId("users", {
      username: "wave9u2", password: hashPassword("Wave9Pass#2026"), role: "user", accountEnabled: true, canAddRules: true, createdAt: nowDate(), updatedAt: nowDate(),
    } as any);

    const token1 = "q".repeat(48);
    const h1 = await insertAndGetId("hosts", {
      userId: adminId, name: "W9-H1", ip: "198.51.100.31", ipv4: "198.51.100.31", agentToken: token1,
      agentVersion: "2.2.210", isOnline: true, lastHeartbeat: nowDate(), createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    const h2 = await insertAndGetId("hosts", {
      userId: adminId, name: "W9-H2", ip: "198.51.100.32", ipv4: "198.51.100.32", agentToken: "z".repeat(48),
      agentVersion: "2.2.210", isOnline: true, lastHeartbeat: nowDate(), createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    await db.setUserHostPermissions(u1, [h1]);
    await db.setUserHostPermissions(u2, [h2]);

    const t1 = await insertAndGetId("tunnels", {
      userId: adminId, name: "W9-T1", mode: "tls", entryHostId: h1, exitHostId: h2, listenPort: 24601,
      isEnabled: true, isRunning: true, createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    const t2 = await insertAndGetId("tunnels", {
      userId: adminId, name: "W9-T2", mode: "tls", entryHostId: h1, exitHostId: h2, listenPort: 24602,
      isEnabled: true, isRunning: true, createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    const tRev = await insertAndGetId("tunnels", {
      userId: u1, name: "W9-TRev", mode: "tls", entryHostId: h1, exitHostId: h2, listenPort: 24603,
      connectionDirection: "reverse", isEnabled: true, isRunning: true, createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    await db.setUserTunnelPermissions(u1, [t1]);
    await db.setUserTunnelPermissions(u2, [t2]);

    // 1. Batched loadLinkAccessScopesBatch matches single-user scopes with zero cross-tenant leakage & reverse-tunnel exclusion.
    clearLinkAccessScopeCache();
    const batched = await loadLinkAccessScopesBatch([u1, u2]);
    const singleU1 = await getLinkAccessScope({ id: u1, role: "user" });
    const singleU2 = await getLinkAccessScope({ id: u2, role: "user" });
    assert.deepEqual([...batched.get(u1)!.hostIds].sort(), [...singleU1!.hostIds].sort());
    assert.deepEqual([...batched.get(u2)!.hostIds].sort(), [...singleU2!.hostIds].sort());
    assert.equal(batched.get(u1)!.useHostIds?.has(h1), true);
    assert.equal(batched.get(u1)!.useHostIds?.has(h2), false, "u1 must not inherit u2's host permission");
    assert.equal(batched.get(u1)!.useTunnelIds?.has(t1), true);
    assert.equal(batched.get(u1)!.useTunnelIds?.has(t2), false, "u1 must not inherit u2's tunnel permission");
    assert.equal(batched.get(u1)!.useTunnelIds?.has(tRev), false, "reverse tunnel must be excluded for non-admin scope");
    assert.equal(batched.get(u2)!.useHostIds?.has(h2), true);
    assert.equal(batched.get(u2)!.useHostIds?.has(h1), false, "u2 must not inherit u1's host permission");

    // 2. gateForwardRulesForRuntime batches multi-user + >1,000 userIds cleanly without SQLite param overflow.
    clearLinkAccessScopeCache();
    const extraRules = Array.from({ length: 1050 }, (_, i) => ({ id: 1000 + i, userId: 5000 + i, hostId: h1, isEnabled: true }));
    const gated = await gateForwardRulesForRuntime([
      { id: 1, userId: u1, hostId: h1, isEnabled: true },
      { id: 2, userId: u1, hostId: h2, isEnabled: true },
      { id: 3, userId: u2, hostId: h2, isEnabled: true },
      { id: 4, userId: u2, hostId: h1, isEnabled: true },
      { id: 5, userId: u1, hostId: h1, tunnelId: t1, isEnabled: true },
      { id: 6, userId: u1, hostId: h1, tunnelId: t2, isEnabled: true },
      ...extraRules,
    ]);
    assert.equal(gated.find((r) => r.id === 1)?.isEnabled, true);
    assert.equal(gated.find((r) => r.id === 2)?.isEnabled, false);
    assert.equal(gated.find((r) => r.id === 3)?.isEnabled, true);
    assert.equal(gated.find((r) => r.id === 4)?.isEnabled, false);
    assert.equal(gated.find((r) => r.id === 5)?.isEnabled, true);
    assert.equal(gated.find((r) => r.id === 6)?.isEnabled, false);
    assert.equal(gated.find((r) => r.id === 1000)?.isEnabled, false);

    // 3. Batched /api/agent/tcping & bounded /api/agent/looking-glass-result payload caps.
    const r1 = await insertAndGetId("forward_rules", {
      userId: adminId, hostId: h1, tunnelId: t1, name: "W9-R1", forwardType: "gost", protocol: "tcp",
      sourcePort: 21001, targetIp: "1.1.1.1", targetPort: 443, isEnabled: true, isRunning: true, createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    const r2 = await insertAndGetId("forward_rules", {
      userId: adminId, hostId: h1, tunnelId: t2, name: "W9-R2", forwardType: "gost", protocol: "tcp",
      sourcePort: 21002, targetIp: "8.8.8.8", targetPort: 443, isEnabled: true, isRunning: true, createdAt: nowDate(), updatedAt: nowDate(),
    } as any);

    const app = express();
    app.use(express.json({ limit: "2mb" }));
    app.use(agentRouter);
    const srv = await listenTemp(app);
    try {
      const tcpingEnv = encryptPayload({
        force: true,
        tunnels: [
          { tunnelId: t1, latencyMs: 18, isTimeout: false, targetPort: 24601 },
          { tunnelId: t2, latencyMs: 26, isTimeout: false, targetPort: 24602 },
        ],
        results: [
          { ruleId: r1, latencyMs: 22, isTimeout: false, method: "tcp", sourcePort: 21001, targetPort: 443 },
          { ruleId: r2, latencyMs: 31, isTimeout: false, method: "tcp", sourcePort: 21002, targetPort: 443 },
        ],
      }, token1);
      const tcpingRes = await httpRequest(srv.port, "/api/agent/tcping", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(tcpingEnv),
      });
      assert.equal(tcpingRes.status, 200);
      const latestTunnels = await db.getLatestTunnelLatencies([t1, t2]);
      assert.equal(latestTunnels.get(t1)?.latencyMs, 18);
      assert.equal(latestTunnels.get(t2)?.latencyMs, 26);

      const { task: lgTask } = enqueueLookingGlassAgentTask(h1, {
        method: "ping",
        target: "1.1.1.1",
        resolvedAddress: "1.1.1.1",
        resolvedAddresses: ["1.1.1.1"],
        family: 4,
      });
      const lgEnv = encryptPayload({
        result: {
          taskId: lgTask.taskId,
          method: "ping",
          target: "1.1.1.1",
          resolvedAddresses: Array.from({ length: 100 }, (_, i) => `203.0.113.${i + 1}`),
          output: "A".repeat(300_000),
          exitCode: 0,
          durationMs: 12,
        },
      }, token1);
      const lgRes = await httpRequest(srv.port, "/api/agent/looking-glass-result", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(lgEnv),
      });
      assert.equal(lgRes.status, 200);
      const lgState = getLookingGlassAgentTaskStatus(h1, lgTask.taskId);
      assert.ok(lgState, "looking-glass task state must exist");
      assert.ok((lgState!.resolvedAddresses?.length ?? 0) <= 64, "resolvedAddresses must be capped at 64");
      assert.ok((lgState!.output?.length ?? 0) <= 256 * 1024, "looking-glass output must be capped at 256 KiB");
    } finally {
      await new Promise<void>((r) => srv.server.close(() => r()));
    }
  } finally {
    await closeDatabase();
    ENV.sqlitePath = prevSqlite;
    ENV.databaseType = prevDbType;
    ENV.databaseConfigPath = prevDbCfg;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("safety: Wave 10 SSE caps/slow-client eviction, task-map timer & DB close cleanup, lazy crypto sweep, and DB health monitor stop guard", async () => {
  const mkRes = (backpressured = false) => {
    const listeners = new Map<string, Set<Function>>();
    return {
      destroyed: false,
      writableEnded: false,
      ended: false,
      once(ev: string, fn: Function) { (listeners.get(ev) || (listeners.set(ev, new Set()), listeners.get(ev)!)).add(fn); },
      removeListener(ev: string, fn: Function) { listeners.get(ev)?.delete(fn); },
      write() { return !backpressured; },
      destroy() { this.destroyed = true; },
      end() { this.ended = true; this.writableEnded = true; },
      listenerCount(ev: string) { return listeners.get(ev)?.size || 0; },
    } as any;
  };

  // 1. SSE global client cap, slow-client backlog eviction, heartbeat bucket ceiling, and close cleanup.
  closeAllAgentEventClients();
  setAgentEventLimitsForTest({ maxClients: 2, maxPendingBytes: 1200 });
  try {
    const r1 = mkRes(false), r2 = mkRes(false), r3 = mkRes(false);
    const h1 = registerAgentEventClient(810_001, "tok-1", r1, { heartbeatIntervalMs: 25_000 });
    const h2 = registerAgentEventClient(810_002, "tok-2", r2, { heartbeatIntervalMs: 25_000 });
    const h3 = registerAgentEventClient(810_003, "tok-3", r3, { heartbeatIntervalMs: 25_000 });
    assert.equal(getAgentEventQueueStats().clients, 2, "global SSE client cap must reject overflow when all clients are healthy");
    assert.equal(h3.writeEvent("ping", {}), false);
    assert.equal(r3.ended, true);
    h1.close(); h2.close();

    // Slow backpressured hog is evicted to make room for a healthy client's queued frame under global backlog cap.
    const slowRes = mkRes(true), peerRes = mkRes(true);
    const slowH = registerAgentEventClient(810_010, "tok-slow", slowRes, { heartbeatIntervalMs: 25_000 });
    const peerH = registerAgentEventClient(810_011, "tok-peer", peerRes, { heartbeatIntervalMs: 25_000 });
    assert.equal(slowH.writeEvent("init", { pad: "x" }), true);
    assert.equal(slowH.writeEvent("hog", { pad: "A".repeat(450) }), true);
    assert.equal(peerH.writeEvent("init", { pad: "y" }), true);
    assert.equal(peerH.writeEvent("ok", { pad: "B".repeat(200) }), true, "innocent peer must survive by evicting slower backpressured hog");
    assert.equal(slowRes.destroyed, true, "slow backlog hog must be destroyed");
    assert.equal(peerRes.destroyed, false);
    peerH.close();
    assert.equal(getAgentEventQueueStats().pendingBytes, 0);

    // Heartbeat bucket count stays strictly bounded at <= 64 even with 80 distinct requested intervals.
    setAgentEventLimitsForTest({ maxClients: 200, maxPendingBytes: 32 * 1024 * 1024 });
    for (let i = 0; i < 80; i += 1) registerAgentEventClient(820_000 + i, `tok-hb-${i}`, mkRes(false), { heartbeatIntervalMs: 5_000 + i * 17 });
    assert.ok(getAgentEventHeartbeatTimerCount() <= 64, `heartbeat buckets must be bounded at <= 64 (got ${getAgentEventHeartbeatTimerCount()})`);
    await closeDatabase();
    assert.equal(getAgentEventQueueStats().clients, 0, "DB close hook must close active SSE clients");
    assert.equal(getAgentEventHeartbeatTimerCount(), 0, "DB close hook must stop SSE heartbeat timers");
    assert.equal(getAgentEventQueueStats().pendingBytes, 0);
  } finally {
    setAgentEventLimitsForTest();
    closeAllAgentEventClients();
  }

  // 2. LookingGlass task queue cleanup, duplicate completion rejection, and lazy sweep timer stop.
  const { task: lgTask } = enqueueLookingGlassAgentTask(830_001, {
    method: "ping", target: "1.1.1.1", resolvedAddress: "1.1.1.1", resolvedAddresses: ["1.1.1.1"], family: 4,
  });
  assert.equal(getLookingGlassCacheStats().sweepTimerActive, true);
  assert.equal(hasQueuedLookingGlassAgentTasks(830_001), true);
  const donePayload = {
    taskId: lgTask.taskId, method: "ping" as const, target: "1.1.1.1", resolvedAddress: "1.1.1.1", resolvedAddresses: ["1.1.1.1"],
    output: "ok", exitCode: 0, timedOut: false, durationMs: 5, startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(),
  };
  assert.equal(completeLookingGlassAgentTask(830_001, donePayload), true);
  assert.equal(hasQueuedLookingGlassAgentTasks(830_001), false, "completing a task must remove it from pending host queue");
  assert.equal(completeLookingGlassAgentTask(830_001, { ...donePayload, output: "mutated" }), false, "duplicate terminal completion must be rejected");
  assert.equal(getLookingGlassAgentTaskStatus(830_001, lgTask.taskId)?.output, "ok");
  assert.ok(pruneLookingGlassAgentTaskStates(Date.now() + 20 * 60_000) >= 1);
  assert.equal(getLookingGlassCacheStats().states, 0);
  assert.equal(getLookingGlassCacheStats().sweepTimerActive, false);

  // 3. LinkSpeed tracked cleanupTimer cancellation on early stop & lazy sweep stop after TTL prune.
  clearHostPortReservationsForTest();
  const portRes = tryReserveHostPort(840_001, 45123, "tcp");
  assert.ok(portRes);
  const lsJob = createLinkSpeedJob(1, {
    resourceType: "tunnel", resourceId: 1, name: "W10-LS", protocol: "tcp", duration: 5, rateMbps: 100,
  }, {
    sourceHostId: 840_001, target: "127.0.0.1:45123",
    route: [{ hostId: 840_001, name: "H1", transport: "tcp", agentVersion: "2.3.0" }],
    hosts: new Map([[840_001, []]]),
    reservations: [portRes!],
    limitMbps: 100,
  }, "ls-tok-w10");
  assert.equal(getLinkSpeedCacheStats().sweepTimerActive, true);
  assert.deepEqual(reservedHostPorts(840_001, "tcp"), [45123]);
  cancelLinkSpeedJob(lsJob.id, { id: 1, role: "admin" });
  const stopTasks = takeLinkSpeedTasks(840_001).filter((t) => t.op === "stop");
  assert.equal(stopTasks.length, 1);
  assert.equal(reportLinkSpeedTask(840_001, { jobId: lsJob.id, taskId: stopTasks[0].taskId, state: "stopped" }), true);
  assert.deepEqual(reservedHostPorts(840_001, "tcp"), [], "stopped link-speed job must release reserved ports immediately");
  pruneLinkSpeedTasks(Date.now() + 2 * 3_600_000);
  assert.equal(getLinkSpeedCacheStats().jobs, 0);
  assert.equal(getLinkSpeedCacheStats().sweepTimerActive, false);

  // 4. agentCrypto lazy sweep timer starts on replay insert and stops on cache reset.
  resetAgentCryptoCaches();
  assert.equal(getAgentCryptoCacheStats().sweepTimerActive, false);
  const cryptoEnv = encryptPayload({ wave: 10 }, "k".repeat(48));
  rememberEncryptedEnvelope(cryptoEnv);
  assert.equal(getAgentCryptoCacheStats().sweepTimerActive, true);
  resetAgentCryptoCaches();
  assert.equal(getAgentCryptoCacheStats().sweepTimerActive, false);

  // 5. startDatabaseHealthMonitor guards against post-stop onReady and handles invalid intervalMs safely.
  let resolveInit!: (v: { ready: boolean }) => void;
  let onReadyCalled = 0;
  const mon = startDatabaseHealthMonitor({
    initialized: false,
    intervalMs: -10,
    readConfig: () => ({ type: "sqlite", sqlite: { path: ":memory:" } } as any),
    probe: async () => undefined,
    initialize: () => new Promise((r) => { resolveInit = r; }),
    onReady: () => { onReadyCalled += 1; },
  });
  const checkPromise = mon.check();
  await new Promise((r) => setTimeout(r, 10));
  mon.stop();
  resolveInit({ ready: true });
  await checkPromise;
  assert.equal(onReadyCalled, 0, "stop() while initialize() is in flight must suppress post-stop onReady()");
});

test("safety: Wave 11 auth/captcha/gate flood bounds, lazy timers, DB close hooks, and rollout concurrency/halt", async () => {
  // 1. authRateLimit & authCaptcha lazy timers, bounded username keys, and DB close cleanup.
  clearAuthRateLimitStateForTests();
  authCaptcha.clearForTest();
  assert.equal(hasAuthRateLimitPruneTimerForTests(), false);
  assert.equal(authCaptcha.hasActivePruneTimerForTest(), false);

  const hugeUser = "u".repeat(16_384);
  const key = getAuthAttemptKey("203.0.113.9", hugeUser);
  assert.ok(key.length < 128, `oversized username key must be hashed/bounded (got len=${key.length})`);
  const t0 = Date.now();
  for (let i = 0; i < 8; i += 1) recordAuthFailure("203.0.113.9", hugeUser, t0 + i);
  assert.equal(hasAuthRateLimitPruneTimerForTests(), true);
  assert.equal(authRateLimitState("203.0.113.9", hugeUser, t0 + 100).limited, true);
  pruneAuthRateLimitState(t0 + 60 * 60_000);
  assert.equal(authRateLimitStoreSizesForTests().failures, 0);
  assert.equal(hasAuthRateLimitPruneTimerForTests(), false, "empty authRateLimit must stop lazy prune timer");

  const capSvc = new AuthCaptchaService({ maxChallenges: 4, maxRateLimitKeys: 8, maxTurnstileReplayKeys: 4 });
  for (let i = 0; i < 10; i += 1) capSvc.createLocalChallenge("slider", `198.51.100.${i + 1}`, "login", "slider", t0);
  assert.ok(capSvc.stateSizesForTest().challenges <= 4);
  assert.ok(capSvc.stateSizesForTest().refreshTimestamps <= 8);
  assert.equal(capSvc.hasActivePruneTimerForTest(), true);
  capSvc.pruneExpired(t0 + 60 * 60_000);
  assert.equal(capSvc.hasActivePruneTimerForTest(), false, "empty AuthCaptchaService must stop lazy prune timer");

  authCaptcha.recordLoginFailure("198.51.100.1", hugeUser, t0);
  assert.equal(authCaptcha.hasActivePruneTimerForTest(), true);
  await closeDatabase();
  assert.equal(authCaptcha.stateSizesForTest().loginFailures, 0, "DB close hook must clear authCaptcha state");
  assert.equal(authCaptcha.hasActivePruneTimerForTest(), false);

  // 2. agentAuthChallenge lazy timer & future-timestamp cleanupAt anti-wedge guard.
  resetAgentAuthChallengesForTests();
  assert.equal(getAgentAuthChallengeStats().sweepTimerActive, false);
  const futureT = 500_000_000;
  const chFuture = issueAgentAuthChallenge(futureT);
  assert.equal(consumeAgentAuthChallenge(chFuture, futureT), true);
  assert.equal(getAgentAuthChallengeStats().sweepTimerActive, true);
  const chEarly = issueAgentAuthChallenge(10_000);
  assert.equal(consumeAgentAuthChallenge(chEarly, 10_000), true);
  // Advancing past VALIDITY_MS + CLEANUP_INTERVAL_MS from 10_000 must still prune chEarly even though futureT was seen earlier!
  const chLater = issueAgentAuthChallenge(700_000);
  assert.equal(consumeAgentAuthChallenge(chLater, 700_000), true);
  assert.equal(getAgentAuthChallengeStats().consumed, 2, "future timestamp must not wedge monotonic challenge cleanup");
  resetAgentAuthChallengesForTests();
  assert.equal(getAgentAuthChallengeStats().sweepTimerActive, false);

  // 3. agentAuth oversized credential fast rejection before any DB scan.
  await assert.rejects(
    () => resolveAgentTokenFromAuthorization({ method: "POST", path: "/api/sync", headers: { authorization: `Bearer ${"x".repeat(300)}` } } as any),
    /Invalid Agent auth proof/,
  );
  const hugeSigned = await resolveAgentTokenFromAuthorization({ method: "POST", path: "/api/sync", headers: { authorization: `Bearer v2.${"a".repeat(600)}` } } as any);
  assert.equal(hugeSigned, null);

  // 4. AgentHeartbeatGate waiting queue hard cap & expired waiter pruning.
  let gateNow = 100_000;
  const hbGate = new AgentHeartbeatGate(5_000, () => gateNow, 1, 10_000, 3);
  const rel1 = hbGate.tryAcquire(1);
  assert.ok(rel1);
  for (let id = 2; id <= 10; id += 1) assert.equal(hbGate.tryAcquire(id), null);
  assert.equal(hbGate.waitingSize(), 3, "waiting queue must stay strictly capped at maxWaiting");
  gateNow += 15_000;
  assert.equal(hbGate.tryAcquire(99), null);
  assert.equal(hbGate.waitingSize(), 1, "expired waiters must be pruned cleanly when full");
  rel1!();

  // 5. AgentProbeCounterReportGate inline TTL expiry, idempotent commit, and DB close cleanup.
  const pcGate = new AgentProbeCounterReportGate(16, 1_000);
  const rowA = { hostId: 1, kind: "rule" as const, refId: 10, probeKey: "k".repeat(300), epoch: "ep-1", totalCount: 5, totalSuccesses: 5, batchCount: 5, batchSuccesses: 5 };
  const p1 = pcGate.plan([rowA], false, 10_000);
  assert.equal(p1.rows.length, 1);
  p1.commit();
  p1.commit();
  assert.equal(pcGate.size(), 1);
  // Within TTL: same count suppressed.
  assert.equal(pcGate.plan([rowA], false, 10_500).rows.length, 0);
  // Past TTL (even before 60s periodic prune): inline expiry must NOT resurrect expired entry!
  assert.equal(pcGate.plan([rowA], false, 12_000).rows.length, 1);
  agentProbeCounterReportGate.plan([rowA], false, 10_000).commit();
  assert.ok(agentProbeCounterReportGate.size() >= 1);
  await closeDatabase();
  assert.equal(agentProbeCounterReportGate.size(), 0, "DB close hook must clear agentProbeCounterReportGate");

  // 6. AgentUpgradeRolloutManager: concurrent startRollout dedup, persistent wave error halt (no infinite loop), per-host error isolation, and DB close cleanup.
  {
    const mgr = new AgentUpgradeRolloutManager();
    let accelRelease!: () => void;
    let accelCalls = 0;
    const timers: Array<{ cb: () => void; cleared: boolean }> = [];
    const setTimer = ((cb: () => void) => { const h = { cb, cleared: false }; timers.push(h); return h as any; }) as typeof setTimeout;
    const clearTimer = ((h: any) => { if (h) h.cleared = true; }) as typeof clearTimeout;
    const baseHosts = [1, 2, 3].map((id) => ({ id, name: `n-${id}`, isOnline: true, agentVersion: "0.0.7", agentUpgradeRequested: false }));
    const planned = planAgentUpgradeWaves(baseHosts, 1_000, 2, 1_000);

    // Concurrent startRollout calls overlapping on the same hosts must NOT stack two active rollouts.
    const r1Promise = mgr.startRollout({
      planned, targetVersion: "0.0.8", releaseVersion: "0.0.8",
      deps: {
        getHostById: async (id) => ({ ...baseHosts[id - 1], agentVersion: "0.0.8" }),
        requestHostAgentUpgrade: async () => undefined,
        clearHostAgentUpgradeRequest: async () => undefined,
        pushAgentUpgrade: () => true,
        readGithubAccelerator: () => new Promise((res) => { accelCalls += 1; accelRelease = () => res({ enabled: false, url: "" }); }),
        setTimer, clearTimer, pollIntervalMs: 100, canaryTimeoutMs: 1_000, waveIntervalMs: 100,
      },
    });
    await new Promise((r) => setImmediate(r));
    assert.equal(accelCalls, 1);
    await mgr.startRollout({
      planned, targetVersion: "0.0.9", releaseVersion: "0.0.9",
      deps: {
        getHostById: async (id) => ({ ...baseHosts[id - 1], agentVersion: "0.0.9" }),
        requestHostAgentUpgrade: async () => undefined,
        clearHostAgentUpgradeRequest: async () => undefined,
        pushAgentUpgrade: () => true,
        readGithubAccelerator: async () => ({ enabled: false, url: "" }),
        setTimer, clearTimer, pollIntervalMs: 100, canaryTimeoutMs: 1_000, waveIntervalMs: 100,
      },
    });
    accelRelease();
    await r1Promise;
    assert.equal(mgr.activeCount(), 1, "concurrent overlapping startRollout calls must leave at most 1 active rollout");
    mgr.clearAll();

    // Persistent readGithubAccelerator failure during dispatching-waves must halt after 5 consecutive errors instead of spinning forever.
    const errTimers: Array<{ cb: () => void; cleared: boolean }> = [];
    const haltedCleared: number[] = [];
    let readCount = 0;
    await mgr.startRollout({
      planned, targetVersion: "0.0.8", releaseVersion: "0.0.8",
      deps: {
        getHostById: async (id) => ({ id, name: `n-${id}`, isOnline: true, agentVersion: id === 1 ? "0.0.8" : "0.0.7", agentUpgradeRequested: false }),
        requestHostAgentUpgrade: async () => undefined,
        clearHostAgentUpgradeRequest: async (id) => { haltedCleared.push(id); },
        pushAgentUpgrade: () => true,
        readGithubAccelerator: async () => { readCount += 1; if (readCount > 1) throw new Error("db-down"); return { enabled: false, url: "" }; },
        setTimer: ((cb: () => void) => { const h = { cb, cleared: false }; errTimers.push(h); return h as any; }) as typeof setTimeout,
        clearTimer: ((h: any) => { if (h) h.cleared = true; }) as typeof clearTimeout,
        pollIntervalMs: 100, canaryTimeoutMs: 60_000, waveIntervalMs: 100,
      },
    });
    for (let step = 0; step < 10; step += 1) {
      const next = errTimers.find((t) => !t.cleared);
      if (!next) break;
      next.cleared = true;
      next.cb();
      await new Promise((r) => setImmediate(r));
      await new Promise((r) => setImmediate(r));
    }
    assert.equal(mgr.activeCount(), 0, "persistent wave dispatch errors must halt rollout instead of looping infinitely");
    assert.ok(haltedCleared.includes(2) && haltedCleared.includes(3), "halted wave hosts must have upgrade flags cleared");

    // Per-host error inside a wave must not abort the remaining healthy host in that wave.
    const waveTimers: Array<{ cb: () => void; cleared: boolean }> = [];
    const pushedWave: number[] = [];
    await mgr.startRollout({
      planned, targetVersion: "0.0.8", releaseVersion: "0.0.8",
      deps: {
        getHostById: async (id) => ({ id, name: `n-${id}`, isOnline: true, agentVersion: id === 1 ? "0.0.8" : "0.0.7", agentUpgradeRequested: false }),
        requestHostAgentUpgrade: async (id) => { if (id === 2) throw new Error("host-2-db-err"); },
        clearHostAgentUpgradeRequest: async () => undefined,
        pushAgentUpgrade: (id) => { pushedWave.push(id); return true; },
        readGithubAccelerator: async () => ({ enabled: false, url: "" }),
        setTimer: ((cb: () => void) => { const h = { cb, cleared: false }; waveTimers.push(h); return h as any; }) as typeof setTimeout,
        clearTimer: ((h: any) => { if (h) h.cleared = true; }) as typeof clearTimeout,
        pollIntervalMs: 100, canaryTimeoutMs: 60_000, waveIntervalMs: 100,
      },
    });
    const wNext = waveTimers.find((t) => !t.cleared)!;
    wNext.cleared = true; wNext.cb();
    await new Promise((r) => setImmediate(r));
    await new Promise((r) => setImmediate(r));
    assert.ok(pushedWave.includes(3), "failure on host 2 must not drop healthy host 3 in the same wave");

    // Global agentUpgradeRolloutManager clears active rollouts on DB close.
    await agentUpgradeRolloutManager.startRollout({
      planned, targetVersion: "0.0.8", releaseVersion: "0.0.8",
      deps: {
        getHostById: async (id) => baseHosts[id - 1],
        requestHostAgentUpgrade: async () => undefined,
        clearHostAgentUpgradeRequest: async () => undefined,
        pushAgentUpgrade: () => true,
        readGithubAccelerator: async () => ({ enabled: false, url: "" }),
        pollIntervalMs: 60_000, canaryTimeoutMs: 120_000, waveIntervalMs: 60_000,
      },
    });
    assert.equal(agentUpgradeRolloutManager.activeCount(), 1);
    await closeDatabase();
    assert.equal(agentUpgradeRolloutManager.activeCount(), 0, "DB close hook must clear active upgrade rollouts");
  }

  // 7. startPanelUrlRollout concurrent invocation: slower older call must NOT clobber newer rollout.
  clearPanelUrlRollout();
  const pushedTargets: string[] = [];
  let releaseFirst!: (hosts: any[]) => void;
  try {
    const slowFirst = startPanelUrlRollout({
      targetPanelUrl: "https://stale.example.com",
      loadHosts: () => new Promise((res) => { releaseFirst = res; }),
      timeoutMs: 30_000,
      pushPanelUrl: (_hid, p) => { pushedTargets.push(p.targetPanelUrl); return true; },
      pushRefresh: () => true,
      log: () => {},
    });
    await new Promise((r) => setImmediate(r));
    const fastSecond = await startPanelUrlRollout({
      targetPanelUrl: "https://fresh.example.com",
      hosts: [{ id: 1, name: "H1", isOnline: true }],
      timeoutMs: 30_000,
      pushPanelUrl: (_hid, p) => { pushedTargets.push(p.targetPanelUrl); return true; },
      pushRefresh: () => true,
      log: () => {},
    });
    assert.equal(fastSecond.targetPanelUrl, "https://fresh.example.com");
    releaseFirst([{ id: 1, name: "H1", isOnline: true }]);
    await slowFirst;
    assert.equal(getPanelUrlRolloutStatus().targetPanelUrl, "https://fresh.example.com", "slower stale startPanelUrlRollout must not overwrite newer rollout");
    assert.deepEqual(pushedTargets, ["https://fresh.example.com"], "slower stale startPanelUrlRollout must not push stale URL to agents");
  } finally {
    clearPanelUrlRollout();
  }
});

test("safety: Wave 12 queryCache/summary clock-jump & bytes, keyedTaskLock exact depth, RuleTaskQueue/HostNetworkLive DB close, and retention guards", async () => {
  // 1. queryCache: backward clock jump does not wedge nextPruneAt or retryAt; NaN/negative sizeOf never corrupts bytes.
  let qcNow = 100_000;
  const qc = createQueryCache({
    maxEntries: 10, maxBytes: 1024, retryMs: 500, now: () => qcNow,
    sizeOf: (v) => (v === "nan" ? Number.NaN : v === "neg" ? -50 : 20),
  });
  await qc.get("k-nan", { ttlMs: 100, staleMs: 100 }, async () => "nan");
  await qc.get("k-neg", { ttlMs: 100, staleMs: 100 }, async () => "neg");
  assert.ok(Number.isFinite(qc.bytes()) && qc.bytes() >= 0, "NaN/negative sizeOf must never corrupt bytes()");
  // Trigger nextPruneAt at qcNow=100_000 (+1000 => 101_000), then jump clock backward to 10_000 and verify stale pruning still works.
  qcNow = 100_500;
  await qc.get("k-expire", { ttlMs: 100, staleMs: 100 }, async () => "ok");
  qcNow = 50_000;
  await qc.get("k-other", { ttlMs: 500, staleMs: 500 }, async () => "ok2");
  // Set retryAt at 50_000, jump backward to 10_000, and verify stale retry is NOT wedged.
  qcNow = 50_600;
  let retryCalls = 0;
  await qc.get("k-other", { ttlMs: 500, staleMs: 500 }, async () => { retryCalls += 1; throw new Error("boom"); });
  await new Promise((r) => setImmediate(r));
  qcNow = 10_000;
  await qc.get("k-other", { ttlMs: 500, staleMs: 500 }, async () => { retryCalls += 1; return "recovered"; });
  await new Promise((r) => setImmediate(r));
  assert.ok(retryCalls >= 2, "backward clock jump must not wedge stale retryAt");
  qc.clear();
  assert.equal(qc.size(), 0);
  assert.equal(qc.bytes(), 0);

  // 2. backgroundSummaryCache & dashboardSummaryRefresh: backward clock jump recovery + clear() disarms timer cleanly.
  let bgNow = 500_000;
  let loads = 0;
  const bg = createBackgroundSummaryCache({ now: () => bgNow, refreshMs: 10_000, idleMs: 60_000 });
  await bg.get("1:stats", async () => ({ n: ++loads }));
  // Jump clock backward 1 hour: nextWakeDelayMs must stay bounded (<= refreshMs) and refreshDue must still refresh!
  bgNow = 100_000;
  const delayAfterJump = bg.nextWakeDelayMs();
  assert.ok(delayAfterJump !== null && delayAfterJump <= 10_000, `backward clock jump must not inflate nextWakeDelayMs (got ${delayAfterJump})`);
  const res = await bg.refreshDue(50);
  assert.equal(res.refreshed, 1, "backward clock jump must not wedge backgroundSummaryCache refreshDue");
  bg.clear();
  assert.equal(bg.nextWakeDelayMs(), null, "clear() must reset completed/failed counters so nextWakeDelayMs returns null");

  const stopRefresh = startDashboardSummaryRefresh();
  try {
    dashboardSummaries.clear(); operationsSummaries.clear();
    await dashboardSummaries.get("99:test", async () => ({ ok: true }));
    assert.equal(isDashboardSummaryRefreshTimerArmed(), true);
    await closeDatabase();
    assert.equal(isDashboardSummaryRefreshTimerArmed(), false, "DB close must disarm dashboardSummaryRefresh timer");
  } finally {
    stopRefresh();
  }

  // 3. keyedTaskLock: exact live depth across continuous overlapping waves & clean map removal.
  const lockKey = "wave12-depth-key";
  let maxObservedDepth = 0;
  let prevDone: Promise<void> = Promise.resolve();
  for (let i = 0; i < 10; i += 1) {
    let releaseStep!: () => void;
    const stepReady = new Promise<void>((r) => { releaseStep = r; });
    const cur = withKeyedTaskLock(lockKey, async () => {
      maxObservedDepth = Math.max(maxObservedDepth, keyedTaskDepth(lockKey));
      releaseStep();
      await new Promise((r) => setImmediate(r));
    });
    await prevDone;
    await stepReady;
    prevDone = cur;
  }
  await prevDone;
  assert.ok(maxObservedDepth <= 2, `overlapping sequential tasks must keep exact live depth <= 2 (got ${maxObservedDepth})`);
  assert.equal(keyedTaskDepth(lockKey), 0);
  assert.equal(keyedTaskMapSize(), 0);
  await withKeyedTaskLock("k".repeat(1000), async () => "ok");
  assert.equal(keyedTaskMapSize(), 0);

  // 4. RuleTaskQueue: clear() mid-drain never throws & stops lazy prune timer; DB close clears queuedRuleTasks.
  let releaseAction!: () => void;
  let startedAction!: () => void;
  const actionStarted = new Promise<void>((r) => { startedAction = r; });
  const rtq = new RuleTaskQueue(async () => {
    startedAction();
    await new Promise<void>((r) => { releaseAction = r; });
    return { id: 1 };
  });
  const actor = { userId: 1, sid: null, kind: "browser" as const, dev: false, requestId: "req-w12" };
  rtq.enqueue(actor, {
    requestId: "req-w12", title: "W12",
    actions: [
      { operation: "delete", input: { id: 1 } } as any,
      { operation: "delete", input: { id: 2 } } as any,
    ],
  });
  assert.equal(rtq.hasPruneTimer(), true);
  await actionStarted;
  rtq.clear();
  releaseAction();
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(rtq.size(), 0);
  assert.equal(rtq.hasPruneTimer(), false);

  queuedRuleTasks.clear();
  await closeDatabase();
  assert.equal(queuedRuleTasks.size(), 0);

  // 5. HostNetworkLive: maxHosts cap, expired eviction, backward clock guard, and DB close hook.
  let netNow = 500_000;
  const live = new HostNetworkLive(() => netNow, 3);
  for (let h = 1; h <= 5; h += 1) live.record(h, { networkIn: 100 * h, networkOut: 50 * h, uptime: 1000 }, "b".repeat(300));
  assert.equal(live.size(), 3, "HostNetworkLive must enforce maxHosts cap");
  netNow = 10_000;
  assert.equal(live.snapshots(5), null, "HostNetworkLive must discard future-skewed sample on backward clock jump");
  hostNetworkLive.record(777, { networkIn: 10, networkOut: 20, uptime: 100 }, "boot-1");
  assert.ok(hostNetworkLive.size() >= 1);
  await closeDatabase();
  assert.equal(hostNetworkLive.size(), 0, "DB close hook must clear hostNetworkLive");

  // 6. deleteExpiredHistoryRows: non-finite cutoff safely no-ops without executing SQL.
  assert.equal(await deleteExpiredHistoryRows("traffic_logs", "recordedAt", Number.NaN), 0);
  assert.equal(await deleteExpiredHistoryRows("traffic_logs", "recordedAt", Number.POSITIVE_INFINITY), 0);
});

test("safety: Wave 13 hop/latency state bounds, monotonic/lazy timers, DB close hooks, iperf3 queue/output caps, and SSE lazy maintenance timer", async () => {
  await closeDatabase();

  // 1. hopTestState: per-batch cap, lazy sweep timer start/stop on completion & DB close.
  const b1 = createHopTestBatch("w13", 42);
  assert.equal(getHopTestStateStats().sweepTimerActive, true);
  for (let i = 1; i <= 600; i += 1) registerHopTest(b1, i);
  assert.equal(getHopTestStateStats().tests, 512, "hopTestState must cap tests per batch at 512");
  await closeDatabase();
  assert.equal(getHopTestStateStats().batches, 0);
  assert.equal(getHopTestStateStats().tests, 0);
  assert.equal(getHopTestStateStats().sweepTimerActive, false);

  const b2 = createHopTestBatch("w13", 43);
  registerHopTest(b2, 9001);
  const agg = recordHopTestResult(9001, { success: true, latencyMs: 12, message: null, hopLabel: "A -> B" }, { successPrefix: "OK", failurePrefix: "FAIL" });
  assert.ok(agg?.success);
  assert.equal(getHopTestStateStats().sweepTimerActive, false, "completing last hop batch must stop lazy sweep timer");

  // 2. Multi-entry / forwardGroup / tunnel auto-latency states: hopCount bounds, lazy timers, and DB close cleanup.
  assert.equal(recordForwardGroupAutoHopLatency({ groupId: 1.5, hopIndex: 0, hopCount: 2, latencyMs: 10, isTimeout: false }), null);
  assert.equal(recordForwardGroupAutoHopLatency({ groupId: 1, hopIndex: 0, hopCount: 500, latencyMs: 10, isTimeout: false }), null);
  recordForwardGroupAutoHopLatency({ groupId: 10, hopIndex: 0, hopCount: 2, latencyMs: 15, isTimeout: false });
  assert.equal(getForwardGroupAutoLatencyStats().groups, 1);
  assert.equal(getForwardGroupAutoLatencyStats().sweepTimerActive, true);

  assert.equal(recordTunnelAutoHopLatency({ tunnelId: 1, hopIndex: 0, hopCount: 500, latencyMs: 10, isTimeout: false }), null);
  recordTunnelAutoHopLatency({ tunnelId: 20, hopIndex: 0, hopCount: 2, latencyMs: 18, isTimeout: false, pathKey: "p".repeat(500) });
  assert.equal(getTunnelAutoLatencyStats().paths, 1);
  assert.equal(getTunnelAutoLatencyStats().sweepTimerActive, true);

  assert.equal(recordTunnelMultiEntryLatency({ tunnelId: 30, sourceHostId: 1, expectedEntryHostIds: [1, 2], hopIndex: 0, hopCount: 500, latencyMs: 12, isTimeout: false }), null);
  recordTunnelMultiEntryLatency({ tunnelId: 30, sourceHostId: 1, expectedEntryHostIds: [1, 2], hopIndex: 0, hopCount: 2, latencyMs: 12, isTimeout: false, pathKey: "q".repeat(500) });
  assert.equal(getTunnelMultiEntryLatencyStats().states, 1);
  assert.equal(getTunnelMultiEntryLatencyStats().sweepTimerActive, true);

  await closeDatabase();
  assert.equal(getForwardGroupAutoLatencyStats().groups, 0);
  assert.equal(getForwardGroupAutoLatencyStats().sweepTimerActive, false);
  assert.equal(getTunnelAutoLatencyStats().paths, 0);
  assert.equal(getTunnelAutoLatencyStats().sweepTimerActive, false);
  assert.equal(getTunnelMultiEntryLatencyStats().states, 0);
  assert.equal(getTunnelMultiEntryLatencyStats().sweepTimerActive, false);

  // 3. iperf3AgentTasks: timeout removes queued task, completion caps output & clears queue, prune stops sweep timer.
  const { task: ipTimeoutTask } = enqueueIperf3AgentTask(9101, { op: "start", port: 5201 }, 50);
  assert.equal(getIperf3CacheStats().sweepTimerActive, true);
  assert.equal(hasQueuedIperf3AgentTasks(9101), true);
  await new Promise((r) => setTimeout(r, 80));
  assert.equal(getIperf3Status(9101).state, "error");
  assert.equal(hasQueuedIperf3AgentTasks(9101), false, "timed-out iperf3 task must be removed from pending host queue");

  const { task: ipDoneTask } = enqueueIperf3AgentTask(9102, { op: "start", port: 5202 }, 10_000);
  assert.equal(completeIperf3AgentTask(9102, { taskId: ipDoneTask.taskId, op: "start", port: 5202, status: "stopped", output: "Z".repeat(300_000) }), true);
  assert.equal(hasQueuedIperf3AgentTasks(9102), false, "completed iperf3 task must be removed from pending host queue");
  assert.ok(getIperf3Status(9102).output.length <= 256 * 1024, "iperf3 output must be capped at 256 KiB");
  assert.ok(ipTimeoutTask.taskId !== ipDoneTask.taskId);
  assert.equal(pruneIperf3AgentTaskStates(performance.now() + 31 * 60_000), 2);
  assert.equal(getIperf3CacheStats().states, 0);
  assert.equal(getIperf3CacheStats().sweepTimerActive, false);

  // 4. agentEvents lazy maintenance timer & linkSpeedTasks capability-delete timer stop.
  closeAllAgentEventClients();
  clearAllAgentUninstallTombstones();
  assert.equal(isAgentEventMaintenanceTimerActive(), false);
  requestHostTcping(9201, 60_000);
  assert.equal(isAgentEventMaintenanceTimerActive(), true);
  clearHostTcpingRequest(9201);
  assert.equal(isAgentEventMaintenanceTimerActive(), false, "emptying all agentEvents maps must stop lazy maintenance timer");

  recordLinkSpeedCapability(9202, true);
  assert.equal(getLinkSpeedCacheStats().sweepTimerActive, true);
  recordLinkSpeedCapability(9202, false);
  assert.equal(getLinkSpeedCacheStats().sweepTimerActive, false, "deleting last linkSpeed capability must stop lazy sweep timer");
});

test("safety: Wave 14 reservation DB-close/quota guards, stoppable scheduler, IPv6 DNS stickiness, bounded hostGeo, and requestWorkPool shutdown", async () => {
  await closeDatabase();

  // 1. portReservations: DB close hook clears in-memory host port reservations and makes stale release a safe no-op.
  const portRes = tryReserveHostPort(9401, 40401, "tcp");
  assert.ok(portRes);
  assert.deepEqual(reservedHostPorts(9401, "tcp"), [40401]);
  await closeDatabase();
  assert.deepEqual(reservedHostPorts(9401, "tcp"), [], "closeDatabase must clear in-memory port reservations");
  const postClosePortRes = tryReserveHostPort(9401, 40401, "tcp");
  assert.ok(postClosePortRes);
  portRes.release();
  assert.deepEqual(reservedHostPorts(9401, "tcp"), [40401], "stale pre-close port release must not release post-close reservation");
  postClosePortRes.release();
  assert.deepEqual(reservedHostPorts(9401, "tcp"), []);

  // 2. ruleQuotaReservations: invalid userId rejected, non-finite count fails closed, DB close clears & fences stale release.
  const invalidRes = await reserveRuleCreateQuota({ userId: 0, maxRules: 5, maxPorts: 5, getRuleCount: async () => 0, getPortCount: async () => 0 });
  assert.equal(getPendingRuleQuotaReservationCount(), 0);
  await invalidRes.release();
  await assert.rejects(
    () => reserveRuleCreateQuota({ userId: 9402, maxRules: 5, maxPorts: 0, getRuleCount: async () => Number.NaN, getPortCount: async () => 0 }),
    /无法校验规则配额/,
    "non-finite rule count must fail closed",
  );
  await assert.rejects(
    () => reserveRuleCreateQuota({ userId: 9402, maxRules: 0, maxPorts: 5, getRuleCount: async () => 0, getPortCount: async () => Number.POSITIVE_INFINITY }),
    /无法校验规则配额/,
    "non-finite port count must fail closed",
  );
  const preCloseQuota = await reserveRuleCreateQuota({ userId: 9402, maxRules: 1, maxPorts: 1, getRuleCount: async () => 0, getPortCount: async () => 0 });
  assert.equal(getPendingRuleQuotaReservationCount(), 1);
  await closeDatabase();
  assert.equal(getPendingRuleQuotaReservationCount(), 0, "closeDatabase must clear pending rule quota reservations");
  const postCloseQuota = await reserveRuleCreateQuota({ userId: 9402, maxRules: 1, maxPorts: 1, getRuleCount: async () => 0, getPortCount: async () => 0 });
  assert.equal(getPendingRuleQuotaReservationCount(), 1);
  await preCloseQuota.release();
  assert.equal(getPendingRuleQuotaReservationCount(), 1, "stale pre-close quota release must not decrement post-close reservation");
  await postCloseQuota.release();
  assert.equal(getPendingRuleQuotaReservationCount(), 0);

  // 3. scheduler & backgroundServices: idempotent start/stop and bounded midnight delay.
  stopBackgroundServices();
  stopScheduler();
  assert.equal(isSchedulerRunning(), false);
  const midnightDelay = computeNextMidnightDelayMs(Date.UTC(2026, 5, 1, 15, 59, 59, 500));
  assert.ok(midnightDelay >= 1_000 && midnightDelay <= 86_460_000, `unexpected midnight delay: ${midnightDelay}`);
  const nanDelay = computeNextMidnightDelayMs(Number.NaN);
  assert.ok(nanDelay >= 1_000 && nanDelay <= 86_460_000);
  const stop1 = startScheduler();
  const stop2 = startScheduler();
  assert.equal(stop1, stop2, "startScheduler must be idempotent while running");
  assert.equal(isSchedulerRunning(), true);
  stop1();
  stop1();
  assert.equal(isSchedulerRunning(), false);
  startBackgroundServices();
  stopBackgroundServices();
  assert.equal(isSchedulerRunning(), false);

  // 4. dnsTargetResolution: sticky IPv6 across case/brackets and multi-dot hostnames.
  assert.equal(
    selectResolvedTargetIp("CDN.Example.COM..", ["2001:db8::2", "[2001:db8::1]"], { raw: "cdn.example.com.", ip: "[2001:DB8::1]" }),
    "2001:DB8::1",
    "IPv6 target selection must stay sticky across case, brackets, and trailing dots",
  );
  assert.equal(
    selectResolvedTargetIp("cdn.example.com", ["[2001:db8::9]"], { raw: "other.example.com", ip: "2001:db8::1" }),
    "2001:db8::9",
  );

  // 5. hostGeo: oversized & private addresses never pollute cache; DB-backed cache hit clears on closeDatabase.
  clearHostGeoCache();
  assert.equal(await lookupAddressGeo("a".repeat(254)), null);
  assert.equal(await lookupAddressGeo("127.0.0.1"), null);
  assert.equal(getHostGeoCacheStats().entries, 0, "oversized and private addresses must not pollute hostGeo cache");
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-w14-geo-"));
  try {
    await connectDatabase({ type: "sqlite", sqlite: { path: path.join(tmpDir, "geo.sqlite") } });
    await ensureDatabaseSchema();
    const nowSec = Math.floor(Date.now() / 1000);
    await executeRaw(
      `INSERT INTO "ip_geo_cache" ("address", "resolvedAddress", "geoCountryCode", "geoCountryName", "geoRegion", "geoEmoji", "geoLatitudeMicro", "geoLongitudeMicro", "provider", "fetchedAt", "expiresAt") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ["1.1.1.1", "1.1.1.1", "AU", "Australia", "NSW", "🇦🇺", -33868800, 151209300, "test", nowSec, nowSec + 86_400],
    );
    const geo = await lookupAddressGeo("1.1.1.1");
    assert.equal(geo?.geoCountryCode, "AU");
    assert.equal(getHostGeoCacheStats().entries, 1);
    assert.equal(cachedAddressCountry("[1.1.1.1]"), "AU");
    await closeDatabase();
    assert.equal(getHostGeoCacheStats().entries, 0, "closeDatabase must clear hostGeo memory cache");
    assert.equal(cachedAddressCountry("1.1.1.1"), null);
  } finally {
    await closeDatabase();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 6. requestWorkPool: clamped concurrency, clear() cancels queued waiters, close() drains active work cleanly.
  const pool = createRequestWorkPool({ concurrency: 0, maxQueued: 4, queueTimeoutMs: 10_000 });
  let releaseFirst!: () => void;
  const firstDone = pool.run(() => new Promise<string>((resolve) => { releaseFirst = () => resolve("first-ok"); }));
  const queuedDuringClear = pool.run(async () => "never");
  assert.deepEqual(pool.stats(), { active: 1, queued: 1, closed: false });
  pool.clear();
  assert.deepEqual(pool.stats(), { active: 1, queued: 0, closed: false });
  await assert.rejects(() => queuedDuringClear, (err: any) => err?.code === "SERVICE_UNAVAILABLE");

  const queuedDuringClose = pool.run(async () => "never-2");
  let drained = false;
  const closePromise = pool.close().then(() => { drained = true; });
  assert.equal(pool.stats().closed, true);
  assert.equal(pool.stats().queued, 0);
  await assert.rejects(() => queuedDuringClose, (err: any) => err?.code === "SERVICE_UNAVAILABLE");
  await assert.rejects(() => pool.run(async () => "after-close"), (err: any) => err?.code === "SERVICE_UNAVAILABLE");
  await Promise.resolve();
  assert.equal(drained, false, "close() must wait until active in-flight work finishes");
  releaseFirst();
  assert.equal(await firstDone, "first-ok");
  await closePromise;
  assert.equal(drained, true);
  assert.deepEqual(pool.stats(), { active: 0, queued: 0, closed: true });
});

test("safety: Wave 15 forwardGroupHealthRecheck bounds/DB-close/clock-jump, agentRuntimeRecovery, dockerSelfUpgrade, databaseHealthMonitor, and trafficIngestPipeline cache", async () => {
  await closeDatabase();

  // 1. forwardGroupHealthRecheck: clock-jump guard, bounded maps, clear() fences in-flight failures, DB close hook clears runtime rechecks.
  assert.equal(isActivityFreshAt(100_000, 30_000, 110_000), true);
  assert.equal(isActivityFreshAt(250_000, 30_000, 110_000), false, "far-future lastSeen after backward clock jump must not stay fresh forever");

  let rejectEval!: (e: Error) => void;
  const evalQueue = new ForwardGroupEvaluationQueue(
    () => new Promise<void>((_, reject) => { rejectEval = reject; }),
    { debounceMs: 0, retryBaseMs: 50, retryMaxMs: 200, maxGroups: 3 },
  );
  evalQueue.enqueue([1, 2, 3, 4, 5]);
  assert.equal(evalQueue.stats().pending, 3, "ForwardGroupEvaluationQueue must bound pending groups to maxGroups");
  await new Promise((r) => setTimeout(r, 15));
  evalQueue.clear();
  rejectEval(new Error("transient eval error"));
  await new Promise((r) => setTimeout(r, 15));
  assert.deepEqual(evalQueue.stats(), { pending: 0, retryTimers: 0, consecutiveFailures: 0 }, "clear() during in-flight failure must suppress retry timers");

  let clearedTimers = 0;
  let lastDelay = -1;
  const fakeHandles = new Set<object>();
  const fakeSetTimer = ((_cb: () => void, ms: number) => {
    lastDelay = ms;
    const h = { unref() {} };
    fakeHandles.add(h);
    return h as unknown as ReturnType<typeof setTimeout>;
  });
  const fakeClearTimer = ((h: ReturnType<typeof setTimeout>) => {
    if (fakeHandles.delete(h as unknown as object)) clearedTimers += 1;
  });
  const recheckSched = new ForwardGroupHealthRecheckScheduler(() => undefined, () => 1_000, fakeSetTimer, fakeClearTimer, () => undefined, 2);
  recheckSched.replace(10, 1_000 + 9_000_000_000);
  assert.equal(lastDelay, 2_147_483_647, "recheck timer delay must clamp to 32-bit signed max");
  recheckSched.replace(11, 2_000);
  recheckSched.replace(12, 3_000);
  assert.equal(recheckSched.stats().pending, 2, "ForwardGroupHealthRecheckScheduler must bound pending entries and evict oldest timer");
  assert.equal(clearedTimers, 1);
  recheckSched.clear();
  assert.equal(recheckSched.stats().pending, 0);
  assert.equal(fakeHandles.size, 0);

  // DB close hook clears repository singleton healthRechecks.
  getForwardGroupFailoverRuntime().forwardGroupHealthRechecks.replace(9501, Date.now() + 60_000);
  assert.ok(getForwardGroupFailoverRuntime().forwardGroupHealthRechecks.dueAt(9501) !== null);
  await closeDatabase();
  assert.equal(getForwardGroupFailoverRuntime().forwardGroupHealthRechecks.dueAt(9501), null, "closeDatabase must clear forwardGroupHealthRechecks");

  // ForwardGroupHostSilenceScheduler: backward clock-jump acceptance, stale out-of-order rejection, host/deadline bounds & dispose fence.
  let silenceNow = 100_000;
  let silenceErrors = 0;
  const silence = new ForwardGroupHostSilenceScheduler(
    async () => [{ groupId: 1, timeoutMs: 10 }, { groupId: 2, timeoutMs: 20 }, { groupId: 3, timeoutMs: 30 }],
    async () => { throw new Error("trigger failed"); },
    { silenceMs: 1_000, retryMs: 500, maxHosts: 2, maxDeadlines: 2, now: () => silenceNow, setTimer: fakeSetTimer, clearTimer: fakeClearTimer, onError: () => { silenceErrors += 1; } },
  );
  assert.equal(silence.observe(1, 100_000), true);
  assert.equal(silence.observe(1, 99_000), false, "normal stale out-of-order observation must be rejected");
  silenceNow = 10_000; // simulate 90s backward wall-clock jump (cur.seenAt=100_000 > now+60_000=70_000)
  assert.equal(silence.observe(1, 10_000), true, "fresh observation after backward clock jump must be accepted");
  assert.equal(silence.observe(2, 10_000), true);
  assert.equal(silence.observe(3, 10_000), true);
  assert.equal(silence.stats().hosts, 2, "ForwardGroupHostSilenceScheduler must cap hosts at maxHosts");
  silence.dispose();
  assert.deepEqual(silence.stats(), { hosts: 0, groupDeadlines: 0 });
  assert.equal(silenceErrors, 0);
  assert.equal(fakeHandles.size, 0);

  // 2. agentRuntimeRecovery: invalid hostId, failed first-run cleanup, maxStates cap, backward clock-jump guard, DB close hook.
  let recNow = 100_000;
  const recCoord = new AgentRuntimeRecoveryCoordinator({ cooldownMs: 60_000, maxStates: 2, now: () => recNow });
  assert.equal(await recCoord.run(1.5, {}, () => undefined), false);
  assert.equal(recCoord.size(), 0);
  await assert.rejects(() => recCoord.run(1, {}, () => { throw new Error("boom"); }), /boom/);
  assert.equal(recCoord.size(), 0, "failed first recovery must not leak idle state");
  assert.equal(await recCoord.run(1, {}, () => undefined), true);
  assert.equal(await recCoord.run(1, {}, () => undefined), false, "within cooldown must coalesce");
  recNow = 10_000; // backward wall-clock jump
  assert.equal(await recCoord.run(1, {}, () => undefined), true, "backward clock jump must not block recovery");
  assert.equal(await recCoord.run(2, {}, () => undefined), true);
  assert.equal(await recCoord.run(3, {}, () => undefined), true);
  assert.ok(recCoord.size() <= 2, "AgentRuntimeRecoveryCoordinator must cap states at maxStates");

  assert.equal(await agentRuntimeRecoveryCoordinator.run(9502, { force: true }, () => undefined), true);
  assert.ok(agentRuntimeRecoveryCoordinator.size() >= 1);
  await closeDatabase();
  assert.equal(agentRuntimeRecoveryCoordinator.size(), 0, "closeDatabase must clear singleton agentRuntimeRecoveryCoordinator");

  // 3. dockerSelfUpgrade: fetchBufferWithStallTimeout bounds & unref'd timers + extractOciAppLayerTarGz entry count cap.
  const okFetch = await fetchBufferWithStallTimeout("https://example.invalid/ok", {
    maxTotalMs: 9_000_000_000,
    maxBytes: 16,
    fetchImpl: (async () => ({
      status: 200,
      statusText: "OK",
      ok: true,
      headers: new Headers(),
      arrayBuffer: async () => Buffer.from("hello-world"),
    })) as unknown as typeof fetch,
  });
  assert.equal(okFetch.body.toString("utf8"), "hello-world");
  await assert.rejects(
    () => fetchBufferWithStallTimeout("https://example.invalid/huge", {
      maxBytes: 4,
      fetchImpl: (async () => ({
        status: 200,
        statusText: "OK",
        ok: true,
        headers: new Headers(),
        arrayBuffer: async () => Buffer.from("too-big-payload"),
      })) as unknown as typeof fetch,
    }),
    /体积超限/,
  );

  // Tar bomb protection (>10,000 entries rejected).
  const manyEntries = Array.from({ length: 10_002 }, (_, i) => ({ name: `other/f${i}`, content: "" }));
  const bombGz = buildTarGz(manyEntries);
  const bombDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-w15-tarbomb-"));
  try {
    assert.throws(() => extractOciAppLayerTarGz(bombGz, bombDir), /maximum entry count/);
  } finally {
    fs.rmSync(bombDir, { recursive: true, force: true });
  }

  // 4. databaseHealthMonitor: monotonic lastWarn across backward Date.now() jump, 32-bit interval clamp, and overlap suppression.
  const warnings: string[] = [];
  let probeCalls = 0;
  let releaseProbe!: () => void;
  databaseHealth.configure("sqlite");
  databaseHealth.healthy();
  const mon = startDatabaseHealthMonitor({
    initialized: true,
    intervalMs: 9_000_000_000,
    failureThreshold: 5,
    readConfig: () => ({ type: "sqlite", sqlite: { path: ":memory:" } } as any),
    probe: async () => {
      probeCalls += 1;
      if (probeCalls === 1) await new Promise<void>((r) => { releaseProbe = r; });
      const err: any = new Error("SQLITE_BUSY");
      err.code = "SQLITE_BUSY";
      throw err;
    },
    initialize: async () => ({ ready: true }),
    onReady: () => undefined,
    logger: { warn: (msg: string) => warnings.push(String(msg)) },
  });
  const origDateNow = Date.now;
  try {
    const p1 = mon.check();
    const p2 = mon.check(); // overlaps p1 -> must be ignored
    releaseProbe();
    await Promise.all([p1, p2]);
    assert.equal(probeCalls, 1, "overlapping databaseHealthMonitor.check() calls must not double-probe");
    assert.equal(warnings.length, 1);
    // Jump Date.now() backward by 1 hour: monotonic throttle must still suppress duplicate warn within 60s.
    Date.now = () => origDateNow() - 3_600_000;
    await mon.check();
    assert.equal(warnings.length, 1, "monotonic warn throttle must ignore wall-clock jumps");
  } finally {
    Date.now = origDateNow;
    mon.stop();
    mon.stop();
  }

  // 5. trafficIngestPipeline: ruleContextCache strictly bounds negative entries (<=4096), preserves live entries, and clears on closeDatabase.
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-w15-tip-"));
  try {
    await connectDatabase({ type: "sqlite", sqlite: { path: path.join(tmpDir, "tip.sqlite") } });
    await ensureDatabaseSchema();
    const now = nowDate();
    const userId = await insertAndGetId("users", { username: "w15-tip", password: await hashPassword("Passw0rd!123"), role: "user", createdAt: now, updatedAt: now });
    const hostId = await insertAndGetId("hosts", { name: "w15-host", ip: "198.51.100.55", agentToken: "w15-tok", userId, isOnline: true, createdAt: now, updatedAt: now });
    const liveRuleId = await insertAndGetId("forward_rules", { name: "w15-rule", hostId, userId, forwardType: "gost", protocol: "tcp", sourcePort: 31501, targetIp: "198.51.100.99", targetPort: 443, isEnabled: true, createdAt: now, updatedAt: now });

    const liveRes = await resolveTrafficRuleContextsCached([liveRuleId]);
    assert.equal(liveRes.get(liveRuleId)?.rule.id, liveRuleId);
    const missingIds = Array.from({ length: 4_500 }, (_, i) => 500_000 + i);
    await resolveTrafficRuleContextsCached(missingIds);
    const cacheStats = getTrafficRuleContextCacheStats();
    assert.ok(cacheStats.negative <= 4_096, `negative ruleContextCache entries must be bounded <=4096 (got ${cacheStats.negative})`);
    assert.ok(cacheStats.size <= 16_384, `total ruleContextCache entries must be bounded <=16384 (got ${cacheStats.size})`);
    assert.equal(getCachedTrafficRuleContext(liveRuleId)?.rule.id, liveRuleId, "negative cache flood must not evict live cached rule context");

    await closeDatabase();
    assert.deepEqual(getTrafficRuleContextCacheStats(), { size: 0, negative: 0 }, "closeDatabase must clear ruleContextCache");
  } finally {
    await closeDatabase();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("safety: Wave 16 requestBodyParser clock-jump/reuse, logFileStore bounds/temp cleanup, panelLogger retention, systemRouter body cap, ssrf zone/length, and cookieSecret atomic replace", async () => {
  // 1. requestBodyParser: backward clock jump unblocks large-body window & hoisted parsers work across JSON/agent/urlencoded requests.
  let bodyNow = 200_000;
  const app = express();
  app.use(createBoundedBodyParser({ jsonLimitBytes: 2 * 1024 * 1024, largeBodyLimit: 1, globalLargeBodyLimit: 10, now: () => bodyNow }));
  app.post("/api/echo", (req, res) => res.json({ ok: true, len: String((req.body as any)?.pad || "").length }));
  app.post("/api/sync/raw", (req, res) => res.json({ rawLen: Buffer.isBuffer((req as any).rawBodyBuffer) ? (req as any).rawBodyBuffer.length : 0 }));
  const { server, port } = await listenTemp(app);
  try {
    const bigPayload = JSON.stringify({ pad: "x".repeat(1024 * 1024 + 64) });
    const r1 = await httpRequest(port, "/api/echo", { method: "POST", headers: { "content-type": "application/json", "content-length": String(Buffer.byteLength(bigPayload)) }, body: bigPayload });
    assert.equal(r1.status, 200);
    const r2 = await httpRequest(port, "/api/echo", { method: "POST", headers: { "content-type": "application/json", "transfer-encoding": "chunked" }, body: '{"pad":"x"}' });
    assert.equal(r2.status, 429, "second large/chunked body within 60s window must be rate-limited");
    bodyNow = 10_000; // simulate backward clock jump
    const r3 = await httpRequest(port, "/api/echo", { method: "POST", headers: { "content-type": "application/json", "content-length": String(Buffer.byteLength(bigPayload)) }, body: bigPayload });
    assert.equal(r3.status, 200, "backward clock jump must reset large-body rate window instead of sticking");
    const rSync = await httpRequest(port, "/api/sync/raw", { method: "POST", headers: { "content-type": "application/json", "content-length": "12" }, body: '{"ping":123}' });
    assert.equal(rSync.status, 200);
    assert.equal(JSON.parse(rSync.body).rawLen, 12, "hoisted jsonParser verify hook must still populate rawBodyBuffer for agent bypass paths");
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }

  // 2. logFileStore: bounded tracking sets/maps & clean prune temp-file lifecycle.
  const logTmp = fs.mkdtempSync(path.join(os.tmpdir(), "jf-w16-log-"));
  try {
    const logFile = path.join(logTmp, "test.jsonl");
    const nowIso = new Date().toISOString();
    const oldIso = new Date(Date.now() - 10 * 86_400_000).toISOString();
    appendJsonLog(logFile, { id: "old", level: "info", message: "stale", createdAt: oldIso });
    appendJsonLog(logFile, { id: "new", level: "info", message: "fresh", createdAt: nowIso });
    await flushJsonLogWrites(logFile);
    await pruneJsonLogFile(logFile);
    const remainingFiles = fs.readdirSync(logTmp);
    assert.equal(remainingFiles.some((f) => f.endsWith(".tmp")), false, "pruneJsonLogFile must leave zero temp files behind");
    const prunedText = fs.readFileSync(logFile, "utf8");
    assert.ok(prunedText.includes("fresh") && !prunedText.includes("stale"));
    const logStats = getLogFileStoreStats();
    assert.ok(logStats.ensuredLogDirs <= 256 && logStats.pendingAppendDrops <= 256 && logStats.pendingAppendDropLoggedAt <= 256);
  } finally {
    fs.rmSync(logTmp, { recursive: true, force: true });
  }

  // 3. panelLogger: bounded next retention delay & clean stop.
  const retDelay = computeNextPanelLogRetentionDelayMs(Number.NaN);
  assert.ok(retDelay >= 1_000 && retDelay <= 86_460_000);
  stopPanelLoggerRetention();
  assert.equal(isPanelLoggerRetentionActive(), false);

  // 4. systemRouter: readBoundedResponseText enforces header & stream size caps.
  const smallResp = new Response("ok-body", { headers: { "content-length": "7" } });
  assert.equal(await readBoundedResponseText(smallResp, 16), "ok-body");
  const headerTooBig = new Response("x".repeat(32), { headers: { "content-length": "32" } });
  await assert.rejects(() => readBoundedResponseText(headerTooBig, 16), /超过大小上限/);
  const streamTooBig = new Response(new ReadableStream({
    start(ctrl) {
      ctrl.enqueue(new TextEncoder().encode("0123456789"));
      ctrl.enqueue(new TextEncoder().encode("0123456789"));
      ctrl.close();
    },
  }));
  await assert.rejects(() => readBoundedResponseText(streamTooBig, 16), /超过大小上限/);

  // 5. ssrf: rejects >253-char hostnames & IPv6 zone-ID literals immediately.
  await assert.rejects(() => assertSafeOutboundHost(`${"a".repeat(250)}.com`, { purpose: "w16" }), /不允许访问受限地址/);
  await assert.rejects(() => assertSafeOutboundHost("[fe80::1%eth0]", { purpose: "w16" }), /不允许访问受限地址/);

  // 6. cookieSecret: atomically replaces weak file with 0o600 random secret and leaves no temp files.
  const secTmp = fs.mkdtempSync(path.join(os.tmpdir(), "jf-w16-sec-"));
  try {
    const secPath = path.join(secTmp, "cookie.secret");
    fs.writeFileSync(secPath, "change-me-weak\n", "utf8");
    const warnings: string[] = [];
    const secret = resolveCookieSecret("", [secPath], (m) => warnings.push(String(m)));
    assert.ok(secret.length >= 64);
    assert.equal(fs.readFileSync(secPath, "utf8").trim(), secret);
    assert.equal(fs.readdirSync(secTmp).some((f) => f.includes(".tmp.")), false, "resolveCookieSecret must not leave temp files");
    assert.equal(resolveCookieSecret("", [secPath], () => undefined), secret, "subsequent call must reuse persisted secret");
  } finally {
    fs.rmSync(secTmp, { recursive: true, force: true });
  }
});

test("safety: Wave 17 router pagination & hopHostIds array input bounds", async () => {
  const adminCaller = appRouter.createCaller({
    req: { headers: {}, protocol: "http" } as any,
    res: { clearCookie() {} } as any,
    user: { id: 1, username: "admin", role: "admin" } as any,
    authSession: null,
    authFailureReason: null,
  });
  await assert.rejects(() => adminCaller.rules.listPage({ page: 100_001, pageSize: 12 }), /<=100000|too_big|100000/);
  await assert.rejects(() => adminCaller.hosts.listPage({ page: 100_001, pageSize: 12 }), /<=100000|too_big|100000/);
  await assert.rejects(() => adminCaller.tunnels.listPage({ page: 100_001, pageSize: 12 }), /<=100000|too_big|100000/);
  await assert.rejects(() => adminCaller.forwardGroups.listPage({ page: 100_001, pageSize: 12 }), /<=100000|too_big|100000/);
  await assert.rejects(
    () => adminCaller.tunnels.create({ name: "oversized-hops", hopHostIds: Array.from({ length: 33 }, (_, i) => i + 1) }),
    /<=32|too_big|32/,
    "tunnels.create must reject hopHostIds arrays exceeding 32 entries at Zod boundary",
  );
});

test("safety: Wave 18 users/auth/lookingGlass input bounds, invalid expiresAt rejection, and zone-ID rejection", async () => {
  const adminCaller = appRouter.createCaller({
    req: { headers: {}, protocol: "http" } as any,
    res: { clearCookie() {} } as any,
    user: { id: 1, username: "admin", role: "admin" } as any,
    authSession: null,
    authFailureReason: null,
  });
  await assert.rejects(() => adminCaller.users.listPage({ page: 100_001, pageSize: 12 }), /<=100000|too_big|100000/);
  await assert.rejects(() => adminCaller.users.create({ username: "u18", password: "p".repeat(129) }), /<=128|too_big|128/);
  await assert.rejects(() => adminCaller.users.updateTrafficSettings({ userId: 1, expiresAt: "not-a-valid-date" }), /到期时间格式无效/);
  await assert.rejects(() => adminCaller.auth.login({ username: "admin", password: "x".repeat(1025) }), /<=1024|too_big|1024/);
  await assert.rejects(() => adminCaller.auth.needsCaptcha({ username: "u".repeat(257) }), /<=256|too_big|256/);
  await assert.rejects(() => adminCaller.lookingGlass.start({ method: "ping6", target: "[fe80::1%eth0]", hostId: 1 }), /不支持的字符/);
});

test("safety: JustForward native engine preflight, reasons, legacy agent gating, and TCP mode constraints", () => {
  const hostSupportedId = 990_001;
  const hostUnsupportedId = 990_002;
  const hostLegacyId = 990_003;
  const now = Date.now();

  updateAgentToolInventory(
    hostSupportedId,
    { iptables: true, nftables: true, realm: true, socat: true, gost: true, justforward: true },
    now,
    now,
    {},
  );
  updateAgentToolInventory(
    hostUnsupportedId,
    { iptables: true, nftables: true, realm: true, socat: true, gost: true, justforward: false },
    now,
    now,
    { justforward: "fq qdisc unavailable: operation not permitted" },
  );
  // Legacy agent heartbeat without "justforward" key.
  updateAgentToolInventory(
    hostLegacyId,
    { iptables: true, nftables: true, realm: true, socat: true, gost: true },
    now,
    now,
  );

  const supportedHost = { id: hostSupportedId, name: "ix-hk-1", isOnline: true, ipv4: "198.51.100.10", ipv6: "", blockHttp: false, blockSocks: false, blockTls: false };
  const unsupportedHost = { id: hostUnsupportedId, name: "nat-old-1", isOnline: true, ipv4: "198.51.100.11", ipv6: "", blockHttp: false, blockSocks: false, blockTls: false };
  const legacyHost = { id: hostLegacyId, name: "legacy-1", isOnline: true, ipv4: "198.51.100.12", ipv6: "", blockHttp: false, blockSocks: false, blockTls: false };

  assert.equal(getAgentToolInventory(hostSupportedId)?.justforward, true);
  assert.equal(getAgentToolInventory(hostUnsupportedId)?.justforward, false);
  assert.equal(getAgentToolReasons(hostUnsupportedId)?.justforward, "fq qdisc unavailable: operation not permitted");

  // Supported host passes preflight.
  const okPreflight = portForwardToolPreflight([supportedHost], "justforward");
  assert.equal(okPreflight.filter((i) => i.status === "missing").length, 0);
  assert.equal(missingPortForwardToolMessage(okPreflight, "justforward"), null);

  // Unsupported host fails preflight with exact reason & user-facing "JustForward" name (never "eBPF").
  const badPreflight = portForwardToolPreflight([unsupportedHost], "justforward");
  assert.deepEqual(badPreflight.filter((i) => i.status === "missing").map((i) => i.hostId), [hostUnsupportedId]);
  const badMsg = missingPortForwardToolMessage(badPreflight, "justforward") || "";
  assert.match(badMsg, /JustForward/);
  assert.match(badMsg, /fq qdisc unavailable/);
  assert.doesNotMatch(badMsg, /\beBPF\b/i);

  // Online legacy agent missing justforward key is treated as missing (disabled) rather than unknown.
  const legacyPreflight = portForwardToolPreflight([legacyHost], "justforward");
  assert.deepEqual(legacyPreflight.filter((i) => i.status === "missing").map((i) => i.hostId), [hostLegacyId]);
  const legacyMsg = missingPortForwardToolMessage(legacyPreflight, "justforward") || "";
  assert.match(legacyMsg, /JustForward/);

  // Multi-target load balancing is allowed for justforward.
  assert.doesNotThrow(() => requireMainBackupAllowed({ enabled: true, protocol: "both", forwardType: "justforward", isAdmin: true }));

  // PROXY Protocol is allowed on justforward (runtime automatically selects sockmap when active).
  const sockmapProxy = normalizeProxyProtocolInput(
    { proxyProtocolReceive: true, proxyProtocolSend: true, proxyProtocolVersion: 2, justforwardTcpMode: "sockmap" },
    "tcp",
    "justforward",
    false,
  );
  assert.equal(sockmapProxy.proxyProtocolReceive, true);
  assert.equal(sockmapProxy.proxyProtocolSend, true);
  assert.equal(sockmapProxy.proxyProtocolVersion, 2);
  const autoProxy = normalizeProxyProtocolInput({ proxyProtocolSend: true, justforwardTcpMode: "tc_l4" }, "tcp", "justforward", false);
  assert.equal(autoProxy.proxyProtocolSend, true);

  // Constraint checks on supportedHost:
  // 1) JustForward allows protocol blocking, PROXY Protocol, and IPv4/IPv6 cross-family targets (runtime auto-selects sockmap vs tc_l4 per host).
  assert.doesNotThrow(() => assertJustForwardRuleConstraints({
    host: { ...supportedHost, blockHttp: true, blockTls: true },
    forwardType: "justforward",
    justforwardTcpMode: "tc_l4",
    protocol: "both",
    targetIp: "2001:db8::1",
    proxyProtocolReceive: true,
    proxyProtocolSend: true,
    isEnabled: true,
  }));
  // 2) Unsupported host fails rule creation when enabled.
  assert.throws(() => assertJustForwardRuleConstraints({
    host: unsupportedHost,
    forwardType: "justforward",
    justforwardTcpMode: "tc_l4",
    protocol: "both",
    targetIp: "198.51.100.20",
    isEnabled: true,
  }), /JustForward/);
  // 3) PROXY Protocol is accepted for JustForward (auto-selects sockmap at runtime).
  assert.equal(normalizeProxyProtocolInput({ proxyProtocolSend: true, proxyProtocolVersion: 2 }, "both", "justforward").proxyProtocolSend, true);
});

test("safety: enabling host protocol blocking auto-downgrades JustForward tc_l4 groups & traffic contexts carry group names", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-host-block-downgrade-"));
  const prevSqlite = ENV.sqlitePath, prevDbType = ENV.databaseType, prevDbCfg = ENV.databaseConfigPath;
  ENV.sqlitePath = path.join(tmpDir, "jf-downgrade.sqlite");
  ENV.databaseType = "sqlite";
  ENV.databaseConfigPath = path.join(tmpDir, "db-config.json");
  await closeDatabase();
  try {
    await connectDatabase();
    await ensureDatabaseSchema();
    const adminId = await insertAndGetId("users", {
      username: "jf_block_admin", password: hashPassword("JfBlock#2026"), role: "admin", accountEnabled: true, canAddRules: true, createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    const h1 = await insertAndGetId("hosts", {
      userId: adminId, name: "IX-Block-01", ip: "198.51.100.71", ipv4: "198.51.100.71", agentToken: "b".repeat(48),
      agentVersion: "2.2.210", isOnline: true, lastHeartbeat: nowDate(), createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    const h2 = await insertAndGetId("hosts", {
      userId: adminId, name: "IX-Block-02", ip: "198.51.100.72", ipv4: "198.51.100.72", agentToken: "c".repeat(48),
      agentVersion: "2.2.210", isOnline: true, lastHeartbeat: nowDate(), createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    const now = Date.now();
    updateAgentToolInventory(h1, { justforward: true, gost: true, realm: true }, now, now);
    updateAgentToolInventory(h2, { justforward: true, gost: true, realm: true }, now, now);
    const caller = appRouter.createCaller({
      user: { id: adminId, username: "jf_block_admin", role: "admin", accountEnabled: true, canAddRules: true } as any,
      authSession: null, authFailureReason: null, req: { headers: {}, protocol: "http" } as any, res: { clearCookie() {} } as any,
    });
    const createdGroup = await caller.forwardGroups.create({
      name: "IX-Dual-L4", groupMode: "port", groupType: "host", protocol: "both",
      forwardType: "justforward", justforwardTcpMode: "tc_l4",
      members: [{ memberType: "host", hostId: h1, priority: 0, isEnabled: true }, { memberType: "host", hostId: h2, priority: 1, isEnabled: true }],
    });
    const createdRule = await caller.rules.create({
      name: "IX-LB-Rule", forwardGroupId: createdGroup.id, sourcePort: 31443,
      targetIp: "192.0.2.41", targetPort: 443, protocol: "both",
      failoverEnabled: true, failoverStrategy: "round_robin",
      failoverTargets: [{ targetIp: "192.0.2.42", targetPort: 443 }],
    });

    // Traffic context must expose group.name for operations resource ranking.
    const children = await db.getForwardGroupChildRulesForTemplate(createdRule.id) as any[];
    assert.equal(children.length, 2);
    const ctxRows = await db.getForwardRuleTrafficContextsByIds(children.map((c) => Number(c.id)));
    assert.equal(ctxRows.length, 2);
    assert.equal(ctxRows[0]?.group?.name, "IX-Dual-L4");

    // Partial updateFields must preserve omitted defaulted fields (forwardType, rateLimitMbps, trafficMultiplier).
    await caller.forwardGroups.updateFields({ id: createdGroup.id, rateLimitMbps: 250, trafficMultiplier: 150 });
    const groupPatched = await db.getForwardGroupById(createdGroup.id) as any;
    assert.equal(groupPatched?.forwardType, "justforward");
    assert.equal(Number(groupPatched?.rateLimitMbps), 250);
    assert.equal(Number(groupPatched?.trafficMultiplier), 150);

    // Multi-entry + multi-exit JustForward tunnel orchestration, preflight, single-billing & block downgrade.
    const e1 = await insertAndGetId("hosts", {
      userId: adminId, name: "JF-Entry-01", ip: "203.0.113.11", ipv4: "203.0.113.11", agentToken: "d".repeat(48),
      agentVersion: "2.2.210", isOnline: true, lastHeartbeat: nowDate(), createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    const e2 = await insertAndGetId("hosts", {
      userId: adminId, name: "JF-Entry-02", ip: "203.0.113.12", ipv4: "203.0.113.12", agentToken: "e".repeat(48),
      agentVersion: "2.2.210", isOnline: true, lastHeartbeat: nowDate(), createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    const badHost = await insertAndGetId("hosts", {
      userId: adminId, name: "JF-OldKernel", ip: "192.0.2.99", ipv4: "192.0.2.99", agentToken: "f".repeat(48),
      agentVersion: "2.2.210", isOnline: true, lastHeartbeat: nowDate(), createdAt: nowDate(), updatedAt: nowDate(),
    } as any);
    updateAgentToolInventory(e1, { justforward: true, gost: true, realm: true }, now, now);
    updateAgentToolInventory(e2, { justforward: true, gost: true, realm: true }, now, now);
    updateAgentToolInventory(badHost, { justforward: false, gost: true, realm: true }, now, now, { justforward: "kernel 4.19 < 5.10" });

    // Reject JustForward tunnel when any exit or entry host lacks capability.
    await assert.rejects(() => caller.tunnels.create({
      name: "Bad-JF-Tunnel", mode: "jf_tc_l4", entryHostIds: [e1], exitHostIds: [h1, badHost], loadBalanceStrategy: "round_robin",
    }), /JF-OldKernel.*4\.19/);

    // Create 2-entry x 2-exit JustForward L4 tunnel.
    const jfTun = await caller.tunnels.create({
      name: "Multi-Entry-IX-JF-Tunnel", mode: "jf_tc_l4", entryHostIds: [e1, e2], exitHostIds: [h1, h2],
      loadBalanceStrategy: "round_robin", networkType: "public",
    });
    const jfRule = await caller.rules.create({
      name: "JF-Tunnel-Rule", forwardType: "gost", tunnelId: jfTun.id, hostId: e1, sourcePort: 32443,
      targetIp: "192.0.2.41", targetPort: 443, protocol: "both",
      failoverEnabled: true, failoverStrategy: "round_robin",
      failoverTargets: [{ targetIp: "192.0.2.42", targetPort: 443 }],
    });
    const jfRuleRow = await db.getForwardRuleById(jfRule.id) as any;
    assert.ok(Number(jfRuleRow?.tunnelExitPort) > 0, "primary exit port must be allocated for JustForward tunnel rule");
    const extraExitMaps = await db.getForwardRuleTunnelExits(jfRule.id) as any[];
    assert.equal(extraExitMaps.length, 1, "extra IX exit port must be allocated for second exit host");
    assert.equal(Number(extraExitMaps[0]?.exitHostId), h2);

    // Single-billing invariant: trafficAccountingHostIds must include ONLY entry hosts [e1, e2], NEVER exit hosts [h1, h2].
    const jfTunRow = await db.getTunnelById(jfTun.id) as any;
    const acctHosts = trafficAccountingHostIds(jfRuleRow, jfTunRow, new Set([e1, e2]), new Set([h2]));
    assert.deepEqual([...acctHosts].sort((a, b) => a - b), [e1, e2].sort((a, b) => a - b));

    // Live encrypted heartbeat verification for Entry (e1) & Exit (h2) of the 2-entry x 2-exit JustForward tunnel!
    const hbApp = express();
    hbApp.use(express.json());
    hbApp.use(agentRouter);
    const hbServer = await new Promise<http.Server>((resolve) => {
      const s = hbApp.listen(0, "127.0.0.1", () => resolve(s));
    });
    try {
      const hbPort = (hbServer.address() as any).port;
      const sendHb = async (token: string, ip: string, ipv6?: string) => {
        const env = encryptPayload({
          path: "/api/agent/heartbeat",
          payload: {
            ip, ipv4: ip, ...(ipv6 ? { ipv6 } : {}), agentVersion: "2.2.210", agentBootId: `boot-${ip}`, forceReconcile: true,
            forwardTools: { justforward: true, gost: true, realm: true }, forwardToolsCheckedAt: Date.now(),
          },
        }, token);
        const res = await fetch(`http://127.0.0.1:${hbPort}/api/sync`, {
          method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(env),
        });
        assert.equal(res.status, 200, `heartbeat HTTP status for ${ip}`);
        return decryptPayload(await res.json() as any, token, { rememberReplay: false, validateTimestamp: false });
      };

      const entryHb = await sendHb("d".repeat(48), "203.0.113.11");
      const entryJfAct = (entryHb.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === jfRule.id && a.forwardType === "justforward");
      assert.ok(entryJfAct, "entry host must receive justforward apply action for tunnel rule");
      assert.equal(entryJfAct.portForward?.justforwardTcpMode, "tc_l4");
      assert.equal(entryJfAct.portForward?.balance, "round_robin");
      assert.equal(entryJfAct.portForward?.extraRemotes?.length, 1, "entry must dial both primary + extra IX exit");
      assert.ok((entryHb.runningRules || []).some((r: any) => r.ruleId === jfRule.id && r.forwardType === "justforward"), "entry must bill rule");

      const exitHb = await sendHb("c".repeat(48), "198.51.100.72");
      const exitProbeAct = (exitHb.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.forwardType === "justforward-tunnel-probe" && a.tunnelId === jfTun.id);
      assert.ok(exitProbeAct && exitProbeAct.sourcePort > 0, "exit host h2 must receive justforward-tunnel-probe listener");
      const expectedExitRuleId = 0x0040_0000 | jfRule.id;
      const exitFwdAct = (exitHb.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === expectedExitRuleId && a.forwardType === "justforward");
      assert.ok(exitFwdAct, "exit host h2 must receive isolated exitRuleId justforward action");
      assert.equal(exitFwdAct.portForward?.justforwardTcpMode, "tc_l4", "exit IX host must default to pure kernel tc_l4");
      assert.equal(exitFwdAct.portForward?.rateLimitMbps, 0, "exit IX host must not double rate-limit");
      assert.equal(exitFwdAct.reportStatus, false, "exit synthetic slot must not report rule status");
      assert.deepEqual(exitFwdAct.portForward?.extraRemotes, ["192.0.2.42:443"], "exit IX host must load-balance across multi-landing targets");
      assert.equal((exitHb.runningRules || []).some((r: any) => r.ruleId === jfRule.id || r.ruleId === expectedExitRuleId), false, "exit IX host must NEVER double-bill rule in runningRules");

      // Enabling blockHttp on exit IX host h2 must dynamically downgrade h2 -> sockmap at runtime while clean entry e1 stays tc_l4; disabling upgrades h2 back to tc_l4!
      await caller.hosts.update({ id: h2, blockHttp: true });
      const exitBlockedHb = await sendHb("c".repeat(48), "198.51.100.72");
      const exitBlockedAct = (exitBlockedHb.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === expectedExitRuleId && a.forwardType === "justforward");
      assert.equal(exitBlockedAct?.portForward?.justforwardTcpMode, "sockmap", "exit IX host with blockHttp must auto-downgrade to sockmap");
      assert.ok((exitBlockedHb.guardRules || []).some((g: any) => g.ruleId === expectedExitRuleId && g.blockHttp === true), "exit IX host with blockHttp must receive guardRule");
      const entryStillCleanHb = await sendHb("d".repeat(48), "203.0.113.11");
      const entryStillCleanAct = (entryStillCleanHb.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === jfRule.id && a.forwardType === "justforward");
      assert.equal(entryStillCleanAct?.portForward?.justforwardTcpMode, "tc_l4", "clean entry host must remain pure kernel tc_l4");

      await caller.hosts.update({ id: h2, blockHttp: false });
      const exitRestoredHb = await sendHb("c".repeat(48), "198.51.100.72");
      const exitRestoredAct = (exitRestoredHb.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === expectedExitRuleId && a.forwardType === "justforward");
      assert.equal(exitRestoredAct?.portForward?.justforwardTcpMode, "tc_l4", "clearing blockHttp on exit IX host must auto-upgrade back to tc_l4");

      // Same automatic downgrade + upgrade on entry host e1!
      await caller.hosts.update({ id: e1, blockHttp: true });
      const entryBlockedHb = await sendHb("d".repeat(48), "203.0.113.11");
      const entryBlockedAct = (entryBlockedHb.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === jfRule.id && a.forwardType === "justforward");
      assert.equal(entryBlockedAct?.portForward?.justforwardTcpMode, "sockmap", "entry host with blockHttp must auto-downgrade to sockmap");
      await caller.hosts.update({ id: e1, blockHttp: false });
      const entryRestoredHb = await sendHb("d".repeat(48), "203.0.113.11");
      const entryRestoredAct = (entryRestoredHb.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === jfRule.id && a.forwardType === "justforward");
      assert.equal(entryRestoredAct?.portForward?.justforwardTcpMode, "tc_l4", "clearing blockHttp on entry host must auto-upgrade back to tc_l4");

      // Regression 1: host.networkInterface (e.g. public eth0) must NOT be blindly forced onto JustForward tunnel Entry->Exit or Exit->Landing hops!
      await caller.hosts.update({ id: e1, networkInterface: "eth0" });
      await caller.hosts.update({ id: h2, networkInterface: "eth0" });
      const entryIfaceHb = await sendHb("d".repeat(48), "203.0.113.11");
      const entryIfaceAct = (entryIfaceHb.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === jfRule.id && a.forwardType === "justforward");
      assert.equal(entryIfaceAct?.portForward?.interfaceName || "", "", "JustForward tunnel Entry must not blind-force host.networkInterface onto IX links");
      const exitIfaceHb = await sendHb("c".repeat(48), "198.51.100.72");
      const exitIfaceAct = (exitIfaceHb.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === expectedExitRuleId && a.forwardType === "justforward");
      assert.equal(exitIfaceAct?.portForward?.interfaceName || "", "", "JustForward tunnel Exit must not blind-force host.networkInterface onto Exit->Landing");

      // Regression 2: Switching an existing GOST+TCP tunnel to JustForward allocates tunnelExitPort,
      // and on a dual-stack Exit IX host (IPv4+IPv6) with IPv4 tunnel dial + IPv6 landing, Exit MUST auto-select sockmap!
      const gostTun = await caller.tunnels.create({
        name: "Existing-GOST-TCP", mode: "tcp", entryHostIds: [e1], exitHostIds: [h2],
      });
      const ssRule = await caller.rules.create({
        name: "SS2022-IPv6-Landing", hostId: e1, forwardType: "gost", tunnelId: gostTun.id,
        protocol: "both", sourcePort: 24501, targetIp: "2001:db8:2022::1", targetPort: 8388,
      });
      await caller.tunnels.update({ id: gostTun.id, mode: "jf_tc_l4" });
      const switchedRule = await db.getForwardRuleById(ssRule.id) as any;
      assert.ok(Number(switchedRule?.tunnelExitPort || 0) > 0 && Number(switchedRule?.tunnelExitPort) !== Number(gostTun.listenPort), "switching GOST+TCP to JustForward must allocate dedicated tunnelExitPort");

      // Make h2 dual-stack (reports both IPv4 + IPv6 while tunnel dials IPv4 198.51.100.72 -> IPv6 landing 2001:db8:2022::1).
      const dualExitHb = await sendHb("c".repeat(48), "198.51.100.72", "2001:db8:ix::72");
      const switchedExitRuleId = 0x0040_0000 | ssRule.id;
      const dualExitAct = (dualExitHb.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === switchedExitRuleId && a.forwardType === "justforward");
      assert.equal(dualExitAct?.portForward?.justforwardTcpMode, "sockmap", "dual-stack Exit receiving IPv4 tunnel traffic for IPv6 landing must auto-switch to sockmap");
      assert.ok((dualExitHb.guardRules || []).some((g: any) => g.ruleId === switchedExitRuleId && g.protocol === "both" && g.engineMode === "justforward_sockmap"), "dual-stack cross-family Exit must emit both TCP+UDP justforward_sockmap dataplane guard");

      // Regression 3: PROXY Protocol on JustForward tunnels (jf_tc_l4) must be honored (not stripped) and auto-switch Entry + Exit to sockmap.
      await caller.tunnels.update({ id: jfTun.id, proxyProtocolSend: true, proxyProtocolVersion: 2 });
      const ppEntryHb = await sendHb("d".repeat(48), "203.0.113.11");
      const ppEntryAct = (ppEntryHb.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === jfRule.id && a.forwardType === "justforward");
      const ppEntryGuard = (ppEntryHb.guardRules || []).find((g: any) => g.ruleId === jfRule.id && g.engineMode === "justforward_sockmap");
      assert.equal(ppEntryAct?.portForward?.justforwardTcpMode, "sockmap", "JustForward tunnel with proxyProtocolSend must auto-switch Entry to sockmap");
      assert.equal(ppEntryGuard?.proxyProtocolSend, true, "Entry justforward_sockmap guard must send PROXY Protocol to Exit");
      assert.equal(ppEntryGuard?.proxyProtocolVersion, 2, "Entry guard must preserve PROXY Protocol v2");
      const ppExitHb = await sendHb("c".repeat(48), "198.51.100.72");
      const ppExitAct = (ppExitHb.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === expectedExitRuleId && a.forwardType === "justforward");
      const ppExitGuard = (ppExitHb.guardRules || []).find((g: any) => g.ruleId === expectedExitRuleId && g.engineMode === "justforward_sockmap");
      assert.equal(ppExitAct?.portForward?.justforwardTcpMode, "sockmap", "JustForward tunnel with proxyProtocolSend must auto-switch Exit to sockmap");
      assert.equal(ppExitGuard?.proxyProtocolReceive, true, "Exit guard must receive PROXY Protocol from Entry");
      assert.equal(ppExitGuard?.proxyProtocolSend, true, "Exit guard must forward PROXY Protocol to landing");
      await caller.tunnels.update({ id: jfTun.id, proxyProtocolSend: false });
      const ppOffEntryHb = await sendHb("d".repeat(48), "203.0.113.11");
      const ppOffEntryAct = (ppOffEntryHb.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === jfRule.id && a.forwardType === "justforward");
      assert.equal(ppOffEntryAct?.portForward?.justforwardTcpMode, "tc_l4", "disabling proxyProtocolSend must auto-upgrade JustForward Entry back to tc_l4");

      // Regression 4: Loopback (127.0.0.1) or host-self IP targets cannot be L2-redirected by TC-BPF (RTN_LOCAL);
      // both Tunnel Exit and Direct JustForward rules MUST auto-switch to sockmap + userspace UDP ("both").
      const localExitRule = await caller.rules.create({
        name: "SS2022-LocalOnExit", hostId: e1, forwardType: "gost", tunnelId: gostTun.id,
        protocol: "both", sourcePort: 24502, targetIp: "127.0.0.1", targetPort: 8388,
      });
      const localDirectRule = await caller.rules.create({
        name: "Direct-LocalOnEntry", hostId: e1, forwardType: "justforward",
        protocol: "both", sourcePort: 24503, targetIp: "127.0.0.1", targetPort: 8388,
      });
      const localExitHb = await sendHb("c".repeat(48), "198.51.100.72");
      const localExitRuleId = 0x0040_0000 | localExitRule.id;
      const localExitAct = (localExitHb.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === localExitRuleId && a.forwardType === "justforward");
      assert.equal(localExitAct?.portForward?.justforwardTcpMode, "sockmap", "Tunnel Exit targeting 127.0.0.1 must auto-switch to sockmap");
      assert.ok((localExitHb.guardRules || []).some((g: any) => g.ruleId === localExitRuleId && g.protocol === "both" && g.engineMode === "justforward_sockmap"), "Tunnel Exit targeting 127.0.0.1 must emit TCP+UDP sockmap guard");

      const localEntryHb = await sendHb("d".repeat(48), "203.0.113.11");
      const localDirectAct = (localEntryHb.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === localDirectRule.id && a.forwardType === "justforward");
      assert.equal(localDirectAct?.portForward?.justforwardTcpMode, "sockmap", "Direct JustForward targeting 127.0.0.1 must auto-switch to sockmap");
      assert.ok((localEntryHb.guardRules || []).some((g: any) => g.ruleId === localDirectRule.id && g.protocol === "both" && g.engineMode === "justforward_sockmap"), "Direct JustForward targeting 127.0.0.1 must emit TCP+UDP sockmap guard");
    } finally {
      await new Promise<void>((r) => hbServer.close(() => r()));
    }
  } finally {
    await closeDatabase();
    ENV.sqlitePath = prevSqlite;
    ENV.databaseType = prevDbType;
    ENV.databaseConfigPath = prevDbCfg;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("safety: install-agent.sh preserves multi-queue mq+fq qdiscs and applies best-effort high-BDP TCP/BBR sysctl tuning", async () => {
  const { execFile } = await import("node:child_process");
  const { promisify } = await import("node:util");
  const execFileAsync = promisify(execFile);

  const scriptPath = path.resolve(process.cwd(), "scripts/install-agent.sh");
  // 1. Strict POSIX /bin/sh syntax validation.
  await execFileAsync("sh", ["-n", scriptPath]);

  const scriptSrc = fs.readFileSync(scriptPath, "utf8");
  const fnStart = scriptSrc.indexOf("\nenable_justforward_fq_qdisc()");
  assert.ok(fnStart >= 0, "install-agent.sh must define enable_justforward_fq_qdisc");
  const fnEnd = scriptSrc.indexOf("\nis_pid_running()", fnStart);
  assert.ok(fnEnd > fnStart, "unable to locate end of enable_justforward_fq_qdisc");
  const fnBody = scriptSrc.slice(fnStart, fnEnd);

  // Static contract checks for P0-2 (multi-queue mq preservation) and P0-5 (high-BDP TCP tuning).
  assert.match(fnBody, /queues\/tx-\*/);
  assert.match(fnBody, /root mq/);
  assert.match(fnBody, /root fq/);
  assert.match(fnBody, /net\.core\.default_qdisc = fq/);
  assert.match(fnBody, /net\.ipv4\.tcp_congestion_control = bbr/);
  assert.match(fnBody, /net\.core\.rmem_max = 33554432/);
  assert.match(fnBody, /net\.core\.wmem_max = 33554432/);
  assert.match(fnBody, /net\.ipv4\.tcp_rmem = 4096 131072 33554432/);
  assert.match(fnBody, /net\.ipv4\.tcp_wmem = 4096 131072 33554432/);
  assert.match(fnBody, /net\.ipv4\.tcp_slow_start_after_idle = 0/);
  assert.match(fnBody, /net\.ipv4\.tcp_mtu_probing = 1/);

  const mainEntryMarker = "\nconfigure_options_and_proxy \"$@\"";
  const markerIdx = scriptSrc.indexOf(mainEntryMarker);
  assert.ok(markerIdx > 0, "install-agent.sh must have configure_options_and_proxy entry point");
  const libSrc = scriptSrc.slice(0, markerIdx);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-install-qdisc-"));
  try {
    const libPath = path.join(tmpDir, "install-lib.sh");
    fs.writeFileSync(libPath, `${libSrc}\n`, "utf8");

    const mkIf = (root: string, name: string, operstate: string, txCount: number, rxCount = 1) => {
      const ifDir = path.join(root, name);
      fs.mkdirSync(ifDir, { recursive: true });
      fs.writeFileSync(path.join(ifDir, "operstate"), `${operstate}\n`, "utf8");
      if (txCount > 0 || rxCount > 0) {
        const qDir = path.join(ifDir, "queues");
        fs.mkdirSync(qDir, { recursive: true });
        for (let i = 0; i < txCount; i += 1) fs.mkdirSync(path.join(qDir, `tx-${i}`), { recursive: true });
        for (let i = 0; i < rxCount; i += 1) fs.mkdirSync(path.join(qDir, `rx-${i}`), { recursive: true });
      }
    };

    // 2. Full scenario: BBR supported + multi-queue (eth0 -> mq), multi-queue fallback (ens3 -> mq fails -> fq),
    // single-queue (eth1 -> fq), virtual without queues/ (wg0 -> fq), down/excluded interfaces skipped.
    const case1Dir = path.join(tmpDir, "case-bbr-mq");
    const bin1 = path.join(case1Dir, "bin");
    const sysctlDir1 = path.join(case1Dir, "sysctl.d");
    const sysNet1 = path.join(case1Dir, "sys-net");
    const availCc1 = path.join(case1Dir, "tcp_available_congestion_control");
    const timelineLog1 = path.join(case1Dir, "timeline.log");
    fs.mkdirSync(bin1, { recursive: true });
    fs.mkdirSync(sysctlDir1, { recursive: true });
    fs.mkdirSync(sysNet1, { recursive: true });
    fs.writeFileSync(availCc1, "reno cubic bbr\n", "utf8");

    mkIf(sysNet1, "eth0", "up", 4, 4);
    mkIf(sysNet1, "ens3", "up", 2, 2);
    mkIf(sysNet1, "eth1", "up", 1, 1);
    mkIf(sysNet1, "wg0", "unknown", 0, 0);
    mkIf(sysNet1, "eth2", "down", 4, 4);
    mkIf(sysNet1, "lo", "unknown", 4, 4);
    mkIf(sysNet1, "docker0", "up", 4, 4);
    mkIf(sysNet1, "veth9abc", "up", 4, 4);
    mkIf(sysNet1, "br-1234", "up", 4, 4);
    fs.writeFileSync(path.join(sysNet1, "bonding_masters"), "\n", "utf8");

    fs.writeFileSync(
      path.join(bin1, "modprobe"),
      `#!/bin/sh\nprintf 'modprobe %s\\n' "$*" >> "${timelineLog1}"\nexit 0\n`,
      { mode: 0o755 },
    );
    fs.writeFileSync(
      path.join(bin1, "sysctl"),
      `#!/bin/sh\nprintf 'sysctl %s\\n' "$*" >> "${timelineLog1}"\nexit 0\n`,
      { mode: 0o755 },
    );
    fs.writeFileSync(
      path.join(bin1, "tc"),
      [
        "#!/bin/sh",
        `printf 'tc %s\\n' "$*" >> "${timelineLog1}"`,
        'if [ "${4:-}" = "ens3" ] && [ "${6:-}" = "mq" ]; then exit 2; fi',
        "exit 0",
      ].join("\n") + "\n",
      { mode: 0o755 },
    );

    const run1 = await execFileAsync(
      "sh",
      [
        "-eu",
        "-c",
        `. "${libPath}"
         JUSTFORWARD_SYSCTL_D_DIR="${sysctlDir1}"
         JUSTFORWARD_PROC_TCP_AVAIL_CC="${availCc1}"
         JUSTFORWARD_SYS_CLASS_NET="${sysNet1}"
         enable_justforward_fq_qdisc`,
      ],
      { env: { PATH: `${bin1}:${process.env.PATH || "/usr/local/bin:/usr/bin:/bin"}` } },
    );
    assert.equal(run1.stderr, "", "expected clean stderr on multi-queue/BBR run");

    const timeline1 = fs.readFileSync(timelineLog1, "utf8").trim().split("\n");
    const defaultQdiscIdx = timeline1.indexOf("sysctl -w net.core.default_qdisc=fq");
    const bbrIdx = timeline1.indexOf("sysctl -w net.ipv4.tcp_congestion_control=bbr");
    const firstTcIdx = timeline1.findIndex((line) => line.startsWith("tc "));
    assert.ok(timeline1.includes("modprobe tcp_bbr"), "modprobe tcp_bbr must run best-effort");
    assert.ok(defaultQdiscIdx >= 0, "default_qdisc=fq must be applied live");
    assert.ok(bbrIdx > defaultQdiscIdx, "default_qdisc=fq must be applied before bbr");
    assert.ok(firstTcIdx > defaultQdiscIdx, "default_qdisc=fq must be applied before touching tc qdiscs");
    for (const expectedSysctl of [
      "sysctl -w net.core.rmem_max=33554432",
      "sysctl -w net.core.wmem_max=33554432",
      "sysctl -w net.ipv4.tcp_rmem=4096 131072 33554432",
      "sysctl -w net.ipv4.tcp_wmem=4096 131072 33554432",
      "sysctl -w net.ipv4.tcp_slow_start_after_idle=0",
      "sysctl -w net.ipv4.tcp_mtu_probing=1",
    ]) {
      assert.ok(timeline1.includes(expectedSysctl), `missing live sysctl call: ${expectedSysctl}`);
    }

    const tcCalls1 = timeline1.filter((line) => line.startsWith("tc "));
    assert.ok(tcCalls1.includes("tc qdisc replace dev eth0 root mq"), "multi-queue eth0 must preserve root mq");
    assert.equal(tcCalls1.includes("tc qdisc replace dev eth0 root fq"), false, "multi-queue eth0 must NOT collapse to root fq");
    assert.ok(tcCalls1.includes("tc qdisc replace dev ens3 root mq"), "multi-queue ens3 must attempt root mq first");
    assert.ok(tcCalls1.includes("tc qdisc replace dev ens3 root fq"), "multi-queue ens3 must fall back to root fq when mq fails");
    assert.ok(
      tcCalls1.indexOf("tc qdisc replace dev ens3 root mq") < tcCalls1.indexOf("tc qdisc replace dev ens3 root fq"),
      "ens3 fallback to root fq must happen after root mq fails",
    );
    assert.ok(tcCalls1.includes("tc qdisc replace dev eth1 root fq"), "single-queue eth1 must use root fq");
    assert.equal(tcCalls1.includes("tc qdisc replace dev eth1 root mq"), false, "single-queue eth1 must not request root mq");
    assert.ok(tcCalls1.includes("tc qdisc replace dev wg0 root fq"), "0-queue virtual wg0 must use root fq");
    for (const skipped of ["eth2", "lo", "docker0", "veth9abc", "br-1234", "bonding_masters"]) {
      assert.equal(tcCalls1.some((line) => line.includes(`dev ${skipped} `)), false, `interface ${skipped} must be skipped`);
    }

    const conf1 = fs.readFileSync(path.join(sysctlDir1, "99-justforward-engine.conf"), "utf8").trim().split("\n");
    for (const expectedLine of [
      "net.core.default_qdisc = fq",
      "net.ipv4.tcp_congestion_control = bbr",
      "net.core.rmem_max = 33554432",
      "net.core.wmem_max = 33554432",
      "net.ipv4.tcp_rmem = 4096 131072 33554432",
      "net.ipv4.tcp_wmem = 4096 131072 33554432",
      "net.ipv4.tcp_slow_start_after_idle = 0",
      "net.ipv4.tcp_mtu_probing = 1",
    ]) {
      assert.ok(conf1.includes(expectedLine), `99-justforward-engine.conf missing line: ${expectedLine}`);
    }

    // 3. Old/restricted kernel without BBR (including `bbr2` false-positive token):
    // must NOT persist net.ipv4.tcp_congestion_control = bbr and must still persist remaining tuning cleanly.
    const case2Dir = path.join(tmpDir, "case-no-bbr");
    const bin2 = path.join(case2Dir, "bin");
    const sysctlDir2 = path.join(case2Dir, "sysctl.d");
    const sysNet2 = path.join(case2Dir, "sys-net");
    const availCc2 = path.join(case2Dir, "tcp_available_congestion_control");
    fs.mkdirSync(bin2, { recursive: true });
    fs.mkdirSync(sysctlDir2, { recursive: true });
    fs.mkdirSync(sysNet2, { recursive: true });
    fs.writeFileSync(availCc2, "reno cubic bbr2\n", "utf8");
    fs.writeFileSync(path.join(bin2, "modprobe"), "#!/bin/sh\nexit 1\n", { mode: 0o755 });
    fs.writeFileSync(
      path.join(bin2, "sysctl"),
      '#!/bin/sh\ncase "$*" in *tcp_congestion_control=bbr*) exit 1 ;; esac\nexit 0\n',
      { mode: 0o755 },
    );
    fs.writeFileSync(path.join(bin2, "tc"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });

    await execFileAsync(
      "sh",
      [
        "-eu",
        "-c",
        `. "${libPath}"
         JUSTFORWARD_SYSCTL_D_DIR="${sysctlDir2}"
         JUSTFORWARD_PROC_TCP_AVAIL_CC="${availCc2}"
         JUSTFORWARD_SYS_CLASS_NET="${sysNet2}"
         enable_justforward_fq_qdisc`,
      ],
      { env: { PATH: `${bin2}:${process.env.PATH || "/usr/local/bin:/usr/bin:/bin"}` } },
    );

    const conf2 = fs.readFileSync(path.join(sysctlDir2, "99-justforward-engine.conf"), "utf8");
    assert.doesNotMatch(conf2, /tcp_congestion_control/, "unsupported kernel must not persist bbr sysctl");
    assert.match(conf2, /^net\.core\.default_qdisc = fq$/m);
    assert.match(conf2, /^net\.core\.rmem_max = 33554432$/m);
    assert.match(conf2, /^net\.ipv4\.tcp_mtu_probing = 1$/m);

    // 4. Fully locked-down container: all modprobe/sysctl/tc fail and sysctl.d is absent -> must exit 0.
    const case3Dir = path.join(tmpDir, "case-restricted-container");
    const bin3 = path.join(case3Dir, "bin");
    const sysNet3 = path.join(case3Dir, "sys-net");
    fs.mkdirSync(bin3, { recursive: true });
    fs.mkdirSync(sysNet3, { recursive: true });
    mkIf(sysNet3, "eth0", "up", 4, 4);
    mkIf(sysNet3, "eth1", "up", 1, 1);
    for (const tool of ["modprobe", "sysctl", "tc"]) {
      fs.writeFileSync(path.join(bin3, tool), "#!/bin/sh\nexit 1\n", { mode: 0o755 });
    }

    await execFileAsync(
      "sh",
      [
        "-eu",
        "-c",
        `. "${libPath}"
         JUSTFORWARD_SYSCTL_D_DIR="${path.join(case3Dir, "nonexistent-sysctl.d")}"
         JUSTFORWARD_PROC_TCP_AVAIL_CC="${path.join(case3Dir, "missing-avail-cc")}"
         JUSTFORWARD_SYS_CLASS_NET="${sysNet3}"
         enable_justforward_fq_qdisc`,
      ],
      { env: { PATH: `${bin3}:${process.env.PATH || "/usr/local/bin:/usr/bin:/bin"}` } },
    );

    // 5. Kernel autoload fallback: tcp_available_congestion_control absent, sysctl -w bbr succeeds -> persists bbr.
    const case4Dir = path.join(tmpDir, "case-bbr-autoload");
    const bin4 = path.join(case4Dir, "bin");
    const sysctlDir4 = path.join(case4Dir, "sysctl.d");
    const sysNet4 = path.join(case4Dir, "sys-net");
    fs.mkdirSync(bin4, { recursive: true });
    fs.mkdirSync(sysctlDir4, { recursive: true });
    fs.mkdirSync(sysNet4, { recursive: true });
    fs.writeFileSync(path.join(bin4, "modprobe"), "#!/bin/sh\nexit 1\n", { mode: 0o755 });
    fs.writeFileSync(path.join(bin4, "sysctl"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    fs.writeFileSync(path.join(bin4, "tc"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });

    await execFileAsync(
      "sh",
      [
        "-eu",
        "-c",
        `. "${libPath}"
         JUSTFORWARD_SYSCTL_D_DIR="${sysctlDir4}"
         JUSTFORWARD_PROC_TCP_AVAIL_CC="${path.join(case4Dir, "missing-avail-cc")}"
         JUSTFORWARD_SYS_CLASS_NET="${sysNet4}"
         enable_justforward_fq_qdisc`,
      ],
      { env: { PATH: `${bin4}:${process.env.PATH || "/usr/local/bin:/usr/bin:/bin"}` } },
    );

    const conf4 = fs.readFileSync(path.join(sysctlDir4, "99-justforward-engine.conf"), "utf8");
    assert.match(conf4, /^net\.ipv4\.tcp_congestion_control = bbr$/m, "successful sysctl -w bbr test must persist bbr");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
