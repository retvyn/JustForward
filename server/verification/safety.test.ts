import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import express from "express";
import { createPanelWebApp, trpcOriginCsrfGuard } from "../index";
import { assertSafeOutboundHost, assertSafeOutboundUrl, closeBackendListener, configureBackendListenerRuntime, createBoundedBodyParser, isAgentRoutePath, isRestrictedIp, normalizeRoutePath, resolveRequestId, serveClient, syncBackendListener } from "../backendListener";
import { databaseUnavailableApiGuard, respondIfDatabaseUnavailable } from "../databaseHealthRoutes";
import { createPlaintextPanelBackup, decryptMigrationSnapshotBackup, encryptMigrationSnapshot, importMigrationSnapshot } from "../migration";
import { deleteExpiredHistoryRows, rowDate, rowEpochSec } from "../repositories/repositoryUtils";
import { missingPortForwardToolMessage, portForwardToolPreflight, refreshUserForwardEndpoints } from "../routers/helpers";
import { agentFastLivenessTracker, AgentRuntimeRecoveryCoordinator, agentRuntimeRecoveryCoordinator, getAgentToolInventory, getAgentToolReasons, getLastAuthenticatedAgentActivity, HostNetworkLive, hostNetworkLive, recordAuthenticatedAgentActivity, registerPresenceCapableHost, updateAgentToolInventory } from "../agentRuntimeState";
import { assertJustForwardRuleConstraints, normalizeProxyProtocolInput, requireMainBackupAllowed } from "../routers/rules.crud";
import { getCachedTrafficRuleContext, getTrafficRuleContextCacheStats, resolveTrafficRuleContextsCached, shouldAccountForwardRuleTraffic, trafficAccountingHostIds } from "../trafficIngestPipeline";
import { SelfTestSweepActivity, startSelfTestSweepTimer } from "../repositories/forwardRuleRepository";
import { agentTokenFingerprint, decryptPayload, encryptPayload, getAgentCryptoCacheStats, rememberEncryptedEnvelope, resetAgentCryptoCaches, signAgentAuthProof, signAgentChallengeAuthProof, verifyAgentAuthProofDetails } from "../agentCrypto";
import { consumeAgentAuthChallenge, issueAgentAuthChallenge, resetAgentAuthChallengesForTests } from "../agentAuthChallenge";
import { generateInstallScript, resolveAgentTokenFromAuthorization } from "../agentRoutes";
import { authCaptcha, AuthCaptchaService, authRateLimitState, authRateLimitStoreSizesForTests, clearAuthRateLimitStateForTests, getAuthAttemptKey, hasAuthRateLimitPruneTimerForTests, pruneAuthRateLimitState, recordAuthFailure } from "../authCaptcha";
import { AgentHeartbeatGate } from "../agentHeartbeatGate";
import { agentProbeCounterReportGate, AgentProbeCounterReportGate, AgentTcpingReportGate, getAgentReportLogCacheStats } from "../agentReportRoutes";
import { agentUpgradeRolloutManager, AgentUpgradeRolloutManager, planAgentUpgradeWaves } from "../agentUpgradeRollout";
import { databaseHealth, DatabaseNetworkTimeoutError, guardDatabasePool, startDatabaseHealthMonitor } from "../databaseHealthState";
import { buildPortForwardSpec, sanitizeStructuredAgentAction } from "../agentHeartbeatRoute";
import { extractOciAppLayerTarGz, fetchBufferWithStallTimeout } from "../dockerSelfUpgrade";
import { createQueryCache, createRequestWorkPool, keyedTaskDepth, keyedTaskMapSize, setBoundedMapValue, withKeyedTaskLock, withTrafficBillingUserLock } from "../boundedCache";
import { AgentStatusOrderGuard } from "../agentStatusOrdering";
import { createBackgroundSummaryCache, dashboardSummaries } from "../backgroundSummaryCache";
import { isDashboardSummaryRefreshTimerArmed, startDashboardSummaryRefresh } from "../dashboardSummaryRefresh";
import { queuedRuleTasks, RuleTaskQueue } from "../routers/rules";
import { closeDatabase, executeRaw, insertAndGetId, nowDate } from "../dbRuntime";
import { parseForwardGroupFailoverTargets } from "../routers/forwardGroups";
import { hashPassword } from "../repositories/userRepository";
import { appRouter } from "../routers";
import { createContext } from "../_core/context";
import { createLoginAuthSession, signHs256Jwt } from "../session";
import { ENV, resolveCookieSecret } from "../env";
import * as db from "../db";
import { COOKIE_NAME, SESSION_REPLACED_ERR_MSG } from "../../shared/const";
import { aggregateHopTestResults, bumpTunnelRuntimeGeneration, getForwardGroupAutoLatencyStats, getTunnelAutoLatencyStats, getTunnelMultiEntryLatencyStats, getTunnelRuntimeCacheStats, planManualTunnelProbes, recordForwardGroupAutoHopLatency, recordTunnelAutoHopLatency, recordTunnelMultiEntryLatency, recordTunnelRuntimeHostStatus, tunnelDetailsMatchTopology, tunnelProbeTopologyKey } from "../linkLatencyState";
import { resolveMemberAgentLiveness } from "../repositories/forwardGroupRepository";
import { buildLinkSpeedPlan, cancelLinkSpeedJob, completeIperf3AgentTask, completeLookingGlassAgentTask, createLinkSpeedJob, enqueueIperf3AgentTask, enqueueLookingGlassAgentTask, getIperf3CacheStats, getIperf3Status, getLinkSpeedCacheStats, getLookingGlassAgentTaskStatus, getLookingGlassCacheStats, hasQueuedIperf3AgentTasks, pruneIperf3AgentTaskStates, pruneLinkSpeedTasks, pruneLookingGlassAgentTaskStates, recordLinkSpeedCapability, reportLinkSpeedTask, takeLinkSpeedTasks } from "../agentDiagTasks";
import { clearHostPortReservationsForTest, releaseHostPortReservations, reservedHostPorts, tryReserveHostPort } from "../portReservations";
import { clearPanelUrlRollout, getPanelUrlFailureBackoffSize, recordPanelUrlStatus } from "../agentPanelUrlRollout";
import { clearLinkAccessScopeCache, gateForwardRulesForRuntime, getLinkAccessScope, loadLinkAccessScopesBatch } from "../linkAccessView";
import { clearAllAgentUninstallTombstones, clearHostTcpingRequest, closeAllAgentEventClients, getAgentEventHeartbeatTimerCount, getAgentEventQueueStats, isAgentEventMaintenanceTimerActive, registerAgentEventClient, requestHostTcping, setAgentEventLimitsForTest } from "../agentEvents";
import { getHostTrafficBaselineCacheSize, getProbeCounterStatistics, queryLatencyChartBuckets } from "../repositories/metricsRepository";
import { getPendingRuleQuotaReservationCount, reserveRuleCreateQuota } from "../ruleQuotaReservations";
import { computeNextMidnightDelayMs, isSchedulerRunning, startBackgroundServices, startScheduler, stopBackgroundServices, stopScheduler } from "../scheduler";
import { selectResolvedTargetIp } from "../forwardProtocols";
import { cachedAddressCountry, clearHostGeoCache, getHostGeoCacheStats, lookupAddressGeo } from "../hostGeo";
import { ForwardGroupEvaluationQueue, ForwardGroupHealthRecheckScheduler, getForwardGroupFailoverRuntime, isActivityFreshAt } from "../repositories/forwardGroupRepository";
import { appendJsonLog, computeNextPanelLogRetentionDelayMs, flushJsonLogWrites, getLogFileStoreStats, isPanelLoggerRetentionActive, pruneJsonLogFile, stopPanelLoggerRetention } from "../_core/panelLogger";
import { readBoundedResponseText } from "../_core/systemRouter";
import { buildTarGz, closeServer, httpRequest, listenTemp, mkCtx, mkMockSseRes, openClonedTestDb, postEnc, seedHost, seedRule, seedTunnel, seedUser, withAgentRouter, withTempDir } from "./testFixture";

const execFileAsync = promisify(execFile);
function signHs384JwtForTest(payload: Record<string, unknown>, secret: string, expiresInSec = 300) {
  const iat = Math.floor(Date.now() / 1000), hdr = Buffer.from(JSON.stringify({ alg: "HS384", typ: "JWT" })).toString("base64url"), body = Buffer.from(JSON.stringify({ ...payload, iat, exp: iat + expiresInSec })).toString("base64url");
  return `${hdr}.${body}.${crypto.createHmac("sha384", secret).update(`${hdr}.${body}`).digest("base64url")}`;
}

test("safety [BUG-010 & Wave 6]: strict dual-port isolation (54321/54322), case/slash normalization, security headers & HS256 JWT pinning", async () => {
  assert.equal(normalizeRoutePath("//API///Agent/Auth-Challenge?x=1"), "/api/agent/auth-challenge");
  for (const p of ["/API/agent/auth-challenge", "//api/sync", "/Api/Stream", "///API/agent/heartbeat"]) assert.equal(isAgentRoutePath(p), true);
  for (const p of ["/API/trpc/auth.me", "//api/trpc/auth.me", "/hosts", "/"]) assert.equal(isAgentRoutePath(p), false);
  const web = await listenTemp(createPanelWebApp()), probe = await listenTemp(express()), backendPort = probe.port; await closeServer(probe.server);
  try {
    configureBackendListenerRuntime({ webPort: web.port, listenHost: "127.0.0.1" });
    const synced = await syncBackendListener(backendPort); assert.equal(synced.activePort, backendPort); assert.equal(synced.sharedWithWebPort, false);
    for (const p of ["/api/agent/heartbeat", "/api/agent/register", "/api/agent/auth-challenge", "/api/sync", "/api/stream", "/API/agent/auth-challenge", "//api/sync", "/Api/Stream", "/API/unknown", "/ASSETS/missing.js"]) {
      const r = await httpRequest(web.port, p, { method: /stream|challenge|unknown|missing/i.test(p) ? "GET" : "POST" });
      assert.equal(r.status, 404, `Web leaked ${p}`); assert.equal(r.headers["x-content-type-options"], "nosniff"); assert.equal(r.headers["x-frame-options"], "DENY"); assert.equal(r.headers["x-powered-by"], undefined);
    }
    for (const p of ["/", "/login", "/api/trpc/auth.me", "/API/trpc/auth.me", "//api/trpc/auth.me", "/assets/index-abc.js"]) {
      const r = await httpRequest(backendPort, p); assert.equal(r.status, 404, `Agent leaked ${p}`); assert.equal(r.headers["x-content-type-options"], "nosniff"); assert.equal(r.headers["x-frame-options"], "DENY");
    }
    const ch = await httpRequest(backendPort, "/api/agent/auth-challenge"); assert.equal(ch.status, 200); assert.equal(JSON.parse(ch.body).v, 2);
  } finally { await closeBackendListener(); await closeServer(web.server); }
  try {
    databaseHealth.unavailable(Object.assign(new Error("connect ECONNREFUSED 127.0.0.1:5432"), { code: "ECONNREFUSED" }));
    for (const reqPath of ["/API/agent/heartbeat", "//api/sync"]) {
      let status = 200, nextCalled = false; const headers: Record<string, string> = {};
      const res: any = { setHeader: (k: string, v: string) => { headers[k] = v; }, status: (c: number) => ((status = c), res), json: () => res };
      databaseUnavailableApiGuard({ path: reqPath } as any, res, () => { nextCalled = true; });
      assert.equal(nextCalled, false); assert.equal(status, 503); assert.equal(headers["Retry-After"], "15");
    }
  } finally { databaseHealth.healthy(); }
  const prevSecret = ENV.cookieSecret; ENV.cookieSecret = "wave6-jwt-pinning-test-secret-0123456789";
  try { assert.equal((await createContext({ req: { headers: { authorization: `Bearer ${signHs384JwtForTest({ userId: 1, sid: "sid-hs384", kind: "browser" }, ENV.cookieSecret)}`, host: "127.0.0.1:54321" }, cookies: {}, protocol: "http", secure: false } as any, res: { clearCookie: () => undefined } as any, info: {} as any })).user, null); } finally { ENV.cookieSecret = prevSecret; }
});

test("safety [BUG-013]: AES-256-CTR/HMAC tamper, replay, clock-skew, ctBuffer validation, Z3 V2 challenge & anti-wedge sweep", () => {
  resetAgentCryptoCaches(); resetAgentAuthChallengesForTests();
  const tok = "jf_safety_secret_token_0123456789abcdef", nowMs = 1_750_000_000_000, env = encryptPayload({ hello: "world", seq: 1 }, tok, { timestampMs: nowMs }), flip = (h: string) => `${(parseInt(h.slice(0, 2), 16) ^ 0x01).toString(16).padStart(2, "0")}${h.slice(2)}`;
  assert.deepEqual(decryptPayload(env, tok, { nowMs }), { hello: "world", seq: 1 });
  for (const [e, t] of [[{ ...env, ct: flip(env.ct) }, tok], [{ ...env, iv: flip(env.iv) }, tok], [{ ...env, mac: flip(env.mac) }, tok], [env, `${tok}-wrong`]] as const) assert.throws(() => decryptPayload(e, t, { nowMs }), /MAC verification failed/i);
  assert.throws(() => decryptPayload(env, tok, { nowMs: nowMs + 700_000 }), /timestamp out of window/i); assert.throws(() => decryptPayload(env, tok, { nowMs: nowMs - 700_000 }), /timestamp out of window/i);
  rememberEncryptedEnvelope(env, nowMs); assert.throws(() => decryptPayload(env, tok, { nowMs }), /replay detected/i);
  const ctBuffer = Buffer.from(env.ct, "hex"); assert.deepEqual(decryptPayload(env, tok, { ctBuffer, nowMs, rememberReplay: false }), { hello: "world", seq: 1 });
  assert.throws(() => decryptPayload({ ...env, iv: `zz${env.iv.slice(2)}` }, tok, { ctBuffer, nowMs, rememberReplay: false }), /Invalid IV format/);
  assert.throws(() => decryptPayload({ ...env, mac: `zz${env.mac.slice(2)}` }, tok, { ctBuffer, nowMs, rememberReplay: false }), /Invalid MAC format/);
  assert.throws(() => decryptPayload({ ...env, mac: "aa".repeat(8) }, tok, { ctBuffer, nowMs, rememberReplay: false, skipEnvelopeValidation: true }), /Invalid MAC format/);
  const fp = agentTokenFingerprint(tok), v1 = `v1.${fp}.${nowMs}.0123456789abcdef.${signAgentAuthProof({ token: tok, method: "POST", path: "/api/agent/heartbeat", bodyText: "{}", ts: nowMs, nonce: "0123456789abcdef" })}`;
  assert.equal(verifyAgentAuthProofDetails({ raw: v1, candidateTokens: [tok], method: "POST", path: "/api/agent/heartbeat", bodyText: "{}", nowMs })?.token, tok);
  assert.throws(() => verifyAgentAuthProofDetails({ raw: v1, candidateTokens: [tok], method: "POST", path: "/api/agent/heartbeat", bodyText: "{}", nowMs }), /replay detected/i);
  assert.equal(verifyAgentAuthProofDetails({ raw: v1, candidateTokens: [tok], method: "POST", path: "/api/agent/heartbeat", bodyText: '{"tamper":1}', nowMs }), null);
  const issuedAt = 10_000_000, ch1 = issueAgentAuthChallenge(issuedAt); assert.equal(consumeAgentAuthChallenge(ch1, issuedAt - 999), true); assert.equal(consumeAgentAuthChallenge(ch1, issuedAt + 600_000), false);
  const ch2 = issueAgentAuthChallenge(), v2 = `v2.${fp}.${ch2}.fedcba9876543210.${signAgentChallengeAuthProof({ token: tok, method: "POST", path: "/api/sync", bodyText: '{"a":1}', challenge: ch2, nonce: "fedcba9876543210" })}`;
  assert.equal(verifyAgentAuthProofDetails({ raw: v2, candidateTokens: [tok], method: "POST", path: "/api/sync", bodyText: '{"a":1}' })?.version, "v2");
  assert.equal(verifyAgentAuthProofDetails({ raw: v2, candidateTokens: [tok], method: "POST", path: "/api/sync", bodyText: '{"a":1}' }), null);
  resetAgentCryptoCaches(); assert.equal(getAgentCryptoCacheStats().sweepTimerActive, false);
  rememberEncryptedEnvelope(encryptPayload({ seq: 1 }, tok), 1_750_000_000_000); assert.equal(getAgentCryptoCacheStats().sweepTimerActive, true);
  const swBefore = getAgentCryptoCacheStats().replayCleanupSweeps; assert.deepEqual(decryptPayload(encryptPayload({ seq: 2 }, tok), tok), { seq: 2 }); assert.ok(getAgentCryptoCacheStats().replayCleanupSweeps > swBefore);
  resetAgentCryptoCaches(); assert.equal(getAgentCryptoCacheStats().sweepTimerActive, false);
});

test("safety [BUG-019 & CEX-8]: RBAC, cross-tenant isolation, account-disable session revocation & single-session kick-out", async () => {
  const fx = await openClonedTestDb("jf-safety-rbac-"), srv = await listenTemp(createPanelWebApp());
  try {
    await db.setSetting("authCaptchaEnabled", "false");
    const uA = await seedUser({ username: "tenant-a", maxRules: 10, maxPorts: 10 }), uB = await seedUser({ username: "tenant-b", maxRules: 10, maxPorts: 10 });
    const hostId = await seedHost(fx.adminId, { name: "edge-1", ip: "198.51.100.5", agentToken: "tok-rbac-1", portRangeStart: 10000, portRangeEnd: 20000 }), now = nowDate();
    await insertAndGetId("user_host_permissions", { userId: uA, hostId, createdAt: now }); await insertAndGetId("user_host_permissions", { userId: uB, hostId, createdAt: now });
    const ruleB = await seedRule(uB, hostId, { name: "b-secret-rule", sourcePort: 12001, targetIp: "203.0.113.10" });
    const [admin, userA] = await Promise.all([db.getUserById(fx.adminId), db.getUserById(uA)]);
    const anonC = appRouter.createCaller(mkCtx(null).ctx), uAC = appRouter.createCaller(mkCtx(userA).ctx), admC = appRouter.createCaller(mkCtx(admin).ctx);
    await assert.rejects(() => anonC.rules.list(), (e: any) => e?.code === "UNAUTHORIZED"); await assert.rejects(() => anonC.users.list(), (e: any) => e?.code === "UNAUTHORIZED");
    await assert.rejects(() => uAC.users.list(), (e: any) => e?.code === "FORBIDDEN"); await assert.rejects(() => uAC.hosts.create({ name: "rogue", ip: "198.51.100.99" }), (e: any) => e?.code === "FORBIDDEN");
    assert.equal((await uAC.rules.list()).some((r: any) => Number(r.id) === ruleB), false);
    await assert.rejects(() => uAC.rules.delete({ id: ruleB }), (e: any) => e?.code === "FORBIDDEN" || e?.code === "NOT_FOUND");
    await assert.rejects(() => uAC.rules.update({ id: ruleB, name: "pwned" }), (e: any) => e?.code === "FORBIDDEN" || e?.code === "NOT_FOUND");
    const sid = "sess-user-a-001"; await createLoginAuthSession({ userId: uA, sid, kind: "browser", expiresAt: new Date(Date.now() + 3600_000) });
    const jwtTok = signHs256Jwt({ userId: uA, sid, kind: "browser" }, ENV.cookieSecret, 3600);
    const checkCtx = () => createContext({ req: { ...mkCtx().ctx.req, headers: { authorization: `Bearer ${jwtTok}`, host: "panel.example.com" } }, res: mkCtx().ctx.res, info: {} as any });
    assert.equal((await checkCtx()).user?.id, uA); await admC.users.setAccountEnabled({ userId: uA, enabled: false });
    const after = await checkCtx(); assert.equal(after.user, null); assert.equal(after.authFailureReason, "account_disabled");
    const singleId = await seedUser({ username: "single-user", password: hashPassword("SinglePass123!"), role: "admin", mustChangePassword: false }), base = `http://127.0.0.1:${srv.port}`;
    const loginAt = async (h: string) => { const r = await fetch(`${base}/api/trpc/auth.login`, { method: "POST", headers: { "Content-Type": "application/json", Host: h }, body: JSON.stringify({ json: { username: "single-user", password: "SinglePass123!" } }) }); assert.equal(r.status, 200); const c = r.headers.getSetCookie()[0]?.split(";")[0]; assert.ok(c); return c; };
    const meAt = (cookie: string, host: string) => fetch(`${base}/api/trpc/auth.me`, { headers: { Cookie: cookie, Host: host } });
    const cA = await loginAt("panel-a.example.com"); assert.equal(((await (await meAt(cA, "panel-a.example.com")).json()) as any)?.result?.data?.json?.id, singleId);
    const cB = await loginAt("panel-b.example.com"); assert.equal(((await (await meAt(cB, "panel-b.example.com")).json()) as any)?.result?.data?.json?.id, singleId);
    const pubA = await fetch(`${base}/api/trpc/system.publicInfo`, { headers: { Cookie: cA, Host: "panel-a.example.com" } }); assert.equal(pubA.status, 200); assert.equal(pubA.headers.getSetCookie().length, 0);
    const meA2 = await meAt(cA, "panel-a.example.com"); assert.equal(meA2.status, 401); assert.equal(((await meA2.json()) as any)?.error?.json?.message, SESSION_REPLACED_ERR_MSG); assert.ok(meA2.headers.getSetCookie().some((c) => c.startsWith(`${cA.split("=")[0]}=;`)));
    await createLoginAuthSession({ userId: singleId, sid: "legacy-sid-before-upgrade", kind: "browser", expiresAt: new Date(Date.now() + 3600_000) });
    const legJwt = signHs256Jwt({ userId: singleId, sid: "legacy-sid-before-upgrade", kind: "browser" }, ENV.cookieSecret, 3600);
    const cC = await loginAt("panel-c.example.com"), meL = await meAt(`${COOKIE_NAME}=${legJwt}`, "panel-a.example.com");
    assert.equal(meL.status, 401); assert.equal(((await meL.json()) as any)?.error?.json?.message, SESSION_REPLACED_ERR_MSG); assert.equal(((await (await meAt(cC, "panel-c.example.com")).json()) as any)?.result?.data?.json?.id, singleId);
  } finally { await closeServer(srv.server); await fx.cleanup(); }
});

test("safety [BUG-021, BUG-024 & Wave 16]: SSRF/zone-ID, DB pool timeout, bounded body parser, tar/shell/static traversal, logFileStore, cookieSecret & response caps", async () => {
  for (const ip of ["127.0.0.1", "0.0.0.0", "169.254.169.254", "10.0.0.1", "172.16.0.5", "192.168.1.1", "100.64.0.1", "224.0.0.1", "::1", "::", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::127.0.0.1", "2002:7f00:0001::1", "fe80::1", "fc00::1"]) assert.equal(isRestrictedIp(ip, false), true, ip);
  assert.equal(isRestrictedIp("1.1.1.1", false), false); assert.equal(isRestrictedIp("2606:4700:4700::1111", false), false); assert.equal(isRestrictedIp("10.0.0.1", true), false); assert.equal(isRestrictedIp("127.0.0.1", true), true);
  for (const h of ["localhost", "foo.localhost", "db.internal", "printer.local", "169.254.169.254", `${"a".repeat(250)}.com`, "[fe80::1%eth0]"]) await assert.rejects(() => assertSafeOutboundHost(h, { purpose: "test" }));
  for (const u of ["file:///etc/passwd", "gopher://1.1.1.1:70/", "http://admin:pass@1.1.1.1/", "http://127.0.0.1:54321/"]) await assert.rejects(() => assertSafeOutboundUrl(u, { purpose: "test" }));
  const guarded = guardDatabasePool({ connect: async () => ({ query: () => new Promise(() => {}), release: () => {}, connection: { stream: { destroy() {} } } }), end: async () => {} }, "postgresql", () => ({ maxOpen: 1, queueLimit: 0, connectTimeoutMillis: 100 }), { queryTimeoutMs: 40, closeTimeoutMs: 50 });
  await assert.rejects(() => (guarded as any).query("SELECT 1"), (e: any) => e instanceof DatabaseNetworkTimeoutError); await (guarded as any).end();
  const mkMockRes = () => { const headers: Record<string, string> = {}; let statusCode = 200, body: any = null; return { headersSent: false, setHeader(k: string, v: string) { headers[k] = v; }, status(c: number) { statusCode = c; return this; }, json(b: any) { body = b; return this; }, destroy() {}, snap: () => ({ statusCode, headers, body }) } as any; };
  try {
    const rBusy = mkMockRes(); assert.equal(respondIfDatabaseUnavailable(Object.assign(new Error("locked"), { code: "SQLITE_BUSY" }), rBusy), true); assert.equal(rBusy.snap().headers["Retry-After"], "5");
    const rOut = mkMockRes(); assert.equal(respondIfDatabaseUnavailable(Object.assign(new Error("refused"), { code: "ECONNREFUSED" }), rOut), true); assert.equal(rOut.snap().headers["Retry-After"], "15");
    assert.equal(respondIfDatabaseUnavailable(new Error("ordinary"), mkMockRes()), false);
  } finally { databaseHealth.healthy(); }
  let bodyNow = 200_000; const bpApp = express();
  bpApp.use("/api/small", createBoundedBodyParser({ jsonLimitBytes: 256, maxConcurrent: 4, maxPerIp: 2 })); bpApp.post("/api/small", (_q, s) => s.json({ ok: true }));
  bpApp.use(createBoundedBodyParser({ jsonLimitBytes: 2 * 1024 * 1024, largeBodyLimit: 1, globalLargeBodyLimit: 10, now: () => bodyNow }));
  bpApp.post("/api/echo", (q, s) => s.json({ ok: true, len: String((q.body as any)?.pad || "").length }));
  bpApp.post("/api/sync/raw", (q, s) => s.json({ rawLen: Buffer.isBuffer((q as any).rawBodyBuffer) ? (q as any).rawBodyBuffer.length : 0 }));
  const bpSrv = await listenTemp(bpApp);
  try {
    const tooBig = JSON.stringify({ data: "x".repeat(512) }), r413 = await httpRequest(bpSrv.port, "/api/small", { method: "POST", headers: { "content-type": "application/json", "content-length": String(Buffer.byteLength(tooBig)) }, body: tooBig });
    assert.equal(r413.status, 413); assert.equal(r413.headers.connection, "close");
    const big1m = JSON.stringify({ pad: "x".repeat(1024 * 1024 + 64) });
    assert.equal((await httpRequest(bpSrv.port, "/api/echo", { method: "POST", headers: { "content-type": "application/json", "content-length": String(Buffer.byteLength(big1m)) }, body: big1m })).status, 200);
    assert.equal((await httpRequest(bpSrv.port, "/api/echo", { method: "POST", headers: { "content-type": "application/json", "transfer-encoding": "chunked" }, body: '{"pad":"x"}' })).status, 429);
    bodyNow = 10_000;
    assert.equal((await httpRequest(bpSrv.port, "/api/echo", { method: "POST", headers: { "content-type": "application/json", "content-length": String(Buffer.byteLength(big1m)) }, body: big1m })).status, 200);
    assert.equal(JSON.parse((await httpRequest(bpSrv.port, "/api/sync/raw", { method: "POST", headers: { "content-type": "application/json", "content-length": "12" }, body: '{"ping":123}' })).body).rawLen, 12);
  } finally { await closeServer(bpSrv.server); }
  const sanitized = sanitizeStructuredAgentAction({ action: "apply", ruleId: 1, commands: ["rm -rf /"], preCommands: ["id"], validateCommand: "sh -c pwn", managedConfigs: [{ path: "/etc/justforward/runtime/ok.json", content: "{}", mode: 0o777, validateCommand: "evil" }, { path: "/etc/passwd", content: "root", mode: 0o644 }] });
  assert.equal("commands" in sanitized, false); assert.equal(sanitized.managedConfigs.length, 1); assert.equal(sanitized.managedConfigs[0].mode, 0o600);
  for (const spec of [{ targetHost: "1.1.1.1; rm -rf /" }, { targetHost: "1.1.1.1", listenTransport: "tls; $(id)" }, { targetHost: "1.1.1.1", extraRemotes: ["1.1.1.1:443`id`"] }]) assert.throws(() => buildPortForwardSpec({ ruleId: 1, tool: "realm", listenPort: 8080, targetPort: 443, ...spec }));
  await withTempDir("jf-safety-fs-", async (tmpDir) => {
    const dest = path.join(tmpDir, "out");
    assert.throws(() => extractOciAppLayerTarGz(buildTarGz([{ name: "app/dist/../../escape.txt", content: "pwn" }]), dest), /traversal|unsafe|outside/i);
    assert.throws(() => extractOciAppLayerTarGz(buildTarGz([{ name: "app/dist/link", typeflag: "2", linkname: "/etc/passwd" }]), dest), /link|unsupported/i);
    assert.throws(() => extractOciAppLayerTarGz(buildTarGz([{ name: "app/dist/hlink", typeflag: "1", linkname: "/etc/passwd" }]), dest), /link|unsupported/i);
    assert.throws(() => extractOciAppLayerTarGz(buildTarGz(Array.from({ length: 10_002 }, (_, i) => ({ name: `other/f${i}`, content: "" }))), dest), /maximum entry count/);
    assert.equal(extractOciAppLayerTarGz(buildTarGz([{ name: "app/dist/index.js", content: "console.log(1);" }]), dest), 1);
    const distDir = path.join(tmpDir, ".panel-runtime", "releases", "v0.0.0-test", "client", "dist"), assetsDir = path.join(distDir, "assets"); fs.mkdirSync(assetsDir, { recursive: true });
    fs.writeFileSync(path.join(distDir, "index.html"), "<html><!--justforward-locale--></html>"); fs.writeFileSync(path.join(assetsDir, "index-abc12345.js"), "console.log('ok');");
    fs.writeFileSync(path.join(assetsDir, "index-abc12345.js.br"), zlib.brotliCompressSync("console.log('ok');")); fs.writeFileSync(path.join(assetsDir, "index-abc12345.js.gz"), zlib.gzipSync("console.log('ok');"));
    fs.writeFileSync(path.join(assetsDir, ".hidden-abc12345.js"), "secret"); fs.writeFileSync(path.join(assetsDir, ".hidden-abc12345.js.br"), zlib.brotliCompressSync("secret"));
    const sApp = express(); serveClient(sApp, distDir); const sSrv = await listenTemp(sApp);
    try {
      assert.equal((await httpRequest(sSrv.port, "/assets/index-abc12345.js", { headers: { "Accept-Encoding": "br, gzip" } })).headers["content-encoding"], "br");
      assert.equal((await httpRequest(sSrv.port, "/assets/index-abc12345.js", { headers: { "Accept-Encoding": "gzip" } })).headers["content-encoding"], "gzip");
      assert.equal((await httpRequest(sSrv.port, "/hosts")).status, 200);
      for (const p of ["/assets/.hidden-abc12345.js", "/assets/..%2findex.html", "/assets/foo%5cbar.js", "/api/nonexistent"]) assert.equal((await httpRequest(sSrv.port, p, { headers: { "Accept-Encoding": "br" } })).status, 404);
    } finally { await closeServer(sSrv.server); }
    const logFile = path.join(tmpDir, "test.jsonl");
    appendJsonLog(logFile, { id: "old", level: "info", message: "stale", createdAt: new Date(Date.now() - 10 * 86_400_000).toISOString() });
    appendJsonLog(logFile, { id: "new", level: "info", message: "fresh", createdAt: new Date().toISOString() });
    await flushJsonLogWrites(logFile); await pruneJsonLogFile(logFile);
    assert.equal(fs.readdirSync(tmpDir).some((f) => f.endsWith(".tmp")), false);
    const txt = fs.readFileSync(logFile, "utf8"); assert.ok(txt.includes("fresh") && !txt.includes("stale"));
    const ls = getLogFileStoreStats(); assert.ok(ls.ensuredLogDirs <= 256 && ls.pendingAppendDrops <= 256);
    const retDelay = computeNextPanelLogRetentionDelayMs(Number.NaN); assert.ok(retDelay >= 1_000 && retDelay <= 86_460_000); stopPanelLoggerRetention(); assert.equal(isPanelLoggerRetentionActive(), false);
    assert.equal(await readBoundedResponseText(new Response("ok-body", { headers: { "content-length": "7" } }), 16), "ok-body");
    await assert.rejects(() => readBoundedResponseText(new Response("x".repeat(32), { headers: { "content-length": "32" } }), 16), /超过大小上限/);
    await assert.rejects(() => readBoundedResponseText(new Response(new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode("0123456789")); c.enqueue(new TextEncoder().encode("0123456789")); c.close(); } })), 16), /超过大小上限/);
    const okF = await fetchBufferWithStallTimeout("https://example.invalid/ok", { maxTotalMs: 9_000_000_000, maxBytes: 16, fetchImpl: (async () => ({ status: 200, statusText: "OK", ok: true, headers: new Headers(), arrayBuffer: async () => Buffer.from("hello-world") })) as any });
    assert.equal(okF.body.toString("utf8"), "hello-world");
    await assert.rejects(() => fetchBufferWithStallTimeout("https://example.invalid/huge", { maxBytes: 4, fetchImpl: (async () => ({ status: 200, statusText: "OK", ok: true, headers: new Headers(), arrayBuffer: async () => Buffer.from("too-big") })) as any }), /体积超限/);
    const secPath = path.join(tmpDir, "cookie.secret"); fs.writeFileSync(secPath, "change-me-weak\n", "utf8");
    const secret = resolveCookieSecret("", [secPath], () => undefined); assert.ok(secret.length >= 64 && fs.readFileSync(secPath, "utf8").trim() === secret); assert.equal(resolveCookieSecret("", [secPath], () => undefined), secret);
  });
});

test("safety [BUG-015 & Waves 6,10-15]: bounded caches, SSE caps/eviction, lazy timers, DB-close hooks, rollout & clock-jump guards", async () => {
  const m = new Map<string, number>(); for (let i = 0; i < 5000; i++) setBoundedMapValue(m, `k-${i}`, i, 128); assert.ok(m.size <= 128);
  const guard = new AgentStatusOrderGuard(64); for (let i = 0; i < 500; i++) guard.accept(`host:${i}:rule:${i}`, 1000 + i); assert.ok(guard.size() <= 64);
  const gate = new AgentTcpingReportGate(60_000, 60_000, 32);
  for (let i = 0; i < 200; i++) gate.plan({ hostId: 1, results: [{ ruleId: i + 1, latencyMs: 12, isTimeout: false } as any], tunnels: [], forwardGroups: [], services: [] }, 1_000_000 + i).commit();
  assert.ok(gate.size() <= 32);
  for (let i = 1; i <= 12_500; i++) { recordTunnelRuntimeHostStatus(i, (i % 64) + 1, true); bumpTunnelRuntimeGeneration(i); }
  assert.ok(getTunnelRuntimeCacheStats().tunnels <= 10_000 && getTunnelRuntimeCacheStats().generations <= 10_000);
  for (let i = 1; i <= 21_000; i++) recordLinkSpeedCapability(i, true); assert.ok(getLinkSpeedCacheStats().capabilities <= 20_000);
  clearPanelUrlRollout();
  try { for (let i = 1; i <= 21_000; i++) recordPanelUrlStatus({ host: { id: i, name: `h-${i}` }, status: "failed", targetPanelUrl: "https://panel.example.com:54322", error: "timeout", now: Date.now(), log: () => {} }); assert.ok(getPanelUrlFailureBackoffSize() <= 20_000); } finally { clearPanelUrlRollout(); }
  let used = 0, granted = 0;
  await Promise.all(Array.from({ length: 25 }, (_, i) => withKeyedTaskLock("quota-user:99", async () => { if (i === 3) throw new Error("fail"); const s = used; await new Promise((r) => setTimeout(r, 1)); if (s < 5) { used = s + 1; granted++; } }).catch(() => {})));
  assert.equal(used, 5); assert.equal(granted, 5); assert.equal(keyedTaskDepth("quota-user:99"), 0); assert.equal(keyedTaskMapSize(), 0);
  assert.equal(await withTrafficBillingUserLock(77, () => withTrafficBillingUserLock(77, async () => "ok")), "ok");
  closeAllAgentEventClients(); setAgentEventLimitsForTest({ maxClients: 2, maxPendingBytes: 1200 });
  try {
    const dead = registerAgentEventClient(990_001, "tok-dead", { destroyed: true, writableEnded: true, write: () => false, end: () => {}, once: () => {}, off: () => {} } as any, { heartbeatIntervalMs: 1234 });
    assert.equal(dead.writeEvent("ping", {}), false); assert.equal(getAgentEventQueueStats().clients, 0);
    const h1 = registerAgentEventClient(810_001, "tok-1", mkMockSseRes(false), { heartbeatIntervalMs: 25_000 }), h2 = registerAgentEventClient(810_002, "tok-2", mkMockSseRes(false), { heartbeatIntervalMs: 25_000 });
    const r3 = mkMockSseRes(false), h3 = registerAgentEventClient(810_003, "tok-3", r3, { heartbeatIntervalMs: 25_000 });
    assert.equal(getAgentEventQueueStats().clients, 2); assert.equal(h3.writeEvent("ping", {}), false); assert.equal(r3.ended, true); h1.close(); h2.close();
    const slowR = mkMockSseRes(true), peerR = mkMockSseRes(true), slowH = registerAgentEventClient(810_010, "tok-slow", slowR, { heartbeatIntervalMs: 25_000 }), peerH = registerAgentEventClient(810_011, "tok-peer", peerR, { heartbeatIntervalMs: 25_000 });
    slowH.writeEvent("init", { pad: "x" }); slowH.writeEvent("hog", { pad: "A".repeat(450) }); peerH.writeEvent("init", { pad: "y" });
    assert.equal(peerH.writeEvent("ok", { pad: "B".repeat(200) }), true); assert.equal(slowR.destroyed, true); assert.equal(peerR.destroyed, false); peerH.close();
    setAgentEventLimitsForTest({ maxClients: 200, maxPendingBytes: 32 * 1024 * 1024 });
    for (let i = 0; i < 80; i++) registerAgentEventClient(820_000 + i, `tok-hb-${i}`, mkMockSseRes(false), { heartbeatIntervalMs: 5_000 + i * 17 });
    assert.ok(getAgentEventHeartbeatTimerCount() <= 64); await closeDatabase(); assert.equal(getAgentEventQueueStats().clients, 0); assert.equal(getAgentEventHeartbeatTimerCount(), 0);
  } finally { setAgentEventLimitsForTest(); closeAllAgentEventClients(); }
  const chainGroup = { groupMode: "chain", members: [{ id: 10, hostId: 101, priority: 1, isEnabled: true }, { id: 11, hostId: 102, priority: 2, isEnabled: true }] };
  assert.equal(shouldAccountForwardRuleTraffic({ forwardGroupId: 5, forwardGroupRuleId: 50, forwardGroupMemberId: 10, hostId: 101 }, chainGroup), true);
  assert.equal(shouldAccountForwardRuleTraffic({ forwardGroupId: 5, forwardGroupRuleId: 50, forwardGroupMemberId: 10, hostId: 999 }, chainGroup), false);
  assert.equal(shouldAccountForwardRuleTraffic({ forwardGroupId: 5, forwardGroupRuleId: 50, forwardGroupMemberId: 11, hostId: 102 }, chainGroup), false);
  const now = Date.now(), validSnap = { version: 1 as const, exportedAt: now, tables: { users: [{ id: 1, username: "admin" }] } };
  assert.equal(decryptMigrationSnapshotBackup(JSON.stringify(createPlaintextPanelBackup(validSnap))).tables.users?.length, 1);
  assert.equal(decryptMigrationSnapshotBackup(JSON.stringify(encryptMigrationSnapshot(validSnap, "StrongPass#2026")), "StrongPass#2026").tables.users?.length, 1);
  assert.throws(() => decryptMigrationSnapshotBackup(""), /备份文件过大或格式无效/);
  assert.throws(() => decryptMigrationSnapshotBackup('{"format":"justforward-panel-backup","version":1,"encrypted":false,"snapshot":{"version":1,"exportedAt":1,"tables":{"__proto__":[]}}}'), /备份内容无效/);
  let sweepCalls = 0; const sched: Array<() => void | Promise<void>> = [];
  const stopSweep = startSelfTestSweepTimer(async () => { if (++sweepCalls === 1) throw new Error("boom"); }, { activity: new SelfTestSweepActivity(() => 1000, true), intervalMs: 10, timers: { setTimeout: (cb: () => void) => (sched.push(cb), 1 as any), clearTimeout: () => { sched.length = 0; } } });
  try { await sched.shift()!(); assert.equal(sweepCalls, 1); assert.equal(sched.length, 1); } finally { stopSweep(); }
  clearAuthRateLimitStateForTests(); authCaptcha.clearForTest();
  const hugeUser = "u".repeat(16_384); assert.ok(getAuthAttemptKey("203.0.113.9", hugeUser).length < 128);
  for (let i = 0; i < 8; i++) recordAuthFailure("203.0.113.9", hugeUser, now + i);
  assert.equal(hasAuthRateLimitPruneTimerForTests(), true); assert.equal(authRateLimitState("203.0.113.9", hugeUser, now + 100).limited, true);
  pruneAuthRateLimitState(now + 3600_000); assert.equal(authRateLimitStoreSizesForTests().failures, 0); assert.equal(hasAuthRateLimitPruneTimerForTests(), false);
  const capSvc = new AuthCaptchaService({ maxChallenges: 4, maxRateLimitKeys: 8, maxTurnstileReplayKeys: 4 });
  for (let i = 0; i < 10; i++) capSvc.createLocalChallenge("slider", `198.51.100.${i + 1}`, "login", "slider", now);
  assert.ok(capSvc.stateSizesForTest().challenges <= 4 && capSvc.stateSizesForTest().refreshTimestamps <= 8); capSvc.pruneExpired(now + 3600_000); assert.equal(capSvc.hasActivePruneTimerForTest(), false);
  await assert.rejects(() => resolveAgentTokenFromAuthorization({ method: "POST", path: "/api/sync", headers: { authorization: `Bearer ${"x".repeat(300)}` } } as any), /Invalid Agent auth proof/);
  assert.equal(await resolveAgentTokenFromAuthorization({ method: "POST", path: "/api/sync", headers: { authorization: `Bearer v2.${"a".repeat(600)}` } } as any), null);
  let gateNow = 100_000; const hbGate = new AgentHeartbeatGate(5_000, () => gateNow, 1, 10_000, 3), rel1 = hbGate.tryAcquire(1); assert.ok(rel1);
  for (let id = 2; id <= 10; id++) assert.equal(hbGate.tryAcquire(id), null);
  assert.equal(hbGate.waitingSize(), 3); gateNow += 15_000; hbGate.tryAcquire(99); assert.equal(hbGate.waitingSize(), 1); rel1!();
  const pcGate = new AgentProbeCounterReportGate(16, 1_000), rowA = { hostId: 1, kind: "rule" as const, refId: 10, probeKey: "k".repeat(300), epoch: "ep-1", totalCount: 5, totalSuccesses: 5, batchCount: 5, batchSuccesses: 5 };
  const p1 = pcGate.plan([rowA], false, 10_000); assert.equal(p1.rows.length, 1); p1.commit(); p1.commit();
  assert.equal(pcGate.plan([rowA], false, 10_500).rows.length, 0); assert.equal(pcGate.plan([rowA], false, 12_000).rows.length, 1);
  registerPresenceCapableHost(770_001, now); recordAuthenticatedAgentActivity(770_001, now); updateAgentToolInventory(770_001, { gost: true }, now, now);
  authCaptcha.recordLoginFailure("198.51.100.1", hugeUser, now); agentProbeCounterReportGate.plan([rowA], false, 10_000).commit(); hostNetworkLive.record(777, { networkIn: 10, networkOut: 20, uptime: 100 }, "boot-1");
  recordForwardGroupAutoHopLatency({ groupId: 10, hopIndex: 0, hopCount: 2, latencyMs: 15, isTimeout: false });
  recordTunnelAutoHopLatency({ tunnelId: 20, hopIndex: 0, hopCount: 2, latencyMs: 18, isTimeout: false, pathKey: "p".repeat(500) });
  recordTunnelMultiEntryLatency({ tunnelId: 30, sourceHostId: 1, expectedEntryHostIds: [1, 2], hopIndex: 0, hopCount: 2, latencyMs: 12, isTimeout: false, pathKey: "q".repeat(500) });
  getForwardGroupFailoverRuntime().forwardGroupHealthRechecks.replace(9501, now + 60_000); await agentRuntimeRecoveryCoordinator.run(9502, { force: true }, () => undefined);
  await closeDatabase();
  assert.equal(agentFastLivenessTracker.hasHost(770_001), false); assert.equal(getLastAuthenticatedAgentActivity(770_001), null); assert.equal(getAgentToolInventory(770_001, now), undefined);
  assert.equal(authCaptcha.stateSizesForTest().loginFailures, 0); assert.equal(agentProbeCounterReportGate.size(), 0); assert.equal(hostNetworkLive.size(), 0);
  assert.equal(getForwardGroupAutoLatencyStats().groups, 0); assert.equal(getTunnelAutoLatencyStats().paths, 0); assert.equal(getTunnelMultiEntryLatencyStats().states, 0);
  assert.equal(getForwardGroupFailoverRuntime().forwardGroupHealthRechecks.dueAt(9501), null); assert.equal(agentRuntimeRecoveryCoordinator.size(), 0);
  const mgr = new AgentUpgradeRolloutManager(), baseHosts = [1, 2, 3].map((id) => ({ id, name: `n-${id}`, isOnline: true, agentVersion: "0.0.7", agentUpgradeRequested: false })), planned = planAgentUpgradeWaves(baseHosts, 1_000, 2, 1_000), errTimers: Array<{ cb: () => void; cleared: boolean }> = [], haltedCleared: number[] = []; let readCnt = 0;
  await mgr.startRollout({ planned, targetVersion: "0.0.8", releaseVersion: "0.0.8", deps: { getHostById: async (id) => ({ id, name: `n-${id}`, isOnline: true, agentVersion: id === 1 ? "0.0.8" : "0.0.7", agentUpgradeRequested: false }), requestHostAgentUpgrade: async () => undefined, clearHostAgentUpgradeRequest: async (id) => { haltedCleared.push(id); }, pushAgentUpgrade: () => true, readGithubAccelerator: async () => { if (++readCnt > 1) throw new Error("db-down"); return { enabled: false, url: "" }; }, setTimer: ((cb: () => void) => { const h = { cb, cleared: false }; errTimers.push(h); return h as any; }) as typeof setTimeout, clearTimer: ((h: any) => { if (h) h.cleared = true; }) as typeof clearTimeout, pollIntervalMs: 100, canaryTimeoutMs: 60_000, canarySoakMs: 0, waveIntervalMs: 100 } });
  for (let s = 0; s < 10; s++) { const n = errTimers.find((t) => !t.cleared); if (!n) break; n.cleared = true; n.cb(); await new Promise((r) => setImmediate(r)); await new Promise((r) => setImmediate(r)); }
  assert.equal(mgr.activeCount(), 0); assert.ok(haltedCleared.includes(2) && haltedCleared.includes(3));
  await agentUpgradeRolloutManager.startRollout({ planned, targetVersion: "0.0.8", releaseVersion: "0.0.8", deps: { getHostById: async (id) => baseHosts[id - 1], requestHostAgentUpgrade: async () => undefined, clearHostAgentUpgradeRequest: async () => undefined, pushAgentUpgrade: () => true, readGithubAccelerator: async () => ({ enabled: false, url: "" }), pollIntervalMs: 60_000, canaryTimeoutMs: 120_000, waveIntervalMs: 60_000 } });
  assert.equal(agentUpgradeRolloutManager.activeCount(), 1); await closeDatabase(); assert.equal(agentUpgradeRolloutManager.activeCount(), 0);
  const qc = createQueryCache({ maxEntries: 10, maxBytes: 1024, retryMs: 500, now: () => 100_000, sizeOf: (v) => (v === "nan" ? Number.NaN : 20) });
  await qc.get("k-nan", { ttlMs: 100, staleMs: 100 }, async () => "nan"); assert.ok(Number.isFinite(qc.bytes()) && qc.bytes() >= 0); qc.clear();
  let bgNow = 500_000; const bg = createBackgroundSummaryCache({ now: () => bgNow, refreshMs: 10_000, idleMs: 60_000 });
  await bg.get("1:stats", async () => ({ n: 1 })); bgNow = 100_000; assert.ok((bg.nextWakeDelayMs() ?? 99_999) <= 10_000); assert.equal((await bg.refreshDue(50)).refreshed, 1); bg.clear();
  const stopRef = startDashboardSummaryRefresh();
  try { await dashboardSummaries.get("99:test", async () => ({ ok: true })); assert.equal(isDashboardSummaryRefreshTimerArmed(), true); await closeDatabase(); assert.equal(isDashboardSummaryRefreshTimerArmed(), false); } finally { stopRef(); }
  let relAct!: () => void, startAct!: () => void; const actStarted = new Promise<void>((r) => { startAct = r; }), rtq = new RuleTaskQueue(async () => { startAct(); await new Promise<void>((r) => { relAct = r; }); return { id: 1 }; });
  rtq.enqueue({ userId: 1, role: "admin" } as any, { requestId: "req-w12", title: "W12", actions: [{ kind: "rule.delete", label: "1", input: { id: 1 } } as any] });
  await actStarted; rtq.clear(); relAct(); await new Promise((r) => setImmediate(r)); assert.equal(rtq.size(), 0); assert.equal(rtq.hasPruneTimer(), false); queuedRuleTasks.clear();
  let netNow = 500_000; const live = new HostNetworkLive(() => netNow, 3);
  for (let h = 1; h <= 5; h++) live.record(h, { networkIn: 100 * h, networkOut: 50 * h, uptime: 1000 }, "b".repeat(300));
  assert.equal(live.size(), 3); netNow = 10_000; assert.equal(live.snapshots(5), null); assert.equal(await deleteExpiredHistoryRows("traffic_logs", "recordedAt", Number.NaN), 0);
  const { task: lgT } = enqueueLookingGlassAgentTask(830_001, { method: "ping", target: "1.1.1.1", resolvedAddress: "1.1.1.1", resolvedAddresses: ["1.1.1.1"], family: 4 });
  const doneLg = { taskId: lgT.taskId, method: "ping" as const, target: "1.1.1.1", resolvedAddress: "1.1.1.1", resolvedAddresses: ["1.1.1.1"], output: "ok", exitCode: 0, timedOut: false, durationMs: 5, startedAt: new Date().toISOString(), finishedAt: new Date().toISOString() };
  assert.equal(completeLookingGlassAgentTask(830_001, doneLg), true); assert.equal(completeLookingGlassAgentTask(830_001, { ...doneLg, output: "x" }), false);
  assert.ok(pruneLookingGlassAgentTaskStates(Date.now() + 20 * 60_000) >= 1); assert.equal(getLookingGlassCacheStats().sweepTimerActive, false);
  const { task: ipT } = enqueueIperf3AgentTask(9102, { op: "start", port: 5202 }, 10_000);
  assert.equal(completeIperf3AgentTask(9102, { taskId: ipT.taskId, op: "start", port: 5202, status: "stopped", output: "Z".repeat(300_000) }), true);
  assert.equal(hasQueuedIperf3AgentTasks(9102), false); assert.ok(getIperf3Status(9102).output.length <= 256 * 1024); pruneIperf3AgentTaskStates(performance.now() + 31 * 60_000); assert.equal(getIperf3CacheStats().sweepTimerActive, false);
  clearHostPortReservationsForTest();
  const pr = tryReserveHostPort(840_001, 45123, "tcp"); assert.ok(pr);
  const lsJob = createLinkSpeedJob(1, { resourceType: "tunnel", resourceId: 1, name: "W10-LS", protocol: "tcp", duration: 5, rateMbps: 100 }, { sourceHostId: 840_001, target: "127.0.0.1:45123", route: [{ hostId: 840_001, name: "H1", transport: "tcp", agentVersion: "2.3.0" }], hosts: new Map([[840_001, []]]), reservations: [pr!], limitMbps: 100 }, "ls-tok-w10");
  cancelLinkSpeedJob(lsJob.id, { id: 1, role: "admin" }); const stopLs = takeLinkSpeedTasks(840_001).filter((t) => t.op === "stop");
  assert.equal(reportLinkSpeedTask(840_001, { jobId: lsJob.id, taskId: stopLs[0].taskId, state: "stopped" }), true); assert.deepEqual(reservedHostPorts(840_001, "tcp"), []);
  pruneLinkSpeedTasks(Date.now() + 2 * 3_600_000); assert.equal(getLinkSpeedCacheStats().sweepTimerActive, false);
  assert.equal(aggregateHopTestResults(1, [{ success: true, latencyMs: 12, message: null, hopLabel: "A -> B" }], { successPrefix: "OK", failurePrefix: "FAIL" }).success, true);
  const preP = tryReserveHostPort(9401, 40401, "tcp")!; await closeDatabase(); const postP = tryReserveHostPort(9401, 40401, "tcp")!; preP.release(); assert.deepEqual(reservedHostPorts(9401, "tcp"), [40401]); postP.release();
  await assert.rejects(() => reserveRuleCreateQuota({ userId: 9402, maxRules: 5, maxPorts: 0, getRuleCount: async () => Number.NaN, getPortCount: async () => 0 }), /无法校验规则配额/);
  const preQ = await reserveRuleCreateQuota({ userId: 9402, maxRules: 1, maxPorts: 1, getRuleCount: async () => 0, getPortCount: async () => 0 }); await closeDatabase(); assert.equal(getPendingRuleQuotaReservationCount(), 0);
  const postQ = await reserveRuleCreateQuota({ userId: 9402, maxRules: 1, maxPorts: 1, getRuleCount: async () => 0, getPortCount: async () => 0 }); await preQ.release(); assert.equal(getPendingRuleQuotaReservationCount(), 1); await postQ.release();
  stopBackgroundServices(); stopScheduler(); assert.ok(computeNextMidnightDelayMs(Number.NaN) >= 1_000);
  const st1 = startScheduler(), st2 = startScheduler(); assert.equal(st1, st2); assert.equal(isSchedulerRunning(), true); st1(); assert.equal(isSchedulerRunning(), false); startBackgroundServices(); stopBackgroundServices();
  assert.equal(selectResolvedTargetIp("CDN.Example.COM..", ["2001:db8::2", "[2001:db8::1]"], { raw: "cdn.example.com.", ip: "[2001:DB8::1]" }), "2001:DB8::1");
  clearHostGeoCache(); assert.equal(await lookupAddressGeo("a".repeat(254)), null); assert.equal(await lookupAddressGeo("127.0.0.1"), null); assert.equal(getHostGeoCacheStats().entries, 0);
  const wpool = createRequestWorkPool({ concurrency: 0, maxQueued: 4, queueTimeoutMs: 10_000 });
  let relW!: () => void; const w1 = wpool.run(() => new Promise<string>((r) => { relW = () => r("ok"); })), wq = wpool.run(async () => "never");
  wpool.clear(); await assert.rejects(() => wq, (e: any) => e?.code === "SERVICE_UNAVAILABLE");
  const wClose = wpool.close(); await assert.rejects(() => wpool.run(async () => "x"), (e: any) => e?.code === "SERVICE_UNAVAILABLE"); relW(); assert.equal(await w1, "ok"); await wClose;
  assert.equal(isActivityFreshAt(100_000, 30_000, 110_000), true); assert.equal(isActivityFreshAt(250_000, 30_000, 110_000), false);
  const eq = new ForwardGroupEvaluationQueue(async () => undefined, { debounceMs: 50, maxGroups: 3 }); eq.enqueue([1, 2, 3, 4, 5]); assert.equal(eq.stats().pending, 3); eq.clear();
  let lastDelay = -1; const hs = new Set<object>(), rSched = new ForwardGroupHealthRecheckScheduler(() => undefined, () => 1_000, ((_: () => void, ms: number) => { lastDelay = ms; const h = { unref() {} }; hs.add(h); return h as any; }), ((h: any) => { hs.delete(h); }), () => undefined, 2);
  rSched.replace(10, 1_000 + 9_000_000_000); assert.equal(lastDelay, 2_147_483_647); rSched.replace(11, 2_000); rSched.replace(12, 3_000); assert.equal(rSched.stats().pending, 2); rSched.clear(); assert.equal(hs.size, 0);
  let recNow = 100_000; const rc = new AgentRuntimeRecoveryCoordinator({ cooldownMs: 60_000, maxStates: 2, now: () => recNow });
  assert.equal(await rc.run(1, {}, () => undefined), true); assert.equal(await rc.run(1, {}, () => undefined), false); recNow = 10_000; assert.equal(await rc.run(1, {}, () => undefined), true);
  let initRes!: (v: { ready: boolean }) => void, onReadyCalls = 0;
  const mon = startDatabaseHealthMonitor({ initialized: false, intervalMs: -10, readConfig: () => ({ type: "sqlite", sqlite: { path: ":memory:" } } as any), probe: async () => undefined, initialize: () => new Promise((r) => { initRes = r; }), onReady: () => { onReadyCalls++; } });
  const cp = mon.check(); await new Promise((r) => setTimeout(r, 10)); mon.stop(); initRes({ ready: true }); await cp; assert.equal(onReadyCalls, 0);
  clearAllAgentUninstallTombstones(); assert.equal(isAgentEventMaintenanceTimerActive(), false); requestHostTcping(9201, 60_000); assert.equal(isAgentEventMaintenanceTimerActive(), true); clearHostTcpingRequest(9201); assert.equal(isAgentEventMaintenanceTimerActive(), false);
});

test("safety [Waves 7-9, 14-18]: SQLite >999 chunking, corrupt JSON resilience, multi-dialect dates, linkAccessView isolation, ruleContextCache bounds & Zod input bounds", async () => {
  assert.deepEqual(parseForwardGroupFailoverTargets("{corrupt"), []);
  assert.deepEqual(parseForwardGroupFailoverTargets(JSON.stringify([null, { targetIp: " 1.1.1.1 ", targetPort: 443 }, { targetIp: "2.2.2.2", targetPort: 70000 }])), [{ targetIp: "1.1.1.1", targetPort: 443 }]);
  const iso = "2026-12-16T04:00:00.000Z", isoMs = Date.parse(iso);
  assert.equal(rowDate(iso).getTime(), isoMs); assert.equal(rowEpochSec(iso), Math.floor(isoMs / 1000)); assert.equal(rowDate(1_700_000_000).getTime(), 1_700_000_000_000); assert.equal(rowDate(null).getTime(), 0); assert.equal(rowDate("bad").getTime(), 0);
  const staticAdm = appRouter.createCaller(mkCtx({ id: 1, username: "admin", role: "admin" }).ctx);
  for (const fn of [() => staticAdm.rules.listPage({ page: 100_001, pageSize: 12 }), () => staticAdm.hosts.listPage({ page: 100_001, pageSize: 12 }), () => staticAdm.tunnels.listPage({ page: 100_001, pageSize: 12 }), () => staticAdm.forwardGroups.listPage({ page: 100_001, pageSize: 12 }), () => staticAdm.users.listPage({ page: 100_001, pageSize: 12 }), () => staticAdm.tunnels.create({ name: "oversized-hops", hopHostIds: Array.from({ length: 33 }, (_, i) => i + 1) }), () => staticAdm.users.create({ username: "u18", password: "p".repeat(129) }), () => staticAdm.users.updateTrafficSettings({ userId: 1, expiresAt: "not-a-valid-date" }), () => staticAdm.auth.login({ username: "admin", password: "x".repeat(1025) }), () => staticAdm.auth.needsCaptcha({ username: "u".repeat(257) }), () => staticAdm.lookingGlass.start({ method: "ping6", target: "[fe80::1%eth0]", hostId: 1 })]) await assert.rejects(fn);
  const fx = await openClonedTestDb("jf-safety-db-");
  try {
    const admin = await db.getUserById(fx.adminId), caller = appRouter.createCaller(mkCtx(admin, { authSession: { sid: "w-sid", kind: "browser", cookieName: COOKIE_NAME } }).ctx), tok1 = "q".repeat(48);
    const u1 = await seedUser({ username: "w9u1" }), u2 = await seedUser({ username: "w9u2" });
    const h1 = await seedHost(fx.adminId, { name: "W9-H1", ip: "198.51.100.31", ipv4: "198.51.100.31", agentToken: tok1, agentVersion: "2.2.210" }), h2 = await seedHost(fx.adminId, { name: "W9-H2", ip: "198.51.100.32", ipv4: "198.51.100.32", agentToken: "z".repeat(48), agentVersion: "2.2.210" });
    await db.setUserHostPermissions(u1, [h1]); await db.setUserHostPermissions(u2, [h2]);
    const t1 = await seedTunnel(fx.adminId, h1, h2, { name: "W9-T1", listenPort: 24601 }), t2 = await seedTunnel(fx.adminId, h1, h2, { name: "W9-T2", listenPort: 24602 }), tRev = await seedTunnel(u1, h1, h2, { name: "W9-TRev", listenPort: 24603, connectionDirection: "reverse" });
    await db.setUserTunnelPermissions(u1, [t1]); await db.setUserTunnelPermissions(u2, [t2]);
    clearLinkAccessScopeCache();
    const batched = await loadLinkAccessScopesBatch([u1, u2]), s1 = await getLinkAccessScope({ id: u1, role: "user" });
    assert.deepEqual([...batched.get(u1)!.hostIds].sort(), [...s1!.hostIds].sort());
    assert.equal(batched.get(u1)!.useHostIds?.has(h2), false); assert.equal(batched.get(u1)!.useTunnelIds?.has(t2), false); assert.equal(batched.get(u1)!.useTunnelIds?.has(tRev), false);
    const ids1150 = Array.from({ length: 1150 }, (_, i) => i + 1);
    const gated = await gateForwardRulesForRuntime([{ id: 1, userId: u1, hostId: h1, isEnabled: true }, { id: 2, userId: u1, hostId: h2, isEnabled: true }, ...ids1150.map((uid) => ({ id: 2000 + uid, userId: 5000 + uid, hostId: h1, isEnabled: true }))]);
    assert.equal(gated.find((r) => r.id === 1)?.isEnabled, true); assert.equal(gated.find((r) => r.id === 2)?.isEnabled, false); assert.equal(gated.find((r) => r.id === 2001)?.isEnabled, false);
    const r1 = await seedRule(fx.adminId, h1, { tunnelId: t1, name: "W9-R1", sourcePort: 21001, isRunning: true });
    await db.insertTrafficStatsBatch([{ stat: { ruleId: r1, hostId: h1, bytesIn: 12345, bytesOut: 67890, connections: 7 }, userId: fx.adminId }]);
    await db.recordHostTrafficSample(h1, { bytesIn: 1000, bytesOut: 2000 }); await db.recordHostTrafficSample(h1, { bytesIn: 100_999, bytesOut: 57_555 });
    const rIds = [r1, ...ids1150.map((n) => n + 50_000)], hIds = [h1, ...ids1150.map((n) => n + 50_000)];
    assert.deepEqual(await db.getForwardRuleTunnelExitsByRuleIds(ids1150), []);
    assert.equal((await db.getTrafficCounterSummaryByRule({ ruleIds: rIds, includeLatency: true })).find((r) => r.ruleId === r1)?.bytesIn, 12345);
    assert.equal((await db.getTrafficSummaryByRule({ ruleIds: rIds, includeLatency: true })).find((r) => r.ruleId === r1)?.bytesIn, 12345);
    assert.equal((await db.getHostTrafficSummary(hIds)).find((r) => r.hostId === h1)?.bytesIn, 99999); assert.ok(getHostTrafficBaselineCacheSize() >= 1);
    assert.equal((await getProbeCounterStatistics("rule", ids1150, new Date(Date.now() - 3600_000))).available, false); assert.deepEqual(await queryLatencyChartBuckets("tcping_stats", "ruleId", ids1150, new Date(Date.now() - 3600_000), 60), []);
    const { id: fgId } = await caller.forwardGroups.create({ name: "W7-G", groupMode: "port", groupType: "host", protocol: "tcp", forwardType: "gost", members: [{ memberType: "host", hostId: h1, priority: 0, isEnabled: true }] });
    await executeRaw(`UPDATE "forward_groups" SET "failoverTargets" = ? WHERE "id" = ?`, ["{corrupt-json", fgId]);
    assert.equal((await caller.forwardGroups.updateFields({ id: fgId, name: "W7-G-Rec" })).success, true);
    await refreshUserForwardEndpoints(fx.adminId, "wave8-batch"); assert.equal(Boolean((await db.getTunnelById(t1))?.isRunning), false);
    let firstTplId = 0, lastTplId = 0;
    await db.withDatabaseTransaction(async () => { for (let i = 0; i < 405; i++) { const rid = await seedRule(fx.adminId, h1, { forwardGroupId: fgId, isForwardGroupTemplate: true, name: `T-${i}`, sourcePort: 25000 + i, pendingDelete: false }); if (i === 0) firstTplId = rid; lastTplId = rid; } });
    const oldS = Math.floor(Date.now() / 1000) - 120;
    await insertAndGetId("forward_tests", { ruleId: firstTplId, hostId: h1, userId: fx.adminId, status: "success", listenOk: true, targetReachable: true, forwardOk: true, message: "old", createdAt: oldS, updatedAt: oldS });
    const newTId = await insertAndGetId("forward_tests", { ruleId: lastTplId, hostId: h1, userId: fx.adminId, status: "success", listenOk: true, targetReachable: true, forwardOk: true, message: "new", createdAt: oldS + 60, updatedAt: oldS + 60 });
    assert.equal(Number((await db.getLatestForwardGroupTest(fgId, { includeActive: false }))?.id), newTId);
    const backup = JSON.parse((await caller.system.exportPanelBackup({ password: "" })).content);
    assert.equal(backup.snapshot.dataScope, "essential"); assert.equal(backup.snapshot.tables.host_metrics, undefined);
    await assert.rejects(() => importMigrationSnapshot({ version: 1, exportedAt: Date.now(), tables: { users: "bad" as any } }), /迁移数据格式无效/);
    await withAgentRouter(async (port) => {
      assert.equal((await postEnc(port, "/api/agent/tcping", tok1, { tunnels: [{ tunnelId: t1, latencyMs: 18, isTimeout: false, targetPort: 24601 }, { tunnelId: t2, latencyMs: 26, isTimeout: false, targetPort: 24602 }], results: [{ ruleId: r1, latencyMs: 22, isTimeout: false, method: "tcp", sourcePort: 21001, targetPort: 443 }] })).status, 200);
      assert.equal((await db.getLatestTunnelLatencies([t1, t2])).get(t1)?.latencyMs, 18);
      const { task: lgTask } = enqueueLookingGlassAgentTask(h1, { method: "ping", target: "1.1.1.1", resolvedAddress: "1.1.1.1", resolvedAddresses: ["1.1.1.1"], family: 4 });
      assert.equal((await postEnc(port, "/api/agent/looking-glass-result", tok1, { result: { taskId: lgTask.taskId, method: "ping", target: "1.1.1.1", resolvedAddresses: Array.from({ length: 100 }, (_, i) => `203.0.113.${i + 1}`), output: "A".repeat(300_000), exitCode: 0, durationMs: 12 } })).status, 200);
      const lgSt = getLookingGlassAgentTaskStatus(h1, lgTask.taskId)!; assert.ok(lgSt.resolvedAddresses.length <= 64 && lgSt.output.length <= 256 * 1024);
      assert.equal((await postEnc(port, "/api/agent/traffic", tok1, { reportId: "w7-r1", stats: [{ ruleId: r1, bytesIn: 512, bytesOut: 1024, connections: 1 }] })).status, 200); assert.ok(getAgentReportLogCacheStats().reportLogTimes >= 1);
    });
    assert.equal((await resolveTrafficRuleContextsCached([r1])).get(r1)?.rule.id, r1);
    await resolveTrafficRuleContextsCached(Array.from({ length: 4_500 }, (_, i) => 500_000 + i));
    assert.ok(getTrafficRuleContextCacheStats().negative <= 4_096 && getCachedTrafficRuleContext(r1)?.rule.id === r1);
    const nowS = Math.floor(Date.now() / 1000);
    await executeRaw(`INSERT INTO "ip_geo_cache" ("address","resolvedAddress","geoCountryCode","geoCountryName","geoRegion","geoEmoji","geoLatitudeMicro","geoLongitudeMicro","provider","fetchedAt","expiresAt") VALUES (?,?,?,?,?,?,?,?,?,?,?)`, ["1.1.1.1", "1.1.1.1", "AU", "Australia", "NSW", "🇦🇺", -33868800, 151209300, "test", nowS, nowS + 86_400]);
    assert.equal((await lookupAddressGeo("1.1.1.1"))?.geoCountryCode, "AU"); assert.equal(cachedAddressCountry("[1.1.1.1]"), "AU");
    await closeDatabase();
    assert.deepEqual(getAgentReportLogCacheStats(), { trafficLogBuckets: 0, reportLogTimes: 0 }); assert.deepEqual(getTrafficRuleContextCacheStats(), { size: 0, negative: 0 }); assert.equal(getHostGeoCacheStats().entries, 0);
  } finally { await fx.cleanup(); }
});

test("safety: JustForward native engine preflight, host protocol blocking auto-downgrade/upgrade, multi-exit single-billing, dual-stack, PROXY Protocol & loopback fallback", async () => {
  const now = Date.now();
  updateAgentToolInventory(990_001, { iptables: true, nftables: true, realm: true, socat: true, gost: true, justforward: true }, now, now, {});
  updateAgentToolInventory(990_002, { iptables: true, nftables: true, realm: true, socat: true, gost: true, justforward: false }, now, now, { justforward: "fq qdisc unavailable: operation not permitted" });
  updateAgentToolInventory(990_003, { iptables: true, nftables: true, realm: true, socat: true, gost: true }, now, now);
  const mkInfo = (id: number, name: string, ipv4: string) => ({ id, name, isOnline: true, ipv4, ipv6: "", blockHttp: false, blockSocks: false, blockTls: false });
  const okH = mkInfo(990_001, "ix-hk-1", "198.51.100.10"), badH = mkInfo(990_002, "nat-old-1", "198.51.100.11"), legH = mkInfo(990_003, "legacy-1", "198.51.100.12");
  assert.equal(getAgentToolReasons(990_002)?.justforward, "fq qdisc unavailable: operation not permitted");
  assert.equal(missingPortForwardToolMessage(portForwardToolPreflight([okH], "justforward"), "justforward"), null);
  const badMsg = missingPortForwardToolMessage(portForwardToolPreflight([badH], "justforward"), "justforward") || "";
  assert.match(badMsg, /JustForward/); assert.match(badMsg, /fq qdisc unavailable/); assert.doesNotMatch(badMsg, /\beBPF\b/i);
  assert.match(missingPortForwardToolMessage(portForwardToolPreflight([legH], "justforward"), "justforward") || "", /JustForward/);
  assert.doesNotThrow(() => requireMainBackupAllowed({ enabled: true, protocol: "both", forwardType: "justforward", isAdmin: true }));
  assert.equal(normalizeProxyProtocolInput({ proxyProtocolSend: true, proxyProtocolVersion: 2, justforwardTcpMode: "tc_l4" }, "both", "justforward").proxyProtocolSend, true);
  assert.doesNotThrow(() => assertJustForwardRuleConstraints({ host: { ...okH, blockHttp: true }, forwardType: "justforward", justforwardTcpMode: "tc_l4", protocol: "both", targetIp: "2001:db8::1", proxyProtocolReceive: true, proxyProtocolSend: true, isEnabled: true }));
  assert.throws(() => assertJustForwardRuleConstraints({ host: badH, forwardType: "justforward", justforwardTcpMode: "tc_l4", protocol: "both", targetIp: "198.51.100.20", isEnabled: true }), /JustForward/);
  const fx = await openClonedTestDb("jf-host-block-downgrade-");
  try {
    const dNow = Date.now(), mkH = (name: string, ip: string, tok: string) => seedHost(fx.adminId, { name, ip, ipv4: ip, agentToken: tok, agentVersion: "2.2.210" });
    const r1Tok = "1".repeat(48), r2Tok = "2".repeat(48);
    const h1 = await mkH("IX-01", "198.51.100.71", "b".repeat(48)), h2 = await mkH("IX-02", "198.51.100.72", "c".repeat(48)), e1 = await mkH("JF-E1", "203.0.113.11", "d".repeat(48)), e2 = await mkH("JF-E2", "203.0.113.12", "e".repeat(48)), badHost = await mkH("JF-Old", "192.0.2.99", "f".repeat(48)), r1 = await mkH("JF-R1", "198.51.100.81", r1Tok), r2 = await mkH("JF-R2", "198.51.100.82", r2Tok);
    for (const id of [h1, h2, e1, e2]) updateAgentToolInventory(id, { justforward: true, gost: true, realm: true }, dNow, dNow);
    updateAgentToolInventory(badHost, { justforward: false, gost: true, realm: true }, dNow, dNow, { justforward: "kernel 4.19 < 5.10" });
    const caller = appRouter.createCaller(mkCtx(await db.getUserById(fx.adminId)).ctx);
    const grp = await caller.forwardGroups.create({ name: "IX-Dual-L4", groupMode: "port", groupType: "host", protocol: "both", forwardType: "justforward", justforwardTcpMode: "tc_l4", members: [{ memberType: "host", hostId: h1, priority: 0, isEnabled: true }, { memberType: "host", hostId: h2, priority: 1, isEnabled: true }] });
    const gRule = await caller.rules.create({ name: "IX-LB-Rule", forwardGroupId: grp.id, sourcePort: 31443, targetIp: "192.0.2.41", targetPort: 443, protocol: "both", failoverEnabled: true, failoverStrategy: "round_robin", failoverTargets: [{ targetIp: "192.0.2.42", targetPort: 443 }] });
    const kids = await db.getForwardGroupChildRulesForTemplate(gRule.id) as any[]; assert.equal((await db.getForwardRuleTrafficContextsByIds(kids.map((c) => Number(c.id))))[0]?.group?.name, "IX-Dual-L4");
    await caller.forwardGroups.updateFields({ id: grp.id, rateLimitMbps: 250, trafficMultiplier: 150 }); assert.equal(((await db.getForwardGroupById(grp.id)) as any)?.forwardType, "justforward");
    await assert.rejects(() => caller.tunnels.create({ name: "Bad-JF", mode: "jf_tc_l4", entryHostIds: [e1], exitHostIds: [h1, badHost], loadBalanceStrategy: "round_robin" }), /JF-Old.*4\.19/);
    const jfTun = await caller.tunnels.create({ name: "Multi-IX-JF", mode: "jf_tc_l4", entryHostIds: [e1, e2], exitHostIds: [h1, h2], loadBalanceStrategy: "round_robin", networkType: "public" });
    const jfRule = await caller.rules.create({ name: "JF-Tun-Rule", forwardType: "gost", tunnelId: jfTun.id, hostId: e1, sourcePort: 32443, targetIp: "192.0.2.41", targetPort: 443, protocol: "both", failoverEnabled: true, failoverStrategy: "round_robin", failoverTargets: [{ targetIp: "192.0.2.42", targetPort: 443 }] });
    const jfRow = await db.getForwardRuleById(jfRule.id) as any; assert.ok(Number(jfRow?.tunnelExitPort) > 0 && (await db.getForwardRuleTunnelExits(jfRule.id)).length === 1);
    assert.deepEqual([...trafficAccountingHostIds(jfRow, await db.getTunnelById(jfTun.id), new Set([e1, e2]), new Set([h2]))].sort((a, b) => a - b), [e1, e2].sort((a, b) => a - b));
    await withAgentRouter(async (port) => {
      const sendHb = async (token: string, ip: string, ipv6?: string) => { const res = await postEnc(port, "/api/sync", token, { path: "/api/agent/heartbeat", payload: { ip, ipv4: ip, ...(ipv6 ? { ipv6 } : {}), agentVersion: "2.2.210", agentBootId: `boot-${ip}`, forceReconcile: true, forwardTools: { justforward: true, gost: true, realm: true }, forwardToolsCheckedAt: Date.now() } }); assert.equal(res.status, 200); return decryptPayload(JSON.parse(res.body), token, { rememberReplay: false, validateTimestamp: false }); };
      const findAct = (hb: any, rid: number) => (hb.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === rid && a.forwardType === "justforward"), exitRid = 0x0040_0000 | jfRule.id;
      const eHb = await sendHb("d".repeat(48), "203.0.113.11"); assert.equal(findAct(eHb, jfRule.id)?.portForward?.justforwardTcpMode, "tc_l4"); assert.equal(findAct(eHb, jfRule.id)?.portForward?.extraRemotes?.length, 1); assert.ok((eHb.runningRules || []).some((r: any) => r.ruleId === jfRule.id));
      const xHb = await sendHb("c".repeat(48), "198.51.100.72"); assert.ok((xHb.desiredState?.actions || []).some((a: any) => a.forwardType === "justforward-tunnel-probe" && a.tunnelId === jfTun.id));
      const xAct = findAct(xHb, exitRid); assert.equal(xAct?.portForward?.justforwardTcpMode, "tc_l4"); assert.equal(xAct?.portForward?.rateLimitMbps, 0); assert.equal(xAct?.reportStatus, false); assert.equal((xHb.runningRules || []).some((r: any) => r.ruleId === jfRule.id || r.ruleId === exitRid), false);
      await caller.hosts.update({ id: h2, blockHttp: true });
      const xBlk = await sendHb("c".repeat(48), "198.51.100.72"); assert.equal(findAct(xBlk, exitRid)?.portForward?.justforwardTcpMode, "sockmap"); assert.ok((xBlk.guardRules || []).some((g: any) => g.ruleId === exitRid && g.blockHttp === true));
      assert.equal(findAct(await sendHb("d".repeat(48), "203.0.113.11"), jfRule.id)?.portForward?.justforwardTcpMode, "tc_l4");
      await caller.hosts.update({ id: h2, blockHttp: false }); assert.equal(findAct(await sendHb("c".repeat(48), "198.51.100.72"), exitRid)?.portForward?.justforwardTcpMode, "tc_l4");
      await caller.hosts.update({ id: e1, networkInterface: "eth0" }); await caller.hosts.update({ id: h2, networkInterface: "eth0" });
      assert.equal(findAct(await sendHb("d".repeat(48), "203.0.113.11"), jfRule.id)?.portForward?.interfaceName || "", ""); assert.equal(findAct(await sendHb("c".repeat(48), "198.51.100.72"), exitRid)?.portForward?.interfaceName || "", "");
      const gTun = await caller.tunnels.create({ name: "G-TCP", mode: "tcp", entryHostIds: [e1], exitHostIds: [h2] }), ssRule = await caller.rules.create({ name: "SS-v6", hostId: e1, forwardType: "gost", tunnelId: gTun.id, protocol: "both", sourcePort: 24501, targetIp: "2001:db8:2022::1", targetPort: 8388 });
      await caller.tunnels.update({ id: gTun.id, mode: "jf_tc_l4" }); assert.ok(Number(((await db.getForwardRuleById(ssRule.id)) as any)?.tunnelExitPort) > 0);
      assert.equal(findAct(await sendHb("c".repeat(48), "198.51.100.72", "2001:db8:ix::72"), 0x0040_0000 | ssRule.id)?.portForward?.justforwardTcpMode, "sockmap");
      await caller.tunnels.update({ id: jfTun.id, proxyProtocolSend: true, proxyProtocolVersion: 2 });
      const ppE = await sendHb("d".repeat(48), "203.0.113.11"), ppX = await sendHb("c".repeat(48), "198.51.100.72");
      assert.equal(findAct(ppE, jfRule.id)?.portForward?.justforwardTcpMode, "sockmap"); assert.equal((ppE.guardRules || []).find((g: any) => g.ruleId === jfRule.id)?.proxyProtocolVersion, 2); assert.equal((ppX.guardRules || []).find((g: any) => g.ruleId === exitRid)?.proxyProtocolReceive, true);
      await caller.tunnels.update({ id: jfTun.id, proxyProtocolSend: false }); assert.equal(findAct(await sendHb("d".repeat(48), "203.0.113.11"), jfRule.id)?.portForward?.justforwardTcpMode, "tc_l4");
      const locExit = await caller.rules.create({ name: "Loc-Exit", hostId: e1, forwardType: "gost", tunnelId: gTun.id, protocol: "both", sourcePort: 24502, targetIp: "127.0.0.1", targetPort: 8388 }), locDirect = await caller.rules.create({ name: "Loc-Direct", hostId: e1, forwardType: "justforward", protocol: "both", sourcePort: 24503, targetIp: "127.0.0.1", targetPort: 8388 });
      assert.equal(findAct(await sendHb("c".repeat(48), "198.51.100.72"), 0x0040_0000 | locExit.id)?.portForward?.justforwardTcpMode, "sockmap"); assert.equal(findAct(await sendHb("d".repeat(48), "203.0.113.11"), locDirect.id)?.portForward?.justforwardTcpMode, "sockmap");
      // Adaptive latency offloading flows end-to-end into JustForward TC L4 & Sockmap dataplane plans.
      await caller.tunnels.update({ id: jfTun.id, loadBalanceStrategy: "latency", proxyProtocolSend: true });
      const latE = await sendHb("d".repeat(48), "203.0.113.11");
      assert.equal(findAct(latE, jfRule.id)?.portForward?.balance, "latency");
      assert.equal((latE.guardRules || []).find((g: any) => g.ruleId === jfRule.id)?.balance, "latency");
      await caller.rules.update({ id: jfRule.id, failoverStrategy: "latency" });
      const latX = await sendHb("c".repeat(48), "198.51.100.72");
      assert.equal(findAct(latX, exitRid)?.portForward?.balance, "latency");
      assert.equal((latX.guardRules || []).find((g: any) => g.ruleId === exitRid)?.balance, "latency");
      // JustForward tunnel relay failover (jf_tc_l4 / jf_sockmap) must plan 2-hop relay-failover probes
      // and validate failover hop topology details instead of falling back to chain mode.
      const relayHosts = new Map<number, any>([
        [101, { id: 101, name: "E1", ip: "203.0.113.1" }],
        [102, { id: 102, name: "R1", ip: "198.51.100.1" }],
        [103, { id: 103, name: "R2", ip: "198.51.100.2" }],
        [104, { id: 104, name: "X1", ip: "192.0.2.1" }],
      ]);
      const relayHops = [{ hostId: 101 }, { hostId: 102, listenPort: 21001 }, { hostId: 103, listenPort: 21002 }, { hostId: 104, listenPort: 21003 }];
      for (const mode of ["jf_tc_l4", "jf_sockmap"] as const) {
        const relayTun = { id: 900, mode, relayMode: "failover", entryHostId: 101, exitHostId: 104, listenPort: 21003 };
        const probes = planManualTunnelProbes({ tunnel: relayTun, hops: relayHops, exits: [], entryHostIds: [101], hosts: relayHosts });
        assert.equal(probes.length, 4, `${mode} relay failover must emit 4 edges (E->R1, E->R2, R1->X, R2->X)`);
        assert.ok(probes.every((p) => p.hopCount === 2), `${mode} relay failover hopCount must be 2`);
        assert.ok(probes.some((p) => p.fromHostId === 101 && p.toHostId === 103 && p.pathKeys.includes("entry-101-relay-2")));
        assert.ok(tunnelDetailsMatchTopology({ tunnel: relayTun, hops: relayHops, entryHostIds: [101], details: [{ fromHostId: 101, toHostId: 103 }, { fromHostId: 103, toHostId: 104 }] }));
        assert.equal(tunnelDetailsMatchTopology({ tunnel: relayTun, hops: relayHops, entryHostIds: [101], details: [{ fromHostId: 102, toHostId: 103 }] }), false);
      }
      // Full DB + HTTP integration test for JustForward relay failover:
      // 1) forwardGroupRepository.resolveMemberAgentLiveness must keep jf_tc_l4 / jf_sockmap relay-failover
      //    tunnels available when only 1 of 2 transit relays is traffic-excluded, exclude when both are excluded,
      //    and reject Realm tunnels on single-relay exclusion.
      // 2) agentReportRoutes /api/agent/tcping must accept and aggregate 2-hop relay-1 probes for jf_tc_l4 failover.
      await db.updateHost(e1, { isOnline: true, lastHeartbeat: new Date() } as any);
      recordAuthenticatedAgentActivity(e1, Date.now());
      const mkRelayDbTun = async (name: string, mode: string, relayMode: string) => {
        const tid = await db.createTunnel({ name, entryHostId: e1, exitHostId: h1, mode, relayMode, listenPort: 22100 + Math.floor(Math.random() * 100), isEnabled: true, isRunning: false, userId: fx.adminId } as any);
        await db.createTunnelHops(tid, [{ hostId: e1, listenPort: 0 }, { hostId: r1, listenPort: 22201 }, { hostId: r2, listenPort: 22202 }, { hostId: h1, listenPort: 22203 }]);
        return tid;
      };
      const jfFailoverTid = await mkRelayDbTun("JF-Relay-FO", "jf_tc_l4", "failover");
      const jfSockFailoverTid = await mkRelayDbTun("JF-Sock-FO", "jf_sockmap", "FAILOVER");
      const realmFailoverTid = await mkRelayDbTun("Realm-FO", "realm_tls", "failover");
      await db.updateHost(r1, { trafficFailoverEnabled: true, trafficLimit: 1000, trafficFailoverExcluded: true } as any);
      const liveJfOneExcl = await resolveMemberAgentLiveness({ memberType: "tunnel", tunnelId: jfFailoverTid });
      const liveSockOneExcl = await resolveMemberAgentLiveness({ memberType: "tunnel", tunnelId: jfSockFailoverTid });
      const liveRealmOneExcl = await resolveMemberAgentLiveness({ memberType: "tunnel", tunnelId: realmFailoverTid });
      assert.equal(liveJfOneExcl.trafficExcluded, false, "jf_tc_l4 relay failover must survive 1 excluded transit relay");
      assert.equal(liveJfOneExcl.available, true);
      assert.equal(liveSockOneExcl.trafficExcluded, false, "jf_sockmap uppercase FAILOVER must survive 1 excluded transit relay");
      assert.equal(liveRealmOneExcl.trafficExcluded, true, "realm_tls does not support relay failover");
      await db.updateHost(r2, { trafficFailoverEnabled: true, trafficLimit: 1000, trafficFailoverExcluded: true } as any);
      assert.equal((await resolveMemberAgentLiveness({ memberType: "tunnel", tunnelId: jfFailoverTid })).trafficExcluded, true, "all transit relays excluded must exclude tunnel");
      await db.updateHost(r1, { trafficFailoverExcluded: false } as any);
      await db.updateHost(r2, { trafficFailoverExcluded: false } as any);
      const dbFoTun = await db.getTunnelById(jfFailoverTid), dbFoHops = await db.getTunnelHops(jfFailoverTid);
      const foTopoKey = tunnelProbeTopologyKey(dbFoTun, dbFoHops, []);
      const postTcping = async (token: string, tunnelsPayload: any[]) => {
        const res = await postEnc(port, "/api/sync", token, { path: "/api/agent/tcping", payload: { tunnels: tunnelsPayload } });
        assert.equal(res.status, 200);
        return decryptPayload(JSON.parse(res.body), token, { rememberReplay: false, validateTimestamp: false });
      };
      await postTcping("d".repeat(48), [{ tunnelId: jfFailoverTid, targetIp: "198.51.100.81", targetPort: 22201, latencyMs: 12, isTimeout: false, probeCount: 1, probeSuccesses: 1, hopIndex: 0, hopCount: 2, seriesKey: "relay-1", seriesLabel: "中转 1", topologyKey: foTopoKey }]);
      await postTcping(r1Tok, [{ tunnelId: jfFailoverTid, targetIp: "198.51.100.71", targetPort: 22203, latencyMs: 18, isTimeout: false, probeCount: 1, probeSuccesses: 1, hopIndex: 1, hopCount: 2, seriesKey: "relay-1", seriesLabel: "中转 1", topologyKey: foTopoKey }]);
      const latestFoLat = await db.getLatestTunnelLatency(jfFailoverTid) as any;
      assert.ok(latestFoLat && !latestFoLat.isTimeout && Number(latestFoLat.latencyMs) === 30, `expected 12+18=30ms relay-failover latency for jf_tc_l4, got ${JSON.stringify(latestFoLat)}`);
      assert.equal(Boolean((await db.getTunnelById(jfFailoverTid) as any)?.isRunning), true);
      // 3) agentRoutes.ts loadFreshTunnelAutoDetails via /api/agent/selftest-result MUST resolve 2-hop
      //    relay-failover details for both jf_tc_l4 ("failover") and jf_sockmap ("FAILOVER")!
      const dbSockFoTun = await db.getTunnelById(jfSockFailoverTid), dbSockFoHops = await db.getTunnelHops(jfSockFailoverTid);
      const sockFoTopoKey = tunnelProbeTopologyKey(dbSockFoTun, dbSockFoHops, []);
      await postTcping("d".repeat(48), [{ tunnelId: jfSockFailoverTid, targetIp: "198.51.100.81", targetPort: 22201, latencyMs: 14, isTimeout: false, probeCount: 1, probeSuccesses: 1, hopIndex: 0, hopCount: 2, seriesKey: "relay-1", seriesLabel: "中转 1", topologyKey: sockFoTopoKey }]);
      await postTcping(r1Tok, [{ tunnelId: jfSockFailoverTid, targetIp: "198.51.100.71", targetPort: 22203, latencyMs: 16, isTimeout: false, probeCount: 1, probeSuccesses: 1, hopIndex: 1, hopCount: 2, seriesKey: "relay-1", seriesLabel: "中转 1", topologyKey: sockFoTopoKey }]);
      for (const tc of [
        { label: "jf_tc_l4", tid: jfFailoverTid, expHops: [12, 18], targetMs: 7 },
        { label: "jf_sockmap", tid: jfSockFailoverTid, expHops: [14, 16], targetMs: 9 },
      ]) {
        const testRuleId = await seedRule(fx.adminId, e1, { name: `ST-${tc.label}`, tunnelId: tc.tid, sourcePort: 33400 + tc.targetMs, targetIp: "192.0.2.41", targetPort: 443 });
        const testId = await db.createForwardTest({ ruleId: testRuleId, hostId: h1, userId: fx.adminId, status: "running", listenOk: false, targetReachable: false, forwardOk: false, requestMessage: JSON.stringify({ kind: "forward-via-tunnel", tunnelId: tc.tid, targetIp: "192.0.2.41", targetPort: 443, method: "tcp", tunnelLatencyBaselineId: 0 }) });
        const stRes = await postEnc(port, "/api/sync", "b".repeat(48), { path: "/api/agent/selftest-result", payload: { testId, targetReachable: true, latencyMs: tc.targetMs, message: "ok" } });
        assert.equal(stRes.status, 200);
        const doneTest = await db.getForwardTestById(testId) as any;
        assert.equal(doneTest?.status, "success", `${tc.label} selftest-result failed: ${JSON.stringify(doneTest)}`);
        const parsed = JSON.parse(String(doneTest?.message || "{}"));
        const hopDetails = (parsed.details || []).filter((d: any) => typeof d?.hopIndex === "number");
        assert.equal(hopDetails.length, 2, `${tc.label} loadFreshTunnelAutoDetails must return 2 relay-failover hops, got ${JSON.stringify(parsed.details)}`);
        assert.deepEqual(hopDetails.map((d: any) => [d.hopIndex, d.hopCount, d.fromHostId, d.toHostId, d.latencyMs]), [
          [0, 2, e1, r1, tc.expHops[0]],
          [1, 2, r1, h1, tc.expHops[1]],
        ]);
        assert.equal(Number(doneTest?.latencyMs), tc.expHops[0] + tc.expHops[1] + tc.targetMs);
      }
      // 4) agentDiagTasks.ts buildLinkSpeedPlan MUST use isTunnelRelayFailover (case-insensitive normalization
      //    + relay candidate count check) instead of raw `relayMode === "failover" && hops.length > 2`.
      for (const hid of [e1, r1, r2, h1]) await db.updateHost(hid, { isOnline: true, lastHeartbeat: new Date(), portRangeStart: 40000, portRangeEnd: 50000 } as any);
      const gostUpperFoTid = await mkRelayDbTun("GOST-Upper-FO", "tcp", " FAILOVER ");
      const gostChainTid = await mkRelayDbTun("GOST-Chain", "tcp", "chain");
      const gost3HopFoTid = await db.createTunnel({ name: "GOST-3Hop-FO", entryHostId: e1, exitHostId: h1, mode: "tcp", relayMode: "failover", listenPort: 22311, isEnabled: true, isRunning: false, userId: fx.adminId } as any);
      await db.createTunnelHops(gost3HopFoTid, [{ hostId: e1, listenPort: 0 }, { hostId: r1, listenPort: 22312 }, { hostId: h1, listenPort: 22313 }]);
      const pFo = await buildLinkSpeedPlan(await db.getTunnelById(gostUpperFoTid), "tunnel", "tcp", "tok-r3-fo");
      try {
        assert.deepEqual(pFo.route.map((n) => n.hostId), [e1, r1, h1], "uppercase/trimmed FAILOVER 4-hop tunnel must collapse to [entry, relay1, exit]");
      } finally { releaseHostPortReservations(pFo.reservations); }
      const pChain = await buildLinkSpeedPlan(await db.getTunnelById(gostChainTid), "tunnel", "tcp", "tok-r3-chain");
      try {
        assert.deepEqual(pChain.route.map((n) => n.hostId), [e1, r1, r2, h1], "chain 4-hop tunnel must keep all 4 hops");
      } finally { releaseHostPortReservations(pChain.reservations); }
      const p3 = await buildLinkSpeedPlan(await db.getTunnelById(gost3HopFoTid), "tunnel", "tcp", "tok-r3-3hop");
      try {
        assert.deepEqual(p3.route.map((n) => n.hostId), [e1, r1, h1], "3-hop tunnel with failover keeps [entry, relay1, exit]");
      } finally { releaseHostPortReservations(p3.reservations); }
    });
  } finally { await fx.cleanup(); }
});

test("safety: install-agent.sh (JUSTFORWARD_INSTALLER_LIB_ONLY=1) preserves multi-queue mq+fq qdiscs and applies best-effort TCP/BBR sysctl tuning", async () => {
  const scriptPath = path.resolve(process.cwd(), "scripts/install-agent.sh"); await execFileAsync("sh", ["-n", scriptPath]);
  await withTempDir("jf-install-qdisc-", async (tmpDir) => {
    const libPath = path.join(tmpDir, "install-lib.sh"); fs.writeFileSync(libPath, `JUSTFORWARD_INSTALLER_LIB_ONLY=1\n. "${scriptPath}"\n`, "utf8");
    const runCase = async (name: string, opts: { availCc?: string; modprobeExit?: number; sysctlScript: string; tcScript: string; createSysctlDir?: boolean; ifaces?: Array<[string, string, number, number]> }) => {
      const cDir = path.join(tmpDir, name), bin = path.join(cDir, "bin"), sDir = path.join(cDir, "sysctl.d"), net = path.join(cDir, "sys-net"), log = path.join(cDir, "timeline.log"), cc = path.join(cDir, "avail_cc");
      fs.mkdirSync(bin, { recursive: true }); fs.mkdirSync(net, { recursive: true }); if (opts.createSysctlDir !== false) fs.mkdirSync(sDir, { recursive: true }); if (opts.availCc !== undefined) fs.writeFileSync(cc, opts.availCc);
      for (const [n, st, tx, rx] of opts.ifaces || []) { const d = path.join(net, n); fs.mkdirSync(d, { recursive: true }); fs.writeFileSync(path.join(d, "operstate"), `${st}\n`); if (tx > 0 || rx > 0) { const q = path.join(d, "queues"); fs.mkdirSync(q, { recursive: true }); for (let i = 0; i < tx; i++) fs.mkdirSync(path.join(q, `tx-${i}`), { recursive: true }); for (let i = 0; i < rx; i++) fs.mkdirSync(path.join(q, `rx-${i}`), { recursive: true }); } }
      fs.writeFileSync(path.join(bin, "modprobe"), `#!/bin/sh\nprintf 'modprobe %s\\n' "$*" >> "${log}"\nexit ${opts.modprobeExit ?? 0}\n`, { mode: 0o755 });
      fs.writeFileSync(path.join(bin, "sysctl"), `#!/bin/sh\nprintf 'sysctl %s\\n' "$*" >> "${log}"\n${opts.sysctlScript}\n`, { mode: 0o755 });
      fs.writeFileSync(path.join(bin, "tc"), `#!/bin/sh\nprintf 'tc %s\\n' "$*" >> "${log}"\n${opts.tcScript}\n`, { mode: 0o755 });
      const res = await execFileAsync("sh", ["-eu", "-c", `. "${libPath}"\nJUSTFORWARD_SYSCTL_D_DIR="${sDir}"\nJUSTFORWARD_PROC_TCP_AVAIL_CC="${cc}"\nJUSTFORWARD_SYS_CLASS_NET="${net}"\nenable_justforward_fq_qdisc`], { env: { PATH: `${bin}:${process.env.PATH || "/usr/local/bin:/usr/bin:/bin"}` } });
      return { res, timeline: fs.existsSync(log) ? fs.readFileSync(log, "utf8").trim().split("\n") : [], conf: fs.existsSync(path.join(sDir, "99-justforward-engine.conf")) ? fs.readFileSync(path.join(sDir, "99-justforward-engine.conf"), "utf8") : "" };
    };
    const c1 = await runCase("bbr-mq", { availCc: "reno cubic bbr\n", sysctlScript: "exit 0", tcScript: 'if [ "${4:-}" = "ens3" ] && [ "${6:-}" = "mq" ]; then exit 2; fi\nexit 0', ifaces: [["eth0", "up", 4, 4], ["ens3", "up", 2, 2], ["eth1", "up", 1, 1], ["wg0", "unknown", 0, 0], ["eth2", "down", 4, 4], ["lo", "unknown", 4, 4], ["docker0", "up", 4, 4], ["veth9abc", "up", 4, 4], ["br-1234", "up", 4, 4]] });
    assert.equal(c1.res.stderr, "");
    assert.ok(c1.timeline.includes("modprobe tcp_bbr") && c1.timeline.includes("sysctl -w net.core.default_qdisc=fq") && c1.timeline.includes("sysctl -w net.ipv4.tcp_congestion_control=bbr"));
    assert.ok(c1.timeline.indexOf("sysctl -w net.ipv4.tcp_congestion_control=bbr") > c1.timeline.indexOf("sysctl -w net.core.default_qdisc=fq"));
    assert.ok(c1.timeline.includes("tc qdisc replace dev eth0 root mq") && !c1.timeline.includes("tc qdisc replace dev eth0 root fq"));
    assert.ok(c1.timeline.includes("tc qdisc replace dev ens3 root mq") && c1.timeline.includes("tc qdisc replace dev ens3 root fq"));
    assert.ok(c1.timeline.includes("tc qdisc replace dev eth1 root fq") && c1.timeline.includes("tc qdisc replace dev wg0 root fq"));
    for (const sk of ["eth2", "lo", "docker0", "veth9abc", "br-1234"]) assert.equal(c1.timeline.some((l) => l.includes(`dev ${sk} `)), false);
    assert.match(c1.conf, /^net\.ipv4\.tcp_congestion_control = bbr$/m); assert.match(c1.conf, /^net\.core\.rmem_max = 33554432$/m);
    const c2 = await runCase("no-bbr", { availCc: "reno cubic bbr2\n", modprobeExit: 1, sysctlScript: 'case "$*" in *tcp_congestion_control=bbr*) exit 1 ;; esac\nexit 0', tcScript: "exit 0" });
    assert.doesNotMatch(c2.conf, /tcp_congestion_control/); assert.match(c2.conf, /^net\.core\.default_qdisc = fq$/m);
    await runCase("restricted", { modprobeExit: 1, sysctlScript: "exit 1", tcScript: "exit 1", createSysctlDir: false, ifaces: [["eth0", "up", 4, 4]] });
    assert.match((await runCase("autoload", { modprobeExit: 1, sysctlScript: "exit 0", tcScript: "exit 0" })).conf, /^net\.ipv4\.tcp_congestion_control = bbr$/m);
  });
});

test("safety: Origin/Sec-Fetch-Site CSRF guard, ternary null/undefined fixes, and HTTP 409/400 TRPCError mapping", async () => {
  const runGuard = (reqInit: { method?: string; headers?: Record<string, string | undefined>; protocol?: string; secure?: boolean; remoteAddress?: string }) => {
    let nextCalled = false, statusCode = 200, body: unknown = null;
    const req: any = { method: reqInit.method ?? "POST", headers: reqInit.headers ?? {}, protocol: reqInit.protocol ?? "http", secure: reqInit.secure ?? false, socket: { remoteAddress: reqInit.remoteAddress ?? "198.51.100.77" }, app: { get: (k: string) => (k === "trust proxy" ? "loopback, linklocal, uniquelocal" : undefined) }, get: (k: string) => (reqInit.headers ?? {})[k.toLowerCase()] };
    const res: any = { status(c: number) { statusCode = c; return this; }, json(b: unknown) { body = b; return this; } };
    trpcOriginCsrfGuard(req, res, () => { nextCalled = true; });
    return { nextCalled, statusCode, body };
  };
  assert.equal(runGuard({ headers: { host: "127.0.0.1:54321", origin: "http://127.0.0.1:54321" } }).nextCalled, true);
  assert.equal(runGuard({ remoteAddress: "127.0.0.1", headers: { host: "127.0.0.1:54321", "x-forwarded-proto": "https", "x-forwarded-host": "panel.example.com", origin: "https://panel.example.com" } }).nextCalled, true);
  // Untrusted internet client attempting to spoof X-Forwarded-Host must be rejected!
  assert.equal(runGuard({ remoteAddress: "198.51.100.77", headers: { host: "127.0.0.1:54321", "x-forwarded-proto": "https", "x-forwarded-host": "evil.example", origin: "https://evil.example" } }).statusCode, 403);
  assert.equal(runGuard({ method: "GET", headers: { host: "127.0.0.1:54321", origin: "https://evil.example" } }).nextCalled, true);
  assert.equal(runGuard({ headers: { host: "127.0.0.1:54321", authorization: "Bearer api-tok", origin: "https://evil.example" } }).nextCalled, true);
  for (const hdrs of [
    { host: "127.0.0.1:54321", origin: "https://evil.example" },
    { host: "127.0.0.1:54321", origin: "null" },
    { host: "127.0.0.1:54321", "sec-fetch-site": "cross-site" },
  ]) {
    const out = runGuard({ headers: hdrs });
    assert.equal(out.nextCalled, false, JSON.stringify(hdrs));
    assert.equal(out.statusCode, 403, JSON.stringify(hdrs));
  }
  const srv = await listenTemp(createPanelWebApp());
  try {
    const evilPost = await httpRequest(srv.port, "/api/trpc/auth.logout", { method: "POST", headers: { "content-type": "application/json", origin: "https://evil.attacker.example" }, body: "{}" });
    assert.equal(evilPost.status, 403);
    const crossSite = await httpRequest(srv.port, "/api/trpc/auth.logout", { method: "POST", headers: { "content-type": "application/json", "sec-fetch-site": "cross-site" }, body: "{}" });
    assert.equal(crossSite.status, 403);
    // Trusted local reverse proxy with matching X-Forwarded-Host + Origin passes CSRF guard
    const proxiedPost = await httpRequest(srv.port, "/api/trpc/auth.logout", { method: "POST", headers: { "content-type": "application/json", "x-forwarded-proto": "https", "x-forwarded-host": "panel.example.com", origin: "https://panel.example.com" }, body: "{}" });
    assert.notEqual(proxiedPost.status, 403);
  } finally { await closeServer(srv.server); }
  const script = generateInstallScript("https://panel.example.com", { releaseVersion: null });
  assert.doesNotMatch(script, /RELEASE_VERSION=.*:-null\}/);
  for (const bad of [[], [""], [undefined], null, undefined]) {
    const id = resolveRequestId(bad);
    assert.notEqual(id, "undefined");
    assert.notEqual(id, "null");
    assert.ok(id.length >= 16);
  }
  const fx = await openClonedTestDb("jf-safety-status-");
  try {
    const h = await seedHost(fx.adminId, { name: "Status-H1", ip: "198.51.100.91", ipv4: "198.51.100.91", agentToken: "s".repeat(48), portRangeStart: 20000, portRangeEnd: 30000 });
    updateAgentToolInventory(h, { justforward: true, gost: true }, Date.now(), Date.now());
    const caller = appRouter.createCaller(mkCtx(await db.getUserById(fx.adminId)).ctx);
    await caller.rules.create({ name: "Port-Owner", hostId: h, forwardType: "justforward", protocol: "tcp", sourcePort: 23456, targetIp: "1.1.1.1", targetPort: 443 });
    await assert.rejects(() => caller.rules.create({ name: "Port-Conflict", hostId: h, forwardType: "justforward", protocol: "tcp", sourcePort: 23456, targetIp: "1.0.0.1", targetPort: 443 }), (e: any) => e?.code === "CONFLICT");
    await assert.rejects(() => caller.tunnels.create({ name: "Self-Loop", entryHostId: h, exitHostId: h, mode: "jf_tc_l4" }), (e: any) => e?.code === "BAD_REQUEST");
  } finally { await fx.cleanup(); }
});
