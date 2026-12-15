import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import crypto from "node:crypto";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import * as db from "../db";
import { closeDatabase, connectDatabase, executeRaw, insertAndGetId, nowDate, queryRaw } from "../dbRuntime";
import { ensureDatabaseSchema } from "../dbSchema";
import { appRouter } from "../routers";
import { createBackendExpressApp } from "../backendListener";
import { agentTokenFingerprint, decryptPayload, encryptPayload, resetAgentCryptoCaches, signAgentChallengeAuthProof } from "../agentCrypto";
import { resetAgentAuthChallengesForTests } from "../agentAuthChallenge";
import { getHeartbeatFastPathStats, resetHeartbeatFastPathStats } from "../agentHeartbeatRoute";
import { generateInstallScript } from "../agentInstallScripts";
import { installDockerPanelOverlayFromRegistry } from "../dockerSelfUpgrade";
import { AGENT_UPGRADE_REQUEST_TTL_MS, AgentUpgradeRolloutManager, planAgentUpgradeWaves } from "../agentUpgradeRollout";
import { effectiveGithubAcceleratorFromRecord, githubAcceleratorSettingsFromRecord } from "../_core/systemRouter";
import { buildLinkSpeedPlan } from "../linkSpeedPlan";
import { buildTunnelLinkLatencies } from "../tunnelLatencyDetails";
import { billingMonthlyBoundary } from "../../shared/billingTime";
import { AGENT_INSTALLER_RAW_URL } from "../../shared/githubAccelerator";
import { createPanelBackupEnvelope, decryptMigrationSnapshotBackup, exportMigrationSnapshot, importMigrationSnapshot } from "../migration";
import { runLegacyMigrationCli } from "../legacyMigrationCli";
import { resetAdminPassword, runResetAdminPasswordCli } from "../resetAdminPasswordCli";
import { createLoginAuthSession } from "../loginSessionService";
import { getAuthSessionIdentity } from "../repositories/sessionRepository";
import { resetTopologyEpoch } from "../topologyEpoch";
import { clearAuthRateLimitStateForTests } from "../authRateLimit";
import { ENV } from "../env";

function mkCtx(user: any = null) {
  const cookiesOut: Record<string, string> = {};
  return {
    cookiesOut,
    ctx: {
      req: { headers: { host: "panel.example.com" }, cookies: {}, socket: { remoteAddress: "127.0.0.1" }, protocol: "http", get: (h: string) => (h.toLowerCase() === "host" ? "panel.example.com" : "") } as any,
      res: { cookie(name: string, val: string) { cookiesOut[name] = val; }, clearCookie() {}, setHeader() {} } as any,
      user, authSession: null, authFailureReason: null,
    },
  };
}

function listenAgentApp(): Promise<{ server: http.Server; port: number }> {
  return new Promise((resolve, reject) => {
    const server = http.createServer(createBackendExpressApp());
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, port: typeof addr === "object" && addr ? addr.port : 0 });
    });
  });
}

function rawReq(port: number, reqPath: string, opts: { method?: string; headers?: Record<string, string>; body?: string } = {}) {
  return new Promise<{ status: number; body: string }>((resolve, reject) => {
    const req = http.request({ hostname: "127.0.0.1", port, path: reqPath, method: opts.method || "GET", headers: opts.headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c) => chunks.push(Buffer.from(c)));
      res.on("end", () => resolve({ status: res.statusCode || 0, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    if (opts.body !== undefined) req.write(opts.body);
    req.end();
  });
}

async function agentSignedPost(port: number, apiPath: string, token: string, payload: Record<string, unknown>) {
  const chRes = await rawReq(port, "/api/agent/auth-challenge?count=1");
  assert.equal(chRes.status, 200);
  const challenge = JSON.parse(chRes.body).challenges[0] as string;
  const env = encryptPayload(payload, token);
  const body = JSON.stringify(env);
  const nonce = Math.random().toString(16).slice(2).padEnd(16, "0").slice(0, 16);
  const sig = signAgentChallengeAuthProof({ token, method: "POST", path: apiPath, bodyText: body, challenge, nonce });
  const auth = `Bearer v2.${agentTokenFingerprint(token)}.${challenge}.${nonce}.${sig}`;
  const res = await rawReq(port, apiPath, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Content-Length": String(Buffer.byteLength(body)), Authorization: auth },
    body,
  });
  return { status: res.status, data: res.status === 200 ? decryptPayload(JSON.parse(res.body), token) : JSON.parse(res.body) };
}

test("behavioral: end-to-end setup, auth/sessions, hosts, encrypted agent lifecycle, tunnels, forward groups & billing", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-behav-e2e-"));
  const dbPath = path.join(tmpDir, "e2e.sqlite");
  const prevSqlite = ENV.sqlitePath;
  const prevDbType = ENV.databaseType;
  const prevDbCfg = ENV.databaseConfigPath;
  ENV.sqlitePath = dbPath;
  ENV.databaseType = "sqlite";
  ENV.databaseConfigPath = path.join(tmpDir, "database.json");
  let agentSrv: { server: http.Server; port: number } | null = null;

  try {
    await closeDatabase();
    resetTopologyEpoch();
    resetAgentCryptoCaches();
    resetAgentAuthChallengesForTests();
    clearAuthRateLimitStateForTests();
    resetHeartbeatFastPathStats();

    // 1. Bootstrap & default admin seeding.
    const init = await db.initDatabase();
    assert.equal(init.ready, true);
    assert.equal(init.hasAdmin, true);
    await db.setSetting("authCaptchaEnabled", "false");

    // 2. Auth login, initial password change, user creation & permission grant.
    const loginCtx = mkCtx(null);
    const anon = appRouter.createCaller(loginCtx.ctx);
    const loggedIn = await anon.auth.login({ username: db.DEFAULT_ADMIN_USERNAME, password: db.DEFAULT_ADMIN_PASSWORD });
    assert.equal(loggedIn.username, db.DEFAULT_ADMIN_USERNAME);
    assert.equal(loggedIn.mustChangePassword, true);

    let admin = await db.getUserByUsername(db.DEFAULT_ADMIN_USERNAME);
    assert.ok(admin);
    const initialAdminCaller = appRouter.createCaller(mkCtx(admin).ctx);
    await assert.rejects(() => initialAdminCaller.users.list(), (e: any) => e?.message === "PASSWORD_CHANGE_REQUIRED");
    await initialAdminCaller.auth.completeInitialPassword({ newPassword: "NewStrongPassword!2026" });
    admin = await db.getUserByUsername(db.DEFAULT_ADMIN_USERNAME);
    assert.equal(Boolean((admin as any).mustChangePassword), false);
    const adminCaller = appRouter.createCaller(mkCtx(admin).ctx);

    const createdUser = await adminCaller.users.create({ username: "alice", password: "AlicePassword123", name: "Alice", canAddRules: true });
    await adminCaller.users.updateTrafficSettings({ userId: createdUser.id, trafficLimit: 100_000, maxRules: 10, maxPorts: 10, canAddRules: true });

    // 3. Hosts, direct port-forward rule, GOST/Realm/JustForward tunnels & forward groups (port + failover + chain).
    const h1 = await adminCaller.hosts.create({ name: "HK-Entry", ip: "198.51.100.11", hostType: "master", portRangeStart: 10000, portRangeEnd: 30000 });
    const h2 = await adminCaller.hosts.create({ name: "JP-Exit", ip: "198.51.100.22", hostType: "slave", portRangeStart: 10000, portRangeEnd: 30000 });
    const host1 = await db.getHostById(h1.id) as any;
    const host2 = await db.getHostById(h2.id) as any;
    assert.ok(host1?.agentToken && host2?.agentToken);

    await adminCaller.users.setHostPermissions({ userId: createdUser.id, hostIds: [h1.id] });

    // Create GOST (tls, mwss) and Realm (realm_tls) tunnels.
    const gostTun = await adminCaller.tunnels.create({ name: "GOST-TLS", entryHostId: h1.id, exitHostId: h2.id, mode: "tls", trafficMultiplier: 150 });
    const realmTun = await adminCaller.tunnels.create({ name: "Realm-TLS", entryHostId: h1.id, exitHostId: h2.id, mode: "realm_tls", trafficMultiplier: 100 });
    const mwssTun = await adminCaller.tunnels.create({ name: "GOST-MWSS", entryHostId: h1.id, exitHostId: h2.id, mode: "mwss", trafficMultiplier: 100 });
    assert.ok(gostTun.id > 0 && realmTun.id > 0 && mwssTun.id > 0);
    await adminCaller.users.setTunnelPermissions({ userId: createdUser.id, tunnelIds: [gostTun.id] });

    // Create Port Forward Group via router + Failover & Chain groups via DB service layer.
    const portGroup = await adminCaller.forwardGroups.create({
      name: "Edge-Port-Group", groupMode: "port", groupType: "host", forwardType: "gost", protocol: "both",
      members: [{ memberType: "host", hostId: h1.id, priority: 0, isEnabled: true }],
    });
    assert.ok(portGroup.id > 0);
    const failoverGroupId = await db.createForwardGroup({
      name: "Failover-Group", groupMode: "failover", groupType: "host", forwardType: "gost", protocol: "both",
      sourcePort: 0, targetIp: "203.0.113.5", targetPort: 443, isEnabled: true, userId: admin!.id,
    } as any, [{ memberType: "host", hostId: h1.id, priority: 0, isEnabled: true } as any, { memberType: "host", hostId: h2.id, priority: 1, isEnabled: true } as any]);
    const chainGroupId = await db.createForwardGroup({
      name: "Chain-Group", groupMode: "chain", groupType: "host", forwardType: "gost", protocol: "both",
      sourcePort: 0, targetIp: "203.0.113.6", targetPort: 443, isEnabled: true, userId: admin!.id,
    } as any, [{ memberType: "host", hostId: h1.id, priority: 0, isEnabled: true } as any, { memberType: "host", hostId: h2.id, priority: 1, isEnabled: true } as any]);
    assert.ok(failoverGroupId > 0 && chainGroupId > 0);

    // Create direct port-forward rule + tunnel-backed rule for Alice, plus group template rule for Admin.
    const alice = await db.getUserById(createdUser.id);
    const aliceCaller = appRouter.createCaller(mkCtx(alice).ctx);
    const directRule = await aliceCaller.rules.create({
      name: "Alice-Direct", hostId: h1.id, forwardType: "gost", protocol: "both", sourcePort: 15001, targetIp: "1.1.1.1", targetPort: 443,
    });
    const tunnelRule = await aliceCaller.rules.create({
      name: "Alice-Tunnel", tunnelId: gostTun.id, forwardType: "gost", protocol: "both", sourcePort: 15002, targetIp: "8.8.8.8", targetPort: 443,
    });
    const groupRule = await adminCaller.rules.create({
      name: "Group-Template-Rule", forwardGroupId: portGroup.id, forwardType: "gost", protocol: "both", sourcePort: 15003, targetIp: "9.9.9.9", targetPort: 443,
    });
    assert.ok(directRule.id > 0 && tunnelRule.id > 0 && groupRule.id > 0);

    // 4. Real Express HTTP encrypted Agent lifecycle: register -> heartbeat (full + steady fast-path) -> status -> traffic (idempotent + quota!).
    agentSrv = await listenAgentApp();
    const installId = "a".repeat(64);
    const reg = await agentSignedPost(agentSrv.port, "/api/agent/register", host1.agentToken, {
      token: host1.agentToken, installationId: installId, osInfo: "Linux 6.6", cpuInfo: "x86_64", memoryTotal: 4096, agentVersion: "0.0.7",
    });
    assert.equal(reg.status, 200);
    assert.equal(reg.data.hostId, h1.id);

    // First heartbeat compiles full desiredState (actions + configRevision + configHash + stateSignatures).
    const hb1 = await agentSignedPost(agentSrv.port, "/api/agent/heartbeat", host1.agentToken, {
      agentVersion: "0.0.7", agentBootId: "boot-h1", defaultNetworkInterface: "eth0", installationId: installId,
    });
    assert.equal(hb1.status, 200);
    assert.equal(hb1.data.success, true);
    assert.ok(Array.isArray(hb1.data.desiredState?.actions) && hb1.data.desiredState.actions.length >= 2, `Expected compiled desiredState actions, got ${hb1.data.desiredState?.actions?.length}`);
    assert.ok(hb1.data.desiredState.configRevision >= 1 && hb1.data.desiredState.configHash);

    // Next heartbeat matching applied revision/hash/signatures: hits steady-state O(1) fast path!
    resetHeartbeatFastPathStats();
    const hb2 = await agentSignedPost(agentSrv.port, "/api/agent/heartbeat", host1.agentToken, {
      agentVersion: "0.0.7", agentBootId: "boot-h1", defaultNetworkInterface: "eth0", installationId: installId,
      agentLastReceivedRevision: hb1.data.desiredState.configRevision, agentLastAppliedRevision: hb1.data.desiredState.configRevision,
      agentLastReceivedHash: hb1.data.desiredState.configHash, agentLastAppliedHash: hb1.data.desiredState.configHash,
      stateSignatures: hb1.data.stateSignatures,
    });
    assert.equal(hb2.status, 200);
    assert.equal(hb2.data.success, true);
    assert.deepEqual(hb2.data.actions, []);
    assert.equal(hb2.data.desiredState, undefined);
    assert.ok(getHeartbeatFastPathStats().hits >= 1, "Steady heartbeat must hit O(1) fast path");

    // Rule status update & batch status update.
    const st1 = await agentSignedPost(agentSrv.port, "/api/agent/rule-status", host1.agentToken, {
      ruleId: directRule.id, isRunning: true, sourcePort: 15001, targetPort: 443, issuedAt: Date.now(), installationId: installId,
    });
    assert.equal(st1.status, 200);
    assert.equal(Boolean((await db.getForwardRuleById(directRule.id))?.isRunning), true);

    // Traffic report with idempotent duplicate retry & quota limit enforcement.
    const trafficPayload = {
      reportId: "rep-001", producerId: "prod-h1", installationId: installId,
      stats: [{ ruleId: directRule.id, bytesIn: 20_000, bytesOut: 30_000, connections: 5 }],
    };
    const tr1 = await agentSignedPost(agentSrv.port, "/api/agent/traffic", host1.agentToken, trafficPayload);
    assert.equal(tr1.status, 200);
    const aliceAfter1 = await db.getUserById(createdUser.id) as any;
    assert.equal(Number(aliceAfter1.trafficUsed), 50_000);

    // Replay same reportId -> strictly idempotent (no double-billing!).
    const trDup = await agentSignedPost(agentSrv.port, "/api/agent/traffic", host1.agentToken, trafficPayload);
    assert.equal(trDup.status, 200);
    assert.equal(Number((await db.getUserById(createdUser.id) as any).trafficUsed), 50_000);

    // Exceed Alice's 100_000 byte trafficLimit -> forward access automatically disabled!
    const trOver = await agentSignedPost(agentSrv.port, "/api/agent/traffic", host1.agentToken, {
      reportId: "rep-002", producerId: "prod-h1", installationId: installId,
      stats: [{ ruleId: directRule.id, bytesIn: 40_000, bytesOut: 40_000, connections: 3 }],
    });
    assert.equal(trOver.status, 200);
    const aliceAfterOver = await db.getUserById(createdUser.id) as any;
    assert.equal(Number(aliceAfterOver.trafficUsed), 130_000);
    assert.equal(Boolean(aliceAfterOver.canAddRules), false, "Exceeding trafficLimit must disable forward access");

    // 5. Encrypted Backup & Restore roundtrip into a brand-new SQLite DB.
    const snap = await exportMigrationSnapshot("https://panel.example.com", { dataScope: "essential" });
    const encBackup = createPanelBackupEnvelope(snap, "BackupPass!2026");
    assert.equal(encBackup.encrypted, true);
    assert.throws(() => decryptMigrationSnapshotBackup(JSON.stringify(encBackup), "WrongPassword!"), /密码错误|损坏/);
    const decrypted = decryptMigrationSnapshotBackup(JSON.stringify(encBackup), "BackupPass!2026");
    assert.equal(decrypted.tables.hosts.length, 2);

    const restoreDbPath = path.join(tmpDir, "restored.sqlite");
    await closeDatabase();
    ENV.sqlitePath = restoreDbPath;
    await connectDatabase({ type: "sqlite", sqlite: { path: restoreDbPath } });
    await ensureDatabaseSchema();
    const imported = await importMigrationSnapshot(decrypted, { targetPanelUrl: "https://restored.example.com" });
    assert.equal(imported.success, true);
    assert.equal(imported.hostCount, 2);
    assert.equal((await db.getHosts()).length, 2);
    assert.equal((await db.getTunnels()).length, 3);
  } finally {
    if (agentSrv) await new Promise<void>((r) => agentSrv!.server.close(() => r()));
    await closeDatabase();
    ENV.sqlitePath = prevSqlite;
    ENV.databaseType = prevDbType;
    ENV.databaseConfigPath = prevDbCfg;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("behavioral: legacy migration CLI & reset-admin-password CLI end-to-end", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-behav-cli-"));
  const dbPath = path.join(tmpDir, "cli.sqlite");
  try {
    await closeDatabase();
    await connectDatabase({ type: "sqlite", sqlite: { path: dbPath } });
    await ensureDatabaseSchema();

    const now = nowDate();
    const adminId = await insertAndGetId("users", {
      username: "cli-admin", password: "old-password-hash", role: "admin", accountEnabled: false,
      mustChangePassword: true, browserSessionToken: "legacy-raw-token-abc", createdAt: now, updatedAt: now, lastSignedIn: now,
    });
    const hostId = await insertAndGetId("hosts", { name: "h1", ip: "198.51.100.3", agentToken: "tok-cli-1", userId: adminId, createdAt: now, updatedAt: now });
    await insertAndGetId("tunnels", { name: "old-nginx", userId: adminId, entryHostId: hostId, exitHostId: hostId, mode: "nginx_tls", listenPort: 24100, createdAt: now, updatedAt: now });
    await db.setSetting("forwardProtocols", JSON.stringify({ gost: true, nginx_tls: true }));
    await createLoginAuthSession({ userId: adminId, sid: "cli-sid-1", kind: "browser", expiresAt: new Date(Date.now() + 3600_000) });

    // 1. Legacy migration CLI --help, check (--json), --apply, and idempotent re-check.
    const logs: string[] = [];
    const origLog = console.log;
    console.log = (...args: any[]) => logs.push(args.join(" "));
    try {
      await runLegacyMigrationCli(["--help"]);
      assert.ok(logs.join("\n").includes("migrate-legacy.js"));
      logs.length = 0;

      await runLegacyMigrationCli(["--sqlite", dbPath, "--json"]);
      const checkOut = JSON.parse(logs.join("\n"));
      assert.equal(checkOut.mode, "check");
      assert.equal(checkOut.report.legacyTunnelModes, 1);
      assert.equal(checkOut.report.forwardProtocols.state, "pending");
      assert.ok(checkOut.report.pendingChanges >= 2);
      logs.length = 0;

      await runLegacyMigrationCli(["--sqlite", dbPath, "--apply", "--json"]);
      const applyOut = JSON.parse(logs.join("\n"));
      assert.equal(applyOut.mode, "apply");
      assert.equal(applyOut.result.applied.tunnelModes, 1);
      assert.equal(applyOut.result.applied.forwardProtocols, 1);
      assert.equal(applyOut.result.after.pendingChanges, 0);
      logs.length = 0;

      await runResetAdminPasswordCli(["--help"]);
      assert.ok(logs.join("\n").includes("reset-admin-password.js"));
    } finally { console.log = origLog; }

    // 2. resetAdminPassword resets password, enables account, clears mustChangePassword & revokes sessions.
    const resetRes = await resetAdminPassword({ selector: "cli-admin", newPassword: "ResetStrongPassword!99", enableAccount: true });
    assert.equal(resetRes.username, "cli-admin");
    assert.equal(resetRes.accountEnabled, true);
    assert.ok(await db.authenticateUser("cli-admin", "ResetStrongPassword!99"));
    const revoked = await getAuthSessionIdentity(adminId, "cli-sid-1", "browser");
    assert.equal(revoked?.session ?? null, null, "Existing auth sessions must be revoked after password reset");
    const migratedTunnels = await queryRaw<{ mode: string }>(`SELECT "mode" FROM "tunnels" WHERE "name" = ?`, ["old-nginx"]);
    assert.equal(migratedTunnels[0]?.mode, "nginx_stream");
    void executeRaw;
  } finally {
    await closeDatabase();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("behavioral: GitHub accelerator settings validation, persistence & install command integration", async () => {
  assert.deepEqual(githubAcceleratorSettingsFromRecord({}), { enabled: false, url: "", panelUpdateEnabled: true });
  assert.deepEqual(effectiveGithubAcceleratorFromRecord({ githubAcceleratorEnabled: "true", githubAcceleratorUrl: "https://mirror.example.com/" }), { enabled: true, url: "https://mirror.example.com" });
  assert.deepEqual(effectiveGithubAcceleratorFromRecord({ githubAcceleratorEnabled: "false", githubAcceleratorUrl: "https://mirror.example.com" }), { enabled: false, url: "https://mirror.example.com" });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-behav-accel-"));
  const prevSqlite = ENV.sqlitePath, prevDbType = ENV.databaseType, prevDbCfg = ENV.databaseConfigPath;
  try {
    await closeDatabase();
    ENV.sqlitePath = path.join(tmpDir, "accel.sqlite");
    ENV.databaseType = "sqlite";
    ENV.databaseConfigPath = path.join(tmpDir, "db-config.json");
    await db.initDatabase();
    let admin = await db.getUserByUsername(db.DEFAULT_ADMIN_USERNAME);
    assert.ok(admin);
    await appRouter.createCaller(mkCtx(admin).ctx).auth.completeInitialPassword({ newPassword: "NewStrongPassword!2026" });
    admin = await db.getUserByUsername(db.DEFAULT_ADMIN_USERNAME);
    const caller = appRouter.createCaller(mkCtx(admin!).ctx);

    await caller.system.updateSettings({ panelPublicUrl: "https://panel.example.com" });
    const host = await caller.hosts.create({ name: "node-a", ip: "198.51.100.10", hostType: "slave" });

    await assert.rejects(() => caller.system.updateSettings({ githubAccelerator: { url: "https://mirror.example.com/?bad=1" } }));
    await assert.rejects(() => caller.system.updateSettings({ githubAccelerator: { url: "ftp://mirror.example.com" } }));

    await caller.system.updateSettings({ githubAccelerator: { enabled: true, url: "https://mirror.example.com///", panelUpdateEnabled: false } });
    const adminSettings = await caller.system.adminSettings();
    assert.deepEqual(adminSettings.githubAccelerator, { enabled: true, url: "https://mirror.example.com", panelUpdateEnabled: false });
    const upgradeStatus = await caller.system.upgradeStatus();
    assert.deepEqual(upgradeStatus.githubAccelerator, { enabled: true, url: "https://mirror.example.com", panelUpdateEnabled: false });

    const accelCmd = await caller.hosts.getInstallCommand({ hostId: host.id });
    assert.ok(accelCmd.installCommand.includes(`https://mirror.example.com/${AGENT_INSTALLER_RAW_URL}`));
    assert.ok(accelCmd.installCommand.includes("--github-accelerator 'https://mirror.example.com'"));
    assert.ok(accelCmd.uninstallCommand.includes(`https://mirror.example.com/${AGENT_INSTALLER_RAW_URL}`));

    await caller.system.updateSettings({ githubAccelerator: { enabled: false } });
    const directCmd = await caller.hosts.getInstallCommand({ hostId: host.id });
    assert.ok(directCmd.installCommand.includes(`'${AGENT_INSTALLER_RAW_URL}'`));
    assert.ok(!directCmd.installCommand.includes("--github-accelerator"));
  } finally {
    await closeDatabase();
    ENV.sqlitePath = prevSqlite;
    ENV.databaseType = prevDbType;
    ENV.databaseConfigPath = prevDbCfg;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("behavioral: tunnel fallback primary/backup priority, ICMP-first per-host latency, selectable speed-test pair & host monthly traffic limit", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-behav-4reqs-"));
  const prevSqlite = ENV.sqlitePath, prevDbType = ENV.databaseType, prevDbCfg = ENV.databaseConfigPath;
  let agentSrv: { server: http.Server; port: number } | null = null;
  try {
    await closeDatabase();
    resetAgentCryptoCaches();
    resetAgentAuthChallengesForTests();
    resetTopologyEpoch();
    ENV.sqlitePath = path.join(tmpDir, "reqs.sqlite");
    ENV.databaseType = "sqlite";
    ENV.databaseConfigPath = path.join(tmpDir, "db-config.json");
    await db.initDatabase();

    let admin = await db.getUserByUsername(db.DEFAULT_ADMIN_USERNAME);
    assert.ok(admin);
    await appRouter.createCaller(mkCtx(admin).ctx).auth.completeInitialPassword({ newPassword: "NewStrongPassword!2026" });
    admin = await db.getUserByUsername(db.DEFAULT_ADMIN_USERNAME);
    assert.ok(admin);
    const adminCaller = appRouter.createCaller(mkCtx(admin).ctx);

    // Create 2 entry hosts and 2 exit hosts.
    const e1 = await adminCaller.hosts.create({ name: "Entry-A", ip: "198.51.100.11" });
    const e2 = await adminCaller.hosts.create({ name: "Entry-B", ip: "198.51.100.12" });
    const x1 = await adminCaller.hosts.create({ name: "Exit-Primary", ip: "198.51.100.21" });
    const x2 = await adminCaller.hosts.create({ name: "Exit-Backup", ip: "198.51.100.22" });

    agentSrv = await listenAgentApp();
    const sendAgent = async (token: string, routePath: string, payload: Record<string, unknown>) => {
      const res = await agentSignedPost(agentSrv!.port, routePath, token, payload);
      assert.equal(res.status, 200, `${routePath} failed: ${JSON.stringify(res.data)}`);
      return res.data;
    };

    // Bring all 4 agents online.
    for (const [idx, h] of [e1, e2, x1, x2].entries()) {
      await sendAgent(h.agentToken, "/api/agent/heartbeat", {
        agentVersion: "0.0.10", agentBootId: `boot-${idx}`, cpuUsage: 10, memoryUsage: 20,
        linkSpeedSupported: true, forceReconcile: true,
      });
    }

    // 1. Primary/backup tunnel creation & swapping primary/backup order.
    const tun = await adminCaller.tunnels.create({
      name: "Fallback-Multi", mode: "tls", loadBalanceStrategy: "fallback",
      entryHostIds: [e1.id, e2.id], exitHostIds: [x1.id, x2.id],
    });
    let hydrated: any = await adminCaller.tunnels.getById({ id: tun.id });
    assert.deepEqual(hydrated.entryHostIds, [e1.id, e2.id]);
    assert.deepEqual(hydrated.exitHostIds, [x1.id, x2.id]);
    assert.equal(hydrated.exitHostId, x1.id);

    // Swap primary & backup exit hosts (x2 becomes primary, x1 becomes backup).
    await adminCaller.tunnels.update({
      id: tun.id, loadBalanceStrategy: "fallback",
      entryHostIds: [e1.id, e2.id], exitHostIds: [x2.id, x1.id],
    });
    hydrated = await adminCaller.tunnels.getById({ id: tun.id });
    assert.deepEqual(hydrated.exitHostIds, [x2.id, x1.id]);
    assert.equal(hydrated.exitHostId, x2.id);

    // 2. ICMP-first (ping_tcp) tunnel probes & per-host/per-pair latency hydration.
    const hbE1 = await sendAgent(e1.agentToken, "/api/agent/heartbeat", { agentVersion: "0.0.10", agentBootId: "boot-0", forceReconcile: true });
    assert.ok(Array.isArray(hbE1.tunnelProbes) && hbE1.tunnelProbes.length === 2, "entry host should receive probes for both exits");
    assert.equal(hbE1.tunnelProbes[0].method, "ping_tcp");
    assert.equal(hbE1.tunnelProbes[1].method, "ping_tcp");
    assert.equal(hbE1.tunnelProbes[0].seriesKey, "primary");
    assert.equal(hbE1.tunnelProbes[1].seriesKey, "exit-2");

    // Report distinct latencies for each (entry, exit) pair.
    await sendAgent(e1.agentToken, "/api/agent/tcping", {
      force: true,
      tunnels: [
        { tunnelId: tun.id, targetIp: "198.51.100.22", targetPort: hbE1.tunnelProbes[0].targetPort, latencyMs: 12, isTimeout: false, probeCount: 3, probeSuccesses: 3, seriesKey: "primary", seriesLabel: "Exit-Backup", topologyKey: hbE1.tunnelProbes[0].topologyKey },
        { tunnelId: tun.id, targetIp: "198.51.100.21", targetPort: hbE1.tunnelProbes[1].targetPort, latencyMs: 34, isTimeout: false, probeCount: 3, probeSuccesses: 3, seriesKey: "exit-2", seriesLabel: "Exit-Primary", topologyKey: hbE1.tunnelProbes[1].topologyKey },
      ],
    });
    await sendAgent(e2.agentToken, "/api/agent/tcping", {
      force: true,
      tunnels: [
        { tunnelId: tun.id, targetIp: "198.51.100.22", targetPort: hbE1.tunnelProbes[0].targetPort, latencyMs: 21, isTimeout: false, probeCount: 3, probeSuccesses: 3, seriesKey: "primary", seriesLabel: "Exit-Backup", topologyKey: hbE1.tunnelProbes[0].topologyKey },
        { tunnelId: tun.id, targetIp: "198.51.100.21", targetPort: hbE1.tunnelProbes[1].targetPort, latencyMs: 45, isTimeout: false, probeCount: 3, probeSuccesses: 3, seriesKey: "exit-2", seriesLabel: "Exit-Primary", topologyKey: hbE1.tunnelProbes[1].topologyKey },
      ],
    });
    hydrated = await adminCaller.tunnels.getById({ id: tun.id });
    assert.equal(hydrated.linkLatencies.length, 4, "2x2 tunnel must hydrate all 4 per-host link latencies");
    const byPair = new Map<string, any>(hydrated.linkLatencies.map((l: any) => [`${l.entryHostId}-${l.exitHostId}`, l]));
    assert.equal(byPair.get(`${e1.id}-${x2.id}`)?.latencyMs, 12);
    assert.equal(byPair.get(`${e1.id}-${x1.id}`)?.latencyMs, 34);
    assert.equal(byPair.get(`${e2.id}-${x2.id}`)?.latencyMs, 21);
    assert.equal(byPair.get(`${e2.id}-${x1.id}`)?.latencyMs, 45);
    assert.equal(byPair.get(`${e1.id}-${x2.id}`)?.isPrimaryExit, true);
    assert.equal(byPair.get(`${e1.id}-${x1.id}`)?.isPrimaryExit, false);

    // 3. Selectable host pair for link speed test & manual latency test.
    const rawTun = await db.getTunnelById(tun.id);
    const planSpecific = await buildLinkSpeedPlan(rawTun, "tunnel", "tcp", "tok-speed-1", { entryHostId: e2.id, exitHostId: x1.id });
    assert.equal(planSpecific.sourceHostId, e2.id);
    assert.deepEqual(planSpecific.route.map((r) => r.hostId), [e2.id, x1.id]);
    for (const r of planSpecific.reservations) r.release();

    await assert.rejects(
      () => buildLinkSpeedPlan(rawTun, "tunnel", "tcp", "tok-speed-2", { entryHostId: x1.id, exitHostId: x2.id }),
      /不属于当前隧道/,
    );

    const pairTest: any = await adminCaller.tunnels.test({ id: tun.id, entryHostId: e2.id, exitHostId: x1.id });
    assert.equal(pairTest.pending, true);
    const parsedMsg = JSON.parse(String(pairTest.message));
    assert.equal(parsedMsg.details.length, 1);
    assert.equal(parsedMsg.details[0].fromHostId, e2.id);
    assert.equal(parsedMsg.details[0].toHostId, x1.id);
    assert.equal(parsedMsg.details[0].method, "ping_tcp");

    // 4. Host monthly traffic limit: disables in tunnels (entry & exit), does NOT affect port forwarding, resets cleanly.
    const tunRule = await adminCaller.rules.create({
      name: "Tunnel-Rule", hostId: e1.id, tunnelId: tun.id, forwardType: "gost",
      protocol: "tcp", sourcePort: 23101, targetIp: "203.0.113.10", targetPort: 443,
    });
    const directPfRule = await adminCaller.rules.create({
      name: "Direct-PF-Rule", hostId: e1.id, forwardType: "gost",
      protocol: "tcp", sourcePort: 23102, targetIp: "203.0.113.20", targetPort: 80,
    });
    const portGroupId = await db.createForwardGroup({
      name: "Port-Group-E1", groupMode: "port", groupType: "host", forwardType: "gost",
      protocol: "tcp", sourcePort: 23103, targetIp: "203.0.113.30", targetPort: 8080, isEnabled: true, userId: admin.id,
    } as any, [{ memberType: "host", hostId: e1.id, priority: 0, isEnabled: true }] as any);
    const portGroupChildId = await db.createForwardRule({
      name: "Port-Group-Child", hostId: e1.id, forwardGroupId: portGroupId, forwardType: "gost",
      protocol: "tcp", sourcePort: 23103, targetIp: "203.0.113.30", targetPort: 8080, isEnabled: true, isForwardGroupTemplate: false, userId: admin.id,
    } as any);

    // Configure monthly traffic limit (1000 bytes) on Entry-A (e1) and Exit-Backup (x2, current primary exit).
    await adminCaller.hosts.update({ id: e1.id, trafficLimit: 1000, trafficMeasureMode: "both", trafficAutoReset: true, trafficResetDay: 1 });
    await adminCaller.hosts.update({ id: x2.id, trafficLimit: 1000, trafficMeasureMode: "outbound", trafficAutoReset: true, trafficResetDay: 1 });

    // Heartbeat on x2 must advertise strictHostTraffic=true and serve the tunnel exit listener before limit is exceeded.
    const hbX2Before = await sendAgent(x2.agentToken, "/api/agent/heartbeat", { agentVersion: "0.0.10", agentBootId: "boot-3", forceReconcile: true });
    assert.equal(hbX2Before.strictHostTraffic, true);
    const gostExitCfgBefore = JSON.parse(Buffer.from(hbX2Before.desiredState.actions.find((a: any) => a.forwardType === "gost-runtime-sync").managedConfigs[1].contentBase64, "base64").toString("utf8"));
    assert.equal(gostExitCfgBefore.services.length, 1, "primary exit must serve tunnel listener before hitting limit");

    // Exceed x2's outbound limit (baseline 100 -> 1300 = 1200 outbound bytes >= 1000).
    await db.recordHostTrafficSample(x2.id, { bytesIn: 0, bytesOut: 100 });
    await db.recordHostTrafficSample(x2.id, { bytesIn: 0, bytesOut: 1300 });
    assert.equal(Boolean((await db.getHostById(x2.id))?.trafficFailoverExcluded), true);

    // x2's tunnel exit listener must now be stopped, while e1 fails over to backup exit x1!
    const hbX2After = await sendAgent(x2.agentToken, "/api/agent/heartbeat", { agentVersion: "0.0.10", agentBootId: "boot-3", forceReconcile: true });
    const gostExitCfgAfter = JSON.parse(Buffer.from(hbX2After.desiredState.actions.find((a: any) => a.forwardType === "gost-runtime-sync").managedConfigs[1].contentBase64, "base64").toString("utf8"));
    assert.equal(gostExitCfgAfter.services.length, 0, "traffic-exhausted exit host must stop tunnel exit listener");

    const hbE1Failover = await sendAgent(e1.agentToken, "/api/agent/heartbeat", { agentVersion: "0.0.10", agentBootId: "boot-0", forceReconcile: true });
    const gostEntryFailover = JSON.parse(Buffer.from(hbE1Failover.desiredState.actions.find((a: any) => a.forwardType === "gost-runtime-sync").managedConfigs[0].contentBase64, "base64").toString("utf8"));
    const tunChainFailover = gostEntryFailover.chains.find((c: any) => c.name === `chain-tunnel-${tunRule.id}`);
    assert.equal(tunChainFailover.hops[0].nodes.length, 1, "entry must route only to remaining non-exhausted exit");
    assert.ok(String(tunChainFailover.hops[0].nodes[0].addr).startsWith("198.51.100.21:"), "entry must fail over to x1");
    assert.equal(hbE1Failover.tunnelProbes.length, 1);
    assert.equal(hbE1Failover.tunnelProbes[0].seriesKey, "exit-2", "remaining backup exit keeps its canonical seriesKey");

    // Now exceed e1's monthly traffic limit as well -> e1 tunnel rule stops, BOTH direct & port-group port-forwarding rules MUST KEEP RUNNING!
    await db.recordHostTrafficSample(e1.id, { bytesIn: 100, bytesOut: 100 });
    await db.recordHostTrafficSample(e1.id, { bytesIn: 700, bytesOut: 700 });
    assert.equal(Boolean((await db.getHostById(e1.id))?.trafficFailoverExcluded), true);

    const hbE1Exhausted = await sendAgent(e1.agentToken, "/api/agent/heartbeat", { agentVersion: "0.0.10", agentBootId: "boot-0", forceReconcile: true });
    const gostEntryExhausted = JSON.parse(Buffer.from(hbE1Exhausted.desiredState.actions.find((a: any) => a.forwardType === "gost-runtime-sync").managedConfigs[0].contentBase64, "base64").toString("utf8"));
    const activeSvcNames = new Set(gostEntryExhausted.services.map((s: any) => s.name));
    assert.equal(activeSvcNames.has(`jf-${tunRule.id}-tcp`), false, "tunnel rule must be disabled when entry host hits monthly traffic limit");
    assert.equal(activeSvcNames.has(`jf-${directPfRule.id}-tcp`), true, "direct port-forwarding rule must remain active when host hits monthly traffic limit");
    assert.equal(activeSvcNames.has(`jf-${portGroupChildId}-tcp`), true, "port-forwarding group rule must remain active when host hits monthly traffic limit");
    assert.equal(hbE1Exhausted.tunnelProbes.length, 0, "traffic-exhausted entry host must stop tunnel probes");

    // Manual reset via hosts.resetTraffic restores e1 immediately!
    await adminCaller.hosts.resetTraffic({ hostId: e1.id });
    assert.equal(Boolean((await db.getHostById(e1.id))?.trafficFailoverExcluded), false);
    const hbE1Restored = await sendAgent(e1.agentToken, "/api/agent/heartbeat", { agentVersion: "0.0.10", agentBootId: "boot-0", forceReconcile: true });
    const gostEntryRestored = JSON.parse(Buffer.from(hbE1Restored.desiredState.actions.find((a: any) => a.forwardType === "gost-runtime-sync").managedConfigs[0].contentBase64, "base64").toString("utf8"));
    assert.ok(gostEntryRestored.services.some((s: any) => s.name === `jf-${tunRule.id}-tcp`), "tunnel rule must resume after monthly traffic reset");

    // Monthly auto-reset cycle restores x2 cleanly!
    const dueHosts = await db.getHostsForTrafficAutoReset(new Date("2026-06-05T00:00:00Z"));
    assert.ok(dueHosts.some((h: any) => Number(h.id) === x2.id), "x2 must be returned as due for monthly auto-reset");
    const resetOk = await db.resetHostTrafficForCycle(x2.id, billingMonthlyBoundary(new Date("2026-06-05T00:00:00Z"), 1), new Date("2026-06-05T00:00:00Z"));
    assert.equal(resetOk, true);
    assert.equal(Boolean((await db.getHostById(x2.id))?.trafficFailoverExcluded), false);
    const resetTwice = await db.resetHostTrafficForCycle(x2.id, billingMonthlyBoundary(new Date("2026-06-05T00:00:00Z"), 1), new Date("2026-06-05T01:00:00Z"));
    assert.equal(resetTwice, false, "cycle reset must be idempotent within the same billing month");

    // Pure buildTunnelLinkLatencies guards against stale positional legacy keys after swap.
    const pureLinks = buildTunnelLinkLatencies({
      tunnel: { exitHostId: x2.id, updatedAt: new Date("2026-06-05T12:00:00Z") },
      entryHosts: [{ id: e1.id, name: "Entry-A", isOnline: true }],
      exitHosts: [{ id: x2.id, name: "Exit-Backup", isOnline: true }, { id: x1.id, name: "Exit-Primary", isOnline: true }],
      latestLatencySeries: [
        { seriesKey: "primary", latencyMs: 999, isTimeout: false, recordedAt: new Date("2026-06-05T11:00:00Z") },
        { seriesKey: `hop-${e1.id}-${x2.id}`, latencyMs: 18, isTimeout: false, recordedAt: new Date("2026-06-05T11:30:00Z") },
      ],
    });
    assert.equal(pureLinks.find((l) => l.exitHostId === x2.id)?.latencyMs, 18);
    assert.equal(pureLinks.find((l) => l.exitHostId === x1.id)?.latencyMs, null);
  } finally {
    if (agentSrv) await new Promise<void>((r) => agentSrv!.server.close(() => r()));
    await closeDatabase();
    ENV.sqlitePath = prevSqlite;
    ENV.databaseType = prevDbType;
    ENV.databaseConfigPath = prevDbCfg;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("behavioral: generateInstallScript preserves all panel defaults and passes sh -eu --help smoke test", () => {
  const cleanEnv = { PATH: process.env.PATH || "/usr/local/bin:/usr/bin:/bin" };
  const cases = [
    {
      name: "dev build without releaseVersion",
      script: generateInstallScript("https://panel.example.com:54322", { defaultToken: "tok-dev-123", releaseVersion: "" }),
      expectAccelEnabled: "false",
    },
    {
      name: "semver release with special token characters",
      script: generateInstallScript("https://panel.example.com:54322", { defaultToken: "tok'$(id)", releaseVersion: "0.0.8" }),
      expectAccelEnabled: "false",
    },
    {
      name: "semver release with GitHub accelerator enabled",
      script: generateInstallScript("https://panel.example.com:54322", {
        defaultToken: "tok-accel",
        releaseVersion: "0.0.8",
        githubAccelerator: { enabled: true, url: "https://mirror.example.com/" },
      }),
      expectAccelEnabled: "true",
    },
  ];

  for (const tc of cases) {
    assert.ok(tc.script.includes("FALLBACK_RELEASE_VERSION="), `${tc.name}: must preserve FALLBACK_RELEASE_VERSION`);
    assert.ok(
      tc.script.includes(`GITHUB_ACCELERATOR_DEFAULT_ENABLED="\${GITHUB_ACCELERATOR_DEFAULT_ENABLED:-${tc.expectAccelEnabled}}"`),
      `${tc.name}: must preserve GITHUB_ACCELERATOR_DEFAULT_ENABLED`,
    );
    assert.ok(tc.script.includes("GITHUB_ACCELERATOR_DEFAULT_URL="), `${tc.name}: must preserve GITHUB_ACCELERATOR_DEFAULT_URL`);
    const out = execFileSync("sh", ["-eu", "-s", "--", "--help"], {
      input: tc.script,
      encoding: "utf8",
      env: cleanEnv,
    });
    assert.ok(out.includes("--panel") && out.includes("--github-accelerator"), `${tc.name}: expected installer help output`);
  }
});

test("behavioral: canary rollout waits for verified target version, halts & clears failures, deduplicates timers, and heartbeat enforces upgrade TTL", async () => {
  // Part A: deterministic fake-timer tests of AgentUpgradeRolloutManager
  type FakeTimer = { id: number; at: number; cb: () => void; cleared: boolean };
  const createFakeClock = () => {
    let nowMs = 1_750_000_000_000;
    let nextTimerId = 1;
    const timers: FakeTimer[] = [];
    const setTimer = ((cb: () => void, ms: number) => {
      const entry: FakeTimer = { id: nextTimerId++, at: nowMs + Math.max(0, ms), cb, cleared: false };
      timers.push(entry);
      return entry as unknown as ReturnType<typeof setTimeout>;
    }) as typeof setTimeout;
    const clearTimer = ((handle: ReturnType<typeof setTimeout>) => {
      const entry = handle as unknown as FakeTimer;
      if (entry) entry.cleared = true;
    }) as typeof clearTimeout;
    const flushMicrotasks = async () => {
      await new Promise<void>((r) => setImmediate(r));
    };
    const advanceBy = async (deltaMs: number) => {
      const target = nowMs + deltaMs;
      while (true) {
        const next = timers
          .filter((t) => !t.cleared && t.at <= target)
          .sort((a, b) => a.at - b.at || a.id - b.id)[0];
        if (!next) break;
        next.cleared = true;
        nowMs = next.at;
        next.cb();
        await flushMicrotasks();
      }
      nowMs = target;
    };
    return { now: () => nowMs, setTimer, clearTimer, advanceBy, activeTimers: () => timers.filter((t) => !t.cleared).length };
  };

  const makeMockEnv = (hostCount: number) => {
    const clock = createFakeClock();
    const hosts = new Map<number, { id: number; name: string; isOnline: boolean; agentVersion: string; agentUpgradeRequested: boolean; agentUpgradeTargetVersion: string | null }>();
    for (let i = 1; i <= hostCount; i++) {
      hosts.set(i, { id: i, name: `node-${i}`, isOnline: true, agentVersion: "0.0.7", agentUpgradeRequested: false, agentUpgradeTargetVersion: null });
    }
    const pushed: number[] = [];
    const cleared: number[] = [];
    const logs: Array<{ level: string; msg: string }> = [];
    const manager = new AgentUpgradeRolloutManager();
    const deps = {
      getHostById: async (id: number) => {
        const h = hosts.get(id);
        return h ? { ...h } : null;
      },
      requestHostAgentUpgrade: async (id: number, tv: string) => {
        const h = hosts.get(id);
        if (h) { h.agentUpgradeRequested = true; h.agentUpgradeTargetVersion = tv; }
      },
      clearHostAgentUpgradeRequest: async (id: number) => {
        cleared.push(id);
        const h = hosts.get(id);
        if (h) { h.agentUpgradeRequested = false; h.agentUpgradeTargetVersion = null; }
      },
      pushAgentUpgrade: (id: number) => { pushed.push(id); return true; },
      readGithubAccelerator: async () => ({ enabled: false, url: "" }),
      log: (level: "info" | "warn", msg: string) => { logs.push({ level, msg }); },
      now: clock.now,
      setTimer: clock.setTimer,
      clearTimer: clock.clearTimer,
      pollIntervalMs: 5_000,
      canaryTimeoutMs: 60_000,
      waveIntervalMs: 15_000,
    };
    return { clock, hosts, pushed, cleared, logs, manager, deps };
  };

  // A1: Canary stays on old version past 15s/30s -> post-canary waves MUST wait, then proceed once canary upgrades!
  {
    const env = makeMockEnv(7);
    const planned = planAgentUpgradeWaves(Array.from(env.hosts.values()), env.clock.now(), 5, 15_000);
    const res = await env.manager.startRollout({ planned, targetVersion: "0.0.8", releaseVersion: "0.0.8", deps: env.deps });
    assert.equal(res.requested, 7);
    assert.equal(res.pushed, 1);
    assert.equal(res.scheduled, 6);
    assert.deepEqual(env.pushed, [1]);

    // Advance 35s while canary is still online on 0.0.7: waves MUST NOT fire!
    await env.clock.advanceBy(35_000);
    assert.deepEqual(env.pushed, [1], "Waves must never dispatch while canary is still on old version");
    assert.equal(env.manager.activeCount(), 1);

    // Canary completes upgrade to 0.0.8 and stays online -> next poll dispatches Wave 1 (hosts 2..6)
    env.hosts.get(1)!.agentVersion = "0.0.8";
    env.hosts.get(1)!.agentUpgradeRequested = false;
    await env.clock.advanceBy(5_000);
    assert.deepEqual(env.pushed, [1, 2, 3, 4, 5, 6]);

    // Advance wave interval (15s) -> Wave 2 (host 7) dispatches and rollout completes
    await env.clock.advanceBy(15_000);
    assert.deepEqual(env.pushed, [1, 2, 3, 4, 5, 6, 7]);
    assert.equal(env.manager.activeCount(), 0);
    assert.equal(env.clock.activeTimers(), 0);
  }

  // A2: Canary drops offline before upgrading -> rollout halts, waves NEVER dispatch, failed canary flag is cleared!
  {
    const env = makeMockEnv(4);
    const planned = planAgentUpgradeWaves(Array.from(env.hosts.values()), env.clock.now(), 5, 15_000);
    await env.manager.startRollout({ planned, targetVersion: "0.0.8", releaseVersion: "0.0.8", deps: env.deps });
    assert.equal(env.hosts.get(1)!.agentUpgradeRequested, true);

    env.hosts.get(1)!.isOnline = false;
    await env.clock.advanceBy(5_000);
    assert.deepEqual(env.pushed, [1], "No wave host may be pushed when canary drops offline");
    assert.equal(env.hosts.get(1)!.agentUpgradeRequested, false, "Failed canary agentUpgradeRequested must be cleared on halt");
    assert.ok(env.cleared.includes(1));
    assert.equal(env.manager.activeCount(), 0);
    assert.equal(env.clock.activeTimers(), 0);
  }

  // A3: Canary stays stuck on old version past canaryTimeoutMs -> rollout halts & clears canary flag!
  {
    const env = makeMockEnv(3);
    const planned = planAgentUpgradeWaves(Array.from(env.hosts.values()), env.clock.now(), 5, 15_000);
    await env.manager.startRollout({ planned, targetVersion: "0.0.8", releaseVersion: "0.0.8", deps: env.deps });
    await env.clock.advanceBy(65_000);
    assert.deepEqual(env.pushed, [1]);
    assert.equal(env.hosts.get(1)!.agentUpgradeRequested, false, "Timed-out canary upgrade flag must be cleared");
    assert.equal(env.manager.activeCount(), 0);
    assert.equal(env.clock.activeTimers(), 0);
  }

  // A4: Canary crashes AFTER Wave 1 dispatches -> Wave 2 halts immediately!
  {
    const env = makeMockEnv(7);
    const planned = planAgentUpgradeWaves(Array.from(env.hosts.values()), env.clock.now(), 5, 15_000);
    await env.manager.startRollout({ planned, targetVersion: "0.0.8", releaseVersion: "0.0.8", deps: env.deps });
    env.hosts.get(1)!.agentVersion = "0.0.8";
    env.hosts.get(1)!.agentUpgradeRequested = false;
    await env.clock.advanceBy(5_000);
    assert.deepEqual(env.pushed, [1, 2, 3, 4, 5, 6]);

    // Canary drops offline before Wave 2 interval elapses
    env.hosts.get(1)!.isOnline = false;
    await env.clock.advanceBy(20_000);
    assert.deepEqual(env.pushed, [1, 2, 3, 4, 5, 6], "Wave 2 must halt if canary drops offline after Wave 1");
    assert.equal(env.manager.activeCount(), 0);
    assert.equal(env.clock.activeTimers(), 0);
  }

  // A5: Duplicate batch re-click cancels old rollout timers so wave hosts are never pushed twice
  {
    const env = makeMockEnv(4);
    const planned1 = planAgentUpgradeWaves(Array.from(env.hosts.values()), env.clock.now(), 5, 15_000);
    await env.manager.startRollout({ planned: planned1, targetVersion: "0.0.8", releaseVersion: "0.0.8", deps: env.deps });
    const planned2 = planAgentUpgradeWaves(Array.from(env.hosts.values()), env.clock.now(), 5, 15_000);
    await env.manager.startRollout({ planned: planned2, targetVersion: "0.0.8", releaseVersion: "0.0.8", deps: env.deps });
    assert.equal(env.manager.activeCount(), 1, "Re-click must supersede old rollout instead of stacking timers");
    assert.equal(env.clock.activeTimers(), 1);

    env.hosts.get(1)!.agentVersion = "0.0.8";
    env.hosts.get(1)!.agentUpgradeRequested = false;
    await env.clock.advanceBy(10_000);
    assert.deepEqual(env.pushed.filter((id) => id > 1), [2, 3, 4], "Each wave host must be pushed exactly once");
  }

  // Part B: Real DB + encrypted heartbeat enforces upgrade TTL expiry and restores O(1) fast path without UI visits
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-behav-upgrade-ttl-"));
  const prevSqlite = ENV.sqlitePath, prevDbType = ENV.databaseType, prevDbCfg = ENV.databaseConfigPath;
  const prevAllowInstall = process.env.JUSTFORWARD_ALLOW_PANEL_AGENT_INSTALL;
  let agentSrv: { server: http.Server; port: number } | null = null;
  try {
    await closeDatabase();
    resetTopologyEpoch();
    resetAgentCryptoCaches();
    resetAgentAuthChallengesForTests();
    resetHeartbeatFastPathStats();
    ENV.sqlitePath = path.join(tmpDir, "upgrade-ttl.sqlite");
    ENV.databaseType = "sqlite";
    ENV.databaseConfigPath = path.join(tmpDir, "db-config.json");
    process.env.JUSTFORWARD_ALLOW_PANEL_AGENT_INSTALL = "true";
    await db.initDatabase();

    let admin = await db.getUserByUsername(db.DEFAULT_ADMIN_USERNAME);
    assert.ok(admin);
    await appRouter.createCaller(mkCtx(admin).ctx).auth.completeInitialPassword({ newPassword: "NewStrongPassword!2026" });
    admin = await db.getUserByUsername(db.DEFAULT_ADMIN_USERNAME);
    const adminCaller = appRouter.createCaller(mkCtx(admin!).ctx);

    const h1 = await adminCaller.hosts.create({ name: "TTL-Host-1", ip: "198.51.100.41" });
    const h2 = await adminCaller.hosts.create({ name: "TTL-Host-2", ip: "198.51.100.42" });

    agentSrv = await listenAgentApp();

    // Smoke-test /api/agent/install.sh HTTP route with sh -eu -s -- --help
    const scriptRes = await rawReq(agentSrv.port, `/api/agent/install.sh?token=${encodeURIComponent(h1.agentToken)}`);
    assert.equal(scriptRes.status, 200);
    const scriptHelp = execFileSync("sh", ["-eu", "-s", "--", "--help"], {
      input: scriptRes.body,
      encoding: "utf8",
      env: { PATH: process.env.PATH || "/usr/local/bin:/usr/bin:/bin" },
    });
    assert.ok(scriptHelp.includes("--panel"));

    const installId = "b".repeat(64);
    const reg = await agentSignedPost(agentSrv.port, "/api/agent/register", h1.agentToken, {
      token: h1.agentToken, installationId: installId, osInfo: "Linux 6.6", cpuInfo: "x86_64", memoryTotal: 2048, agentVersion: "0.0.7",
    });
    assert.equal(reg.status, 200);

    // Seed an expired upgrade request (> TTL ago) on h1 and verify heartbeat expires & clears it inline
    const expiredAt = new Date(Date.now() - AGENT_UPGRADE_REQUEST_TTL_MS - 10_000);
    await db.requestHostAgentUpgrade(h1.id, "0.0.8", "0.0.8", expiredAt);
    const hbExpired = await agentSignedPost(agentSrv.port, "/api/agent/heartbeat", h1.agentToken, {
      agentVersion: "0.0.7", agentBootId: "boot-ttl-1", defaultNetworkInterface: "eth0", installationId: installId,
    });
    assert.equal(hbExpired.status, 200);
    assert.equal(hbExpired.data.agentUpgrade, null, "Expired upgrade request must not be dispatched on heartbeat");
    assert.equal(Boolean((await db.getHostById(h1.id))?.agentUpgradeRequested), false, "Expired upgrade flag must be cleared in DB");

    // Subsequent steady heartbeat recovers O(1) fast path immediately
    resetHeartbeatFastPathStats();
    const hbSteady = await agentSignedPost(agentSrv.port, "/api/agent/heartbeat", h1.agentToken, {
      agentVersion: "0.0.7", agentBootId: "boot-ttl-1", defaultNetworkInterface: "eth0", installationId: installId,
      agentLastReceivedRevision: hbExpired.data.desiredState.configRevision,
      agentLastAppliedRevision: hbExpired.data.desiredState.configRevision,
      agentLastReceivedHash: hbExpired.data.desiredState.configHash,
      agentLastAppliedHash: hbExpired.data.desiredState.configHash,
      stateSignatures: hbExpired.data.stateSignatures,
    });
    assert.equal(hbSteady.status, 200);
    assert.ok(getHeartbeatFastPathStats().hits >= 1, "Host must return to O(1) steady-state fast path after stale upgrade expires");

    // Background scheduler sweep (clearStaleHostAgentUpgradeRequests) clears expired offline requests while preserving fresh ones
    await db.requestHostAgentUpgrade(h2.id, "0.0.8", "0.0.8", expiredAt);
    await db.requestHostAgentUpgrade(h1.id, "0.0.8", "0.0.8", new Date());
    const clearedCount = await db.clearStaleHostAgentUpgradeRequests(AGENT_UPGRADE_REQUEST_TTL_MS);
    assert.equal(clearedCount, 1);
    assert.equal(Boolean((await db.getHostById(h2.id))?.agentUpgradeRequested), false);
    assert.equal(Boolean((await db.getHostById(h1.id))?.agentUpgradeRequested), true);
  } finally {
    if (prevAllowInstall === undefined) delete process.env.JUSTFORWARD_ALLOW_PANEL_AGENT_INSTALL;
    else process.env.JUSTFORWARD_ALLOW_PANEL_AGENT_INSTALL = prevAllowInstall;
    if (agentSrv) await new Promise<void>((r) => agentSrv!.server.close(() => r()));
    await closeDatabase();
    ENV.sqlitePath = prevSqlite;
    ENV.databaseType = prevDbType;
    ENV.databaseConfigPath = prevDbCfg;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

function buildOverlayTarGz(entries: Array<{ name: string; content: string }>): Buffer {
  const blocks: Buffer[] = [];
  for (const e of entries) {
    const hdr = Buffer.alloc(512, 0);
    const data = Buffer.from(e.content, "utf8");
    hdr.write(e.name, 0, Math.min(100, Buffer.byteLength(e.name)), "utf8");
    hdr.write("0000644\0", 100, 8, "ascii");
    hdr.write("0000000\0", 108, 8, "ascii");
    hdr.write("0000000\0", 116, 8, "ascii");
    hdr.write(`${data.length.toString(8).padStart(11, "0")}\0`, 124, 12, "ascii");
    hdr.write("00000000000\0", 136, 12, "ascii");
    hdr.fill(0x20, 148, 156);
    hdr.write("0", 156, 1, "ascii");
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

test("behavioral: panel overlay upgrade accelerates GitHub Release bundle, ghcr.io 307 blob redirects, strips Authorization, and resets stall timer on slow streams", async () => {
  const makeRequiredEntries = (ver: string, includeMeta = false) => [
    { name: "app/dist/index.js", content: `console.log("panel-${ver}");` },
    { name: "app/dist/reset-admin-password.js", content: "console.log('reset');" },
    { name: "app/dist/migrate-legacy.js", content: "console.log('migrate');" },
    { name: "app/client/dist/index.html", content: `<html>v${ver}</html>` },
    { name: "app/package.json", content: `{"name":"justforward","version":"${ver}"}` },
    ...(includeMeta ? [{ name: "app/.justforward-overlay.json", content: JSON.stringify({ version: ver, agentVersion: ver }) }] : []),
  ];
  const shaHex = (b: Buffer) => crypto.createHash("sha256").update(b).digest("hex");

  // Case 1: GitHub Release panel overlay bundle via accelerator succeeds with zero ghcr.io requests.
  {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "jf-panel-rel-accel-"));
    try {
      const bundle = buildOverlayTarGz(makeRequiredEntries("0.0.4", true));
      const bundleHex = shaHex(bundle);
      const sumsText = `${bundleHex}  justforward-panel-overlay.tar.gz\n`;
      let ghcrReqs = 0, accelBundleReqs = 0, directBundleReqs = 0;
      const state = await installDockerPanelOverlayFromRegistry({
        targetVersion: "0.0.4",
        imageRef: "ghcr.io/retvyn/justforward:v0.0.4",
        runtimeRoot: tmpRoot,
        repoUrl: "https://github.com/retvyn/JustForward",
        accelerator: { enabled: true, url: "https://mirror.example.com" },
        connectTimeoutMs: 500,
        stallTimeoutMs: 500,
        fetchImpl: (async (input: string | URL | Request) => {
          const u = String(input);
          if (u.includes("ghcr.io")) { ghcrReqs += 1; return new Response("blocked", { status: 502 }); }
          if (u === "https://github.com/retvyn/JustForward/releases/download/v0.0.4/SHA256SUMS") {
            return new Response("blocked", { status: 502 });
          }
          if (u === "https://mirror.example.com/https://github.com/retvyn/JustForward/releases/download/v0.0.4/SHA256SUMS") {
            return new Response(sumsText, { status: 200 });
          }
          if (u === "https://mirror.example.com/https://github.com/retvyn/JustForward/releases/download/v0.0.4/justforward-panel-overlay.tar.gz") {
            accelBundleReqs += 1;
            return new Response(new Uint8Array(bundle), { status: 200 });
          }
          if (u === "https://github.com/retvyn/JustForward/releases/download/v0.0.4/justforward-panel-overlay.tar.gz") {
            directBundleReqs += 1;
            return new Response(new Uint8Array(bundle), { status: 200 });
          }
          return new Response("not found", { status: 404 });
        }) as typeof fetch,
      });
      assert.equal(state.version, "0.0.4");
      assert.equal(ghcrReqs, 0, "Release bundle fast-path must avoid ghcr.io completely");
      assert.equal(accelBundleReqs, 1);
      assert.equal(directBundleReqs, 0);
      assert.equal(fs.readFileSync(path.join(state.releaseDir, "dist/index.js"), "utf8"), 'console.log("panel-0.0.4");');
      assert.equal(fs.existsSync(path.join(state.releaseDir, ".justforward-overlay.json")), false);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  }

  // Case 2: Corrupt mirror Release bundle falls back to direct GitHub Release bundle automatically.
  {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "jf-panel-rel-fb-"));
    try {
      const bundle = buildOverlayTarGz(makeRequiredEntries("0.0.5", true));
      const sumsText = `${shaHex(bundle)}  justforward-panel-overlay.tar.gz\n`;
      let accelReqs = 0, directReqs = 0;
      const state = await installDockerPanelOverlayFromRegistry({
        targetVersion: "0.0.5",
        imageRef: "ghcr.io/retvyn/justforward:v0.0.5",
        runtimeRoot: tmpRoot,
        repoUrl: "https://github.com/retvyn/JustForward",
        accelerator: { enabled: true, url: "https://mirror.example.com" },
        connectTimeoutMs: 500,
        stallTimeoutMs: 500,
        fetchImpl: (async (input: string | URL | Request) => {
          const u = String(input);
          if (u.endsWith("/SHA256SUMS")) return new Response(sumsText, { status: 200 });
          if (u.startsWith("https://mirror.example.com/")) {
            accelReqs += 1;
            return new Response("<html>mirror tampered</html>", { status: 200 });
          }
          if (u.endsWith("/justforward-panel-overlay.tar.gz")) {
            directReqs += 1;
            return new Response(new Uint8Array(bundle), { status: 200 });
          }
          return new Response("not found", { status: 404 });
        }) as typeof fetch,
      });
      assert.equal(state.version, "0.0.5");
      assert.equal(accelReqs, 1);
      assert.equal(directReqs, 1);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  }

  // Case 3: OCI Registry (ghcr.io) 307 -> pkg-containers.githubusercontent.com strips Authorization,
  // falls back from rejected mirror to direct, and succeeds on slow chunked stream > stallTimeoutMs (while genuine stall aborts).
  {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "jf-panel-oci-307-"));
    try {
      const layer = buildOverlayTarGz(makeRequiredEntries("0.0.3", false));
      const layerDigest = `sha256:${shaHex(layer)}`;
      const cfgBuf = Buffer.from(JSON.stringify({
        config: { Labels: { "org.opencontainers.image.version": "0.0.3" }, Env: ["JUSTFORWARD_AGENT_VERSION=0.0.3"] },
        history: [{ created_by: "COPY --from=builder /app/dist ./dist" }],
      }), "utf8");
      const cfgDigest = `sha256:${shaHex(cfgBuf)}`;
      const manifestBuf = Buffer.from(JSON.stringify({
        config: { digest: cfgDigest },
        layers: [{ digest: layerDigest, size: layer.length }],
      }), "utf8");
      const blobSignedUrl = `https://pkg-containers.githubusercontent.com/ghcr1/blobs/${layerDigest}?se=2099&sig=abc`;

      let sawAuthOnRedirect = false;
      let mirrorBlobReqs = 0;
      let directBlobReqs = 0;

      const makeSlowChunkedResponse = (buf: Buffer, chunkCount: number, gapMs: number, hangAtChunk = -1) =>
        new Response(new ReadableStream<Uint8Array>({
          async start(controller) {
            const step = Math.max(1, Math.ceil(buf.length / chunkCount));
            for (let idx = 0, off = 0; off < buf.length; idx += 1, off += step) {
              if (idx === hangAtChunk) {
                await new Promise((r) => setTimeout(r, gapMs * 8));
              } else if (idx > 0) {
                await new Promise((r) => setTimeout(r, gapMs));
              }
              try {
                controller.enqueue(new Uint8Array(buf.subarray(off, Math.min(buf.length, off + step))));
              } catch {
                return;
              }
            }
            try { controller.close(); } catch {}
          },
        }), { status: 200 });

      const buildFetch = (hangAtChunk: number) => (async (input: string | URL | Request, init?: RequestInit) => {
        const u = String(input);
        const hdrs = new Headers(init?.headers);
        if (u.endsWith("/SHA256SUMS")) return new Response("legacy-no-overlay\n", { status: 200 });
        if (u === "https://ghcr.io/v2/retvyn/justforward/manifests/v0.0.3") {
          if (!hdrs.get("authorization")) {
            return new Response("", { status: 401, headers: { "www-authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:retvyn/justforward:pull"' } });
          }
          return new Response(new Uint8Array(manifestBuf), { status: 200 });
        }
        if (u.startsWith("https://ghcr.io/token")) {
          return new Response(JSON.stringify({ token: "secret-ghcr-token" }), { status: 200 });
        }
        if (u === `https://ghcr.io/v2/retvyn/justforward/blobs/${encodeURIComponent(cfgDigest)}`) {
          return new Response(new Uint8Array(cfgBuf), { status: 200 });
        }
        if (u === `https://ghcr.io/v2/retvyn/justforward/blobs/${encodeURIComponent(layerDigest)}`) {
          return new Response("", { status: 307, headers: { location: blobSignedUrl } });
        }
        if (u === `https://mirror.example.com/${blobSignedUrl}`) {
          if (hdrs.get("authorization")) sawAuthOnRedirect = true;
          mirrorBlobReqs += 1;
          return new Response("invalid input", { status: 403 });
        }
        if (u === blobSignedUrl) {
          if (hdrs.get("authorization")) sawAuthOnRedirect = true;
          directBlobReqs += 1;
          // 6 chunks x 40ms = 200ms total > 110ms stallTimeoutMs -> must succeed when not hanging!
          return makeSlowChunkedResponse(layer, 6, 40, hangAtChunk);
        }
        return new Response("not found", { status: 404 });
      }) as typeof fetch;

      const state = await installDockerPanelOverlayFromRegistry({
        targetVersion: "0.0.3",
        imageRef: "ghcr.io/retvyn/justforward:v0.0.3",
        runtimeRoot: tmpRoot,
        repoUrl: "https://github.com/retvyn/JustForward",
        accelerator: { enabled: true, url: "https://mirror.example.com" },
        connectTimeoutMs: 500,
        stallTimeoutMs: 110,
        maxTotalMs: 5_000,
        fetchImpl: buildFetch(-1),
      });
      assert.equal(state.version, "0.0.3");
      assert.equal(sawAuthOnRedirect, false, "Authorization header must never leak on cross-origin blob redirect");
      assert.equal(mirrorBlobReqs, 1, "Must try accelerated pkg-containers redirect first");
      assert.equal(directBlobReqs, 1, "Must fall back to direct pkg-containers after mirror 403 and complete slow chunked stream");

      // Genuine mid-stream silence > stallTimeoutMs must abort cleanly with stall timeout error.
      await assert.rejects(
        () =>
          installDockerPanelOverlayFromRegistry({
            targetVersion: "0.0.3",
            imageRef: "ghcr.io/retvyn/justforward:v0.0.3",
            runtimeRoot: tmpRoot,
            repoUrl: "https://github.com/retvyn/JustForward",
            accelerator: { enabled: false, url: "" },
            connectTimeoutMs: 500,
            stallTimeoutMs: 80,
            maxTotalMs: 5_000,
            fetchImpl: buildFetch(2),
          }),
        /停滞超时|timeout/i,
      );
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  }
});
