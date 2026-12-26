import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import crypto from "node:crypto";
import { execFile, execFileSync } from "node:child_process";
import { promisify } from "node:util";
import * as db from "../db";
import { closeDatabase, connectDatabase, executeRaw, nowDate, queryRaw } from "../dbRuntime";
import { ensureDatabaseSchema } from "../dbSchema";
import { appRouter } from "../routers";
import { createBackendExpressApp } from "../backendListener";
import { encryptPayload, resetAgentCryptoCaches } from "../agentCrypto";
import { resetAgentAuthChallengesForTests } from "../agentAuthChallenge";
import { getHeartbeatFastPathStats, getSteadyHostAuthCachePersistedAt, resetHeartbeatFastPathStats } from "../agentHeartbeatRoute";
import { getAgentEventHeartbeatTimerCount, getAgentEventQueueStats, markHostMetricsWatching, registerAgentEventClient } from "../agentEvents";
import { createBackgroundSummaryCache, dashboardSummaries, operationsSummaries } from "../backgroundSummaryCache";
import { isDashboardSummaryRefreshTimerArmed, startDashboardSummaryRefresh } from "../dashboardSummaryRefresh";
import { resolveChainedPeriodicDownstreamLatency, resolveRuleChainedPlan } from "../ruleChainedTopology";
import { claimAgentInstallation, generateInstallScript } from "../agentRoutes";
import { GOST_MUX_KEEPALIVE_METADATA, isIpHashStrategy, needsInternalRealmExitProxy, planGuardAndBackendProxyProtocol } from "../forwardProtocols";
import { installDockerPanelOverlayFromRegistry } from "../dockerSelfUpgrade";
import { AGENT_UPGRADE_REQUEST_TTL_MS, AgentUpgradeRolloutManager, planAgentUpgradeWaves } from "../agentUpgradeRollout";
import { effectiveGithubAcceleratorFromRecord, githubAcceleratorSettingsFromRecord } from "../_core/systemRouter";
import { buildLinkSpeedPlan, enqueueLookingGlassAgentTask, takeLookingGlassAgentTasks } from "../agentDiagTasks";
import { buildTunnelLinkLatencies } from "../linkLatencyState";
import { billingMonthlyBoundary } from "../../shared/billingTime";
import { AGENT_INSTALLER_RAW_URL } from "../../shared/githubAccelerator";
import { createPanelBackupEnvelope, decryptMigrationSnapshotBackup, exportMigrationSnapshot, importMigrationSnapshot } from "../migration";
import { runLegacyMigrationCli } from "../legacyMigrationCli";
import { resetAdminPassword, runResetAdminPasswordCli } from "../resetAdminPasswordCli";
import { createLoginAuthSession } from "../session";
import { getAuthSessionIdentity } from "../repositories/sessionRepository";
import { resetTopologyEpoch } from "../agentHeartbeatGate";
import { clearAuthRateLimitStateForTests } from "../authCaptcha";
import { RuleTaskQueue } from "../routers/rules";
import { ENV } from "../env";
import { agentSignedPost, buildTarGz, closeServer, httpRequest, listenTemp, mkCtx, openClonedTestDb, parseGostCfg, registerAgent, seedHost, seedTunnel, seedUser, steadyHbFrom, withAdminEnv, withTempDir } from "./testFixture";

const execFileAsync = promisify(execFile);

test("behavioral: end-to-end setup, auth/sessions, hosts, encrypted agent lifecycle, tunnels, forward groups & billing", async () => {
  const fx = await openClonedTestDb("jf-behav-e2e-", { seedAdmin: false });
  const prevSqlite = ENV.sqlitePath, prevDbType = ENV.databaseType, prevDbCfg = ENV.databaseConfigPath;
  ENV.sqlitePath = fx.dbPath; ENV.databaseType = "sqlite"; ENV.databaseConfigPath = path.join(fx.dir, "database.json");
  let agentSrv: { server: http.Server; port: number } | null = null;
  try {
    await closeDatabase(); resetTopologyEpoch(); resetAgentCryptoCaches(); resetAgentAuthChallengesForTests(); clearAuthRateLimitStateForTests(); resetHeartbeatFastPathStats();
    const init = await db.initDatabase(); assert.equal(init.ready, true); assert.equal(init.hasAdmin, true);
    await db.setSetting("authCaptchaEnabled", "false");
    const loggedIn = await appRouter.createCaller(mkCtx(null).ctx).auth.login({ username: db.DEFAULT_ADMIN_USERNAME, password: db.DEFAULT_ADMIN_PASSWORD });
    assert.equal(loggedIn.username, db.DEFAULT_ADMIN_USERNAME); assert.equal(loggedIn.mustChangePassword, true);
    let admin = await db.getUserByUsername(db.DEFAULT_ADMIN_USERNAME); assert.ok(admin);
    const initialCaller = appRouter.createCaller(mkCtx(admin).ctx);
    await assert.rejects(() => initialCaller.users.list(), (e: any) => e?.message === "PASSWORD_CHANGE_REQUIRED");
    await initialCaller.auth.completeInitialPassword({ newPassword: "NewStrongPassword!2026" });
    admin = await db.getUserByUsername(db.DEFAULT_ADMIN_USERNAME); assert.equal(Boolean((admin as any).mustChangePassword), false);
    const adminCaller = appRouter.createCaller(mkCtx(admin).ctx);
    const createdUser = await adminCaller.users.create({ username: "alice", password: "AlicePassword123", name: "Alice", canAddRules: true });
    await adminCaller.users.updateTrafficSettings({ userId: createdUser.id, trafficLimit: 100_000, maxRules: 10, maxPorts: 10, canAddRules: true });
    const h1 = await adminCaller.hosts.create({ name: "HK-Entry", ip: "198.51.100.11", hostType: "master", portRangeStart: 10000, portRangeEnd: 30000 });
    const h2 = await adminCaller.hosts.create({ name: "JP-Exit", ip: "198.51.100.22", hostType: "slave", portRangeStart: 10000, portRangeEnd: 30000 });
    const host1 = await db.getHostById(h1.id) as any;
    await adminCaller.users.setHostPermissions({ userId: createdUser.id, hostIds: [h1.id] });
    const gostTun = await adminCaller.tunnels.create({ name: "GOST-TLS", entryHostId: h1.id, exitHostId: h2.id, mode: "tls", trafficMultiplier: 150 });
    const realmTun = await adminCaller.tunnels.create({ name: "Realm-TLS", entryHostId: h1.id, exitHostId: h2.id, mode: "realm_tls", trafficMultiplier: 100 });
    const mwssTun = await adminCaller.tunnels.create({ name: "GOST-MWSS", entryHostId: h1.id, exitHostId: h2.id, mode: "mwss", trafficMultiplier: 100 });
    assert.ok(gostTun.id > 0 && realmTun.id > 0 && mwssTun.id > 0);
    await adminCaller.users.setTunnelPermissions({ userId: createdUser.id, tunnelIds: [gostTun.id] });
    const portGroup = await adminCaller.forwardGroups.create({ name: "Edge-Port-Group", groupMode: "port", groupType: "host", forwardType: "gost", protocol: "both", members: [{ memberType: "host", hostId: h1.id, priority: 0, isEnabled: true }] });
    const fgM = [{ memberType: "host", hostId: h1.id, priority: 0, isEnabled: true }, { memberType: "host", hostId: h2.id, priority: 1, isEnabled: true }] as any;
    const failoverGroupId = await db.createForwardGroup({ name: "Failover-Group", groupMode: "failover", groupType: "host", forwardType: "gost", protocol: "both", sourcePort: 0, targetIp: "203.0.113.5", targetPort: 443, isEnabled: true, userId: admin!.id } as any, fgM);
    const chainGroupId = await db.createForwardGroup({ name: "Chain-Group", groupMode: "chain", groupType: "host", forwardType: "gost", protocol: "both", sourcePort: 0, targetIp: "203.0.113.6", targetPort: 443, isEnabled: true, userId: admin!.id } as any, fgM);
    assert.ok(portGroup.id > 0 && failoverGroupId > 0 && chainGroupId > 0);
    const aliceCaller = appRouter.createCaller(mkCtx(await db.getUserById(createdUser.id)).ctx);
    const directRule = await aliceCaller.rules.create({ name: "Alice-Direct", hostId: h1.id, forwardType: "gost", protocol: "both", sourcePort: 15001, targetIp: "1.1.1.1", targetPort: 443 });
    const tunnelRule = await aliceCaller.rules.create({ name: "Alice-Tunnel", tunnelId: gostTun.id, forwardType: "gost", protocol: "both", sourcePort: 15002, targetIp: "8.8.8.8", targetPort: 443 });
    const groupRule = await adminCaller.rules.create({ name: "Group-Template-Rule", forwardGroupId: portGroup.id, forwardType: "gost", protocol: "both", sourcePort: 15003, targetIp: "9.9.9.9", targetPort: 443 });
    assert.ok(directRule.id > 0 && tunnelRule.id > 0 && groupRule.id > 0);
    agentSrv = await listenTemp(createBackendExpressApp());
    const installId = "a".repeat(64), post = (p: string, b: Record<string, unknown>) => agentSignedPost(agentSrv!.port, p, host1.agentToken, b);
    const reg = await post("/api/agent/register", { token: host1.agentToken, installationId: installId, osInfo: "Linux 6.6", cpuInfo: "x86_64", memoryTotal: 4096, agentVersion: "0.0.7" });
    assert.equal(reg.status, 200); assert.equal(reg.data.hostId, h1.id);
    const hbBase = { agentVersion: "0.0.7", agentBootId: "boot-h1", defaultNetworkInterface: "eth0", installationId: installId };
    const hb1 = await post("/api/agent/heartbeat", hbBase); assert.equal(hb1.status, 200); assert.ok(Array.isArray(hb1.data.desiredState?.actions) && hb1.data.desiredState.actions.length >= 2);
    resetHeartbeatFastPathStats();
    const hb2 = await post("/api/agent/heartbeat", steadyHbFrom(hb1.data, hbBase));
    assert.equal(hb2.status, 200); assert.deepEqual(hb2.data.actions, []); assert.equal(hb2.data.desiredState, undefined); assert.ok(getHeartbeatFastPathStats().hits >= 1);
    assert.equal((await post("/api/agent/rule-status", { ruleId: directRule.id, isRunning: true, sourcePort: 15001, targetPort: 443, issuedAt: Date.now(), installationId: installId })).status, 200);
    assert.equal(Boolean((await db.getForwardRuleById(directRule.id))?.isRunning), true);
    const tPay = { reportId: "rep-001", producerId: "prod-h1", installationId: installId, stats: [{ ruleId: directRule.id, bytesIn: 20_000, bytesOut: 30_000, connections: 5 }] };
    assert.equal((await post("/api/agent/traffic", tPay)).status, 200); assert.equal(Number(((await db.getUserById(createdUser.id)) as any).trafficUsed), 50_000);
    assert.equal((await post("/api/agent/traffic", tPay)).status, 200); assert.equal(Number(((await db.getUserById(createdUser.id)) as any).trafficUsed), 50_000);
    await post("/api/agent/traffic", { reportId: "rep-002", producerId: "prod-h1", installationId: installId, stats: [{ ruleId: directRule.id, bytesIn: 40_000, bytesOut: 40_000, connections: 3 }] });
    const aliceOver = await db.getUserById(createdUser.id) as any; assert.equal(Number(aliceOver.trafficUsed), 130_000); assert.equal(Boolean(aliceOver.canAddRules), false);
    const snap = await exportMigrationSnapshot("https://panel.example.com", { dataScope: "essential" }), enc = createPanelBackupEnvelope(snap, "BackupPass!2026");
    assert.throws(() => decryptMigrationSnapshotBackup(JSON.stringify(enc), "WrongPassword!"), /密码错误|损坏/);
    const dec = decryptMigrationSnapshotBackup(JSON.stringify(enc), "BackupPass!2026"); assert.equal(dec.tables.hosts.length, 2);
    const restoreDbPath = path.join(fx.dir, "restored.sqlite");
    await closeDatabase(); ENV.sqlitePath = restoreDbPath; await connectDatabase({ type: "sqlite", sqlite: { path: restoreDbPath } }); await ensureDatabaseSchema();
    const imp1 = await importMigrationSnapshot(dec, { targetPanelUrl: "https://restored.example.com" }), imp2 = await importMigrationSnapshot(dec, { targetPanelUrl: "https://restored.example.com" });
    assert.equal(imp1.success, true); assert.equal(imp1.hostCount, 2); assert.equal((await db.getHosts()).length, 2); assert.equal((await db.getTunnels()).length, 3);
    assert.equal(imp2.success, true); assert.equal(imp2.alreadyImported, true); assert.equal((await db.getHosts()).length, 2);
  } finally { await closeServer(agentSrv?.server); await fx.cleanup(); ENV.sqlitePath = prevSqlite; ENV.databaseType = prevDbType; ENV.databaseConfigPath = prevDbCfg; }
});

test("behavioral: legacy migration CLI & reset-admin-password CLI end-to-end", async () => {
  const fx = await openClonedTestDb("jf-behav-cli-", { seedAdmin: false });
  try {
    const adminId = await seedUser({ username: "cli-admin", password: "old-password-hash", role: "admin", accountEnabled: false, mustChangePassword: true, browserSessionToken: "legacy-raw-token-abc" });
    const hostId = await seedHost(adminId, { name: "h1", ip: "198.51.100.3", agentToken: "tok-cli-1" });
    await seedTunnel(adminId, hostId, hostId, { name: "old-nginx", mode: "nginx_tls", listenPort: 24100 });
    await db.setSetting("forwardProtocols", JSON.stringify({ gost: true, nginx_tls: true }));
    await createLoginAuthSession({ userId: adminId, sid: "cli-sid-1", kind: "browser", expiresAt: new Date(Date.now() + 3600_000) });
    const logs: string[] = [], origLog = console.log; console.log = (...a: any[]) => logs.push(a.join(" "));
    try {
      await runLegacyMigrationCli(["--help"]); assert.ok(logs.join("\n").includes("migrate-legacy.js")); logs.length = 0;
      await runLegacyMigrationCli(["--sqlite", fx.dbPath, "--json"]);
      const chk = JSON.parse(logs.join("\n")); assert.equal(chk.mode, "check"); assert.equal(chk.report.legacyTunnelModes, 1); assert.equal(chk.report.forwardProtocols.state, "pending"); logs.length = 0;
      await runLegacyMigrationCli(["--sqlite", fx.dbPath, "--apply", "--json"]);
      const app = JSON.parse(logs.join("\n")); assert.equal(app.mode, "apply"); assert.equal(app.result.applied.tunnelModes, 1); assert.equal(app.result.after.pendingChanges, 0); logs.length = 0;
      await runResetAdminPasswordCli(["--help"]); assert.ok(logs.join("\n").includes("reset-admin-password.js"));
    } finally { console.log = origLog; }
    const res = await resetAdminPassword({ selector: "cli-admin", newPassword: "ResetStrongPassword!99", enableAccount: true });
    assert.equal(res.username, "cli-admin"); assert.equal(res.accountEnabled, true); assert.ok(await db.authenticateUser("cli-admin", "ResetStrongPassword!99"));
    assert.equal((await getAuthSessionIdentity(adminId, "cli-sid-1", "browser"))?.session ?? null, null);
    assert.equal((await queryRaw<{ mode: string }>(`SELECT "mode" FROM "tunnels" WHERE "name" = ?`, ["old-nginx"]))[0]?.mode, "nginx_stream");
  } finally { await fx.cleanup(); }
});

test("behavioral: GitHub accelerator settings validation, persistence & install command integration", async () => {
  assert.deepEqual(githubAcceleratorSettingsFromRecord({}), { enabled: false, url: "", panelUpdateEnabled: true });
  assert.deepEqual(effectiveGithubAcceleratorFromRecord({ githubAcceleratorEnabled: "true", githubAcceleratorUrl: "https://mirror.example.com/" }), { enabled: true, url: "https://mirror.example.com" });
  assert.deepEqual(effectiveGithubAcceleratorFromRecord({ githubAcceleratorEnabled: "false", githubAcceleratorUrl: "https://mirror.example.com" }), { enabled: false, url: "https://mirror.example.com" });
  await withAdminEnv("jf-behav-accel-", {}, async ({ adminCaller }) => {
    await adminCaller.system.updateSettings({ panelPublicUrl: "https://panel.example.com" });
    const host = await adminCaller.hosts.create({ name: "node-a", ip: "198.51.100.10", hostType: "slave" });
    await assert.rejects(() => adminCaller.system.updateSettings({ githubAccelerator: { url: "https://mirror.example.com/?bad=1" } }));
    await assert.rejects(() => adminCaller.system.updateSettings({ githubAccelerator: { url: "ftp://mirror.example.com" } }));
    await adminCaller.system.updateSettings({ githubAccelerator: { enabled: true, url: "https://mirror.example.com///", panelUpdateEnabled: false } });
    assert.deepEqual((await adminCaller.system.adminSettings()).githubAccelerator, { enabled: true, url: "https://mirror.example.com", panelUpdateEnabled: false });
    assert.deepEqual((await adminCaller.system.upgradeStatus()).githubAccelerator, { enabled: true, url: "https://mirror.example.com", panelUpdateEnabled: false });
    const accelCmd = await adminCaller.hosts.getInstallCommand({ hostId: host.id });
    assert.ok(accelCmd.installCommand.includes(`https://mirror.example.com/${AGENT_INSTALLER_RAW_URL}`) && accelCmd.installCommand.includes("--github-accelerator 'https://mirror.example.com'") && accelCmd.uninstallCommand.includes(`https://mirror.example.com/${AGENT_INSTALLER_RAW_URL}`));
    await adminCaller.system.updateSettings({ githubAccelerator: { enabled: false } });
    const directCmd = await adminCaller.hosts.getInstallCommand({ hostId: host.id });
    assert.ok(directCmd.installCommand.includes(`'${AGENT_INSTALLER_RAW_URL}'`) && !directCmd.installCommand.includes("--github-accelerator"));
  });
});

test("behavioral: tunnel fallback priority, ICMP-first per-host latency, selectable speed-test pair & host monthly traffic limit", async () => {
  await withAdminEnv("jf-behav-4reqs-", { withAgentServer: true }, async ({ admin, adminCaller, sendAgent }) => {
    const e1 = await adminCaller.hosts.create({ name: "Entry-A", ip: "198.51.100.11" }), e2 = await adminCaller.hosts.create({ name: "Entry-B", ip: "198.51.100.12" });
    const x1 = await adminCaller.hosts.create({ name: "Exit-Primary", ip: "198.51.100.21" }), x2 = await adminCaller.hosts.create({ name: "Exit-Backup", ip: "198.51.100.22" });
    const hb = (h: any, b: string, ex: Record<string, unknown> = {}) => sendAgent(h.agentToken, "/api/agent/heartbeat", { agentVersion: "0.0.10", agentBootId: b, forceReconcile: true, ...ex });
    for (const [i, h] of [e1, e2, x1, x2].entries()) await hb(h, `boot-${i}`, { cpuUsage: 10, memoryUsage: 20, linkSpeedSupported: true });
    const tun = await adminCaller.tunnels.create({ name: "Fallback-Multi", mode: "tls", loadBalanceStrategy: "fallback", entryHostIds: [e1.id, e2.id], exitHostIds: [x1.id, x2.id] });
    let hydrated: any = await adminCaller.tunnels.getById({ id: tun.id });
    assert.deepEqual(hydrated.entryHostIds, [e1.id, e2.id]); assert.deepEqual(hydrated.exitHostIds, [x1.id, x2.id]); assert.equal(hydrated.exitHostId, x1.id);
    await adminCaller.tunnels.update({ id: tun.id, loadBalanceStrategy: "fallback", entryHostIds: [e1.id, e2.id], exitHostIds: [x2.id, x1.id] });
    hydrated = await adminCaller.tunnels.getById({ id: tun.id }); assert.deepEqual(hydrated.exitHostIds, [x2.id, x1.id]); assert.equal(hydrated.exitHostId, x2.id);
    const hbE1 = await hb(e1, "boot-0");
    assert.equal(hbE1.tunnelProbes?.length, 2); assert.equal(hbE1.tunnelProbes[0].method, "ping_tcp"); assert.equal(hbE1.tunnelProbes[0].seriesKey, "primary"); assert.equal(hbE1.tunnelProbes[1].seriesKey, "exit-2");
    for (const [h, l1, l2] of [[e1, 12, 34], [e2, 21, 45]] as const) await sendAgent(h.agentToken, "/api/agent/tcping", { tunnels: [
      { tunnelId: tun.id, targetIp: "198.51.100.22", targetPort: hbE1.tunnelProbes[0].targetPort, latencyMs: l1, isTimeout: false, probeCount: 3, probeSuccesses: 3, seriesKey: "primary", seriesLabel: "Exit-Backup", topologyKey: hbE1.tunnelProbes[0].topologyKey },
      { tunnelId: tun.id, targetIp: "198.51.100.21", targetPort: hbE1.tunnelProbes[1].targetPort, latencyMs: l2, isTimeout: false, probeCount: 3, probeSuccesses: 3, seriesKey: "exit-2", seriesLabel: "Exit-Primary", topologyKey: hbE1.tunnelProbes[1].topologyKey },
    ] });
    hydrated = await adminCaller.tunnels.getById({ id: tun.id }); assert.equal(hydrated.linkLatencies.length, 4);
    const byPair = new Map<string, any>(hydrated.linkLatencies.map((l: any) => [`${l.entryHostId}-${l.exitHostId}`, l]));
    assert.equal(byPair.get(`${e1.id}-${x2.id}`)?.latencyMs, 12); assert.equal(byPair.get(`${e1.id}-${x1.id}`)?.latencyMs, 34); assert.equal(byPair.get(`${e2.id}-${x2.id}`)?.latencyMs, 21); assert.equal(byPair.get(`${e2.id}-${x1.id}`)?.latencyMs, 45);
    assert.equal(byPair.get(`${e1.id}-${x2.id}`)?.isPrimaryExit, true); assert.equal(byPair.get(`${e1.id}-${x1.id}`)?.isPrimaryExit, false);
    const rawTun = await db.getTunnelById(tun.id), plan = await buildLinkSpeedPlan(rawTun, "tunnel", "tcp", "tok-speed-1", { entryHostId: e2.id, exitHostId: x1.id });
    assert.equal(plan.sourceHostId, e2.id); assert.deepEqual(plan.route.map((r) => r.hostId), [e2.id, x1.id]); for (const r of plan.reservations) r.release();
    await assert.rejects(() => buildLinkSpeedPlan(rawTun, "tunnel", "tcp", "tok-speed-2", { entryHostId: x1.id, exitHostId: x2.id }), /不属于当前隧道/);
    const pairTest: any = await adminCaller.tunnels.test({ id: tun.id, entryHostId: e2.id, exitHostId: x1.id }), parsedMsg = JSON.parse(String(pairTest.message));
    assert.equal(pairTest.pending, true); assert.equal(parsedMsg.details.length, 1); assert.equal(parsedMsg.details[0].fromHostId, e2.id); assert.equal(parsedMsg.details[0].toHostId, x1.id); assert.equal(parsedMsg.details[0].method, "ping_tcp");
    const tunRule = await adminCaller.rules.create({ name: "Tunnel-Rule", hostId: e1.id, tunnelId: tun.id, forwardType: "gost", protocol: "tcp", sourcePort: 23101, targetIp: "203.0.113.10", targetPort: 443 });
    const directPfRule = await adminCaller.rules.create({ name: "Direct-PF-Rule", hostId: e1.id, forwardType: "gost", protocol: "tcp", sourcePort: 23102, targetIp: "203.0.113.20", targetPort: 80 });
    const portGroupId = await db.createForwardGroup({ name: "Port-Group-E1", groupMode: "port", groupType: "host", forwardType: "gost", protocol: "tcp", sourcePort: 23103, targetIp: "203.0.113.30", targetPort: 8080, isEnabled: true, userId: admin.id } as any, [{ memberType: "host", hostId: e1.id, priority: 0, isEnabled: true }] as any);
    const portGroupChildId = await db.createForwardRule({ name: "Port-Group-Child", hostId: e1.id, forwardGroupId: portGroupId, forwardType: "gost", protocol: "tcp", sourcePort: 23103, targetIp: "203.0.113.30", targetPort: 8080, isEnabled: true, isForwardGroupTemplate: false, userId: admin.id } as any);
    await adminCaller.hosts.update({ id: e1.id, trafficLimit: 1000, trafficMeasureMode: "both", trafficAutoReset: true, trafficResetDay: 1 });
    await adminCaller.hosts.update({ id: x2.id, trafficLimit: 1000, trafficMeasureMode: "outbound", trafficAutoReset: true, trafficResetDay: 1 });
    const hbX2Before = await hb(x2, "boot-3"); assert.equal(hbX2Before.strictHostTraffic, true); assert.equal(parseGostCfg(hbX2Before, 1).services.length, 1);
    await db.recordHostTrafficSample(x2.id, { bytesIn: 0, bytesOut: 100 }); await db.recordHostTrafficSample(x2.id, { bytesIn: 0, bytesOut: 1300 });
    assert.equal(Boolean((await db.getHostById(x2.id))?.trafficFailoverExcluded), true); assert.equal(parseGostCfg(await hb(x2, "boot-3"), 1).services.length, 0);
    const hbE1Fail = await hb(e1, "boot-0"), tunChain = parseGostCfg(hbE1Fail, 0).chains.find((c: any) => c.name === `chain-tunnel-${tunRule.id}`);
    assert.equal(tunChain.hops[0].nodes.length, 1); assert.ok(String(tunChain.hops[0].nodes[0].addr).startsWith("198.51.100.21:"));
    assert.equal(hbE1Fail.tunnelProbes.length, 1); assert.equal(hbE1Fail.tunnelProbes[0].seriesKey, "exit-2");
    await db.recordHostTrafficSample(e1.id, { bytesIn: 100, bytesOut: 100 }); await db.recordHostTrafficSample(e1.id, { bytesIn: 700, bytesOut: 700 });
    assert.equal(Boolean((await db.getHostById(e1.id))?.trafficFailoverExcluded), true);
    const hbE1Exh = await hb(e1, "boot-0"), svcs = new Set(parseGostCfg(hbE1Exh, 0).services.map((s: any) => s.name));
    assert.equal(svcs.has(`jf-${tunRule.id}-tcp`), false); assert.equal(svcs.has(`jf-${directPfRule.id}-tcp`), true); assert.equal(svcs.has(`jf-${portGroupChildId}-tcp`), true); assert.equal(hbE1Exh.tunnelProbes.length, 0);
    await adminCaller.hosts.resetTraffic({ hostId: e1.id });
    assert.equal(Boolean((await db.getHostById(e1.id))?.trafficFailoverExcluded), false);
    assert.ok(parseGostCfg(await hb(e1, "boot-0"), 0).services.some((s: any) => s.name === `jf-${tunRule.id}-tcp`));
    const dt = new Date("2026-06-05T00:00:00Z");
    assert.ok((await db.getHostsForTrafficAutoReset(dt)).some((h: any) => Number(h.id) === x2.id));
    assert.equal(await db.resetHostTrafficForCycle(x2.id, billingMonthlyBoundary(dt, 1), dt), true); assert.equal(Boolean((await db.getHostById(x2.id))?.trafficFailoverExcluded), false);
    assert.equal(await db.resetHostTrafficForCycle(x2.id, billingMonthlyBoundary(dt, 1), new Date("2026-06-05T01:00:00Z")), false);
    const pureLinks = buildTunnelLinkLatencies({ tunnel: { exitHostId: x2.id, updatedAt: new Date("2026-06-05T12:00:00Z") }, entryHosts: [{ id: e1.id, name: "Entry-A", isOnline: true }], exitHosts: [{ id: x2.id, name: "Exit-Backup", isOnline: true }, { id: x1.id, name: "Exit-Primary", isOnline: true }], latestLatencySeries: [{ seriesKey: "primary", latencyMs: 999, isTimeout: false, recordedAt: new Date("2026-06-05T11:00:00Z") }, { seriesKey: `hop-${e1.id}-${x2.id}`, latencyMs: 18, isTimeout: false, recordedAt: new Date("2026-06-05T11:30:00Z") }] });
    assert.equal(pureLinks.find((l) => l.exitHostId === x2.id)?.latencyMs, 18); assert.equal(pureLinks.find((l) => l.exitHostId === x1.id)?.latencyMs, null);
  });
});

test("behavioral: generateInstallScript & install-agent.sh (JUSTFORWARD_INSTALLER_LIB_ONLY=1) service/download tests", async () => {
  const cleanEnv = { PATH: process.env.PATH || "/usr/local/bin:/usr/bin:/bin" };
  for (const tc of [
    { name: "dev", script: generateInstallScript("https://panel.example.com:54322", { defaultToken: "tok-dev-123", releaseVersion: "" }), exp: "false" },
    { name: "special-token", script: generateInstallScript("https://panel.example.com:54322", { defaultToken: "tok'$(id)", releaseVersion: "0.0.8" }), exp: "false" },
    { name: "accel", script: generateInstallScript("https://panel.example.com:54322", { defaultToken: "tok-accel", releaseVersion: "0.0.8", githubAccelerator: { enabled: true, url: "https://mirror.example.com/" } }), exp: "true" },
  ]) {
    assert.ok(tc.script.includes("FALLBACK_RELEASE_VERSION=") && tc.script.includes(`GITHUB_ACCELERATOR_DEFAULT_ENABLED="\${GITHUB_ACCELERATOR_DEFAULT_ENABLED:-${tc.exp}}"`) && tc.script.includes("GITHUB_ACCELERATOR_DEFAULT_URL="));
    const out = execFileSync("sh", ["-eu", "-s", "--", "--help"], { input: tc.script, encoding: "utf8", env: cleanEnv });
    assert.ok(out.includes("--panel") && out.includes("--github-accelerator"), tc.name);
  }
  await withTempDir("jf-install-beh-", async (tmpDir) => {
    const libPath = path.join(tmpDir, "install-lib.sh"), binDir = path.join(tmpDir, "bin"), sdRunDir = path.join(tmpDir, "run-systemd"), sdUnitDir = path.join(tmpDir, "systemd-units");
    fs.writeFileSync(libPath, `JUSTFORWARD_INSTALLER_LIB_ONLY=1\n. "${path.resolve(process.cwd(), "scripts/install-agent.sh")}"\n`, "utf8");
    for (const d of [binDir, sdRunDir, sdUnitDir]) fs.mkdirSync(d, { recursive: true });
    const scLog = path.join(tmpDir, "systemctl.calls"), scFlag = path.join(tmpDir, "systemctl.enabled");
    fs.writeFileSync(path.join(binDir, "systemctl"), `#!/bin/sh\nprintf '%s\\n' "$*" >> "${scLog}"\ncase "$1" in\n  is-enabled) [ -f "${scFlag}" ] && exit 0 || exit 1 ;;\n  enable) touch "${scFlag}"; exit 0 ;;\n  *) exit 0 ;;\nesac\n`, { mode: 0o755 });
    await execFileAsync("sh", ["-eu", "-c", `. "${libPath}"\nSERVICE_NAME="justforward-agent"\nGO_AGENT_BIN="/usr/local/bin/justforward-agent"\nCONFIG_DIR="/etc/justforward/agent"\nLOG_DIR="${path.join(tmpDir, "logs")}"\nSTATE_DIR="${path.join(tmpDir, "state")}"\nJUSTFORWARD_SYSTEMD_RUN_DIR="${sdRunDir}"\nJUSTFORWARD_SYSTEMD_UNIT_PREFIX="${sdUnitDir}/"\nwrite_agent_service\nwrite_agent_service`], { env: { PATH: `${binDir}:${cleanEnv.PATH}` } });
    const unit = fs.readFileSync(path.join(sdUnitDir, "justforward-agent.service"), "utf8"), calls = fs.readFileSync(scLog, "utf8").trim().split("\n").filter(Boolean);
    assert.ok(unit.includes("After=network-online.target network.target") && !unit.includes("Wants=network-online.target"));
    assert.equal(calls.filter((c) => c === "daemon-reload").length, 1); assert.equal(calls.filter((c) => c.startsWith("enable")).length, 1); assert.ok(calls.includes("enable --no-reload justforward-agent"));
    const elf = Buffer.alloc(128, 0); elf.set([0x7f, 0x45, 0x4c, 0x46]);
    const arch = execFileSync("uname", ["-m"], { encoding: "utf8" }).trim();
    elf[18] = arch === "aarch64" || arch === "arm64" ? 0xb7 : arch === "x86_64" || arch === "amd64" ? 0x3e : 0;
    const asset = "justforward-agent-linux-test", sums = `${crypto.createHash("sha256").update(elf).digest("hex")}  ${asset}\n`;
    let directMode: "fast" | "hijack" = "fast", ghProbe = 0, ghFull = 0, accFull = 0;
    const gh = await listenTemp((req, res) => { if ((req.url || "").endsWith("/SHA256SUMS")) { res.writeHead(200); res.end(sums); return; } if (req.headers.range) { ghProbe++; if (directMode === "hijack") { res.writeHead(200, { "Content-Type": "text/html" }); res.end("<html>blocked</html>"); return; } res.writeHead(206); res.end(elf); return; } ghFull++; res.writeHead(200); res.end(elf); });
    const acc = await listenTemp((req, res) => { if ((req.url || "").endsWith(`/${asset}`)) { accFull++; res.writeHead(200); res.end(elf); return; } res.writeHead(404); res.end(); });
    try {
      const runDl = (dest: string) => execFileAsync("sh", ["-eu", "-c", `. "${libPath}"\nGITHUB_REPO="http://127.0.0.1:${gh.port}"\nGITHUB_ACCELERATOR_ENABLED="true"\nGITHUB_ACCELERATOR_URL="http://127.0.0.1:${acc.port}"\nRELEASE_VERSION="0.1.0"\nFALLBACK_RELEASE_VERSION=""\ndownload_release_binary "${asset}" "${dest}" "Test Agent" ""`], { env: cleanEnv });
      const d1 = path.join(tmpDir, "agent-fast"); await runDl(d1); assert.equal(ghProbe, 1); assert.equal(ghFull, 1); assert.equal(accFull, 0); assert.ok(fs.readFileSync(d1).equals(elf));
      directMode = "hijack"; ghProbe = 0; ghFull = 0; accFull = 0;
      const d2 = path.join(tmpDir, "agent-hijack"); await runDl(d2); assert.equal(ghProbe, 1); assert.equal(ghFull, 0); assert.equal(accFull, 1); assert.ok(fs.readFileSync(d2).equals(elf));
    } finally { await closeServer(gh.server); await closeServer(acc.server); }
  });
});

test("behavioral: batch agent upgrade pushes all hosts immediately without canary delay, isolates per-host failures, and heartbeat enforces upgrade TTL", async () => {
  const nowMs = 1_750_000_000_000;
  const makeEnv = (n: number, failHostId = 0) => {
    const hosts = new Map(Array.from({ length: n }, (_, i) => [i + 1, { id: i + 1, name: `node-${i + 1}`, isOnline: true, agentVersion: "0.0.7", agentUpgradeRequested: false, agentUpgradeTargetVersion: null as string | null }]));
    const pushed: number[] = [], requested: number[] = [], manager = new AgentUpgradeRolloutManager();
    const deps = {
      requestHostAgentUpgrade: async (id: number, tv: string) => {
        if (id === failHostId) throw new Error("db-write-failed");
        requested.push(id);
        const h = hosts.get(id);
        if (h) { h.agentUpgradeRequested = true; h.agentUpgradeTargetVersion = tv; }
      },
      pushAgentUpgrade: (id: number) => (pushed.push(id), true),
      readGithubAccelerator: async () => ({ enabled: false, url: "" }),
      log: () => {},
      now: () => nowMs,
    };
    return { hosts, requested, pushed, manager, start: () => manager.startRollout({ planned: planAgentUpgradeWaves([...hosts.values()], nowMs), targetVersion: "0.0.8", releaseVersion: "0.0.8", deps }) };
  };
  {
    const e = makeEnv(7), res = await e.start();
    assert.equal(res.requested, 7); assert.equal(res.pushed, 7); assert.equal(res.scheduled, 0); assert.equal(res.rolloutId, null);
    assert.deepEqual([...e.pushed].sort((a, b) => a - b), [1, 2, 3, 4, 5, 6, 7]);
    assert.deepEqual([...e.requested].sort((a, b) => a - b), [1, 2, 3, 4, 5, 6, 7]);
    assert.equal(e.manager.activeCount(), 0);
  }
  {
    // One host DB write failure must NOT abort pushing the remaining hosts.
    const e = makeEnv(4, 2), res = await e.start();
    assert.equal(res.requested, 3); assert.equal(res.pushed, 3); assert.equal(res.scheduled, 0);
    assert.deepEqual([...e.pushed].sort((a, b) => a - b), [1, 3, 4]);
    assert.equal(e.hosts.get(2)!.agentUpgradeRequested, false);
  }
  {
    // Duplicate hosts or hosts already on targetVersion are deduplicated / skipped cleanly.
    const e = makeEnv(3);
    e.hosts.get(3)!.agentVersion = "0.0.8";
    const dupList = [e.hosts.get(1)!, e.hosts.get(1)!, e.hosts.get(2)!, e.hosts.get(3)!];
    const res = await e.manager.startRollout({ planned: planAgentUpgradeWaves(dupList, nowMs), targetVersion: "0.0.8", releaseVersion: "0.0.8", deps: { requestHostAgentUpgrade: async (id) => { e.requested.push(id); }, pushAgentUpgrade: (id) => (e.pushed.push(id), true), readGithubAccelerator: async () => ({ enabled: false, url: "" }), now: () => nowMs } });
    assert.equal(res.requested, 2); assert.equal(res.pushed, 2); assert.equal(res.scheduled, 0);
    assert.deepEqual([...e.pushed].sort((a, b) => a - b), [1, 2]);
  }
  const prevAllow = process.env.JUSTFORWARD_ALLOW_PANEL_AGENT_INSTALL; process.env.JUSTFORWARD_ALLOW_PANEL_AGENT_INSTALL = "true";
  try {
    await withAdminEnv("jf-behav-upgrade-ttl-", { withAgentServer: true }, async ({ adminCaller, agentPort, sendAgent }) => {
      const h1 = await adminCaller.hosts.create({ name: "TTL-Host-1", ip: "198.51.100.41" }), h2 = await adminCaller.hosts.create({ name: "TTL-Host-2", ip: "198.51.100.42" });
      const scriptRes = await httpRequest(agentPort, `/api/agent/install.sh?token=${encodeURIComponent(h1.agentToken)}`); assert.equal(scriptRes.status, 200);
      assert.ok(execFileSync("sh", ["-eu", "-s", "--", "--help"], { input: scriptRes.body, encoding: "utf8", env: { PATH: process.env.PATH || "/usr/local/bin:/usr/bin:/bin" } }).includes("--panel"));
      const installId = "b".repeat(64), expiredAt = new Date(Date.now() - AGENT_UPGRADE_REQUEST_TTL_MS - 10_000);
      await registerAgent(sendAgent, h1, installId, { memoryTotal: 2048, agentVersion: "0.0.7" });
      await db.requestHostAgentUpgrade(h1.id, "0.0.8", "0.0.8", expiredAt);
      const hbBase = { agentVersion: "0.0.7", agentBootId: "boot-ttl-1", defaultNetworkInterface: "eth0", installationId: installId };
      const hbExp = await sendAgent(h1.agentToken, "/api/agent/heartbeat", hbBase);
      assert.equal(hbExp.agentUpgrade, null); assert.equal(Boolean((await db.getHostById(h1.id))?.agentUpgradeRequested), false);
      resetHeartbeatFastPathStats(); await sendAgent(h1.agentToken, "/api/agent/heartbeat", steadyHbFrom(hbExp, hbBase)); assert.ok(getHeartbeatFastPathStats().hits >= 1);
      await db.requestHostAgentUpgrade(h2.id, "0.0.8", "0.0.8", expiredAt); await db.requestHostAgentUpgrade(h1.id, "0.0.8", "0.0.8", new Date());
      assert.equal(await db.clearStaleHostAgentUpgradeRequests(AGENT_UPGRADE_REQUEST_TTL_MS), 1);
      assert.equal(Boolean((await db.getHostById(h2.id))?.agentUpgradeRequested), false); assert.equal(Boolean((await db.getHostById(h1.id))?.agentUpgradeRequested), true);
    });
  } finally { if (prevAllow === undefined) delete process.env.JUSTFORWARD_ALLOW_PANEL_AGENT_INSTALL; else process.env.JUSTFORWARD_ALLOW_PANEL_AGENT_INSTALL = prevAllow; }
});

test("behavioral: panel overlay upgrade accelerates Release bundle, ghcr.io 307 redirects, strips Authorization, and resets stall timer on slow streams", async () => {
  const mkEntries = (v: string, meta = false) => [{ name: "app/dist/index.js", content: `console.log("panel-${v}");` }, { name: "app/dist/reset-admin-password.js", content: "console.log('reset');" }, { name: "app/dist/migrate-legacy.js", content: "console.log('migrate');" }, { name: "app/client/dist/index.html", content: `<html>v${v}</html>` }, { name: "app/package.json", content: `{"name":"justforward","version":"${v}"}` }, ...(meta ? [{ name: "app/.justforward-overlay.json", content: JSON.stringify({ version: v, agentVersion: v }) }] : [])];
  const sha = (b: Buffer) => crypto.createHash("sha256").update(b).digest("hex");
  for (const tamper of [false, true]) {
    await withTempDir("jf-panel-rel-", async (tmpRoot) => {
      const ver = tamper ? "0.0.5" : "0.0.4", bundle = buildTarGz(mkEntries(ver, true)), sums = `${sha(bundle)}  justforward-panel-overlay.tar.gz\n`;
      let ghcrReqs = 0, accelReqs = 0, directReqs = 0;
      const state = await installDockerPanelOverlayFromRegistry({
        targetVersion: ver, imageRef: `ghcr.io/retvyn/justforward:v${ver}`, runtimeRoot: tmpRoot, repoUrl: "https://github.com/retvyn/JustForward", accelerator: { enabled: true, url: "https://mirror.example.com" }, connectTimeoutMs: 500, stallTimeoutMs: 500,
        fetchImpl: (async (input: string | URL | Request) => {
          const u = String(input);
          if (u.includes("ghcr.io")) { ghcrReqs++; return new Response("blocked", { status: 502 }); }
          if (u.endsWith("/SHA256SUMS")) return !tamper && !u.startsWith("https://mirror.example.com/") ? new Response("blocked", { status: 502 }) : new Response(sums, { status: 200 });
          if (u.startsWith("https://mirror.example.com/")) { accelReqs++; return tamper ? new Response("<html>tampered</html>", { status: 200 }) : new Response(new Uint8Array(bundle), { status: 200 }); }
          if (u.endsWith("/justforward-panel-overlay.tar.gz")) { directReqs++; return new Response(new Uint8Array(bundle), { status: 200 }); }
          return new Response("not found", { status: 404 });
        }) as typeof fetch,
      });
      assert.equal(state.version, ver); assert.equal(ghcrReqs, 0); assert.equal(accelReqs, 1); assert.equal(directReqs, tamper ? 1 : 0);
      assert.equal(fs.readFileSync(path.join(state.releaseDir, "dist/index.js"), "utf8"), `console.log("panel-${ver}");`); assert.equal(fs.existsSync(path.join(state.releaseDir, ".justforward-overlay.json")), false);
    });
  }
  await withTempDir("jf-panel-oci-307-", async (tmpRoot) => {
    const layer = buildTarGz(mkEntries("0.0.3")), layerDigest = `sha256:${sha(layer)}`;
    const cfgBuf = Buffer.from(JSON.stringify({ config: { Labels: { "org.opencontainers.image.version": "0.0.3" }, Env: ["JUSTFORWARD_AGENT_VERSION=0.0.3"] }, history: [{ created_by: "COPY --from=builder /app/dist ./dist" }] }), "utf8");
    const cfgDigest = `sha256:${sha(cfgBuf)}`, manifestBuf = Buffer.from(JSON.stringify({ config: { digest: cfgDigest }, layers: [{ digest: layerDigest, size: layer.length }] }), "utf8");
    const blobUrl = `https://pkg-containers.githubusercontent.com/ghcr1/blobs/${layerDigest}?se=2099&sig=abc`;
    let sawAuth = false, mirrorBlob = 0, directBlob = 0;
    const buildFetch = (hangAt: number) => (async (input: string | URL | Request, init?: RequestInit) => {
      const u = String(input), h = new Headers(init?.headers);
      if (u.endsWith("/SHA256SUMS")) return new Response("legacy-no-overlay\n", { status: 200 });
      if (u === "https://ghcr.io/v2/retvyn/justforward/manifests/v0.0.3") return h.get("authorization") ? new Response(new Uint8Array(manifestBuf), { status: 200 }) : new Response("", { status: 401, headers: { "www-authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:retvyn/justforward:pull"' } });
      if (u.startsWith("https://ghcr.io/token")) return new Response(JSON.stringify({ token: "secret-ghcr-token" }), { status: 200 });
      if (u === `https://ghcr.io/v2/retvyn/justforward/blobs/${encodeURIComponent(cfgDigest)}`) return new Response(new Uint8Array(cfgBuf), { status: 200 });
      if (u === `https://ghcr.io/v2/retvyn/justforward/blobs/${encodeURIComponent(layerDigest)}`) return new Response("", { status: 307, headers: { location: blobUrl } });
      if (u === `https://mirror.example.com/${blobUrl}`) { if (h.get("authorization")) sawAuth = true; mirrorBlob++; return new Response("invalid", { status: 403 }); }
      if (u === blobUrl) {
        if (h.get("authorization")) sawAuth = true; directBlob++;
        return new Response(new ReadableStream<Uint8Array>({ async start(c) { const step = Math.max(1, Math.ceil(layer.length / 6)); for (let idx = 0, off = 0; off < layer.length; idx++, off += step) { if (idx === hangAt) await new Promise((r) => setTimeout(r, 320)); else if (idx > 0) await new Promise((r) => setTimeout(r, 40)); try { c.enqueue(new Uint8Array(layer.subarray(off, Math.min(layer.length, off + step)))); } catch { return; } } try { c.close(); } catch {} } }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    }) as typeof fetch;
    const st = await installDockerPanelOverlayFromRegistry({ targetVersion: "0.0.3", imageRef: "ghcr.io/retvyn/justforward:v0.0.3", runtimeRoot: tmpRoot, repoUrl: "https://github.com/retvyn/JustForward", accelerator: { enabled: true, url: "https://mirror.example.com" }, connectTimeoutMs: 500, stallTimeoutMs: 110, maxTotalMs: 5_000, fetchImpl: buildFetch(-1) });
    assert.equal(st.version, "0.0.3"); assert.equal(sawAuth, false); assert.equal(mirrorBlob, 1); assert.equal(directBlob, 1);
    await assert.rejects(() => installDockerPanelOverlayFromRegistry({ targetVersion: "0.0.3", imageRef: "ghcr.io/retvyn/justforward:v0.0.3", runtimeRoot: tmpRoot, repoUrl: "https://github.com/retvyn/JustForward", accelerator: { enabled: false, url: "" }, connectTimeoutMs: 500, stallTimeoutMs: 80, maxTotalMs: 5_000, fetchImpl: buildFetch(2) }), /停滞超时|timeout/i);
  });
});

test("behavioral: GOST limiter.scope=service (unguarded & guarded), smux defaults, SSE keepalive coalescing & demand-driven summary refresh", async () => {
  assert.equal("mux.maxFrameSize" in GOST_MUX_KEEPALIVE_METADATA, false);
  const baseTimers = getAgentEventHeartbeatTimerCount(), sseWrites: string[][] = [], sseHandles: ReturnType<typeof registerAgentEventClient>[] = [];
  for (let i = 0; i < 5; i++) { const w: string[] = []; sseWrites.push(w); sseHandles.push(registerAgentEventClient(910_000 + i, `tok-sse-${i}`, { destroyed: false, writableEnded: false, writableFinished: false, write: (c: string) => (w.push(c), true), end: () => {}, once: () => {}, off: () => {} } as any, { heartbeatIntervalMs: 30 })); }
  assert.equal(getAgentEventHeartbeatTimerCount(), baseTimers + 1);
  await new Promise((r) => setTimeout(r, 85));
  for (const w of sseWrites) assert.ok(w.includes(": ping\n\n"));
  for (const h of sseHandles) h.close();
  assert.equal(getAgentEventHeartbeatTimerCount(), baseTimers); assert.equal(getAgentEventQueueStats().clients, 0);
  let clock = 1_000_000, loads = 0, actCalls = 0;
  const cache = createBackgroundSummaryCache({ now: () => clock, refreshMs: 60_000, idleMs: 15 * 60_000 });
  assert.equal(cache.nextWakeDelayMs(), null); const unsub = cache.onActivity(() => { actCalls++; });
  assert.deepEqual(await cache.get("1:overview", async () => ({ v: ++loads })), { v: 1 }); assert.ok(actCalls >= 1); assert.equal(cache.nextWakeDelayMs(), 60_000);
  clock += 60_000; assert.equal(cache.nextWakeDelayMs(), 1_000); assert.deepEqual(await cache.refreshDue(100), { refreshed: 1, failed: 0 });
  clock += 15 * 60_000 + 1; await cache.refreshDue(100); assert.equal(cache.size().entries, 0); assert.equal(cache.nextWakeDelayMs(), null); unsub();
  dashboardSummaries.clear(); operationsSummaries.clear();
  const stop = startDashboardSummaryRefresh();
  try { assert.equal(isDashboardSummaryRefreshTimerArmed(), false); await dashboardSummaries.get("99:stats", async () => ({ ok: true })); assert.equal(isDashboardSummaryRefreshTimerArmed(), true); dashboardSummaries.clear([99]); assert.equal(isDashboardSummaryRefreshTimerArmed(), false); } finally { stop(); dashboardSummaries.clear(); operationsSummaries.clear(); }
  await withAdminEnv("jf-behav-gost-lim-", { withAgentServer: true }, async ({ adminCaller, sendAgent }) => {
    const entry = await adminCaller.hosts.create({ name: "Lim-Entry", ip: "198.51.100.71", portRangeStart: 10000, portRangeEnd: 30000 }), exit = await adminCaller.hosts.create({ name: "Lim-Exit", ip: "198.51.100.72", portRangeStart: 10000, portRangeEnd: 30000 }), inst1 = "c".repeat(64), inst2 = "d".repeat(64);
    await registerAgent(sendAgent, entry, inst1);
    const mtlsTun = await adminCaller.tunnels.create({ name: "MTLS-Lim", entryHostId: entry.id, exitHostId: exit.id, mode: "mtls", rateLimitMbps: 80 }), plainTun = await adminCaller.tunnels.create({ name: "TLS-Plain", entryHostId: entry.id, exitHostId: exit.id, mode: "tls" });
    const limDirect = await adminCaller.rules.create({ name: "Direct-Limited", hostId: entry.id, forwardType: "gost", protocol: "both", sourcePort: 18001, targetIp: "1.1.1.1", targetPort: 443, rateLimitMbps: 50 }), plainDirect = await adminCaller.rules.create({ name: "Direct-Unlimited", hostId: entry.id, forwardType: "gost", protocol: "tcp", sourcePort: 18002, targetIp: "1.0.0.1", targetPort: 443 });
    const limTunnel = await adminCaller.rules.create({ name: "Tunnel-Limited", tunnelId: mtlsTun.id, forwardType: "gost", protocol: "both", sourcePort: 18003, targetIp: "8.8.8.8", targetPort: 443 }), plainTunnelRule = await adminCaller.rules.create({ name: "Tunnel-Unlimited", tunnelId: plainTun.id, forwardType: "gost", protocol: "tcp", sourcePort: 18004, targetIp: "8.8.4.4", targetPort: 443 });
    const idBefore = await db.getAgentAuthHostIdentity(entry.agentToken, { installationId: inst1 }); assert.equal(idBefore?.id, entry.id); assert.equal(idBefore?.agentInstallationId, inst1);
    const hb1 = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "0.0.10", agentBootId: "boot-lim-1", installationId: inst1, forceReconcile: true }), cfg1 = parseGostCfg(hb1, 0), svc1 = new Map<string, any>(cfg1.services.map((s: any) => [s.name, s]));
    for (const p of ["tcp", "udp"]) for (const rid of [limDirect.id, limTunnel.id]) { const s = svc1.get(`jf-${rid}-${p}`); assert.equal(s?.limiter, `limiter-rule-${rid}`); assert.equal(s?.metadata?.["limiter.scope"], "service"); }
    assert.equal(svc1.get(`jf-${plainDirect.id}-tcp`)?.limiter, undefined); assert.equal(svc1.get(`jf-${plainTunnelRule.id}-tcp`)?.limiter, undefined);
    assert.equal(cfg1.chains.find((c: any) => c.name === `chain-tunnel-${limTunnel.id}`)?.hops?.[0]?.nodes?.[0]?.dialer?.metadata?.["mux.maxFrameSize"], undefined);
    await adminCaller.hosts.update({ id: entry.id, blockHttp: true });
    const hbG = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "0.0.10", agentBootId: "boot-lim-1", installationId: inst1, forceReconcile: true }), svcG = new Map<string, any>(parseGostCfg(hbG, 0).services.map((s: any) => [s.name, s]));
    for (const rid of [limDirect.id, limTunnel.id]) {
      const g = (hbG.guardRules || []).find((x: any) => Number(x.ruleId) === rid); assert.ok(g && g.backendForwardType === "gost" && g.limitIn === 0 && g.limitOut === 0);
      for (const p of ["tcp", "udp"]) { const s = svcG.get(`jf-${rid}-${p}`); assert.equal(s.addr, `127.0.0.1:${g.backendPort}`); assert.equal(s.limiter, `limiter-rule-${rid}`); assert.equal(s.metadata?.["limiter.scope"], "service"); }
    }
    const claimed = await claimAgentInstallation(entry.id, inst2); assert.equal(claimed.accepted, true); assert.equal(claimed.changed, true);
    assert.equal((await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "0.0.10", agentBootId: "boot-lim-1", installationId: inst1 })).agentSuperseded, true);
  });
});

test("behavioral: exit-host batching, runtime status sync, chained topology epoch cache & steady-state heartbeat fast path", async () => {
  await withAdminEnv("jf-exit-steady-", { withAgentServer: true }, async ({ admin, adminCaller, agentPort, sendAgent }) => {
    const entry = await adminCaller.hosts.create({ name: "ExitBatch-Entry", ip: "198.51.100.31", entryIp: "198.51.100.31" }), exit = await adminCaller.hosts.create({ name: "ExitBatch-Exit", ip: "198.51.100.32", entryIp: "198.51.100.32" }), exitInst = "e".repeat(64);
    await registerAgent(sendAgent, entry, "f".repeat(64)); await registerAgent(sendAgent, exit, exitInst);
    const gostTun = await adminCaller.tunnels.create({ name: "EB-GOST", entryHostId: entry.id, exitHostId: exit.id, mode: "mtls" }), realmTun = await adminCaller.tunnels.create({ name: "EB-Realm", entryHostId: entry.id, exitHostId: exit.id, mode: "realm_tls" });
    const downstreamRule = await adminCaller.rules.create({ name: "EB-Downstream", hostId: exit.id, forwardType: "gost", protocol: "tcp", sourcePort: 19101, targetIp: "1.1.1.1", targetPort: 443 });
    const gostRule = await adminCaller.rules.create({ name: "EB-GOST-Rule", tunnelId: gostTun.id, forwardType: "gost", protocol: "tcp", sourcePort: 19001, targetIp: "198.51.100.32", targetPort: 19101 });
    const realmRule = await adminCaller.rules.create({ name: "EB-Realm-Rule", tunnelId: realmTun.id, forwardType: "gost", protocol: "tcp", sourcePort: 19002, targetIp: "8.8.8.8", targetPort: 443 });
    assert.deepEqual((await db.getForwardRulesByTunnelIds([gostTun.id, realmTun.id])).map((r) => r.id).sort((a, b) => a - b), [gostRule.id, realmRule.id].sort((a, b) => a - b));
    const hbExit = await sendAgent(exit.agentToken, "/api/agent/heartbeat", { agentVersion: "0.0.10", agentBootId: "boot-eb-2", installationId: exitInst, forceReconcile: true });
    const gostSync = hbExit.desiredState.actions.find((a: any) => a.forwardType === "gost-runtime-sync"), realmSync = hbExit.desiredState.actions.find((a: any) => a.forwardType === "realm-tunnel-sync");
    assert.ok(gostSync && realmSync && parseGostCfg(hbExit, 1).services.some((s: any) => s.name === `jf-tunnel-exit-${gostTun.id}-${gostTun.listenPort}`));
    const realmToml = Buffer.from(realmSync.managedConfigs[0].contentBase64, "base64").toString("utf8");
    assert.match(realmToml, new RegExp(`:${(await db.getForwardRuleById(realmRule.id))!.tunnelExitPort}"`)); assert.match(realmToml, /8\.8\.8\.8:443/);
    const probeIds = new Set((hbExit.ruleLatencyProbes || []).map((p: any) => Number(p.ruleId))); assert.ok(probeIds.has(gostRule.id) && probeIds.has(realmRule.id));
    await sendAgent(exit.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "gost-runtime-sync", isRunning: true, issuedAt: gostSync.issuedAt, installationId: exitInst });
    await sendAgent(exit.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "realm-tunnel-sync", isRunning: true, issuedAt: realmSync.issuedAt, installationId: exitInst });
    assert.equal((await db.getTunnelById(gostTun.id))?.isRunning, true); assert.equal((await db.getTunnelById(realmTun.id))?.isRunning, true);
    const gostRuleRow = await db.getForwardRuleById(gostRule.id), viewer = { id: admin.id, role: "admin" };
    const [planA, planB] = await Promise.all([resolveRuleChainedPlan(gostRuleRow, viewer), resolveRuleChainedPlan(gostRuleRow, viewer)]);
    assert.ok(planA.isChained && planA.nodeMeta !== planB.nodeMeta && planA.nodeTooltips !== planB.nodeTooltips); assert.equal(await resolveChainedPeriodicDownstreamLatency(gostRuleRow), null);
    await adminCaller.rules.update({ id: downstreamRule.id, isEnabled: false }); assert.equal((await resolveRuleChainedPlan(gostRuleRow, viewer)).probes.some((p) => p.preFailedError === "下游端口转发规则已停用"), true);
    const host = await adminCaller.hosts.create({ name: "SteadyMetrics-Host", ip: "198.51.100.88", entryIp: "198.51.100.88" }), inst1 = "1".repeat(64), inst2 = "2".repeat(64);
    await registerAgent(sendAgent, host, inst1);
    const smRule = await adminCaller.rules.create({ name: "SteadyMetrics-Rule", hostId: host.id, forwardType: "gost", protocol: "tcp", sourcePort: 22101, targetIp: "1.1.1.1", targetPort: 443 });
    const origNow = Date.now; let fakeNow = origNow() - 160_000; Date.now = () => fakeNow;
    try {
      markHostMetricsWatching([host.id], 30_000, fakeNow);
      const warm = await sendAgent(host.agentToken, "/api/agent/heartbeat", { agentVersion: "0.0.10", agentBootId: "boot-sm-1", installationId: inst1, forceReconcile: true, cpuUsage: 15, memoryUsage: 35, networkIn: 1000, networkOut: 500, uptime: 100 });
      const baseHb = steadyHbFrom(warm, { agentVersion: "0.0.10", agentBootId: "boot-sm-1", installationId: inst1 });
      fakeNow += 6_000; markHostMetricsWatching([host.id], 30_000, fakeNow);
      await sendAgent(host.agentToken, "/api/agent/heartbeat", { ...baseHb, forceReconcile: true, cpuUsage: 18, memoryUsage: 36, networkIn: 2000, networkOut: 1000, uptime: 106 });
      const mBefore = (await db.getLatestHostMetrics(host.id, 50)).length; resetHeartbeatFastPathStats(); fakeNow += 6_000; markHostMetricsWatching([host.id], 30_000, fakeNow);
      const hbM = await sendAgent(host.agentToken, "/api/agent/heartbeat", { ...baseHb, cpuUsage: 42, memoryUsage: 58, networkIn: 5000, networkOut: 2500, uptime: 112 });
      assert.equal(hbM.desiredState, undefined); assert.equal(getHeartbeatFastPathStats().hits, 1);
      const mAfter = await db.getLatestHostMetrics(host.id, 50); assert.equal(mAfter.length, mBefore + 1); assert.equal(Number(mAfter[0]?.cpuUsage), 42);
      await db.createForwardTest({ ruleId: smRule.id, hostId: host.id, userId: admin.id, status: "pending", requestMessage: JSON.stringify({ kind: "port", sourcePort: 22101, targetIp: "1.1.1.1", targetPort: 443, method: "tcp" }) });
      fakeNow += 6_000; markHostMetricsWatching([host.id], 30_000, fakeNow); assert.equal(((await sendAgent(host.agentToken, "/api/agent/heartbeat", baseHb)).selfTests || []).length, 1);
      fakeNow += 6_000; await sendAgent(host.agentToken, "/api/agent/heartbeat", { ...baseHb, forceReconcile: true });
      assert.equal((await claimAgentInstallation(host.id, inst2)).changed, true); assert.equal((await sendAgent(host.agentToken, "/api/agent/heartbeat", baseHb)).agentSuperseded, true);
      fakeNow += 35_000;
      const warm2 = await sendAgent(host.agentToken, "/api/agent/heartbeat", { ...baseHb, agentBootId: "boot-sm-2", installationId: inst2, forceReconcile: true });
      const b2 = { ...baseHb, agentBootId: "boot-sm-2", installationId: inst2, ...(warm2.desiredState ? steadyHbFrom(warm2, {}) : {}) };
      fakeNow += 6_000; await sendAgent(host.agentToken, "/api/agent/heartbeat", { ...b2, forceReconcile: true });
      const initP = getSteadyHostAuthCachePersistedAt(host.agentToken, inst2); assert.ok(initP && initP > 0);
      await executeRaw(`UPDATE "hosts" SET "lastHeartbeat" = ? WHERE "id" = ?`, [Math.floor(fakeNow / 1000), host.id]);
      fakeNow = origNow(); const presAt = fakeNow;
      await sendAgent(host.agentToken, "/api/agent/presence", { installationId: inst2, agentBootId: "boot-sm-2" }); assert.equal(getSteadyHostAuthCachePersistedAt(host.agentToken, inst2), initP);
      fakeNow += 5_000; resetHeartbeatFastPathStats(); await sendAgent(host.agentToken, "/api/agent/heartbeat", b2); assert.equal(getHeartbeatFastPathStats().hits, 1);
      const repop = getSteadyHostAuthCachePersistedAt(host.agentToken, inst2); assert.ok(repop && repop > initP! && Math.abs(repop - presAt) <= 2000);
      const badEnv = encryptPayload({ agentVersion: "0.0.10", installationId: inst2 }, host.agentToken, { timestampMs: fakeNow });
      assert.equal((await fetch(`http://127.0.0.1:${agentPort}/api/stream?e=${encodeURIComponent(JSON.stringify({ ...badEnv, mac: `zz${badEnv.mac.slice(2)}` }))}`)).status, 401);
    } finally { Date.now = origNow; }
  });
});

test("behavioral: ip_hash preserves real client IP across Guard/Realm, rules.update preserves multi-target LB & linkSpeedPlan mux metadata", async () => {
  assert.deepEqual(planGuardAndBackendProxyProtocol({ useGuard: true, hasLocalBackend: true, receive: false, send: false, version: 1, preserveClientIp: true }), { backendReceive: true, backendSend: false, guardReceive: false, guardSend: true, version: 1 });
  assert.deepEqual(planGuardAndBackendProxyProtocol({ useGuard: true, hasLocalBackend: true, receive: false, send: false, version: 1, preserveClientIp: false }), { backendReceive: false, backendSend: false, guardReceive: false, guardSend: false, version: 1 });
  assert.equal(isIpHashStrategy("ip_hash"), true); assert.equal(isIpHashStrategy("round_robin"), false);
  assert.equal(needsInternalRealmExitProxy({ tunnelMode: "realm_tls", protocol: "tcp", targetCount: 2, strategy: "ip_hash" }), true);
  assert.equal(needsInternalRealmExitProxy({ tunnelMode: "realm_tcp", protocol: "udp", targetCount: 2, strategy: "ip_hash" }), false);
  assert.equal(needsInternalRealmExitProxy({ tunnelMode: "realm_tcp", protocol: "both", targetCount: 2, strategy: "ip_hash" }), true);
  await withAdminEnv("jf-lb-fix-", { withAgentServer: true }, async ({ adminCaller, sendAgent }) => {
    const entry = await adminCaller.hosts.create({ name: "LB-Entry", ip: "198.51.100.10", entryIp: "198.51.100.10" }), exitA = await adminCaller.hosts.create({ name: "LB-Exit-A", ip: "198.51.100.20", entryIp: "198.51.100.20" }), exitB = await adminCaller.hosts.create({ name: "LB-Exit-B", ip: "198.51.100.21", entryIp: "198.51.100.21" });
    const [instE, instA, instB] = ["a", "b", "c"].map((c) => c.repeat(64));
    for (const [h, inst] of [[entry, instE], [exitA, instA], [exitB, instB]] as const) await registerAgent(sendAgent, h, inst);
    await db.updateHost(entry.id, { blockHttp: true, isOnline: true, lastHeartbeat: nowDate() } as any);
    await db.updateHost(exitA.id, { isOnline: true, lastHeartbeat: nowDate() } as any); await db.updateHost(exitB.id, { isOnline: true, lastHeartbeat: nowDate() } as any);
    const gTun = await adminCaller.tunnels.create({ name: "GOST-LB-Hash", mode: "tls", entryHostIds: [entry.id], exitHostIds: [exitA.id, exitB.id], loadBalanceStrategy: "ip_hash" });
    const gRule = await adminCaller.rules.create({ name: "GOST-LB-Rule", hostId: entry.id, forwardType: "gost", tunnelId: gTun.id, protocol: "tcp", sourcePort: 23101, targetIp: "203.0.113.10", targetPort: 443 });
    const rTun = await adminCaller.tunnels.create({ name: "Realm-LB-Hash", mode: "realm_tls", entryHostIds: [entry.id], exitHostIds: [exitA.id, exitB.id], loadBalanceStrategy: "round_robin" });
    const rRule = await adminCaller.rules.create({ name: "Realm-MultiTarget-Hash", hostId: entry.id, forwardType: "gost", tunnelId: rTun.id, protocol: "tcp", sourcePort: 23102, targetIp: "203.0.113.30", targetPort: 443, failoverEnabled: true, failoverStrategy: "ip_hash", failoverTargets: [{ targetIp: "203.0.113.31", targetPort: 443 }] });
    const eHb = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "0.0.10", agentBootId: "lb-entry-boot", installationId: instE, forceReconcile: true });
    assert.equal((eHb.guardRules || []).find((g: any) => Number(g.ruleId) === gRule.id)?.proxyProtocolSend, true);
    const gSvc = parseGostCfg(eHb, 0).services.find((s: any) => s.name === `jf-${gRule.id}-tcp`); assert.equal(gSvc?.metadata?.proxyProtocol, "1"); assert.equal(gSvc?.handler?.metadata?.proxyProtocol, undefined);
    const rAct = (eHb.desiredState?.actions || []).find((a: any) => Number(a.ruleId) === rRule.id && a.op === "apply"); assert.equal(rAct?.portForward?.proxyProtocolReceive, true); assert.equal(rAct?.portForward?.proxyProtocolSend, true);
    const xHb = await sendAgent(exitA.agentToken, "/api/agent/heartbeat", { agentVersion: "0.0.10", agentBootId: "lb-exit-boot", installationId: instA, forceReconcile: true });
    const xToml = Buffer.from((xHb.desiredState?.actions || []).find((a: any) => a.forwardType === "realm-tunnel-sync").managedConfigs[0].contentBase64, "base64").toString("utf8");
    assert.match(xToml, /balance = "iphash: 1, 1"/); assert.match(xToml, /accept_proxy = true/); assert.doesNotMatch(xToml, /send_proxy = true/);
    const udpRule = await adminCaller.rules.create({ name: "UDP-MultiTarget", hostId: exitA.id, forwardType: "gost", protocol: "udp", sourcePort: 23201, targetIp: "203.0.113.40", targetPort: 5353, failoverEnabled: true, failoverStrategy: "round_robin", failoverTargets: [{ targetIp: "203.0.113.41", targetPort: 5353 }] });
    await adminCaller.rules.update({ id: udpRule.id, name: "UDP-MultiTarget-Renamed" });
    const udpAfter = await db.getForwardRuleById(udpRule.id) as any; assert.equal(Boolean(udpAfter.failoverEnabled), true); assert.ok(String(udpAfter.failoverTargets || "").includes("203.0.113.41"));
    const iptRule = await adminCaller.rules.create({ name: "IPT-To-GOST-LB", hostId: exitA.id, forwardType: "iptables", protocol: "tcp", sourcePort: 23202, targetIp: "203.0.113.50", targetPort: 80 });
    await adminCaller.rules.update({ id: iptRule.id, forwardType: "gost", failoverEnabled: true, failoverStrategy: "round_robin", failoverTargets: [{ targetIp: "203.0.113.51", targetPort: 80 }] });
    assert.equal(Boolean(((await db.getForwardRuleById(iptRule.id)) as any).failoverEnabled), true);
    const gTun2 = await adminCaller.tunnels.create({ name: "GOST-LB-Target-2", mode: "tls", entryHostIds: [entry.id], exitHostIds: [exitB.id], loadBalanceStrategy: "round_robin" });
    await adminCaller.rules.update({ id: rRule.id, tunnelId: gTun2.id, forwardType: "gost" });
    const sw = await db.getForwardRuleById(rRule.id) as any; assert.equal(Boolean(sw.failoverEnabled), true); assert.equal(sw.failoverStrategy, "ip_hash");
    await adminCaller.rules.update({ id: iptRule.id, forwardType: "iptables" }); assert.equal(Boolean(((await db.getForwardRuleById(iptRule.id)) as any).failoverEnabled), false);
    const fg = await adminCaller.forwardGroups.create({ name: "UDP-PortGroup-LB", groupMode: "port", groupType: "host", forwardType: "gost", protocol: "udp", members: [{ memberType: "host", hostId: exitA.id }] });
    const tpl = await adminCaller.rules.create({ name: "UDP-FG-Rule", forwardGroupId: fg.id, forwardType: "gost", protocol: "udp", sourcePort: 23205, targetIp: "203.0.113.60", targetPort: 443, failoverEnabled: true, failoverStrategy: "round_robin", failoverTargets: [{ targetIp: "203.0.113.61", targetPort: 443 }] });
    const kids = await db.getForwardGroupChildRulesForTemplate(tpl.id) as any[]; assert.equal(kids.length, 1); assert.equal(Boolean(kids[0].failoverEnabled), true);
    const mtlsT = await adminCaller.tunnels.create({ name: "GOST-Speed-MTLS", mode: "mtls", entryHostIds: [entry.id], exitHostIds: [exitA.id] }), mtlsP = await buildLinkSpeedPlan(await db.getTunnelById(mtlsT.id), "tunnel", "tcp", "tok-speed-mtls");
    try {
      const hg = (mtlsP.hosts.get(exitA.id) || []).find((c) => c.kind === "gost"), eg = (mtlsP.hosts.get(entry.id) || []).find((c) => c.kind === "gost");
      assert.deepEqual(hg?.config.services[0].listener.metadata, GOST_MUX_KEEPALIVE_METADATA); assert.equal(hg?.config.services[0].handler.metadata["mux.version"], 2); assert.deepEqual(eg?.config.chains[0].hops[0].nodes[0].dialer.metadata, GOST_MUX_KEEPALIVE_METADATA);
    } finally { for (const r of mtlsP.reservations) r.release(); }
    const tlsP = await buildLinkSpeedPlan(await db.getTunnelById(gTun2.id), "tunnel", "tcp", "tok-speed-tls");
    try { assert.equal((tlsP.hosts.get(exitB.id) || []).find((c) => c.kind === "gost")?.config.services[0].listener.metadata, undefined); assert.equal((tlsP.hosts.get(entry.id) || []).find((c) => c.kind === "gost")?.config.chains[0].hops[0].nodes[0].dialer.metadata, undefined); } finally { for (const r of tlsP.reservations) r.release(); }
  });
});

test("behavioral [Track C S-01..S-04 & CEX-7]: double-delivery idempotency result(twice)===result(once), task leases, locked tcping & eBPF protocol-block unmasking", async () => {
  await withAdminEnv("jf-trackc-cex7-", { withAgentServer: true }, async ({ adminCaller, agentPort, sendAgent }) => {
    const hReq = { name: "Idem-Entry", ip: "198.51.100.61", portRangeStart: 20000, portRangeEnd: 30000, clientRequestId: "idem-host-1" };
    const h1a = await adminCaller.hosts.create(hReq); assert.deepEqual(await adminCaller.hosts.create(hReq), h1a);
    await assert.rejects(() => adminCaller.hosts.create({ ...hReq, ip: "198.51.100.62" }), (e: any) => e?.code === "CONFLICT");
    const h2 = await adminCaller.hosts.create({ name: "Idem-Exit-1", ip: "198.51.100.62", portRangeStart: 20000, portRangeEnd: 30000 }), h3 = await adminCaller.hosts.create({ name: "Idem-Exit-2", ip: "198.51.100.63", portRangeStart: 20000, portRangeEnd: 30000, blockHttp: true });
    const tunReq = { name: "Idem-Tun", mode: "jf_tc_l4" as const, entryHostIds: [h1a.id], exitHostIds: [h2.id, h3.id], loadBalanceStrategy: "round_robin" as const, clientRequestId: "idem-tun-1" };
    const t1a = await adminCaller.tunnels.create(tunReq); assert.deepEqual(await adminCaller.tunnels.create(tunReq), t1a);
    const fgReq = { name: "Idem-FG", groupMode: "port" as const, groupType: "host" as const, forwardType: "gost" as const, protocol: "tcp" as const, members: [{ memberType: "host" as const, hostId: h1a.id, priority: 0, isEnabled: true }], clientRequestId: "idem-fg-1" };
    const fg1a = await adminCaller.forwardGroups.create(fgReq); assert.deepEqual(await adminCaller.forwardGroups.create(fgReq), fg1a);
    const ruleReq = { name: "Idem-Rule", hostId: h1a.id, forwardType: "gost" as const, protocol: "tcp" as const, sourcePort: 0, targetIp: "1.1.1.1", targetPort: 443, clientRequestId: "idem-rule-1" };
    const r1a = await adminCaller.rules.create(ruleReq); assert.deepEqual(await adminCaller.rules.create(ruleReq), r1a);
    const updReq = { id: r1a.id, sourcePort: 0, targetPort: 8443, clientRequestId: "idem-upd-1" }; assert.deepEqual(await adminCaller.rules.update(updReq), await adminCaller.rules.update(updReq));
    let runs = 0, releaseTask!: () => void; const gate = new Promise<void>((r) => { releaseTask = r; }), queue = new RuleTaskQueue(async () => { runs++; await gate; return { id: r1a.id }; });
    const actor = { userId: 1, sid: null, kind: "browser" as const, dev: false, requestId: "batch-1" }, actions = [{ operation: "delete" as const, input: { id: r1a.id }, conflictStrategy: "error" as const }];
    const q1 = queue.enqueue(actor, { requestId: "batch-1", title: "Toggle", actions }); assert.equal(queue.enqueue(actor, { requestId: "batch-2", title: "Toggle", actions }).id, q1.id);
    releaseTask(); await new Promise((r) => setTimeout(r, 20)); assert.equal(runs, 1); queue.clear();
    await adminCaller.system.updateSettings({ panelPublicUrl: "https://panel.example.com" }); await executeRaw(`UPDATE "hosts" SET "agentToken" = '' WHERE "id" = ?`, [h1a.id]);
    const [cmd1, cmd2] = await Promise.all([adminCaller.hosts.getInstallCommand({ hostId: h1a.id }), adminCaller.hosts.getInstallCommand({ hostId: h1a.id })]);
    assert.equal(cmd1.installCommand, cmd2.installCommand); const refH1 = await db.getHostById(h1a.id) as any; assert.ok(refH1?.agentToken && cmd1.installCommand.includes(refH1.agentToken)); h1a.agentToken = refH1.agentToken;
    assert.equal((await adminCaller.rules.toggle({ id: r1a.id, isEnabled: false })).success, true);
    const tog2: any = await adminCaller.rules.toggle({ id: r1a.id, isEnabled: false }); assert.equal(tog2.success, true); assert.equal(tog2.noop, true); assert.equal(Boolean((await db.getForwardRuleById(r1a.id))?.isEnabled), false);
    assert.equal((await adminCaller.forwardGroups.toggle({ id: fg1a.id, isEnabled: false })).success, true); assert.equal((await adminCaller.forwardGroups.toggle({ id: fg1a.id, isEnabled: false })).success, true);
    const memberIds = (((await db.getForwardGroupById(fg1a.id)) as any)?.members || []).map((m: any) => Number(m.id));
    assert.deepEqual(await adminCaller.forwardGroups.reorder({ groupId: fg1a.id, memberIds }), await adminCaller.forwardGroups.reorder({ groupId: fg1a.id, memberIds }));
    const instH1 = "a".repeat(64), instH3 = "b".repeat(64);
    assert.equal((await registerAgent(sendAgent, h1a, instH1, { agentBootId: "boot-idem-1" })).duplicate, undefined);
    assert.equal((await registerAgent(sendAgent, h1a, instH1, { agentBootId: "boot-idem-1" })).duplicate, true);
    await registerAgent(sendAgent, h3, instH3, { agentBootId: "boot-idem-3" });
    await adminCaller.rules.toggle({ id: r1a.id, isEnabled: true }); await adminCaller.forwardGroups.toggle({ id: fg1a.id, isEnabled: true });
    const stA: any = await adminCaller.rules.startSelfTest({ ruleId: r1a.id }), stB: any = await adminCaller.rules.startSelfTest({ ruleId: r1a.id }); assert.equal(stB.testId ?? stB.id, stA.testId ?? stA.id);
    const chainFgId = await db.createForwardGroup({ name: "Idem-Chain-FG", groupMode: "chain", groupType: "host", forwardType: "gost", protocol: "tcp", sourcePort: 0, targetIp: "1.1.1.1", targetPort: 443, isEnabled: true, userId: 1 } as any, [{ memberType: "host", hostId: h1a.id, priority: 0, isEnabled: true }, { memberType: "host", hostId: h3.id, priority: 1, isEnabled: true }] as any);
    const fgtA = await adminCaller.forwardGroups.test({ groupId: chainFgId }), fgtB: any = await adminCaller.forwardGroups.test({ groupId: chainFgId }); assert.equal(fgtB.pending, fgtA.pending); assert.equal(fgtB.coalesced, true);
    const { task: lgT } = enqueueLookingGlassAgentTask(h1a.id, { method: "ping", target: "1.1.1.1", resolvedAddress: "1.1.1.1", resolvedAddresses: ["1.1.1.1"], family: 4 });
    const hbL = await sendAgent(h1a.agentToken, "/api/agent/heartbeat", { agentVersion: "0.0.10", agentBootId: "boot-idem-1", installationId: instH1, forceReconcile: true });
    assert.ok((hbL.lookingGlassTests || []).some((t: any) => t.taskId === lgT.taskId));
    assert.equal(takeLookingGlassAgentTasks(h1a.id, 4, Date.now() + 1_000).length, 0); assert.equal(takeLookingGlassAgentTasks(h1a.id, 4, Date.now() + 15_000).length, 1);
    await sendAgent(h1a.agentToken, "/api/agent/heartbeat", { agentVersion: "0.0.10", agentBootId: "boot-idem-1", installationId: instH1, ackedTaskIds: [lgT.taskId] }); assert.equal(takeLookingGlassAgentTasks(h1a.id, 4, Date.now() + 30_000).length, 0);
    const uBob = await adminCaller.users.create({ username: "bob-idem", password: "BobPassword123!", name: "Bob", canAddRules: true });
    await adminCaller.users.updateTrafficSettings({ userId: uBob.id, trafficLimit: 50_000, maxRules: 5, maxPorts: 5, canAddRules: true }); await adminCaller.users.setHostPermissions({ userId: uBob.id, hostIds: [h1a.id] });
    const bobRule = await appRouter.createCaller(mkCtx(await db.getUserById(uBob.id)).ctx).rules.create({ name: "Bob-Rule", hostId: h1a.id, forwardType: "gost", protocol: "tcp", sourcePort: 24501, targetIp: "1.1.1.1", targetPort: 443 });
    assert.equal((await agentSignedPost(agentPort, "/api/agent/traffic", h1a.agentToken, { reportId: "", installationId: instH1, stats: [{ ruleId: bobRule.id, bytesIn: 1000, bytesOut: 1000, connections: 1 }] })).status, 400);
    for (const [id, b] of [["R1", 5_000], ["R2", 25_000], ["R1", 5_000]] as const) await sendAgent(h1a.agentToken, "/api/agent/traffic", { reportId: id, installationId: instH1, stats: [{ ruleId: bobRule.id, bytesIn: b, bytesOut: b, connections: 1 }] });
    const bobAfter = await db.getUserById(uBob.id) as any; assert.equal(Number(bobAfter.trafficUsed), 60_000); assert.equal(Boolean(bobAfter.canAddRules), false);
    const cycleB = billingMonthlyBoundary(new Date("2026-07-05T00:00:00Z"), 1);
    assert.equal(await db.resetUserTrafficForCycle(uBob.id, cycleB, new Date("2026-07-05T00:00:00Z")), true);
    const bobRec = await db.getUserById(uBob.id) as any; assert.equal(Number(bobRec.trafficUsed), 0); assert.equal(Boolean(bobRec.canAddRules), true); assert.equal(await db.resetUserTrafficForCycle(uBob.id, cycleB, new Date("2026-07-05T01:00:00Z")), false);
    const cntTcping = async () => Number((await queryRaw<any>(`SELECT COUNT(*) AS c FROM "tcping_stats" WHERE "ruleId" = ?`, [r1a.id]))[0]?.c || 0);
    const beforeT = await cntTcping(), tBody = { force: true, installationId: instH1, results: [{ ruleId: r1a.id, targetIp: "1.1.1.1", targetPort: 8443, latencyMs: 15, isTimeout: false, probeCount: 3, probeSuccesses: 3 }] };
    await sendAgent(h1a.agentToken, "/api/agent/tcping", tBody); await sendAgent(h1a.agentToken, "/api/agent/tcping", tBody); assert.equal((await cntTcping()) - beforeT, 1);
    const jfRule = await adminCaller.rules.create({ name: "JF-Exit-Block-Rule", tunnelId: t1a.id, forwardType: "gost", protocol: "tcp", sourcePort: 24601, targetIp: "8.8.8.8", targetPort: 443 }), maskedId = jfRule.id | 0x0040_0000;
    const pbRes = await sendAgent(h3.agentToken, "/api/agent/protocol-block", { installationId: instH3, ruleId: maskedId, tunnelId: t1a.id, protocol: "http", sourcePort: 24601 });
    assert.equal(pbRes.success, true); assert.equal(pbRes.connectionRejected, true); assert.equal(pbRes.ruleKeptEnabled, true);
    assert.equal((await agentSignedPost(agentPort, "/api/agent/protocol-block", h2.agentToken, { ruleId: maskedId, tunnelId: t1a.id, protocol: "tls", sourcePort: 24601 })).status, 403);
    assert.equal((await adminCaller.rules.delete({ id: r1a.id })).success, true); assert.equal((await adminCaller.rules.delete({ id: r1a.id })).success, true);
  });
});

test("behavioral: ensureDatabaseSchema drops legacy agent_traffic_reports(hostId, producerId) unique indexes and inline constraints", async () => {
  const fx = await openClonedTestDb("jf-behav-legacy-traffic-uniq-");
  try {
    const sqlite = (await import("../dbRuntime")).getSqlite()!;
    const now = Math.floor(Date.now() / 1000);

    // Case 1: Legacy explicit unique indexes with arbitrary names (including colliding with idx_ name)
    sqlite.exec(`DROP TABLE IF EXISTS "agent_traffic_reports"`);
    sqlite.exec(`CREATE TABLE "agent_traffic_reports" ("id" INTEGER PRIMARY KEY AUTOINCREMENT, "hostId" INTEGER NOT NULL, "producerId" TEXT, "reportId" TEXT NOT NULL, "receivedAt" INTEGER NOT NULL DEFAULT (unixepoch()))`);
    sqlite.exec(`CREATE UNIQUE INDEX "uniq_agent_traffic_reports_hostId_reportId" ON "agent_traffic_reports" ("hostId", "reportId")`);
    sqlite.exec(`CREATE UNIQUE INDEX "idx_agent_traffic_reports_hostId_producerId" ON "agent_traffic_reports" ("hostId", "producerId")`);
    sqlite.exec(`CREATE UNIQUE INDEX "legacy_host_producer_uniq" ON "agent_traffic_reports" ("hostId", "producerId")`);
    sqlite.prepare(`INSERT INTO "agent_traffic_reports" ("hostId", "producerId", "reportId", "receivedAt") VALUES (?, ?, ?, ?)`).run(7, "prod-a", "rep-0", now);

    await ensureDatabaseSchema();
    assert.deepEqual(await db.claimAgentTrafficReportsBatch([
      { hostId: 7, producerId: "prod-a", reportId: "rep-1" },
      { hostId: 7, producerId: "prod-a", reportId: "rep-2" },
      { hostId: 7, producerId: "prod-a", reportId: "rep-0" },
    ]), [true, true, false]);

    // Case 2: Legacy inline UNIQUE("hostId", "producerId") table constraint (sqlite_autoindex_*, cannot DROP INDEX)
    sqlite.exec(`DROP TABLE IF EXISTS "agent_traffic_reports"`);
    sqlite.exec(`CREATE TABLE "agent_traffic_reports" ("id" INTEGER PRIMARY KEY AUTOINCREMENT, "hostId" INTEGER NOT NULL, "producerId" TEXT, "reportId" TEXT NOT NULL, "receivedAt" INTEGER NOT NULL DEFAULT (unixepoch()), UNIQUE("hostId", "reportId"), UNIQUE("hostId", "producerId"))`);
    sqlite.prepare(`INSERT INTO "agent_traffic_reports" ("hostId", "producerId", "reportId", "receivedAt") VALUES (?, ?, ?, ?)`).run(9, "prod-inline", "rep-init", now);

    await ensureDatabaseSchema();
    assert.deepEqual(await db.claimAgentTrafficReportsBatch([
      { hostId: 9, producerId: "prod-inline", reportId: "rep-next-1" },
      { hostId: 9, producerId: "prod-inline", reportId: "rep-next-2" },
      { hostId: 9, producerId: "prod-inline", reportId: "rep-init" },
    ]), [true, true, false]);
    // Re-running schema ensure must remain idempotent and preserve rows.
    await ensureDatabaseSchema();
    assert.deepEqual(await db.claimAgentTrafficReportsBatch([
      { hostId: 9, producerId: "prod-inline", reportId: "rep-next-1" },
      { hostId: 9, producerId: "prod-inline", reportId: "rep-next-3" },
    ]), [false, true]);
  } finally { await fx.cleanup(); }
});
