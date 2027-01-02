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
import { allocateGuardBackendPort, buildPortForwardSpec, compileJustForwardDataplanePlan, getHeartbeatFastPathStats, getSteadyHostAuthCachePersistedAt, resetHeartbeatFastPathStats, selectRoutingExitsForTunnel, stableDesiredStateHash, stableStateSignature } from "../agentHeartbeatRoute";
import { runHostOfflineFailoverSweep } from "../scheduler";
import { getAgentEventHeartbeatTimerCount, getAgentEventQueueStats, markHostMetricsWatching, registerAgentEventClient } from "../agentEvents";
import { createBackgroundSummaryCache, dashboardSummaries, operationsSummaries } from "../backgroundSummaryCache";
import { isDashboardSummaryRefreshTimerArmed, startDashboardSummaryRefresh } from "../dashboardSummaryRefresh";
import { resolveChainedPeriodicDownstreamLatency, resolveRuleChainedPlan } from "../ruleChainedTopology";
import { claimAgentInstallation, generateInstallScript } from "../agentRoutes";
import { formatRealmBalance, getForwardProtocolSettings, GOST_MUX_KEEPALIVE_METADATA, gostExitSelector, isIpHashStrategy, needsInternalRealmExitProxy, parseForwardProtocolSettingsValue, planGuardAndBackendProxyProtocol, renderRealmTunnelExitToml } from "../forwardProtocols";
import { updateAgentToolInventory } from "../agentRuntimeState";
import { isLoadBalanceStrategySupported, isTunnelLinkSpeedSupported, JUSTFORWARD_MAX_BACKENDS_PER_RULE, MAX_TUNNEL_EXIT_HOSTS, maxTunnelExitHostsForEngine } from "../../shared/forwardTypes";
import { JUSTFORWARD_REALM_VERSION } from "../../shared/runtimeBuild";
import { installDockerPanelOverlayFromRegistry } from "../dockerSelfUpgrade";
import { AGENT_UPGRADE_REQUEST_TTL_MS, AgentUpgradeRolloutManager, planAgentUpgradeWaves } from "../agentUpgradeRollout";
import { effectiveGithubAcceleratorFromRecord, githubAcceleratorSettingsFromRecord } from "../_core/systemRouter";
import { buildLinkSpeedPlan, enqueueLookingGlassAgentTask, takeLookingGlassAgentTasks } from "../agentDiagTasks";
import { buildTunnelLinkLatencies, clearTunnelRuntimeStatusForHost } from "../linkLatencyState";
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

test("audit regressions [P1-01, P1-02, P2-01..06, P3-01, P3-02, Risk A]: protocol master switch, Realm rate-limit guard, strategy validation, UDP modes, backup ordering & error propagation", async () => {
  // P3-01: Link speed test support aligns strictly with GOST non-reverse-TLS transports.
  for (const m of ["tls", "wss", "tcp", "mtls", "mwss", "mtcp"]) assert.equal(isTunnelLinkSpeedSupported({ mode: m }), true);
  for (const m of ["realm_tcp", "realm_tls", "realm_ws", "realm_wss", "jf_tc_l4", "jf_sockmap"]) assert.equal(isTunnelLinkSpeedSupported({ mode: m }), false);
  assert.equal(isTunnelLinkSpeedSupported({ mode: "tls", connectionDirection: "reverse" }), false);

  // P2-01: Compiler functions reject unsupported strategies instead of silently downgrading to round-robin.
  assert.throws(() => formatRealmBalance("random", 2), /Realm does not support/);
  assert.throws(() => formatRealmBalance("latency", 2), /Realm does not support/);
  assert.throws(() => gostExitSelector("latency"), /GOST does not support/);
  assert.equal(isLoadBalanceStrategySupported("justforward", "latency"), true);
  assert.equal(isLoadBalanceStrategySupported("gost", "latency"), false);
  assert.equal(isLoadBalanceStrategySupported("realm", "random"), false);
  assert.equal(isLoadBalanceStrategySupported("realm", "latency"), false);

  // P2-02 & P2-05: Realm exit TOML emits no_tcp = true for pure UDP and auto_failback = false when requested.
  const realmUdpOnly = renderRealmTunnelExitToml([
    { listenPort: 25001, remoteAddr: "198.51.100.10:51820", noTcp: true, useUdp: true },
    { listenPort: 25002, remoteAddr: "198.51.100.10:443", extraRemotes: ["198.51.100.11:443"], balance: "ha: 1, 1", autoFailback: false, useUdp: false },
  ]);
  assert.match(realmUdpOnly, /id = "jf-exit-25001"[\s\S]*?network = \{ no_tcp = true, use_udp = true \}/);
  assert.match(realmUdpOnly, /id = "jf-exit-25002"[\s\S]*?auto_failback = false/);

  // P2-03 + Risk A & P2-04: JustForward multi-target & local/cross-family UDP routes cleanly to userspace UDP without kernel overlap; >24 backends rejected.
  const jfSingleUdp = compileJustForwardDataplanePlan({ ruleId: 1, tunnelId: 0, sourcePort: 19001, protocol: "udp", targets: [{ resolvedIp: "198.51.100.10", port: 53, addr: "198.51.100.10:53" }], host: { ipv4: "203.0.113.1" }, localHostSelfIps: new Set(["203.0.113.1"]), blockHttp: false, blockSocks: false, blockTls: false, proxyProtocolReceive: false, proxyProtocolSend: false, proxyProtocolVersion: 1, limits: { inMbps: 0, outMbps: 0 }, interfaceName: "", balance: "fallback" });
  assert.equal(jfSingleUdp.userspaceUdp, false); assert.equal(jfSingleUdp.portForward.justforwardUdpMode, undefined); assert.equal(jfSingleUdp.guardRule, null);
  const jfMultiBoth = compileJustForwardDataplanePlan({ ruleId: 2, tunnelId: 0, sourcePort: 19002, protocol: "both", targets: [{ resolvedIp: "198.51.100.10", port: 443, addr: "198.51.100.10:443" }, { resolvedIp: "198.51.100.11", port: 443, addr: "198.51.100.11:443" }], host: { ipv4: "203.0.113.1" }, localHostSelfIps: new Set(["203.0.113.1"]), blockHttp: false, blockSocks: false, blockTls: false, proxyProtocolReceive: false, proxyProtocolSend: false, proxyProtocolVersion: 1, limits: { inMbps: 0, outMbps: 0 }, interfaceName: "", balance: "latency" });
  assert.equal(jfMultiBoth.tcpMode, "tc_l4"); assert.equal(jfMultiBoth.userspaceUdp, true); assert.equal(jfMultiBoth.portForward.justforwardUdpMode, "userspace"); assert.equal(jfMultiBoth.guardRule?.protocol, "udp");
  const jfLoopUdp = compileJustForwardDataplanePlan({ ruleId: 3, tunnelId: 0, sourcePort: 19003, protocol: "udp", targets: [{ resolvedIp: "127.0.0.1", port: 5353, addr: "127.0.0.1:5353" }], host: { ipv4: "203.0.113.1" }, localHostSelfIps: new Set(["203.0.113.1"]), blockHttp: false, blockSocks: false, blockTls: false, proxyProtocolReceive: false, proxyProtocolSend: false, proxyProtocolVersion: 1, limits: { inMbps: 0, outMbps: 0 }, interfaceName: "", balance: "fallback" });
  assert.equal(jfLoopUdp.userspaceUdp, true); assert.equal(jfLoopUdp.portForward.justforwardUdpMode, "userspace"); assert.equal(jfLoopUdp.guardRule?.protocol, "udp");
  const tooManyTargets = Array.from({ length: JUSTFORWARD_MAX_BACKENDS_PER_RULE + 1 }, (_, i) => ({ resolvedIp: `198.51.100.${i + 1}`, port: 443, addr: `198.51.100.${i + 1}:443` }));
  assert.throws(() => compileJustForwardDataplanePlan({ ruleId: 4, tunnelId: 0, sourcePort: 19004, protocol: "tcp", targets: tooManyTargets, host: { ipv4: "203.0.113.1" }, localHostSelfIps: new Set(["203.0.113.1"]), blockHttp: false, blockSocks: false, blockTls: false, proxyProtocolReceive: false, proxyProtocolSend: false, proxyProtocolVersion: 1, limits: { inMbps: 0, outMbps: 0 }, interfaceName: "", balance: "round_robin" }), /exceeds maximum backend count/);
  assert.equal(maxTunnelExitHostsForEngine("justforward"), 24);
  assert.equal(maxTunnelExitHostsForEngine("gost"), 32);
  assert.equal(maxTunnelExitHostsForEngine("realm"), 32);
  assert.equal(MAX_TUNNEL_EXIT_HOSTS, 32);

  // P2-06: Preserves priority order of backupTargets and extraRemotes in state signatures and desired-state hashes.
  const sigBC = stableStateSignature([{ ruleId: 7, listenPort: 20000, backupTargets: [{ targetIp: "1.1.1.1", targetPort: 443 }, { targetIp: "2.2.2.2", targetPort: 443 }] }]);
  const sigCB = stableStateSignature([{ ruleId: 7, listenPort: 20000, backupTargets: [{ targetIp: "2.2.2.2", targetPort: 443 }, { targetIp: "1.1.1.1", targetPort: 443 }] }]);
  assert.notEqual(sigBC, sigCB);
  const hashBC = stableDesiredStateHash([{ op: "apply", ruleId: 7, portForward: { extraRemotes: ["1.1.1.1:443", "2.2.2.2:443"] } }]);
  const hashCB = stableDesiredStateHash([{ op: "apply", ruleId: 7, portForward: { extraRemotes: ["2.2.2.2:443", "1.1.1.1:443"] } }]);
  assert.notEqual(hashBC, hashCB);

  // P3-02: Unknown tools, corrupted forwardProtocols JSON, and exhausted guard port pool throw explicit errors.
  assert.throws(() => buildPortForwardSpec({ ruleId: 1, tool: "unknown_tool", listenPort: 8080, targetHost: "1.1.1.1", targetPort: 443 }), /Unsupported forwarding tool/);
  assert.throws(() => parseForwardProtocolSettingsValue("{broken-json"), /Invalid forwardProtocols JSON/);
  assert.throws(() => parseForwardProtocolSettingsValue("[]"), /expected JSON object/);
  const fullPool = new Set<number>(Array.from({ length: 20_000 }, (_, i) => 40_000 + i));
  assert.throws(() => allocateGuardBackendPort(1, fullPool), /No available local guard backend port/);

  // Full DB + heartbeat end-to-end verification for P1-01, P1-02, P2-01, P2-04, P2-05, P2-06, P3-02.
  await withAdminEnv("jf-audit-regressions-", { withAgentServer: true }, async ({ adminCaller, agentPort, sendAgent }) => {
    const entry = await adminCaller.hosts.create({ name: "Audit-Entry", ip: "198.51.100.1", portRangeStart: 10000, portRangeEnd: 35000 });
    const exit = await adminCaller.hosts.create({ name: "Audit-Exit", ip: "198.51.100.2", portRangeStart: 10000, portRangeEnd: 35000 });
    const now = Date.now(), eInst = "a".repeat(64), xInst = "b".repeat(64);
    await registerAgent(sendAgent, entry, eInst); await registerAgent(sendAgent, exit, xInst);
    for (const hid of [entry.id, exit.id]) updateAgentToolInventory(hid, { justforward: true, gost: true, realm: true }, now, now);

    // P2-01 API validation on tunnels and rules
    await assert.rejects(() => adminCaller.tunnels.create({ name: "Bad-GOST-Lat", mode: "tls", entryHostIds: [entry.id], exitHostIds: [exit.id], loadBalanceStrategy: "latency" }), /GOST.*延迟自适应/);
    await assert.rejects(() => adminCaller.tunnels.create({ name: "Bad-Realm-Rand", mode: "realm_tcp", entryHostIds: [entry.id], exitHostIds: [exit.id], loadBalanceStrategy: "random" }), /Realm.*随机模式/);
    await assert.rejects(() => adminCaller.tunnels.create({ name: "Bad-Realm-Lat", mode: "realm_tcp", entryHostIds: [entry.id], exitHostIds: [exit.id], loadBalanceStrategy: "latency" }), /Realm.*延迟自适应/);
    await assert.rejects(() => adminCaller.rules.create({ name: "Bad-Realm-Rule-Rand", hostId: entry.id, forwardType: "realm", protocol: "tcp", sourcePort: 18101, targetIp: "1.1.1.1", targetPort: 443, failoverEnabled: true, failoverStrategy: "random", failoverTargets: [{ targetIp: "1.0.0.1", targetPort: 443 }] }), /Realm.*随机模式/);
    await assert.rejects(() => adminCaller.rules.create({ name: "Bad-GOST-Rule-Lat", hostId: entry.id, forwardType: "gost", protocol: "tcp", sourcePort: 18102, targetIp: "1.1.1.1", targetPort: 443, failoverEnabled: true, failoverStrategy: "latency", failoverTargets: [{ targetIp: "1.0.0.1", targetPort: 443 }] }), /GOST.*延迟自适应/);

    // P2-04: Reject >24 exit hosts on tunnels.create
    const extraExits = await Promise.all(Array.from({ length: 24 }, (_, i) => adminCaller.hosts.create({ name: `Audit-X-${i}`, ip: `198.51.100.${10 + i}`, portRangeStart: 10000, portRangeEnd: 35000 })));
    for (const h of extraExits) updateAgentToolInventory(h.id, { justforward: true, gost: true, realm: true }, now, now);
    await assert.rejects(() => adminCaller.tunnels.create({ name: "TooManyExits", mode: "jf_tc_l4", entryHostIds: [entry.id], exitHostIds: [exit.id, ...extraExits.map((h) => h.id)], loadBalanceStrategy: "round_robin" }));
    const tun24 = await adminCaller.tunnels.create({ name: "Exact24Exits", mode: "jf_tc_l4", entryHostIds: [entry.id], exitHostIds: extraExits.map((h) => h.id), loadBalanceStrategy: "round_robin" });
    assert.ok(tun24.id > 0);
    await adminCaller.tunnels.delete({ id: tun24.id, confirmRules: true });

    // Seed direct + tunnel rules for P1-01, P1-02, P2-05, P2-06
    const gostTun = await adminCaller.tunnels.create({ name: "A-GOST", mode: "tls", entryHostIds: [entry.id], exitHostIds: [exit.id] });
    const realmTun = await adminCaller.tunnels.create({ name: "A-RealmTCP", mode: "realm_tcp", entryHostIds: [entry.id], exitHostIds: [exit.id], rateLimitMbps: 80 });
    const jfTun = await adminCaller.tunnels.create({ name: "A-JF", mode: "jf_tc_l4", entryHostIds: [entry.id], exitHostIds: [exit.id] });

    const rRealmDirectTcp = await adminCaller.rules.create({ name: "R-Direct-TCP-Lim", hostId: entry.id, forwardType: "realm", protocol: "tcp", sourcePort: 18201, targetIp: "1.1.1.1", targetPort: 443, rateLimitMbps: 100, failoverEnabled: true, failoverStrategy: "fallback", failoverTargets: [{ targetIp: "1.0.0.1", targetPort: 443 }], autoFailback: false });
    const rRealmDirectUdp = await adminCaller.rules.create({ name: "R-Direct-UDP-Lim", hostId: entry.id, forwardType: "realm", protocol: "udp", sourcePort: 18202, targetIp: "1.1.1.1", targetPort: 53, rateLimitMbps: 50, failoverEnabled: true, failoverStrategy: "round_robin", failoverTargets: [{ targetIp: "1.0.0.1", targetPort: 53 }] });
    const rRealmTunTcp = await adminCaller.rules.create({ name: "R-Tun-TCP", tunnelId: realmTun.id, forwardType: "gost", protocol: "tcp", sourcePort: 18203, targetIp: "8.8.8.8", targetPort: 443 });
    const rRealmTunUdp = await adminCaller.rules.create({ name: "R-Tun-UDP", tunnelId: realmTun.id, forwardType: "gost", protocol: "udp", sourcePort: 18204, targetIp: "8.8.4.4", targetPort: 51820 });
    const rRealmTunBoth = await adminCaller.rules.create({ name: "R-Tun-Both", tunnelId: realmTun.id, forwardType: "gost", protocol: "both", sourcePort: 18205, targetIp: "9.9.9.9", targetPort: 8443 });
    const rGostTun = await adminCaller.rules.create({ name: "G-Tun-Rule", tunnelId: gostTun.id, forwardType: "gost", protocol: "tcp", sourcePort: 18206, targetIp: "1.1.1.1", targetPort: 443 });
    const rJfTun = await adminCaller.rules.create({ name: "JF-Tun-Rule", tunnelId: jfTun.id, forwardType: "gost", protocol: "both", sourcePort: 18207, targetIp: "127.0.0.1", targetPort: 9001, failoverEnabled: true, failoverStrategy: "fallback", failoverTargets: [{ targetIp: "127.0.0.1", targetPort: 9002 }, { targetIp: "127.0.0.1", targetPort: 9003 }] });
    const rGostDirect = await adminCaller.rules.create({ name: "G-Direct", hostId: entry.id, forwardType: "gost", protocol: "tcp", sourcePort: 18208, targetIp: "1.1.1.1", targetPort: 80 });

    const hbEntry1 = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-a-1", installationId: eInst, forceReconcile: true });
    const hbExit1 = await sendAgent(exit.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-x-1", installationId: xInst, forceReconcile: true });

    // P1-02: Realm direct (TCP + pure UDP) & Realm tunnel (TCP + pure UDP + both) ALL run through Guard with rate limits even with blockHttp/Socks/Tls OFF.
    for (const [rid, expProto, expBps] of [[rRealmDirectTcp.id, "tcp", 100 * 125_000], [rRealmDirectUdp.id, "udp", 50 * 125_000], [rRealmTunTcp.id, "tcp", 80 * 125_000], [rRealmTunUdp.id, "udp", 80 * 125_000], [rRealmTunBoth.id, "both", 80 * 125_000]] as const) {
      const g = (hbEntry1.guardRules || []).find((x: any) => Number(x.ruleId) === rid);
      assert.ok(g, `expected guard rule for rate-limited Realm rule ${rid}`);
      assert.equal(g.backendForwardType, "realm");
      assert.equal(g.protocol, expProto);
      assert.equal(g.limitIn, expBps); assert.equal(g.limitOut, expBps);
      assert.ok(g.backendPort >= 40_000 && g.backendPort < 60_000);
      if (expProto === "udp") { assert.equal(g.proxyProtocolSend, false); assert.equal(g.blockHttp, false); }
      const act = (hbEntry1.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === rid);
      assert.equal(act?.portForward?.listenPort, g.backendPort);
      assert.equal(act?.portForward?.bindIp, "127.0.0.1");
    }
    // P2-02: autoFailback: false propagated on direct Realm PortForwardSpec
    const actDirectTcp = (hbEntry1.desiredState?.actions || []).find((a: any) => a.op === "apply" && a.ruleId === rRealmDirectTcp.id);
    assert.equal(actDirectTcp?.portForward?.autoFailback, false);

    // P2-05: Realm tunnel exit TOML sets no_tcp = true ONLY for pure UDP rule, TCP-only has use_udp = false, both has use_udp = true without no_tcp = true.
    const exitRealmSync = (hbExit1.desiredState?.actions || []).find((a: any) => a.forwardType === "realm-tunnel-sync");
    const exitToml = Buffer.from(exitRealmSync.managedConfigs[0].contentBase64, "base64").toString("utf8");
    const [pTcp, pUdp, pBoth] = await Promise.all([rRealmTunTcp.id, rRealmTunUdp.id, rRealmTunBoth.id].map(async (id) => Number((await db.getForwardRuleById(id))!.tunnelExitPort)));
    const epBlock = (toml: string, p: number) => toml.split("[[endpoints]]").find((b) => b.includes(`id = "jf-exit-${p}"`)) || "";
    assert.match(epBlock(exitToml, pTcp), /use_udp = false/); assert.doesNotMatch(epBlock(exitToml, pTcp), /no_tcp = true/);
    assert.match(epBlock(exitToml, pUdp), /no_tcp = true, use_udp = true/);
    assert.match(epBlock(exitToml, pBoth), /use_udp = true/); assert.doesNotMatch(epBlock(exitToml, pBoth), /no_tcp = true/);

    // P2-06: Swapping backup target order B,C -> C,B changes guardRules signature and delivers updated guardRules even when Agent passes cached stateSignatures!
    const exitGuard1 = (hbExit1.guardRules || []).find((g: any) => Number(g.ruleId) === (0x0040_0000 | rJfTun.id));
    assert.deepEqual(exitGuard1?.backupTargets, [{ targetIp: "127.0.0.1", targetPort: 9002 }, { targetIp: "127.0.0.1", targetPort: 9003 }]);
    await adminCaller.rules.update({ id: rJfTun.id, failoverTargets: [{ targetIp: "127.0.0.1", targetPort: 9003 }, { targetIp: "127.0.0.1", targetPort: 9002 }] });
    const hbExitSwapped = await sendAgent(exit.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-x-1", installationId: xInst, forceReconcile: true, stateSignatures: hbExit1.stateSignatures });
    assert.notEqual(hbExitSwapped.stateSignatures?.guardRules, hbExit1.stateSignatures?.guardRules, "swapped backup order must change guardRules signature");
    assert.equal(hbExitSwapped.runningRules, undefined, "unchanged section must still be omitted by stateSignatures dedup");
    assert.ok(Array.isArray(hbExitSwapped.guardRules), "swapped backup order must resend guardRules");
    const exitGuard2 = (hbExitSwapped.guardRules || []).find((g: any) => Number(g.ruleId) === (0x0040_0000 | rJfTun.id));
    assert.deepEqual(exitGuard2?.backupTargets, [{ targetIp: "127.0.0.1", targetPort: 9003 }, { targetIp: "127.0.0.1", targetPort: 9002 }]);

    // P1-01: Disabling protocols via forwardProtocols master switch stops existing direct + tunnel entry + tunnel exit rules while keeping enabled ones running!
    await adminCaller.system.updateSettings({ forwardProtocols: { realm: false, realm_tcp: false, jf_tc_l4: false, tls: false } });
    const hbEntryOff = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-a-1", installationId: eInst, forceReconcile: true });
    const hbExitOff = await sendAgent(exit.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-x-1", installationId: xInst, forceReconcile: true });
    const runningIdsOff = new Set((hbEntryOff.runningRules || []).map((r: any) => Number(r.ruleId)));
    assert.equal(runningIdsOff.has(rGostDirect.id), true, "enabled direct gost must stay running");
    for (const disId of [rRealmDirectTcp.id, rRealmDirectUdp.id, rRealmTunTcp.id, rRealmTunUdp.id, rRealmTunBoth.id, rGostTun.id, rJfTun.id]) {
      assert.equal(runningIdsOff.has(disId), false, `disabled rule ${disId} must not run`);
    }
    const exitRealmTomlOff = Buffer.from((hbExitOff.desiredState?.actions || []).find((a: any) => a.forwardType === "realm-tunnel-sync").managedConfigs[0].contentBase64, "base64").toString("utf8");
    assert.equal(exitRealmTomlOff.includes("[[endpoints]]"), false, "disabled realm_tcp must clear exit TOML");
    assert.equal(parseGostCfg(hbExitOff, 1).services.length, 0, "disabled tls must clear GOST exit services");
    assert.equal((hbExitOff.desiredState?.actions || []).some((a: any) => a.forwardType === "justforward-tunnel-probe" || (a.forwardType === "justforward" && a.ruleId >= 0x0040_0000)), false, "disabled jf_tc_l4 must clear exit probes & rules");

    // Re-enabling restores them
    await adminCaller.system.updateSettings({ forwardProtocols: { realm: true, realm_tcp: true, jf_tc_l4: true, tls: true } });
    const hbEntryOn = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-a-1", installationId: eInst, forceReconcile: true });
    assert.equal((hbEntryOn.runningRules || []).some((r: any) => Number(r.ruleId) === rRealmDirectTcp.id), true);
    assert.equal((hbEntryOn.runningRules || []).some((r: any) => Number(r.ruleId) === rJfTun.id), true);

    // P3-02: Corrupted forwardProtocols JSON causes getForwardProtocolSettings() & heartbeat to fail instead of treating all protocols enabled.
    await db.setSetting("forwardProtocols", "{corrupt-json");
    await assert.rejects(() => getForwardProtocolSettings(), /Invalid forwardProtocols JSON/);
    const corruptHb = await agentSignedPost(agentPort, "/api/agent/heartbeat", entry.agentToken, { agentVersion: "2.2.210", agentBootId: "boot-a-1", installationId: eInst, forceReconcile: true });
    assert.equal(corruptHb.status, 500);
    await db.setSetting("forwardProtocols", JSON.stringify({ gost: true, realm: true, justforward: true, tls: true, realm_tcp: true, jf_tc_l4: true }));

    // P3-02: Unknown forwardType on an active rule causes heartbeat to fail instead of substituting GOST.
    await executeRaw(`UPDATE "forward_rules" SET "forwardType" = ? WHERE "id" = ?`, ["bogus_tool", rGostDirect.id]);
    const badFtHb = await agentSignedPost(agentPort, "/api/agent/heartbeat", entry.agentToken, { agentVersion: "2.2.210", agentBootId: "boot-a-1", installationId: eInst, forceReconcile: true });
    assert.equal(badFtHb.status, 500);
    await executeRaw(`UPDATE "forward_rules" SET "forwardType" = ? WHERE "id" = ?`, ["gost", rGostDirect.id]);

    // P2-01: Updating a Port Forward Group's forwardType rejects when an existing template rule uses an unsupported LB strategy.
    const jfGrp = await adminCaller.forwardGroups.create({ name: "P201-JF-Grp", groupMode: "port", groupType: "host", forwardType: "justforward", members: [{ memberType: "host", hostId: entry.id }] });
    const jfGrpRule = await adminCaller.rules.create({ name: "P201-Lat-Tpl", forwardGroupId: jfGrp.id, protocol: "tcp", sourcePort: 18290, targetIp: "198.51.100.10", targetPort: 443, failoverEnabled: true, failoverStrategy: "latency", failoverTargets: [{ targetIp: "198.51.100.11", targetPort: 443 }] });
    await assert.rejects(() => adminCaller.forwardGroups.updateFields({ id: jfGrp.id, forwardType: "realm" }), /延迟自适应.*Realm/);
    await assert.rejects(() => adminCaller.forwardGroups.updateFields({ id: jfGrp.id, forwardType: "gost" }), /延迟自适应.*GOST/);
    await adminCaller.rules.delete({ id: jfGrpRule.id });
    await adminCaller.forwardGroups.delete({ id: jfGrp.id, confirmRules: true });

    // P2-04 / R1 / R6: Oversized (>24 targets) active JustForward rule is quarantined (never silently truncated, emits remove if running, does not brick unrelated host rules), and compileJustForwardDataplanePlan throws explicitly.
    const rJfDirect = await adminCaller.rules.create({ name: "JF-Direct-Cap", hostId: entry.id, forwardType: "justforward", protocol: "tcp", sourcePort: 18291, targetIp: "198.51.100.1", targetPort: 443 });
    const manyTargets = JSON.stringify(Array.from({ length: 24 }, (_, idx) => ({ targetIp: `198.51.100.${idx + 2}`, targetPort: 443 })));
    await executeRaw(`UPDATE "forward_rules" SET "failoverEnabled" = 1, "failoverTargets" = ?, "isRunning" = 1 WHERE "id" = ?`, [manyTargets, rJfDirect.id]);
    const bigActiveHb = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-a-1", installationId: eInst, forceReconcile: true });
    assert.equal((bigActiveHb.runningRules || []).some((r: any) => Number(r.ruleId) === rJfDirect.id), false, "active >24 backend JustForward rule must be quarantined, not silently truncated");
    assert.ok((bigActiveHb.desiredState?.actions || []).some((a: any) => a.op === "remove" && Number(a.ruleId) === rJfDirect.id), "previously running >24 backend JustForward rule must emit remove when quarantined");
    assert.ok((bigActiveHb.runningRules || []).some((r: any) => Number(r.ruleId) === rGostDirect.id), "unrelated rule on same host must remain delivered when >24 backend JustForward rule is quarantined");
    await executeRaw(`UPDATE "forward_rules" SET "isEnabled" = 0 WHERE "id" = ?`, [rJfDirect.id]);
    const bigDisabledHb = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-a-1", installationId: eInst, forceReconcile: true });
    assert.ok((bigDisabledHb.desiredState?.actions || []).some((a: any) => a.op === "remove" && Number(a.ruleId) === rJfDirect.id), "disabled >24 backend JustForward rule must emit remove instead of crashing heartbeat");
    await executeRaw(`DELETE FROM "forward_rules" WHERE "id" = ?`, [rJfDirect.id]);

    // P3-02: Unknown tunnel mode on an enabled tunnel causes heartbeat to fail on entry AND exit instead of falling back to TLS.
    await executeRaw(`UPDATE "tunnels" SET "mode" = ? WHERE "id" = ?`, ["bogus_mode", gostTun.id]);
    const badModeEntry = await agentSignedPost(agentPort, "/api/agent/heartbeat", entry.agentToken, { agentVersion: "2.2.210", agentBootId: "boot-a-1", installationId: eInst, forceReconcile: true });
    const badModeExit = await agentSignedPost(agentPort, "/api/agent/heartbeat", exit.agentToken, { agentVersion: "2.2.210", agentBootId: "boot-x-1", installationId: xInst, forceReconcile: true });
    assert.equal(badModeEntry.status, 500);
    assert.equal(badModeExit.status, 500);
    await executeRaw(`UPDATE "tunnels" SET "mode" = ? WHERE "id" = ?`, ["tls", gostTun.id]);

    // P3-02: Failure in getUsersRuntimeLimitsByIds propagates HTTP 500 instead of silently dropping user rate/connection limits.
    await executeRaw(`ALTER TABLE "users" DROP COLUMN "maxConnections"`);
    const badLimitsHb = await agentSignedPost(agentPort, "/api/agent/heartbeat", entry.agentToken, { agentVersion: "2.2.210", agentBootId: "boot-a-1", installationId: eInst, forceReconcile: true });
    assert.equal(badLimitsHb.status, 500, "DB failure on user runtime limits query must propagate HTTP 500");
  });
});

test("recheck audit regressions [R1, R3, R4, R5, R6, R8]: legacy isolation & disable, Realm version upgrade check, UDP ip_hash under rate-limit, shared runtime per-port status, engine-scoped exit caps & apply validation", async () => {
  // R3: install-agent.sh rejects old 2.9.6-justforward.3 binary and upgrades to JUSTFORWARD_REALM_VERSION (2.9.6-justforward.4).
  await withTempDir("jf-r3-realm-upg-", async (tmpDir) => {
    const libPath = path.join(tmpDir, "lib.sh"), realmBin = path.join(tmpDir, "realm");
    fs.writeFileSync(libPath, `JUSTFORWARD_INSTALLER_LIB_ONLY=1\n. "${path.resolve(process.cwd(), "scripts/install-agent.sh")}"\n`, "utf8");
    const makeFakeRealm = (ver: string) => `#!/bin/sh\ncase "$1" in\n  -v|--version) echo "justforward-realm ${ver} (test)" ;;\n  -h|--help) echo "Usage: realm -c <CONFIG> --api-unix <SOCK>" ;;\nesac\n`;
    fs.writeFileSync(realmBin, makeFakeRealm("2.9.6-justforward.3"), { mode: 0o755 });
    const newRealmScript = Buffer.from(makeFakeRealm(JUSTFORWARD_REALM_VERSION), "utf8");
    const arch = execFileSync("uname", ["-m"], { encoding: "utf8" }).trim();
    const mappedArch = arch === "aarch64" || arch === "arm64" ? "arm64" : "amd64";
    const asset = `realm-${mappedArch}`, sums = `${crypto.createHash("sha256").update(newRealmScript).digest("hex")}  ${asset}\n`;
    let downloadedNew = 0;
    const srv = await listenTemp((req, res) => {
      if ((req.url || "").endsWith("/SHA256SUMS")) { res.writeHead(200); res.end(sums); return; }
      if ((req.url || "").endsWith(`/${asset}`)) { downloadedNew++; res.writeHead(200); res.end(newRealmScript); return; }
      res.writeHead(404); res.end();
    });
    try {
      // Old 2.9.6-justforward.3 must NOT pass realm_self_check and install_realm must replace it with 2.9.6-justforward.4
      await assert.rejects(() => execFileAsync("sh", ["-eu", "-c", `. "${libPath}"\nrealm_self_check "${realmBin}"`]));
      await execFileAsync("sh", ["-eu", "-c", `. "${libPath}"\nelf_binary_healthy() { return 0; }\nGITHUB_REPO="http://127.0.0.1:${srv.port}"\nRELEASE_VERSION="0.1.0"\nFALLBACK_RELEASE_VERSION=""\nREALM_BIN="${realmBin}"\ninstall_realm`]);
      assert.equal(downloadedNew, 1, "install_realm must download new realm binary instead of skipping old 2.9.6-justforward.3");
      const outVer = execFileSync(realmBin, ["-v"], { encoding: "utf8" });
      assert.ok(outVer.includes(`justforward-realm ${JUSTFORWARD_REALM_VERSION} `), `expected upgraded realm version, got: ${outVer}`);
      // Second run with upgraded binary skips download
      await execFileAsync("sh", ["-eu", "-c", `. "${libPath}"\nelf_binary_healthy() { return 0; }\nGITHUB_REPO="http://127.0.0.1:${srv.port}"\nRELEASE_VERSION="0.1.0"\nFALLBACK_RELEASE_VERSION=""\nREALM_BIN="${realmBin}"\ninstall_realm`]);
      assert.equal(downloadedNew, 1, "second install_realm with already-upgraded binary should skip");
    } finally { await closeServer(srv.server); }
  });

  await withAdminEnv("jf-recheck-r1-r8-", { withAgentServer: true }, async ({ adminCaller, agentPort, sendAgent }) => {
    const entry = await adminCaller.hosts.create({ name: "RC-Entry", ip: "198.51.100.1", portRangeStart: 10000, portRangeEnd: 50000 });
    const exitA = await adminCaller.hosts.create({ name: "RC-Exit-A", ip: "198.51.100.2", portRangeStart: 10000, portRangeEnd: 50000 });
    const exitB = await adminCaller.hosts.create({ name: "RC-Exit-B", ip: "198.51.100.3", portRangeStart: 10000, portRangeEnd: 50000 });
    const now = Date.now(), eInst = "a".repeat(64), aInst = "b".repeat(64), bInst = "c".repeat(64);
    await registerAgent(sendAgent, entry, eInst); await registerAgent(sendAgent, exitA, aInst); await registerAgent(sendAgent, exitB, bInst);
    for (const hid of [entry.id, exitA.id, exitB.id]) updateAgentToolInventory(hid, { justforward: true, gost: true, realm: true }, now, now);

    // R1: Same host holds BOTH an enabled legacy unsupported-strategy rule/tunnel AND a normal rule.
    const normalRule = await adminCaller.rules.create({ name: "R1-Normal", hostId: entry.id, forwardType: "gost", protocol: "tcp", sourcePort: 21001, targetIp: "1.1.1.1", targetPort: 443 });
    const legacyRealmRule = await adminCaller.rules.create({ name: "R1-Legacy-Realm", hostId: entry.id, forwardType: "realm", protocol: "tcp", sourcePort: 21002, targetIp: "1.1.1.1", targetPort: 80, failoverEnabled: true, failoverStrategy: "fallback", failoverTargets: [{ targetIp: "1.0.0.1", targetPort: 80 }] });
    await executeRaw(`UPDATE "forward_rules" SET "failoverStrategy" = 'random', "isRunning" = 1 WHERE "id" = ?`, [legacyRealmRule.id]);
    const legacyGostTun = await adminCaller.tunnels.create({ name: "R1-Legacy-GOST-Tun", mode: "tls", entryHostIds: [entry.id], exitHostIds: [exitA.id, exitB.id], loadBalanceStrategy: "round_robin" });
    const legacyTunRule = await adminCaller.rules.create({ name: "R1-Legacy-Tun-Rule", tunnelId: legacyGostTun.id, forwardType: "gost", protocol: "tcp", sourcePort: 21003, targetIp: "8.8.8.8", targetPort: 443, failoverEnabled: true, failoverStrategy: "fallback", failoverTargets: [{ targetIp: "8.8.4.4", targetPort: 443 }] });
    await executeRaw(`UPDATE "tunnels" SET "loadBalanceStrategy" = 'latency' WHERE "id" = ?`, [legacyGostTun.id]);
    await executeRaw(`UPDATE "forward_rules" SET "failoverStrategy" = 'latency', "isRunning" = 1 WHERE "id" = ?`, [legacyTunRule.id]);

    // Pre-release audit lists both incompatible records without silently rewriting them.
    const auditList = await db.listIncompatibleLegacyForwardConfigs();
    assert.ok(auditList.some((x) => x.kind === "rule" && x.id === legacyRealmRule.id && x.strategy === "random"), "audit must list incompatible Realm rule");
    assert.ok(auditList.some((x) => x.kind === "tunnel" && x.id === legacyGostTun.id && x.strategy === "latency"), "audit must list incompatible GOST tunnel");
    assert.ok(auditList.some((x) => x.kind === "rule" && x.id === legacyTunRule.id && x.strategy === "latency"), "audit must list incompatible GOST tunnel rule");

    // Host heartbeat MUST succeed (HTTP 200), deliver normalRule, quarantine legacy rules (NOT downgrade to round_robin!), and emit remove for previously-running quarantined rules.
    const hbR1 = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-r1", installationId: eInst, forceReconcile: true });
    assert.ok((hbR1.runningRules || []).some((r: any) => Number(r.ruleId) === normalRule.id), "unrelated normal rule must still be delivered");
    assert.equal((hbR1.runningRules || []).some((r: any) => Number(r.ruleId) === legacyRealmRule.id), false, "incompatible Realm rule must NOT be silently downgraded & run");
    assert.equal((hbR1.runningRules || []).some((r: any) => Number(r.ruleId) === legacyTunRule.id), false, "incompatible GOST tunnel rule must NOT be silently downgraded & run");
    assert.ok((hbR1.desiredState?.actions || []).some((a: any) => a.op === "remove" && Number(a.ruleId) === legacyRealmRule.id), "previously running incompatible Realm rule must emit remove");
    assert.equal((await db.getForwardRuleById(legacyRealmRule.id))?.failoverStrategy, "random", "strategy in DB must NOT be silently replaced");

    // Normal rule modification works while incompatible configs are still present, AND disabling incompatible tunnel & rule succeeds directly!
    await adminCaller.rules.update({ id: normalRule.id, targetPort: 8443 });
    const hbR1Mod = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-r1", installationId: eInst, forceReconcile: true });
    assert.equal((hbR1Mod.runningRules || []).find((r: any) => Number(r.ruleId) === normalRule.id)?.targetPort, 8443);
    await adminCaller.tunnels.update({ id: legacyGostTun.id, isEnabled: false });
    assert.equal((await db.getTunnelById(legacyGostTun.id))?.isEnabled, false, "disabling incompatible tunnel must succeed even with incompatible child rule");
    await adminCaller.rules.update({ id: legacyRealmRule.id, isEnabled: false });
    assert.equal((await db.getForwardRuleById(legacyRealmRule.id))?.isEnabled, false, "disabling incompatible rule via rules.update must succeed");
    await adminCaller.rules.delete({ id: legacyRealmRule.id });
    await adminCaller.tunnels.delete({ id: legacyGostTun.id, confirmRules: true });
    await adminCaller.rules.delete({ id: normalRule.id });

    // R4: Rate-limited Realm multi-target UDP / both (direct & multi-exit realm_tcp tunnel) preserves real client IP hashing directly in Guard (no 127.0.0.1 loopback hop!).
    const r4DirectUdp = await adminCaller.rules.create({ name: "R4-Direct-UDP-Hash", hostId: entry.id, forwardType: "realm", protocol: "udp", sourcePort: 22001, targetIp: "198.51.100.50", targetPort: 5300, rateLimitMbps: 50, failoverEnabled: true, failoverStrategy: "ip_hash", failoverTargets: [{ targetIp: "198.51.100.51", targetPort: 5300 }] });
    const r4DirectBoth = await adminCaller.rules.create({ name: "R4-Direct-Both-Hash", hostId: entry.id, forwardType: "realm", protocol: "both", sourcePort: 22002, targetIp: "198.51.100.52", targetPort: 5301, rateLimitMbps: 60, failoverEnabled: true, failoverStrategy: "ip_hash", failoverTargets: [{ targetIp: "198.51.100.53", targetPort: 5301 }] });
    const r4RealmTun = await adminCaller.tunnels.create({ name: "R4-RealmTCP-MultiExit-Hash", mode: "realm_tcp", entryHostIds: [entry.id], exitHostIds: [exitA.id, exitB.id], loadBalanceStrategy: "ip_hash", rateLimitMbps: 70 });
    const r4TunUdp = await adminCaller.rules.create({ name: "R4-Tun-UDP", tunnelId: r4RealmTun.id, forwardType: "gost", protocol: "udp", sourcePort: 22003, targetIp: "8.8.8.8", targetPort: 53 });
    const r4TunBoth = await adminCaller.rules.create({ name: "R4-Tun-Both", tunnelId: r4RealmTun.id, forwardType: "gost", protocol: "both", sourcePort: 22004, targetIp: "8.8.4.4", targetPort: 443 });

    const hbR4 = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-r4", installationId: eInst, forceReconcile: true });
    for (const [rid, expProto, expBps] of [[r4DirectUdp.id, "udp", 50 * 125_000], [r4DirectBoth.id, "both", 60 * 125_000], [r4TunUdp.id, "udp", 70 * 125_000], [r4TunBoth.id, "both", 70 * 125_000]] as const) {
      const g = (hbR4.guardRules || []).find((x: any) => Number(x.ruleId) === rid);
      assert.ok(g, `R4 expected direct Guard rule for ${rid}`);
      assert.equal(g.backendPort, 0, `R4 rule ${rid} must NOT bounce UDP ip_hash through 127.0.0.1 loopback Realm`);
      assert.equal(g.backendForwardType, "");
      assert.notEqual(g.targetIp, "127.0.0.1");
      assert.equal(g.balance, "ip_hash");
      assert.equal(g.protocol, expProto);
      assert.equal(g.limitIn, expBps); assert.equal(g.limitOut, expBps);
      assert.ok(Array.isArray(g.backupTargets) && g.backupTargets.length === 1, `R4 rule ${rid} must carry backupTargets directly`);
      const act = (hbR4.desiredState?.actions || []).find((a: any) => a.op === "apply" && Number(a.ruleId) === rid);
      assert.equal(act?.forwardType, "guard");
      assert.equal(act?.portForward, undefined);
    }
    // Turning rate limit OFF on r4DirectUdp switches cleanly back to Realm iphash without Guard
    await adminCaller.rules.update({ id: r4DirectUdp.id, rateLimitMbps: 0 });
    const hbR4Off = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-r4", installationId: eInst, forceReconcile: true });
    assert.equal((hbR4Off.guardRules || []).some((x: any) => Number(x.ruleId) === r4DirectUdp.id), false);
    const actR4Off = (hbR4Off.desiredState?.actions || []).find((a: any) => a.op === "apply" && Number(a.ruleId) === r4DirectUdp.id);
    assert.equal(actR4Off?.forwardType, "realm");
    assert.equal(actR4Off?.portForward?.balance, "iphash: 1, 1");
    await adminCaller.rules.delete({ id: r4DirectUdp.id });
    await adminCaller.rules.delete({ id: r4DirectBoth.id });
    await adminCaller.tunnels.delete({ id: r4RealmTun.id, confirmRules: true });

    // R5: Same-engine tunnels on one exit host: disabling one protocol must NOT mark it running; empty sync must NOT mark last tunnel running; single-port failure must NOT fail healthy sibling tunnel.
    const r5Tls = await adminCaller.tunnels.create({ name: "R5-GOST-TLS", mode: "tls", entryHostIds: [entry.id], exitHostIds: [exitA.id] });
    const r5Wss = await adminCaller.tunnels.create({ name: "R5-GOST-WSS", mode: "wss", entryHostIds: [entry.id], exitHostIds: [exitA.id] });
    const r5RealmTls = await adminCaller.tunnels.create({ name: "R5-Realm-TLS", mode: "realm_tls", entryHostIds: [entry.id], exitHostIds: [exitA.id] });
    const r5RealmTcp = await adminCaller.tunnels.create({ name: "R5-Realm-TCP", mode: "realm_tcp", entryHostIds: [entry.id], exitHostIds: [exitA.id] });
    const hbExitR5All = await sendAgent(exitA.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-r5", installationId: aInst, forceReconcile: true });
    const gsAll = hbExitR5All.desiredState.actions.find((a: any) => a.forwardType === "gost-runtime-sync");
    const rsAll = hbExitR5All.desiredState.actions.find((a: any) => a.forwardType === "realm-tunnel-sync");
    // Both ports ready initially
    await sendAgent(exitA.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "gost-runtime-sync", isRunning: true, readyPorts: [r5Tls.listenPort, r5Wss.listenPort], issuedAt: gsAll.issuedAt, installationId: aInst });
    await sendAgent(exitA.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "realm-tunnel-sync", isRunning: true, readyPorts: [r5RealmTls.listenPort, r5RealmTcp.listenPort], issuedAt: rsAll.issuedAt, installationId: aInst });
    assert.equal((await db.getTunnelById(r5Tls.id))?.isRunning, true);
    assert.equal((await db.getTunnelById(r5Wss.id))?.isRunning, true);
    assert.equal((await db.getTunnelById(r5RealmTls.id))?.isRunning, true);
    assert.equal((await db.getTunnelById(r5RealmTcp.id))?.isRunning, true);

    // Partial bind failure on shared process (isRunning: false, only r5Tls / r5RealmTls bound): healthy sibling MUST stay isRunning=true while failed port becomes false!
    await sendAgent(exitA.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "gost-runtime-sync", isRunning: false, readyPorts: [r5Tls.listenPort], issuedAt: gsAll.issuedAt + 1, installationId: aInst });
    await sendAgent(exitA.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "realm-tunnel-sync", isRunning: false, readyPorts: [r5RealmTls.listenPort], issuedAt: rsAll.issuedAt + 1, installationId: aInst });
    assert.equal((await db.getTunnelById(r5Tls.id))?.isRunning, true, "healthy GOST sibling must stay running on sibling bind failure");
    assert.equal((await db.getTunnelById(r5Wss.id))?.isRunning, false, "unbound GOST sibling must be marked not running");
    assert.equal((await db.getTunnelById(r5RealmTls.id))?.isRunning, true, "healthy Realm sibling must stay running on sibling bind failure");
    assert.equal((await db.getTunnelById(r5RealmTcp.id))?.isRunning, false, "unbound Realm sibling must be marked not running");

    // Disable only tls & realm_tls in forwardProtocols: even a legacy status report without readyPorts (isRunning: true) MUST keep disabled protocol tunnels isRunning=false while keeping wss & realm_tcp true!
    await adminCaller.system.updateSettings({ forwardProtocols: { tls: false, realm_tls: false } });
    assert.equal((await db.getTunnelById(r5Tls.id))?.isRunning, false, "system.updateSettings must clear disabled protocol tunnel status");
    assert.equal((await db.getTunnelById(r5RealmTls.id))?.isRunning, false);
    const hbExitR5Half = await sendAgent(exitA.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-r5", installationId: aInst, forceReconcile: true });
    const gsHalf = hbExitR5Half.desiredState.actions.find((a: any) => a.forwardType === "gost-runtime-sync");
    const rsHalf = hbExitR5Half.desiredState.actions.find((a: any) => a.forwardType === "realm-tunnel-sync");
    await sendAgent(exitA.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "gost-runtime-sync", isRunning: true, issuedAt: gsHalf.issuedAt, installationId: aInst });
    await sendAgent(exitA.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "realm-tunnel-sync", isRunning: true, issuedAt: rsHalf.issuedAt, installationId: aInst });
    assert.equal((await db.getTunnelById(r5Tls.id))?.isRunning, false, "disabled tls must NOT be written running=true on gost-runtime-sync success");
    assert.equal((await db.getTunnelById(r5Wss.id))?.isRunning, true, "enabled wss must be running=true");
    assert.equal((await db.getTunnelById(r5RealmTls.id))?.isRunning, false, "disabled realm_tls must NOT be written running=true on realm-tunnel-sync success");
    assert.equal((await db.getTunnelById(r5RealmTcp.id))?.isRunning, true, "enabled realm_tcp must be running=true");

    // Disable the LAST protocol too (empty config stopped cleanly -> isRunning: true, readyPorts: []): ALL tunnels MUST be isRunning=false!
    await adminCaller.system.updateSettings({ forwardProtocols: { wss: false, realm_tcp: false } });
    const hbExitR5Empty = await sendAgent(exitA.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-r5", installationId: aInst, forceReconcile: true });
    const gsEmpty = hbExitR5Empty.desiredState.actions.find((a: any) => a.forwardType === "gost-runtime-sync");
    const rsEmpty = hbExitR5Empty.desiredState.actions.find((a: any) => a.forwardType === "realm-tunnel-sync");
    await sendAgent(exitA.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "gost-runtime-sync", isRunning: true, readyPorts: [], issuedAt: gsEmpty.issuedAt, installationId: aInst });
    await sendAgent(exitA.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "realm-tunnel-sync", isRunning: true, readyPorts: [], issuedAt: rsEmpty.issuedAt, installationId: aInst });
    for (const tid of [r5Tls.id, r5Wss.id, r5RealmTls.id, r5RealmTcp.id]) assert.equal((await db.getTunnelById(tid))?.isRunning, false, `empty sync must not mark tunnel ${tid} running`);
    await adminCaller.system.updateSettings({ forwardProtocols: { tls: true, wss: true, realm_tls: true, realm_tcp: true } });
    for (const tid of [r5Tls.id, r5Wss.id, r5RealmTls.id, r5RealmTcp.id]) await adminCaller.tunnels.delete({ id: tid, confirmRules: true });

    // R6: Engine-specific exit limits: 25 exits allowed for GOST & Realm (create, rename, disable), rejected for JustForward; legacy 25-exit JustForward tunnel can still be disabled without deleting exits first!
    const extra24 = await Promise.all(Array.from({ length: 24 }, (_, i) => adminCaller.hosts.create({ name: `R6-Exit-${i}`, ip: `198.51.100.${100 + i}`, portRangeStart: 10000, portRangeEnd: 50000 })));
    for (const h of extra24) updateAgentToolInventory(h.id, { justforward: true, gost: true, realm: true }, now, now);
    const exits25 = [exitA.id, ...extra24.map((h) => h.id)];
    const gost25 = await adminCaller.tunnels.create({ name: "R6-GOST-25", mode: "tls", entryHostIds: [entry.id], exitHostIds: exits25, loadBalanceStrategy: "round_robin" });
    const realm25 = await adminCaller.tunnels.create({ name: "R6-Realm-25", mode: "realm_tcp", entryHostIds: [entry.id], exitHostIds: exits25, loadBalanceStrategy: "round_robin" });
    await adminCaller.tunnels.update({ id: gost25.id, name: "R6-GOST-25-Renamed" });
    await adminCaller.tunnels.update({ id: realm25.id, name: "R6-Realm-25-Renamed" });
    await adminCaller.tunnels.update({ id: gost25.id, isEnabled: false });
    await adminCaller.tunnels.update({ id: realm25.id, isEnabled: false });
    assert.equal((await db.getTunnelById(gost25.id))?.isEnabled, false);
    assert.equal((await db.getTunnelById(realm25.id))?.isEnabled, false);
    await assert.rejects(() => adminCaller.tunnels.create({ name: "R6-JF-25", mode: "jf_tc_l4", entryHostIds: [entry.id], exitHostIds: exits25, loadBalanceStrategy: "round_robin" }), /JustForward.*24/);
    // Simulate legacy JustForward tunnel with 25 exits in DB -> enabled over-limit tunnel MUST be quarantined (NOT HTTP 500!), normal rules on same host still delivered, AND disabling works without first deleting exits!
    const jf24 = await adminCaller.tunnels.create({ name: "R6-JF-Legacy25", mode: "jf_tc_l4", entryHostIds: [entry.id], exitHostIds: extra24.map((h) => h.id), loadBalanceStrategy: "round_robin" });
    const jf25Rule = await adminCaller.rules.create({ name: "R6-JF-Legacy25-Rule", tunnelId: jf24.id, forwardType: "gost", protocol: "tcp", sourcePort: 22901, targetIp: "1.1.1.1", targetPort: 443 });
    const jfCoexistNormal = await adminCaller.rules.create({ name: "R6-Coexist-Normal", hostId: entry.id, forwardType: "gost", protocol: "tcp", sourcePort: 22902, targetIp: "1.0.0.1", targetPort: 443 });
    await executeRaw(`INSERT INTO "tunnel_exit_nodes" ("tunnelId", "seq", "hostId", "listenPort", "mimicPort", "isEnabled", "createdAt", "updatedAt") VALUES (?, 25, ?, 29999, 0, 1, ?, ?)`, [jf24.id, exitA.id, Math.floor(now / 1000), Math.floor(now / 1000)]);
    const jfExitNodes = await db.getTunnelExitNodes(jf24.id);
    const addedExitNode = (jfExitNodes as any[]).find((n) => Number(n.hostId) === exitA.id);
    assert.ok(addedExitNode, "expected inserted 25th exit node");
    await executeRaw(`INSERT INTO "forward_rule_tunnel_exits" ("ruleId", "tunnelId", "exitNodeId", "exitHostId", "exitSeq", "tunnelExitPort", "createdAt", "updatedAt") VALUES (?, ?, ?, ?, 25, 29998, ?, ?)`, [jf25Rule.id, jf24.id, addedExitNode.id, exitA.id, Math.floor(now / 1000), Math.floor(now / 1000)]);
    await executeRaw(`UPDATE "forward_rules" SET "isRunning" = 1 WHERE "id" = ?`, [jf25Rule.id]);
    const hbJf25 = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-r6-jf25", installationId: eInst, forceReconcile: true });
    assert.ok((hbJf25.runningRules || []).some((r: any) => Number(r.ruleId) === jfCoexistNormal.id), "unrelated rule must still be delivered when legacy 25-exit JustForward tunnel is enabled");
    assert.equal((hbJf25.runningRules || []).some((r: any) => Number(r.ruleId) === jf25Rule.id), false, "over-limit 25-exit JustForward rule must be quarantined, not silently truncated");
    assert.ok((hbJf25.desiredState?.actions || []).some((a: any) => a.op === "remove" && Number(a.ruleId) === jf25Rule.id), "previously running over-limit JustForward rule must emit remove");
    await adminCaller.tunnels.update({ id: jf24.id, isEnabled: false });
    assert.equal((await db.getTunnelById(jf24.id))?.isEnabled, false, "legacy >24 exit JustForward tunnel must be disableable without deleting exits first");
    await adminCaller.rules.delete({ id: jfCoexistNormal.id });
    await adminCaller.tunnels.delete({ id: jf24.id, confirmRules: true });
    await adminCaller.tunnels.delete({ id: gost25.id, confirmRules: true });
    await adminCaller.tunnels.delete({ id: realm25.id, confirmRules: true });

    // R1 extra: Tunnel with loadBalanceEnabled=false / strategy='none' must NOT be falsely flagged by listIncompatibleLegacyForwardConfigs, AND disabled port-group template rule with legacy strategy can be renamed.
    const singleExitWithDormant = await adminCaller.tunnels.create({ name: "R5-Dormant-Extra", mode: "tls", entryHostIds: [entry.id], exitHostIds: [exitA.id], loadBalanceStrategy: "round_robin" });
    await executeRaw(`INSERT INTO "tunnel_exit_nodes" ("tunnelId", "seq", "hostId", "listenPort", "mimicPort", "isEnabled", "createdAt", "updatedAt") VALUES (?, 1, ?, 29888, 0, 1, ?, ?)`, [singleExitWithDormant.id, exitB.id, Math.floor(now / 1000), Math.floor(now / 1000)]);
    await executeRaw(`UPDATE "tunnels" SET "loadBalanceEnabled" = 0, "loadBalanceStrategy" = 'none', "isRunning" = 1 WHERE "id" = ?`, [singleExitWithDormant.id]);
    const auditDormant = await db.listIncompatibleLegacyForwardConfigs();
    assert.equal(auditDormant.some((x) => x.kind === "tunnel" && x.id === singleExitWithDormant.id), false, "single-exit tunnel with loadBalanceEnabled=false must NOT be falsely flagged as incompatible");
    // R5 extra: Dormant extra exit host (exitB) reporting readyPorts:[] must NOT clobber healthy single-exit tunnel (exitA) to isRunning=false!
    await sendAgent(exitB.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "gost-runtime-sync", isRunning: true, readyPorts: [], issuedAt: Date.now() + 1000, installationId: bInst });
    assert.equal((await db.getTunnelById(singleExitWithDormant.id))?.isRunning, true, "inactive extra-exit host must NOT overwrite healthy single-exit tunnel to isRunning=false");
    await adminCaller.tunnels.delete({ id: singleExitWithDormant.id, confirmRules: true });

    const r1PortGrp = await adminCaller.forwardGroups.create({ name: "R1-Realm-PortGrp", groupMode: "port", groupType: "host", forwardType: "realm", protocol: "tcp", members: [{ memberType: "host", hostId: entry.id }] });
    const r1TplRule = await adminCaller.rules.create({ name: "R1-Legacy-Tpl", forwardGroupId: r1PortGrp.id, forwardType: "realm", protocol: "tcp", sourcePort: 22950, targetIp: "1.1.1.1", targetPort: 443, failoverEnabled: true, failoverStrategy: "fallback", failoverTargets: [{ targetIp: "1.0.0.1", targetPort: 443 }] });
    await executeRaw(`UPDATE "forward_rules" SET "failoverStrategy" = 'random', "isEnabled" = 0 WHERE "id" = ?`, [r1TplRule.id]);
    await adminCaller.rules.update({ id: r1TplRule.id, name: "R1-Legacy-Tpl-Renamed" });
    const renamedTpl = await db.getForwardRuleById(r1TplRule.id);
    assert.equal(renamedTpl?.name, "R1-Legacy-Tpl-Renamed");
    assert.equal(renamedTpl?.failoverStrategy, "random", "editing disabled legacy template rule must preserve strategy without rewriting");
    await adminCaller.rules.delete({ id: r1TplRule.id });
    await adminCaller.forwardGroups.delete({ id: r1PortGrp.id, confirmRules: true });

    // R8: Missing target/port on an active direct rule fails explicitly instead of substituting 127.0.0.1:1.
    const r8Rule = await adminCaller.rules.create({ name: "R8-Missing-Target", hostId: entry.id, forwardType: "realm", protocol: "tcp", sourcePort: 23001, targetIp: "1.1.1.1", targetPort: 443 });
    await executeRaw(`UPDATE "forward_rules" SET "targetIp" = '', "targetPort" = 0 WHERE "id" = ?`, [r8Rule.id]);
    const r8Hb = await agentSignedPost(agentPort, "/api/agent/heartbeat", entry.agentToken, { agentVersion: "2.2.210", agentBootId: "boot-r8", installationId: eInst, forceReconcile: true });
    assert.equal(r8Hb.status, 500, "active rule with missing targetIp/targetPort must fail instead of falling back to 127.0.0.1:1");
    await executeRaw(`DELETE FROM "forward_rules" WHERE "id" = ?`, [r8Rule.id]);
  });
});

test("audit3 regressions [F1-F7, F9]: udpExpectReply wiring, JF 25-target tunnel quarantine, GOST split UDP ip_hash, tunnel UDP multi-target ip_hash rejection/quarantine, JF tunnel status isolation, Realm exit port readiness & malformed failoverTargets", async () => {
  await withAdminEnv("jf-audit3-", { withAgentServer: true }, async ({ adminCaller, sendAgent }) => {
    const entry = await adminCaller.hosts.create({ name: "A3-Entry", ip: "198.51.100.11", portRangeStart: 10000, portRangeEnd: 50000 });
    const exitA = await adminCaller.hosts.create({ name: "A3-Exit-A", ip: "198.51.100.12", portRangeStart: 10000, portRangeEnd: 50000 });
    const exitB = await adminCaller.hosts.create({ name: "A3-Exit-B", ip: "198.51.100.13", portRangeStart: 10000, portRangeEnd: 50000 });
    const now = Date.now(), eInst = "d".repeat(64), aInst = "e".repeat(64), bInst = "f".repeat(64);
    await registerAgent(sendAgent, entry, eInst);
    await registerAgent(sendAgent, exitA, aInst);
    await registerAgent(sendAgent, exitB, bInst);
    for (const hid of [entry.id, exitA.id, exitB.id]) updateAgentToolInventory(hid, { justforward: true, gost: true, realm: true }, now, now);

    // F1/F2 wiring: udpExpectReply defaults to false, persists when enabled on fallback UDP/both rules & JF fallback tunnels, and is stripped for TCP-only / non-fallback rules.
    const rOptIn = await adminCaller.rules.create({
      name: "F1-JF-UDP-OptIn", hostId: entry.id, forwardType: "justforward", protocol: "udp", sourcePort: 24001,
      targetIp: "198.51.100.60", targetPort: 5301, failoverEnabled: true, failoverStrategy: "fallback",
      failoverTargets: [{ targetIp: "198.51.100.61", targetPort: 5301 }], udpExpectReply: true,
    });
    const rDefaultOff = await adminCaller.rules.create({
      name: "F2-JF-UDP-DefaultOff", hostId: entry.id, forwardType: "justforward", protocol: "udp", sourcePort: 24002,
      targetIp: "198.51.100.62", targetPort: 5302, failoverEnabled: true, failoverStrategy: "fallback",
      failoverTargets: [{ targetIp: "198.51.100.63", targetPort: 5302 }],
    });
    const rRrStrip = await adminCaller.rules.create({
      name: "F2-JF-UDP-RR-Stripped", hostId: entry.id, forwardType: "justforward", protocol: "udp", sourcePort: 24003,
      targetIp: "198.51.100.64", targetPort: 5303, failoverEnabled: true, failoverStrategy: "round_robin",
      failoverTargets: [{ targetIp: "198.51.100.65", targetPort: 5303 }], udpExpectReply: true,
    });
    assert.equal((await db.getForwardRuleById(rOptIn.id))?.udpExpectReply, true);
    assert.equal((await db.getForwardRuleById(rDefaultOff.id))?.udpExpectReply, false);
    assert.equal((await db.getForwardRuleById(rRrStrip.id))?.udpExpectReply, false);
    const jfTunOptIn = await adminCaller.tunnels.create({
      name: "F1-JF-Tun-OptIn", mode: "jf_tc_l4", entryHostIds: [entry.id], exitHostIds: [exitA.id, exitB.id],
      loadBalanceStrategy: "fallback", udpExpectReply: true,
    });
    assert.equal((await db.getTunnelById(jfTunOptIn.id))?.udpExpectReply, true);
    const gostTunStripped = await adminCaller.tunnels.create({
      name: "F1-GOST-Stripped", mode: "tls", entryHostIds: [entry.id], exitHostIds: [exitA.id, exitB.id],
      loadBalanceStrategy: "fallback", udpExpectReply: true,
    });
    const jfSingleStripped = await adminCaller.tunnels.create({
      name: "F1-JF-Single-Stripped", mode: "jf_tc_l4", entryHostIds: [entry.id], exitHostIds: [exitA.id],
      loadBalanceStrategy: "fallback", udpExpectReply: true,
    });
    assert.equal((await db.getTunnelById(gostTunStripped.id))?.udpExpectReply, false, "non-JF tunnel must strip udpExpectReply to false");
    assert.equal((await db.getTunnelById(jfSingleStripped.id))?.udpExpectReply, false, "single-exit JF tunnel must strip udpExpectReply to false");
    await adminCaller.tunnels.delete({ id: gostTunStripped.id, confirmRules: true });
    await adminCaller.tunnels.delete({ id: jfSingleStripped.id, confirmRules: true });
    const rJfTunOptIn = await adminCaller.rules.create({
      name: "F1-JF-Tun-Rule", tunnelId: jfTunOptIn.id, forwardType: "gost", protocol: "udp", sourcePort: 24004,
      targetIp: "198.51.100.66", targetPort: 5304,
    });
    // Stale DB udpExpectReply=1 on a round_robin rule MUST still be omitted from guardRules by compileJustForwardDataplanePlan.
    await executeRaw(`UPDATE "forward_rules" SET "udpExpectReply" = 1 WHERE "id" = ?`, [rRrStrip.id]);
    const hbF1 = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-f1", installationId: eInst, forceReconcile: true });
    assert.equal((hbF1.guardRules || []).find((g: any) => Number(g.ruleId) === rOptIn.id)?.udpExpectReply, true);
    assert.equal(Boolean((hbF1.guardRules || []).find((g: any) => Number(g.ruleId) === rDefaultOff.id)?.udpExpectReply), false);
    assert.equal(Boolean((hbF1.guardRules || []).find((g: any) => Number(g.ruleId) === rRrStrip.id)?.udpExpectReply), false);
    assert.equal((hbF1.guardRules || []).find((g: any) => Number(g.ruleId) === rJfTunOptIn.id)?.udpExpectReply, true);
    // Changing protocol to tcp-only (without touching failover fields) clears udpExpectReply=false; changing JF tunnel strategy away from fallback clears udpExpectReply=false.
    await adminCaller.rules.update({ id: rOptIn.id, protocol: "tcp" });
    assert.equal((await db.getForwardRuleById(rOptIn.id))?.udpExpectReply, false, "switching rule protocol to tcp must clear udpExpectReply");
    // Non-JustForward direct rules strip udpExpectReply=false on create AND when switching a JustForward rule to Realm/GOST.
    const rRealmStrip = await adminCaller.rules.create({
      name: "F1-Realm-Stripped", hostId: entry.id, forwardType: "realm", protocol: "udp", sourcePort: 24005,
      targetIp: "198.51.100.67", targetPort: 5305, failoverEnabled: true, failoverStrategy: "fallback",
      failoverTargets: [{ targetIp: "198.51.100.68", targetPort: 5305 }], udpExpectReply: true,
    });
    assert.equal((await db.getForwardRuleById(rRealmStrip.id))?.udpExpectReply, false, "non-JF direct rule must strip udpExpectReply to false");
    await adminCaller.rules.update({ id: rOptIn.id, protocol: "udp", udpExpectReply: true });
    assert.equal((await db.getForwardRuleById(rOptIn.id))?.udpExpectReply, true);
    await adminCaller.rules.update({ id: rOptIn.id, forwardType: "realm" });
    assert.equal((await db.getForwardRuleById(rOptIn.id))?.udpExpectReply, false, "switching JF rule to realm must clear udpExpectReply");
    await adminCaller.tunnels.update({ id: jfTunOptIn.id, loadBalanceStrategy: "round_robin" });
    assert.equal((await db.getTunnelById(jfTunOptIn.id))?.udpExpectReply, false, "switching JF tunnel away from fallback must clear udpExpectReply");
    for (const id of [rOptIn.id, rDefaultOff.id, rRrStrip.id, rRealmStrip.id]) await adminCaller.rules.delete({ id });
    await adminCaller.tunnels.delete({ id: jfTunOptIn.id, confirmRules: true });

    // F3: Legacy JustForward tunnel with 1 exit and a rule having 25 distinct final targets MUST be quarantined on BOTH entry AND exit while valid sibling rule stays delivered.
    const f3JfTun = await adminCaller.tunnels.create({ name: "F3-JF-SingleExit", mode: "jf_tc_l4", entryHostIds: [entry.id], exitHostIds: [exitA.id], loadBalanceStrategy: "round_robin" });
    const f3Bad25 = await adminCaller.rules.create({
      name: "F3-25Targets", tunnelId: f3JfTun.id, forwardType: "gost", protocol: "tcp", sourcePort: 24101,
      targetIp: "198.51.100.1", targetPort: 8080, failoverEnabled: true, failoverStrategy: "round_robin",
      failoverTargets: [{ targetIp: "198.51.100.2", targetPort: 8080 }],
    });
    const f3Sibling = await adminCaller.rules.create({
      name: "F3-ValidSibling", tunnelId: f3JfTun.id, forwardType: "gost", protocol: "tcp", sourcePort: 24102,
      targetIp: "198.51.100.200", targetPort: 8080, failoverEnabled: true, failoverStrategy: "round_robin",
      failoverTargets: [{ targetIp: "198.51.100.201", targetPort: 8080 }],
    });
    const targets24Extra = Array.from({ length: 24 }, (_, i) => ({ targetIp: `198.51.100.${20 + i}`, targetPort: 8080 }));
    await executeRaw(`UPDATE "forward_rules" SET "failoverTargets" = ?, "isRunning" = 1 WHERE "id" = ?`, [JSON.stringify(targets24Extra), f3Bad25.id]);
    const hbF3Entry = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-f3-e", installationId: eInst, forceReconcile: true });
    const hbF3Exit = await sendAgent(exitA.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-f3-x", installationId: aInst, forceReconcile: true });
    assert.equal((hbF3Entry.runningRules || []).some((r: any) => Number(r.ruleId) === f3Bad25.id), false, "F3: 25-target JF tunnel rule must be quarantined on entry");
    assert.equal((hbF3Entry.desiredState?.actions || []).some((a: any) => a.op === "apply" && Number(a.ruleId) === f3Bad25.id), false, "F3: 25-target JF tunnel rule must NOT emit apply on entry");
    assert.ok((hbF3Entry.desiredState?.actions || []).some((a: any) => a.op === "remove" && Number(a.ruleId) === f3Bad25.id), "F3: previously running 25-target JF tunnel rule must emit remove on entry");
    assert.ok((hbF3Entry.runningRules || []).some((r: any) => Number(r.ruleId) === f3Sibling.id), "F3: valid sibling rule must remain delivered on entry");
    assert.equal((hbF3Exit.desiredState?.actions || []).some((a: any) => Number(a.ruleId) === (0x0040_0000 | f3Bad25.id)), false, "F3: 25-target JF tunnel rule must be quarantined on exit");
    assert.equal((hbF3Exit.ruleLatencyProbes || []).some((p: any) => Number(p.ruleId) === f3Bad25.id), false, "F3: quarantined 25-target JF exit rule must omit exit latency probe");
    assert.ok((hbF3Exit.desiredState?.actions || []).some((a: any) => Number(a.ruleId) === (0x0040_0000 | f3Sibling.id)), "F3: valid sibling rule must remain delivered on exit");
    await adminCaller.tunnels.delete({ id: f3JfTun.id, confirmRules: true });

    // F4: GOST protocol=both + HTTP blocking + multi-target / multi-exit ip_hash MUST split Guard to TCP-only and bind GOST UDP directly on :sourcePort so UDP ip_hash sees real client IP.
    await adminCaller.hosts.update({ id: entry.id, blockHttp: true });
    const f4Direct = await adminCaller.rules.create({
      name: "F4-GOST-Direct-Both-Hash", hostId: entry.id, forwardType: "gost", protocol: "both", sourcePort: 24201,
      targetIp: "198.51.100.70", targetPort: 5300, failoverEnabled: true, failoverStrategy: "ip_hash",
      failoverTargets: [{ targetIp: "198.51.100.71", targetPort: 5300 }],
    });
    const f4GostTun = await adminCaller.tunnels.create({
      name: "F4-GOST-Tun-MultiExit-Hash", mode: "tls", entryHostIds: [entry.id], exitHostIds: [exitA.id, exitB.id],
      loadBalanceStrategy: "ip_hash", blockHttp: true,
    });
    const f4TunRule = await adminCaller.rules.create({
      name: "F4-GOST-Tun-Both-Hash", tunnelId: f4GostTun.id, forwardType: "gost", protocol: "both", sourcePort: 24202,
      targetIp: "198.51.100.72", targetPort: 5301, failoverEnabled: true, failoverStrategy: "ip_hash",
      failoverTargets: [{ targetIp: "198.51.100.73", targetPort: 5301 }],
    });
    const f4TunSingleTargetMultiExit = await adminCaller.rules.create({
      name: "F4-GOST-Tun-MultiExit-SingleTarget", tunnelId: f4GostTun.id, forwardType: "gost", protocol: "both", sourcePort: 24203,
      targetIp: "198.51.100.74", targetPort: 5302,
    });
    const f4GostSingleExitTun = await adminCaller.tunnels.create({
      name: "F4-GOST-Tun-SingleExit", mode: "tls", entryHostIds: [entry.id], exitHostIds: [exitA.id],
      loadBalanceStrategy: "round_robin", blockHttp: true,
    });
    const f4TunMultiTargetSingleExit = await adminCaller.rules.create({
      name: "F4-GOST-Tun-SingleExit-MultiTargetHash", tunnelId: f4GostSingleExitTun.id, forwardType: "gost", protocol: "both", sourcePort: 24204,
      targetIp: "198.51.100.75", targetPort: 5303, failoverEnabled: true, failoverStrategy: "ip_hash",
      failoverTargets: [{ targetIp: "198.51.100.76", targetPort: 5303 }],
    });
    const hbF4 = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-f4", installationId: eInst, forceReconcile: true });
    const gostCfgF4 = parseGostCfg(hbF4, 0);
    for (const [rid, sp, expectChain, expectTargetHash] of [
      [f4Direct.id, 24201, false, true],
      [f4TunRule.id, 24202, true, true],
      [f4TunSingleTargetMultiExit.id, 24203, true, false],
      [f4TunMultiTargetSingleExit.id, 24204, false, true],
    ] as const) {
      const g = (hbF4.guardRules || []).find((x: any) => Number(x.ruleId) === rid);
      assert.ok(g, `F4: expected TCP Protocol Guard for rule ${rid}`);
      assert.equal(g.protocol, "tcp", `F4: Guard for GOST both rule ${rid} must be TCP-only`);
      assert.equal(g.proxyProtocolSend, true, `F4: Guard TCP hop for rule ${rid} must send PROXY Protocol`);
      const rr = (hbF4.runningRules || []).find((x: any) => Number(x.ruleId) === rid);
      assert.equal(rr?.forwardType, "gost", `F4: split GOST both rule ${rid} must report forwardType=gost for combined stats`);
      const tcpSvc = gostCfgF4.services.find((s: any) => s.name === `jf-${rid}-tcp`);
      const udpSvc = gostCfgF4.services.find((s: any) => s.name === `jf-${rid}-udp`);
      assert.ok(tcpSvc && udpSvc, `F4: expected both jf-${rid}-tcp and jf-${rid}-udp GOST services`);
      assert.equal(tcpSvc.addr, `127.0.0.1:${g.backendPort}`, `F4: TCP service for ${rid} must sit behind Guard`);
      assert.ok(Number(tcpSvc.metadata?.proxyProtocol) >= 1, `F4: TCP service for ${rid} must receive PROXY Protocol`);
      assert.equal(udpSvc.addr, `:${sp}`, `F4: UDP service for ${rid} MUST bind directly on :${sp} (NOT 127.0.0.1) so ip_hash sees real client IP`);
      assert.equal(udpSvc.metadata?.proxyProtocol, undefined, `F4: UDP service for ${rid} must not set TCP proxyProtocol`);
      if (expectTargetHash) {
        assert.equal(udpSvc.forwarder?.selector?.strategy, "hash", `F4: UDP service for ${rid} must use hash selector for final targets`);
      }
      if (expectChain) {
        const chain = (gostCfgF4.chains || []).find((c: any) => c.name === udpSvc.handler?.chain);
        assert.equal(chain?.hops?.[0]?.selector?.strategy, "hash", `F4: tunnel UDP service for ${rid} must hash across exits using real client IP`);
      }
    }
    await adminCaller.hosts.update({ id: entry.id, blockHttp: false });
    await adminCaller.rules.delete({ id: f4Direct.id });
    await adminCaller.tunnels.delete({ id: f4GostTun.id, confirmRules: true });
    await adminCaller.tunnels.delete({ id: f4GostSingleExitTun.id, confirmRules: true });

    // F5: Realm TCP and JustForward tunnels (fixed 1 entry + 1 exit + multiple final targets) MUST reject UDP/both ip_hash at config time, allow TCP-only / GOST / multi-exit single-target, and quarantine legacy DB rows on both entry & exit.
    const f5RealmTcp = await adminCaller.tunnels.create({ name: "F5-RealmTCP-1x1", mode: "realm_tcp", entryHostIds: [entry.id], exitHostIds: [exitA.id], loadBalanceStrategy: "round_robin" });
    const f5RealmTls = await adminCaller.tunnels.create({ name: "F5-RealmTLS-1x1", mode: "realm_tls", entryHostIds: [entry.id], exitHostIds: [exitA.id], loadBalanceStrategy: "round_robin" });
    const f5JfTun = await adminCaller.tunnels.create({ name: "F5-JF-1x1", mode: "jf_tc_l4", entryHostIds: [entry.id], exitHostIds: [exitA.id], loadBalanceStrategy: "round_robin" });
    const f5GostTun = await adminCaller.tunnels.create({ name: "F5-GOST-1x1", mode: "tls", entryHostIds: [entry.id], exitHostIds: [exitA.id], loadBalanceStrategy: "round_robin" });
    const f5MultiExitRealm = await adminCaller.tunnels.create({ name: "F5-RealmTCP-MultiExit", mode: "realm_tcp", entryHostIds: [entry.id], exitHostIds: [exitA.id, exitB.id], loadBalanceStrategy: "ip_hash" });

    for (const [label, tun] of [["realm_tcp", f5RealmTcp], ["jf_tc_l4", f5JfTun]] as const) {
      for (const proto of ["udp", "both"] as const) {
        await assert.rejects(
          () => adminCaller.rules.create({
            name: `F5-Reject-${label}-${proto}`, tunnelId: tun.id, forwardType: "gost", protocol: proto, sourcePort: 24301,
            targetIp: "198.51.100.80", targetPort: 5300, failoverEnabled: true, failoverStrategy: "ip_hash",
            failoverTargets: [{ targetIp: "198.51.100.81", targetPort: 5300 }],
          }),
          /UDP|IP 哈希/
        );
      }
    }
    // Allowed cases: TCP-only ip_hash on realm_tcp & jf_tc_l4; UDP & both ip_hash on GOST; multi-exit single-target UDP on realm_tcp.
    const f5RealmTcpOnlyOk = await adminCaller.rules.create({
      name: "F5-RealmTCP-TCPOnly-OK", tunnelId: f5RealmTcp.id, forwardType: "gost", protocol: "tcp", sourcePort: 24302,
      targetIp: "198.51.100.80", targetPort: 80, failoverEnabled: true, failoverStrategy: "ip_hash",
      failoverTargets: [{ targetIp: "198.51.100.81", targetPort: 80 }],
    });
    const f5JfTcpOnlyOk = await adminCaller.rules.create({
      name: "F5-JF-TCPOnly-OK", tunnelId: f5JfTun.id, forwardType: "gost", protocol: "tcp", sourcePort: 24303,
      targetIp: "198.51.100.80", targetPort: 80, failoverEnabled: true, failoverStrategy: "ip_hash",
      failoverTargets: [{ targetIp: "198.51.100.81", targetPort: 80 }],
    });
    const f5GostBothOk = await adminCaller.rules.create({
      name: "F5-GOST-Both-OK", tunnelId: f5GostTun.id, forwardType: "gost", protocol: "both", sourcePort: 24304,
      targetIp: "198.51.100.80", targetPort: 53, failoverEnabled: true, failoverStrategy: "ip_hash",
      failoverTargets: [{ targetIp: "198.51.100.81", targetPort: 53 }],
    });
    const f5MultiExitSingleTargetOk = await adminCaller.rules.create({
      name: "F5-RealmTCP-MultiExit-SingleTarget-OK", tunnelId: f5MultiExitRealm.id, forwardType: "gost", protocol: "udp", sourcePort: 24305,
      targetIp: "198.51.100.80", targetPort: 53,
    });
    // rules.update rejects switching TCP-only multi-target ip_hash to both/udp (even when disabled!)
    await assert.rejects(() => adminCaller.rules.update({ id: f5RealmTcpOnlyOk.id, protocol: "both" }), /UDP|IP 哈希/);
    await assert.rejects(() => adminCaller.rules.update({ id: f5JfTcpOnlyOk.id, protocol: "udp" }), /UDP|IP 哈希/);
    await adminCaller.rules.toggle({ id: f5RealmTcpOnlyOk.id, isEnabled: false });
    await assert.rejects(() => adminCaller.rules.update({ id: f5RealmTcpOnlyOk.id, protocol: "udp" }), /UDP|IP 哈希/);
    await adminCaller.rules.toggle({ id: f5RealmTcpOnlyOk.id, isEnabled: true });
    // tunnels.update rejects switching realm_tls -> realm_tcp when an attached multi-target ip_hash rule has protocol=both
    const f5RealmTlsRule = await adminCaller.rules.create({
      name: "F5-RealmTLS-Hash", tunnelId: f5RealmTls.id, forwardType: "gost", protocol: "tcp", sourcePort: 24306,
      targetIp: "198.51.100.82", targetPort: 443, failoverEnabled: true, failoverStrategy: "ip_hash",
      failoverTargets: [{ targetIp: "198.51.100.83", targetPort: 443 }],
    });
    await executeRaw(`UPDATE "forward_rules" SET "protocol" = 'both' WHERE "id" = ?`, [f5RealmTlsRule.id]);
    await assert.rejects(() => adminCaller.tunnels.update({ id: f5RealmTls.id, mode: "realm_tcp" }), /UDP|IP 哈希/);
    // tunnels.delete migration rejects moving a GOST both multi-target ip_hash rule onto realm_tcp or jf_tc_l4
    await assert.rejects(() => adminCaller.tunnels.delete({ id: f5GostTun.id, migrateToTunnelId: f5RealmTcp.id }), /UDP|IP 哈希/);
    await assert.rejects(() => adminCaller.tunnels.delete({ id: f5GostTun.id, migrateToTunnelId: f5JfTun.id }), /UDP|IP 哈希/);

    // Legacy DB rows with realm_tcp & jf_tc_l4 UDP/both multi-target ip_hash are reported by audit & quarantined on both entry and exit while valid siblings stay delivered.
    const f5LegacyRealm = await adminCaller.rules.create({
      name: "F5-Legacy-RealmTCP-Both-Hash", tunnelId: f5RealmTcp.id, forwardType: "gost", protocol: "both", sourcePort: 24310,
      targetIp: "198.51.100.84", targetPort: 5300, failoverEnabled: true, failoverStrategy: "fallback",
      failoverTargets: [{ targetIp: "198.51.100.85", targetPort: 5300 }],
    });
    const f5LegacyJf = await adminCaller.rules.create({
      name: "F5-Legacy-JF-UDP-Hash", tunnelId: f5JfTun.id, forwardType: "gost", protocol: "udp", sourcePort: 24311,
      targetIp: "198.51.100.86", targetPort: 5301, failoverEnabled: true, failoverStrategy: "fallback",
      failoverTargets: [{ targetIp: "198.51.100.87", targetPort: 5301 }],
    });
    await executeRaw(`UPDATE "forward_rules" SET "failoverStrategy" = 'ip_hash', "isRunning" = 1 WHERE "id" IN (?, ?)`, [f5LegacyRealm.id, f5LegacyJf.id]);
    const f5Audit = await db.listIncompatibleLegacyForwardConfigs();
    assert.ok(f5Audit.some((x) => x.kind === "rule" && x.id === f5LegacyRealm.id && x.strategy === "ip_hash"), "F5: audit must flag legacy realm_tcp UDP/both ip_hash rule");
    assert.ok(f5Audit.some((x) => x.kind === "rule" && x.id === f5LegacyJf.id && x.strategy === "ip_hash"), "F5: audit must flag legacy jf_tc_l4 UDP ip_hash rule");
    const hbF5Entry = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-f5-e", installationId: eInst, forceReconcile: true });
    const hbF5Exit = await sendAgent(exitA.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-f5-x", installationId: aInst, forceReconcile: true });
    const f5EntryRunning = new Set((hbF5Entry.runningRules || []).map((r: any) => Number(r.ruleId)));
    assert.equal(f5EntryRunning.has(f5LegacyRealm.id), false, "F5: legacy realm_tcp UDP/both ip_hash must be quarantined on entry");
    assert.equal(f5EntryRunning.has(f5LegacyJf.id), false, "F5: legacy jf_tc_l4 UDP ip_hash must be quarantined on entry");
    assert.equal(f5EntryRunning.has(f5RealmTcpOnlyOk.id), true, "F5: valid TCP-only ip_hash sibling must stay delivered on entry");
    assert.equal(f5EntryRunning.has(f5JfTcpOnlyOk.id), true, "F5: valid JF TCP-only ip_hash sibling must stay delivered on entry");
    assert.equal(f5EntryRunning.has(f5GostBothOk.id), true, "F5: valid GOST both multi-target ip_hash rule must stay delivered on entry");
    assert.equal(f5EntryRunning.has(f5MultiExitSingleTargetOk.id), true, "F5: multi-exit single-target UDP ip_hash must stay delivered");
    assert.ok((hbF5Entry.desiredState?.actions || []).some((a: any) => a.op === "remove" && Number(a.ruleId) === f5LegacyRealm.id));
    assert.ok((hbF5Entry.desiredState?.actions || []).some((a: any) => a.op === "remove" && Number(a.ruleId) === f5LegacyJf.id));
    const f5ExitRealmAct = (hbF5Exit.desiredState?.actions || []).find((a: any) => a.forwardType === "realm-tunnel-sync");
    const f5ExitRealmToml = Buffer.from(f5ExitRealmAct.managedConfigs[0].contentBase64, "base64").toString("utf8");
    const f5LegacyRealmExitPort = Number((await db.getForwardRuleById(f5LegacyRealm.id))!.tunnelExitPort);
    const f5OkRealmExitPort = Number((await db.getForwardRuleById(f5RealmTcpOnlyOk.id))!.tunnelExitPort);
    assert.equal(f5ExitRealmToml.includes(`jf-exit-${f5LegacyRealmExitPort}`), false, "F5: legacy realm_tcp UDP/both ip_hash must be omitted on exit");
    assert.equal(f5ExitRealmToml.includes(`jf-exit-${f5OkRealmExitPort}`), true, "F5: valid realm_tcp TCP-only ip_hash sibling must remain on exit");
    assert.equal((hbF5Exit.desiredState?.actions || []).some((a: any) => Number(a.ruleId) === (0x0040_0000 | f5LegacyJf.id)), false, "F5: legacy jf_tc_l4 UDP ip_hash must be omitted on exit");
    assert.ok((hbF5Exit.desiredState?.actions || []).some((a: any) => Number(a.ruleId) === (0x0040_0000 | f5JfTcpOnlyOk.id)), "F5: valid jf_tc_l4 TCP-only ip_hash sibling must remain on exit");
    for (const tid of [f5RealmTcp.id, f5RealmTls.id, f5JfTun.id, f5GostTun.id, f5MultiExitRealm.id]) await adminCaller.tunnels.delete({ id: tid, confirmRules: true });

    // F6: Single-exit <3 hop JustForward tunnel status MUST NOT be overwritten to isRunning=true by entry rule success in EITHER arrival order.
    const f6JfTun = await adminCaller.tunnels.create({ name: "F6-JF-SingleExit", mode: "jf_tc_l4", entryHostIds: [entry.id], exitHostIds: [exitA.id], loadBalanceStrategy: "round_robin" });
    const f6Rule = await adminCaller.rules.create({ name: "F6-Rule", tunnelId: f6JfTun.id, forwardType: "gost", protocol: "tcp", sourcePort: 24401, targetIp: "1.1.1.1", targetPort: 443 });
    const tsBase = Date.now() + 5000;
    // Order A: Exit probe fails FIRST, then Entry rule succeeds.
    await sendAgent(exitA.agentToken, "/api/agent/rule-status", { statusType: "tunnel", tunnelId: f6JfTun.id, forwardType: "justforward-tunnel-probe", sourcePort: f6JfTun.listenPort, isRunning: false, message: "bind failed", issuedAt: tsBase, installationId: aInst });
    assert.equal((await db.getTunnelById(f6JfTun.id))?.isRunning, false);
    await sendAgent(entry.agentToken, "/api/agent/rule-status", { statusType: "rule", ruleId: f6Rule.id, tunnelId: f6JfTun.id, sourcePort: 24401, protocol: "tcp", targetPort: 443, isRunning: true, issuedAt: tsBase + 1, installationId: eInst });
    assert.equal((await db.getForwardRuleById(f6Rule.id))?.isRunning, true, "F6 Order A: rule status should update");
    assert.equal((await db.getTunnelById(f6JfTun.id))?.isRunning, false, "F6 Order A: entry rule success MUST NOT overwrite failed JustForward exit probe");
    // Order B: Fresh tunnel where Entry rule succeeds FIRST (before exit probe), then Exit probe fails.
    const f6JfTun2 = await adminCaller.tunnels.create({ name: "F6-JF-SingleExit-2", mode: "jf_tc_l4", entryHostIds: [entry.id], exitHostIds: [exitA.id], loadBalanceStrategy: "round_robin" });
    const f6Rule2 = await adminCaller.rules.create({ name: "F6-Rule-2", tunnelId: f6JfTun2.id, forwardType: "gost", protocol: "tcp", sourcePort: 24402, targetIp: "1.0.0.1", targetPort: 443 });
    await sendAgent(entry.agentToken, "/api/agent/rule-status", { statusType: "rule", ruleId: f6Rule2.id, tunnelId: f6JfTun2.id, sourcePort: 24402, protocol: "tcp", targetPort: 443, isRunning: true, issuedAt: tsBase + 2, installationId: eInst });
    assert.equal((await db.getForwardRuleById(f6Rule2.id))?.isRunning, true);
    assert.equal((await db.getTunnelById(f6JfTun2.id))?.isRunning, false, "F6 Order B: entry rule success alone MUST NOT mark tunnel running before exit probe succeeds");
    await sendAgent(exitA.agentToken, "/api/agent/rule-status", { statusType: "tunnel", tunnelId: f6JfTun2.id, forwardType: "justforward-tunnel-probe", sourcePort: f6JfTun2.listenPort, isRunning: false, message: "bind failed", issuedAt: tsBase + 3, installationId: aInst });
    assert.equal((await db.getTunnelById(f6JfTun2.id))?.isRunning, false);
    // Only exit probe success sets tunnel isRunning=true
    await sendAgent(exitA.agentToken, "/api/agent/rule-status", { statusType: "tunnel", tunnelId: f6JfTun2.id, forwardType: "justforward-tunnel-probe", sourcePort: f6JfTun2.listenPort, isRunning: true, issuedAt: tsBase + 4, installationId: aInst });
    assert.equal((await db.getTunnelById(f6JfTun2.id))?.isRunning, true, "F6: exit probe success sets tunnel running=true");
    await adminCaller.tunnels.delete({ id: f6JfTun.id, confirmRules: true });
    await adminCaller.tunnels.delete({ id: f6JfTun2.id, confirmRules: true });

    // F7: Realm exit rollback preserves healthy old rule status while keeping new rule with missing tunnelExitPort not running in BOTH arrival orders, then promotes on exit recovery.
    const f7RealmTun = await adminCaller.tunnels.create({ name: "F7-Realm-Rollback", mode: "realm_tcp", entryHostIds: [entry.id], exitHostIds: [exitA.id], loadBalanceStrategy: "round_robin" });
    const f7OldRule = await adminCaller.rules.create({ name: "F7-OldHealthy", tunnelId: f7RealmTun.id, forwardType: "gost", protocol: "tcp", sourcePort: 24501, targetIp: "1.1.1.1", targetPort: 443 });
    const f7OldExitPort = Number((await db.getForwardRuleById(f7OldRule.id))!.tunnelExitPort);
    const f7Base = Date.now() + 10_000;
    // Initial healthy state: exit has [probePort, oldExitPort], entry reports oldRule running.
    await sendAgent(exitA.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "realm-tunnel-sync", isRunning: true, readyPorts: [f7RealmTun.listenPort, f7OldExitPort], issuedAt: f7Base, installationId: aInst });
    await sendAgent(entry.agentToken, "/api/agent/rule-status", { statusType: "rule", ruleId: f7OldRule.id, tunnelId: f7RealmTun.id, sourcePort: 24501, protocol: "tcp", targetPort: 443, isRunning: true, issuedAt: f7Base + 1, installationId: eInst });
    assert.equal((await db.getTunnelById(f7RealmTun.id))?.isRunning, true);
    assert.equal((await db.getForwardRuleById(f7OldRule.id))?.isRunning, true);

    // Order A: Add new rule R2; exit fails bind on R2's tunnelExitPort & rolls back to [probePort, oldExitPort]; then entry reports R2 running.
    const f7NewRuleA = await adminCaller.rules.create({ name: "F7-NewFail-OrderA", tunnelId: f7RealmTun.id, forwardType: "gost", protocol: "tcp", sourcePort: 24502, targetIp: "8.8.8.8", targetPort: 443 });
    const f7NewExitPortA = Number((await db.getForwardRuleById(f7NewRuleA.id))!.tunnelExitPort);
    await sendAgent(exitA.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "realm-tunnel-sync", isRunning: false, message: "bind failed", readyPorts: [f7RealmTun.listenPort, f7OldExitPort], issuedAt: f7Base + 2, installationId: aInst });
    await sendAgent(entry.agentToken, "/api/agent/rule-status", { statusType: "rule", ruleId: f7NewRuleA.id, tunnelId: f7RealmTun.id, sourcePort: 24502, protocol: "tcp", targetPort: 443, isRunning: true, issuedAt: f7Base + 3, installationId: eInst });
    assert.equal((await db.getForwardRuleById(f7OldRule.id))?.isRunning, true, "F7 Order A: healthy old rule MUST stay running after rollback");
    assert.equal((await db.getForwardRuleById(f7NewRuleA.id))?.isRunning, false, "F7 Order A: new rule whose tunnelExitPort is missing from readyPorts MUST NOT show running");

    // Order B: Fresh Realm tunnel on exitB (no readyPorts cached yet); entry reports R1 & R2 running FIRST, THEN exitB reports rollback readyPorts=[probePort, R1Port] missing R2Port.
    const f7RealmTunB = await adminCaller.tunnels.create({ name: "F7-Realm-OrderB", mode: "realm_tcp", entryHostIds: [entry.id], exitHostIds: [exitB.id], loadBalanceStrategy: "round_robin" });
    const f7OldB = await adminCaller.rules.create({ name: "F7-OldB", tunnelId: f7RealmTunB.id, forwardType: "gost", protocol: "tcp", sourcePort: 24503, targetIp: "1.1.1.1", targetPort: 80 });
    const f7NewB = await adminCaller.rules.create({ name: "F7-NewB", tunnelId: f7RealmTunB.id, forwardType: "gost", protocol: "tcp", sourcePort: 24504, targetIp: "8.8.8.8", targetPort: 80 });
    const f7OldBPort = Number((await db.getForwardRuleById(f7OldB.id))!.tunnelExitPort);
    await sendAgent(entry.agentToken, "/api/agent/rule-status", { statusType: "rule", ruleId: f7OldB.id, tunnelId: f7RealmTunB.id, sourcePort: 24503, protocol: "tcp", targetPort: 80, isRunning: true, issuedAt: f7Base + 4, installationId: eInst });
    await sendAgent(entry.agentToken, "/api/agent/rule-status", { statusType: "rule", ruleId: f7NewB.id, tunnelId: f7RealmTunB.id, sourcePort: 24504, protocol: "tcp", targetPort: 80, isRunning: true, issuedAt: f7Base + 5, installationId: eInst });
    await sendAgent(exitB.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "realm-tunnel-sync", isRunning: false, message: "bind failed", readyPorts: [f7RealmTunB.listenPort, f7OldBPort], issuedAt: f7Base + 6, installationId: bInst });
    assert.equal((await db.getForwardRuleById(f7OldB.id))?.isRunning, true, "F7 Order B: old rule present in readyPorts MUST stay running");
    assert.equal((await db.getForwardRuleById(f7NewB.id))?.isRunning, false, "F7 Order B: new rule missing from readyPorts MUST be reconciled to not running");

    // Recovery: exitA later binds f7NewExitPortA and reports readyPorts=[probePort, oldExitPort, newExitPortA] -> f7NewRuleA automatically recovers to running=true.
    await sendAgent(exitA.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "realm-tunnel-sync", isRunning: true, readyPorts: [f7RealmTun.listenPort, f7OldExitPort, f7NewExitPortA], issuedAt: f7Base + 7, installationId: aInst });
    assert.equal((await db.getForwardRuleById(f7NewRuleA.id))?.isRunning, true, "F7 recovery: rule promotes to running once its tunnelExitPort appears in readyPorts");
    assert.equal((await db.getForwardRuleById(f7OldRule.id))?.isRunning, true);
    // Entry recovery / host reset clears realmRuleEntryRunning so exit sync alone cannot prematurely promote isRunning=true before entry re-applies.
    await db.updateRuleRunningStatus(f7NewRuleA.id, false);
    clearTunnelRuntimeStatusForHost(entry.id);
    await sendAgent(exitA.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "realm-tunnel-sync", isRunning: true, readyPorts: [f7RealmTun.listenPort, f7OldExitPort, f7NewExitPortA], issuedAt: f7Base + 8, installationId: aInst });
    assert.equal((await db.getForwardRuleById(f7NewRuleA.id))?.isRunning, false, "F7: exit sync alone after entry recovery MUST NOT prematurely promote rule to running");
    // Missing tunnelExitPort (0) must never be treated as ready.
    await executeRaw(`UPDATE "forward_rules" SET "tunnelExitPort" = 0, "isRunning" = 0 WHERE "id" = ?`, [f7NewRuleA.id]);
    await sendAgent(entry.agentToken, "/api/agent/rule-status", { statusType: "rule", ruleId: f7NewRuleA.id, tunnelId: f7RealmTun.id, sourcePort: 24502, protocol: "tcp", targetPort: 443, isRunning: true, issuedAt: f7Base + 9, installationId: eInst });
    assert.equal((await db.getForwardRuleById(f7NewRuleA.id))?.isRunning, false, "F7: Realm rule with missing tunnelExitPort=0 must NOT show running");
    // Legacy exit agent (without readyPorts) failing and then recovering restores rule running status when entry is healthy.
    await sendAgent(entry.agentToken, "/api/agent/rule-status", { statusType: "rule", ruleId: f7OldB.id, tunnelId: f7RealmTunB.id, sourcePort: 24503, protocol: "tcp", targetPort: 80, isRunning: true, issuedAt: f7Base + 10, installationId: eInst });
    await sendAgent(exitB.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "realm-tunnel-sync", isRunning: false, message: "legacy failure", issuedAt: f7Base + 11, installationId: bInst });
    assert.equal((await db.getForwardRuleById(f7OldB.id))?.isRunning, false, "F7 legacy exit failure must mark Realm rule not running");
    await sendAgent(exitB.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "realm-tunnel-sync", isRunning: true, issuedAt: f7Base + 12, installationId: bInst });
    assert.equal((await db.getForwardRuleById(f7OldB.id))?.isRunning, true, "F7 legacy exit recovery without readyPorts must restore healthy entry rule");

    // Multi-entry Realm tunnel tracks entry running per entry host (Entry 2 failure does NOT clobber healthy Entry 1 on exit recovery).
    const entry2 = await adminCaller.hosts.create({ name: "A3-Entry-2", ip: "198.51.100.14", portRangeStart: 10000, portRangeEnd: 50000 });
    const e2Inst = "c".repeat(64);
    await registerAgent(sendAgent, entry2, e2Inst);
    updateAgentToolInventory(entry2.id, { justforward: true, gost: true, realm: true }, now, now);
    const f7MultiEntryTun = await adminCaller.tunnels.create({ name: "F7-Realm-MultiEntry", mode: "realm_tcp", entryHostIds: [entry.id, entry2.id], exitHostIds: [exitB.id], loadBalanceStrategy: "round_robin" });
    const f7MeRule = await adminCaller.rules.create({ name: "F7-ME-Rule", tunnelId: f7MultiEntryTun.id, forwardType: "gost", protocol: "tcp", sourcePort: 24505, targetIp: "1.1.1.1", targetPort: 80 });
    const f7MeExitPort = Number((await db.getForwardRuleById(f7MeRule.id))!.tunnelExitPort);
    await sendAgent(exitB.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "realm-tunnel-sync", isRunning: false, readyPorts: [f7MultiEntryTun.listenPort], issuedAt: f7Base + 13, installationId: bInst });
    await sendAgent(entry.agentToken, "/api/agent/rule-status", { statusType: "rule", ruleId: f7MeRule.id, tunnelId: f7MultiEntryTun.id, sourcePort: 24505, protocol: "tcp", targetPort: 80, isRunning: true, issuedAt: f7Base + 14, installationId: eInst });
    await sendAgent(entry2.agentToken, "/api/agent/rule-status", { statusType: "rule", ruleId: f7MeRule.id, tunnelId: f7MultiEntryTun.id, sourcePort: 24505, protocol: "tcp", targetPort: 80, isRunning: false, issuedAt: f7Base + 15, installationId: e2Inst });
    assert.equal((await db.getForwardRuleById(f7MeRule.id))?.isRunning, false);
    await sendAgent(exitB.agentToken, "/api/agent/rule-status", { statusType: "runtime", forwardType: "realm-tunnel-sync", isRunning: true, readyPorts: [f7MultiEntryTun.listenPort, f7MeExitPort], issuedAt: f7Base + 16, installationId: bInst });
    assert.equal((await db.getForwardRuleById(f7MeRule.id))?.isRunning, true, "F7 multi-entry: healthy entry1 must survive entry2 failure when exit port becomes ready");
    await adminCaller.tunnels.delete({ id: f7MultiEntryTun.id, confirmRules: true });
    await adminCaller.tunnels.delete({ id: f7RealmTun.id, confirmRules: true });
    await adminCaller.tunnels.delete({ id: f7RealmTunB.id, confirmRules: true });

    // F9 Part 1: Malformed failoverTargets JSON MUST be explicitly reported by audit & quarantined on both entry and exit (never silently downgraded to single-target), while healthy sibling rules keep running.
    const f9RealmTun = await adminCaller.tunnels.create({ name: "F9-Realm-Malformed", mode: "realm_tcp", entryHostIds: [entry.id], exitHostIds: [exitA.id], loadBalanceStrategy: "round_robin" });
    const f9DirectBad = await adminCaller.rules.create({
      name: "F9-Direct-Corrupt", hostId: entry.id, forwardType: "realm", protocol: "tcp", sourcePort: 24601,
      targetIp: "198.51.100.90", targetPort: 80, failoverEnabled: true, failoverStrategy: "fallback",
      failoverTargets: [{ targetIp: "198.51.100.91", targetPort: 80 }],
    });
    const f9DirectGood = await adminCaller.rules.create({
      name: "F9-Direct-Healthy", hostId: entry.id, forwardType: "realm", protocol: "tcp", sourcePort: 24602,
      targetIp: "198.51.100.92", targetPort: 80,
    });
    const f9TunBad = await adminCaller.rules.create({
      name: "F9-Tun-Corrupt", tunnelId: f9RealmTun.id, forwardType: "gost", protocol: "tcp", sourcePort: 24603,
      targetIp: "198.51.100.93", targetPort: 80, failoverEnabled: true, failoverStrategy: "fallback",
      failoverTargets: [{ targetIp: "198.51.100.94", targetPort: 80 }],
    });
    const f9TunGood = await adminCaller.rules.create({
      name: "F9-Tun-Healthy", tunnelId: f9RealmTun.id, forwardType: "gost", protocol: "tcp", sourcePort: 24604,
      targetIp: "198.51.100.95", targetPort: 80,
    });
    await executeRaw(`UPDATE "forward_rules" SET "failoverTargets" = '{corrupt-json', "isRunning" = 1 WHERE "id" IN (?, ?)`, [f9DirectBad.id, f9TunBad.id]);
    const f9Audit = await db.listIncompatibleLegacyForwardConfigs();
    assert.ok(f9Audit.some((x) => x.kind === "rule" && x.id === f9DirectBad.id && /failoverTargets/i.test(x.reason)), "F9: audit must explicitly report direct rule with corrupt failoverTargets");
    assert.ok(f9Audit.some((x) => x.kind === "rule" && x.id === f9TunBad.id && /failoverTargets/i.test(x.reason)), "F9: audit must explicitly report tunnel rule with corrupt failoverTargets");
    const hbF9Entry = await sendAgent(entry.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-f9-e", installationId: eInst, forceReconcile: true });
    const hbF9Exit = await sendAgent(exitA.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-f9-x", installationId: aInst, forceReconcile: true });
    const f9RunningIds = new Set((hbF9Entry.runningRules || []).map((r: any) => Number(r.ruleId)));
    assert.equal(f9RunningIds.has(f9DirectBad.id), false, "F9: direct rule with corrupt failoverTargets must NOT silently degrade to single-target");
    assert.equal(f9RunningIds.has(f9TunBad.id), false, "F9: tunnel rule with corrupt failoverTargets must NOT silently degrade to single-target");
    assert.equal(f9RunningIds.has(f9DirectGood.id), true, "F9: healthy direct sibling rule must stay delivered");
    assert.equal(f9RunningIds.has(f9TunGood.id), true, "F9: healthy tunnel sibling rule must stay delivered");
    assert.ok((hbF9Entry.desiredState?.actions || []).some((a: any) => a.op === "remove" && Number(a.ruleId) === f9DirectBad.id));
    assert.ok((hbF9Entry.desiredState?.actions || []).some((a: any) => a.op === "remove" && Number(a.ruleId) === f9TunBad.id));
    const f9ExitAct = (hbF9Exit.desiredState?.actions || []).find((a: any) => a.forwardType === "realm-tunnel-sync");
    const f9ExitToml = Buffer.from(f9ExitAct.managedConfigs[0].contentBase64, "base64").toString("utf8");
    const f9TunBadExitPort = Number((await db.getForwardRuleById(f9TunBad.id))!.tunnelExitPort);
    const f9TunGoodExitPort = Number((await db.getForwardRuleById(f9TunGood.id))!.tunnelExitPort);
    assert.equal(f9ExitToml.includes(`jf-exit-${f9TunBadExitPort}`), false, "F9: tunnel rule with corrupt failoverTargets must be omitted on exit");
    assert.equal(f9ExitToml.includes(`jf-exit-${f9TunGoodExitPort}`), true, "F9: valid sibling tunnel rule must remain on exit");
    await assert.rejects(() => adminCaller.rules.update({ id: f9DirectBad.id, failoverStrategy: "round_robin" }), /备选目标|failoverTargets/);
    await adminCaller.rules.toggle({ id: f9DirectBad.id, isEnabled: false });
    await assert.rejects(() => adminCaller.rules.toggle({ id: f9DirectBad.id, isEnabled: true }), /备选目标|failoverTargets/);
    await assert.rejects(() => adminCaller.rules.update({ id: f9DirectBad.id, isEnabled: true }), /备选目标|failoverTargets/);
    await adminCaller.rules.delete({ id: f9DirectBad.id });
    await adminCaller.rules.delete({ id: f9DirectGood.id });
    await adminCaller.tunnels.delete({ id: f9RealmTun.id, confirmRules: true });
  });
});

test("primary/backup offline-host failover, liveness sweep, protocol-switch & multi-entry test resilience", async () => {
  // 1. Pure routing exit selection: fallback promotes online backup ahead of offline primary; active-active excludes offline exits; all-offline fails open.
  const nowDateFresh = new Date();
  const staleDate = new Date(Date.now() - 10 * 60_000);
  const hostMap = new Map<number, any>([
    [1, { id: 1, isOnline: false, lastHeartbeat: staleDate }],
    [2, { id: 2, isOnline: true, lastHeartbeat: nowDateFresh }],
    [3, { id: 3, isOnline: true, lastHeartbeat: nowDateFresh }],
  ]);
  const eps = [
    { hostId: 1, primary: true },
    { hostId: 2, primary: false },
    { hostId: 3, primary: false },
  ];
  assert.deepEqual(selectRoutingExitsForTunnel(eps, hostMap, "fallback").map((e) => e.hostId), [2, 3, 1], "fallback must promote online backups ahead of offline primary while keeping primary as last resort");
  assert.deepEqual(selectRoutingExitsForTunnel(eps, hostMap, "round_robin").map((e) => e.hostId), [2, 3], "round_robin must exclude confirmed-offline exits when online exits exist");
  assert.deepEqual(selectRoutingExitsForTunnel(eps, hostMap, "ip_hash").map((e) => e.hostId), [2, 3], "ip_hash must exclude confirmed-offline exits when online exits exist");
  const allOffline = new Map<number, any>([
    [1, { id: 1, isOnline: false, lastHeartbeat: staleDate }],
    [2, { id: 2, isOnline: false, lastHeartbeat: staleDate }],
  ]);
  assert.deepEqual(selectRoutingExitsForTunnel(eps.slice(0, 2), allOffline, "fallback").map((e) => e.hostId), [1, 2], "all-offline must fail open to data-plane ordering");

  // 2. Full end-to-end DB + heartbeat + scheduler sweep for GOST (mtls), Realm (realm_tls), and JustForward (jf_tc_l4).
  await withAdminEnv("jf-failover-offline-", { withAgentServer: true }, async ({ adminCaller, sendAgent }) => {
    const entry1 = await adminCaller.hosts.create({ name: "FO-Entry-1", ip: "198.51.100.11", portRangeStart: 10000, portRangeEnd: 50000 });
    const entry2 = await adminCaller.hosts.create({ name: "FO-Entry-2", ip: "198.51.100.12", portRangeStart: 10000, portRangeEnd: 50000 });
    const exitA = await adminCaller.hosts.create({ name: "FO-Exit-Primary", ip: "198.51.100.21", portRangeStart: 10000, portRangeEnd: 50000 });
    const exitB = await adminCaller.hosts.create({ name: "FO-Exit-Backup", ip: "198.51.100.22", portRangeStart: 10000, portRangeEnd: 50000 });
    const now = Date.now(), instE1 = "1".repeat(64), instE2 = "2".repeat(64), instA = "3".repeat(64), instB = "4".repeat(64);
    await registerAgent(sendAgent, entry1, instE1);
    await registerAgent(sendAgent, entry2, instE2);
    await registerAgent(sendAgent, exitA, instA);
    await registerAgent(sendAgent, exitB, instB);
    for (const hid of [entry1.id, entry2.id, exitA.id, exitB.id]) updateAgentToolInventory(hid, { justforward: true, gost: true, realm: true }, now, now);

    const gostTun = await adminCaller.tunnels.create({ name: "FO-GOST-MTLS", mode: "mtls", entryHostIds: [entry1.id, entry2.id], exitHostIds: [exitA.id, exitB.id], loadBalanceStrategy: "fallback", proxyProtocolReceive: true, blockHttp: true });
    const realmTun = await adminCaller.tunnels.create({ name: "FO-Realm-TLS", mode: "realm_tls", entryHostIds: [entry1.id], exitHostIds: [exitA.id, exitB.id], loadBalanceStrategy: "fallback" });
    const jfTun = await adminCaller.tunnels.create({ name: "FO-JF-TCL4", mode: "jf_tc_l4", entryHostIds: [entry1.id], exitHostIds: [exitA.id, exitB.id], loadBalanceStrategy: "fallback" });

    // Updating tunnel mode/name without sending proxyProtocol/block flags preserves existing settings (Tunnels.tsx edit fix).
    await adminCaller.tunnels.update({ id: gostTun.id, name: "FO-GOST-MTLS-Renamed", mode: "mtls" });
    const updatedGostTun = await db.getTunnelById(gostTun.id);
    assert.equal(Boolean(updatedGostTun?.proxyProtocolReceive), true, "tunnel edit without proxyProtocolReceive must preserve existing flag");
    assert.equal(Boolean(updatedGostTun?.blockHttp), true, "tunnel edit without blockHttp must preserve existing flag");

    const rGost = await adminCaller.rules.create({ name: "FO-Rule-GOST", tunnelId: gostTun.id, forwardType: "gost", protocol: "tcp", sourcePort: 25101, targetIp: "203.0.113.10", targetPort: 443 });
    const rRealm = await adminCaller.rules.create({ name: "FO-Rule-Realm", tunnelId: realmTun.id, forwardType: "gost", protocol: "tcp", sourcePort: 25102, targetIp: "203.0.113.11", targetPort: 443 });
    const rJf = await adminCaller.rules.create({ name: "FO-Rule-JF", tunnelId: jfTun.id, forwardType: "gost", protocol: "both", sourcePort: 25103, targetIp: "203.0.113.12", targetPort: 443 });

    // Baseline: both exits online -> primary exitA (198.51.100.21) is node 0 for all three engines; GOST multi-exit uses fast 4s dialTimeout.
    const hbBothOnline = await sendAgent(entry1.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-fo-1", installationId: instE1, forceReconcile: true });
    const gostCfgOnline = parseGostCfg(hbBothOnline);
    const chainOnline = (gostCfgOnline.chains || []).find((c: any) => c.name === `chain-tunnel-${rGost.id}`);
    assert.ok(String(chainOnline.hops[0].nodes[0].addr).startsWith("198.51.100.21:"), `expected primary exitA first when online, got ${chainOnline.hops[0].nodes[0].addr}`);
    const svcOnline = (gostCfgOnline.services || []).find((s: any) => s.name === `jf-${rGost.id}-tcp`);
    assert.equal(svcOnline?.metadata?.dialTimeout, "4s", "multi-exit GOST tunnel must use fast 4s dialTimeout");

    // Simulate exitA & entry2 going offline (stale heartbeat) -> scheduler sweep marks them offline and invalidates affected entry desiredState cache!
    const staleEpoch = Math.floor((Date.now() - 10 * 60_000) / 1000);
    await executeRaw(`UPDATE "hosts" SET "lastHeartbeat" = ? WHERE "id" IN (?, ?)`, [staleEpoch, exitA.id, entry2.id]);
    const markedOffline = await runHostOfflineFailoverSweep();
    assert.ok(markedOffline.includes(exitA.id) && markedOffline.includes(entry2.id), `sweep must detect offline exitA and entry2, got ${JSON.stringify(markedOffline)}`);

    // Entry1 heartbeat immediately receives Backup exitB (198.51.100.22) as Primary #0 across GOST, Realm, AND JustForward, while keeping exitA in tunnelProbes!
    const hbExitAOffline = await sendAgent(entry1.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-fo-1", installationId: instE1 });
    const gostCfgFailover = parseGostCfg(hbExitAOffline);
    const chainFailover = (gostCfgFailover.chains || []).find((c: any) => c.name === `chain-tunnel-${rGost.id}`);
    assert.ok(String(chainFailover.hops[0].nodes[0].addr).startsWith("198.51.100.22:"), `GOST must promote online backup exitB to #0, got ${chainFailover.hops[0].nodes[0].addr}`);
    assert.ok(String(chainFailover.hops[0].nodes[1].addr).startsWith("198.51.100.21:"), `GOST fallback must retain exitA at #1, got ${chainFailover.hops[0].nodes[1].addr}`);

    const realmActFailover = (hbExitAOffline.desiredState?.actions || []).find((a: any) => a.op === "apply" && Number(a.ruleId) === rRealm.id);
    assert.equal(realmActFailover?.portForward?.targetHost, "198.51.100.22", "Realm fallback must promote online backup exitB to primary targetHost");
    assert.ok(String(realmActFailover?.portForward?.extraRemotes?.[0] || "").startsWith("198.51.100.21:"), "Realm fallback must keep offline exitA as backup extraRemote");

    const jfActFailover = (hbExitAOffline.desiredState?.actions || []).find((a: any) => a.op === "apply" && Number(a.ruleId) === rJf.id);
    assert.equal(jfActFailover?.portForward?.targetHost, "198.51.100.22", "JustForward fallback must promote online backup exitB to primary targetHost");
    const jfGuardFailover = (hbExitAOffline.guardRules || []).find((g: any) => Number(g.ruleId) === rJf.id);
    assert.equal(jfGuardFailover?.targetIp, "198.51.100.22", "JustForward UDP userspace guard must also promote online backup exitB to primary targetIp");

    const gostProbes = (hbExitAOffline.tunnelProbes || []).filter((p: any) => Number(p.tunnelId) === gostTun.id);
    assert.equal(gostProbes.length, 2, "tunnelProbes must continue probing both primary and backup exits for UI visibility");

    // Multi-entry tunnels.test skips offline entry2 when entry1 is online (prevents 45s manual test hang).
    await adminCaller.tunnels.test({ id: gostTun.id });
    const pendingEntry1 = await db.getPendingForwardTestsByHost(entry1.id);
    const pendingEntry2 = await db.getPendingForwardTestsByHost(entry2.id);
    assert.ok(pendingEntry1.length > 0, "online entry1 must receive manual tunnel test probes");
    assert.equal(pendingEntry2.length, 0, "offline entry2 must be skipped when an online entry host is available");

    // When exitA reconnects, entry1 desiredState cache is invalidated and exitA is restored to Primary #0!
    await sendAgent(exitA.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-fo-a-2", installationId: instA });
    const hbRecovered = await sendAgent(entry1.agentToken, "/api/agent/heartbeat", { agentVersion: "2.2.210", agentBootId: "boot-fo-1", installationId: instE1 });
    const chainRecovered = (parseGostCfg(hbRecovered).chains || []).find((c: any) => c.name === `chain-tunnel-${rGost.id}`);
    assert.ok(String(chainRecovered.hops[0].nodes[0].addr).startsWith("198.51.100.21:"), `GOST must restore recovered primary exitA to #0, got ${chainRecovered.hops[0].nodes[0].addr}`);
  });
});
