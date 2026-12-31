import { eq } from "drizzle-orm";
import { users } from "../drizzle/schema";
import { backfillManualEntitlementsFromEffectiveUsers, getUserByUsername, hashPassword, migrateLegacyUserAvatars } from "./repositories/userRepository";
import { boolLiteral, castInteger, connectDatabase, executeRaw, getDatabaseKind, getDb, insertAndGetId, maintainCurrentMysqlDatabase, maintainCurrentPostgresqlDatabase, nowDate, queryRaw, quoteIdentifier as q, rawAffectedRows, refreshDatabasePoolSettings, withDatabaseTransaction } from "./dbRuntime";
import { ensureDatabaseSchema, MIGRATION_TABLES } from "./dbSchema";
import { builtinAvatarForSeed, randomBuiltinAvatarValue } from "../shared/avatar";
import { AGENT_VERSION } from "../shared/versions";
import { ensureTrafficStatBucketsBackfilled, ensureUserTrafficCountersBackfilled } from "./repositories/metricsRepository";
import { getSetting, setSetting, setSettings } from "./repositories/settingsRepository";
import { purgeSettledPendingForwardRuleDeletes, repairConflictingProtocolPortRules, reportIncompatibleLegacyForwardConfigs } from "./repositories/forwardRuleRepository";
import { DEV_ADMIN_PASSWORD, DEV_ADMIN_USERNAME, isDevPanelMode } from "./env";
import { repairPortForwardRuleHostReferences } from "./repositories/hostRepository";
import { backfillTunnelExitGroupReferences } from "./repositories/tunnelRepository";
import { repairForwardGroupRuleIntegrity } from "./repositories/forwardGroupRepository";
import { databaseHealth, describeDatabaseError, withDatabaseMaintenanceBudget } from "./databaseHealthState";

export { getDb, refreshDatabasePoolSettings, withDatabaseTransaction } from "./dbRuntime";
export * from "./repositories/userRepository";
export * from "./repositories/hostRepository";
export * from "./repositories/forwardRuleRepository";
export * from "./repositories/tunnelRepository";
export * from "./repositories/metricsRepository";
export * from "./repositories/settingsRepository";
export * from "./repositories/forwardGroupRepository";
export const DEFAULT_ADMIN_USERNAME = "JustForward", DEFAULT_ADMIN_PASSWORD = "JustForward";
async function runOnce<T>(marker: string, fallback: T, work: () => Promise<T>): Promise<T> { if (await getSetting(marker)) return fallback; const r = await work(); await setSetting(marker, String(Math.floor(Date.now() / 1000))); return r; }
const legacyRateExpr = (col: string) => { const c = q(col), r = castInteger(`ROUND(${c} / 1048576.0)`); return `CASE WHEN ${c} >= 10240 THEN CASE WHEN ${r} < 1 THEN 1 ELSE ${r} END ELSE ${c} END`; };
const backfillOrder = async (table: string, whereSql = "", params: any[] = []) => { for (const [i, row] of (await queryRaw<{ id: number }>(`SELECT ${q("id")} FROM ${q(table)}${whereSql} ORDER BY ${q("createdAt")} DESC, ${q("id")} DESC`, params)).entries()) await executeRaw(`UPDATE ${q(table)} SET ${q("sortOrder")} = ? WHERE ${q("id")} = ?`, [i, Number(row.id)]); };
const hasAdminUser = async () => { const db = await getDb(); return !!db && (await db.select({ id: users.id }).from(users).where(eq(users.role, "admin")).limit(1)).length > 0; };
async function seedDevPanelData() {
  if (!isDevPanelMode() || (await getSetting("devPanelSeedVersion")) === "justforward-v1") return;
  await withDatabaseTransaction(async () => {
    for (const t of [...MIGRATION_TABLES].reverse()) if (t !== "users" && t !== "system_settings") await executeRaw(`DELETE FROM ${q(t)}`);
    await executeRaw(`DELETE FROM ${q("users")} WHERE ${q("username")} <> ?`, [DEV_ADMIN_USERNAME]);
    const db = await getDb(); if (!db) throw new Error("Database not available"); const now = nowDate(), exp = new Date(Date.now() + 30 * 86_400_000);
    const adminPatch = { username: DEV_ADMIN_USERNAME, password: hashPassword(DEV_ADMIN_PASSWORD), name: "Local Dev Admin", email: DEV_ADMIN_USERNAME, role: "admin", accountEnabled: true, canAddRules: true, manualCanAddRules: true, maxRules: 0, maxPorts: 0, maxConnections: 0, maxIPs: 0, manualMaxRules: 0, manualMaxPorts: 0, manualMaxConnections: 0, manualMaxIPs: 0, trafficLimit: 0, manualTrafficLimit: 0, updatedAt: now };
    const existing = await getUserByUsername(DEV_ADMIN_USERNAME);
    const adminId = existing ? (await db.update(users).set(adminPatch).where(eq(users.id, existing.id)), existing.id) : await insertAndGetId("users", { ...adminPatch, avatar: builtinAvatarForSeed("justforward-dev-admin"), createdAt: now, lastSignedIn: now });
    const userId = await insertAndGetId("users", { username: "edge.user@justforward.local", password: hashPassword("justforward-edge"), name: "Edge User", email: "edge.user@justforward.local", role: "user", accountEnabled: true, canAddRules: true, manualCanAddRules: true, maxRules: 12, maxPorts: 24, maxConnections: 4000, maxIPs: 24, manualMaxRules: 12, manualMaxPorts: 24, manualMaxConnections: 4000, manualMaxIPs: 24, trafficLimit: Math.round(420 * 1024 ** 3), trafficUsed: Math.round(64 * 1024 ** 3), manualTrafficLimit: Math.round(420 * 1024 ** 3), expiresAt: exp, manualExpiresAt: exp, trafficAutoReset: true, trafficResetDay: 1, avatar: builtinAvatarForSeed("dev-user-edge"), createdAt: now, updatedAt: now, lastSignedIn: now });
    const hostBase = { agentVersion: AGENT_VERSION, isOnline: true, lastHeartbeat: now, portRangeStart: 10000, portRangeEnd: 29999, networkInterface: "eth0", userId: adminId, createdAt: now, updatedAt: now };
    const entryHostId = await insertAndGetId("hosts", { ...hostBase, name: "HK Entry 01", hostType: "master", ip: "192.0.2.21", ipv4: "192.0.2.21", entryIp: "hk-entry.dev.justforward.local", agentToken: "dev-token-hk-entry-01", osInfo: "Ubuntu 24.04 LTS", cpuInfo: "Intel Xeon Gold", memoryTotal: 8 * 1024 ** 3, sortOrder: 1 });
    const exitHostId = await insertAndGetId("hosts", { ...hostBase, name: "JP Exit 02", hostType: "slave", ip: "198.51.100.22", ipv4: "198.51.100.22", entryIp: "jp-exit.dev.justforward.local", agentToken: "dev-token-jp-exit-02", osInfo: "Debian 12", cpuInfo: "AMD EPYC", memoryTotal: 16 * 1024 ** 3, sortOrder: 2 });
    const tunnelId = await insertAndGetId("tunnels", { userId: adminId, name: "HK -> JP TLS Tunnel", entryHostId, exitHostId, mode: "tls", secret: "dev-secret", listenPort: 24001, rateLimitMbps: 300, portRangeStart: 24000, portRangeEnd: 24999, networkType: "public", connectHost: "jp-exit.dev.justforward.local", isEnabled: true, isRunning: true, lastLatencyMs: 42, lastTestStatus: "success", lastTestMessage: "Healthy", lastTestAt: now, sortOrder: 0, createdAt: now, updatedAt: now });
    await insertAndGetId("user_host_permissions", { userId, hostId: entryHostId, createdAt: now });
    await insertAndGetId("user_tunnel_permissions", { userId, tunnelId, createdAt: now });
    await setSettings({ siteTitle: "JustForward", authCaptchaEnabled: "true", authCaptchaProvider: "random", allowPrivateRuleTargets: "false", sequentialPortAllocation: "true", devPanelSeedVersion: "justforward-v1" });
  });
}
async function ensureDefaultAdminUser(): Promise<boolean> {
  if (isDevPanelMode() || !await getDb()) return false;
  return withDatabaseTransaction(async () => {
    const kind = getDatabaseKind();
    if (kind && kind !== "sqlite") {
      const t = q("system_settings"), k = q("key"), v = q("value"), u = q("updatedAt");
      await executeRaw(kind === "postgresql" ? `INSERT INTO ${t} (${k}, ${v}, ${u}) VALUES (?, ?, ?) ON CONFLICT (${k}) DO NOTHING` : `INSERT IGNORE INTO ${t} (${k}, ${v}, ${u}) VALUES (?, ?, ?)`, ["setupAdminInitLock", "1", Math.floor(Date.now() / 1000)]);
      await queryRaw(`SELECT ${k} FROM ${t} WHERE ${k} = ? FOR UPDATE`, ["setupAdminInitLock"]);
    }
    if (await hasAdminUser()) return false;
    await insertAndGetId("users", { username: DEFAULT_ADMIN_USERNAME, password: hashPassword(DEFAULT_ADMIN_PASSWORD), name: DEFAULT_ADMIN_USERNAME, email: null, avatar: randomBuiltinAvatarValue(), role: "admin", accountEnabled: true, mustChangePassword: true, canAddRules: true, manualCanAddRules: true, createdAt: nowDate(), updatedAt: nowDate(), lastSignedIn: nowDate() });
    return true;
  });
}
export const initDatabase = () => withDatabaseMaintenanceBudget(async () => {
  const t0 = Date.now(), runStep = async <T>(name: string, work: () => Promise<T> | T) => {
    const s = Date.now(), warn = setInterval(() => console.warn(`[Database] initialization step pending step=${name} durationMs=${Date.now() - s}`), 30_000); warn.unref();
    try { return await work(); } catch (e) { console.error(`[Database] initialization step failed step=${name} code=${describeDatabaseError(e, true)?.code || "INITIALIZATION_FAILED"}`); throw e; }
    finally { clearInterval(warn); const d = Date.now() - s; if (d >= 2_000) console.warn(`[Database] initialization step slow step=${name} durationMs=${d}`); }
  };
  try {
    const db = await runStep("connect", () => connectDatabase()), kind = getDatabaseKind();
    if (!db || !kind) { databaseHealth.notConfigured(); console.warn("[Database] Not configured. Open the panel to complete setup."); return { configured: false, ready: false, hasAdmin: false } as const; }
    await runStep("schema", () => ensureDatabaseSchema());
    const steps: Array<[string, () => Promise<unknown>]> = [
      ["drop-retired-rule-groups", () => runOnce("drop-retired-rule-groups-v1", undefined, async () => { await executeRaw(`DROP TABLE IF EXISTS ${q("rule_group_members")}`); await executeRaw(`DROP TABLE IF EXISTS ${q("rule_groups")}`); })],
      ["clear-legacy-traffic-padding", () => runOnce("legacy-traffic-padding-disabled-v1", 0, async () => rawAffectedRows(await executeRaw(`UPDATE ${q("tunnels")} SET ${q("trafficPaddingEnabled")} = ${boolLiteral(false)}, ${q("trafficPaddingRatio")} = 0, ${q("trafficPaddingMaxMbps")} = 0 WHERE ${q("trafficPaddingEnabled")} = ${boolLiteral(true)} OR ${q("trafficPaddingRatio")} <> 0 OR ${q("trafficPaddingMaxMbps")} <> 0`)))],
      ["refresh-pool-settings", refreshDatabasePoolSettings],
      ["clear-legacy-latency", () => runOnce("tunnel-rule-exit-latency-v1", 0, async () => rawAffectedRows(await executeRaw(`DELETE FROM ${q("tcping_stats")} WHERE ${q("ruleId")} IN (SELECT ${q("id")} FROM ${q("forward_rules")} WHERE ${q("tunnelId")} IS NOT NULL AND ${q("tunnelId")} <> 0)`)))],
      ["repair-rule-hosts", () => runOnce("port-forward-rule-host-reference-repair-v1", [] as any[], repairPortForwardRuleHostReferences)],
      ["repair-port-conflicts", repairConflictingProtocolPortRules], ["audit-legacy-forward-configs", reportIncompatibleLegacyForwardConfigs], ["repair-forward-groups", repairForwardGroupRuleIntegrity], ["purge-pending-rules", purgeSettledPendingForwardRuleDeletes],
      ["backfill-proxy-protocol", () => runOnce("proxy-protocol-split-v1", undefined, async () => { await executeRaw(`UPDATE ${q("forward_rules")} SET ${q("proxyProtocolExitReceive")} = ${boolLiteral(true)}, ${q("proxyProtocolExitSend")} = ${boolLiteral(true)} WHERE ${q("tunnelId")} IS NOT NULL AND ${q("proxyProtocolSend")} = ${boolLiteral(true)}`); })],
      ["backfill-rate-limits", () => runOnce("rate-limit-mbps-v1", undefined, async () => { await executeRaw(`UPDATE ${q("users")} SET ${q("gostRateLimitIn")} = ${legacyRateExpr("gostRateLimitIn")}, ${q("gostRateLimitOut")} = ${legacyRateExpr("gostRateLimitOut")} WHERE ${q("gostRateLimitIn")} >= 10240 OR ${q("gostRateLimitOut")} >= 10240`); })],
      ["backfill-link-order", () => runOnce("link-management-sort-order-v1", undefined, async () => { await backfillOrder("tunnels"); await backfillOrder("forward_groups", ` WHERE ${q("groupMode")} = ?`, ["port"]); })],
      ["repair-fractional-ports", async () => { if (getDatabaseKind() === "sqlite") await runOnce("repair-fractional-ports-v1", 0, async () => { for (const [t, cols] of [["forward_rules", ["sourcePort", "targetPort", "gostRelayPort", "tunnelExitPort", "udpOverTcpPort"]], ["tunnels", ["listenPort"]]] as const) for (const col of cols) await executeRaw(`UPDATE ${q(t)} SET ${q(col)} = CAST(${q(col)} AS INTEGER) WHERE typeof(${q(col)}) = 'real'`); return 1; }); }],
      ["backfill-rule-order", () => runOnce("forward-rule-sort-order-v1", undefined, async () => {
        const cat = `CASE WHEN g.${q("groupMode")} = 'port' THEN 'local' WHEN r.${q("tunnelId")} IS NOT NULL AND r.${q("tunnelId")} <> 0 THEN 'tunnel' ELSE 'local' END`, counters = new Map<string, number>();
        for (const r of await queryRaw<{ id: number; userId: number; category: string }>(`SELECT r.${q("id")} AS ${q("id")}, r.${q("userId")} AS ${q("userId")}, ${cat} AS ${q("category")} FROM ${q("forward_rules")} r LEFT JOIN ${q("forward_groups")} g ON g.${q("id")} = r.${q("forwardGroupId")} WHERE r.${q("pendingDelete")} = ${boolLiteral(false)} AND r.${q("forwardGroupRuleId")} IS NULL AND r.${q("id")} NOT IN (SELECT ${q("ruleId")} FROM ${q("forward_group_members")} WHERE ${q("ruleId")} IS NOT NULL) ORDER BY r.${q("userId")} ASC, ${cat} ASC, r.${q("createdAt")} DESC, r.${q("id")} DESC`)) {
          const k = `${Number(r.userId || 0)}:${String(r.category || "local")}`, idx = counters.get(k) || 0; counters.set(k, idx + 1); await executeRaw(`UPDATE ${q("forward_rules")} SET ${q("sortOrder")} = ? WHERE ${q("id")} = ?`, [idx, Number(r.id)]);
        }
      })],
      ["backfill-tunnel-exit-groups", () => runOnce("tunnel-exit-group-reference-v1", undefined, backfillTunnelExitGroupReferences)],
      ["backfill-traffic-buckets", ensureTrafficStatBucketsBackfilled], ["backfill-traffic-counters", ensureUserTrafficCountersBackfilled],
      ["backfill-manual-entitlements", backfillManualEntitlementsFromEffectiveUsers], ["seed-dev-panel", seedDevPanelData],
      ["postgres-health-check", maintainCurrentPostgresqlDatabase], ["mysql-health-check", maintainCurrentMysqlDatabase],
    ];
    for (const [name, work] of steps) await runStep(name, () => work().catch((e) => console.warn(`[Database] ${name} skipped:`, e instanceof Error ? e.message : String(e))));
    await runStep("migrate-avatars", () => runOnce("legacy-user-avatar-preset-migration-v1", 0, migrateLegacyUserAvatars));
    if (await runStep("seed-default-admin", ensureDefaultAdminUser)) console.log(`[Database] Seeded default administrator account (${DEFAULT_ADMIN_USERNAME}); password change required on first login`);
    const hasAdmin = await runStep("check-admin", hasAdminUser);
    console.log(`[Database] Initialization complete (${kind}, ${hasAdmin ? "admin exists" : "no admin yet"}) durationMs=${Date.now() - t0}`);
    databaseHealth.healthy(); return { configured: true, ready: true, hasAdmin, kind } as const;
  } catch (e) {
    databaseHealth.unavailable(e, true);
    const raw = e instanceof Error ? e.message : String(e), msg = String((e as any)?.code || "") === "ENOTFOUND" || /getaddrinfo ENOTFOUND/i.test(raw) ? `cannot resolve database host ${String((e as any)?.hostname || "").trim() || raw.match(/ENOTFOUND\s+([^\s]+)/i)?.[1] || "database host"}; check the address from inside the panel container` : raw;
    console.error(`[Database] Initialization failed after ${Date.now() - t0}ms: ${msg}`);
    return { configured: true, ready: false, hasAdmin: false, error: msg } as const;
  }
});
