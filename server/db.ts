import { eq } from "drizzle-orm";
import { users } from "../drizzle/schema";
import { hashPassword } from "./password";
import { connectDatabase, executeRaw, getDb, getDatabaseKind, insertAndGetId, nowDate, queryRaw, rawAffectedRows, refreshDatabasePoolSettings, withDatabaseTransaction } from "./dbRuntime";
import { ensureDatabaseSchema } from "./dbSchema";
import { boolLiteral, castInteger, quoteIdentifier } from "./dbCompat";
import { maintainCurrentPostgresqlDatabase } from "./postgresqlMaintenance";
import { maintainCurrentMysqlDatabase } from "./mysqlMaintenance";
import { randomBuiltinAvatarValue } from "../shared/avatar";
import { backfillManualEntitlementsFromEffectiveUsers, migrateLegacyUserAvatars } from "./repositories/userRepository";
import { ensureTrafficStatBucketsBackfilled, ensureUserTrafficCountersBackfilled } from "./repositories/metricsRepository";
import { getSetting, setSetting } from "./repositories/settingsRepository";
import { purgeSettledPendingForwardRuleDeletes, repairConflictingProtocolPortRules } from "./repositories/forwardRuleRepository";
import { isDevPanelMode, seedDevPanelData } from "./devPanel";
import { repairPortForwardRuleHostReferences } from "./portForwardRuleHosts";
import { backfillTunnelExitGroupReferences } from "./repositories/tunnelRepository";
import { repairForwardGroupRuleIntegrity } from "./forwardGroupRuleIntegrity";
import { databaseHealth, describeDatabaseError } from "./databaseHealthState";
import { withDatabaseMaintenanceBudget } from "./databaseNetworkGuard";

export { getDb, refreshDatabasePoolSettings, withDatabaseTransaction } from "./dbRuntime";
export * from "./repositories/userRepository";
export * from "./repositories/hostRepository";
export * from "./repositories/forwardRuleRepository";
export * from "./repositories/tunnelRepository";
export * from "./repositories/metricsRepository";
export * from "./repositories/probeCounterRepository";
export * from "./repositories/tokenRepository";
export * from "./forwardGroupRuleIntegrity";
export * from "./repositories/dashboardRepository";
export * from "./repositories/forwardTestRepository";
export * from "./repositories/permissionRepository";
export * from "./repositories/settingsRepository";
export * from "./repositories/forwardGroupRepository";

const q = quoteIdentifier, nowSec = () => String(Math.floor(Date.now() / 1000));
export const DEFAULT_ADMIN_USERNAME = "JustForward", DEFAULT_ADMIN_PASSWORD = "JustForward";

async function runOnce<T>(marker: string, fallback: T, work: () => Promise<T>): Promise<T> {
  if (await getSetting(marker)) return fallback;
  const r = await work();
  await setSetting(marker, nowSec());
  return r;
}

const legacyRateExpr = (col: string) => { const c = q(col), r = castInteger(`ROUND(${c} / 1048576.0)`); return `CASE WHEN ${c} >= 10240 THEN CASE WHEN ${r} < 1 THEN 1 ELSE ${r} END ELSE ${c} END`; };

export const clearLegacyTunnelRuleLatencyHistoryOnce = () => runOnce("tunnel-rule-exit-latency-v1", 0, async () =>
  rawAffectedRows(await executeRaw(`DELETE FROM ${q("tcping_stats")} WHERE ${q("ruleId")} IN (SELECT ${q("id")} FROM ${q("forward_rules")} WHERE ${q("tunnelId")} IS NOT NULL AND ${q("tunnelId")} <> 0)`)));

const backfillOrder = async (table: string, whereSql = "", params: any[] = []) => {
  const rows = await queryRaw<{ id: number }>(`SELECT ${q("id")} FROM ${q(table)}${whereSql} ORDER BY ${q("createdAt")} DESC, ${q("id")} DESC`, params);
  for (const [i, row] of rows.entries()) await executeRaw(`UPDATE ${q(table)} SET ${q("sortOrder")} = ? WHERE ${q("id")} = ?`, [i, Number(row.id)]);
};

export const initDatabase = () => withDatabaseMaintenanceBudget(async () => {
  const t0 = Date.now();
  const runStep = async <T>(name: string, work: () => Promise<T> | T) => {
    const s = Date.now(), warn = setInterval(() => console.warn(`[Database] initialization step pending step=${name} durationMs=${Date.now() - s}; check database load, locks and permissions`), 30_000);
    warn.unref();
    try { return await work(); }
    catch (e) { console.error(`[Database] initialization step failed step=${name} code=${describeDatabaseError(e, true)?.code || "INITIALIZATION_FAILED"}`); throw e; }
    finally { clearInterval(warn); const d = Date.now() - s; if (d >= 2_000) console.warn(`[Database] initialization step slow step=${name} durationMs=${d}`); }
  };
  const runOpt = (name: string, label: string, work: () => Promise<unknown>) =>
    runStep(name, () => work().catch((e) => console.warn(`${label}:`, e instanceof Error ? e.message : String(e))));

  try {
    const db = await runStep("connect", () => connectDatabase()), kind = getDatabaseKind();
    if (!db || !kind) { databaseHealth.notConfigured(); console.warn("[Database] Not configured. Open the panel to complete setup."); return { configured: false, ready: false, hasAdmin: false } as const; }
    await runStep("schema", () => ensureDatabaseSchema());

    const steps: Array<[string, string, () => Promise<unknown>]> = [
      ["drop-retired-rule-groups", "[Database] Retired rule group table cleanup skipped", () => runOnce("drop-retired-rule-groups-v1", undefined, async () => { await executeRaw(`DROP TABLE IF EXISTS ${q("rule_group_members")}`); await executeRaw(`DROP TABLE IF EXISTS ${q("rule_groups")}`); })],
      ["clear-legacy-traffic-padding", "[Database] Legacy traffic padding cleanup skipped", async () => {
        const c = await runOnce("legacy-traffic-padding-disabled-v1", 0, async () => rawAffectedRows(await executeRaw(`UPDATE ${q("tunnels")} SET ${q("trafficPaddingEnabled")} = ${boolLiteral(false)}, ${q("trafficPaddingRatio")} = 0, ${q("trafficPaddingMaxMbps")} = 0 WHERE ${q("trafficPaddingEnabled")} = ${boolLiteral(true)} OR ${q("trafficPaddingRatio")} <> 0 OR ${q("trafficPaddingMaxMbps")} <> 0`)));
        if (c > 0) console.log(`[Database] Cleared legacy traffic padding settings count=${c}`);
      }],
      ["refresh-pool-settings", "[Database] Automatic pool sizing skipped", refreshDatabasePoolSettings],
      ["clear-legacy-latency", "[Database] Legacy tunnel rule latency cleanup skipped", async () => { const c = await clearLegacyTunnelRuleLatencyHistoryOnce(); if (c > 0) console.log(`[Database] Cleared legacy tunnel rule latency samples count=${c}`); }],
      ["repair-rule-hosts", "[Database] Port-forward rule host repair skipped", async () => { const r = await runOnce("port-forward-rule-host-reference-repair-v1", [] as any[], repairPortForwardRuleHostReferences); if (r.length > 0) console.log(`[Database] Repaired stale port-forward rule hosts count=${r.length}`); }],
      ["repair-port-conflicts", "[Database] Same-port rule conflict repair skipped", async () => { const r = await repairConflictingProtocolPortRules(); if (r.length > 0) console.warn(`[Database] Disabled conflicting same-port rules count=${r.length}`); }],
      ["repair-forward-groups", "[Database] Forward-group rule integrity repair skipped", async () => { const r = await repairForwardGroupRuleIntegrity(); if (r.orphanRules + r.legacyRules + r.legacyPointers + r.orphanTemplates > 0) console.warn(`[Database] Repaired historical forward-group rule references orphanRules=${r.orphanRules} legacyRules=${r.legacyRules} legacyPointers=${r.legacyPointers} orphanTemplates=${r.orphanTemplates}`); }],
      ["purge-pending-rules", "[Database] Pending forward rule purge skipped", async () => { const c = await purgeSettledPendingForwardRuleDeletes(); if (c > 0) console.log(`[Database] Purged settled pending forward rules count=${c}`); }],
      ["backfill-proxy-protocol", "[Database] PROXY Protocol split backfill skipped", () => runOnce("proxy-protocol-split-v1", undefined, async () => { if (!await getDb()) return; await executeRaw(`UPDATE ${q("forward_rules")} SET ${q("proxyProtocolExitReceive")} = ${boolLiteral(true)}, ${q("proxyProtocolExitSend")} = ${boolLiteral(true)} WHERE ${q("tunnelId")} IS NOT NULL AND ${q("proxyProtocolSend")} = ${boolLiteral(true)}`); console.log("[Database] Backfilled split PROXY Protocol settings for tunnel rules"); })],
      ["backfill-rate-limits", "[Database] Rate limit unit backfill skipped", () => runOnce("rate-limit-mbps-v1", undefined, async () => { await executeRaw(`UPDATE ${q("users")} SET ${q("gostRateLimitIn")} = ${legacyRateExpr("gostRateLimitIn")}, ${q("gostRateLimitOut")} = ${legacyRateExpr("gostRateLimitOut")} WHERE ${q("gostRateLimitIn")} >= 10240 OR ${q("gostRateLimitOut")} >= 10240`); console.log("[Database] Backfilled tunnel rate limits from legacy byte-rate storage to Mbps values"); })],
      ["backfill-link-order", "[Database] Link management sort order backfill skipped", () => runOnce("link-management-sort-order-v1", undefined, async () => { await backfillOrder("tunnels"); await backfillOrder("forward_groups", ` WHERE ${q("groupMode")} = ?`, ["port"]); console.log("[Database] Backfilled link management display order"); })],
      ["repair-fractional-ports", "[Database] Fractional port repair skipped", async () => {
        if (getDatabaseKind() !== "sqlite") return;
        const n = await runOnce("repair-fractional-ports-v1", 0, async () => {
          let c = 0;
          for (const [t, cols] of [["forward_rules", ["sourcePort", "targetPort", "gostRelayPort", "tunnelExitPort", "udpOverTcpPort"]], ["tunnels", ["listenPort"]]] as Array<[string, string[]]>) {
            for (const col of cols) c += rawAffectedRows(await executeRaw(`UPDATE ${q(t)} SET ${q(col)} = CAST(${q(col)} AS INTEGER) WHERE typeof(${q(col)}) = 'real'`));
          }
          return c;
        });
        if (n > 0) console.warn(`[Database] Truncated fractional port values to integers rows=${n}`);
      }],
      ["backfill-rule-order", "[Database] Forward rule sort order backfill skipped", () => runOnce("forward-rule-sort-order-v1", undefined, async () => {
        const cat = `CASE WHEN g.${q("groupMode")} = 'port' THEN 'local' WHEN r.${q("tunnelId")} IS NOT NULL AND r.${q("tunnelId")} <> 0 THEN 'tunnel' ELSE 'local' END`;
        const rows = await queryRaw<{ id: number; userId: number; category: string }>(`SELECT r.${q("id")} AS ${q("id")}, r.${q("userId")} AS ${q("userId")}, ${cat} AS ${q("category")} FROM ${q("forward_rules")} r LEFT JOIN ${q("forward_groups")} g ON g.${q("id")} = r.${q("forwardGroupId")} WHERE r.${q("pendingDelete")} = ${boolLiteral(false)} AND r.${q("forwardGroupRuleId")} IS NULL AND r.${q("id")} NOT IN (SELECT ${q("ruleId")} FROM ${q("forward_group_members")} WHERE ${q("ruleId")} IS NOT NULL) ORDER BY r.${q("userId")} ASC, ${cat} ASC, r.${q("createdAt")} DESC, r.${q("id")} DESC`);
        const counters = new Map<string, number>();
        for (const r of rows) { const k = `${Number(r.userId || 0)}:${String(r.category || "local")}`, idx = counters.get(k) || 0; counters.set(k, idx + 1); await executeRaw(`UPDATE ${q("forward_rules")} SET ${q("sortOrder")} = ? WHERE ${q("id")} = ?`, [idx, Number(r.id)]); }
        console.log("[Database] Backfilled forward rule display order");
      })],
      ["backfill-tunnel-exit-groups", "[Database] Tunnel exit group reference backfill skipped", () => runOnce("tunnel-exit-group-reference-v1", undefined, async () => { const c = await backfillTunnelExitGroupReferences(); if (c > 0) console.log(`[Database] Backfilled tunnel exit group references count=${c}`); })],
      ["backfill-traffic-buckets", "[TrafficSummary] Startup bucket backfill skipped", ensureTrafficStatBucketsBackfilled],
      ["backfill-traffic-counters", "[TrafficCounter] Startup cumulative counter backfill skipped", ensureUserTrafficCountersBackfilled],
      ["backfill-manual-entitlements", "[Database] Manual entitlement backfill skipped", backfillManualEntitlementsFromEffectiveUsers],
      ["seed-dev-panel", "[DevPanel] Seed data skipped", seedDevPanelData],
      ["postgres-health-check", "[PostgreSQL] Startup health check skipped", maintainCurrentPostgresqlDatabase],
      ["mysql-health-check", "[MySQL] Startup health check skipped", maintainCurrentMysqlDatabase],
    ];
    for (const [name, label, work] of steps) await runOpt(name, label, work);

    const migAv = await runStep("migrate-avatars", () => runOnce("legacy-user-avatar-preset-migration-v1", 0, migrateLegacyUserAvatars));
    if (migAv > 0) console.log(`[Database] Migrated legacy preset avatars count=${migAv}`);
    if (await runStep("seed-default-admin", ensureDefaultAdminUser)) console.log(`[Database] Seeded default administrator account (${DEFAULT_ADMIN_USERNAME}); password change required on first login`);
    const hasAdmin = await runStep("check-admin", hasAdminUser);
    console.log(`[Database] Initialization complete (${kind}, ${hasAdmin ? "admin exists" : "no admin yet"}) durationMs=${Date.now() - t0}`);
    databaseHealth.healthy();
    return { configured: true, ready: true, hasAdmin, kind } as const;
  } catch (e) {
    databaseHealth.unavailable(e, true);
    const raw = e instanceof Error ? e.message : String(e);
    const msg = String((e as any)?.code || "") === "ENOTFOUND" || /getaddrinfo ENOTFOUND/i.test(raw)
      ? `cannot resolve database host ${String((e as any)?.hostname || "").trim() || raw.match(/ENOTFOUND\s+([^\s]+)/i)?.[1] || "database host"}; check the address from inside the panel container`
      : raw;
    console.error(`[Database] Initialization failed after ${Date.now() - t0}ms: ${msg}`);
    return { configured: true, ready: false, hasAdmin: false, error: msg } as const;
  }
});

export async function hasAdminUser() {
  const db = await getDb();
  return !!db && (await db.select({ id: users.id }).from(users).where(eq(users.role, "admin")).limit(1)).length > 0;
}

export async function ensureDefaultAdminUser(): Promise<boolean> {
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
