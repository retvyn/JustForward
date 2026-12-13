import { getDatabaseTableDefs } from "./dbSchema";
import { getDatabaseKind, getPool } from "./dbRuntime";
import { getSetting, setSetting } from "./repositories/settingsRepository";

const HEALTH_CHECK_NAME = "mysql-health-20260612-query-cache-v1", HEALTH_CHECK_SETTING_KEY = "mysqlHealthCheckCompleted";

export async function maintainCurrentMysqlDatabase(options: { forceAnalyze?: boolean; logger?: Pick<typeof console, "info" | "warn"> } = {}) {
  const pool = getDatabaseKind() === "mysql" ? getPool() : null;
  if (!pool) return null;
  const logger = options.logger ?? console;
  if (!options.forceAnalyze && (await getSetting(HEALTH_CHECK_SETTING_KEY).catch(() => null)) === HEALTH_CHECK_NAME) {
    logger.info?.(`[MySQL] Health check already completed marker=${HEALTH_CHECK_NAME}; skipping`);
    return { skipped: true, analyzedTables: 0 };
  }
  const t0 = Date.now();
  let analyzed = 0, failed = 0;
  logger.info?.(`[MySQL] Health check started marker=${HEALTH_CHECK_NAME} force=${!!options.forceAnalyze}`);
  for (const t of getDatabaseTableDefs()) {
    try { await pool.query(`ANALYZE TABLE \`${t.name.replace(/`/g, "``")}\``); analyzed += 1; }
    catch (e) { failed += 1; logger.warn?.(`[MySQL] Failed to analyze ${t.name}: ${e instanceof Error ? e.message : String(e)}`); }
  }
  if (failed === 0) { await setSetting(HEALTH_CHECK_SETTING_KEY, HEALTH_CHECK_NAME); await setSetting("mysqlHealthCheckCompletedAt", String(Math.floor(Date.now() / 1000))); }
  logger.info?.(`[MySQL] Health check complete marker=${HEALTH_CHECK_NAME} tablesAnalyzed=${analyzed} analyzeFailures=${failed} completed=${failed === 0} elapsedMs=${Date.now() - t0}`);
  return { skipped: false, analyzedTables: analyzed, analyzeFailures: failed };
}
