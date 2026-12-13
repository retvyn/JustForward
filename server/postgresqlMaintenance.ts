import { getDatabaseTableDefs } from "./dbSchema";
import { getDatabaseKind, getPostgresPool } from "./dbRuntime";

type PostgresqlExecutor = { query: (query: string, values?: any[]) => Promise<any> };
type PostgresqlMaintenanceOptions = { forceAnalyze?: boolean; logger?: Pick<typeof console, "info" | "warn"> };

const HEALTH_CHECK_NAME = "pg-health-20260612-query-cache-v2", HEALTH_CHECK_SETTING_KEY = "postgresqlHealthCheckCompleted";
const q = (id: string) => `"${id.replace(/"/g, "\"\"")}"`;

export async function maintainPostgresqlDatabase(executor: PostgresqlExecutor, options: PostgresqlMaintenanceOptions = {}) {
  const logger = options.logger ?? console, startedAt = Date.now();
  const existing = (await executor.query(`SELECT ${q("value")} FROM ${q("system_settings")} WHERE ${q("key")} = $1 LIMIT 1`, [HEALTH_CHECK_SETTING_KEY]).catch(() => null))?.rows?.[0]?.value ?? null;
  if (!options.forceAnalyze && existing === HEALTH_CHECK_NAME) {
    logger.info?.(`[PostgreSQL] Health check already completed marker=${HEALTH_CHECK_NAME}; skipping`);
    return { skipped: true, indexesChecked: 0, indexesCreated: 0, analyzedTables: 0 };
  }
  logger.info?.(`[PostgreSQL] Health check started marker=${HEALTH_CHECK_NAME} force=${!!options.forceAnalyze}`);
  const tables = getDatabaseTableDefs();
  let checked = 0, created = 0, indexFailures = 0, analyzed = 0, analyzeFailures = 0;
  for (const t of tables) {
    for (const cols of t.indexes || []) {
      checked += 1;
      const name = `idx_${t.name}_${cols.join("_")}`.slice(0, 60);
      try {
        const ex = await executor.query(`SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'i' AND c.relname = $1 AND n.nspname = current_schema() LIMIT 1`, [name]);
        if (!ex.rows.length) { await executor.query(`CREATE INDEX IF NOT EXISTS ${q(name)} ON ${q(t.name)} (${cols.map(q).join(", ")})`); created += 1; }
      } catch (e) { indexFailures += 1; logger?.warn?.(`[PostgreSQL] Failed to ensure index ${name}: ${e instanceof Error ? e.message : String(e)}`); }
    }
  }
  for (const t of tables) {
    try { await executor.query(`ANALYZE ${q(t.name)}`); analyzed += 1; }
    catch (e) { analyzeFailures += 1; logger?.warn?.(`[PostgreSQL] Failed to analyze ${t.name}: ${e instanceof Error ? e.message : String(e)}`); }
  }
  const healthRows = ((await executor.query(`SELECT relname, COALESCE(n_live_tup, 0)::bigint AS "liveRows", COALESCE(n_dead_tup, 0)::bigint AS "deadRows" FROM pg_stat_user_tables WHERE schemaname = current_schema() AND relname = ANY($1::text[])`, [tables.map((t) => t.name)]).catch(() => null))?.rows || []) as Array<{ relname: string; liveRows: string | number }>;
  const largest = [...healthRows].sort((a, b) => Number(b.liveRows || 0) - Number(a.liveRows || 0)).slice(0, 6).map((r) => `${r.relname}:${Number(r.liveRows || 0)}`).join(", ") || "-";
  const failedSteps = indexFailures + analyzeFailures;
  if (failedSteps === 0) {
    const upsert = (k: string, v: string) => executor.query(`INSERT INTO ${q("system_settings")} (${q("key")}, ${q("value")}, ${q("updatedAt")}) VALUES ($1, $2, $3) ON CONFLICT (${q("key")}) DO UPDATE SET ${q("value")} = EXCLUDED.${q("value")}, ${q("updatedAt")} = EXCLUDED.${q("updatedAt")}`, [k, v, Math.floor(Date.now() / 1000)]).catch(() => undefined);
    await upsert(HEALTH_CHECK_SETTING_KEY, HEALTH_CHECK_NAME);
    await upsert("postgresqlHealthCheckCompletedAt", String(Math.floor(Date.now() / 1000)));
  }
  logger.info?.(`[PostgreSQL] Health check complete marker=${HEALTH_CHECK_NAME} indexesChecked=${checked} indexesCreated=${created} indexFailures=${indexFailures} tablesAnalyzed=${analyzed} analyzeFailures=${analyzeFailures} largestTables=${largest} completed=${failedSteps === 0} elapsedMs=${Date.now() - startedAt}`);
  return { skipped: false, indexesChecked: checked, indexesCreated: created, indexFailures, analyzedTables: analyzed, analyzeFailures };
}

export async function maintainCurrentPostgresqlDatabase(options: PostgresqlMaintenanceOptions = {}) {
  const pool = getDatabaseKind() === "postgresql" ? getPostgresPool() : null;
  return pool ? maintainPostgresqlDatabase(pool, options) : null;
}
