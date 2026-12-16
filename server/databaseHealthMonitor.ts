import { loadMysqlDriver, loadPostgresqlDriver } from "./databaseDrivers";
import { databaseHealth, describeDatabaseError, isDatabaseBusyError } from "./databaseHealthState";
import { getSqlite, readDatabaseConfig, withSqliteExclusive, type DatabaseConfig } from "./dbRuntime";
import { MYSQL_COMPATIBILITY_FLAGS } from "./mysqlCompatibility";
import { guardDatabasePool } from "./databaseNetworkGuard";
import { performance } from "node:perf_hooks";

const boundedSetting = (v: unknown, fb: number, min: number, max: number) => {
  const n = Number(v);
  return v !== undefined && String(v).trim() !== "" && Number.isFinite(n) ? Math.min(max, Math.max(min, Math.floor(n))) : fb;
};

export const databaseHealthMonitorSettings = (env: NodeJS.ProcessEnv = process.env) => ({
  intervalMs: boundedSetting(env.JUSTFORWARD_DB_HEALTH_INTERVAL_MS, 15_000, 5_000, 300_000),
  timeoutMs: boundedSetting(env.JUSTFORWARD_DB_HEALTH_TIMEOUT_MS, 6_000, 1_000, 60_000),
  failureThreshold: boundedSetting(env.JUSTFORWARD_DB_HEALTH_FAILURE_THRESHOLD, 3, 1, 10),
});

export async function probeDatabase(config: DatabaseConfig, options: { timeoutMs?: number } = {}) {
  const rawTimeout = Number(options.timeoutMs);
  const timeout = options.timeoutMs !== undefined && Number.isFinite(rawTimeout) && rawTimeout > 0
    ? Math.min(2_147_483_647, Math.max(1, Math.floor(rawTimeout)))
    : databaseHealthMonitorSettings().timeoutMs;
  if (config.type === "postgresql") {
    const pg = await loadPostgresqlDriver();
    const pool = guardDatabasePool(new pg.Pool({ ...config.postgresql, ssl: config.postgresql.ssl ? true : undefined, max: 1, connectionTimeoutMillis: timeout }), "postgresql", () => ({ maxOpen: 1, queueLimit: 1, connectTimeoutMillis: timeout }), { queryTimeoutMs: timeout });
    pool.on("error", () => {});
    try { await pool.query("SELECT 1"); } finally { await pool.end().catch(() => {}); }
    return;
  }
  if (config.type === "mysql") {
    const mysql = await loadMysqlDriver();
    const pool = guardDatabasePool(mysql.createPool({ ...config.mysql, flags: MYSQL_COMPATIBILITY_FLAGS, ssl: config.mysql.ssl ? {} : undefined, connectTimeout: timeout, connectionLimit: 1, maxIdle: 1 }), "mysql", () => ({ maxOpen: 1, queueLimit: 1, connectTimeoutMillis: timeout }), { queryTimeoutMs: timeout });
    try { await pool.query("SELECT 1"); } finally { await pool.end().catch(() => {}); }
    return;
  }
  if (getSqlite()) await withSqliteExclusive((sqlite) => { sqlite.prepare("SELECT 1").get(); });
}

export function startDatabaseHealthMonitor(opts: {
  initialized: boolean; initialize: () => Promise<{ ready: boolean }>; onReady: () => void; probe?: typeof probeDatabase;
  readConfig?: typeof readDatabaseConfig; intervalMs?: number; timeoutMs?: number; failureThreshold?: number; logger?: Pick<typeof console, "warn">;
}) {
  const settings = databaseHealthMonitorSettings(), threshold = boundedSetting(opts.failureThreshold, settings.failureThreshold, 1, 10), logger = opts.logger ?? console;
  let initialized = opts.initialized, running = false, stopped = false, failures = 0, cfgId = "", lastWarn = Number.NEGATIVE_INFINITY;
  const check = async () => {
    if (running || stopped) return;
    running = true;
    const t0 = performance.now(), elu = performance.eventLoopUtilization();
    try {
      const cfg = (opts.readConfig || readDatabaseConfig)();
      if (!cfg) { failures = 0; cfgId = ""; databaseHealth.notConfigured(); return; }
      const id = JSON.stringify(cfg);
      if (id !== cfgId) { failures = 0; cfgId = id; }
      databaseHealth.configure(cfg.type);
      await (opts.probe || probeDatabase)(cfg, { timeoutMs: opts.timeoutMs ?? settings.timeoutMs });
      if (stopped) return;
      failures = 0;
      if (/^SQLITE_(FULL|READONLY|CORRUPT|NOTADB|IOERR)$/.test(databaseHealth.snapshot().reason?.code || "")) return;
      if (!initialized) {
        if (!databaseHealth.canRetryInitialization() || !(await opts.initialize()).ready || stopped) return;
        initialized = true; opts.onReady();
      }
      if (stopped) return;
      databaseHealth.healthy();
    } catch (err) {
      if (stopped) return;
      failures++;
      const reason = describeDatabaseError(err);
      const transient = isDatabaseBusyError(err) || reason?.code === "ETIMEDOUT" || /^(ECONNREFUSED|ECONNRESET|EPIPE|ENETUNREACH|EHOSTUNREACH|ENOTFOUND|EAI_AGAIN|CONNECTION_LOST|PROTOCOL_CONNECTION_LOST|57P0[123]|08[A-Z0-9]{3})$/.test(reason?.code || "");
      if (initialized && transient && databaseHealth.snapshot().state === "healthy" && failures < threshold) {
        const nowMono = performance.now();
        if (nowMono - lastWarn >= 60_000) {
          lastWarn = nowMono;
          logger.warn(`[DatabaseHealth] probe delayed code=${reason?.code || "DATABASE_BUSY"} failures=${failures}/${threshold} durationMs=${Math.round(nowMono - t0)} eventLoopUtilization=${performance.eventLoopUtilization(elu).utilization.toFixed(3)}; awaiting confirmation, last healthy state retained`);
        }
        return;
      }
      databaseHealth.unavailable(err, !initialized, true);
    } finally { running = false; }
  };
  const rawInterval = Number(opts.intervalMs);
  const intervalMs = Number.isFinite(rawInterval) && rawInterval > 0 ? Math.min(2_147_483_647, Math.max(1, Math.floor(rawInterval))) : settings.intervalMs;
  const timer = setInterval(() => { void check(); }, intervalMs);
  timer.unref?.();
  return { check, stop: () => { if (stopped) return; stopped = true; clearInterval(timer); } };
}
