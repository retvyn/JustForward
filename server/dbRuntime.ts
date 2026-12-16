import fs from "fs";
import path from "path";
import { AsyncLocalStorage } from "node:async_hooks";
import type { Pool, PoolOptions, ConnectionOptions } from "mysql2/promise";
import type pg from "pg";
import { loadMysqlDriver, loadPostgresqlDriver, loadSqliteDriver, type SqliteDatabase, type SqliteStatement } from "./databaseDrivers";
import { SCHEMA_DIALECT } from "../drizzle/schema";
import { ENV } from "./env";
import { isDockerRuntime } from "./runtimeEnv";
import { databasePoolSettingsForHostCount } from "./databasePoolSizing";
import { databaseHealth } from "./databaseHealthState";
import { dashboardSummaries, operationsSummaries } from "./backgroundSummaryCache";
import { MYSQL_COMPATIBILITY_FLAGS } from "./mysqlCompatibility";
import { displayQueries } from "./displayQueryCache";
import { clearAllHostOccupiedPorts } from "./hostOccupiedPorts";
import { invalidateAgentAuthTokenCandidates } from "./repositories/tokenRepository";
import { clearRuleLatencyQueryCaches, latencyHistoryQueryCache } from "./ruleLatencyQueryCache";
import { agentStatusOrderGuard } from "./agentStatusOrdering";
import { agentHeartbeatGate, agentStableHeartbeatPlanCache } from "./agentHeartbeatGate";
import { agentTcpingReportGate } from "./agentTcpingReportGate";
import { retryTransactionConflicts, type TransactionAttemptState } from "./transactionRetry";
import { guardDatabasePool } from "./databaseNetworkGuard";
import { resetTopologyEpoch } from "./topologyEpoch";

export type DatabaseKind = "mysql" | "sqlite" | "postgresql";
export const MYSQL_MIN_VERSION = "8.0.13";
const MYSQL_MIN_VERSION_PARTS = [8, 0, 13] as const;

export interface MysqlConfig { host: string; port: number; user: string; password: string; database: string; ssl?: boolean; }
export interface SqliteConfig { path: string; }
export type PostgresqlConfig = MysqlConfig;
export type DatabaseConfig =
  | { type: "mysql"; mysql: MysqlConfig }
  | { type: "sqlite"; sqlite: SqliteConfig }
  | { type: "postgresql"; postgresql: PostgresqlConfig };

type Db = any;
type PreparedCacheBucket = { prepareFn: SqliteDatabase["prepare"]; plain: Map<string, SqliteStatement>; raw: Map<string, SqliteStatement> };
const PREPARED_CACHE_LIMIT = 512;
const PREPARED_SKIP_RE = /^\s*(?:CREATE|ALTER|DROP|REINDEX|VACUUM|ATTACH|DETACH|PRAGMA)\b/i;
let preparedCaches = new WeakMap<SqliteDatabase, PreparedCacheBucket>();

export function prepareCached(sqlite: SqliteDatabase, sqlText: string, rawMode = false): SqliteStatement {
  if (PREPARED_SKIP_RE.test(sqlText)) {
    preparedCaches.delete(sqlite);
    const s = sqlite.prepare(sqlText);
    return rawMode ? s.raw() : s;
  }
  let bucket = preparedCaches.get(sqlite);
  if (!bucket || bucket.prepareFn !== sqlite.prepare) {
    bucket = { prepareFn: sqlite.prepare, plain: new Map(), raw: new Map() };
    preparedCaches.set(sqlite, bucket);
  }
  const map = rawMode ? bucket.raw : bucket.plain;
  let stmt = map.get(sqlText);
  if (stmt) return stmt;
  if (map.size >= PREPARED_CACHE_LIMIT) map.clear();
  stmt = sqlite.prepare(sqlText);
  if (rawMode) stmt.raw();
  map.set(sqlText, stmt);
  return stmt;
}

export function clearPreparedStatementCache(sqlite?: SqliteDatabase) {
  if (sqlite) preparedCaches.delete(sqlite);
  else preparedCaches = new WeakMap<SqliteDatabase, PreparedCacheBucket>();
}

function reportingDatabaseClient<T extends object>(client: T): T {
  return new Proxy(client, {
    get(target, key) {
      const value = Reflect.get(target, key, target);
      if (typeof value !== "function") return value;
      if (key === "query" || key === "execute") {
        return (...args: any[]) => {
          try {
            const res = Reflect.apply(value, target, args);
            return res && typeof res.catch === "function" ? res.catch((err: unknown) => { databaseHealth.unavailable(err); throw err; }) : res;
          } catch (err) { databaseHealth.unavailable(err); throw err; }
        };
      }
      return value.bind(target);
    },
  });
}

let _kind: DatabaseKind | null = null;
let _pool: Pool | null = null;
let _pgPool: pg.Pool | null = null;
let _sqlite: SqliteDatabase | null = null;
let _db: Db | null = null;
let _databasePoolHostCount = 0;
let _databasePoolSettings = databasePoolSettingsForHostCount(0);

type TxCtx = { db: Db; mysqlConnection?: any; postgresClient?: any; sqlite?: SqliteDatabase; afterCommit: Array<() => Promise<void> | void>; afterSettled: Array<() => Promise<void> | void> };
const transactionContext = new AsyncLocalStorage<TxCtx>();
const sqliteLockCtx = new AsyncLocalStorage<{ sqlite: SqliteDatabase; active: boolean }>();
let sqliteQueue: Promise<void> = Promise.resolve();
let sqlitePending = 0, sqliteSliceStart = Date.now(), sqliteSliceOps = 0, sqliteSlowLogAt = 0;

async function withSqliteConnectionLock<T>(sqlite: SqliteDatabase, work: () => Promise<T> | T, label = "query"): Promise<T> {
  const inherited = sqliteLockCtx.getStore();
  if (inherited?.active && inherited.sqlite === sqlite) return work();
  const wasQueued = sqlitePending > 0, queuedAt = Date.now();
  sqlitePending += 1;
  const previous = sqliteQueue;
  let release: () => void = () => {};
  sqliteQueue = new Promise<void>((r) => { release = r; });
  await previous;
  const waitMs = Date.now() - queuedAt;
  if (!wasQueued) { sqliteSliceStart = Date.now(); sqliteSliceOps = 0; }
  else if (sqliteSliceOps >= 32 || Date.now() - sqliteSliceStart >= 8) {
    sqliteSliceOps = 0;
    await new Promise<void>((r) => setImmediate(r));
    sqliteSliceStart = Date.now();
  }
  sqliteSliceOps += 1;
  const lock = { sqlite, active: true }, startedAt = Date.now();
  try { return await sqliteLockCtx.run(lock, work); } finally {
    const holdMs = Date.now() - startedAt;
    if ((waitMs >= 2_000 || holdMs >= 2_000) && Date.now() - sqliteSlowLogAt >= 300_000) {
      sqliteSlowLogAt = Date.now();
      console.warn(`[Database] SQLite operation slow label=${label} waitMs=${Math.round(waitMs)} holdMs=${Math.round(holdMs)} pending=${sqlitePending}`);
    }
    lock.active = false; sqlitePending = Math.max(0, sqlitePending - 1); release();
  }
}

async function createSqliteDrizzleDatabase(sqlite: SqliteDatabase): Promise<Db> {
  const { drizzle: drizzleSqliteProxy } = await import("drizzle-orm/sqlite-proxy");
  return drizzleSqliteProxy(((sqlText: string, params: any[], method: "run" | "all" | "get" | "values") =>
    reportDatabaseErrors(() => withSqliteConnectionLock(sqlite, () => {
      if (method === "run") return { rows: [], ...prepareCached(sqlite, sqlText, false).run(...params) };
      const stmt = prepareCached(sqlite, sqlText, true);
      return method === "get" ? { rows: stmt.get(...params) } : { rows: stmt.all(...params) };
    }, `drizzle-${method}`))
  ) as any) as Db;
}

export class DatabaseNotConfiguredError extends Error {
  constructor(message = "Database is not configured") { super(message); this.name = "DatabaseNotConfiguredError"; }
}
export class DatabaseDialectMismatchError extends Error {
  constructor(public configuredType: DatabaseKind, public schemaType: DatabaseKind) {
    super(`Database type changed to ${configuredType}; server restart is required`); this.name = "DatabaseDialectMismatchError";
  }
}

const configFilePath = () => ENV.databaseConfigPath || path.resolve(process.cwd(), "data", "database.json");
const legacyMysqlConfigPath = () => ENV.mysqlConfigPath || path.resolve(process.cwd(), "data", "mysql.json");
export const getDatabaseConfigPath = () => configFilePath();
export const defaultSqlitePath = () => ENV.sqlitePath || "/data/justforward.db";

export function resolveSqliteFilePath(rawPath?: string | null): string {
  const fallback = defaultSqlitePath(), trimmed = String(rawPath ?? "").trim() || fallback;
  if (trimmed === ":memory:") return ":memory:";
  if (isDockerRuntime() && !path.isAbsolute(trimmed)) {
    const dataDir = path.dirname(path.resolve(fallback));
    const rel = trimmed.replace(/\\/g, "/").replace(/^(?:\.\/)+/, "");
    if (!rel || rel === ".") return path.resolve(fallback);
    if (path.basename(dataDir) === "data" && (rel === "data" || rel.startsWith("data/"))) {
      const sub = rel.slice(4).replace(/^\/+/, "");
      return sub ? path.resolve(dataDir, sub) : path.resolve(fallback);
    }
    return path.resolve(dataDir, rel);
  }
  return path.resolve(trimmed);
}

const normalizeNetConfig = (c: MysqlConfig, defaultPort: number): MysqlConfig => ({
  host: c.host.trim(), port: Number(c.port || defaultPort), user: c.user.trim(), password: c.password || "", database: c.database.trim(), ssl: !!c.ssl,
});
const normalizeSqlite = (c: SqliteConfig): SqliteConfig => ({ path: resolveSqliteFilePath(c.path) });

export async function assertSupportedMysqlServer(query: (sqlText: string) => Promise<any>) {
  const res = await query("SELECT VERSION() AS version");
  const rows = Array.isArray(res) ? res[0] : res, row = Array.isArray(rows) ? rows[0] : rows;
  const ver = String(row?.version ?? row?.["VERSION()"] ?? row?.["@@version"] ?? "").trim();
  const m = ver.match(/(\d+)\.(\d+)\.(\d+)/);
  const parts = m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
  let ok = Boolean(parts);
  if (parts) for (let i = 0; i < 3; i += 1) if (parts[i] !== MYSQL_MIN_VERSION_PARTS[i]) { ok = parts[i] > MYSQL_MIN_VERSION_PARTS[i]; break; }
  if (!ok) throw new Error(`Unsupported MySQL server version ${ver || "unknown"}. JustForward requires MySQL ${MYSQL_MIN_VERSION} or later. MySQL 5.7 does not support the current metrics queries and default-value DDL syntax.`);
}

export const getDatabasePoolSettings = () => ({ ..._databasePoolSettings });
export function setDatabasePoolHostCount(value: unknown) {
  const hostCount = Math.max(0, Math.floor(Number(value) || 0));
  const prev = _databasePoolSettings, next = databasePoolSettingsForHostCount(hostCount);
  _databasePoolHostCount = hostCount; _databasePoolSettings = next;
  const mc = (_pool as any)?.pool?.config;
  if (mc) Object.assign(mc, { connectionLimit: next.maxOpen, maxIdle: next.maxIdle, idleTimeout: next.idleTimeoutMillis, queueLimit: next.queueLimit });
  if (_pgPool) Object.assign(_pgPool.options, { max: next.maxOpen, min: next.maxIdle, idleTimeoutMillis: next.idleTimeoutMillis, maxLifetimeSeconds: next.maxLifetimeSeconds });
  if ((_pool || _pgPool) && (prev.maxOpen !== next.maxOpen || prev.maxIdle !== next.maxIdle)) {
    console.info(`[Database] Pool capacity adjusted hosts=${hostCount} maxOpen=${next.maxOpen} maxIdle=${next.maxIdle} queueLimit=${next.queueLimit}`);
  }
  return getDatabasePoolSettings();
}
export async function refreshDatabasePoolSettings() {
  if (_kind !== "mysql" && _kind !== "postgresql") return getDatabasePoolSettings();
  const [row] = await queryRaw<{ count: number | string }>("SELECT COUNT(*) AS count FROM hosts");
  return setDatabasePoolHostCount(row?.count ?? _databasePoolHostCount);
}

function readNetEnv(kind: "mysql" | "postgresql"): MysqlConfig | null {
  const pg = kind === "postgresql", rawUrl = pg ? ENV.postgresUrl : ENV.mysqlUrl, defPort = pg ? 5432 : 3306;
  if (rawUrl) {
    const u = new URL(rawUrl);
    return normalizeNetConfig({ host: u.hostname, port: Number(u.port || defPort), user: decodeURIComponent(u.username), password: decodeURIComponent(u.password), database: u.pathname.replace(/^\/+/, ""), ssl: u.searchParams.get("ssl") === "true" || (pg && u.searchParams.get("sslmode") === "require") }, defPort);
  }
  const host = pg ? ENV.postgresHost : ENV.mysqlHost, user = pg ? ENV.postgresUser : ENV.mysqlUser, database = pg ? ENV.postgresDatabase : ENV.mysqlDatabase;
  return host && user && database ? normalizeNetConfig({ host, port: pg ? ENV.postgresPort : ENV.mysqlPort, user, password: pg ? ENV.postgresPassword : ENV.mysqlPassword, database, ssl: pg ? ENV.postgresSsl : ENV.mysqlSsl }, defPort) : null;
}

function normDbType(v: string | null | undefined): DatabaseKind | "" {
  const t = String(v || "").toLowerCase();
  return t === "postgresql" || t === "postgres" || t === "pg" ? "postgresql" : (t === "mysql" || t === "sqlite" ? t : "");
}

export function readDatabaseConfig(): DatabaseConfig | null {
  const explicit = normDbType(ENV.databaseType), envMy = readNetEnv("mysql"), envPg = readNetEnv("postgresql");
  if (explicit === "sqlite") return { type: "sqlite", sqlite: normalizeSqlite({ path: defaultSqlitePath() }) };
  if (explicit === "mysql" && envMy) return { type: "mysql", mysql: envMy };
  if (explicit === "postgresql" && envPg) return { type: "postgresql", postgresql: envPg };
  if (envPg) return { type: "postgresql", postgresql: envPg };
  if (envMy) return { type: "mysql", mysql: envMy };
  const file = configFilePath();
  if (fs.existsSync(file)) {
    try {
      const p = JSON.parse(fs.readFileSync(file, "utf8")), t = normDbType(p?.type);
      if (t === "sqlite") return { type: "sqlite", sqlite: normalizeSqlite(p.sqlite || p) };
      if (t === "mysql") { const c = p.mysql || p; if (c?.host && c?.user && c?.database) return { type: "mysql", mysql: normalizeNetConfig(c, 3306) }; }
      if (t === "postgresql") { const c = p.postgresql || p.postgres || p.pg || p; if (c?.host && c?.user && c?.database) return { type: "postgresql", postgresql: normalizeNetConfig(c, 5432) }; }
    } catch { return null; }
  }
  const legacy = legacyMysqlConfigPath();
  if (fs.existsSync(legacy)) {
    try { const p = JSON.parse(fs.readFileSync(legacy, "utf8")); if (p?.host && p?.user && p?.database) return { type: "mysql", mysql: normalizeNetConfig(p, 3306) }; } catch { return null; }
  }
  return explicit === "mysql" || explicit === "postgresql" ? null : { type: "sqlite", sqlite: normalizeSqlite({ path: defaultSqlitePath() }) };
}

export function maskDatabaseConfig(config: DatabaseConfig | null) {
  if (!config) return null;
  if (config.type === "sqlite") return { type: "sqlite" as const, sqlite: { path: config.sqlite.path } };
  if (config.type === "postgresql") return { type: "postgresql" as const, postgresql: { ...config.postgresql, password: config.postgresql.password ? "********" : "" } };
  return { type: "mysql" as const, mysql: { ...config.mysql, password: config.mysql.password ? "********" : "" } };
}

export function writeDatabaseConfig(config: DatabaseConfig) {
  const norm: DatabaseConfig = config.type === "sqlite" ? { type: "sqlite", sqlite: normalizeSqlite(config.sqlite) }
    : config.type === "postgresql" ? { type: "postgresql", postgresql: normalizeNetConfig(config.postgresql, 5432) }
    : { type: "mysql", mysql: normalizeNetConfig(config.mysql, 3306) };
  const file = configFilePath(), dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(dir, `.${path.basename(file)}.tmp.${process.pid}.${Date.now()}`);
  let fd: number | null = null;
  try {
    fd = fs.openSync(tmp, "w", 0o600);
    fs.writeFileSync(fd, `${JSON.stringify(norm, null, 2)}\n`, "utf8");
    fs.fsyncSync(fd); fs.closeSync(fd); fd = null;
    fs.renameSync(tmp, file);
    try { fs.chmodSync(file, 0o600); } catch {}
  } catch (err) {
    if (fd !== null) try { fs.closeSync(fd); } catch {}
    try { fs.rmSync(tmp, { force: true }); } catch {}
    throw err;
  }
}

const poolOptions = (c: MysqlConfig): PoolOptions => {
  const p = getDatabasePoolSettings();
  return {
    host: c.host, port: c.port, user: c.user, password: c.password, database: c.database,
    connectTimeout: p.connectTimeoutMillis, enableKeepAlive: true, keepAliveInitialDelay: 10_000,
    timezone: "+00:00", dateStrings: false, flags: MYSQL_COMPATIBILITY_FLAGS, ssl: c.ssl ? {} : undefined,
    waitForConnections: true, connectionLimit: p.maxOpen, maxIdle: p.maxIdle, idleTimeout: p.idleTimeoutMillis, queueLimit: p.queueLimit,
  } satisfies ConnectionOptions & PoolOptions;
};
const pgPoolOptions = (c: PostgresqlConfig): pg.PoolConfig => {
  const p = getDatabasePoolSettings();
  return { host: c.host, port: c.port, user: c.user, password: c.password, database: c.database, max: p.maxOpen, min: p.maxIdle, idleTimeoutMillis: p.idleTimeoutMillis, connectionTimeoutMillis: p.connectTimeoutMillis, keepAlive: true, keepAliveInitialDelayMillis: 10_000, maxLifetimeSeconds: p.maxLifetimeSeconds, ssl: c.ssl ? true : undefined } as pg.PoolConfig;
};

export async function testMysqlConnection(config: MysqlConfig) {
  const mysql = await loadMysqlDriver();
  const pool = guardDatabasePool(mysql.createPool({ ...poolOptions(normalizeNetConfig(config, 3306)), connectionLimit: 1, maxIdle: 1 }), "mysql", () => ({ ...getDatabasePoolSettings(), maxOpen: 1 }));
  try { await pool.query("SELECT 1"); await assertSupportedMysqlServer((s) => pool.query(s)); } finally { await pool.end(); }
}
export async function testPostgresqlConnection(config: PostgresqlConfig) {
  const pg = await loadPostgresqlDriver();
  const pool = guardDatabasePool(new pg.Pool(pgPoolOptions(normalizeNetConfig(config, 5432))), "postgresql", getDatabasePoolSettings);
  pool.on("error", () => {});
  try { await pool.query("SELECT 1"); } finally { await pool.end().catch(() => undefined); }
}
export async function testSqliteConnection(config: SqliteConfig) {
  const norm = normalizeSqlite(config), Database = await loadSqliteDriver();
  fs.mkdirSync(path.dirname(norm.path), { recursive: true });
  const sqlite = new Database(norm.path);
  try { sqlite.pragma("journal_mode = WAL"); sqlite.pragma("foreign_keys = ON"); sqlite.prepare("SELECT 1").get(); } finally { sqlite.close(); }
}
export async function testDatabaseConnection(config: DatabaseConfig) {
  if (config.type === "mysql") await testMysqlConnection(config.mysql);
  else if (config.type === "postgresql") await testPostgresqlConnection(config.postgresql);
  else await testSqliteConnection(config.sqlite);
}

let connectionAttempt: { key: string; promise: Promise<Db | null> } | null = null;
export async function reportDatabaseErrors<T>(work: () => Promise<T>): Promise<T> {
  try { return await work(); } catch (err) { databaseHealth.unavailable(err); throw err; }
}

export async function connectDatabase(config = readDatabaseConfig()): Promise<Db | null> {
  const key = JSON.stringify(config);
  if (connectionAttempt) {
    if (connectionAttempt.key === key) return connectionAttempt.promise;
    await connectionAttempt.promise.catch(() => undefined);
    return connectDatabase(config);
  }
  const promise = connectDatabaseOnce(config).catch(async (err) => {
    databaseHealth.configure(config?.type || null); databaseHealth.unavailable(err); await closeDatabase(); throw err;
  });
  connectionAttempt = { key, promise };
  try { return await promise; } finally { if (connectionAttempt?.promise === promise) connectionAttempt = null; }
}

function describeConfigSource() {
  if (normDbType(ENV.databaseType) === "sqlite" || readNetEnv("postgresql") || readNetEnv("mysql")) return "env";
  const file = configFilePath();
  if (fs.existsSync(file)) return `file:${file}`;
  const legacy = legacyMysqlConfigPath();
  return fs.existsSync(legacy) ? `file:${legacy}` : "default";
}

async function connectDatabaseOnce(config: DatabaseConfig | null) {
  databaseHealth.configure(config?.type || null);
  if (!config) { _kind = null; _pool = null; _pgPool = null; _sqlite = null; _db = null; return null; }
  if (_db && _kind === config.type) return _db;
  if (config.type !== SCHEMA_DIALECT) throw new DatabaseDialectMismatchError(config.type, SCHEMA_DIALECT);
  await closeDatabase();
  const source = describeConfigSource();

  if (config.type === "mysql") {
    const n = normalizeNetConfig(config.mysql, 3306);
    const [mysql, { drizzle }] = await Promise.all([loadMysqlDriver(), import("drizzle-orm/mysql2")]);
    _pool = guardDatabasePool(mysql.createPool(poolOptions(n)), "mysql", getDatabasePoolSettings);
    await _pool.query("SELECT 1"); await assertSupportedMysqlServer((s) => _pool!.query(s));
    _db = drizzle(reportingDatabaseClient(_pool)) as Db; _kind = "mysql";
    console.log(`[Database] MySQL connected at ${n.host}:${n.port}/${n.database} source=${source}`);
    return _db;
  }
  if (config.type === "postgresql") {
    const n = normalizeNetConfig(config.postgresql, 5432);
    const [pg, { drizzle }] = await Promise.all([loadPostgresqlDriver(), import("drizzle-orm/node-postgres")]);
    _pgPool = guardDatabasePool(new pg.Pool(pgPoolOptions(n)), "postgresql", getDatabasePoolSettings);
    _pgPool.on("error", (err) => { databaseHealth.unavailable(err); });
    await _pgPool.query("SELECT 1");
    _db = drizzle(reportingDatabaseClient(_pgPool)) as Db; _kind = "postgresql";
    console.log(`[Database] PostgreSQL connected at ${n.host}:${n.port}/${n.database} source=${source}`);
    return _db;
  }
  const n = normalizeSqlite(config.sqlite), Database = await loadSqliteDriver();
  fs.mkdirSync(path.dirname(n.path), { recursive: true });
  _sqlite = new Database(n.path);
  for (const pragma of ["journal_mode = WAL", "synchronous = NORMAL", "temp_store = MEMORY", "cache_size = -32000", "mmap_size = 268435456", "foreign_keys = ON"]) {
    try { _sqlite.pragma(pragma); } catch {}
  }
  _db = await createSqliteDrizzleDatabase(_sqlite); _kind = "sqlite";
  console.log(`[Database] SQLite opened at ${n.path} source=${source}`);
  return _db;
}

var databaseCloseHooks: Set<() => void> | undefined;
export function registerDatabaseCloseHook(hook: () => void) { (databaseCloseHooks ??= new Set()).add(hook); }

export async function closeDatabase() {
  dashboardSummaries.clear(); operationsSummaries.clear(); displayQueries.invalidate(); displayQueries.clearQueue();
  invalidateAgentAuthTokenCandidates(); clearAllHostOccupiedPorts(); clearRuleLatencyQueryCaches();
  latencyHistoryQueryCache.clear(); agentStatusOrderGuard.clear(); agentHeartbeatGate.clear();
  agentStableHeartbeatPlanCache.invalidate(); agentTcpingReportGate.clear();
  clearPreparedStatementCache(); resetTopologyEpoch();
  for (const hook of databaseCloseHooks || []) {
    try { hook(); } catch (err) { console.error("[Database] close hook failed:", err instanceof Error ? err.message : String(err)); }
  }
  if (_pool) await _pool.end().catch(() => undefined);
  if (_pgPool) await _pgPool.end().catch(() => undefined);
  if (_sqlite) {
    try { if (!_sqlite.readonly && !_sqlite.inTransaction) _sqlite.pragma("wal_checkpoint(TRUNCATE)"); } catch {}
    try { _sqlite.close(); } catch {}
  }
  _pool = null; _pgPool = null; _sqlite = null; _db = null; _kind = null;
}

export async function reconnectDatabase() { await closeDatabase(); return connectDatabase(); }
export async function getDb() { return transactionContext.getStore()?.db ?? _db ?? connectDatabase(); }
export const isDatabaseTransactionActive = () => !!transactionContext.getStore();
export async function afterDatabaseCommit(work: () => Promise<void> | void) {
  const active = transactionContext.getStore();
  if (active) { active.afterCommit.push(work); return; }
  await work();
}
export async function afterDatabaseTransactionSettled(work: () => Promise<void> | void) {
  const active = transactionContext.getStore();
  if (active) { active.afterSettled.push(work); return; }
  await work();
}
async function runHooks(label: string, cbs: Array<() => Promise<void> | void>) {
  for (const cb of cbs) try { await cb(); } catch (err) { console.error(`[Database] ${label} callback failed:`, err instanceof Error ? err.message : String(err)); }
}
export async function withDatabaseTransaction<T>(work: () => Promise<T>, options: { retryConflicts?: boolean } = {}): Promise<T> {
  return reportDatabaseErrors(() => retryTransactionConflicts((state) => runDatabaseTransaction(work, state), options.retryConflicts));
}
async function withTxHooks<T>(runner: (afterCommit: Array<() => Promise<void> | void>, afterSettled: Array<() => Promise<void> | void>) => Promise<T>): Promise<T> {
  const afterCommit: Array<() => Promise<void> | void> = [], afterSettled: Array<() => Promise<void> | void> = [];
  let res: T;
  try { res = await runner(afterCommit, afterSettled); } finally { await runHooks("afterSettled", afterSettled); }
  await runHooks("afterCommit", afterCommit);
  return res;
}

async function runDatabaseTransaction<T>(work: () => Promise<T>, attempt: TransactionAttemptState): Promise<T> {
  if (transactionContext.getStore()) return work();
  if (!_db || !_kind) await connectDatabase();
  if (_kind === "mysql") {
    if (!_pool) throw new DatabaseNotConfiguredError("MySQL database is not connected");
    const pool = _pool, { drizzle } = await import("drizzle-orm/mysql2");
    return withTxHooks(async (afterCommit, afterSettled) => {
      const conn = await pool.getConnection(); let rbErr: unknown = null;
      try {
        await conn.beginTransaction();
        const res = await transactionContext.run({ db: drizzle(reportingDatabaseClient(conn) as any) as Db, mysqlConnection: conn, afterCommit, afterSettled }, work);
        await conn.commit(); return res;
      } catch (err) {
        await conn.rollback().then(() => { attempt.rolledBack = true; }).catch((e) => { rbErr = e; }); throw err;
      } finally { if (rbErr) try { conn.destroy(); } catch {} else conn.release(); }
    });
  }
  if (_kind === "postgresql") {
    if (!_pgPool) throw new DatabaseNotConfiguredError("PostgreSQL database is not connected");
    const pool = _pgPool, { drizzle } = await import("drizzle-orm/node-postgres");
    return withTxHooks(async (afterCommit, afterSettled) => {
      const client = await pool.connect(); let rbErr: unknown = null;
      try {
        await client.query("BEGIN");
        const res = await transactionContext.run({ db: drizzle(reportingDatabaseClient(client) as any) as Db, postgresClient: client, afterCommit, afterSettled }, work);
        await client.query("COMMIT"); return res;
      } catch (err) {
        await client.query("ROLLBACK").then(() => { attempt.rolledBack = true; }).catch((e) => { rbErr = e; }); throw err;
      } finally { if (rbErr) client.release(rbErr instanceof Error ? rbErr : new Error(String(rbErr))); else client.release(); }
    });
  }
  if (_kind === "sqlite") {
    if (!_sqlite || !_db) throw new DatabaseNotConfiguredError("SQLite database is not connected");
    const sqlite = _sqlite, db = _db;
    return withTxHooks((afterCommit, afterSettled) => withSqliteConnectionLock(sqlite, async () => {
      try {
        sqlite.exec("BEGIN IMMEDIATE");
        const res = await transactionContext.run({ db, sqlite, afterCommit, afterSettled }, work);
        sqlite.exec("COMMIT"); return res;
      } catch (err) { try { sqlite.exec("ROLLBACK"); attempt.rolledBack = true; } catch {} throw err; }
    }, "transaction"));
  }
  throw new DatabaseNotConfiguredError();
}

export async function withSqliteExclusive<T>(work: (sqlite: SqliteDatabase) => Promise<T> | T): Promise<T> {
  if (transactionContext.getStore()) throw new Error("SQLite exclusive work cannot start inside a database transaction");
  if (!_db || !_kind) await connectDatabase();
  if (_kind !== "sqlite" || !_sqlite) throw new Error("SQLite direct migration requires an active SQLite database");
  return withSqliteConnectionLock(_sqlite, () => work(_sqlite!), "exclusive");
}

export const getDatabaseKind = () => _kind;
export const getSchemaDialect = () => SCHEMA_DIALECT;
export const getPool = () => _pool;
export const getPostgresPool = () => _pgPool;
export const getSqlite = () => _sqlite;
export function requireSqlite() { if (!_sqlite) throw new DatabaseNotConfiguredError("SQLite database is not connected"); return _sqlite; }

const postgresSql = (sqlText: string, params: any[] = []) => { let i = 0; return { text: sqlText.replace(/\?/g, () => `$${++i}`), values: params }; };
const normalizeRawValue = (v: any, kind = _kind) => (v instanceof Date ? Math.floor(v.getTime() / 1000) : typeof v === "boolean" && kind !== "postgresql" ? (v ? 1 : 0) : v);

async function runRaw(mode: "execute" | "query", sqlText: string, params: any[]) {
  const active = transactionContext.getStore();
  const normalized = params.length === 0 ? params : params.map((v) => normalizeRawValue(v, _kind));
  if (_kind === "sqlite") {
    const sqlite = active?.sqlite || _sqlite;
    if (!sqlite) throw new DatabaseNotConfiguredError("SQLite database is not connected");
    return withSqliteConnectionLock(sqlite, () => {
      const stmt = prepareCached(sqlite, sqlText, false);
      return mode === "execute" ? stmt.run(...normalized) : stmt.all(...normalized);
    }, mode === "execute" ? "executeRaw" : "queryRaw");
  }
  if (_kind === "mysql") {
    const exec = active?.mysqlConnection || _pool;
    if (!exec) throw new DatabaseNotConfiguredError("MySQL database is not connected");
    const [result] = mode === "execute" ? await exec.execute(sqlText, normalized) : await exec.query(sqlText, normalized);
    return result;
  }
  if (_kind === "postgresql") {
    const exec = active?.postgresClient || _pgPool;
    if (!exec) throw new DatabaseNotConfiguredError("PostgreSQL database is not connected");
    const result = await exec.query(postgresSql(sqlText, normalized));
    return mode === "execute" ? result : result.rows;
  }
  throw new DatabaseNotConfiguredError();
}

export const executeRaw = (sqlText: string, params: any[] = []) => reportDatabaseErrors(() => runRaw("execute", sqlText, params));
export const queryRaw = <T = Record<string, any>>(sqlText: string, params: any[] = []): Promise<T[]> => reportDatabaseErrors(() => runRaw("query", sqlText, params) as Promise<T[]>);
const quoteId = (kind: DatabaseKind, id: string) => kind === "mysql" ? `\`${id.replace(/`/g, "``")}\`` : `"${id.replace(/"/g, "\"\"")}"`;
export const quoteDbIdentifier = (id: string) => (_kind ? quoteId(_kind, id) : `"${id}"`);
export const rawAffectedRows = (r: any) => Number(r?.affectedRows ?? r?.changes ?? r?.rowCount ?? 0);

export async function insertAndGetId(tableName: string, values: Record<string, any>): Promise<number> {
  if (!_kind) throw new DatabaseNotConfiguredError();
  const cols = Object.keys(values).filter((k) => values[k] !== undefined);
  const res: any = await executeRaw(
    `INSERT INTO ${quoteId(_kind, tableName)} (${cols.map((k) => quoteId(_kind!, k)).join(", ")}) VALUES (${cols.map(() => "?").join(", ")})${_kind === "postgresql" ? " RETURNING id" : ""}`,
    cols.map((k) => normalizeRawValue(values[k], _kind)),
  );
  return Number(_kind === "postgresql" ? res?.rows?.[0]?.id : _kind === "sqlite" ? res?.lastInsertRowid : res?.insertId) || 0;
}
export const nowDate = () => new Date();
