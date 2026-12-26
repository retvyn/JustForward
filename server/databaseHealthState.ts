import { AsyncLocalStorage } from "node:async_hooks";
import { performance } from "node:perf_hooks";
import type { DatabaseHealth } from "../shared/const";
import type { DatabaseConfig } from "./dbRuntime";

export const DATABASE_QUERY_TIMEOUT_MS = 30_000, DATABASE_MAINTENANCE_TIMEOUT_MS = 5 * 60_000;
const queryBudget = new AsyncLocalStorage<number>();
export const withDatabaseMaintenanceBudget = <T>(work: () => T): T => queryBudget.run(DATABASE_MAINTENANCE_TIMEOUT_MS, work);
export class DatabaseNetworkTimeoutError extends Error { readonly code = "ETIMEDOUT"; constructor(readonly phase: "acquire" | "query" | "lease" | "close") { super(`Database ${phase} deadline exceeded; connection discarded`); this.name = "DatabaseNetworkTimeoutError"; } }
export class DatabaseLeaseClosedError extends Error { readonly code = "DATABASE_LEASE_CLOSED"; constructor() { super("Database connection lease is closed"); this.name = "DatabaseLeaseClosedError"; } }
const MYSQL_ERR: Record<number, string> = { 1040: "ER_CON_COUNT_ERROR", 1203: "ER_TOO_MANY_USER_CONNECTIONS", 1044: "ER_DBACCESS_DENIED_ERROR", 1045: "ER_ACCESS_DENIED_ERROR", 1049: "ER_BAD_DB_ERROR", 1054: "ER_BAD_FIELD_ERROR", 1062: "ER_DUP_ENTRY", 1064: "ER_PARSE_ERROR", 1071: "ER_TOO_LONG_KEY", 1114: "ER_RECORD_FILE_FULL", 1118: "ER_TOO_BIG_ROWSIZE", 1129: "ER_HOST_IS_BLOCKED", 1130: "ER_HOST_NOT_PRIVILEGED", 1142: "ER_TABLEACCESS_DENIED_ERROR", 1143: "ER_COLUMNACCESS_DENIED_ERROR", 1146: "ER_NO_SUCH_TABLE", 1205: "ER_LOCK_WAIT_TIMEOUT", 1213: "ER_LOCK_DEADLOCK", 1227: "ER_SPECIFIC_ACCESS_DENIED_ERROR", 1235: "ER_NOT_SUPPORTED_YET" };
const INIT_RULES: Array<[string[], string, string]> = [
  [["ER_TABLEACCESS_DENIED_ERROR", "ER_COLUMNACCESS_DENIED_ERROR", "ER_SPECIFIC_ACCESS_DENIED_ERROR", "42501"], "数据库账号缺少初始化或升级所需权限", "检查面板日志中的失败操作，为账号授予面板数据库内所需的建表、改表、索引及读写权限；修正后重启面板。"],
  [["ER_NO_SUCH_TABLE", "ER_BAD_FIELD_ERROR", "42P01", "42703"], "数据库升级所需的表或字段缺失", "查看面板日志确认缺失的表或字段，检查是否选错数据库或升级迁移未完成；不要删库，修正后重启面板。"],
  [["ER_PARSE_ERROR", "ER_NOT_SUPPORTED_YET", "42601", "0A000"], "数据库初始化或升级 SQL 执行失败", "核对数据库版本与升级日志。MySQL 要求 8.0.13+；受支持版本仍报错时，请提供失败日志排查 SQL 兼容问题，修正后重启面板。"],
  [["ER_TOO_LONG_KEY", "ER_TOO_BIG_ROWSIZE"], "数据库表的索引或行大小超过限制", "检查日志中的表结构错误及 MySQL 版本、字符集和行格式；备份后按具体错误处理，勿删库或盲目截断数据，修正后重启面板。"],
  [["ER_DUP_ENTRY", "23505"], "数据库升级遇到重复数据或唯一索引冲突", "先备份数据库，查看面板日志定位重复数据或索引冲突；不要直接删除业务数据，修正后重启面板。"],
  [["ER_RECORD_FILE_FULL", "53100"], "数据库存储空间或表空间不足", "检查数据库服务器磁盘、表空间和临时目录容量；腾出空间或调整容量后重启面板。"],
  [["ER_LOCK_WAIT_TIMEOUT", "ER_LOCK_DEADLOCK", "55P03", "40P01"], "数据库升级被锁等待或事务冲突中断", "检查是否有其他面板实例同时升级，或数据库存在长事务；处理锁冲突后重启面板。"],
];
const INIT_ONLY = new Set(INIT_RULES.flatMap(([c]) => c));
const CODE_RULES: Array<[string[], string, string]> = [
  [["ECONNREFUSED"], "数据库连接被拒绝", "检查数据库服务是否启动、监听端口和容器网络是否正确。"],
  [["ENOTFOUND", "EAI_AGAIN"], "无法解析数据库地址", "检查数据库主机名、DNS 和容器网络。"],
  [["ER_HOST_NOT_PRIVILEGED"], "MySQL 不允许面板所在主机连接", "检查数据库账号的 Host（允许访问来源）授权。Docker 部署需允许实际容器来源 IP 或受限网段，不要只授权 localhost；修正后会自动重新检查。"],
  [["ER_HOST_IS_BLOCKED"], "MySQL 因连接错误过多封禁了面板来源主机", "先检查网络和数据库连接配置，再由数据库管理员检查主机缓存封禁及 max_connect_errors；不要仅反复重启面板。"],
  [["28P01", "28000", "ER_ACCESS_DENIED_ERROR"], "数据库账号认证失败", "检查面板配置的数据库用户名、密码和认证方式，以及账号允许访问的来源主机；不要公开密码。"],
  [["ER_DBACCESS_DENIED_ERROR"], "数据库账号无权访问配置的数据库", "检查数据库名及该账号对此数据库的授权；连接到 MySQL 服务不代表拥有数据库访问权限。"],
  [["3D000", "ER_BAD_DB_ERROR"], "配置的数据库不存在", "检查数据库是否存在，以及面板配置的数据库名是否正确。"],
  [["53300", "ER_CON_COUNT_ERROR", "ER_TOO_MANY_USER_CONNECTIONS"], "数据库连接数达到上限", "检查数据库连接数限制和其他应用的连接占用。"],
  [["SELF_SIGNED_CERT_IN_CHAIN", "DEPTH_ZERO_SELF_SIGNED_CERT", "CERT_HAS_EXPIRED", "ERR_TLS_CERT_ALTNAME_INVALID", "UNABLE_TO_VERIFY_LEAF_SIGNATURE"], "数据库 TLS 证书验证失败", "检查数据库证书有效期、证书链和连接主机名。"],
];
function walkError<T>(error: unknown, visit: (item: any) => T | null): T | null {
  const q: unknown[] = [error], seen = new Set<unknown>();
  for (let n = 0; q.length && n < 16; n++) {
    const it = q.shift(); if (!it || typeof it !== "object" || seen.has(it)) continue;
    seen.add(it); const hit = visit(it); if (hit !== null) return hit;
    const v = it as { cause?: unknown; errors?: unknown[] }; q.push(v.cause); if (Array.isArray(v.errors)) q.push(...v.errors.slice(0, 8));
  }
  return null;
}
export const isDatabaseBusyError = (error: unknown): boolean => walkError(error, (v) => { const code = String(v.code || MYSQL_ERR[Number(v.errno)] || "").toUpperCase(); return ["POOL_ENQUEUELIMIT", "POOL_CONNLIMIT", "ER_CON_COUNT_ERROR", "ER_TOO_MANY_USER_CONNECTIONS", "53300", "ER_LOCK_WAIT_TIMEOUT", "SQLITE_BUSY", "SQLITE_LOCKED"].includes(code) || /^(Queue limit reached\.?|No connections available\.?)$/i.test(String(v.message || "")) ? true : null; }) === true;
export function describeDatabaseError(error: unknown, initialization = false): NonNullable<DatabaseHealth["reason"]> | null {
  return walkError(error, (v) => {
    if (v instanceof DatabaseLeaseClosedError) return null;
    let code = String(v.code || MYSQL_ERR[Number(v.errno)] || "").toUpperCase(); const msg = String(v.sqlMessage || v.message || "");
    if (!code && /\bHost ['"][^'"\r\n]+['"] is not allowed to connect to this MySQL server\b/i.test(msg)) code = "ER_HOST_NOT_PRIVILEGED";
    if (["ETIMEDOUT", "ESOCKETTIMEDOUT"].includes(code) || /connection terminated due to connection timeout|query read timeout|connect timeout|connection timeout|timeout exceeded when trying to connect/i.test(msg)) return { code: "ETIMEDOUT", message: "数据库连接或响应超时", suggestion: "检查数据库负载、网络、防火墙和连接池是否拥堵。" };
    const lost = ["ECONNRESET", "EPIPE", "ENETUNREACH", "EHOSTUNREACH", "PROTOCOL_CONNECTION_LOST", "57P01", "57P02", "57P03"].includes(code) || /^08[A-Z0-9]{3}$/.test(code);
    if (lost || /connection terminated unexpectedly|connection is closed|database connection is not open|can't add new command when connection is in closed state/i.test(msg)) return { code: lost ? code : "CONNECTION_LOST", message: "数据库连接中断或服务正在停止", suggestion: "检查数据库重启、服务日志和网络状态。" };
    for (const [codes, message, suggestion] of [...CODE_RULES, ...(initialization ? INIT_RULES : [])]) if (codes.includes(code)) return { code, message, suggestion };
    if (/^(SQLITE_(CANTOPEN|IOERR|CORRUPT|NOTADB|FULL|READONLY|BUSY|LOCKED))(_|$)/.test(code)) return { code: code.split("_").slice(0, 2).join("_"), message: "SQLite 文件访问、存储或锁状态异常", suggestion: "检查磁盘空间、文件权限、数据库日志和是否有其他进程占用；勿删除数据库文件。" };
    return null;
  });
}
export class DatabaseHealthTracker {
  private health: DatabaseHealth = { state: "checking", databaseType: null, checkedAt: null, unavailableSince: null, reason: null, restartRequired: false };
  private lastLogAt = 0; private initializationBlocked = false;
  constructor(private log: (message: string) => void = (m) => console.warn(m)) {}
  snapshot = (): DatabaseHealth => ({ ...this.health, reason: this.health.reason ? { ...this.health.reason } : null });
  configure = (t: DatabaseHealth["databaseType"]) => { this.health.databaseType = t; };
  canRetryInitialization = () => !this.initializationBlocked;
  unavailable(error: unknown, initialization = false, force = false) {
    if (!initialization && isDatabaseBusyError(error)) return false;
    const reason = describeDatabaseError(error, initialization);
    if (!reason && !initialization && !force) return false;
    if (!initialization && !force && reason?.code === "ETIMEDOUT" && this.health.state === "healthy") return true;
    if (this.initializationBlocked) { this.health = { ...this.health, checkedAt: new Date().toISOString() }; return true; }
    if (initialization && (!reason || INIT_ONLY.has(reason.code))) this.initializationBlocked = true;
    const now = Date.now(), changed = this.health.state !== "unavailable", sqliteFail = /^SQLITE_(FULL|READONLY|CORRUPT|NOTADB|IOERR)$/.test(reason?.code || "");
    this.health = { ...this.health, state: "unavailable", checkedAt: new Date(now).toISOString(), unavailableSince: this.health.unavailableSince || new Date(now).toISOString(), reason: reason || { code: initialization ? "INITIALIZATION_FAILED" : "DATABASE_CHECK_FAILED", message: initialization ? "数据库初始化失败" : "数据库健康检查失败", suggestion: "查看面板日志，检查数据库结构、权限和版本兼容性。" }, restartRequired: this.health.restartRequired || initialization || sqliteFail };
    if (changed || now - this.lastLogAt >= 60_000) { this.lastLogAt = now; this.log(`[DatabaseHealth] unavailable type=${this.health.databaseType || "unknown"} code=${this.health.reason!.code}; ${this.health.reason!.message}`); }
    return true;
  }
  healthy() { this.initializationBlocked = false; if (this.health.state === "unavailable") this.log(`[DatabaseHealth] recovered type=${this.health.databaseType || "unknown"}`); this.health = { ...this.health, state: "healthy", checkedAt: new Date().toISOString(), unavailableSince: null, reason: null, restartRequired: false }; }
  notConfigured() { this.initializationBlocked = false; this.health = { state: "not_configured", databaseType: null, checkedAt: new Date().toISOString(), unavailableSince: null, reason: null, restartRequired: false }; }
}
export const databaseHealth = new DatabaseHealthTracker();
type Driver = "mysql" | "postgresql";
type Limits = { maxOpen: number; queueLimit: number; connectTimeoutMillis: number };
type GuardOptions = { queryTimeoutMs?: number; idleLeaseTimeoutMs?: number; closeTimeoutMs?: number };
export const isDatabaseGuardRequestError = (e: unknown) => walkError(e, (i) => (i instanceof DatabaseNetworkTimeoutError || i instanceof DatabaseLeaseClosedError ? true : null)) === true;
const busyErr = () => Object.assign(new Error("Database connection wait limit reached"), { code: "POOL_ENQUEUELIMIT" });
const brokenConn = (e: any): boolean => e?.fatal === true || /^(ETIMEDOUT|ESOCKETTIMEDOUT|ECONNRESET|EPIPE|PROTOCOL_CONNECTION_LOST|PROTOCOL_SEQUENCE_TIMEOUT|57P0[123]|08\w{3})$/.test(String(e?.code || "")) || /query read timeout|connection terminated|connection is closed/i.test(String(e?.message || ""));
const destroyConn = (client: any, driver: Driver) => { if (driver === "mysql") { client.connection?.once?.("error", () => {}); try { client.connection?.stream?.destroy(new DatabaseNetworkTimeoutError("query")); } catch {} try { client.destroy(); } catch {} } else { try { client.connection?.stream?.destroy(); } catch {} try { client.release(true); } catch {} } };
const destroyMysqlHs = (c: any) => { c.once?.("error", () => {}); try { c.stream?.destroy(new DatabaseNetworkTimeoutError("acquire")); } catch {} try { c.destroy(); } catch {} };
const GUARDED_METHODS = new Set(["query", "execute", "beginTransaction", "commit", "rollback", "ping", "reset"]);
function guardedLease(client: any, driver: Driver, done: () => void, options: GuardOptions) {
  let closed = false, idleTimer: ReturnType<typeof setTimeout> | undefined;
  const idleTimeoutMs = options.idleLeaseTimeoutMs ?? Math.max(120_000, queryBudget.getStore() || 0), pending = new Set<(e: Error) => void>();
  const dispose = (error?: Error) => { if (closed) return; closed = true; clearTimeout(idleTimer); try { if (error || pending.size) destroyConn(client, driver); else client.release(); } catch { destroyConn(client, driver); } for (const rej of pending) rej(error || new DatabaseLeaseClosedError()); pending.clear(); done(); };
  const armIdle = () => { clearTimeout(idleTimer); if (!closed && !pending.size) { idleTimer = setTimeout(() => dispose(new DatabaseNetworkTimeoutError("lease")), idleTimeoutMs); idleTimer.unref(); } };
  armIdle();
  return {
    abort: (err: Error) => dispose(err),
    client: new Proxy(client, {
      get(target, key) {
        if (key === "release") return (err?: unknown) => dispose(err ? new Error("Database client discarded") : undefined);
        if (key === "destroy") return () => dispose(new Error("Database client discarded"));
        const value = Reflect.get(target, key, target);
        if (typeof value !== "function") return value;
        if (!GUARDED_METHODS.has(String(key))) return value.bind(target);
        return (...args: any[]) => {
          if (closed) return Promise.reject(new DatabaseLeaseClosedError());
          clearTimeout(idleTimer);
          const sqlText = typeof args[0] === "string" ? args[0] : args[0]?.sql || args[0]?.text || "", timeoutMs = options.queryTimeoutMs ?? queryBudget.getStore() ?? (/^\s*(CREATE|ALTER|DROP|ANALYZE|VACUUM|REINDEX)\b/i.test(sqlText) ? DATABASE_MAINTENANCE_TIMEOUT_MS : DATABASE_QUERY_TIMEOUT_MS);
          return new Promise((resolve, reject) => {
            let finished = false; const settle = (err: unknown, res?: unknown) => { if (finished) return; finished = true; clearTimeout(timer); pending.delete(abort); armIdle(); err ? reject(err) : resolve(res); };
            const abort = (err: Error) => settle(err), timer = setTimeout(() => dispose(new DatabaseNetworkTimeoutError("query")), timeoutMs); pending.add(abort);
            Promise.resolve().then(() => { if (closed) throw new DatabaseLeaseClosedError(); return Reflect.apply(value, target, args); }).then((r) => settle(null, r), (e) => { if (brokenConn(e)) dispose(e); settle(e); });
          });
        };
      },
    }),
  };
}
export function guardDatabasePool<T extends object>(pool: T, driver: Driver, limits: () => Limits, options: GuardOptions = {}): T {
  const raw = pool as any, queue = new Set<{ start: () => void; cancel: () => void }>(), waiting = new Set<{ start: () => void; cancel: () => void }>(), leases = new Set<ReturnType<typeof guardedLease>>();
  let active = 0, ending = false, endPromise: Promise<void> | undefined;
  const pump = () => { while (!ending && active < limits().maxOpen && queue.size) { const next = queue.values().next().value!; queue.delete(next); next.start(); } };
  const acquire = () => new Promise<any>((resolve, reject) => {
    if (ending) { reject(new Error("Database pool is closed")); return; }
    if (active >= limits().maxOpen && queue.size >= limits().queueLimit) { reject(busyErr()); return; }
    let expired = false, dispatched = false, connectingMysql: any;
    const timer = setTimeout(() => { expired = true; queue.delete(waiter); waiting.delete(waiter); reject(dispatched ? new DatabaseNetworkTimeoutError("acquire") : busyErr()); if (connectingMysql) destroyMysqlHs(connectingMysql); }, limits().connectTimeoutMillis);
    const waiter = {
      cancel: () => { expired = true; clearTimeout(timer); reject(new Error("Database pool is closed")); if (connectingMysql) destroyMysqlHs(connectingMysql); },
      start: () => {
        dispatched = true; active++;
        Promise.resolve().then(() => {
          if (expired || ending) throw new Error("Database pool is closed");
          if (driver !== "mysql") return raw.connect();
          const conns = raw.pool?._allConnections, prev = conns?.length ?? 0, res = raw.getConnection(); if (conns?.length > prev) connectingMysql = conns.get(prev); return res;
        }).then((client) => {
          clearTimeout(timer); connectingMysql = undefined; waiting.delete(waiter);
          if (expired || ending) { destroyConn(client, driver); active--; pump(); return; }
          const lease = guardedLease(client, driver, () => { leases.delete(lease); active--; pump(); }, options); leases.add(lease); resolve(lease.client);
        }, (err) => { clearTimeout(timer); connectingMysql = undefined; waiting.delete(waiter); active--; if (!expired) reject(err); pump(); });
      },
    };
    waiting.add(waiter); if (active < limits().maxOpen) waiter.start(); else queue.add(waiter);
  });
  const end = () => (endPromise ??= (async () => {
    ending = true; for (const w of waiting) w.cancel(); waiting.clear(); queue.clear();
    for (const l of [...leases]) l.abort(new Error("Database pool is closed"));
    const force = () => { for (const c of [...(driver === "mysql" ? raw.pool?._allConnections?.toArray() || [] : raw._clients || [])]) { try { (driver === "mysql" ? c.stream : c.connection?.stream)?.destroy(); } catch {} if (driver === "mysql") try { c.destroy(); } catch {} } };
    await new Promise<void>((resolve) => { const t = setTimeout(() => { force(); resolve(); }, options.closeTimeoutMs ?? 1_000); Promise.resolve().then(() => raw.end()).then(() => { clearTimeout(t); resolve(); }, () => { clearTimeout(t); force(); resolve(); }); });
  })());
  return new Proxy(pool, {
    get(target, key) {
      if (key === "end") return end;
      if (key === (driver === "mysql" ? "getConnection" : "connect")) return acquire;
      if (key === "query" || (driver === "mysql" && key === "execute")) return async (...args: any[]) => { const c = await acquire(); try { return await c[key](...args); } finally { c.release(); } };
      const value = Reflect.get(target, key, target); return typeof value === "function" ? value.bind(target) : value;
    },
  });
}
const boundedMonSetting = (v: unknown, fb: number, min: number, max: number) => { const n = Number(v); return v !== undefined && String(v).trim() !== "" && Number.isFinite(n) ? Math.min(max, Math.max(min, Math.floor(n))) : fb; };
export const databaseHealthMonitorSettings = (env: NodeJS.ProcessEnv = process.env) => ({ intervalMs: boundedMonSetting(env.JUSTFORWARD_DB_HEALTH_INTERVAL_MS, 15_000, 5_000, 300_000), timeoutMs: boundedMonSetting(env.JUSTFORWARD_DB_HEALTH_TIMEOUT_MS, 6_000, 1_000, 60_000), failureThreshold: boundedMonSetting(env.JUSTFORWARD_DB_HEALTH_FAILURE_THRESHOLD, 3, 1, 10) });
const withProbeTimeout = <T>(work: Promise<T>, timeoutMs: number) => new Promise<T>((resolve, reject) => { const timer = setTimeout(() => reject(Object.assign(new Error("Database health probe timed out"), { code: "ETIMEDOUT" })), timeoutMs); timer.unref?.(); work.then((v) => { clearTimeout(timer); resolve(v); }, (e) => { clearTimeout(timer); reject(e); }); });
export async function probeDatabase(config: DatabaseConfig, options: { timeoutMs?: number } = {}) {
  const rawTimeout = Number(options.timeoutMs), timeout = options.timeoutMs !== undefined && Number.isFinite(rawTimeout) && rawTimeout > 0 ? Math.min(2_147_483_647, Math.max(1, Math.floor(rawTimeout))) : databaseHealthMonitorSettings().timeoutMs, rt = await import("./dbRuntime");
  if (config.type === "postgresql" || config.type === "mysql") {
    const isPg = config.type === "postgresql", active: any = isPg ? rt.getPostgresPool() : rt.getPool();
    if (active) { await withProbeTimeout(active.query("SELECT 1"), timeout); return; }
    const rawPool: any = isPg ? new (await rt.loadPostgresqlDriver()).Pool({ ...config.postgresql, ssl: config.postgresql.ssl ? true : undefined, max: 1, connectionTimeoutMillis: timeout }) : (await rt.loadMysqlDriver()).createPool({ ...config.mysql, flags: rt.MYSQL_COMPATIBILITY_FLAGS, ssl: config.mysql.ssl ? {} : undefined, connectTimeout: timeout, connectionLimit: 1, maxIdle: 1 });
    const pool = guardDatabasePool(rawPool, config.type, () => ({ maxOpen: 1, queueLimit: 1, connectTimeoutMillis: timeout }), { queryTimeoutMs: timeout });
    if (isPg) pool.on("error", () => {});
    try { await pool.query("SELECT 1"); } finally { await pool.end().catch(() => {}); } return;
  }
  if (rt.getSqlite()) await rt.withSqliteExclusive((sqlite) => { sqlite.prepare("SELECT 1").get(); });
}
export function startDatabaseHealthMonitor(opts: { initialized: boolean; initialize: () => Promise<{ ready: boolean }>; onReady: () => void; probe?: typeof probeDatabase; readConfig?: () => DatabaseConfig | null; intervalMs?: number; timeoutMs?: number; failureThreshold?: number; logger?: Pick<typeof console, "warn"> }) {
  const settings = databaseHealthMonitorSettings(), threshold = boundedMonSetting(opts.failureThreshold, settings.failureThreshold, 1, 10), logger = opts.logger ?? console;
  let initialized = opts.initialized, running = false, stopped = false, failures = 0, cfgId = "", lastWarn = Number.NEGATIVE_INFINITY;
  const check = async () => {
    if (running || stopped) return;
    running = true; const t0 = performance.now(), elu = performance.eventLoopUtilization();
    try {
      const cfg = opts.readConfig ? opts.readConfig() : (await import("./dbRuntime")).readDatabaseConfig();
      if (!cfg) { failures = 0; cfgId = ""; databaseHealth.notConfigured(); return; }
      const id = JSON.stringify(cfg); if (id !== cfgId) { failures = 0; cfgId = id; }
      databaseHealth.configure(cfg.type); await (opts.probe || probeDatabase)(cfg, { timeoutMs: opts.timeoutMs ?? settings.timeoutMs });
      if (stopped) return; failures = 0;
      if (/^SQLITE_(FULL|READONLY|CORRUPT|NOTADB|IOERR)$/.test(databaseHealth.snapshot().reason?.code || "")) return;
      if (!initialized) { if (!databaseHealth.canRetryInitialization() || !(await opts.initialize()).ready || stopped) return; initialized = true; opts.onReady(); }
      if (!stopped) databaseHealth.healthy();
    } catch (err) {
      if (stopped) return; failures++;
      const reason = describeDatabaseError(err), transient = isDatabaseBusyError(err) || reason?.code === "ETIMEDOUT" || /^(ECONNREFUSED|ECONNRESET|EPIPE|ENETUNREACH|EHOSTUNREACH|ENOTFOUND|EAI_AGAIN|CONNECTION_LOST|PROTOCOL_CONNECTION_LOST|57P0[123]|08[A-Z0-9]{3})$/.test(reason?.code || "");
      if (initialized && transient && databaseHealth.snapshot().state === "healthy" && failures < threshold) { const nowMono = performance.now(); if (nowMono - lastWarn >= 60_000) { lastWarn = nowMono; logger.warn(`[DatabaseHealth] probe delayed code=${reason?.code || "DATABASE_BUSY"} failures=${failures}/${threshold} durationMs=${Math.round(nowMono - t0)} eventLoopUtilization=${performance.eventLoopUtilization(elu).utilization.toFixed(3)}; awaiting confirmation`); } return; }
      databaseHealth.unavailable(err, !initialized, true);
    } finally { running = false; }
  };
  const rawInterval = Number(opts.intervalMs), intervalMs = Number.isFinite(rawInterval) && rawInterval > 0 ? Math.min(2_147_483_647, Math.max(1, Math.floor(rawInterval))) : settings.intervalMs;
  const timer = setInterval(() => { void check(); }, intervalMs); timer.unref?.();
  return { check, stop: () => { if (!stopped) { stopped = true; clearInterval(timer); } } };
}
