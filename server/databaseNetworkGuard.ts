import { AsyncLocalStorage } from "node:async_hooks";

type Driver = "mysql" | "postgresql";
type Limits = { maxOpen: number; queueLimit: number; connectTimeoutMillis: number };
type GuardOptions = { queryTimeoutMs?: number; idleLeaseTimeoutMs?: number; closeTimeoutMs?: number };

export const DATABASE_QUERY_TIMEOUT_MS = 30_000, DATABASE_MAINTENANCE_TIMEOUT_MS = 5 * 60_000;
const queryBudget = new AsyncLocalStorage<number>();
export const withDatabaseMaintenanceBudget = <T>(work: () => T): T => queryBudget.run(DATABASE_MAINTENANCE_TIMEOUT_MS, work);

export class DatabaseNetworkTimeoutError extends Error {
  readonly code = "ETIMEDOUT";
  constructor(readonly phase: "acquire" | "query" | "lease" | "close") { super(`Database ${phase} deadline exceeded; connection discarded`); this.name = "DatabaseNetworkTimeoutError"; }
}
export class DatabaseLeaseClosedError extends Error {
  readonly code = "DATABASE_LEASE_CLOSED";
  constructor() { super("Database connection lease is closed"); this.name = "DatabaseLeaseClosedError"; }
}

function hasGuardError(error: unknown, matches: (item: object) => boolean): boolean {
  const pending: unknown[] = [error], seen = new Set<unknown>();
  for (let n = 0; pending.length && n < 16; n++) {
    const item = pending.shift();
    if (!item || typeof item !== "object" || seen.has(item)) continue;
    if (matches(item)) return true;
    seen.add(item);
    const v = item as { cause?: unknown; errors?: unknown[] };
    pending.push(v.cause);
    if (Array.isArray(v.errors)) pending.push(...v.errors.slice(0, 8));
  }
  return false;
}
export const isDatabaseNetworkTimeoutError = (e: unknown) => hasGuardError(e, (i) => i instanceof DatabaseNetworkTimeoutError);
export const isDatabaseGuardRequestError = (e: unknown) => hasGuardError(e, (i) => i instanceof DatabaseNetworkTimeoutError || i instanceof DatabaseLeaseClosedError);

const busyError = () => Object.assign(new Error("Database connection wait limit reached"), { code: "POOL_ENQUEUELIMIT" });
const brokenConnection = (e: any): boolean => e?.fatal === true
  || /^(ETIMEDOUT|ESOCKETTIMEDOUT|ECONNRESET|EPIPE|PROTOCOL_CONNECTION_LOST|PROTOCOL_SEQUENCE_TIMEOUT|57P0[123]|08\w{3})$/.test(String(e?.code || ""))
  || /query read timeout|connection terminated|connection is closed/i.test(String(e?.message || ""));

function destroyConnection(client: any, driver: Driver) {
  if (driver === "mysql") { client.connection?.once?.("error", () => {}); try { client.connection?.stream?.destroy(new DatabaseNetworkTimeoutError("query")); } catch {} try { client.destroy(); } catch {} }
  else { try { client.connection?.stream?.destroy(); } catch {} try { client.release(true); } catch {} }
}
function destroyMysqlHandshake(c: any) { c.once?.("error", () => {}); try { c.stream?.destroy(new DatabaseNetworkTimeoutError("acquire")); } catch {} try { c.destroy(); } catch {} }

const GUARDED_METHODS = new Set(["query", "execute", "beginTransaction", "commit", "rollback", "ping", "reset"]);

function guardedLease(client: any, driver: Driver, done: () => void, options: GuardOptions) {
  let closed = false, idleTimer: ReturnType<typeof setTimeout> | undefined;
  const idleTimeoutMs = options.idleLeaseTimeoutMs ?? Math.max(120_000, queryBudget.getStore() || 0), pending = new Set<(e: Error) => void>();
  const dispose = (error?: Error) => {
    if (closed) return;
    closed = true; clearTimeout(idleTimer);
    try { if (error || pending.size) destroyConnection(client, driver); else client.release(); } catch { destroyConnection(client, driver); }
    for (const reject of pending) reject(error || new DatabaseLeaseClosedError());
    pending.clear(); done();
  };
  const armIdle = () => { clearTimeout(idleTimer); if (!closed && !pending.size) { idleTimer = setTimeout(() => dispose(new DatabaseNetworkTimeoutError("lease")), idleTimeoutMs); idleTimer.unref(); } };
  armIdle();
  const proxy = new Proxy(client, {
    get(target, key) {
      if (key === "release") return (err?: unknown) => dispose(err ? new Error("Database client discarded") : undefined);
      if (key === "destroy") return () => dispose(new Error("Database client discarded"));
      const value = Reflect.get(target, key, target);
      if (typeof value !== "function") return value;
      if (!GUARDED_METHODS.has(String(key))) return value.bind(target);
      return (...args: any[]) => {
        if (closed) return Promise.reject(new DatabaseLeaseClosedError());
        clearTimeout(idleTimer);
        const sql = typeof args[0] === "string" ? args[0] : args[0]?.sql || args[0]?.text || "";
        const timeoutMs = options.queryTimeoutMs ?? queryBudget.getStore() ?? (/^\s*(CREATE|ALTER|DROP|ANALYZE|VACUUM|REINDEX)\b/i.test(sql) ? DATABASE_MAINTENANCE_TIMEOUT_MS : DATABASE_QUERY_TIMEOUT_MS);
        return new Promise((resolve, reject) => {
          let finished = false;
          const settle = (err: unknown, res?: unknown) => { if (finished) return; finished = true; clearTimeout(timer); pending.delete(abort); armIdle(); err ? reject(err) : resolve(res); };
          const abort = (err: Error) => settle(err);
          const timer = setTimeout(() => dispose(new DatabaseNetworkTimeoutError("query")), timeoutMs);
          pending.add(abort);
          Promise.resolve().then(() => { if (closed) throw new DatabaseLeaseClosedError(); return Reflect.apply(value, target, args); })
            .then((r) => settle(null, r), (e) => { if (brokenConnection(e)) dispose(e); settle(e); });
        });
      };
    },
  });
  return { client: proxy, abort: (err: Error) => dispose(err) };
}

export function guardDatabasePool<T extends object>(pool: T, driver: Driver, limits: () => Limits, options: GuardOptions = {}): T {
  const raw = pool as any, queue = new Set<{ start: () => void; cancel: () => void }>(), waiting = new Set<{ start: () => void; cancel: () => void }>(), leases = new Set<ReturnType<typeof guardedLease>>();
  let active = 0, ending = false, endPromise: Promise<void> | undefined;
  const pump = () => { while (!ending && active < limits().maxOpen && queue.size) { const next = queue.values().next().value!; queue.delete(next); next.start(); } };
  const acquire = () => new Promise<any>((resolve, reject) => {
    if (ending) { reject(new Error("Database pool is closed")); return; }
    if (active >= limits().maxOpen && queue.size >= limits().queueLimit) { reject(busyError()); return; }
    let expired = false, dispatched = false, connectingMysql: any;
    const timer = setTimeout(() => { expired = true; queue.delete(waiter); waiting.delete(waiter); reject(dispatched ? new DatabaseNetworkTimeoutError("acquire") : busyError()); if (connectingMysql) destroyMysqlHandshake(connectingMysql); }, limits().connectTimeoutMillis);
    const waiter = {
      cancel: () => { expired = true; clearTimeout(timer); reject(new Error("Database pool is closed")); if (connectingMysql) destroyMysqlHandshake(connectingMysql); },
      start: () => {
        dispatched = true; active++;
        Promise.resolve().then(() => {
          if (expired || ending) throw new Error("Database pool is closed");
          if (driver !== "mysql") return raw.connect();
          const conns = raw.pool?._allConnections, prev = conns?.length ?? 0, res = raw.getConnection();
          if (conns?.length > prev) connectingMysql = conns.get(prev);
          return res;
        }).then((client) => {
          clearTimeout(timer); connectingMysql = undefined; waiting.delete(waiter);
          if (expired || ending) { destroyConnection(client, driver); active--; pump(); return; }
          const lease = guardedLease(client, driver, () => { leases.delete(lease); active--; pump(); }, options);
          leases.add(lease); resolve(lease.client);
        }, (err) => { clearTimeout(timer); connectingMysql = undefined; waiting.delete(waiter); active--; if (!expired) reject(err); pump(); });
      },
    };
    waiting.add(waiter);
    if (active < limits().maxOpen) waiter.start(); else queue.add(waiter);
  });
  const end = () => endPromise ??= (async () => {
    ending = true;
    for (const w of waiting) w.cancel(); waiting.clear(); queue.clear();
    for (const l of [...leases]) l.abort(new Error("Database pool is closed"));
    const force = () => {
      for (const c of [...(driver === "mysql" ? raw.pool?._allConnections?.toArray() || [] : raw._clients || [])]) {
        try { (driver === "mysql" ? c.stream : c.connection?.stream)?.destroy(); } catch {}
        if (driver === "mysql") { try { c.destroy(); } catch {} }
      }
    };
    await new Promise<void>((resolve) => {
      const t = setTimeout(() => { force(); resolve(); }, options.closeTimeoutMs ?? 1_000);
      Promise.resolve().then(() => raw.end()).then(() => { clearTimeout(t); resolve(); }, () => { clearTimeout(t); force(); resolve(); });
    });
  })();
  return new Proxy(pool, {
    get(target, key) {
      if (key === "end") return end;
      if (key === (driver === "mysql" ? "getConnection" : "connect")) return acquire;
      if (key === "query" || (driver === "mysql" && key === "execute")) return async (...args: any[]) => { const c = await acquire(); try { return await c[key](...args); } finally { c.release(); } };
      const value = Reflect.get(target, key, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}
