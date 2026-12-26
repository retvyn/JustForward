import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
import { TRPCError } from "@trpc/server";
import { SERVICE_BUSY_MESSAGE } from "../shared/const";

export function setBoundedMapValue<K, V>(map: Map<K, V>, key: K, value: V, maxSize: number) {
  if (map.has(key)) map.delete(key);
  while (map.size >= Math.max(1, maxSize)) { const o = map.keys().next().value as K | undefined; if (o === undefined) break; map.delete(o); }
  map.set(key, value);
}
export function pruneMapEntries<K, V>(map: Map<K, V>, shouldDelete: (value: V, key: K) => boolean) {
  let deleted = 0; for (const [k, v] of map) if (shouldDelete(v, k)) { map.delete(k); deleted++; } return deleted;
}
export function createLogThrottle(maxSize = 2048, defaultIntervalMs = 300_000, staleMs = 3_600_000) {
  const seen = new Map<string, { value?: string; at: number }>(), maybePrune = (now: number) => { if (seen.size >= maxSize) pruneMapEntries(seen, (e) => !Number.isFinite(e.at) || now - e.at >= staleMs); };
  return {
    allow(key: string, minMs = defaultIntervalMs, now = Date.now()) { const p = seen.get(key); if (p && now >= p.at && now - p.at < minMs) return false; maybePrune(now); setBoundedMapValue(seen, key, { at: now }, maxSize); return true; },
    allowValue(key: string, value: string, important = false, minMs = defaultIntervalMs, now = Date.now()) { const p = seen.get(key); if (!p || p.value !== value) { maybePrune(now); setBoundedMapValue(seen, key, { value, at: now }, maxSize); return true; } if (important && now - p.at >= minMs) { p.at = now; return true; } return false; },
    clear: () => seen.clear(), size: () => seen.size,
  };
}
export function createLazySweep(intervalMs: number, isEmpty: () => boolean, tick: () => void) {
  let timer: ReturnType<typeof setInterval> | null = null;
  const stop = () => { if (timer) { clearInterval(timer); timer = null; } };
  return { sync: () => { if (isEmpty()) stop(); else if (!timer) { timer = setInterval(tick, intervalMs); timer.unref?.(); } }, stop, active: () => timer !== null };
}
export type HostTaskStoreOptions<T> = { maxHosts?: number; maxPerHost?: number; leaseMs?: number; idOf: (task: T) => string; isLive?: (task: T, now: number) => boolean };
export function createHostTaskStore<T>(opts: HostTaskStoreOptions<T>) {
  const maxHosts = Math.max(1, opts.maxHosts ?? 4096), maxPerHost = Math.max(1, opts.maxPerHost ?? 20), defaultLeaseMs = Math.max(1, opts.leaseMs ?? 10_000);
  const queues = new Map<number, Array<{ task: T; leasedAt: number }>>();
  const setList = (id: number, list: Array<{ task: T; leasedAt: number }>) => { if (list.length) queues.set(id, list); else queues.delete(id); };
  const pruneHost = (id: number, now: number) => { const list = queues.get(id); if (!list || !opts.isLive) return list || []; const live = list.filter((e) => opts.isLive!(e.task, now)); if (live.length !== list.length) setList(id, live); return live; };
  return {
    enqueue(hostId: number, task: T, dedup?: (existing: T) => boolean) { const id = Number(hostId), tid = opts.idOf(task), cur = pruneHost(id, Date.now()).filter((e) => opts.idOf(e.task) !== tid && (!dedup || !dedup(e.task))); cur.push({ task, leasedAt: 0 }); setBoundedMapValue(queues, id, cur.slice(-maxPerHost), maxHosts); },
    take(hostId: number, limit = maxPerHost, now = Date.now(), leaseMs = defaultLeaseMs): T[] { const out: T[] = []; for (const e of pruneHost(Number(hostId), now)) { if (out.length >= limit) break; if (e.leasedAt > 0 && now - e.leasedAt < leaseMs) continue; e.leasedAt = now; out.push(e.task); } return out; },
    ack(hostId: number, taskIds: Iterable<string>): number { const id = Number(hostId), list = queues.get(id), drop = new Set(taskIds); if (!list?.length || !drop.size) return 0; const rem = list.filter((e) => !drop.has(opts.idOf(e.task))); if (rem.length !== list.length) setList(id, rem); return list.length - rem.length; },
    remove(hostId: number, taskId: string) { const id = Number(hostId), list = queues.get(id); if (list) setList(id, list.filter((e) => opts.idOf(e.task) !== taskId)); },
    hasDeliverable: (hostId: number, now = Date.now(), leaseMs = defaultLeaseMs) => pruneHost(Number(hostId), now).some((e) => e.leasedAt === 0 || now - e.leasedAt >= leaseMs),
    prune: (now = Date.now()) => { for (const hid of [...queues.keys()]) pruneHost(hid, now); }, clear: () => queues.clear(), size: () => queues.size,
  };
}
export async function mapWithConcurrency<T, R>(items: readonly T[], concurrencyValue: number, mapper: (item: T, index: number) => Promise<R>): Promise<R[]> {
  if (!items.length) return [];
  const conc = Math.max(1, Math.min(items.length, Math.floor(Number(concurrencyValue) || 1))), results = new Array<R>(items.length);
  let nextIdx = 0, failed = false, firstErr: unknown;
  await Promise.all(Array.from({ length: conc }, async () => { while (!failed) { const i = nextIdx++; if (i >= items.length) return; try { results[i] = await mapper(items[i], i); } catch (e) { failed = true; firstErr = e; } } }));
  if (failed) throw firstErr; return results;
}
const pendingTasks = new Map<string, { tail: Promise<void>; depth: number }>(), billingLockCtx = new AsyncLocalStorage<Map<string, { active: boolean }>>();
const normLockKey = (v: unknown) => { const s = String(v || "").trim(); return s.length > 256 ? `sha256:${createHash("sha256").update(s).digest("hex")}` : s; };
export const trafficBillingUserLockKey = (userId: unknown) => { const id = Number(userId || 0); return `traffic-billing-user:${Number.isFinite(id) && id > 0 ? Math.floor(id) : 0}`; };
export async function withKeyedTaskLock<T>(keyValue: unknown, task: () => Promise<T>): Promise<T> {
  const key = normLockKey(keyValue); if (!key) return task();
  let b = pendingTasks.get(key); if (!b) pendingTasks.set(key, (b = { tail: Promise.resolve(), depth: 0 }));
  const prev = b.tail; let release!: () => void; b.tail = new Promise<void>((r) => { release = r; }); b.depth++;
  if (b.depth > 1) await prev;
  try { return await task(); } finally { b.depth = Math.max(0, b.depth - 1); release(); if (b.depth === 0 && pendingTasks.get(key) === b) pendingTasks.delete(key); }
}
export function withTrafficBillingUserLock<T>(userId: unknown, task: () => Promise<T>): Promise<T> {
  const key = trafficBillingUserLockKey(userId), inh = billingLockCtx.getStore();
  if (inh?.get(key)?.active) return task();
  return withKeyedTaskLock(key, () => { const tok = { active: true }, held = new Map(inh); held.set(key, tok); return billingLockCtx.run(held, async () => { try { return await task(); } finally { tok.active = false; } }); });
}
export const keyedTaskDepth = (v: unknown) => pendingTasks.get(normLockKey(v))?.depth || 0, keyedTaskMapSize = () => pendingTasks.size;
export function createRequestWorkPool({ concurrency, maxQueued, queueTimeoutMs }: { concurrency: number; maxQueued: number; queueTimeoutMs: number }) {
  const maxActive = Number.isFinite(concurrency) && concurrency >= 1 ? Math.floor(concurrency) : 1, maxQueue = Number.isFinite(maxQueued) && maxQueued >= 0 ? Math.floor(maxQueued) : 0, timeoutMs = Number.isFinite(queueTimeoutMs) && queueTimeoutMs > 0 ? Math.min(2_147_483_647, Math.floor(queueTimeoutMs)) : 1;
  let active = 0, closed = false;
  const queue = new Set<{ start: () => void; cancel: () => void }>(), drainResolvers = new Set<() => void>(), busy = () => new TRPCError({ code: "SERVICE_UNAVAILABLE", message: SERVICE_BUSY_MESSAGE });
  const notifyDrained = () => { if (!active) { for (const r of drainResolvers) r(); drainResolvers.clear(); } };
  const clear = () => { for (const w of [...queue]) { queue.delete(w); w.cancel(); } };
  const close = () => { closed = true; clear(); return active === 0 ? Promise.resolve() : new Promise<void>((r) => { drainResolvers.add(r); }); };
  async function run<T>(load: () => Promise<T>): Promise<T> {
    if (closed) throw busy();
    if (active >= maxActive) {
      if (queue.size >= maxQueue) throw busy();
      await new Promise<void>((resolve, reject) => {
        let settled = false;
        const finish = (ok: boolean) => { if (settled) return; settled = true; clearTimeout(timer); if (ok) { active++; resolve(); } else reject(busy()); };
        const w = { start: () => finish(true), cancel: () => finish(false) }, timer = setTimeout(() => { queue.delete(w); finish(false); }, timeoutMs); timer.unref?.(); queue.add(w);
      });
    } else active++;
    try { return await load(); } finally {
      active = Math.max(0, active - 1);
      if (closed) { clear(); notifyDrained(); } else { const w = queue.values().next().value; if (w) { queue.delete(w); w.start(); } else notifyDrained(); }
    }
  }
  return { run, clear, close, stats: () => ({ active, queued: queue.size, closed }) };
}
type CacheEntry<T> = { storedAt: number; freshUntil: number; staleUntil: number; retryAt: number; bytes: number; value?: T; serialized?: string; promise?: Promise<T> };
export type CacheQueryOptions = { ttlMs: number; staleMs?: number };
export class QueryCacheBusyError extends Error { constructor() { super("Query cache is busy"); } }
export function createQueryCache(options: number | { maxEntries?: number; maxBytes?: number; sizeOf?: (value: unknown) => number; retryMs?: number; now?: () => number } = 300) {
  const cfg = typeof options === "number" ? { maxEntries: options } : options;
  const maxEntries = Math.max(1, cfg.maxEntries ?? 300), maxBytes = cfg.maxBytes ?? Infinity, clock = cfg.now ?? Date.now, retryMs = Math.max(0, cfg.retryMs ?? 1000);
  const cache = new Map<string, CacheEntry<unknown>>(); let bytes = 0, nextPruneAt = clock() + 1000; const sweep = createLazySweep(30_000, () => !cache.size, () => { prune(); sweep.sync(); });
  const remove = (k: string) => { const e = cache.get(k); if (e) bytes = Math.max(0, bytes - e.bytes); cache.delete(k); sweep.sync(); };
  const trim = (reserve = 0) => { for (const [k, e] of cache) { if (cache.size + reserve <= maxEntries && bytes <= maxBytes) break; if (!e.promise) remove(k); } };
  const prune = (now = clock()) => { for (const [k, e] of cache) if (!e.promise && e.staleUntil <= now) remove(k); trim(); };
  function refresh<T>(key: string, opts: Required<CacheQueryOptions>, load: () => Promise<T>) {
    let entry = cache.get(key) as CacheEntry<T> | undefined;
    if (!entry) { trim(1); if (cache.size >= maxEntries) return Promise.reject(new QueryCacheBusyError()); entry = { storedAt: 0, freshUntil: 0, staleUntil: 0, retryAt: 0, bytes: 0 }; cache.set(key, entry); sweep.sync(); }
    const cur = entry;
    const promise = Promise.resolve().then(load).then((value) => {
      if (cache.get(key) !== cur) return value;
      const rawSize = cfg.sizeOf ? Number(cfg.sizeOf(value)) : 0, size = cfg.sizeOf ? (Number.isFinite(rawSize) && rawSize > 0 ? Math.floor(rawSize) : 0) + key.length * 2 : 0;
      if (size > maxBytes) { remove(key); return value; }
      bytes = Math.max(0, bytes - cur.bytes) + size; const now = clock();
      Object.assign(cur, { value, serialized: undefined, promise: undefined, bytes: size, retryAt: 0, storedAt: now, freshUntil: now + opts.ttlMs, staleUntil: now + opts.ttlMs + opts.staleMs });
      trim(); return value;
    }).catch((err) => { if (cache.get(key) === cur) { cur.promise = undefined; cur.retryAt = clock() + retryMs; if (cur.value === undefined) remove(key); } throw err; });
    cur.promise = promise; return promise;
  }
  function get<T>(key: string, optsIn: CacheQueryOptions, load: () => Promise<T>): Promise<T> {
    const now = clock(); if (now >= nextPruneAt || nextPruneAt - now > 1000) { prune(now); nextPruneAt = now + 1000; }
    const c = cache.get(key) as CacheEntry<T> | undefined, timing = { ttlMs: optsIn.ttlMs, staleMs: optsIn.staleMs ?? optsIn.ttlMs };
    if (c) {
      if (c.value !== undefined && now >= c.storedAt && c.freshUntil > now) return Promise.resolve(c.value);
      cache.delete(key); cache.set(key, c);
      if (c.value !== undefined && c.staleUntil > now && timing.staleMs > 0) { if (!c.promise && (c.retryAt <= now || c.retryAt - now > retryMs)) refresh(key, timing, load).catch(() => undefined); return Promise.resolve(c.value); }
      if (c.promise) return c.promise;
    }
    return refresh(key, timing, load);
  }
  const getSync = <T>(key: string): T | undefined => { const c = cache.get(key) as CacheEntry<T> | undefined, now = clock(); return c && c.value !== undefined && now >= c.storedAt && c.freshUntil > now ? c.value : undefined; };
  const getSerialized = (key: string): string | undefined => { const c = cache.get(key), now = clock(); return !c || c.value === undefined || now < c.storedAt || c.freshUntil <= now ? undefined : (c.serialized ??= JSON.stringify(c.value)); };
  const clear = (matches?: (key: string) => boolean) => { if (!matches) { cache.clear(); bytes = 0; nextPruneAt = clock() + 1000; sweep.stop(); return; } for (const k of cache.keys()) if (matches(k)) remove(k); };
  return { get, getSync, getSerialized, prune, clear, size: () => cache.size, bytes: () => bytes };
}
