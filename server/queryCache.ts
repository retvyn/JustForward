type CacheEntry<T> = {
  storedAt: number; freshUntil: number; staleUntil: number; retryAt: number; bytes: number;
  value?: T; serialized?: string; promise?: Promise<T>;
};
export type CacheQueryOptions = { ttlMs: number; staleMs?: number };
type CacheOptions = { maxEntries?: number; maxBytes?: number; sizeOf?: (value: unknown) => number; retryMs?: number; now?: () => number };

export class QueryCacheBusyError extends Error {
  constructor() { super("Query cache is busy"); }
}

export function createQueryCache(options: number | CacheOptions = 300) {
  const cfg = typeof options === "number" ? { maxEntries: options } : options;
  const maxEntries = Math.max(1, cfg.maxEntries ?? 300), maxBytes = cfg.maxBytes ?? Infinity, clock = cfg.now ?? Date.now;
  const cache = new Map<string, CacheEntry<unknown>>();
  let bytes = 0, nextPruneAt = clock() + 1000;
  let cleanupTimer: ReturnType<typeof setTimeout> | undefined;

  const stopCleanup = () => { if (!cache.size && cleanupTimer) { clearTimeout(cleanupTimer); cleanupTimer = undefined; } };
  const armCleanup = () => {
    if (cleanupTimer || !cache.size) return;
    cleanupTimer = setTimeout(() => { cleanupTimer = undefined; prune(); armCleanup(); }, 30_000);
    cleanupTimer.unref?.();
  };
  const remove = (key: string) => { const e = cache.get(key); if (e) bytes = Math.max(0, bytes - e.bytes); cache.delete(key); stopCleanup(); };
  const trim = (reserve = 0) => {
    for (const [k, e] of cache) {
      if (cache.size + reserve <= maxEntries && bytes <= maxBytes) break;
      if (!e.promise) remove(k);
    }
  };
  function prune(now = clock()) {
    for (const [k, e] of cache) if (!e.promise && e.staleUntil <= now) remove(k);
    trim();
  }
  const retryMs = Math.max(0, cfg.retryMs ?? 1000);
  function refresh<T>(key: string, opts: Required<CacheQueryOptions>, load: () => Promise<T>) {
    let entry = cache.get(key) as CacheEntry<T> | undefined;
    if (!entry) {
      trim(1);
      if (cache.size >= maxEntries) return Promise.reject(new QueryCacheBusyError());
      entry = { storedAt: 0, freshUntil: 0, staleUntil: 0, retryAt: 0, bytes: 0 };
      cache.set(key, entry); armCleanup();
    }
    const cur = entry;
    const promise = Promise.resolve().then(load).then((value) => {
      if (cache.get(key) !== cur) return value;
      const rawSize = cfg.sizeOf ? Number(cfg.sizeOf(value)) : 0;
      const size = cfg.sizeOf ? (Number.isFinite(rawSize) && rawSize > 0 ? Math.floor(rawSize) : 0) + key.length * 2 : 0;
      if (size > maxBytes) { remove(key); return value; }
      bytes = Math.max(0, bytes - cur.bytes);
      const now = clock();
      Object.assign(cur, { value, serialized: undefined, promise: undefined, bytes: size, retryAt: 0, storedAt: now, freshUntil: now + opts.ttlMs, staleUntil: now + opts.ttlMs + opts.staleMs });
      bytes += size; trim();
      return value;
    }).catch((err) => {
      if (cache.get(key) === cur) {
        cur.promise = undefined; cur.retryAt = clock() + retryMs;
        if (cur.value === undefined) remove(key);
      }
      throw err;
    });
    cur.promise = promise;
    return promise;
  }
  function get<T>(key: string, optsIn: CacheQueryOptions, load: () => Promise<T>): Promise<T> {
    const now = clock();
    if (now >= nextPruneAt || nextPruneAt - now > 1000) { prune(now); nextPruneAt = now + 1000; }
    const cached = cache.get(key) as CacheEntry<T> | undefined;
    if (cached) {
      if (cached.value !== undefined && now >= cached.storedAt && cached.freshUntil > now) return Promise.resolve(cached.value);
      cache.delete(key); cache.set(key, cached);
      if (cached.value !== undefined && cached.staleUntil > now && (optsIn.staleMs ?? optsIn.ttlMs) > 0) {
        if (!cached.promise && (cached.retryAt <= now || cached.retryAt - now > retryMs)) refresh(key, { ttlMs: optsIn.ttlMs, staleMs: optsIn.staleMs ?? optsIn.ttlMs }, load).catch(() => undefined);
        return Promise.resolve(cached.value);
      }
      if (cached.promise) return cached.promise;
    }
    return refresh(key, { ttlMs: optsIn.ttlMs, staleMs: optsIn.staleMs ?? optsIn.ttlMs }, load);
  }
  function getSync<T>(key: string): T | undefined {
    const cached = cache.get(key) as CacheEntry<T> | undefined, now = clock();
    return cached && cached.value !== undefined && now >= cached.storedAt && cached.freshUntil > now ? cached.value : undefined;
  }
  function getSerialized(key: string): string | undefined {
    const cached = cache.get(key), now = clock();
    if (!cached || cached.value === undefined || now < cached.storedAt || cached.freshUntil <= now) return undefined;
    if (cached.serialized === undefined) cached.serialized = JSON.stringify(cached.value);
    return cached.serialized;
  }
  function clear(matches?: (key: string) => boolean) {
    if (!matches) { cache.clear(); bytes = 0; nextPruneAt = clock() + 1000; stopCleanup(); return; }
    for (const k of cache.keys()) if (matches(k)) remove(k);
  }
  return { get, getSync, getSerialized, prune, clear, size: () => cache.size, bytes: () => bytes };
}
