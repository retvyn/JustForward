import { TRPCError } from "@trpc/server";
import superjson from "superjson";
import { createQueryCache, QueryCacheBusyError } from "./queryCache";
import { createRequestWorkPool } from "./requestWorkPool";
import { SERVICE_BUSY_MESSAGE } from "../shared/databaseHealth";

const busy = () => new TRPCError({ code: "SERVICE_UNAVAILABLE", message: SERVICE_BUSY_MESSAGE });

export function createDisplayQueryCache(options: {
  concurrency?: number; maxQueued?: number; queueTimeoutMs?: number; maxEntries?: number; maxBytes?: number; now?: () => number;
} = {}) {
  const pool = createRequestWorkPool({ concurrency: Math.max(1, options.concurrency ?? 8), maxQueued: Math.max(0, options.maxQueued ?? 64), queueTimeoutMs: options.queueTimeoutMs ?? 1500 });
  const cache = createQueryCache({ maxEntries: options.maxEntries ?? 2000, maxBytes: options.maxBytes ?? 24 * 1024 * 1024, sizeOf: (v) => Buffer.byteLength(superjson.stringify(v)), now: options.now });
  const limited = pool.run;

  const makeKey = (user: { id: number; role: string }, section: string, input: unknown) => `${user.role}:${user.id}:${section}:${JSON.stringify(input)}`;

  function get<T>(user: { id: number; role: string }, section: string, input: unknown, load: () => Promise<T>, timing = { ttlMs: 2000, staleMs: 8000 }): Promise<T> {
    const key = makeKey(user, section, input);
    if (key.length > 16384) return limited(load);
    return cache.get(key, timing, () => limited(load)).catch((err) => { if (err instanceof QueryCacheBusyError) throw busy(); throw err; });
  }
  function getFastSync<T>(user: { id: number; role: string }, section: string, input: unknown): T | undefined {
    return cache.getSync<T>(makeKey(user, section, input));
  }
  function getFastSerialized(user: { id: number; role: string }, section: string, input: unknown): string | undefined {
    return cache.getSerialized(makeKey(user, section, input));
  }
  function invalidate(user?: { id: number; role: string }) {
    if (!user || user.role === "admin") cache.clear();
    else cache.clear((k) => k.startsWith(`${user.role}:${user.id}:`) || k.startsWith("admin:") || k.startsWith("metrics:"));
  }
  function metrics<T>(section: string, ids: number[] | undefined, load: () => Promise<T>) {
    return get({ id: 0, role: "metrics" }, section, ids ? [...new Set(ids)].sort((a, b) => a - b) : "all", load);
  }
  return { get, getFastSync, getFastSerialized, metrics, invalidate, clearQueue: pool.clear, close: pool.close, run: limited, stats: () => ({ entries: cache.size(), bytes: cache.bytes(), ...pool.stats() }) };
}

export const displayQueries = createDisplayQueryCache();
