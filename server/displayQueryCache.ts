import { TRPCError } from "@trpc/server";
import superjson from "superjson";
import { createQueryCache, createRequestWorkPool, QueryCacheBusyError } from "./boundedCache";
import { SERVICE_BUSY_MESSAGE } from "../shared/const";

const busy = () => new TRPCError({ code: "SERVICE_UNAVAILABLE", message: SERVICE_BUSY_MESSAGE });
export function createDisplayQueryCache(options: { concurrency?: number; maxQueued?: number; queueTimeoutMs?: number; maxEntries?: number; maxBytes?: number; now?: () => number } = {}) {
  const pool = createRequestWorkPool({ concurrency: Math.max(1, options.concurrency ?? 8), maxQueued: Math.max(0, options.maxQueued ?? 64), queueTimeoutMs: options.queueTimeoutMs ?? 1500 });
  const cache = createQueryCache({ maxEntries: options.maxEntries ?? 2000, maxBytes: options.maxBytes ?? 24 * 1024 * 1024, sizeOf: (v) => Buffer.byteLength(superjson.stringify(v)), now: options.now });
  const makeKey = (u: { id: number; role: string }, section: string, input: unknown) => `${u.role}:${u.id}:${section}:${JSON.stringify(input)}`;
  const get = <T>(u: { id: number; role: string }, section: string, input: unknown, load: () => Promise<T>, timing = { ttlMs: 2000, staleMs: 8000 }): Promise<T> => {
    const key = makeKey(u, section, input);
    return key.length > 16384 ? pool.run(load) : cache.get(key, timing, () => pool.run(load)).catch((err) => { if (err instanceof QueryCacheBusyError) throw busy(); throw err; });
  };
  const invalidate = (u?: { id: number; role: string }, section?: string | readonly string[]) => {
    const sections = section === undefined ? null : (Array.isArray(section) ? section : [section]);
    const match = (k: string) => !sections || (() => { const a = k.indexOf(":"), b = a >= 0 ? k.indexOf(":", a + 1) : -1, c = b >= 0 ? k.indexOf(":", b + 1) : -1, ks = b >= 0 && c > b ? k.slice(b + 1, c) : ""; return sections.some((s) => ks === s || ks.startsWith(`${s}.`)); })();
    if (!u || u.role === "admin") cache.clear(sections ? match : undefined);
    else cache.clear((k) => match(k) && (k.startsWith(`${u.role}:${u.id}:`) || k.startsWith("admin:") || k.startsWith("metrics:")));
  };
  return {
    get, getFastSync: <T>(u: { id: number; role: string }, s: string, i: unknown) => cache.getSync<T>(makeKey(u, s, i)),
    getFastSerialized: (u: { id: number; role: string }, s: string, i: unknown) => cache.getSerialized(makeKey(u, s, i)),
    metrics: <T>(section: string, ids: number[] | undefined, load: () => Promise<T>) => get({ id: 0, role: "metrics" }, section, ids ? [...new Set(ids)].sort((a, b) => a - b) : "all", load),
    invalidate, clearQueue: pool.clear, close: pool.close, run: pool.run, stats: () => ({ entries: cache.size(), bytes: cache.bytes(), ...pool.stats() }),
  };
}
export const displayQueries = createDisplayQueryCache();
