import { performance } from "node:perf_hooks";
import { setImmediate as yieldToRequests } from "node:timers/promises";
import superjson from "superjson";
import { displayQueries } from "./displayQueryCache";

type Entry = { value?: unknown; load: () => Promise<unknown>; pending?: Promise<unknown>; updatedAt: number; lastReadAt: number; retryAt: number; bytes: number };
export function createBackgroundSummaryCache(options: { now?: () => number; refreshMs?: number; idleMs?: number; maxEntries?: number; maxBytes?: number; run?: <T>(load: () => Promise<T>) => Promise<T>; maxBackgroundPending?: number; slowRefreshMs?: number; onSlowRefresh?: (key: string, elapsedMs: number) => void } = {}) {
  const now = options.now ?? Date.now, refreshMs = options.refreshMs ?? 60_000, idleMs = options.idleMs ?? 15 * 60_000, maxEntries = options.maxEntries ?? 5_000, maxBytes = options.maxBytes ?? 32 * 1024 * 1024, maxBg = Math.max(1, Math.floor(options.maxBackgroundPending ?? 2)), slowMs = options.slowRefreshMs ?? 30_000, minWake = Math.min(1_000, Math.max(10, refreshMs)), RETRY_MS = 30_000;
  const entries = new Map<string, Entry>(), bgPending = new Map<string, { startedAt: number; reported: boolean }>(), listeners = new Set<() => void>();
  let completed = 0, failures = 0, bytes = 0, sweeping = false;
  const notify = () => { for (const fn of listeners) try { fn(); } catch {} }, remove = (k: string) => { bytes = Math.max(0, bytes - (entries.get(k)?.bytes ?? 0)); entries.delete(k); }, trim = () => { for (const [k, e] of entries) { if (entries.size <= maxEntries && bytes <= maxBytes) break; if (!e.pending) remove(k); } };
  async function refresh(key: string, entry: Entry) {
    if (entry.pending) return entry.pending;
    const task = Promise.resolve().then(() => (options.run ? options.run(entry.load) : entry.load())).then((value) => {
      if (entries.get(key) === entry) { const size = Buffer.byteLength(superjson.stringify(value)); if (size > maxBytes) { remove(key); return value; } bytes = Math.max(0, bytes - entry.bytes) + size; Object.assign(entry, { bytes: size, value, updatedAt: now(), retryAt: 0 }); trim(); }
      return value;
    }).catch((err) => { entry.retryAt = now() + RETRY_MS; if (entry.value === undefined && entries.get(key) === entry) remove(key); throw err; })
      .finally(() => { if (entry.pending === task) entry.pending = undefined; notify(); });
    return (entry.pending = task);
  }
  return {
    get<T>(key: string, load: () => Promise<T>): Promise<T> {
      let e = entries.get(key);
      if (e) { e.lastReadAt = now(); e.load = load; return e.value !== undefined ? Promise.resolve(e.value as T) : refresh(key, e) as Promise<T>; }
      e = { load, updatedAt: 0, lastReadAt: now(), retryAt: 0, bytes: 0 }; entries.set(key, e); trim(); notify(); return refresh(key, e) as Promise<T>;
    },
    async refreshDue(budgetMs = 100) {
      if (sweeping || (!entries.size && !bgPending.size && !completed && !failures)) return { refreshed: 0, failed: 0 };
      sweeping = true; const started = performance.now(), budget = Math.max(1, Number.isFinite(budgetMs) ? budgetMs : 100);
      try {
        for (const [k, p] of bgPending) { const el = performance.now() - p.startedAt; if (!p.reported && el >= slowMs) { p.reported = true; options.onSlowRefresh?.(k, Math.round(el)); } }
        const due: Array<[string, Entry]> = [], t = now();
        for (const [k, e] of entries) { if (t - e.lastReadAt > idleMs && !e.pending) { remove(k); continue; } if (!e.pending && (t - e.updatedAt >= refreshMs || t < e.updatedAt) && (t >= e.retryAt || e.retryAt - t > RETRY_MS)) due.push([k, e]); }
        due.sort((a, b) => a[1].updatedAt - b[1].updatedAt);
        for (const [k, e] of due) {
          if (bgPending.size >= maxBg || performance.now() - started >= budget) break;
          if (entries.get(k) !== e || e.pending || bgPending.has(k)) continue;
          bgPending.set(k, { startedAt: performance.now(), reported: false });
          const task = refresh(k, e).then(() => { completed++; }, () => { failures++; }).finally(() => { bgPending.delete(k); });
          let timer: ReturnType<typeof setTimeout> | undefined;
          try { await Promise.race([task, new Promise<void>((r) => { timer = setTimeout(r, Math.max(1, budget - (performance.now() - started))); timer.unref?.(); })]); } finally { clearTimeout(timer); }
          await yieldToRequests();
        }
      } finally { sweeping = false; }
      const refreshed = completed, failed = failures; completed = 0; failures = 0; return { refreshed, failed };
    },
    clear(userIds?: number[]) {
      if (!userIds) { entries.clear(); bytes = 0; completed = 0; failures = 0; notify(); return; }
      const ids = new Set(userIds.map(String)); let removed = false;
      for (const k of entries.keys()) if (ids.has(k.split(":", 1)[0])) { remove(k); removed = true; }
      if (removed) notify();
    },
    nextWakeDelayMs(): number | null {
      if (!entries.size && !bgPending.size && !completed && !failures) return null;
      if (bgPending.size > 0 || completed > 0 || failures > 0) return minWake;
      const t = now(); let earliest = Infinity;
      for (const e of entries.values()) {
        if (e.pending) { earliest = Math.min(earliest, refreshMs); continue; }
        const dueW = Math.max(e.updatedAt <= t ? Math.max(0, e.updatedAt + refreshMs - t) : 0, e.retryAt > t && e.retryAt - t <= RETRY_MS ? e.retryAt - t : 0);
        earliest = Math.min(earliest, dueW, e.lastReadAt <= t ? Math.max(0, e.lastReadAt + idleMs - t) : idleMs);
      }
      return Number.isFinite(earliest) ? Math.min(2_147_483_647, Math.max(minWake, Math.ceil(earliest))) : null;
    },
    onActivity: (l: () => void) => { listeners.add(l); return () => { listeners.delete(l); }; },
    size: () => ({ entries: entries.size, bytes }),
  };
}
const slowWarn = (cache: string) => (key: string, elapsedMs: number) => { const [uid, sec] = key.split(":"); console.warn(`[DashboardSummary] slow refresh cache=${cache} user=${Number(uid) || 0} section=${sec} elapsedMs=${elapsedMs}; previous summary retained, pending query is not duplicated`); };
export const dashboardSummaries = createBackgroundSummaryCache({ run: displayQueries.run, onSlowRefresh: slowWarn("dashboard") });
export const operationsSummaries = createBackgroundSummaryCache({ maxEntries: 300, maxBytes: 8 * 1024 * 1024, maxBackgroundPending: 1, run: displayQueries.run, onSlowRefresh: slowWarn("operations") });
