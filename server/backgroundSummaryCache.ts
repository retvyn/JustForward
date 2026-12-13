import { performance } from "node:perf_hooks";
import { setImmediate as yieldToRequests } from "node:timers/promises";
import superjson from "superjson";
import { displayQueries } from "./displayQueryCache";

type Entry = { value?: unknown; load: () => Promise<unknown>; pending?: Promise<unknown>; updatedAt: number; lastReadAt: number; retryAt: number; bytes: number };

export function createBackgroundSummaryCache(options: {
  now?: () => number; refreshMs?: number; idleMs?: number; maxEntries?: number; maxBytes?: number;
  run?: <T>(load: () => Promise<T>) => Promise<T>; maxBackgroundPending?: number; slowRefreshMs?: number;
  onSlowRefresh?: (key: string, elapsedMs: number) => void;
} = {}) {
  const now = options.now ?? Date.now, refreshMs = options.refreshMs ?? 60_000, idleMs = options.idleMs ?? 15 * 60_000;
  const maxEntries = options.maxEntries ?? 5_000, maxBytes = options.maxBytes ?? 32 * 1024 * 1024;
  const maxBg = Math.max(1, Math.floor(options.maxBackgroundPending ?? 2)), slowMs = options.slowRefreshMs ?? 30_000;
  const entries = new Map<string, Entry>();
  const bgPending = new Map<string, { startedAt: number; reported: boolean }>();
  let completed = 0, failures = 0, bytes = 0, sweeping = false;

  const remove = (key: string) => { bytes -= entries.get(key)?.bytes ?? 0; entries.delete(key); };
  const trim = () => { for (const [k, e] of entries) { if (entries.size <= maxEntries && bytes <= maxBytes) break; if (!e.pending) remove(k); } };

  async function refresh(key: string, entry: Entry) {
    if (entry.pending) return entry.pending;
    const task = Promise.resolve().then(() => (options.run ? options.run(entry.load) : entry.load())).then((value) => {
      if (entries.get(key) === entry) {
        const size = Buffer.byteLength(superjson.stringify(value));
        if (size > maxBytes) { remove(key); return value; }
        bytes += size - entry.bytes;
        Object.assign(entry, { bytes: size, value, updatedAt: now(), retryAt: 0 });
        trim();
      }
      return value;
    }).catch((err) => {
      entry.retryAt = now() + 30_000;
      if (entry.value === undefined && entries.get(key) === entry) remove(key);
      throw err;
    }).finally(() => { if (entry.pending === task) entry.pending = undefined; });
    entry.pending = task;
    return task;
  }

  return {
    get<T>(key: string, load: () => Promise<T>): Promise<T> {
      let entry = entries.get(key);
      if (entry) {
        entry.lastReadAt = now(); entry.load = load;
        if (entry.value !== undefined) return Promise.resolve(entry.value as T);
        return refresh(key, entry) as Promise<T>;
      }
      entry = { load, updatedAt: 0, lastReadAt: now(), retryAt: 0, bytes: 0 };
      entries.set(key, entry); trim();
      return refresh(key, entry) as Promise<T>;
    },
    async refreshDue(budgetMs = 100) {
      if (sweeping) return { refreshed: 0, failed: 0 };
      sweeping = true;
      const started = performance.now(), budget = Math.max(1, Number.isFinite(budgetMs) ? budgetMs : 100);
      try {
        for (const [k, p] of bgPending) {
          const el = performance.now() - p.startedAt;
          if (!p.reported && el >= slowMs) { p.reported = true; options.onSlowRefresh?.(k, Math.round(el)); }
        }
        const due: Array<[string, Entry]> = [];
        for (const [k, e] of entries) {
          if (now() - e.lastReadAt > idleMs && !e.pending) { remove(k); continue; }
          if (!e.pending && now() - e.updatedAt >= refreshMs && now() >= e.retryAt) due.push([k, e]);
        }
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
      const refreshed = completed, failed = failures; completed = 0; failures = 0;
      return { refreshed, failed };
    },
    clear(userIds?: number[]) {
      if (!userIds) { entries.clear(); bytes = 0; return; }
      const ids = new Set(userIds.map(String));
      for (const k of entries.keys()) if (ids.has(k.split(":", 1)[0])) remove(k);
    },
    size: () => ({ entries: entries.size, bytes }),
  };
}

const slowWarn = (cache: string) => (key: string, elapsedMs: number) => {
  const [userId, section] = key.split(":");
  console.warn(`[DashboardSummary] slow refresh cache=${cache} user=${Number(userId) || 0} section=${section} elapsedMs=${elapsedMs}; previous summary retained, pending query is not duplicated`);
};
export const dashboardSummaries = createBackgroundSummaryCache({ run: displayQueries.run, onSlowRefresh: slowWarn("dashboard") });
export const operationsSummaries = createBackgroundSummaryCache({ maxEntries: 300, maxBytes: 8 * 1024 * 1024, maxBackgroundPending: 1, run: displayQueries.run, onSlowRefresh: slowWarn("operations") });
