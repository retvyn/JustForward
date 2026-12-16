import { TRPCError } from "@trpc/server";
import { SERVICE_BUSY_MESSAGE } from "../shared/databaseHealth";

// Bounds waiting work as well as active work. Never time out a running SQL
// operation: its slot must stay occupied until the driver really finishes.
export function createRequestWorkPool({ concurrency, maxQueued, queueTimeoutMs }: {
  concurrency: number; maxQueued: number; queueTimeoutMs: number;
}) {
  const maxActive = Number.isFinite(concurrency) && concurrency >= 1 ? Math.floor(concurrency) : 1;
  const maxQueue = Number.isFinite(maxQueued) && maxQueued >= 0 ? Math.floor(maxQueued) : 0;
  const timeoutMs = Number.isFinite(queueTimeoutMs) && queueTimeoutMs > 0 ? Math.min(2_147_483_647, Math.floor(queueTimeoutMs)) : 1;
  let active = 0, closed = false;
  const queue = new Set<{ start: () => void; cancel: () => void }>();
  const drainResolvers = new Set<() => void>();
  const busy = () => new TRPCError({ code: "SERVICE_UNAVAILABLE", message: SERVICE_BUSY_MESSAGE });
  const notifyDrained = () => {
    if (active > 0) return;
    for (const r of drainResolvers) r();
    drainResolvers.clear();
  };
  function clear() {
    for (const waiter of Array.from(queue)) {
      queue.delete(waiter);
      waiter.cancel();
    }
  }
  function close(): Promise<void> {
    closed = true;
    clear();
    if (active === 0) return Promise.resolve();
    return new Promise<void>((resolve) => { drainResolvers.add(resolve); });
  }
  async function run<T>(load: () => Promise<T>): Promise<T> {
    if (closed) throw busy();
    if (active >= maxActive) {
      if (queue.size >= maxQueue) throw busy();
      await new Promise<void>((resolve, reject) => {
        let settled = false;
        const finish = (ok: boolean) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (ok) { active++; resolve(); } else reject(busy());
        };
        const waiter = { start: () => finish(true), cancel: () => finish(false) };
        const timer = setTimeout(() => { queue.delete(waiter); finish(false); }, timeoutMs);
        timer.unref?.();
        queue.add(waiter);
      });
    } else active++;
    try { return await load(); }
    finally {
      active = Math.max(0, active - 1);
      if (closed) {
        clear();
        notifyDrained();
      } else {
        const waiter = queue.values().next().value;
        if (waiter) { queue.delete(waiter); waiter.start(); }
        else notifyDrained();
      }
    }
  }
  return { run, clear, close, stats: () => ({ active, queued: queue.size, closed }) };
}
