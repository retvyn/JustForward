import { setBoundedMapValue } from "./boundedCache";

type TunnelLatencyWaiter = (version: number) => void;
const MAX_VERSION_ENTRIES = 20_000, posInt = (v: unknown) => { const n = Number(v); return Number.isInteger(n) && n > 0 ? n : 0; };

export class TunnelLatencyRefreshSignals {
  private readonly versions = new Map<number, number>(); private readonly waiters = new Map<number, Set<TunnelLatencyWaiter>>();
  version(tidVal: unknown) { const id = posInt(tidVal); return id ? this.versions.get(id) || 0 : 0; }
  notify(tidVal: unknown) {
    const id = posInt(tidVal); if (!id) return 0;
    const v = (this.versions.get(id) || 0) + 1; setBoundedMapValue(this.versions, id, v, MAX_VERSION_ENTRIES);
    const pending = this.waiters.get(id); if (!pending) return v;
    this.waiters.delete(id); for (const r of pending) r(v); return v;
  }
  waitForChange(tidVal: unknown, afterVersion: number, waitMs: number) {
    const id = posInt(tidVal); if (!id) return Promise.resolve<number | null>(null);
    const cur = this.version(id); if (cur !== afterVersion) return Promise.resolve(cur);
    const ms = Math.max(0, Math.floor(Number(waitMs) || 0)); if (ms <= 0) return Promise.resolve<number | null>(null);
    return new Promise<number | null>((resolve) => {
      let settled = false, timer: ReturnType<typeof setTimeout> | undefined;
      const onChange: TunnelLatencyWaiter = (v) => complete(v);
      const complete = (v: number | null) => {
        if (settled) return; settled = true; if (timer) clearTimeout(timer);
        const p = this.waiters.get(id); p?.delete(onChange); if (p?.size === 0) this.waiters.delete(id);
        resolve(v);
      };
      const p = this.waiters.get(id) || new Set<TunnelLatencyWaiter>(); p.add(onChange); this.waiters.set(id, p);
      timer = setTimeout(() => complete(null), ms); timer.unref?.();
    });
  }
  pendingWaiterCount(tidVal: unknown) { return this.waiters.get(Number(tidVal))?.size || 0; }
}

export const tunnelLatencyRefreshSignals = new TunnelLatencyRefreshSignals();
export const notifyTunnelLatencyRefresh = (tunnelId: unknown) => { tunnelLatencyRefreshSignals.notify(tunnelId); };
const isNewLat = (row: any, baseId: number) => { const id = Number(row?.id || 0); return id > 0 && (baseId <= 0 || id > baseId); };

export async function waitForTunnelLatencyRefresh<T>(input: { tunnelId: number; baselineId: number; loadLatest: (tunnelId: number) => Promise<T>; waitMs?: number; crossProcessPollMs?: number; signals?: TunnelLatencyRefreshSignals }) {
  const waitMs = Math.max(0, Number(input.waitMs ?? 4500)), reqPoll = Number(input.crossProcessPollMs ?? 1000);
  const pollMs = Number.isFinite(reqPoll) ? Math.max(1, reqPoll) : 1000, deadline = Date.now() + waitMs, signals = input.signals || tunnelLatencyRefreshSignals;
  let observed = signals.version(input.tunnelId), latest = await input.loadLatest(input.tunnelId);
  if (isNewLat(latest, input.baselineId)) return latest;
  while (Date.now() < deadline) {
    const rem = deadline - Date.now(), dur = Math.min(pollMs, rem), next = await signals.waitForChange(input.tunnelId, observed, dur);
    if (next !== null) observed = next;
    latest = await input.loadLatest(input.tunnelId);
    if (isNewLat(latest, input.baselineId) || (next === null && dur >= rem)) return latest;
  }
  return latest;
}
