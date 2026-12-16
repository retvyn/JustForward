import type { QueryClient, QueryKey } from "@tanstack/react-query";
import superjson from "superjson";

const PREFIX = "justforward.dashboard.v1:", MAX_AGE = 24 * 60 * 60_000, MAX_BYTES = 200_000;
const paths = new Set(["dashboard.stats", "dashboard.trafficTotals", "dashboard.trafficSeries", "dashboard.trafficBreakdown"]);
type Entry = { key: QueryKey; data: unknown; at: number };
type Snapshot = { version: 1; scope: string; entries: Entry[] };

export const queryPath = (key: QueryKey) => (Array.isArray(key[0]) ? key[0].join(".") : "");
export function dashboardCacheScope(panel: string, user: { id: number; username?: string | null; createdAt?: unknown; role?: string } | null | undefined) {
  return !user || !Number.isSafeInteger(user.id) || user.id <= 0 ? "" : JSON.stringify([panel.replace(/\/+$/, ""), user.id, user.username, user.createdAt, user.role]);
}
const storage = () => { try { return globalThis.localStorage; } catch { return undefined; } };
function eligible(key: QueryKey) {
  const path = queryPath(key), opts = key[1] as { type?: string; input?: unknown } | undefined;
  if (!paths.has(path) || opts?.type !== "query") return false;
  if (path === "dashboard.stats" || path === "dashboard.trafficTotals") return opts.input === undefined;
  const input = opts.input as Record<string, unknown> | undefined;
  return !!input && input.hours === 24 && Object.keys(input).length === 2 && (path === "dashboard.trafficSeries" ? input.bucketMinutes === 60 : input.limit === 30);
}
function validPresentation(key: QueryKey, data: unknown): boolean {
  const rec = (v: unknown): v is Record<string, any> => !!v && typeof v === "object" && !Array.isArray(v);
  const num = (v: unknown) => v === undefined || ((typeof v === "number" || typeof v === "string") && Number.isFinite(Number(v)));
  switch (queryPath(key)) {
    case "dashboard.stats": return rec(data) && ["totalRules", "activeRules", "totalHosts", "onlineHosts"].every((f) => num(data[f]));
    case "dashboard.trafficTotals": return rec(data) && ["totalTrafficIn", "totalTrafficOut"].every((f) => num(data[f]));
    case "dashboard.trafficSeries": return Array.isArray(data) && data.length <= 200 && data.every((p) => rec(p) && (typeof p.bucket === "string" || p.bucket instanceof Date) && num(p.bytesIn) && num(p.bytesOut));
    case "dashboard.trafficBreakdown": return rec(data) && ["tunnelRules", "portRules", "forwardGroupRules"].every((f) => data[f] === undefined || (Array.isArray(data[f]) && data[f].length <= 100 && data[f].every((r: unknown) => rec(r) && (r.name == null || typeof r.name === "string") && num(r.id) && num(r.totalBytes))));
    default: return false;
  }
}

export function readDashboardSnapshot(scope: string, now = Date.now()): Entry[] {
  if (!scope) return [];
  try {
    const raw = storage()?.getItem(PREFIX + scope);
    if (!raw || raw.length > MAX_BYTES) return [];
    const snap = superjson.parse<Snapshot>(raw);
    if (snap.version !== 1 || snap.scope !== scope || !Array.isArray(snap.entries) || snap.entries.length > 4) return [];
    return snap.entries.filter((e) => Array.isArray(e.key) && eligible(e.key) && validPresentation(e.key, e.data) && Number.isFinite(e.at) && e.at <= now && now - e.at < MAX_AGE);
  } catch { return []; }
}

export function installDashboardCache(client: QueryClient, panel: () => string) {
  let scope = "", timer: ReturnType<typeof setTimeout> | undefined, restoring = false, disposed = false;
  const clear = () => {
    if (timer !== undefined) { clearTimeout(timer); timer = undefined; }
    scope = "";
    try { const st = storage(); if (!st) return; for (let i = st.length - 1; i >= 0; i--) { const k = st.key(i); if (k?.startsWith(PREFIX) || k?.startsWith("justforward.stat.")) st.removeItem(k); } } catch {}
  };
  const unsubscribe = client.getQueryCache().subscribe((ev) => {
    if (disposed || ev.type !== "updated" || ev.action.type !== "success") return;
    if (queryPath(ev.query.queryKey) === "auth.me") {
      if (ev.action.manual) return;
      const next = dashboardCacheScope(panel(), ev.query.state.data as Parameters<typeof dashboardCacheScope>[1]);
      if (next && next === scope) return;
      if (scope || !next) { clear(); for (const q of client.getQueryCache().getAll()) if (paths.has(queryPath(q.queryKey))) client.removeQueries({ queryKey: q.queryKey, exact: true }); }
      scope = next; restoring = true;
      for (const e of readDashboardSnapshot(scope)) {
        if ((client.getQueryState(e.key)?.dataUpdatedAt ?? 0) >= e.at) continue;
        client.setQueryData(e.key, e.data, { updatedAt: e.at });
        client.getQueryCache().find({ queryKey: e.key, exact: true })?.invalidate();
      }
      restoring = false; return;
    }
    if (!scope || restoring || !eligible(ev.query.queryKey) || ev.action.manual) return;
    if (timer !== undefined) clearTimeout(timer);
    timer = setTimeout(() => {
      timer = undefined;
      if (disposed || !scope) return;
      try {
        const entries = client.getQueryCache().getAll().filter((q) => eligible(q.queryKey) && q.state.data !== undefined).map((q) => ({ key: q.queryKey, data: q.state.data, at: q.state.dataUpdatedAt }));
        const raw = superjson.stringify({ version: 1, scope, entries });
        if (raw.length <= MAX_BYTES) storage()?.setItem(PREFIX + scope, raw);
      } catch {}
    }, 250);
  });
  return { clear, dispose() { disposed = true; if (timer !== undefined) { clearTimeout(timer); timer = undefined; } unsubscribe(); } };
}
