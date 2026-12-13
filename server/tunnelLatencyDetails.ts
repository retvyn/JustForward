import { exitGroupUsesMultipleExits } from "../shared/exitStrategy";
import { hostTrafficExcluded } from "../shared/hostTrafficPolicy";
import { isTunnelRelayFailover, tunnelRelayCandidates } from "../shared/tunnelRelay";

export type TunnelLinkLatencyItem = {
  entryHostId: number;
  entryHostName: string;
  exitHostId: number;
  exitHostName: string;
  isPrimaryExit: boolean;
  disabledByTraffic: boolean;
  entryTrafficExcluded: boolean;
  exitTrafficExcluded: boolean;
  latencyMs: number | null;
  isTimeout: boolean;
  pending: boolean;
  recordedAt: Date | string | null;
};

type TunnelLatencySeriesSample = { seriesKey?: string | null; latencyMs?: number | null; isTimeout?: boolean; recordedAt?: unknown };
const posInt = (v: unknown) => { const n = Number(v); return Number.isInteger(n) && n > 0 ? n : 0; };
const uniqueIds = (vals: unknown[]) => Array.from(new Set(vals.map(posInt).filter((v) => v > 0)));
const normPathKey = (v: unknown) => { const k = String(v || "").trim().toLowerCase(); return k === "primary" || /^(?:exit|relay)-\d+$/.test(k) ? k : null; };
const pathRank = (k: string) => { if (k === "primary") return 0; const m = k.match(/^(relay|exit)-(\d+)$/); return m ? (m[1] === "relay" ? 100_000 : 200_000) + Number(m[2] || 0) : Number.MAX_SAFE_INTEGER; };

export function buildTunnelLinkLatencies(input: {
  tunnel: any;
  entryHosts: any[];
  exitHosts: any[];
  latestLatencySeries?: TunnelLatencySeriesSample[];
  lastTestMessage?: string | null;
  latestLatencyMs?: number | null;
  latestLatencyIsTimeout?: boolean;
  latestLatencyAt?: Date | string | null;
}): TunnelLinkLatencyItem[] {
  const entries = (input.entryHosts || []).filter((h) => posInt(h?.id) > 0);
  const exits = (input.exitHosts || []).filter((h) => posInt(h?.id) > 0);
  if (!entries.length || !exits.length) return [];

  const seriesByKey = new Map<string, TunnelLatencySeriesSample>();
  for (const s of input.latestLatencySeries || []) {
    const k = String(s?.seriesKey || "").trim().toLowerCase();
    if (!k) continue;
    const prev = seriesByKey.get(k);
    if (!prev || timestampMs(s?.recordedAt) >= timestampMs(prev?.recordedAt)) seriesByKey.set(k, s);
  }

  let parsedMsg: any = null;
  const rawMsg = typeof input.lastTestMessage === "string" ? input.lastTestMessage.trim() : "";
  if (rawMsg.startsWith("{")) {
    try { const p = JSON.parse(rawMsg); if (p && typeof p === "object") parsedMsg = p; } catch {}
  }
  const msgStatus = String(input.tunnel?.lastTestStatus || "").trim().toLowerCase();
  const msgPending = msgStatus === "pending" || msgStatus === "running";
  const msgAt = timestampMs(parsedMsg?.generatedAt) || timestampMs(input.tunnel?.lastTestAt);
  const msgDetailsByEdge = new Map<string, any>();
  if (Array.isArray(parsedMsg?.details)) {
    for (const d of parsedMsg.details) {
      const f = posInt(d?.fromHostId), t = posInt(d?.toHostId);
      if (f > 0 && t > 0) msgDetailsByEdge.set(`${f}:${t}`, d);
    }
  }

  const primaryExitId = posInt(input.tunnel?.exitHostId) || posInt(exits[0]?.id);
  const tunnelUpdatedAt = timestampMs(input.tunnel?.updatedAt);
  const singleEntry = entries.length === 1, singleExit = exits.length === 1;
  const out: TunnelLinkLatencyItem[] = [];

  for (const entry of entries) {
    const eId = posInt(entry.id), eName = String(entry.name || `主机 #${eId}`);
    const entryTrafficExcluded = hostTrafficExcluded(entry);
    for (let xIdx = 0; xIdx < exits.length; xIdx++) {
      const exit = exits[xIdx], xId = posInt(exit.id), xName = String(exit.name || `主机 #${xId}`);
      const isPrimaryExit = xId === primaryExitId;
      const exitTrafficExcluded = hostTrafficExcluded(exit);
      const disabledByTraffic = entryTrafficExcluded || exitTrafficExcluded;

      type Cand = { latencyMs: number | null; isTimeout: boolean; pending: boolean; recordedAt: Date | string | null; at: number; canonical: boolean };
      const cands: Cand[] = [];
      const pushSeries = (key: string, canonical: boolean) => {
        const s = seriesByKey.get(key);
        if (!s) return;
        const at = timestampMs(s.recordedAt);
        // Positional legacy keys (primary / exit-N) can become stale across primary/backup swaps.
        if (!canonical && tunnelUpdatedAt > 0 && at > 0 && at + 1_000 < tunnelUpdatedAt) return;
        const lat = !s.isTimeout && typeof s.latencyMs === "number" && Number.isFinite(s.latencyMs) && s.latencyMs > 0 ? Number(s.latencyMs) : null;
        cands.push({ latencyMs: lat, isTimeout: !!s.isTimeout || lat === null, pending: false, recordedAt: (s.recordedAt as any) ?? null, at, canonical });
      };

      pushSeries(`hop-${eId}-${xId}`, true);
      if (isPrimaryExit) pushSeries(`entry-${eId}-primary`, false);
      else pushSeries(`entry-${eId}-exit-${xIdx + 1}`, false);
      if (singleExit) pushSeries(`entry-${eId}`, false);
      if (singleEntry) {
        if (isPrimaryExit) pushSeries("primary", false);
        else pushSeries(`exit-${xIdx + 1}`, false);
      }

      const md = msgDetailsByEdge.get(`${eId}:${xId}`);
      if (md) {
        const isPending = md.pending === true && msgPending;
        if (isPending) {
          cands.push({ latencyMs: null, isTimeout: false, pending: true, recordedAt: input.tunnel?.lastTestAt ?? null, at: msgAt, canonical: true });
        } else if (md.pending !== true) {
          const lat = md.success && typeof md.latencyMs === "number" && Number.isFinite(md.latencyMs) && md.latencyMs > 0 ? Number(md.latencyMs) : null;
          cands.push({ latencyMs: lat, isTimeout: !md.success || lat === null, pending: false, recordedAt: parsedMsg?.generatedAt ?? input.tunnel?.lastTestAt ?? null, at: msgAt, canonical: true });
        }
      }

      if (!cands.length && singleEntry && singleExit && (input.latestLatencyMs != null || input.latestLatencyIsTimeout)) {
        const lat = !input.latestLatencyIsTimeout && typeof input.latestLatencyMs === "number" && Number.isFinite(input.latestLatencyMs) && input.latestLatencyMs > 0 ? Number(input.latestLatencyMs) : null;
        cands.push({ latencyMs: lat, isTimeout: !!input.latestLatencyIsTimeout || lat === null, pending: false, recordedAt: input.latestLatencyAt ?? null, at: timestampMs(input.latestLatencyAt), canonical: false });
      }

      cands.sort((a, b) => (b.at - a.at) || (Number(b.canonical) - Number(a.canonical)));
      const best = cands[0];
      out.push({
        entryHostId: eId, entryHostName: eName, exitHostId: xId, exitHostName: xName,
        isPrimaryExit, disabledByTraffic, entryTrafficExcluded, exitTrafficExcluded,
        latencyMs: best ? best.latencyMs : null,
        isTimeout: best ? best.isTimeout : false,
        pending: best ? best.pending : false,
        recordedAt: best ? best.recordedAt : null,
      });
    }
  }
  return out;
}

export function timestampMs(v: unknown) {
  if (v instanceof Date) return v.getTime();
  if (typeof v === "number" && Number.isFinite(v)) return v > 0 && v < 1e12 ? v * 1000 : v;
  const p = Date.parse(String(v || "")); return Number.isFinite(p) ? p : 0;
}
export function selectTunnelLatencyDetailPathKey(latest: TunnelLatencySeriesSample | null | undefined, series: TunnelLatencySeriesSample[]) {
  const explicit = normPathKey(latest?.seriesKey); if (explicit) return explicit;
  const latestAt = timestampMs(latest?.recordedAt); if (latestAt <= 0) return "default";
  const latestTimeout = !!latest?.isTimeout, latestLat = typeof latest?.latencyMs === "number" && latest.latencyMs > 0 ? Number(latest.latencyMs) : null;
  const cands = (series || []).flatMap((s) => {
    const key = normPathKey(s?.seriesKey), at = timestampMs(s?.recordedAt);
    if (!key || at <= 0 || Math.abs(at - latestAt) > 1_000) return [];
    const st = !!s?.isTimeout, sl = typeof s?.latencyMs === "number" && s.latencyMs > 0 ? Number(s.latencyMs) : null;
    return st !== latestTimeout || (!latestTimeout && sl !== latestLat) ? [] : [{ key, rank: pathRank(key) }];
  }).sort((a, b) => a.rank - b.rank || a.key.localeCompare(b.key));
  return cands[0]?.key || "default";
}
export function structuredTunnelMessageMatchesLatency(generatedAt: unknown, latencyRecordedAt: unknown, maxSkewMs = 30_000) {
  const refAt = timestampMs(latencyRecordedAt); if (refAt <= 0) return true;
  const msgAt = timestampMs(generatedAt); return msgAt > 0 && Math.abs(msgAt - refAt) <= Math.max(1_000, maxSkewMs);
}
export const tunnelLatencySampleIsAfterBaseline = (sample: any, baselineId: unknown) => { const sid = posInt(sample?.id), base = posInt(baselineId); return sid > 0 && (base <= 0 || sid > base); };
export function tunnelDetailHostEdges(details: any[]) {
  const edges: Array<[number, number]> = [];
  for (const d of details || []) {
    const f = posInt(d?.fromHostId), t = posInt(d?.toHostId); if (f > 0 && t > 0) { edges.push([f, t]); continue; }
    for (const label of [d?.hopLabel, d?.routeLabel].map((v) => String(v || "")).filter(Boolean)) {
      const m = label.match(/(\d+)\s*->\s*(\d+)/), mf = posInt(m?.[1]), mt = posInt(m?.[2]);
      if (mf > 0 && mt > 0) { edges.push([mf, mt]); break; }
    }
  }
  return edges;
}
export const tunnelLatencyProbeSourceHostIds = (entryHostIds: number[], hops: any[]) =>
  uniqueIds([...(entryHostIds || []), ...(Array.isArray(hops) && hops.length >= 3 ? hops.slice(1, -1).map((h) => h?.hostId) : [])]);
export function tunnelDetailsMatchTopology(input: { tunnel: any; hops: any[]; exitNodes?: any[]; entryHostIds?: number[]; details: any[] }) {
  const { tunnel } = input, details = tunnelDetailHostEdges(input.details); if (!details.length) return false;
  const hops = Array.isArray(input.hops) ? input.hops : [], hopIds = hops.length >= 2 ? uniqueIds(hops.map((h) => h?.hostId)) : uniqueIds([tunnel?.entryHostId, tunnel?.exitHostId]);
  if (hopIds.length < 2) return false;
  const entryIds = uniqueIds([tunnel?.entryHostId, hopIds[0], ...(input.entryHostIds || [])]); if (!entryIds.length) return false;
  const edgeSet = new Set(details.map(([f, t]) => `${f}->${t}`));
  if (isTunnelRelayFailover(tunnel, hops)) {
    const relays = uniqueIds(tunnelRelayCandidates(hops).map((h: any) => h?.hostId)), exitId = posInt(hops[hops.length - 1]?.hostId);
    if (relays.length < 2 || exitId <= 0) return false;
    const allowed = new Set<string>();
    for (const rid of relays) { for (const eid of entryIds) allowed.add(`${eid}->${rid}`); allowed.add(`${rid}->${exitId}`); }
    if (!details.every(([f, t]) => allowed.has(`${f}->${t}`))) return false;
    const used = relays.filter((rid) => edgeSet.has(`${rid}->${exitId}`) || entryIds.some((eid) => edgeSet.has(`${eid}->${rid}`)));
    return used.length > 0 && used.every((rid) => edgeSet.has(`${rid}->${exitId}`) && entryIds.some((eid) => edgeSet.has(`${eid}->${rid}`)));
  }
  const allowed = new Set<string>(), required = new Set<string>();
  for (const eid of entryIds) { const e = `${eid}->${hopIds[1]}`; allowed.add(e); required.add(e); }
  for (let i = 1; i < hopIds.length - 1; i += 1) { const e = `${hopIds[i]}->${hopIds[i + 1]}`; allowed.add(e); required.add(e); }
  if (tunnel?.loadBalanceEnabled && exitGroupUsesMultipleExits(tunnel?.loadBalanceStrategy) && hopIds.length === 2) {
    for (const eid of entryIds) for (const xid of uniqueIds((input.exitNodes || []).filter((n) => n?.isEnabled !== false && posInt(n?.listenPort) > 0).map((n) => n?.hostId))) allowed.add(`${eid}->${xid}`);
  }
  return details.every(([f, t]) => allowed.has(`${f}->${t}`)) && Array.from(required).every((e) => edgeSet.has(e));
}
