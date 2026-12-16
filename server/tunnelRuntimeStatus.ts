import { setBoundedMapValue } from "./boundedCache";
import { registerDatabaseCloseHook } from "./dbRuntime";

const MAX_TUNNELS = 10_000, MAX_HOSTS_PER_TUNNEL = 512;
const tunnelRuntimeStatus = new Map<number, Map<number, boolean>>();
const tunnelRuntimeGeneration = new Map<number, number>();
registerDatabaseCloseHook(() => { tunnelRuntimeStatus.clear(); tunnelRuntimeGeneration.clear(); });
const normId = (v: unknown) => { const id = Number(v); return Number.isFinite(id) && id > 0 ? id : 0; };

export const getTunnelRuntimeCacheStats = () => ({ tunnels: tunnelRuntimeStatus.size, generations: tunnelRuntimeGeneration.size });

export function bumpTunnelRuntimeGeneration(tunnelId: number) {
  const tid = normId(tunnelId); if (!tid) return 0;
  const cur = tunnelRuntimeGeneration.get(tid) || 0, next = cur >= Number.MAX_SAFE_INTEGER ? 1 : cur + 1;
  setBoundedMapValue(tunnelRuntimeGeneration, tid, next, MAX_TUNNELS); return next;
}
export const getTunnelRuntimeGeneration = (tunnelId: number) => { const tid = normId(tunnelId); return tid ? tunnelRuntimeGeneration.get(tid) || 0 : 0; };

export function recordTunnelRuntimeHostStatus(tunnelId: number, hostId: number, running: boolean) {
  const tid = normId(tunnelId), hid = normId(hostId); if (!tid || !hid) return;
  const hosts = tunnelRuntimeStatus.get(tid) ?? new Map<number, boolean>();
  setBoundedMapValue(tunnelRuntimeStatus, tid, hosts, MAX_TUNNELS);
  setBoundedMapValue(hosts, hid, !!running, MAX_HOSTS_PER_TUNNEL);
}
export const isTunnelRuntimeHostReady = (tunnelId: number, hostId: number) => tunnelRuntimeStatus.get(Number(tunnelId))?.get(Number(hostId)) === true;
export const getTunnelRuntimeHostStatus = (tunnelId: number, hostId: number) => tunnelRuntimeStatus.get(Number(tunnelId))?.get(Number(hostId));

export type TunnelRuntimeTopology = { entryHostIds?: number[]; hopHostIds?: number[]; primaryExitHostId?: number; extraExitHostIds?: number[]; relayMode?: string; loadBalanceEnabled?: boolean; loadBalanceStrategy?: string };

export function getTunnelRuntimeTopologyStatus(tunnelId: number, topology: TunnelRuntimeTopology) {
  const unique = (vals: Array<number | undefined>) => Array.from(new Set(vals.map(Number).filter((id) => Number.isFinite(id) && id > 0)));
  const hops = unique(topology.hopHostIds || []), entry = unique(topology.entryHostIds?.length ? topology.entryHostIds : [hops[0]]);
  const useExtra = topology.loadBalanceEnabled === true && String(topology.loadBalanceStrategy || "").toLowerCase() !== "none";
  const exits = unique([Number(topology.primaryExitHostId || hops[hops.length - 1] || 0), ...(useExtra ? topology.extraExitHostIds || [] : [])]);
  const ready = (hid: number) => isTunnelRuntimeHostReady(tunnelId, hid), relays = hops.length >= 3 ? hops.slice(1, -1) : [];
  const entryReady = hops.length < 3 || entry.some(ready), exitReady = exits.some(ready);
  const relayReady = !relays.length || (String(topology.relayMode || "chain").toLowerCase() === "failover" ? relays.some(ready) : relays.every(ready));
  const observed = unique([...entry, ...relays, ...exits]);
  return { running: entryReady && relayReady && exitReady, readyCount: observed.filter(ready).length, hostCount: observed.length, missingHostIds: observed.filter((id) => !ready(id)) };
}

export function clearTunnelRuntimeStatusForHost(hostId: number) {
  const hid = normId(hostId); if (!hid) return [];
  const affected: number[] = [];
  for (const [tid, hosts] of tunnelRuntimeStatus) {
    if (hosts.delete(hid)) { affected.push(tid); bumpTunnelRuntimeGeneration(tid); }
    if (!hosts.size) tunnelRuntimeStatus.delete(tid);
  }
  return affected;
}

export function clearTunnelRuntimeStatus(tunnelId: number) {
  const tid = normId(tunnelId); if (!tid) return;
  tunnelRuntimeStatus.delete(tid); bumpTunnelRuntimeGeneration(tid);
}
