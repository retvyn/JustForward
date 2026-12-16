import { isReverseTunnel } from "../shared/tunnelDirection";
import { tunnelProbeTopologyKey } from "./probeTopology";
import { setBoundedMapValue } from "./boundedCache";
import { registerDatabaseCloseHook } from "./dbRuntime";

const observations = new Map<number, { topologyKey: string; everConnected: boolean; connected: boolean; at: number }>();
const MAX_AGE_MS = 150_000, MAX_OBSERVATIONS = 10_000;
registerDatabaseCloseHook(() => { observations.clear(); });

export const reverseTunnelProbeKey = (tunnel: any) => `reverse:${tunnelProbeTopologyKey(tunnel)}`;
export const clearReverseTunnelConnection = (tunnelId: number) => { observations.delete(tunnelId); };

export function observeReverseTunnelConnection(tunnel: any, connected: boolean, now = Date.now()) {
  const tunnelId = Number(tunnel.id), topologyKey = tunnelProbeTopologyKey(tunnel), prev = observations.get(tunnelId);
  setBoundedMapValue(observations, tunnelId, { topologyKey, everConnected: connected || (prev?.topologyKey === topologyKey && prev.everConnected), connected, at: now }, MAX_OBSERVATIONS);
}

export function getReverseTunnelConnectionStatus(tunnel: any, now = Date.now()) {
  if (!isReverseTunnel(tunnel) || !tunnel.isEnabled) return null;
  const obs = observations.get(Number(tunnel.id));
  if (!obs?.everConnected || obs.topologyKey !== tunnelProbeTopologyKey(tunnel)) return "waiting";
  return obs.connected && now - obs.at <= MAX_AGE_MS ? "connected" : "reconnecting";
}
