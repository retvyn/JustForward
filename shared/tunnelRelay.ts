export const TUNNEL_RELAY_MODES = ["chain", "failover"] as const;
export type TunnelRelayMode = (typeof TUNNEL_RELAY_MODES)[number];
export const AGENT_JUSTFORWARD_RELAY_FAILOVER_VERSION = "0.0.0";

export const normalizeTunnelRelayMode = (value: unknown): TunnelRelayMode =>
  String(value || "").trim().toLowerCase() === "failover" ? "failover" : "chain";
export const tunnelRelayFailoverSupported = (mode: unknown) =>
  ["justforward", "tls", "wss", "tcp", "mtls", "mwss", "mtcp"].includes(String(mode || "").trim().toLowerCase());
export const tunnelRelayCandidates = <T>(hops: T[]) => (Array.isArray(hops) && hops.length >= 3 ? hops.slice(1, -1) : []);
export const isTunnelRelayFailover = (tunnel: any, hops: any[]) =>
  normalizeTunnelRelayMode(tunnel?.relayMode) === "failover" && tunnelRelayFailoverSupported(tunnel?.mode) && tunnelRelayCandidates(hops).length >= 2;
