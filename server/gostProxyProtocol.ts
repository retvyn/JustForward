export type GostProxyProtocolMetadata = { proxyProtocol: "1" | "2" };
export type GostTunnelProxyProtocolPlan = { entryListener?: GostProxyProtocolMetadata; entryHandler?: GostProxyProtocolMetadata };
export type GostTunnelProxyProtocolOptions = { entryReceive: boolean; entrySend: boolean; exitReceive?: boolean; exitSend?: boolean; version: unknown };
export type EffectiveTunnelProxyProtocolOptions = { entryReceive: boolean; entrySend: boolean; version: 1 | 2 };
export type GuardAndBackendProxyProtocolPlan = { backendReceive: boolean; backendSend: boolean; guardReceive: boolean; guardSend: boolean; version: 1 | 2 };
export type ResolvedRuleProxyProtocolOptions = { proxyProtocolReceive: boolean; proxyProtocolSend: boolean; proxyProtocolExitReceive: boolean; proxyProtocolExitSend: boolean; proxyProtocolVersion: 1 | 2 };

const PROXY_PROTOCOL_TUNNEL_MODES = new Set(["justforward", "jf_tc_l4", "jf_sockmap", "tls", "wss", "tcp", "mtls", "mwss", "mtcp", "realm_tcp", "realm_tls", "realm_ws", "realm_wss"]);

export const isProxyProtocolTunnelMode = (mode: unknown): boolean => PROXY_PROTOCOL_TUNNEL_MODES.has(String(mode || "").trim().toLowerCase());

export function resolveRuleProxyProtocolOptions(rule: any, tunnel?: any | null): ResolvedRuleProxyProtocolOptions {
  const protocol = String(rule?.protocol || "").trim().toLowerCase();
  const enabled = (protocol === "tcp" || protocol === "both") && (!tunnel || isProxyProtocolTunnelMode(tunnel?.mode));
  const source = tunnel || rule || {};
  return {
    proxyProtocolReceive: enabled && !!source.proxyProtocolReceive,
    proxyProtocolSend: enabled && !!source.proxyProtocolSend,
    proxyProtocolExitReceive: false,
    proxyProtocolExitSend: false,
    proxyProtocolVersion: enabled && Number(source.proxyProtocolVersion) === 2 ? 2 : 1,
  };
}

export const gostProxyProtocolMetadata = (version: unknown): GostProxyProtocolMetadata => ({ proxyProtocol: Number(version) === 2 ? "2" : "1" });
export const effectiveTunnelProxyProtocolOptions = (options: GostTunnelProxyProtocolOptions): EffectiveTunnelProxyProtocolOptions => ({ entryReceive: options.entryReceive === true, entrySend: options.entrySend === true, version: Number(options.version) === 2 ? 2 : 1 });

export function gostTunnelProxyProtocolPlan(options: GostTunnelProxyProtocolOptions): GostTunnelProxyProtocolPlan {
  const eff = effectiveTunnelProxyProtocolOptions(options);
  return { entryListener: eff.entryReceive ? gostProxyProtocolMetadata(eff.version) : undefined, entryHandler: eff.entrySend ? gostProxyProtocolMetadata(eff.version) : undefined };
}

export function planGuardAndBackendProxyProtocol(input: { useGuard: boolean; hasLocalBackend: boolean; receive: boolean; send: boolean; version: unknown; preserveClientIp?: boolean }): GuardAndBackendProxyProtocolPlan {
  const version: 1 | 2 = Number(input.version) === 2 ? 2 : 1, receive = input.receive === true, send = input.send === true;
  if (!input.useGuard) return { backendReceive: receive, backendSend: send, guardReceive: false, guardSend: false, version };
  if (!input.hasLocalBackend) return { backendReceive: false, backendSend: false, guardReceive: receive, guardSend: send, version };
  const internalProxy = send || input.preserveClientIp === true;
  return { backendReceive: internalProxy, backendSend: send, guardReceive: receive, guardSend: internalProxy, version };
}
