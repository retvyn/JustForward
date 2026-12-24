export const FORWARD_TYPES = ["iptables", "nftables", "realm", "socat", "gost", "justforward"] as const;
export type ForwardType = (typeof FORWARD_TYPES)[number];
export type ForwardRuleProtocol = "tcp" | "udp" | "both";
export const JUSTFORWARD_TCP_MODES = ["sockmap", "tc_l4"] as const;
export type JustForwardTcpMode = (typeof JUSTFORWARD_TCP_MODES)[number];

export const FORWARD_TYPE_LABELS: Record<ForwardType, string> = {
  iptables: "iptables", nftables: "nftables", realm: "realm", socat: "socat", gost: "gost", justforward: "JustForward",
};
export const JUSTFORWARD_TCP_MODE_LABELS: Record<JustForwardTcpMode, string> = {
  sockmap: "智能分段", tc_l4: "L4 直通",
};
export function normalizeJustForwardTcpMode(mode: unknown, fallback: JustForwardTcpMode = "sockmap"): JustForwardTcpMode {
  const raw = String(mode ?? "").trim().toLowerCase();
  return raw === "tc_l4" ? "tc_l4" : raw === "sockmap" ? "sockmap" : fallback;
}
export const FORWARD_RULE_PROTOCOL_LABELS: Record<ForwardRuleProtocol, string> = {
  tcp: "TCP", udp: "UDP", both: "TCP + UDP",
};

export function normalizeForwardRuleProtocol(protocol: unknown, fallback: ForwardRuleProtocol = "tcp"): ForwardRuleProtocol {
  const raw = String(protocol ?? "").trim().toLowerCase();
  if (!raw) return fallback;
  if (raw === "tcp" || raw === "udp" || raw === "both") return raw;
  const compact = raw.replace(/[\s_+\/-]+/g, "");
  return compact === "tcpudp" || compact === "udptcp" || compact === "tcpandudp" || compact === "udpandtcp" ? "both" : fallback;
}

export function forwardRuleProtocols(protocol: unknown, fallback: ForwardRuleProtocol = "tcp"): Array<"tcp" | "udp"> {
  const n = normalizeForwardRuleProtocol(protocol, fallback);
  return n === "udp" ? ["udp"] : n === "both" ? ["tcp", "udp"] : ["tcp"];
}
export const isForwardRuleProtocolTcpEnabled = (protocol: unknown, fallback: ForwardRuleProtocol = "tcp") =>
  normalizeForwardRuleProtocol(protocol, fallback) !== "udp";
export const isForwardRuleProtocolUdpEnabled = (protocol: unknown, fallback: ForwardRuleProtocol = "tcp") =>
  normalizeForwardRuleProtocol(protocol, fallback) !== "tcp";
export const formatForwardRuleProtocol = (protocol: string | null | undefined) =>
  protocol == null || String(protocol).trim() === "" ? "-" : FORWARD_RULE_PROTOCOL_LABELS[normalizeForwardRuleProtocol(protocol)];

export const TUNNEL_ENGINES = ["gost", "realm", "justforward"] as const;
export type TunnelEngine = (typeof TUNNEL_ENGINES)[number];
export const GOST_TUNNEL_PROTOCOLS = ["tls", "wss", "tcp", "mtls", "mwss", "mtcp"] as const;
export type GostTunnelProtocol = (typeof GOST_TUNNEL_PROTOCOLS)[number];
export const REALM_TUNNEL_PROTOCOLS = ["realm_tls", "realm_wss", "realm_ws", "realm_tcp"] as const;
export type RealmTunnelProtocol = (typeof REALM_TUNNEL_PROTOCOLS)[number];
export const JUSTFORWARD_TUNNEL_PROTOCOLS = ["jf_tc_l4"] as const;
export type JustForwardTunnelProtocol = (typeof JUSTFORWARD_TUNNEL_PROTOCOLS)[number];
export const TUNNEL_PROTOCOLS = [...GOST_TUNNEL_PROTOCOLS, ...REALM_TUNNEL_PROTOCOLS, ...JUSTFORWARD_TUNNEL_PROTOCOLS] as const;
export type TunnelProtocol = (typeof TUNNEL_PROTOCOLS)[number];

export const isRealmTunnelProtocol = (mode: unknown): mode is RealmTunnelProtocol =>
  (REALM_TUNNEL_PROTOCOLS as readonly string[]).includes(String(mode ?? "").trim().toLowerCase());
export const isJustForwardTunnelProtocol = (mode: unknown): mode is JustForwardTunnelProtocol => {
  const raw = String(mode ?? "").trim().toLowerCase();
  return raw === "jf_tc_l4" || raw === "jf_sockmap";
};
export const justForwardTunnelTcpMode = (mode: unknown): JustForwardTcpMode =>
  String(mode ?? "").trim().toLowerCase() === "jf_sockmap" ? "sockmap" : "tc_l4";
export const getTunnelEngineByMode = (mode: unknown): TunnelEngine =>
  isRealmTunnelProtocol(mode) ? "realm" : isJustForwardTunnelProtocol(mode) ? "justforward" : "gost";
export const TUNNEL_ENGINE_LABELS: Record<TunnelEngine, string> = {
  gost: "GOST", realm: "Realm", justforward: "JustForward",
};

export const FORWARD_PROTOCOLS = Array.from(new Set([...FORWARD_TYPES, ...TUNNEL_PROTOCOLS])) as Array<ForwardType | TunnelProtocol>;
export type ForwardProtocolKey = ForwardType | TunnelProtocol;
export type ForwardProtocolSettings = Record<ForwardProtocolKey, boolean>;

export const FORWARD_PROTOCOL_LABELS: Record<ForwardProtocolKey, string> = {
  iptables: "iptables", nftables: "nftables", realm: "realm", socat: "socat", gost: "gost", justforward: "JustForward",
  tls: "GOST · TLS", wss: "GOST · WSS", tcp: "GOST · TCP", mtls: "GOST · MTLS", mwss: "GOST · MWSS", mtcp: "GOST · MTCP",
  realm_tls: "Realm · TLS", realm_wss: "Realm · WSS", realm_ws: "Realm · WS", realm_tcp: "Realm · TCP",
  jf_tc_l4: "JustForward",
};
export const FORWARD_PROTOCOL_SHORT_LABELS: Record<TunnelProtocol, string> = {
  tls: "TLS", wss: "WSS", tcp: "TCP", mtls: "MTLS", mwss: "MWSS", mtcp: "MTCP",
  realm_tls: "TLS", realm_wss: "WSS", realm_ws: "WS", realm_tcp: "TCP",
  jf_tc_l4: "JustForward",
};
export const formatTunnelProtocolShort = (mode: unknown): string => {
  const raw = String(mode ?? "").trim().toLowerCase();
  if (raw === "jf_sockmap" || raw === "jf_tc_l4") return "JustForward";
  return FORWARD_PROTOCOL_SHORT_LABELS[raw as TunnelProtocol] || String(mode || "-").toUpperCase();
};

export const DEFAULT_FORWARD_PROTOCOL_SETTINGS = Object.fromEntries(FORWARD_PROTOCOLS.map((k) => [k, true])) as ForwardProtocolSettings;

export function normalizeForwardProtocolSettings(input?: Partial<Record<string, unknown>> | null): ForwardProtocolSettings {
  const out: ForwardProtocolSettings = { ...DEFAULT_FORWARD_PROTOCOL_SETTINGS };
  if (!input) return out;
  for (const key of FORWARD_PROTOCOLS) {
    const v = input[key];
    if (typeof v === "boolean") out[key] = v;
    else if (typeof v === "string") out[key] = v === "true";
  }
  return out;
}

export const isForwardProtocolEnabled = (settings: Partial<Record<string, unknown>> | null | undefined, key: ForwardProtocolKey) =>
  normalizeForwardProtocolSettings(settings)[key] !== false;
