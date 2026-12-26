export const FORWARD_TYPES = ["iptables", "nftables", "realm", "socat", "gost", "justforward"] as const;
export type ForwardType = (typeof FORWARD_TYPES)[number];
export type ForwardRuleProtocol = "tcp" | "udp" | "both";
export const JUSTFORWARD_TCP_MODES = ["sockmap", "tc_l4"] as const;
export type JustForwardTcpMode = (typeof JUSTFORWARD_TCP_MODES)[number];
export type RuleTrafficMode = "outbound" | "both" | "max";

export const FORWARD_TYPE_LABELS: Record<ForwardType, string> = {
  iptables: "iptables", nftables: "nftables", realm: "realm", socat: "socat", gost: "gost", justforward: "JustForward",
};
const PROTOCOL_LABELS: Record<ForwardRuleProtocol, string> = { tcp: "TCP", udp: "UDP", both: "TCP + UDP" };

export const normalizeJustForwardTcpMode = (mode: unknown, fallback: JustForwardTcpMode = "sockmap"): JustForwardTcpMode => {
  const raw = String(mode ?? "").trim().toLowerCase();
  return raw === "tc_l4" ? "tc_l4" : raw === "sockmap" ? "sockmap" : fallback;
};
export function normalizeForwardRuleProtocol(protocol: unknown, fallback: ForwardRuleProtocol = "tcp"): ForwardRuleProtocol {
  const raw = String(protocol ?? "").trim().toLowerCase();
  if (!raw) return fallback;
  if (raw === "tcp" || raw === "udp" || raw === "both") return raw;
  const compact = raw.replace(/[\s_+\/-]+/g, "");
  return compact === "tcpudp" || compact === "udptcp" || compact === "tcpandudp" || compact === "udpandtcp" ? "both" : fallback;
}
export const forwardRuleProtocols = (protocol: unknown, fallback: ForwardRuleProtocol = "tcp"): Array<"tcp" | "udp"> => {
  const n = normalizeForwardRuleProtocol(protocol, fallback);
  return n === "udp" ? ["udp"] : n === "both" ? ["tcp", "udp"] : ["tcp"];
};
export const isForwardRuleProtocolTcpEnabled = (p: unknown, fb: ForwardRuleProtocol = "tcp") => normalizeForwardRuleProtocol(p, fb) !== "udp";
export const isForwardRuleProtocolUdpEnabled = (p: unknown, fb: ForwardRuleProtocol = "tcp") => normalizeForwardRuleProtocol(p, fb) !== "tcp";
export const formatForwardRuleProtocol = (protocol: string | null | undefined) =>
  protocol == null || String(protocol).trim() === "" ? "-" : PROTOCOL_LABELS[normalizeForwardRuleProtocol(protocol)];

export const TUNNEL_ENGINES = ["gost", "realm", "justforward"] as const;
export type TunnelEngine = (typeof TUNNEL_ENGINES)[number];
export const GOST_TUNNEL_PROTOCOLS = ["tls", "wss", "tcp", "mtls", "mwss", "mtcp"] as const;
export const REALM_TUNNEL_PROTOCOLS = ["realm_tls", "realm_wss", "realm_ws", "realm_tcp"] as const;
export type RealmTunnelProtocol = (typeof REALM_TUNNEL_PROTOCOLS)[number];
export const JUSTFORWARD_TUNNEL_PROTOCOLS = ["jf_tc_l4"] as const;
export const TUNNEL_PROTOCOLS = [...GOST_TUNNEL_PROTOCOLS, ...REALM_TUNNEL_PROTOCOLS, ...JUSTFORWARD_TUNNEL_PROTOCOLS] as const;
export type TunnelProtocol = (typeof TUNNEL_PROTOCOLS)[number];
export type ForwardProtocolKey = ForwardType | TunnelProtocol;
export type ForwardProtocolSettings = Record<ForwardProtocolKey, boolean>;
export const FORWARD_PROTOCOLS = Array.from(new Set([...FORWARD_TYPES, ...TUNNEL_PROTOCOLS])) as ForwardProtocolKey[];

export const isRealmTunnelProtocol = (mode: unknown): mode is RealmTunnelProtocol =>
  (REALM_TUNNEL_PROTOCOLS as readonly string[]).includes(String(mode ?? "").trim().toLowerCase());
export const isJustForwardTunnelProtocol = (mode: unknown): mode is (typeof JUSTFORWARD_TUNNEL_PROTOCOLS)[number] => {
  const raw = String(mode ?? "").trim().toLowerCase();
  return raw === "jf_tc_l4" || raw === "jf_sockmap";
};
export const justForwardTunnelTcpMode = (mode: unknown): JustForwardTcpMode =>
  String(mode ?? "").trim().toLowerCase() === "jf_sockmap" ? "sockmap" : "tc_l4";
export const getTunnelEngineByMode = (mode: unknown): TunnelEngine =>
  isRealmTunnelProtocol(mode) ? "realm" : isJustForwardTunnelProtocol(mode) ? "justforward" : "gost";
export const TUNNEL_ENGINE_LABELS: Record<TunnelEngine, string> = { gost: "GOST", realm: "Realm", justforward: "JustForward" };
export const FORWARD_PROTOCOL_LABELS: Record<ForwardProtocolKey, string> = {
  ...FORWARD_TYPE_LABELS,
  tls: "GOST · TLS", wss: "GOST · WSS", tcp: "GOST · TCP", mtls: "GOST · MTLS", mwss: "GOST · MWSS", mtcp: "GOST · MTCP",
  realm_tls: "Realm · TLS", realm_wss: "Realm · WSS", realm_ws: "Realm · WS", realm_tcp: "Realm · TCP", jf_tc_l4: "JustForward",
};
export const FORWARD_PROTOCOL_SHORT_LABELS: Record<TunnelProtocol, string> = {
  tls: "TLS", wss: "WSS", tcp: "TCP", mtls: "MTLS", mwss: "MWSS", mtcp: "MTCP",
  realm_tls: "TLS", realm_wss: "WSS", realm_ws: "WS", realm_tcp: "TCP", jf_tc_l4: "JustForward",
};
export const formatTunnelProtocolShort = (mode: unknown): string => {
  const raw = String(mode ?? "").trim().toLowerCase();
  return raw === "jf_sockmap" || raw === "jf_tc_l4" ? "JustForward" : FORWARD_PROTOCOL_SHORT_LABELS[raw as TunnelProtocol] || String(mode || "-").toUpperCase();
};
export const DEFAULT_FORWARD_PROTOCOL_SETTINGS = Object.fromEntries(FORWARD_PROTOCOLS.map((k) => [k, true])) as ForwardProtocolSettings;
export function normalizeForwardProtocolSettings(input?: Partial<Record<string, unknown>> | null): ForwardProtocolSettings {
  const out: ForwardProtocolSettings = { ...DEFAULT_FORWARD_PROTOCOL_SETTINGS };
  if (input) for (const k of FORWARD_PROTOCOLS) { const v = input[k]; if (typeof v === "boolean") out[k] = v; else if (typeof v === "string") out[k] = v === "true"; }
  return out;
}
export const isForwardProtocolEnabled = (settings: Partial<Record<string, unknown>> | null | undefined, key: ForwardProtocolKey) =>
  normalizeForwardProtocolSettings(settings)[key] !== false;

export const EXIT_GROUP_STRATEGIES = ["none", "fallback", "round_robin", "random", "ip_hash", "latency"] as const;
export type ExitGroupStrategy = (typeof EXIT_GROUP_STRATEGIES)[number];
export const normalizeExitGroupStrategy = (value: unknown): ExitGroupStrategy => {
  const n = String(value || "").trim().toLowerCase();
  return (EXIT_GROUP_STRATEGIES as readonly string[]).includes(n) ? (n as ExitGroupStrategy) : "round_robin";
};
export const exitGroupUsesMultipleExits = (value: unknown) => normalizeExitGroupStrategy(value) !== "none";
export const isReverseTunnel = (tunnel: { connectionDirection?: unknown } | null | undefined) => tunnel?.connectionDirection === "reverse";

export type TunnelRelayMode = "chain" | "failover";
export const normalizeTunnelRelayMode = (value: unknown): TunnelRelayMode => String(value || "").trim().toLowerCase() === "failover" ? "failover" : "chain";
export const tunnelRelayFailoverSupported = (mode: unknown) => {
  const raw = String(mode || "").trim().toLowerCase();
  return raw === "justforward" || isJustForwardTunnelProtocol(raw) || (GOST_TUNNEL_PROTOCOLS as readonly string[]).includes(raw);
};
export const tunnelRelayCandidates = <T>(hops: readonly T[]): T[] => (Array.isArray(hops) && hops.length >= 3 ? hops.slice(1, -1) : []);
export const isTunnelRelayFailover = (tunnel: { relayMode?: unknown; mode?: unknown } | null | undefined, hops: readonly unknown[]) =>
  normalizeTunnelRelayMode(tunnel?.relayMode) === "failover" && tunnelRelayFailoverSupported(tunnel?.mode) && tunnelRelayCandidates(hops).length >= 2;

export type RuleLimitLike = { userId?: unknown; adminManaged?: unknown; rateLimitMbps?: unknown; trafficLimit?: unknown; trafficMode?: unknown; expiresAt?: unknown };
export const isAdminManagedRule = (rule: RuleLimitLike | null | undefined): boolean =>
  rule?.adminManaged === true || rule?.adminManaged === 1 || Number(rule?.rateLimitMbps) > 0 || Number(rule?.trafficLimit) > 0 || !!rule?.expiresAt;
export function assertRuleWritable(actor: { id: number; role: string }, rule: RuleLimitLike | null | undefined) {
  if (actor.role === "admin") return;
  if (Number(rule?.userId) !== actor.id) throw new Error("无权操作此规则");
  if (isAdminManagedRule(rule)) throw new Error("管理员自定义规则仅可查看，请联系管理员修改");
}
export function ruleTrafficUsed(mode: unknown, bytesIn: number, bytesOut: number): number {
  const i = Math.max(0, Number(bytesIn) || 0), o = Math.max(0, Number(bytesOut) || 0);
  return mode === "outbound" ? o : mode === "max" ? Math.max(i, o) : i + o;
}
export function ruleLimitReason(rule: RuleLimitLike, traffic = { bytesIn: 0, bytesOut: 0 }, now = Date.now()): "expired" | "traffic_limit" | null {
  if (rule.expiresAt && new Date(rule.expiresAt as string | number | Date).getTime() <= now) return "expired";
  const limit = Number(rule.trafficLimit || 0);
  return limit > 0 && ruleTrafficUsed(rule.trafficMode, traffic.bytesIn, traffic.bytesOut) >= limit ? "traffic_limit" : null;
}
