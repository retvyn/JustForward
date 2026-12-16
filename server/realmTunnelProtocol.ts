import crypto from "node:crypto";
import { isRealmTunnelProtocol, type RealmTunnelProtocol } from "../shared/forwardTypes";

const SAFE_DOMAIN = /^[A-Za-z0-9]([A-Za-z0-9.-]{0,120}[A-Za-z0-9])?$/, DEFAULT_SNI = "www.bing.com";
export type RealmTunnelTransportPlan = { mode: RealmTunnelProtocol; sniHost: string; wsPath: string; entryRemoteTransport: string; exitListenTransport: string; supportsUdp: boolean };
export type RealmTunnelExitEndpoint = {
  listenPort: number;
  remoteAddr: string;
  extraRemotes?: string[];
  balance?: string;
  listenTransport?: string;
  useUdp?: boolean;
  acceptProxy?: boolean;
  sendProxy?: boolean;
  sendProxyVersion?: 1 | 2;
};

export const isRealmTunnelMode = (mode: unknown): mode is RealmTunnelProtocol => isRealmTunnelProtocol(mode);
export const realmTunnelSupportsUdp = (mode: unknown): boolean => String(mode ?? "").trim().toLowerCase() === "realm_tcp";
export function sanitizeRealmTunnelDomain(domain: unknown): string {
  const c = String(domain ?? "").trim().replace(/^https?:\/\//i, "").replace(/\/.*$/, "").replace(/:\d+$/, "");
  return c && SAFE_DOMAIN.test(c) ? c.toLowerCase() : DEFAULT_SNI;
}
export function planRealmTunnelTransport(tunnel: { id?: unknown; mode?: unknown; secret?: unknown; certDomain?: unknown }, secretSeed: string): RealmTunnelTransportPlan {
  const raw = String(tunnel?.mode ?? "").trim().toLowerCase(), mode: RealmTunnelProtocol = isRealmTunnelProtocol(raw) ? raw : "realm_tls";
  const sniHost = sanitizeRealmTunnelDomain(tunnel?.certDomain);
  const wsPath = `/jf-${crypto.createHash("sha256").update(`${secretSeed}:realm:${Number(tunnel?.id || 0)}`).digest("hex").slice(0, 12)}`, ws = `ws;host=${sniHost};path=${wsPath}`;
  if (mode === "realm_tcp") return { mode, sniHost, wsPath, entryRemoteTransport: "", exitListenTransport: "", supportsUdp: true };
  if (mode === "realm_ws") return { mode, sniHost, wsPath, entryRemoteTransport: ws, exitListenTransport: ws, supportsUdp: false };
  if (mode === "realm_tls") return { mode, sniHost, wsPath, entryRemoteTransport: `tls;sni=${sniHost};insecure`, exitListenTransport: `tls;servername=${sniHost}`, supportsUdp: false };
  return { mode: "realm_wss", sniHost, wsPath, entryRemoteTransport: `${ws};tls;sni=${sniHost};insecure`, exitListenTransport: `${ws};tls;servername=${sniHost}`, supportsUdp: false };
}
export function isIpHashStrategy(strategy: unknown): boolean {
  const n = String(strategy || "").trim().toLowerCase();
  return n === "ip_hash" || n === "hash" || n === "iphash";
}
export function needsInternalRealmExitProxy(input: { tunnelMode: unknown; protocol: unknown; targetCount: number; strategy: unknown }): boolean {
  if (Math.floor(Number(input.targetCount) || 0) <= 1 || !isIpHashStrategy(input.strategy)) return false;
  const proto = String(input.protocol || "both").trim().toLowerCase();
  const effProto = realmTunnelSupportsUdp(input.tunnelMode) ? (proto === "tcp" || proto === "udp" ? proto : "both") : "tcp";
  return effProto !== "udp";
}
export function formatRealmBalance(strategy: unknown, totalRemotes: number): string {
  const count = Math.max(1, Math.floor(Number(totalRemotes) || 1)); if (count <= 1) return "";
  const n = String(strategy || "round_robin").trim().toLowerCase(), w = Array.from({ length: count }, () => "1").join(", ");
  return isIpHashStrategy(n) ? `iphash: ${w}` : n === "fallback" || n === "fifo" || n === "ha" || n === "failover" ? `ha: ${w}` : `roundrobin: ${w}`;
}
export function renderRealmTunnelExitToml(endpoints: readonly RealmTunnelExitEndpoint[]): string {
  const lines = ["[log]", 'level = "warn"', "", "[network]", "no_tcp = false", "use_udp = false", "ipv6_only = false", "tcp_timeout = 10", "udp_timeout = 60", "tcp_keepalive = 30", "tcp_keepalive_probe = 5", ""];
  for (const ep of [...endpoints].sort((a, b) => a.listenPort - b.listenPort)) {
    const remote = String(ep.remoteAddr || "").trim();
    if (!Number.isInteger(ep.listenPort) || ep.listenPort < 1 || ep.listenPort > 65535 || !remote) continue;
    const extras = (ep.extraRemotes || []).map((x) => String(x || "").trim()).filter(Boolean);
    const netParts = [`use_udp = ${ep.useUdp ? "true" : "false"}`];
    if (extras.length) netParts.push("failover = true");
    if (ep.acceptProxy) netParts.push("accept_proxy = true", "accept_proxy_timeout = 5");
    if (ep.sendProxy) netParts.push("send_proxy = true", `send_proxy_version = ${ep.sendProxyVersion === 2 ? 2 : 1}`);
    lines.push("[[endpoints]]", `id = ${JSON.stringify(`jf-exit-${ep.listenPort}`)}`, `listen = "[::0]:${ep.listenPort}"`, `remote = ${JSON.stringify(remote)}`, `network = { ${netParts.join(", ")} }`);
    if (extras.length) lines.push(`extra_remotes = [${extras.map((x) => JSON.stringify(x)).join(", ")}]`, `balance = ${JSON.stringify(String(ep.balance || "").trim() || formatRealmBalance("round_robin", 1 + extras.length))}`);
    if (ep.listenTransport?.trim()) lines.push(`listen_transport = ${JSON.stringify(ep.listenTransport.trim())}`);
    lines.push("");
  }
  return lines.join("\n");
}
