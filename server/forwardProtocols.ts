import crypto from "node:crypto";
import { isIP } from "node:net";
import { FORWARD_PROTOCOL_LABELS, FORWARD_TYPES, isJustForwardTunnelProtocol, isRealmTunnelProtocol, normalizeForwardProtocolSettings, TUNNEL_PROTOCOLS, type ForwardProtocolKey, type ForwardProtocolSettings, type RealmTunnelProtocol } from "../shared/forwardTypes";
import { getSetting } from "./repositories/settingsRepository";
import { getTunnelById } from "./repositories/tunnelRepository";

export const GOST_MUX_KEEPALIVE_METADATA = { "mux.version": 2, "mux.keepaliveInterval": "15s", "mux.keepaliveTimeout": "45s", "mux.maxReceiveBuffer": 16_777_216, "mux.maxStreamBuffer": 1_048_576 } as const;
export const gostMuxKeepaliveMetadata = (mode: unknown): Record<string, string | number> | undefined => ["mtls", "mwss", "mtcp", "mws"].includes(String(mode || "").trim().toLowerCase()) ? { ...GOST_MUX_KEEPALIVE_METADATA } : undefined;
export const gostTunnelHandlerMetadata = (base?: Record<string, unknown>): Record<string, unknown> => ({ ...(base || {}), "chain.strict": true });
export function planGostTunnelExitRelay(input: { tunnelId: number; secretSeed: string; mode?: unknown }) {
  const tid = Math.max(0, Math.trunc(Number(input.tunnelId) || 0));
  return { type: "relay" as const, auth: { username: `jf-exit-${tid}`, password: crypto.createHash("sha256").update(`justforward-gost-exit-relay:v1|${String(input.secretSeed || "")}|${tid}`).digest("hex") }, metadata: { nodelay: true, ...(gostMuxKeepaliveMetadata(input.mode) || {}) } };
}
const PROXY_PROTOCOL_TUNNEL_MODES = new Set(["justforward", "jf_tc_l4", "jf_sockmap", "tls", "wss", "tcp", "mtls", "mwss", "mtcp", "realm_tcp", "realm_tls", "realm_ws", "realm_wss"]);
export const isProxyProtocolTunnelMode = (mode: unknown) => PROXY_PROTOCOL_TUNNEL_MODES.has(String(mode || "").trim().toLowerCase());
export function resolveRuleProxyProtocolOptions(rule: any, tunnel?: any | null) {
  const protocol = String(rule?.protocol || "").trim().toLowerCase(), enabled = (protocol === "tcp" || protocol === "both") && (!tunnel || isProxyProtocolTunnelMode(tunnel?.mode)), source = tunnel || rule || {};
  return { proxyProtocolReceive: enabled && !!source.proxyProtocolReceive, proxyProtocolSend: enabled && !!source.proxyProtocolSend, proxyProtocolExitReceive: false, proxyProtocolExitSend: false, proxyProtocolVersion: (enabled && Number(source.proxyProtocolVersion) === 2 ? 2 : 1) as 1 | 2 };
}
export const gostProxyProtocolMetadata = (version: unknown): { proxyProtocol: "1" | "2" } => ({ proxyProtocol: Number(version) === 2 ? "2" : "1" });
export function gostTunnelProxyProtocolPlan(o: { entryReceive: boolean; entrySend: boolean; exitReceive?: boolean; exitSend?: boolean; version: unknown }) {
  const v: 1 | 2 = Number(o.version) === 2 ? 2 : 1;
  return { entryListener: o.entryReceive === true ? gostProxyProtocolMetadata(v) : undefined, entryHandler: o.entrySend === true ? gostProxyProtocolMetadata(v) : undefined };
}
export function planGuardAndBackendProxyProtocol(input: { useGuard: boolean; hasLocalBackend: boolean; receive: boolean; send: boolean; version: unknown; preserveClientIp?: boolean }) {
  const version: 1 | 2 = Number(input.version) === 2 ? 2 : 1, receive = input.receive === true, send = input.send === true;
  if (!input.useGuard) return { backendReceive: receive, backendSend: send, guardReceive: false, guardSend: false, version };
  if (!input.hasLocalBackend) return { backendReceive: false, backendSend: false, guardReceive: receive, guardSend: send, version };
  const internalProxy = send || input.preserveClientIp === true;
  return { backendReceive: internalProxy, backendSend: send, guardReceive: receive, guardSend: internalProxy, version };
}
const SAFE_DOMAIN = /^[A-Za-z0-9]([A-Za-z0-9.-]{0,120}[A-Za-z0-9])?$/;
export type RealmTunnelExitEndpoint = { listenPort: number; remoteAddr: string; extraRemotes?: string[]; balance?: string; listenTransport?: string; noTcp?: boolean; useUdp?: boolean; autoFailback?: boolean; acceptProxy?: boolean; sendProxy?: boolean; sendProxyVersion?: 1 | 2 };
export const isRealmTunnelMode = (mode: unknown): mode is RealmTunnelProtocol => isRealmTunnelProtocol(mode);
export const realmTunnelSupportsUdp = (mode: unknown) => String(mode ?? "").trim().toLowerCase() === "realm_tcp";
export function sanitizeRealmTunnelDomain(domain: unknown): string {
  const c = String(domain ?? "").trim().replace(/^https?:\/\//i, "").replace(/\/.*$/, "").replace(/:\d+$/, "");
  return c && SAFE_DOMAIN.test(c) ? c.toLowerCase() : "www.bing.com";
}
export function planRealmTunnelTransport(tunnel: { id?: unknown; mode?: unknown; secret?: unknown; certDomain?: unknown }, secretSeed: string) {
  const raw = String(tunnel?.mode ?? "").trim().toLowerCase(), mode: RealmTunnelProtocol = isRealmTunnelProtocol(raw) ? raw : "realm_tls";
  const sniHost = sanitizeRealmTunnelDomain(tunnel?.certDomain);
  const wsPath = `/jf-${crypto.createHash("sha256").update(`${secretSeed}:realm:${Number(tunnel?.id || 0)}`).digest("hex").slice(0, 12)}`, ws = `ws;host=${sniHost};path=${wsPath}`;
  if (mode === "realm_tcp") return { mode, sniHost, wsPath, entryRemoteTransport: "", exitListenTransport: "", supportsUdp: true };
  if (mode === "realm_ws") return { mode, sniHost, wsPath, entryRemoteTransport: ws, exitListenTransport: ws, supportsUdp: false };
  if (mode === "realm_tls") return { mode, sniHost, wsPath, entryRemoteTransport: `tls;sni=${sniHost};insecure`, exitListenTransport: `tls;servername=${sniHost}`, supportsUdp: false };
  return { mode: "realm_wss" as const, sniHost, wsPath, entryRemoteTransport: `${ws};tls;sni=${sniHost};insecure`, exitListenTransport: `${ws};tls;servername=${sniHost}`, supportsUdp: false };
}
export class UnsupportedLoadBalanceStrategyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UnsupportedLoadBalanceStrategyError";
  }
}
export const isIpHashStrategy = (s: unknown) => ["ip_hash", "hash", "iphash"].includes(String(s || "").trim().toLowerCase());
export function needsInternalRealmExitProxy(input: { tunnelMode: unknown; protocol: unknown; targetCount: number; strategy: unknown }): boolean {
  if (Math.floor(Number(input.targetCount) || 0) <= 1 || !isIpHashStrategy(input.strategy)) return false;
  const proto = String(input.protocol || "both").trim().toLowerCase();
  return (realmTunnelSupportsUdp(input.tunnelMode) ? (proto === "tcp" || proto === "udp" ? proto : "both") : "tcp") !== "udp";
}
export function formatRealmBalance(strategy: unknown, totalRemotes: number): string {
  const count = Math.max(1, Math.floor(Number(totalRemotes) || 1)); if (count <= 1) return "";
  const raw = String(strategy ?? "").trim().toLowerCase(), n = raw || "round_robin", w = Array.from({ length: count }, () => "1").join(", ");
  if (isIpHashStrategy(n)) return `iphash: ${w}`;
  if (["fallback", "fifo", "ha", "failover"].includes(n)) return `ha: ${w}`;
  if (["round_robin", "round", "rr", "roundrobin"].includes(n)) return `roundrobin: ${w}`;
  throw new UnsupportedLoadBalanceStrategyError(`Realm does not support load-balance strategy "${String(strategy ?? "")}"`);
}
export function renderRealmTunnelExitToml(endpoints: readonly RealmTunnelExitEndpoint[]): string {
  const lines = ["[log]", 'level = "warn"', "", "[network]", "no_tcp = false", "use_udp = false", "ipv6_only = false", "tcp_timeout = 10", "udp_timeout = 60", "tcp_keepalive = 30", "tcp_keepalive_probe = 5", ""];
  for (const ep of [...endpoints].sort((a, b) => a.listenPort - b.listenPort)) {
    const remote = String(ep.remoteAddr || "").trim();
    if (!Number.isInteger(ep.listenPort) || ep.listenPort < 1 || ep.listenPort > 65535 || !remote) continue;
    const extras = (ep.extraRemotes || []).map((x) => String(x || "").trim()).filter(Boolean);
    const netParts = [...(ep.noTcp ? ["no_tcp = true"] : []), `use_udp = ${ep.useUdp ? "true" : "false"}`, ...(extras.length ? ["failover = true", ...(ep.autoFailback === false ? ["auto_failback = false"] : [])] : []), ...(ep.acceptProxy ? ["accept_proxy = true", "accept_proxy_timeout = 5"] : []), ...(ep.sendProxy ? ["send_proxy = true", `send_proxy_version = ${ep.sendProxyVersion === 2 ? 2 : 1}`] : [])];
    lines.push("[[endpoints]]", `id = ${JSON.stringify(`jf-exit-${ep.listenPort}`)}`, `listen = "[::0]:${ep.listenPort}"`, `remote = ${JSON.stringify(remote)}`, `network = { ${netParts.join(", ")} }`);
    if (extras.length) lines.push(`extra_remotes = [${extras.map((x) => JSON.stringify(x)).join(", ")}]`, `balance = ${JSON.stringify(String(ep.balance || "").trim() || formatRealmBalance("round_robin", 1 + extras.length))}`);
    if (ep.listenTransport?.trim()) lines.push(`listen_transport = ${JSON.stringify(ep.listenTransport.trim())}`);
    lines.push("");
  }
  return lines.join("\n");
}
const isMemEnabled = (v: unknown) => v === undefined || v === null || v === "" ? true : v === false || v === 0 ? false : typeof v === "string" ? !["0", "false"].includes(v.trim().toLowerCase()) : true;
export type ExitGroupTunnelMember = { hostId?: number | null; connectHost?: string | null; priority?: number | null; isEnabled?: boolean | number | string | null };
export function planExitGroupTunnelEndpoints(members: ExitGroupTunnelMember[], existingEndpoints: Array<{ hostId?: number | null; listenPort?: number | null; mimicPort?: number | null; connectHost?: string | null }>) {
  const byHost = new Map<number, (typeof existingEndpoints)[number]>();
  for (const ep of existingEndpoints) { const id = Number(ep?.hostId || 0); if (id > 0 && !byHost.has(id)) byHost.set(id, ep); }
  const seen = new Set<number>();
  return [...members].sort((a, b) => Number(a.priority || 0) - Number(b.priority || 0)).filter((m) => isMemEnabled(m.isEnabled))
    .map((m) => ({ ...m, hostId: Number(m.hostId || 0) })).filter((m) => m.hostId > 0 && !seen.has(m.hostId) && (seen.add(m.hostId), true))
    .map((m) => { const ex = byHost.get(m.hostId); return { hostId: m.hostId, listenPort: Number(ex?.listenPort || 0), mimicPort: Number(ex?.mimicPort || 0), connectHost: String(m.connectHost || "").trim() || null }; });
}
export const shouldUseFastTunnelFailover = (count: number, relayFailover = false) => relayFailover || Number(count) > 1;
export function gostExitSelector(v: unknown) {
  const raw = String(v ?? "").trim().toLowerCase(), s = raw || "round_robin";
  if (s === "fallback" || s === "fifo") return { strategy: "fifo" as const, maxFails: 2, failTimeout: "30s" };
  if (s === "round_robin" || s === "round") return { strategy: "round" as const, maxFails: 3, failTimeout: "15s" };
  if (s === "random" || s === "rand") return { strategy: "random" as const, maxFails: 3, failTimeout: "15s" };
  if (s === "ip_hash" || s === "hash" || s === "iphash") return { strategy: "hash" as const, maxFails: 3, failTimeout: "15s" };
  throw new UnsupportedLoadBalanceStrategyError(`GOST does not support load-balance strategy "${String(v ?? "")}"`);
}
const INVALID_ADDRS = new Set(["", "unknown", "0.0.0.0", "::", "[::]", "[::0]", "::0"]);
const normAddr = (v: unknown) => { const t = String(v ?? "").trim(); return !t || INVALID_ADDRS.has(t.toLowerCase()) ? "" : t; };
export function defaultTunnelHostAddress(host: any) {
  for (const c of [host?.entryIp, host?.preferredIpv4, host?.ipv4, host?.preferredIpv6, host?.ipv6, host?.ip, host?.tunnelEntryIp]) { const n = normAddr(c); if (n) return n; }
  return "";
}
const selWithFallback = (cfg: unknown, host: any, tunnel?: any) => normAddr(cfg) || (String(tunnel?.networkType || "").toLowerCase() === "private" ? normAddr(host?.tunnelEntryIp) : "") || defaultTunnelHostAddress(host);
export const selectTunnelDialAddress = (tunnel: any, exitHost: any) => selWithFallback(tunnel?.connectHost, exitHost, tunnel);
export const selectTunnelHopDialAddress = (hop: any, hopHost: any, tunnel?: any) => selWithFallback(hop?.connectHost, hopHost, tunnel);
const normDns = (v: unknown) => String(v || "").trim().replace(/\.+$/, "").toLowerCase();
const normIpCand = (v: unknown) => { const s = String(v || "").trim(); return s.startsWith("[") && s.endsWith("]") ? s.slice(1, -1).trim() : s; };
export function selectResolvedTargetIp(raw: string, resolved: string | readonly string[], cached?: { raw: string; ip: string }): string {
  const target = String(raw || "").trim(), candidates = (Array.isArray(resolved) ? resolved : [resolved]).map(normIpCand).filter((x) => isIP(x) !== 0);
  const cachedIp = normIpCand(cached?.ip), cachedOk = Boolean(cachedIp && isIP(cachedIp) && normDns(cached?.raw) === normDns(target));
  return cachedOk && candidates.some((c) => c.toLowerCase() === cachedIp.toLowerCase()) ? cachedIp : candidates[0] || (cachedOk ? cachedIp : target);
}
export const UNSUPPORTED_FORWARD_PROTOCOL_MESSAGE = "当前不支持，请联系管理员";
export function parseForwardProtocolSettingsValue(raw: string | null | undefined): ForwardProtocolSettings {
  if (raw == null || String(raw).trim() === "") return normalizeForwardProtocolSettings(null);
  let parsed: unknown;
  try { parsed = JSON.parse(String(raw)); } catch (err) { throw new Error(`Invalid forwardProtocols JSON setting: ${err instanceof Error ? err.message : String(err)}`); }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Invalid forwardProtocols JSON setting: expected JSON object");
  return normalizeForwardProtocolSettings(parsed as Record<string, unknown>);
}
export const getForwardProtocolSettings = async (): Promise<ForwardProtocolSettings> => parseForwardProtocolSettingsValue(await getSetting("forwardProtocols"));
export function getTunnelProtocolKey(tunnel: any): ForwardProtocolKey | null {
  const mode = String(tunnel?.mode || "").toLowerCase();
  return isJustForwardTunnelProtocol(mode) ? "jf_tc_l4" : (TUNNEL_PROTOCOLS as readonly string[]).includes(mode) ? mode as ForwardProtocolKey : null;
}
export function getRuleProtocolKey(rule: any, tunnel?: any | null): ForwardProtocolKey | null {
  if ((rule?.forwardType === "gost" || rule?.forwardType === "realm" || rule?.forwardType === "justforward") && rule?.tunnelId && tunnel) return getTunnelProtocolKey(tunnel);
  const ft = String(rule?.forwardType || "").toLowerCase();
  return (FORWARD_TYPES as readonly string[]).includes(ft) ? ft as ForwardProtocolKey : null;
}
export const isForwardProtocolKeyEnabled = (settings: ForwardProtocolSettings, key: ForwardProtocolKey | null) => !key || settings[key] !== false;
export const isTunnelProtocolEnabled = (settings: ForwardProtocolSettings, tunnel: any) => { const k = getTunnelProtocolKey(tunnel); return k !== null && isForwardProtocolKeyEnabled(settings, k); };
export const disabledProtocolError = (key: ForwardProtocolKey | null) => `${key ? FORWARD_PROTOCOL_LABELS[key] : "该协议"} ${UNSUPPORTED_FORWARD_PROTOCOL_MESSAGE}`;
export async function requireTunnelProtocolEnabled(tunnel: any) { const s = await getForwardProtocolSettings(), k = getTunnelProtocolKey(tunnel); if (!k || !isForwardProtocolKeyEnabled(s, k)) throw new Error(disabledProtocolError(k)); }
export async function requireRuleProtocolEnabled(rule: any, tunnel?: any | null) { const s = await getForwardProtocolSettings(), k = getRuleProtocolKey(rule, tunnel ?? (rule?.tunnelId ? await getTunnelById(Number(rule.tunnelId)) : null)); if (!isForwardProtocolKeyEnabled(s, k)) throw new Error(disabledProtocolError(k)); }
