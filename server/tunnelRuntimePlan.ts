import { exitGroupUsesMultipleExits } from "../shared/exitStrategy";

export type TunnelRuntimeFamily = "justforward" | "gost" | "realm" | "nginx";
export type TunnelRuntimeForwardType = "justforward-tunnel" | "gost-tunnel" | "realm-tunnel" | "nginx-tunnel-exit";
export type TunnelRuleRuntimeForwardType = "justforward" | "gost" | "realm" | "nginx-tunnel";
export type GostTunnelTransportType = "tls" | "wss" | "tcp" | "mtls" | "mwss" | "mtcp";
export type GostTunnelProbeListener = { tunnelId: number; mode: string; listenPort: number; name: string };
export type SharedRuntimeReconcileInput = { configChanged: boolean; serviceUnhealthy: boolean; bootstrap: boolean; desiredRelevant: boolean; reportedHasWork: boolean };
export type ManualTunnelTestRefreshMode = "none" | "coordinated" | "endpoint";
export type JustForwardV3CapabilityPlan = { supported: boolean; requiredHostIds: number[]; unsupportedHostIds: number[] };
type ProbeInput = { id?: unknown; mode?: unknown; isEnabled?: unknown; protocolEnabled?: unknown; exitHostId?: unknown; listenPort?: unknown; loadBalanceEnabled?: unknown; loadBalanceStrategy?: unknown };
type ProbeExitInput = { id?: unknown; seq?: unknown; hostId?: unknown; listenPort?: unknown; isEnabled?: unknown };

const GOST_MODES: ReadonlySet<string> = new Set<GostTunnelTransportType>(["tls", "wss", "tcp", "mtls", "mwss", "mtcp"]);
const REALM_MODES: ReadonlySet<string> = new Set(["realm_tls", "realm_wss", "realm_ws", "realm_tcp"]);
const JUSTFORWARD_NATIVE_MODES: ReadonlySet<string> = new Set(["jf_sockmap", "jf_tc_l4"]);
const EXIT_FT: Record<TunnelRuntimeFamily, TunnelRuntimeForwardType> = { justforward: "justforward-tunnel", nginx: "nginx-tunnel-exit", realm: "realm-tunnel", gost: "gost-tunnel" };
const RULE_FT: Record<TunnelRuntimeFamily, TunnelRuleRuntimeForwardType> = { justforward: "justforward", nginx: "nginx-tunnel", realm: "realm", gost: "gost" };

export const isPassiveJustForwardFirstHopMarker = (i: { isFirstHop?: unknown; tunnelId?: unknown; port?: unknown; local?: { tunnelId?: unknown; port?: unknown; forwardType?: unknown; transportVersion?: unknown; ready?: unknown } | null }) =>
  !!i.isFirstHop && Number(i.tunnelId || 0) > 0 && Number(i.port || 0) > 0 && !!i.local && Number(i.local.tunnelId || 0) === Number(i.tunnelId || 0) && Number(i.local.port || 0) === Number(i.port || 0) && String(i.local.forwardType || "").trim().toLowerCase() === "justforward-tunnel" && i.local.ready === false && String(i.local.transportVersion || "").trim().toLowerCase() === "";
export const gostTunnelTransportType = (mode: unknown): GostTunnelTransportType => { const m = String(mode || "").trim().toLowerCase(); return GOST_MODES.has(m) ? m as GostTunnelTransportType : "tls"; };
export const tunnelRuntimeFamily = (t: any): TunnelRuntimeFamily | null => { const m = String(t?.mode || "").trim().toLowerCase(); return (m === "justforward" || JUSTFORWARD_NATIVE_MODES.has(m)) ? "justforward" : m === "nginx_stream" ? "nginx" : REALM_MODES.has(m) ? "realm" : GOST_MODES.has(m) ? "gost" : null; };
export const tunnelExitRuntimeForwardType = (t: any): TunnelRuntimeForwardType | null => { const f = tunnelRuntimeFamily(t); return f ? EXIT_FT[f] : null; };
export const tunnelHopRuntimeForwardType = (t: any): Exclude<TunnelRuntimeForwardType, "nginx-tunnel-exit"> | null => { const f = tunnelRuntimeFamily(t); return !f || f === "nginx" ? null : EXIT_FT[f] as Exclude<TunnelRuntimeForwardType, "nginx-tunnel-exit">; };
export const tunnelRuleRuntimeForwardType = (t: any): TunnelRuleRuntimeForwardType | null => { const f = tunnelRuntimeFamily(t); return f ? RULE_FT[f] : null; };

export function planGostTunnelProbeListeners(hostIdVal: unknown, tunnels: readonly ProbeInput[], exitsByTunnel: ReadonlyMap<number, readonly ProbeExitInput[]>, businessKeys: ReadonlySet<string>): GostTunnelProbeListener[] {
  const hostId = Number(hostIdVal); if (!Number.isFinite(hostId) || hostId <= 0) return [];
  const out: GostTunnelProbeListener[] = [], planned = new Set<string>(), isOn = (v: unknown) => v === true || Number(v) === 1;
  const add = (t: ProbeInput, pVal: unknown, name: string) => {
    const tid = Number(t.id), port = Number(pVal), k = `${hostId}:${port}`;
    if (!Number.isFinite(tid) || tid <= 0 || !Number.isInteger(port) || port <= 0 || port > 65535 || businessKeys.has(k) || planned.has(k)) return;
    planned.add(k); out.push({ tunnelId: tid, mode: String(t.mode || "tls").trim().toLowerCase() || "tls", listenPort: port, name });
  };
  for (const t of tunnels || []) {
    const tid = Number(t?.id); if (!t || !isOn(t.isEnabled) || !isOn(t.protocolEnabled) || tunnelRuntimeFamily(t) !== "gost" || !Number.isFinite(tid) || tid <= 0) continue;
    if (Number(t.exitHostId) === hostId) add(t, t.listenPort, `jf-tunnel-probe-${tid}`);
    if (!isOn(t.loadBalanceEnabled) || !exitGroupUsesMultipleExits(t.loadBalanceStrategy)) continue;
    for (const ex of exitsByTunnel.get(tid) || []) if (ex && ex.isEnabled !== false && Number(ex.isEnabled) !== 0 && Number(ex.hostId) === hostId) add(t, ex.listenPort, `jf-tunnel-probe-${tid}-exit-${Number(ex.id) || Number(ex.seq) || Number(ex.listenPort)}`);
  }
  return out;
}
export function planManualTunnelTestRefresh(i: { isRunning?: unknown; hopHostCount?: unknown; loadBalanceEnabled?: unknown; extraExitCount?: unknown }): ManualTunnelTestRefreshMode {
  if (i.isRunning === true || Number(i.isRunning) === 1) return "none";
  return Math.max(0, Math.floor(Number(i.hopHostCount) || 0)) >= 3 || ((i.loadBalanceEnabled === true || Number(i.loadBalanceEnabled) === 1) && Math.max(0, Math.floor(Number(i.extraExitCount) || 0)) > 0) ? "coordinated" : "endpoint";
}
const shouldReconcileSharedRuntime = (i: SharedRuntimeReconcileInput) => i.configChanged || i.serviceUnhealthy || i.bootstrap || i.desiredRelevant || i.reportedHasWork;
export const shouldReconcileNginxRuntime = shouldReconcileSharedRuntime;
export const shouldReconcileGostRuntime = shouldReconcileSharedRuntime;
export const JUSTFORWARD_V3_RUNTIME_CAPABILITY = "justforward.v3";
export function hostSupportsJustForwardV3Runtime(caps: Iterable<unknown> | null | undefined) { for (const c of caps || []) if (String(c || "").trim().toLowerCase() === JUSTFORWARD_V3_RUNTIME_CAPABILITY) return true; return false; }
export function planJustForwardV3Capability(i: { requiredHostIds: readonly unknown[]; hostCapabilitiesById: ReadonlyMap<number, readonly string[]> }): JustForwardV3CapabilityPlan {
  const requiredHostIds = Array.from(new Set(i.requiredHostIds.map((id) => Math.floor(Number(id))).filter((id) => Number.isInteger(id) && id > 0))).sort((a, b) => a - b);
  const unsupportedHostIds = requiredHostIds.filter((id) => !hostSupportsJustForwardV3Runtime(i.hostCapabilitiesById.get(id)));
  return { supported: requiredHostIds.length > 0 && unsupportedHostIds.length === 0, requiredHostIds, unsupportedHostIds };
}
