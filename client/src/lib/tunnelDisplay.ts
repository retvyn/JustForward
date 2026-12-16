import { t as translateText } from "@/i18n";
import { normalizeExitGroupStrategy } from "@shared/exitStrategy";

export type HostLookup = ReadonlyMap<number, any> | readonly any[] | undefined;

const posHostId = (v: unknown) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? n : 0; };
const hostNameFrom = (hosts: HostLookup, id: number): string | undefined =>
  !hosts || !Number.isFinite(id) || id <= 0 ? undefined : hosts instanceof Map ? hosts.get(id)?.name : (hosts as readonly any[]).find((h: any) => Number(h?.id) === id)?.name;

export function tunnelEndpointName(tunnel: any | null | undefined, role: "entry" | "exit", hosts: HostLookup) {
  const hostId = posHostId(role === "entry" ? tunnel?.entryHostId : tunnel?.exitHostId);
  return hostNameFrom(hosts, hostId) || (role === "entry" ? tunnel?.entryHost : tunnel?.exitHost)?.name || (hostId > 0 ? translateText("主机 #{0}", [hostId]) : "-");
}

export function tunnelHopHostName(tunnel: any | null | undefined, hostId: number, hosts: HostLookup) {
  const id = posHostId(hostId), fromList = hostNameFrom(hosts, id);
  const fromTunnel = id > 0 && Array.isArray(tunnel?.hopHosts) ? tunnel.hopHosts.find((h: any) => Number(h?.id) === id)?.name : null;
  if (fromList || fromTunnel) return fromList || fromTunnel;
  if (id > 0 && posHostId(tunnel?.entryHostId) === id) return tunnelEndpointName(tunnel, "entry", hosts);
  if (id > 0 && posHostId(tunnel?.exitHostId) === id) return tunnelEndpointName(tunnel, "exit", hosts);
  return id > 0 ? translateText("主机 #{0}", [id]) : "-";
}

export function getTunnelLoadBalanceExitNames(tunnel: any | null | undefined, hosts: HostLookup) {
  if (normalizeExitGroupStrategy(tunnel?.loadBalanceStrategy) === "none" || !Array.isArray(tunnel?.loadBalanceExits)) return [];
  const out = new Set<string>();
  for (const e of tunnel.loadBalanceExits) {
    const id = Number(e?.hostId || 0), name = id > 0 ? String(tunnelHopHostName(tunnel, id, hosts) || "").trim() : "";
    if (name) out.add(name);
  }
  return Array.from(out);
}

export function getTunnelEntryNames(tunnel: any | null | undefined, hosts: HostLookup) {
  const out = new Set<string>();
  if (Array.isArray(tunnel?.entryHosts) && tunnel.entryHosts.length) {
    for (const h of tunnel.entryHosts) {
      const id = Number(h?.id || 0), name = String((id > 0 ? hostNameFrom(hosts, id) : null) || h?.name || (id > 0 ? translateText("主机 #{0}", [id]) : "")).trim();
      if (name) out.add(name);
    }
  } else if (Array.isArray(tunnel?.entryHostIds) && tunnel.entryHostIds.length) {
    for (const rawId of tunnel.entryHostIds) { const id = Number(rawId || 0), n = id > 0 ? String(tunnelHopHostName(tunnel, id, hosts) || "").trim() : ""; if (n) out.add(n); }
  }
  if (!out.size) { const p = String(tunnelEndpointName(tunnel, "entry", hosts) || "").trim(); if (p) out.add(p); }
  return Array.from(out);
}

export function getTunnelExitNames(tunnel: any | null | undefined, hosts: HostLookup) {
  const out = new Set<string>(), pid = Number(tunnel?.exitHostId || 0);
  const pn = pid > 0 ? String(tunnelHopHostName(tunnel, pid, hosts) || "").trim() : "";
  if (pn) out.add(pn);
  if (Array.isArray(tunnel?.exitHosts)) for (const h of tunnel.exitHosts) { const id = Number(h?.id || 0), n = String((id > 0 ? hostNameFrom(hosts, id) : null) || h?.name || "").trim(); if (n) out.add(n); }
  for (const n of getTunnelLoadBalanceExitNames(tunnel, hosts)) out.add(n);
  return Array.from(out);
}

export function getTunnelHopIds(tunnel: any | null | undefined) {
  const hops = Array.isArray(tunnel?.hopHostIds) ? tunnel.hopHostIds.map(Number).filter((id: number) => Number.isFinite(id) && id > 0) : [];
  return hops.length >= 2 ? hops : [Number(tunnel?.entryHostId || 0), Number(tunnel?.exitHostId || 0)].filter((id) => id > 0);
}

export function getTunnelCardRouteSummary(tunnel: any, hosts: HostLookup, entryGroupName?: string | null, exitGroupName?: string | null) {
  const hops = getTunnelHopIds(tunnel), entries = getTunnelEntryNames(tunnel, hosts), exits = getTunnelExitNames(tunnel, hosts);
  const entry = String(entryGroupName || "").trim() || (entries.length > 1 ? translateText("{0} 个入口", [entries.length]) : tunnelEndpointName(tunnel, "entry", hosts));
  const exit = String(exitGroupName || "").trim() || (exits.length > 1 ? translateText("{0} 个出口", [exits.length]) : tunnelEndpointName(tunnel, "exit", hosts));
  return [entry, ...(hops.length > 2 ? [translateText("{0} 个中转", [hops.length - 2])] : []), exit].join(" → ");
}

export function getTunnelRouteText(tunnel: any | null | undefined, hosts: HostLookup, exitGroupName?: string | null) {
  const hopNames = getTunnelHopIds(tunnel).map((id: number) => String(tunnelHopHostName(tunnel, id, hosts) || "").trim()).filter(Boolean);
  if (!hopNames.length) return "-";
  const entryNames = getTunnelEntryNames(tunnel, hosts);
  if (entryNames.length > 1) hopNames[0] = entryNames.join(" / ");
  const eg = String(exitGroupName || "").trim();
  if (eg) hopNames[hopNames.length - 1] = eg;
  const routeText = String(tunnel?.relayMode || "").toLowerCase() === "failover" && hopNames.length >= 4
    ? translateText("{0} -> 中转：{1} -> {2}", [hopNames[0], hopNames.slice(1, -1).join(" / "), hopNames[hopNames.length - 1]])
    : hopNames.join(" -> ");
  const exitNames = getTunnelExitNames(tunnel, hosts);
  if (eg) return exitNames.length ? translateText("{0}；出口：{1}", [routeText, exitNames.join(" / ")]) : routeText;
  const hopSet = new Set(hopNames);
  return getTunnelLoadBalanceExitNames(tunnel, hosts).some((n) => !hopSet.has(n)) ? translateText("{0}；出口：{1}", [routeText, exitNames.join(" / ")]) : routeText;
}

export function tunnelTestIndicatesTimeout(input: { status?: unknown; details?: Array<{ success?: unknown; pending?: unknown; message?: unknown; latencyMs?: unknown }>; latestLatencyIsTimeout?: unknown }) {
  const st = String(input.status || "").toLowerCase();
  if (st === "success" || st === "pending" || st === "running") return false;
  if (st === "failed") return true;
  const details = (input.details || []).filter((d) => d.pending || d.success || d.message || (typeof d.latencyMs === "number" && Number.isFinite(d.latencyMs)));
  if (details.some((d) => d.pending)) return false;
  return details.length ? !details.some((d) => d.success === true) : input.latestLatencyIsTimeout === true;
}

export function isTunnelTestPendingResult(input: { success?: unknown; pending?: unknown; status?: unknown; message?: unknown } | null | undefined): boolean {
  if (!input) return false;
  if (input.pending === true) return true;
  const st = String(input.status || "").trim().toLowerCase();
  if (st === "pending" || st === "running") return true;
  const raw = typeof input.message === "string" ? input.message.trim() : "";
  if (raw.startsWith("{")) {
    try { const p = JSON.parse(raw) as any; if (p && typeof p === "object") return p.kind === "tunnel-hop-pending" || (Array.isArray(p.details) && p.details.some((d: any) => d?.pending === true)); } catch {}
  }
  return false;
}

const isInternalTargetErr = (s: string) => s.startsWith("TUNNEL_TEST_TARGET_INVALID") || s.startsWith("TUNNEL_HOP_TEST_TARGET_INVALID");
export function formatTunnelTestToastMessage(rawMessage: unknown, fallback: string): string {
  const raw = typeof rawMessage === "string" ? rawMessage.trim() : "";
  if (!raw) return fallback;
  if (raw.startsWith("{")) {
    try {
      const p = JSON.parse(raw) as any;
      if (p && typeof p === "object") { const txt = [p.message, p.error, p.reason].find((v) => typeof v === "string")?.trim() || ""; return txt && !txt.startsWith("{") && !isInternalTargetErr(txt) ? txt : fallback; }
    } catch { return fallback; }
  }
  return isInternalTargetErr(raw) ? fallback : raw;
}
