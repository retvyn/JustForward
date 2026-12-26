import { t } from "@/i18n";
import { normalizeExitGroupStrategy } from "@shared/forwardTypes";

type HostLookup = ReadonlyMap<number, any> | readonly any[] | undefined;
const posId = (v: unknown) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? n : 0; };
const hostNameFrom = (hosts: HostLookup, id: number): string | undefined => (!hosts || !Number.isFinite(id) || id <= 0 ? undefined : hosts instanceof Map ? hosts.get(id)?.name : (hosts as readonly any[]).find((h: any) => Number(h?.id) === id)?.name);

export function tunnelEndpointName(tunnel: any, role: "entry" | "exit", hosts: HostLookup) {
  const hid = posId(role === "entry" ? tunnel?.entryHostId : tunnel?.exitHostId);
  return hostNameFrom(hosts, hid) || (role === "entry" ? tunnel?.entryHost : tunnel?.exitHost)?.name || (hid > 0 ? t("主机 #{0}", [hid]) : "-");
}
export function tunnelHopHostName(tunnel: any, hostId: number, hosts: HostLookup) {
  const id = posId(hostId), fromList = hostNameFrom(hosts, id), fromTun = id > 0 && Array.isArray(tunnel?.hopHosts) ? tunnel.hopHosts.find((h: any) => Number(h?.id) === id)?.name : null;
  if (fromList || fromTun) return fromList || fromTun;
  if (id > 0 && posId(tunnel?.entryHostId) === id) return tunnelEndpointName(tunnel, "entry", hosts);
  if (id > 0 && posId(tunnel?.exitHostId) === id) return tunnelEndpointName(tunnel, "exit", hosts);
  return id > 0 ? t("主机 #{0}", [id]) : "-";
}
const lbExitNames = (tunnel: any, hosts: HostLookup) => {
  if (normalizeExitGroupStrategy(tunnel?.loadBalanceStrategy) === "none" || !Array.isArray(tunnel?.loadBalanceExits)) return [];
  const out = new Set<string>();
  for (const e of tunnel.loadBalanceExits) { const id = Number(e?.hostId || 0), n = id > 0 ? String(tunnelHopHostName(tunnel, id, hosts) || "").trim() : ""; if (n) out.add(n); }
  return Array.from(out);
};
const entryNamesOf = (tunnel: any, hosts: HostLookup) => {
  const out = new Set<string>();
  if (Array.isArray(tunnel?.entryHosts) && tunnel.entryHosts.length) for (const h of tunnel.entryHosts) { const id = Number(h?.id || 0), n = String((id > 0 ? hostNameFrom(hosts, id) : null) || h?.name || (id > 0 ? t("主机 #{0}", [id]) : "")).trim(); if (n) out.add(n); }
  else if (Array.isArray(tunnel?.entryHostIds) && tunnel.entryHostIds.length) for (const r of tunnel.entryHostIds) { const id = Number(r || 0), n = id > 0 ? String(tunnelHopHostName(tunnel, id, hosts) || "").trim() : ""; if (n) out.add(n); }
  if (!out.size) { const p = String(tunnelEndpointName(tunnel, "entry", hosts) || "").trim(); if (p) out.add(p); }
  return Array.from(out);
};
export function getTunnelExitNames(tunnel: any, hosts: HostLookup) {
  const out = new Set<string>(), pid = Number(tunnel?.exitHostId || 0), pn = pid > 0 ? String(tunnelHopHostName(tunnel, pid, hosts) || "").trim() : "";
  if (pn) out.add(pn);
  if (Array.isArray(tunnel?.exitHosts)) for (const h of tunnel.exitHosts) { const id = Number(h?.id || 0), n = String((id > 0 ? hostNameFrom(hosts, id) : null) || h?.name || "").trim(); if (n) out.add(n); }
  for (const n of lbExitNames(tunnel, hosts)) out.add(n);
  return Array.from(out);
}
export function getTunnelHopIds(tunnel: any) {
  const hops = Array.isArray(tunnel?.hopHostIds) ? tunnel.hopHostIds.map(Number).filter((id: number) => Number.isFinite(id) && id > 0) : [];
  return hops.length >= 2 ? hops : [Number(tunnel?.entryHostId || 0), Number(tunnel?.exitHostId || 0)].filter((id) => id > 0);
}
export function getTunnelCardRouteSummary(tunnel: any, hosts: HostLookup, entryGroupName?: string | null, exitGroupName?: string | null) {
  const hops = getTunnelHopIds(tunnel), entries = entryNamesOf(tunnel, hosts), exits = getTunnelExitNames(tunnel, hosts);
  const entry = String(entryGroupName || "").trim() || (entries.length > 1 ? t("{0} 个入口", [entries.length]) : tunnelEndpointName(tunnel, "entry", hosts));
  const exit = String(exitGroupName || "").trim() || (exits.length > 1 ? t("{0} 个出口", [exits.length]) : tunnelEndpointName(tunnel, "exit", hosts));
  return [entry, ...(hops.length > 2 ? [t("{0} 个中转", [hops.length - 2])] : []), exit].join(" → ");
}
export function getTunnelRouteText(tunnel: any, hosts: HostLookup, exitGroupName?: string | null) {
  const hopNames = getTunnelHopIds(tunnel).map((id: number) => String(tunnelHopHostName(tunnel, id, hosts) || "").trim()).filter(Boolean);
  if (!hopNames.length) return "-";
  const entries = entryNamesOf(tunnel, hosts), eg = String(exitGroupName || "").trim();
  if (entries.length > 1) hopNames[0] = entries.join(" / ");
  if (eg) hopNames[hopNames.length - 1] = eg;
  const route = String(tunnel?.relayMode || "").toLowerCase() === "failover" && hopNames.length >= 4 ? t("{0} -> 中转：{1} -> {2}", [hopNames[0], hopNames.slice(1, -1).join(" / "), hopNames[hopNames.length - 1]]) : hopNames.join(" -> ");
  const exits = getTunnelExitNames(tunnel, hosts);
  if (eg) return exits.length ? t("{0}；出口：{1}", [route, exits.join(" / ")]) : route;
  const hopSet = new Set(hopNames);
  return lbExitNames(tunnel, hosts).some((n) => !hopSet.has(n)) ? t("{0}；出口：{1}", [route, exits.join(" / ")]) : route;
}
export function isTunnelTestPendingResult(input: { success?: unknown; pending?: unknown; status?: unknown; message?: unknown } | null | undefined): boolean {
  if (!input) return false;
  if (input.pending === true) return true;
  const st = String(input.status || "").trim().toLowerCase();
  if (st === "pending" || st === "running") return true;
  const raw = typeof input.message === "string" ? input.message.trim() : "";
  if (raw.startsWith("{")) { try { const p = JSON.parse(raw) as any; if (p && typeof p === "object") return p.kind === "tunnel-hop-pending" || (Array.isArray(p.details) && p.details.some((d: any) => d?.pending === true)); } catch {} }
  return false;
}
const isInternalErr = (s: string) => s.startsWith("TUNNEL_TEST_TARGET_INVALID") || s.startsWith("TUNNEL_HOP_TEST_TARGET_INVALID");
export function formatTunnelTestToastMessage(rawMessage: unknown, fallback: string): string {
  const raw = typeof rawMessage === "string" ? rawMessage.trim() : "";
  if (!raw) return fallback;
  if (raw.startsWith("{")) { try { const p = JSON.parse(raw) as any; if (p && typeof p === "object") { const txt = [p.message, p.error, p.reason].find((v) => typeof v === "string")?.trim() || ""; return txt && !txt.startsWith("{") && !isInternalErr(txt) ? txt : fallback; } } catch { return fallback; } }
  return isInternalErr(raw) ? fallback : raw;
}
