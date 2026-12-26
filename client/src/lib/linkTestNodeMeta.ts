import { t } from "../i18n";

export type LinkTestNodeMeta = { label?: string | null; countryCode?: string | null; region?: string | null; address?: string | null };
export const normalizeCountryCode = (v: unknown) => { const c = String(v ?? "").trim().toUpperCase(); return /^[A-Z]{2}$/.test(c) ? c : ""; };
const normKey = (v: unknown) => String(v || "").replace(/^第\s*\d+\s*跳\s*/i, "").replace(/^\d+\s*\/\s*\d+\s*/, "").trim().toLowerCase();
export const hostDisplayName = (h: any) => { const id = Number(h?.id || 0); return String(h?.name || (id > 0 ? t("主机 #{0}", [id]) : "")).trim(); };
const addrCands = (h: any) => [h?.entryIp, h?.ipv4, h?.ipv6, h?.ip, h?.tunnelEntryIp].map((v) => String(v || "").trim()).filter(Boolean);
export const hostRegionText = (h: any) => [h?.geoCountryName || h?.geoCountryCode, h?.geoRegion].map((v) => String(v || "").trim()).filter(Boolean).join(" / ");
export const hostNodeMeta = (h: any, fb?: string): LinkTestNodeMeta | undefined => { const label = hostDisplayName(h) || String(fb || "").trim(); return label ? { label, countryCode: normalizeCountryCode(h?.geoCountryCode) || null, region: hostRegionText(h) || null, address: addrCands(h).join(" / ") || null } : undefined; };
export const targetGeoNodeMeta = (label: string, address: string, geo: { geoCountryCode?: string | null; geoCountryName?: string | null; geoRegion?: string | null; geoEmoji?: string | null; resolvedAddress?: string | null } | null | undefined): LinkTestNodeMeta => { const res = String(geo?.resolvedAddress || "").trim(); return { label: String(label || address || t("目标")).trim(), countryCode: normalizeCountryCode(geo?.geoCountryCode) || null, region: hostRegionText(geo) || null, address: [address, res && res !== address ? res : ""].filter(Boolean).join(" / ") || null }; };
export function addNodeMetaAliases(metaMap: Record<string, LinkTestNodeMeta | undefined>, aliases: Array<unknown>, meta: LinkTestNodeMeta | undefined) {
  if (!meta) return;
  for (const raw of [...aliases, meta.label]) { const s = String(raw || "").trim(); if (!s) continue; metaMap[s] = meta; const n = normKey(s); if (n) metaMap[n] = meta; }
}
export function addHostNodeMeta(metaMap: Record<string, LinkTestNodeMeta | undefined>, host: any, aliases: Array<unknown> = []) {
  const meta = hostNodeMeta(host), id = host?.id;
  if (meta) addNodeMetaAliases(metaMap, [...(id ? [`主机 #${id}`, t("主机 #{0}", [id]), `主机${id}`, String(id)] : []), ...addrCands(host), ...aliases], meta);
}
export function addTunnelHostNodeMeta(metaMap: Record<string, LinkTestNodeMeta | undefined>, tunnel: any, hosts: any[] | undefined) {
  const hostById = new Map<number, any>((hosts || []).map((h) => [Number(h.id), h])); if (!tunnel) return hostById;
  const members = [...(tunnel.entryGroup?.members || []), ...(tunnel.exitGroup?.members || [])], extra = Array.isArray(tunnel.loadBalanceExits) ? tunnel.loadBalanceExits : [];
  const summaries = [...(tunnel.hopHosts || []), tunnel.entryHost, tunnel.exitHost, ...(tunnel.loadBalanceExitHosts || []), ...extra.map((e: any) => e?.host), ...members.map((m: any) => m?.host)];
  for (const s of summaries) {
    const id = Number(s?.id || 0); if (id <= 0) continue;
    const full = hostById.get(id), merged = { ...s, ...full };
    for (const f of ["geoCountryCode", "geoCountryName", "geoRegion"]) merged[f] = String(full?.[f] || "").trim() || s[f] || null;
    hostById.set(id, merged);
  }
  new Set<number>([Number(tunnel.entryHostId), Number(tunnel.exitHostId), ...(tunnel.hopHostIds || []), ...(tunnel.hops || []).map((h: any) => h.hostId), ...summaries.map((h: any) => Number(h?.id)), ...extra.map((e: any) => Number(e?.hostId)), ...members.map((m: any) => Number(m?.hostId))]).forEach((id) => { if (id > 0) addHostNodeMeta(metaMap, hostById.get(id)); });
  return hostById;
}
export const findHostByAddress = (hosts: any[] | undefined, address: unknown) => { const k = normKey(String(address || "").replace(/^\[/, "").replace(/\]$/, "")); return k ? (hosts || []).find((h: any) => addrCands(h).some((c) => normKey(c) === k)) || null : null; };
