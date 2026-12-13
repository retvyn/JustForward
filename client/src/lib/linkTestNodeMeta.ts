import { normalizeCountryCode } from "@/lib/countryFeatures";
import { t as translateText } from "../i18n";

export type LinkTestNodeMeta = { label?: string | null; emoji?: string | null; countryCode?: string | null; region?: string | null; address?: string | null };
export function countryCodeToEmoji(cc: unknown) { const c = normalizeCountryCode(cc); return c ? String.fromCodePoint(...[...c].map((ch) => 127397 + ch.charCodeAt(0))) : ""; }
export const normalizeLinkTestNodeKey = (v: unknown) => String(v || "").replace(/^第\s*\d+\s*跳\s*/i, "").replace(/^\d+\s*\/\s*\d+\s*/, "").trim().toLowerCase();
export function hostDisplayName(host: any | null | undefined) { const id = Number(host?.id || 0); return String(host?.name || (id > 0 ? translateText("主机 #{0}", [id]) : "")).trim(); }
export const hostAddressCandidates = (h: any | null | undefined) => [h?.entryIp, h?.ipv4, h?.ipv6, h?.ip, h?.tunnelEntryIp].map((v) => String(v || "").trim()).filter(Boolean);
export const hostRegionText = (h: any | null | undefined) => [h?.geoCountryName || h?.geoCountryCode, h?.geoRegion].map((v) => String(v || "").trim()).filter(Boolean).join(" / ");

export function hostNodeMeta(host: any | null | undefined, fallbackLabel?: string): LinkTestNodeMeta | undefined {
  const label = hostDisplayName(host) || String(fallbackLabel || "").trim();
  return label ? { label, emoji: String(host?.geoEmoji || "").trim() || countryCodeToEmoji(host?.geoCountryCode) || null, countryCode: normalizeCountryCode(host?.geoCountryCode) || null, region: hostRegionText(host) || null, address: hostAddressCandidates(host).join(" / ") || null } : undefined;
}
export function targetGeoNodeMeta(label: string, address: string, geo: { geoCountryCode?: string | null; geoCountryName?: string | null; geoRegion?: string | null; geoEmoji?: string | null; resolvedAddress?: string | null } | null | undefined): LinkTestNodeMeta {
  const res = String(geo?.resolvedAddress || "").trim();
  return { label: String(label || address || translateText("目标")).trim(), emoji: String(geo?.geoEmoji || "").trim() || countryCodeToEmoji(geo?.geoCountryCode) || null, countryCode: normalizeCountryCode(geo?.geoCountryCode) || null, region: hostRegionText(geo) || null, address: [address, res && res !== address ? res : ""].filter(Boolean).join(" / ") || null };
}
export function addNodeMetaAliases(metaMap: Record<string, LinkTestNodeMeta | undefined>, aliases: Array<unknown>, meta: LinkTestNodeMeta | undefined) {
  if (!meta) return;
  for (const raw of [...aliases, meta.label]) {
    const t = String(raw || "").trim();
    if (!t) continue;
    metaMap[t] = meta;
    const norm = normalizeLinkTestNodeKey(t);
    if (norm) metaMap[norm] = meta;
  }
}
export function addHostNodeMeta(metaMap: Record<string, LinkTestNodeMeta | undefined>, host: any | null | undefined, aliases: Array<unknown> = []) {
  const meta = hostNodeMeta(host), id = host?.id;
  if (meta) addNodeMetaAliases(metaMap, [...(id ? [`主机 #${id}`, translateText("主机 #{0}", [id]), `主机${id}`, String(id)] : []), ...hostAddressCandidates(host), ...aliases], meta);
}
export function addTunnelHostNodeMeta(metaMap: Record<string, LinkTestNodeMeta | undefined>, tunnel: any | null | undefined, hosts: any[] | undefined) {
  const hostById = new Map<number, any>((hosts || []).map((h) => [Number(h.id), h]));
  if (!tunnel) return hostById;
  const members = [...(tunnel.entryGroup?.members || []), ...(tunnel.exitGroup?.members || [])], extra = Array.isArray(tunnel.loadBalanceExits) ? tunnel.loadBalanceExits : [];
  const summaries = [...(tunnel.hopHosts || []), tunnel.entryHost, tunnel.exitHost, ...(tunnel.loadBalanceExitHosts || []), ...extra.map((e: any) => e?.host), ...members.map((m: any) => m?.host)];
  for (const s of summaries) {
    const id = Number(s?.id || 0);
    if (id <= 0) continue;
    const full = hostById.get(id), merged = { ...s, ...full };
    for (const f of ["geoCountryCode", "geoCountryName", "geoRegion", "geoEmoji"]) merged[f] = String(full?.[f] || "").trim() || s[f] || null;
    hostById.set(id, merged);
  }
  new Set<number>([Number(tunnel.entryHostId), Number(tunnel.exitHostId), ...(tunnel.hopHostIds || []), ...(tunnel.hops || []).map((h: any) => h.hostId), ...summaries.map((h: any) => Number(h?.id)), ...extra.map((e: any) => Number(e?.hostId)), ...members.map((m: any) => Number(m?.hostId))])
    .forEach((id) => { if (id > 0) addHostNodeMeta(metaMap, hostById.get(id)); });
  return hostById;
}
export function findHostByAddress(hosts: any[] | undefined, address: unknown) {
  const key = normalizeLinkTestNodeKey(String(address || "").replace(/^\[/, "").replace(/\]$/, ""));
  return key ? (hosts || []).find((h: any) => hostAddressCandidates(h).some((c) => normalizeLinkTestNodeKey(c) === key)) || null : null;
}
