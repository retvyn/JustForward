import { t as translateText } from "@/i18n";
import { formatBytes } from "@/lib/formatBytes";
export { formatBytes };

const AGENT_UPGRADE_TIMEOUT_MS = 10 * 60 * 1000, HOST_METRICS_CACHE_PREFIX = "justforward.hosts.metrics.", HOST_METRICS_CACHE_SIG_MAX = 512;
const HOST_METRICS_CACHE_SIGNATURES = new Map<string, string>();
const readJsonCache = <T,>(key: string, fb: T): T => { if (typeof window === "undefined") return fb; try { const r = window.localStorage.getItem(key); return r ? JSON.parse(r) as T : fb; } catch { return fb; } };
const writeJsonCache = (key: string, v: unknown) => { if (typeof window !== "undefined") try { window.localStorage.setItem(key, JSON.stringify(v)); } catch {} };
const hostMetricsCacheSignature = (metrics: any[]) => metrics.map((m) => (
  m && typeof m === "object"
    ? `${m.recordedAt ?? ""}|${m.networkRecordedAt ?? ""}|${m.cpuUsage ?? ""}|${m.memoryUsage ?? ""}|${m.memoryUsed ?? ""}|${m.networkIn ?? ""}|${m.networkOut ?? ""}|${m.networkSpeedIn ?? ""}|${m.networkSpeedOut ?? ""}|${m.uptime ?? ""}`
    : String(m ?? "")
)).join(";");

export const readCachedHostMetrics = (hostId: number | string) => { const m = readJsonCache<any[]>(`${HOST_METRICS_CACHE_PREFIX}${hostId}`, []); return Array.isArray(m) ? m.filter((x) => x && typeof x === "object" && !Array.isArray(x)) : []; };
export const writeCachedHostMetrics = (hostId: number | string, metrics: any[]) => {
  if (typeof window === "undefined") return;
  const key = `${HOST_METRICS_CACHE_PREFIX}${hostId}`, top = metrics.slice(0, 2), sig = hostMetricsCacheSignature(top);
  if (HOST_METRICS_CACHE_SIGNATURES.get(key) === sig) return;
  if (HOST_METRICS_CACHE_SIGNATURES.size >= HOST_METRICS_CACHE_SIG_MAX) HOST_METRICS_CACHE_SIGNATURES.clear();
  HOST_METRICS_CACHE_SIGNATURES.set(key, sig);
  writeJsonCache(key, top);
};
export const resetHostMetricsCacheDedupForTests = () => { HOST_METRICS_CACHE_SIGNATURES.clear(); };
export const metricUsageIndicatorClass = (isOnline: boolean) => (isOnline ? "bg-primary" : "bg-[var(--ink-faint)]");
export const formatNetworkSpeed = (v: number | null) => v === null ? "--/s" : `${formatBytes(v).replace(" ", "\u00a0")}/s`;
export const metricBytesOrNull = (v: unknown) => { const n = v == null ? Number.NaN : Number(v); return Number.isFinite(n) ? Math.max(0, n) : null; };
export function formatUptime(seconds: number | null | undefined): string {
  if (!seconds) return "-";
  const d = Math.floor(seconds / 86400), h = Math.floor((seconds % 86400) / 3600), m = Math.floor((seconds % 3600) / 60);
  return d > 0 ? translateText("{0}天 {1}小时", [d, h]) : h > 0 ? translateText("{0}小时 {1}分", [h, m]) : translateText("{0}分钟", [m]);
}
export function formatHostPortRange(host: any): string {
  const allow = String(host?.portAllowlist || "").trim(), range = host?.portRangeStart != null || host?.portRangeEnd != null ? `${host?.portRangeStart ?? 1}-${host?.portRangeEnd ?? 65535}` : "";
  return range && allow ? `${range} (+${allow})` : range || allow || translateText("不限");
}
export function compareVersions(a: string | null | undefined, b: string | null | undefined) {
  const splitVer = (r: string | null | undefined) => { const n = String(r || "").trim().replace(/^v/i, ""), i = n.indexOf("-"); return { c: (i >= 0 ? n.slice(0, i) : n).split(".").map((x) => Number.parseInt(x, 10) || 0), p: i >= 0 ? n.slice(i + 1) : "" }; };
  const va = splitVer(a), vb = splitVer(b);
  for (let i = 0; i < Math.max(va.c.length, vb.c.length); i++) { const d = (va.c[i] || 0) - (vb.c[i] || 0); if (d) return d > 0 ? 1 : -1; }
  return !va.p && !vb.p ? 0 : !va.p ? 1 : !vb.p ? -1 : va.p.localeCompare(vb.p, undefined, { numeric: true });
}
export const isAgentVersionBehind = (v: string | null | undefined, target: string | null | undefined) => Boolean(v && target && compareVersions(v, target) < 0);
export function isAgentUpgradeTimedOut(host: any) {
  if (!host?.agentUpgradeRequested || !host.agentUpgradeRequestedAt) return false;
  const ts = new Date(host.agentUpgradeRequestedAt).getTime();
  return Number.isFinite(ts) && Date.now() - ts > AGENT_UPGRADE_TIMEOUT_MS;
}
export function hostPrimaryAddressLines(host: any) {
  const entryIp = String(host?.entryIp || "").trim(); if (entryIp) return [{ label: translateText("入口"), value: entryIp }];
  if (host?.ipv4) return [{ label: "IPv4", value: host.ipv4 }];
  const ip = String(host?.ip || "").trim(); if (ip && ip !== "unknown" && !ip.includes(":")) return [{ label: "IP", value: host.ip }];
  return host?.ipv6 ? [{ label: "IPv6", value: host.ipv6 }] : [{ label: "IP", value: "-" }];
}
export function hostAddressText(host: any) {
  const parts = [host?.ipv4 ? `IPv4 ${host.ipv4}` : "", host?.ipv6 ? `IPv6 ${host.ipv6}` : ""].filter(Boolean);
  if (!parts.length && host?.ip && host.ip !== "unknown") parts.push(`IP ${host.ip}`);
  return parts.join("  /  ") || "-";
}
export const hostPrimaryAddressText = (host: any) => String(host?.entryIp || "").trim() || hostPrimaryAddressLines(host).map((r) => `${r.label} ${r.value}`).join("  /  ") || "-";
export const hostRegionText = (host: any) => [host?.geoCountryName || host?.geoCountryCode, host?.geoRegion].map((v) => String(v || "").trim()).filter(Boolean).join(" / ");

export function HostRegionBadge({ host, compact = false }: { host: any; compact?: boolean }) {
  const cc = String(host?.geoCountryCode || "").trim().toLowerCase(), flagUrl = /^[a-z]{2}$/.test(cc) ? `https://flagcdn.com/24x18/${cc}.png` : "", code = cc.toUpperCase(), region = hostRegionText(host), hasGeo = !!(flagUrl || region);
  return (
    <span className={`inline-flex min-w-0 max-w-full shrink items-center gap-1 text-muted-foreground ${hasGeo ? "" : "opacity-70"} ${compact ? "text-[11px]" : "text-xs"}`} title={hasGeo ? [code, region].filter(Boolean).join(" ") : translateText("地区获取中")}>
      {flagUrl && (<><img src={flagUrl} alt={code} loading="lazy" referrerPolicy="no-referrer" className={`${compact ? "h-3 w-4" : "h-3.5 w-5"} shrink-0 rounded-[2px] object-cover`} onError={(e) => { e.currentTarget.style.display = "none"; const fb = e.currentTarget.nextElementSibling as HTMLElement | null; if (fb) fb.style.display = "inline"; }} /><span className="hidden shrink-0 font-mono leading-none">{code}</span></>)}
      <span className="min-w-0 truncate">{region || translateText("地区获取中")}</span>
    </span>
  );
}
