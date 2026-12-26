import { t } from "@/i18n";

type PortRange = { start: number; end: number };
type PolicyView = { range: PortRange | null; allowlist: number[]; restricted: boolean; rangeText: string | null };

export const hostPrimaryIp = (h: any) => [h?.entryIp, h?.ipv4, h?.ip, h?.ipv6].map((v) => String(v || "").trim()).find((v) => v && v !== "unknown") || "-";
export function parseValidPortRange(startRaw: unknown, endRaw: unknown): PortRange | null {
  if (startRaw == null || startRaw === "" || endRaw == null || endRaw === "") return null;
  const start = Number(startRaw), end = Number(endRaw);
  return Number.isInteger(start) && Number.isInteger(end) && start >= 1 && start <= 65535 && end >= 1 && end <= 65535 && start <= end ? { start, end } : null;
}
export function formatEffectivePortRange(resource: any, entryHosts: any[]): string {
  const own = parseValidPortRange(resource?.portRangeStart, resource?.portRangeEnd), hostRanges = entryHosts.map((h) => parseValidPortRange(h?.portRangeStart, h?.portRangeEnd)).filter((r): r is PortRange => r !== null);
  const all = own ? [own, ...hostRanges] : hostRanges; if (!all.length) return t("不限制");
  const start = Math.max(...all.map((r) => r.start)), end = Math.min(...all.map((r) => r.end));
  return start <= end ? `${start}-${end}` : own ? `${own.start}-${own.end}` : Array.from(new Set(hostRanges.map((r) => `${r.start}-${r.end}`))).join(" / ");
}
export function validatePortRangeInputs(startText: string, endText: string): { ok: true; start: number | null; end: number | null } | { ok: false; error: string } {
  const rs = startText.trim(), re = endText.trim();
  if (!rs && !re) return { ok: true, start: null, end: null };
  if (!rs || !re) return { ok: false, error: t("请同时填写端口区间的起始和结束值，或同时留空") };
  const start = /^\d+$/.test(rs) ? Number(rs) : 0, end = /^\d+$/.test(re) ? Number(re) : 0;
  if (!Number.isInteger(start) || start < 1 || start > 65535 || !Number.isInteger(end) || end < 1 || end > 65535) return { ok: false, error: t("端口区间必须在 1-65535 之间") };
  return start > end ? { ok: false, error: t("端口区间起始值不能大于结束值") } : { ok: true, start, end };
}
export function getHostPortPolicyView(host: any): PolicyView {
  const range = parseValidPortRange(host?.portRangeStart, host?.portRangeEnd);
  const allowlist = Array.from(new Set(String(host?.portAllowlist || "").split(",").map((i) => Number(i.trim())).filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535))).sort((a, b) => a - b);
  const parts = [...(range ? [`${range.start}-${range.end}`] : []), ...(allowlist.length ? [allowlist.join(",")] : [])];
  return { range, allowlist, restricted: parts.length > 0, rangeText: parts.length ? parts.join(" + ") : null };
}
export const isPortInHostPolicy = (port: number, policy: PolicyView) => !policy.restricted || (policy.range !== null && port >= policy.range.start && port <= policy.range.end) || policy.allowlist.includes(port);
