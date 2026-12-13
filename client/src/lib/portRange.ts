import { t as translateText } from "@/i18n";

export type PortRange = { start: number; end: number };
export type PortRangeValidationResult = { ok: true; start: number | null; end: number | null } | { ok: false; error: string };
export type HostPortPolicyView = { range: PortRange | null; allowlist: number[]; restricted: boolean; rangeText: string | null };

export function hostPrimaryIp(host: any): string {
  for (const raw of [host?.entryIp, host?.ipv4, host?.ip, host?.ipv6]) {
    const v = String(raw || "").trim();
    if (v && v !== "unknown") return v;
  }
  return "-";
}
export function parseValidPortRange(startRaw: unknown, endRaw: unknown): PortRange | null {
  if (startRaw == null || startRaw === "" || endRaw == null || endRaw === "") return null;
  const start = Number(startRaw), end = Number(endRaw);
  return Number.isInteger(start) && Number.isInteger(end) && start >= 1 && start <= 65535 && end >= 1 && end <= 65535 && start <= end ? { start, end } : null;
}
export function parsePortAllowlist(raw: unknown): number[] {
  return Array.from(new Set(String(raw || "").split(",").map((i) => Number(i.trim())).filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535))).sort((a, b) => a - b);
}
export function formatEffectivePortRange(resource: any, entryHosts: any[]): string {
  const own = parseValidPortRange(resource?.portRangeStart, resource?.portRangeEnd);
  const hostRanges = entryHosts.map((h) => parseValidPortRange(h?.portRangeStart, h?.portRangeEnd)).filter((r): r is PortRange => r !== null);
  const all = own ? [own, ...hostRanges] : hostRanges;
  if (!all.length) return translateText("不限制");
  const start = Math.max(...all.map((r) => r.start)), end = Math.min(...all.map((r) => r.end));
  if (start <= end) return `${start}-${end}`;
  return own ? `${own.start}-${own.end}` : Array.from(new Set(hostRanges.map((r) => `${r.start}-${r.end}`))).join(" / ");
}
export function validatePortRangeInputs(startText: string, endText: string): PortRangeValidationResult {
  const rs = startText.trim(), re = endText.trim();
  if (!rs && !re) return { ok: true, start: null, end: null };
  if (!rs || !re) return { ok: false, error: translateText("请同时填写端口区间的起始和结束值，或同时留空") };
  if (!/^\d+$/.test(rs) || !/^\d+$/.test(re)) return { ok: false, error: translateText("端口区间必须在 1-65535 之间") };
  const start = Number(rs), end = Number(re);
  if (!Number.isInteger(start) || start < 1 || start > 65535 || !Number.isInteger(end) || end < 1 || end > 65535) return { ok: false, error: translateText("端口区间必须在 1-65535 之间") };
  return start > end ? { ok: false, error: translateText("端口区间起始值不能大于结束值") } : { ok: true, start, end };
}
export function getHostPortPolicyView(host: any): HostPortPolicyView {
  const range = parseValidPortRange(host?.portRangeStart, host?.portRangeEnd), allowlist = parsePortAllowlist(host?.portAllowlist);
  const parts = [...(range ? [`${range.start}-${range.end}`] : []), ...(allowlist.length ? [allowlist.join(",")] : [])];
  return { range, allowlist, restricted: parts.length > 0, rangeText: parts.length ? parts.join(" + ") : null };
}
export function isPortInHostPolicy(port: number, policy: HostPortPolicyView): boolean {
  if (!policy.restricted) return true;
  return (policy.range !== null && port >= policy.range.start && port <= policy.range.end) || policy.allowlist.includes(port);
}
