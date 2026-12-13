import { normalizeHostIp } from "./hostAddresses";

export type ForwardGroupRecordType = "A" | "AAAA" | "BOTH" | "CNAME";
export const normalizeForwardGroupRecordType = (value: unknown): ForwardGroupRecordType => {
  const t = String(value || "A").trim().toUpperCase();
  return t === "AAAA" || t === "BOTH" || t === "CNAME" ? t : "A";
};
export const splitForwardGroupDdnsValues = (value: string): string[] =>
  [...new Set(value.split(",").map((i) => i.trim()).filter(Boolean))];

export function forwardGroupDdnsHostValue(host: any, recordType: ForwardGroupRecordType): string {
  const unbracket = (v: unknown) => String(v || "").trim().replace(/^\[([^\]]+)\]$/, "$1");
  const manual = unbracket(host?.entryIp);
  if (recordType === "CNAME") {
    if (manual && !normalizeHostIp(manual, "ipv4") && !normalizeHostIp(manual, "ipv6")) return manual;
    return host?.ddnsEnabled ? String(host?.ddnsDomain || "").trim() : "";
  }
  const families = recordType === "BOTH" ? (["ipv4", "ipv6"] as const) : ([recordType === "AAAA" ? "ipv6" : "ipv4"] as const);
  return families.map((f) => normalizeHostIp(manual, f) || normalizeHostIp(unbracket(host?.[f]), f) || normalizeHostIp(unbracket(host?.ip), f)).filter(Boolean).join(",");
}
