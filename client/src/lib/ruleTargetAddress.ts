import { t as translateText } from "@/i18n";

export function formatAddressWithPort(address: string, port: number | string): string {
  const v = String(address || "").trim();
  if (!v) return "";
  return v.startsWith("[") && v.endsWith("]") ? `${v}:${port}` : v.includes(":") ? `[${v}]:${port}` : `${v}:${port}`;
}

export function isValidRuleTargetHost(value: string): boolean {
  const v = value.trim();
  if (!v) return false;
  if (v.includes(":")) return /^[a-fA-F0-9:.]+$/.test(v);
  if (/^\d+(?:\.\d+){3}$/.test(v)) return v.split(".").every((o) => Number(o) <= 255);
  return /^[a-zA-Z0-9]([a-zA-Z0-9\-_.]*[a-zA-Z0-9])?$/.test(v);
}

export function splitRuleTargetLine(line: string): { targetIp: string; targetPort: number } | { error: string } | null {
  const v = line.trim();
  if (!v) return null;
  if (v.startsWith("[")) {
    const end = v.indexOf("]");
    if (end > 1 && v[end + 1] === ":") {
      const targetIp = v.slice(1, end).trim(), portText = v.slice(end + 2).trim();
      if (!targetIp) return { error: translateText("IPv6 地址请使用 [地址]:端口 格式") };
      return /^\d+$/.test(portText) ? { targetIp, targetPort: Number(portText) } : { error: translateText("端口必须在 1-65535 之间") };
    }
    return { error: translateText("IPv6 地址请使用 [地址]:端口 格式") };
  }
  const first = v.indexOf(":"), last = v.lastIndexOf(":");
  if (first !== last) return { error: translateText("IPv6 地址请使用 [地址]:端口 格式") };
  if (last <= 0 || last === v.length - 1) return { error: translateText("请按 地址:端口 格式填写") };
  const targetIp = v.slice(0, last).trim(), portText = v.slice(last + 1).trim();
  return /^\d+$/.test(portText) ? { targetIp, targetPort: Number(portText) } : { error: translateText("端口必须在 1-65535 之间") };
}
