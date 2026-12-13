import { t as translateText } from "@/i18n";

export function formatAddressWithPort(address: string, port: number | string): string {
  const value = String(address || "").trim();
  if (!value) return "";
  if (value.startsWith("[") && value.endsWith("]")) {
    return `${value}:${port}`;
  }
  if (value.includes(":")) {
    return `[${value}]:${port}`;
  }
  return `${value}:${port}`;
}

export function isValidRuleTargetHost(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return false;
  if (trimmed.includes(":")) return /^[a-fA-F0-9:.]+$/.test(trimmed);
  if (/^\d+(?:\.\d+){3}$/.test(trimmed)) return trimmed.split(".").every((o) => Number(o) <= 255);
  return /^[a-zA-Z0-9]([a-zA-Z0-9\-_.]*[a-zA-Z0-9])?$/.test(trimmed);
}

/**
 * Parse one `host:port` or `[ipv6]:port` target line.
 * Unbracketed IPv6 literals contain multiple colons and are explicitly rejected
 * instead of misinterpreting the last hextet as a TCP/UDP port.
 */
export function splitRuleTargetLine(
  line: string,
): { targetIp: string; targetPort: number } | { error: string } | null {
  const value = line.trim();
  if (!value) return null;

  if (value.startsWith("[")) {
    const end = value.indexOf("]");
    if (end > 1 && value[end + 1] === ":") {
      const targetIp = value.slice(1, end).trim();
      const portText = value.slice(end + 2).trim();
      if (!targetIp) return { error: translateText("IPv6 地址请使用 [地址]:端口 格式") };
      if (!/^\d+$/.test(portText)) return { error: translateText("端口必须在 1-65535 之间") };
      return { targetIp, targetPort: Number(portText) };
    }
    return { error: translateText("IPv6 地址请使用 [地址]:端口 格式") };
  }

  const firstColon = value.indexOf(":");
  const lastColon = value.lastIndexOf(":");
  if (firstColon !== lastColon) {
    return { error: translateText("IPv6 地址请使用 [地址]:端口 格式") };
  }
  if (lastColon <= 0 || lastColon === value.length - 1) {
    return { error: translateText("请按 地址:端口 格式填写") };
  }

  const targetIp = value.slice(0, lastColon).trim();
  const portText = value.slice(lastColon + 1).trim();
  if (!/^\d+$/.test(portText)) {
    return { error: translateText("端口必须在 1-65535 之间") };
  }
  return { targetIp, targetPort: Number(portText) };
}
