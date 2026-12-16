import { lookup } from "dns/promises";
import { isIP } from "net";

type SafeOutboundOptions = { allowPrivate?: boolean; purpose?: string };
const blockedHostError = (purpose: string, host: string) => new Error(`${purpose} 不允许访问受限地址 ${host}`);
const normalizeHost = (host: string) => String(host || "").trim().replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();

function isRestrictedIPv4(value: string, allowPrivate: boolean) {
  const p = value.split(".").map(Number);
  if (p.length !== 4 || p.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return true;
  const [a, b, c] = p;
  if (a === 0 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 192 && (b === 0 || b === 2)) || (a === 192 && b === 88 && c === 99) || (a === 198 && (b === 18 || b === 19 || b === 51)) || (a === 203 && b === 0 && c === 113)) return true;
  return !allowPrivate && (a === 10 || (a === 100 && b >= 64 && b <= 127) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168));
}

function parseIPv6Groups(raw: string): number[] | null {
  const s = raw.split("%")[0].trim().toLowerCase();
  if (!s) return null;
  const parts = s.split("::");
  if (parts.length > 2) return null;
  const parseSeg = (seg: string): number[] | null => {
    if (!seg) return [];
    const tokens = seg.split(":"), out: number[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const t = tokens[i];
      if (!t) return null;
      if (t.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const o = t.split(".").map(Number);
        if (o.length !== 4 || o.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return null;
        out.push((o[0] << 8) | o[1], (o[2] << 8) | o[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(t)) return null;
        out.push(Number.parseInt(t, 16));
      }
    }
    return out;
  };
  const head = parseSeg(parts[0]);
  if (!head) return null;
  if (parts.length === 1) return head.length === 8 ? head : null;
  const tail = parseSeg(parts[1]);
  if (!tail || head.length + tail.length >= 8) return null;
  return [...head, ...Array<number>(8 - head.length - tail.length).fill(0), ...tail];
}

const groupsToIPv4 = (hi: number, lo: number) => `${(hi >>> 8) & 0xff}.${hi & 0xff}.${(lo >>> 8) & 0xff}.${lo & 0xff}`;

function isRestrictedIPv6(value: string, allowPrivate: boolean) {
  const g = parseIPv6Groups(value);
  if (!g) return true;
  const [g0, g1, g2, g3, g4, g5, g6, g7] = g;
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && (g7 === 0 || g7 === 1)) return true;
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && ((g4 === 0 && g5 === 0xffff) || (g4 === 0xffff && g5 === 0) || (g4 === 0 && g5 === 0))) return isRestrictedIPv4(groupsToIPv4(g6, g7), allowPrivate);
  if (g0 === 0x0064 && g1 === 0xff9b) {
    if (g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return isRestrictedIPv4(groupsToIPv4(g6, g7), allowPrivate);
    if (g2 === 0x0001) return true;
  }
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;
  if (g0 === 0x2001 && (g1 === 0x0000 || g1 === 0x0db8 || (g1 === 0x0002 && g2 === 0x0000) || (g1 & 0xfff0) === 0x0010 || (g1 & 0xfff0) === 0x0020)) return true;
  if (g0 === 0x2002) return isRestrictedIPv4(groupsToIPv4(g1, g2), allowPrivate);
  if ((g0 & 0xffc0) === 0xfe80 || (g0 & 0xffc0) === 0xfec0 || (g0 & 0xff00) === 0xff00) return true;
  return (g0 & 0xfe00) === 0xfc00 ? !allowPrivate : false;
}

export function isRestrictedIp(value: string, allowPrivate = false) {
  const ip = String(value || "").trim().replace(/^\[|\]$/g, "").split("%")[0], v = isIP(ip);
  return v === 4 ? isRestrictedIPv4(ip, allowPrivate) : v === 6 ? isRestrictedIPv6(ip, allowPrivate) : true;
}

const SSRF_DNS_TIMEOUT_MS = 8_000;

export async function assertSafeOutboundHost(rawHost: string, options: SafeOutboundOptions = {}) {
  const purpose = options.purpose || "此请求", host = normalizeHost(rawHost), allowPrivate = options.allowPrivate === true;
  if (!host || host.length > 253 || host.includes("%") || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) throw blockedHostError(purpose, host || "-");
  if (isIP(host)) { if (isRestrictedIp(host, allowPrivate)) throw blockedHostError(purpose, host); return; }
  let records: Array<{ address: string }>;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    records = await Promise.race([
      lookup(host, { all: true, verbatim: true }),
      new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error("DNS timeout")), SSRF_DNS_TIMEOUT_MS); timer.unref?.(); }),
    ]);
  } catch {
    throw new Error(`${purpose} 无法解析目标地址 ${host}`);
  } finally {
    if (timer) clearTimeout(timer);
  }
  if (!records.length || records.some((r) => isRestrictedIp(r.address, allowPrivate))) throw blockedHostError(purpose, host);
}

export async function assertSafeOutboundUrl(rawUrl: string, options: SafeOutboundOptions = {}) {
  const p = options.purpose || "此请求";
  let url: URL;
  try { url = new URL(String(rawUrl || "").trim()); } catch { throw new Error(`${p} 地址无效`); }
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error(`${p} 仅支持 HTTP/HTTPS 地址`);
  if (url.username || url.password) throw new Error(`${p} 不允许 URL 内嵌账号信息`);
  await assertSafeOutboundHost(url.hostname, options);
  return url;
}
