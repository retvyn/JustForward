export type PanelBackendUrlAssessment =
  | { level: "ok"; hostname: string }
  | { level: "private"; hostname: string }
  | { level: "loopback"; hostname: string }
  | { level: "missing"; hostname: "" };

const normHost = (raw: string) => { const t = raw.trim().toLowerCase().replace(/\.+$/, ""); return t.startsWith("[") && t.endsWith("]") ? t.slice(1, -1) : t; };
const parseIpv4 = (h: string) => { const p = h.split("."); return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x) && Number(x) <= 255) ? p.map(Number) : null; };
const parseV4MappedV6 = (c: string): number[] | null => {
  if (!c.startsWith("::ffff:")) return null;
  const tail = c.slice(7);
  const dotted = parseIpv4(tail);
  if (dotted) return dotted;
  const hex = tail.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
  if (!hex) return null;
  const hi = parseInt(hex[1], 16), lo = parseInt(hex[2], 16);
  return [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
};
const isV4OctetsLoopback = (p: number[]) => p[0] === 127 || (p[0] === 0 && p[1] === 0 && p[2] === 0 && p[3] === 0);
const isV4OctetsPrivate = (p: number[]) => { const [a, b] = p; return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254); };
const isV4Private = (h: string) => { const p = parseIpv4(h); return p ? isV4OctetsPrivate(p) : false; };
const isV6Loopback = (h: string) => { const c = h.split("%", 1)[0]; const m = parseV4MappedV6(c); return c === "::1" || c === "::" || c === "0:0:0:0:0:0:0:1" || c === "0:0:0:0:0:0:0:0" || (m ? isV4OctetsLoopback(m) : false); };
const isV6Private = (h: string) => { const c = h.split("%", 1)[0]; const m = parseV4MappedV6(c); return c.includes(":") && (/^fe[89ab][0-9a-f]:/i.test(c) || /^f[cd][0-9a-f]{2}:/i.test(c) || (m ? isV4OctetsPrivate(m) : false)); };

export function sanitizeExternalHttpUrl(rawUrl: string | null | undefined): string | null {
  const v = String(rawUrl || "").trim();
  if (!v || /[\u0000-\u001f\u007f]/.test(v)) return null;
  try {
    const parsed = new URL(v);
    return parsed.protocol === "http:" || parsed.protocol === "https:" ? parsed.href : null;
  } catch { return null; }
}

export function sanitizeInternalRedirectPath(rawPath: string | null | undefined, fallback = "/"): string {
  const v = String(rawPath || "").trim();
  if (!v || !v.startsWith("/") || v.startsWith("//") || v.startsWith("/\\") || /[\u0000-\u001f\u007f]/.test(v)) return fallback;
  return v;
}

export function assessPanelBackendUrl(rawUrl: string | null | undefined): PanelBackendUrlAssessment {
  const safe = sanitizeExternalHttpUrl(rawUrl);
  if (!safe) return { level: "missing", hostname: "" };
  const hostname = normHost(new URL(safe).hostname);
  if (!hostname) return { level: "missing", hostname: "" };
  const v4 = parseIpv4(hostname);
  if (hostname === "localhost" || hostname.endsWith(".localhost") || hostname === "0.0.0.0" || (v4 && v4[0] === 127) || isV6Loopback(hostname)) return { level: "loopback", hostname };
  if (isV4Private(hostname) || isV6Private(hostname)) return { level: "private", hostname };
  return { level: "ok", hostname };
}
