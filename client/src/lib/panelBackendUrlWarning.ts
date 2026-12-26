const normHost = (r: string) => { const t = r.trim().toLowerCase().replace(/\.+$/, ""); return t.startsWith("[") && t.endsWith("]") ? t.slice(1, -1) : t; };
const parseV4 = (h: string) => { const p = h.split("."); return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x) && Number(x) <= 255) ? p.map(Number) : null; };
const parseMapped = (c: string): number[] | null => {
  if (!c.startsWith("::ffff:")) return null;
  const tail = c.slice(7), dot = parseV4(tail); if (dot) return dot;
  const hex = tail.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i); if (!hex) return null;
  const hi = parseInt(hex[1], 16), lo = parseInt(hex[2], 16); return [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
};
const v4Loop = (p: number[]) => p[0] === 127 || (p[0] === 0 && p[1] === 0 && p[2] === 0 && p[3] === 0);
const v4Priv = ([a, b]: number[]) => a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254);

export function sanitizeExternalHttpUrl(rawUrl: string | null | undefined): string | null {
  const v = String(rawUrl || "").trim(); if (!v || /[\u0000-\u001f\u007f]/.test(v)) return null;
  try { const u = new URL(v); return u.protocol === "http:" || u.protocol === "https:" ? u.href : null; } catch { return null; }
}
export function sanitizeInternalRedirectPath(rawPath: string | null | undefined, fallback = "/"): string {
  const v = String(rawPath || "").trim();
  return !v || !v.startsWith("/") || v.startsWith("//") || v.startsWith("/\\") || /[\u0000-\u001f\u007f]/.test(v) ? fallback : v;
}
export function assessPanelBackendUrl(rawUrl: string | null | undefined): { level: "ok" | "private" | "loopback"; hostname: string } | { level: "missing"; hostname: "" } {
  const safe = sanitizeExternalHttpUrl(rawUrl); if (!safe) return { level: "missing", hostname: "" };
  const hostname = normHost(new URL(safe).hostname); if (!hostname) return { level: "missing", hostname: "" };
  const v4 = parseV4(hostname), c = hostname.split("%", 1)[0], m = parseMapped(c);
  if (hostname === "localhost" || hostname.endsWith(".localhost") || hostname === "0.0.0.0" || (v4 && v4Loop(v4)) || c === "::1" || c === "::" || c === "0:0:0:0:0:0:0:1" || c === "0:0:0:0:0:0:0:0" || (m && v4Loop(m))) return { level: "loopback", hostname };
  if ((v4 && v4Priv(v4)) || (c.includes(":") && (/^fe[89ab][0-9a-f]:/i.test(c) || /^f[cd][0-9a-f]{2}:/i.test(c) || (m && v4Priv(m))))) return { level: "private", hostname };
  return { level: "ok", hostname };
}
