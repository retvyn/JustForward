import { t } from "@/i18n";

export type TextDownloadFile = { filename: string; content: string; mimeType?: string };
type Link = { href: string; download: string; rel: string; style: { display: string }; click: () => void };
type Runtime = { createBlob: (c: string, m: string) => unknown; createObjectUrl: (b: unknown) => string; revokeObjectUrl: (u: string) => void; createLink: () => Link; appendLink: (l: Link) => void; removeLink: (l: Link) => void; schedule: (cb: () => void, ms: number) => unknown };

export const MAX_DATA_URL_FALLBACK_LENGTH = 512 * 1024;
const UNSAFE_MIMES = new Set(["text/html", "application/xhtml+xml", "image/svg+xml", "text/javascript", "application/javascript"]);
const safe = (fn: () => void) => { try { fn(); } catch {} };
const normMime = (m: string) => { const n = String(m || "").trim(); return UNSAFE_MIMES.has(n.split(";", 1)[0].trim().toLowerCase()) ? "application/octet-stream" : /^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*(?:;\s*charset=[a-z0-9._-]+)?$/i.test(n) ? n : "application/octet-stream"; };
export const sanitizeDownloadFilename = (name: string) => String(name || "").trim().replace(/[<>:"/\\|?*\u0000-\u001f]/g, "_").replace(/[. ]+$/g, "").slice(0, 180) || "justforward-download.txt";

function browserRuntime(): Runtime {
  if (typeof document === "undefined" || !document.body) throw new Error(t("当前环境不支持浏览器文件下载"));
  return {
    createBlob: (c, m) => { if (typeof Blob === "undefined") throw new Error(t("当前浏览器不支持 Blob 文件下载")); return new Blob([c], { type: m }); },
    createObjectUrl: (b) => { if (typeof globalThis.URL?.createObjectURL !== "function") throw new Error(t("当前浏览器不支持 Blob 文件下载")); return globalThis.URL.createObjectURL(b as Blob); },
    revokeObjectUrl: (u) => globalThis.URL?.revokeObjectURL?.(u),
    createLink: () => document.createElement("a"), appendLink: (l) => document.body.appendChild(l as HTMLAnchorElement),
    removeLink: (l) => (l as HTMLAnchorElement).remove(), schedule: (cb, ms) => globalThis.setTimeout(cb, ms),
  };
}
function triggerLink(rt: Runtime, href: string, filename: string) {
  const link = rt.createLink(); link.href = href; link.download = filename; link.rel = "noopener"; link.style.display = "none"; rt.appendLink(link);
  try { link.click(); } catch (e) { safe(() => rt.removeLink(link)); throw e; }
  safe(() => rt.schedule(() => safe(() => rt.removeLink(link)), 1_000));
}
export function downloadTextFile(filename: string, content: string, mimeType = "text/plain;charset=utf-8", injectedRuntime?: Runtime): "blob" | "data" {
  const rt = injectedRuntime || browserRuntime(), name = sanitizeDownloadFilename(filename), mime = normMime(mimeType);
  try {
    let url = "";
    try { url = rt.createObjectUrl(rt.createBlob(content, mime)); triggerLink(rt, url, name); safe(() => rt.schedule(() => safe(() => rt.revokeObjectUrl(url)), 60_000)); return "blob"; }
    catch (e) { if (url) safe(() => rt.revokeObjectUrl(url)); throw e; }
  } catch {}
  try { if (content.length > MAX_DATA_URL_FALLBACK_LENGTH) throw new Error(t("文件过大，无法使用兼容下载")); triggerLink(rt, `data:${mime},${encodeURIComponent(content)}`, name); return "data"; }
  catch { throw new Error(t("浏览器未能保存文件，请检查下载权限后重试")); }
}
