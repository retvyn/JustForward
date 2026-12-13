import { t as translateText } from "@/i18n";

export type TextDownloadFile = { filename: string; content: string; mimeType?: string };
type DownloadLink = { href: string; download: string; rel: string; style: { display: string }; click: () => void };
export type FileDownloadMethod = "blob" | "data";
export type FileDownloadRuntime = {
  createBlob: (content: string, mimeType: string) => unknown;
  createObjectUrl: (blob: unknown) => string;
  revokeObjectUrl: (url: string) => void;
  createLink: () => DownloadLink;
  appendLink: (link: DownloadLink) => void;
  removeLink: (link: DownloadLink) => void;
  schedule: (callback: () => void, delayMs: number) => unknown;
};

export const DOWNLOAD_LINK_CLEANUP_DELAY_MS = 1_000;
export const DOWNLOAD_OBJECT_URL_REVOKE_DELAY_MS = 60_000;
export const MAX_DATA_URL_FALLBACK_LENGTH = 512 * 1024;
const UNSAFE_DOWNLOAD_MIMES = new Set(["text/html", "application/xhtml+xml", "image/svg+xml", "text/javascript", "application/javascript"]);
const safeRun = (fn: () => void) => { try { fn(); } catch {} };

function normalizeDownloadMimeType(mimeType: string) {
  const n = String(mimeType || "").trim();
  const base = n.split(";", 1)[0].trim().toLowerCase();
  if (UNSAFE_DOWNLOAD_MIMES.has(base)) return "application/octet-stream";
  return /^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*(?:;\s*charset=[a-z0-9._-]+)?$/i.test(n) ? n : "application/octet-stream";
}
export function sanitizeDownloadFilename(filename: string) {
  return String(filename || "").trim().replace(/[<>:"/\\|?*\u0000-\u001f]/g, "_").replace(/[. ]+$/g, "").slice(0, 180) || "justforward-download.txt";
}
function getBrowserRuntime(): FileDownloadRuntime {
  if (typeof document === "undefined" || !document.body) throw new Error(translateText("当前环境不支持浏览器文件下载"));
  return {
    createBlob: (c, m) => { if (typeof Blob === "undefined") throw new Error(translateText("当前浏览器不支持 Blob 文件下载")); return new Blob([c], { type: m }); },
    createObjectUrl: (b) => { if (typeof globalThis.URL?.createObjectURL !== "function") throw new Error(translateText("当前浏览器不支持 Blob 文件下载")); return globalThis.URL.createObjectURL(b as Blob); },
    revokeObjectUrl: (u) => globalThis.URL?.revokeObjectURL?.(u),
    createLink: () => document.createElement("a"),
    appendLink: (l) => document.body.appendChild(l as HTMLAnchorElement),
    removeLink: (l) => (l as HTMLAnchorElement).remove(),
    schedule: (cb, ms) => globalThis.setTimeout(cb, ms),
  };
}
function triggerLink(rt: FileDownloadRuntime, href: string, filename: string) {
  const link = rt.createLink();
  link.href = href; link.download = filename; link.rel = "noopener"; link.style.display = "none";
  rt.appendLink(link);
  try { link.click(); } catch (e) { safeRun(() => rt.removeLink(link)); throw e; }
  safeRun(() => rt.schedule(() => safeRun(() => rt.removeLink(link)), DOWNLOAD_LINK_CLEANUP_DELAY_MS));
}
function triggerObjectUrl(rt: FileDownloadRuntime, blob: unknown, filename: string) {
  let url = "";
  try { url = rt.createObjectUrl(blob); triggerLink(rt, url, filename); safeRun(() => rt.schedule(() => safeRun(() => rt.revokeObjectUrl(url)), DOWNLOAD_OBJECT_URL_REVOKE_DELAY_MS)); }
  catch (e) { if (url) safeRun(() => rt.revokeObjectUrl(url)); throw e; }
}
export function downloadTextFile(filename: string, content: string, mimeType = "text/plain;charset=utf-8", injectedRuntime?: FileDownloadRuntime): FileDownloadMethod {
  const rt = injectedRuntime || getBrowserRuntime(), safeName = sanitizeDownloadFilename(filename), safeMime = normalizeDownloadMimeType(mimeType);
  try { triggerObjectUrl(rt, rt.createBlob(content, safeMime), safeName); return "blob"; } catch {}
  try {
    if (content.length > MAX_DATA_URL_FALLBACK_LENGTH) throw new Error(translateText("文件过大，无法使用兼容下载"));
    triggerLink(rt, `data:${safeMime},${encodeURIComponent(content)}`, safeName);
    return "data";
  } catch { throw new Error(translateText("浏览器未能保存文件，请检查下载权限后重试")); }
}
export function downloadBlobFile(filename: string, blob: Blob, injectedRuntime?: FileDownloadRuntime) {
  try { triggerObjectUrl(injectedRuntime || getBrowserRuntime(), blob, sanitizeDownloadFilename(filename)); }
  catch { throw new Error(translateText("浏览器未能保存文件，请检查下载权限后重试")); }
}
