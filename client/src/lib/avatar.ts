import { t } from "@/i18n";
import { AVATAR_MAX_BYTES, BUILTIN_AVATARS, builtinAvatarPath, builtinAvatarValue, getAvatarDataUrlByteLength, isValidAvatarValue, migrateLegacyAvatarValue, randomBuiltinAvatarValue } from "@shared/avatar";

export { BUILTIN_AVATARS, builtinAvatarPath, builtinAvatarValue, migrateLegacyAvatarValue, randomBuiltinAvatarValue };
export const avatarSrc = (value?: string | null, fallback?: string | number | null) => { const s = String(value || "").trim(); return s.startsWith("data:image/") && isValidAvatarValue(s) ? s : builtinAvatarPath(s, fallback); };
export const avatarInitial = (user?: { username?: string | null; name?: string | null } | null) => String(user?.name || user?.username || "U").trim().charAt(0).toUpperCase() || "U";
export function imageDataUrlSize(dataUrl: string) {
  const idx = dataUrl.indexOf(";base64,"); if (idx < 0) return new TextEncoder().encode(dataUrl).length;
  const b64 = dataUrl.slice(idx + 8).replace(/\s/g, ""); return Math.max(0, Math.floor((b64.length * 3) / 4) - (b64.endsWith("==") ? 2 : b64.endsWith("=") ? 1 : 0));
}
const readUrl = (file: File) => new Promise<string>((res, rej) => { const r = new FileReader(); r.onload = () => res(String(r.result || "")); r.onerror = () => rej(r.error || new Error(t("读取图片失败"))); r.readAsDataURL(file); });
const loadImg = (src: string) => new Promise<HTMLImageElement>((res, rej) => { const i = new Image(); i.onload = () => res(i); i.onerror = () => rej(new Error(t("图片解析失败"))); i.src = src; });

export async function compressImageFile(file: File, opts: { maxBytes: number; maxSide?: number; preferredType?: "image/webp" | "image/jpeg" | "image/png"; minQuality?: number }) {
  if (!file.type.startsWith("image/")) throw new Error(t("请选择图片文件"));
  const original = await readUrl(file), image = await loadImg(original);
  if (file.size <= opts.maxBytes && original.length <= opts.maxBytes * 1.5) return { dataUrl: original, size: file.size, width: image.naturalWidth, height: image.naturalHeight };
  let scale = Math.min(1, (opts.maxSide || 2560) / Math.max(image.naturalWidth, image.naturalHeight));
  const minQ = opts.minQuality ?? 0.58, outType = opts.preferredType || (file.type === "image/png" ? "image/png" : "image/jpeg");
  for (let attempt = 0; attempt < 8; attempt++) {
    const width = Math.max(1, Math.round(image.naturalWidth * scale)), height = Math.max(1, Math.round(image.naturalHeight * scale));
    const canvas = document.createElement("canvas"); canvas.width = width; canvas.height = height;
    const ctx = canvas.getContext("2d"); if (!ctx) throw new Error(t("浏览器不支持图片压缩"));
    ctx.drawImage(image, 0, 0, width, height);
    for (let q = 0.88; q >= minQ; q -= 0.08) { const dataUrl = canvas.toDataURL(outType, q), size = imageDataUrlSize(dataUrl); if (size <= opts.maxBytes) return { dataUrl, size, width, height }; }
    scale *= 0.82;
  }
  throw new Error(t("图片压缩后仍超过限制，请换一张更小的图片"));
}
export async function fileToImageDataUrl(file: File, maxBytes = AVATAR_MAX_BYTES) {
  if (!/^image\/(png|jpe?g|webp|gif)$/i.test(file.type)) throw new Error(t("仅支持 PNG、JPG、WebP 或 GIF 图片"));
  const original = await readUrl(file);
  if (file.size <= maxBytes && getAvatarDataUrlByteLength(original) <= maxBytes) return original;
  if (/image\/gif/i.test(file.type)) throw new Error(t("GIF 超过 50K，无法自动压缩"));
  try { return (await compressImageFile(file, { maxBytes, maxSide: 192, preferredType: file.type === "image/png" ? "image/png" : "image/jpeg", minQuality: 0.55 })).dataUrl; }
  catch { throw new Error(t("图片压缩后仍超过 50K")); }
}
