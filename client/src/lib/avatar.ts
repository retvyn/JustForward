import { t as translateText } from "@/i18n";
import {
  AVATAR_MAX_BYTES, BUILTIN_AVATARS, IDENTICON_AVATAR_PREFIX, builtinAvatarPath, builtinAvatarValue,
  getAvatarDataUrlByteLength, identiconAvatarValue, identiconDataUrl, isAvataaarsValue, isIdenticonAvatarValue,
  isMultiavatarValue, isValidAvatarValue, migrateLegacyAvatarValue, randomBuiltinAvatarValue,
} from "@shared/avatar";

export {
  AVATAR_MAX_BYTES, BUILTIN_AVATARS, IDENTICON_AVATAR_PREFIX, builtinAvatarPath, builtinAvatarValue,
  getAvatarDataUrlByteLength, identiconAvatarValue, identiconDataUrl, isAvataaarsValue, isIdenticonAvatarValue,
  isMultiavatarValue, isValidAvatarValue, migrateLegacyAvatarValue, randomBuiltinAvatarValue,
};

export function avatarSrc(value?: string | null, fallback?: string | number | null) {
  const text = String(value || "").trim();
  return text.startsWith("data:image/") && isValidAvatarValue(text) ? text : builtinAvatarPath(text, fallback);
}
export const avatarInitial = (user?: { username?: string | null; name?: string | null } | null) =>
  String(user?.name || user?.username || "U").trim().charAt(0).toUpperCase() || "U";

export async function fileToImageDataUrl(file: File, maxBytes = AVATAR_MAX_BYTES) {
  if (!/^image\/(png|jpe?g|webp|gif)$/i.test(file.type)) throw new Error(translateText("仅支持 PNG、JPG、WebP 或 GIF 图片"));
  const original = await new Promise<string>((res, rej) => { const r = new FileReader(); r.onload = () => res(String(r.result || "")); r.onerror = () => rej(r.error || new Error("read failed")); r.readAsDataURL(file); });
  if (file.size <= maxBytes && getAvatarDataUrlByteLength(original) <= maxBytes) return original;
  if (/image\/gif/i.test(file.type)) throw new Error(translateText("GIF 超过 50K，无法自动压缩"));
  const image = await new Promise<HTMLImageElement>((res, rej) => { const i = new Image(); i.onload = () => res(i); i.onerror = () => rej(new Error("image load failed")); i.src = original; });
  let maxSide = 192, quality = 0.86;
  const outputType = file.type === "image/png" ? "image/png" : "image/jpeg";
  for (let attempt = 0; attempt < 18; attempt++) {
    const ratio = Math.min(1, maxSide / Math.max(image.width, image.height));
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(32, Math.round(image.width * ratio));
    canvas.height = Math.max(32, Math.round(image.height * ratio));
    const ctx = canvas.getContext("2d"); if (!ctx) break;
    ctx.clearRect(0, 0, canvas.width, canvas.height); ctx.drawImage(image, 0, 0, canvas.width, canvas.height);
    const next = canvas.toDataURL(outputType, quality);
    if (getAvatarDataUrlByteLength(next) <= maxBytes) return next;
    if (quality > 0.55) quality -= 0.08; else maxSide = Math.max(48, Math.floor(maxSide * 0.82));
  }
  throw new Error(translateText("图片压缩后仍超过 50K"));
}
