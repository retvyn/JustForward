import { t as translateText } from "@/i18n";
export type CompressedImageResult = { dataUrl: string; size: number; width: number; height: number };

export function imageDataUrlSize(dataUrl: string) {
  const idx = dataUrl.indexOf(";base64,");
  if (idx < 0) return new TextEncoder().encode(dataUrl).length;
  const b64 = dataUrl.slice(idx + 8).replace(/\s/g, "");
  return Math.max(0, Math.floor((b64.length * 3) / 4) - (b64.endsWith("==") ? 2 : b64.endsWith("=") ? 1 : 0));
}

export async function compressImageFile(file: File, options: { maxBytes: number; maxSide?: number; preferredType?: "image/webp" | "image/jpeg" | "image/png"; minQuality?: number }): Promise<CompressedImageResult> {
  if (!file.type.startsWith("image/")) throw new Error(translateText("请选择图片文件"));
  const original = await new Promise<string>((res, rej) => { const r = new FileReader(); r.onload = () => res(String(r.result || "")); r.onerror = () => rej(r.error || new Error(translateText("读取图片失败"))); r.readAsDataURL(file); });
  const image = await new Promise<HTMLImageElement>((res, rej) => { const i = new Image(); i.onload = () => res(i); i.onerror = () => rej(new Error(translateText("图片解析失败"))); i.src = original; });
  if (file.size <= options.maxBytes && original.length <= options.maxBytes * 1.5) return { dataUrl: original, size: file.size, width: image.naturalWidth, height: image.naturalHeight };
  let scale = Math.min(1, (options.maxSide || 2560) / Math.max(image.naturalWidth, image.naturalHeight));
  const minQ = options.minQuality ?? 0.58, outType = options.preferredType || (file.type === "image/png" ? "image/png" : "image/jpeg");
  for (let attempt = 0; attempt < 8; attempt++) {
    const width = Math.max(1, Math.round(image.naturalWidth * scale)), height = Math.max(1, Math.round(image.naturalHeight * scale));
    const canvas = document.createElement("canvas"); canvas.width = width; canvas.height = height;
    const ctx = canvas.getContext("2d"); if (!ctx) throw new Error(translateText("浏览器不支持图片压缩"));
    ctx.drawImage(image, 0, 0, width, height);
    for (let q = 0.88; q >= minQ; q -= 0.08) {
      const dataUrl = canvas.toDataURL(outType, q), size = imageDataUrlSize(dataUrl);
      if (size <= options.maxBytes) return { dataUrl, size, width, height };
    }
    scale *= 0.82;
  }
  throw new Error(translateText("图片压缩后仍超过限制，请换一张更小的图片"));
}
