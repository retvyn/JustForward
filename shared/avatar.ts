export const AVATAR_MAX_BYTES = 50 * 1024;
export const BRAND_LOGO_MAX_BYTES = 100 * 1024;
export const AVATAR_DAILY_CHANGE_LIMIT = 3;
export const AVATAR_RANDOM_WINDOW_MS = 60 * 1000;
export const AVATAR_RANDOM_WINDOW_LIMIT = 10;

const IDS = ["grid-01", "grid-02", "grid-03", "grid-04", "grid-05", "grid-06", "grid-07", "grid-08", "grid-09", "grid-10", "grid-11", "grid-12", "grid-13", "grid-14", "grid-15", "grid-16", "grid-17", "grid-18", "grid-19", "grid-20"] as const;
export type BuiltinAvatarId = (typeof IDS)[number];
export const BUILTIN_AVATARS = IDS.map((id, i) => ({ id, name: `像素头像 #${i + 1}`, nameEn: `Identicon #${i + 1}` })) as ReadonlyArray<{ readonly id: BuiltinAvatarId; readonly name: string; readonly nameEn: string }>;

const PALETTE = ["#171717", "#262626", "#333333", "#404040", "#525252"] as const;
const IDENTICON_RE = /^identicon:([a-zA-Z0-9_-]{1,64})$/;
const LEGACY_RE = /^(?:avataaars|multiavatar|preset):([a-z0-9_-]{1,80})$/i;
const IMAGE_DATA_URL_RE = /^data:image\/(png|jpe?g|webp|gif);base64,/i;
const PRESET_SET = new Set<string>(IDS.map((id) => `builtin:${id}`));

function fnv1a32(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) h = Math.imul(h ^ input.charCodeAt(i), 16777619);
  return h >>> 0;
}
export function renderIdenticonSvg(seed: string): string {
  const norm = String(seed || "justforward").trim() || "justforward";
  const fg = PALETTE[fnv1a32(norm) % PALETTE.length], grid = fnv1a32(`${norm}#grid`);
  const half = Array.from({ length: 5 }, (_, r) => Array.from({ length: 3 }, (_, c) => ((grid >>> (r * 3 + c)) & 1) === 1));
  const lit = () => half.reduce((s, row) => s + (row[0] ? 2 : 0) + (row[1] ? 2 : 0) + (row[2] ? 1 : 0), 0);
  for (const [r, c] of [[1, 1], [2, 2], [3, 1], [2, 0], [0, 2]] as const) { if (lit() >= 4) break; half[r][c] = true; }
  const rects: string[] = [];
  for (let r = 0; r < 5; r++) for (let c = 0; c < 5; c++) if (half[r][c < 3 ? c : 4 - c]) rects.push(`<rect x="${5 + c * 10}" y="${5 + r * 10}" width="10" height="10"/>`);
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 60 60" shape-rendering="crispEdges"><rect width="60" height="60" fill="#f2f2f2"/><g fill="${fg}">${rects.join("")}</g></svg>`;
}

const normSeed = (seed: string) => String(seed || "").trim().toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 80);
const svgUrl = (seed: string) => `data:image/svg+xml;utf8,${encodeURIComponent(renderIdenticonSvg(seed))}`;
export const isIdenticonAvatarValue = (value?: string | null) => IDENTICON_RE.test(String(value || "").trim());
export const builtinAvatarValue = (id: BuiltinAvatarId) => `builtin:${id}`;
export const isBuiltinAvatarValue = (value?: string | null) => isIdenticonAvatarValue(value) || PRESET_SET.has(String(value || "").trim());
export const builtinAvatarForSeed = (seed: string | number) => builtinAvatarValue(IDS[fnv1a32(String(seed)) % IDS.length]);

function randomHex10(): string {
  if (typeof globalThis.crypto?.getRandomValues === "function") {
    const b = new Uint8Array(5);
    globalThis.crypto.getRandomValues(b);
    return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  }
  return Array.from({ length: 10 }, () => Math.floor(Math.random() * 16).toString(16)).join("");
}
export function randomBuiltinAvatarValue(exclude?: string | null) {
  let c = `identicon:${randomHex10()}`;
  while (c === exclude) c = `identicon:${randomHex10()}`;
  return c;
}
function avatarSeed(value?: string | null, fallback?: string | number | null) {
  const t = String(value || "").trim(), im = IDENTICON_RE.exec(t) ?? LEGACY_RE.exec(t);
  if (im) return im[1];
  return PRESET_SET.has(t) ? t.slice(8) : normSeed(String(fallback || "justforward")) || "justforward";
}
export function builtinAvatarPath(value?: string | null, fallback?: string | number | null) {
  const t = String(value || "").trim(), im = IDENTICON_RE.exec(t);
  return svgUrl(im ? im[1] : (PRESET_SET.has(t) ? t : builtinAvatarForSeed(avatarSeed(t, fallback))).slice(8));
}
export function getAvatarDataUrlByteLength(value: string) {
  const t = String(value || ""), idx = t.indexOf(";base64,");
  if (idx < 0) return new TextEncoder().encode(t).length;
  const b64 = t.slice(idx + 8).replace(/\s/g, "");
  return Math.floor((b64.length * 3) / 4) - (b64.endsWith("==") ? 2 : b64.endsWith("=") ? 1 : 0);
}
export function isValidAvatarValue(value?: string | null) {
  const t = String(value || "").trim();
  if (!t) return false;
  if (isBuiltinAvatarValue(t) || LEGACY_RE.test(t)) return true;
  return t.length <= 90 * 1024 && IMAGE_DATA_URL_RE.test(t) && getAvatarDataUrlByteLength(t) <= AVATAR_MAX_BYTES;
}
export const migrateLegacyAvatarValue = (value?: string | null, fallback?: string | number | null) => {
  const t = String(value || "").trim();
  return isBuiltinAvatarValue(t) || (IMAGE_DATA_URL_RE.test(t) && isValidAvatarValue(t)) ? t : builtinAvatarForSeed(avatarSeed(t, fallback));
};
export const normalizeAvatarValue = (value?: string | null) => { const t = String(value || "").trim(); return isValidAvatarValue(t) ? t : null; };
export const isValidBrandLogoValue = (value?: string | null) => {
  const t = String(value || "").trim();
  return !t || (t.length <= 150 * 1024 && IMAGE_DATA_URL_RE.test(t) && getAvatarDataUrlByteLength(t) <= BRAND_LOGO_MAX_BYTES);
};
