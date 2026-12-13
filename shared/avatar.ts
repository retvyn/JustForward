export const AVATAR_MAX_BYTES = 50 * 1024;
export const AVATAR_MAX_DATA_URL_LENGTH = 90 * 1024;
export const BRAND_LOGO_MAX_BYTES = 100 * 1024;
export const BRAND_LOGO_MAX_DATA_URL_LENGTH = 150 * 1024;
export const AVATAAARS_PREFIX = "avataaars:";
export const MULTIAVATAR_PREFIX = "multiavatar:";
export const LEGACY_AVATAR_PRESET_PREFIX = "preset:";
export const AVATAR_DAILY_CHANGE_LIMIT = 3;
export const AVATAR_RANDOM_WINDOW_MS = 60 * 1000;
export const AVATAR_RANDOM_WINDOW_LIMIT = 10;
export const IDENTICON_AVATAR_PREFIX = "identicon:";
export const BUILTIN_AVATAR_PREFIX = "builtin:";

export const BUILTIN_AVATARS = [
  { id: "grid-01", name: "像素头像 #1", nameEn: "Identicon #1" }, { id: "grid-02", name: "像素头像 #2", nameEn: "Identicon #2" }, { id: "grid-03", name: "像素头像 #3", nameEn: "Identicon #3" }, { id: "grid-04", name: "像素头像 #4", nameEn: "Identicon #4" },
  { id: "grid-05", name: "像素头像 #5", nameEn: "Identicon #5" }, { id: "grid-06", name: "像素头像 #6", nameEn: "Identicon #6" }, { id: "grid-07", name: "像素头像 #7", nameEn: "Identicon #7" }, { id: "grid-08", name: "像素头像 #8", nameEn: "Identicon #8" },
  { id: "grid-09", name: "像素头像 #9", nameEn: "Identicon #9" }, { id: "grid-10", name: "像素头像 #10", nameEn: "Identicon #10" }, { id: "grid-11", name: "像素头像 #11", nameEn: "Identicon #11" }, { id: "grid-12", name: "像素头像 #12", nameEn: "Identicon #12" },
  { id: "grid-13", name: "像素头像 #13", nameEn: "Identicon #13" }, { id: "grid-14", name: "像素头像 #14", nameEn: "Identicon #14" }, { id: "grid-15", name: "像素头像 #15", nameEn: "Identicon #15" }, { id: "grid-16", name: "像素头像 #16", nameEn: "Identicon #16" },
  { id: "grid-17", name: "像素头像 #17", nameEn: "Identicon #17" }, { id: "grid-18", name: "像素头像 #18", nameEn: "Identicon #18" }, { id: "grid-19", name: "像素头像 #19", nameEn: "Identicon #19" }, { id: "grid-20", name: "像素头像 #20", nameEn: "Identicon #20" },
] as const;
export type BuiltinAvatarId = typeof BUILTIN_AVATARS[number]["id"];

const IDENTICON_BG = "#f0f3f6";
const PALETTE = ["#2563eb", "#0891b2", "#059669", "#16a34a", "#65a30d", "#d97706", "#ea580c", "#dc2626", "#e11d48", "#db2777", "#9333ea", "#4f46e5"] as const;
const IDENTICON_RE = /^identicon:[a-zA-Z0-9_-]{1,64}$/, AVATAAARS_RE = /^avataaars:[a-z0-9_-]{1,80}$/i;
const MULTIAVATAR_RE = /^multiavatar:[a-z0-9_-]{1,80}$/i, LEGACY_PRESET_RE = /^preset:[a-z0-9_-]{1,80}$/i;
const IMAGE_DATA_URL_RE = /^data:image\/(png|jpe?g|webp|gif);base64,/i;
const PRESET_SET = new Set(BUILTIN_AVATARS.map((a) => `${BUILTIN_AVATAR_PREFIX}${a.id}`));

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
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 60 60" shape-rendering="crispEdges"><rect width="60" height="60" fill="${IDENTICON_BG}"/><g fill="${fg}">${rects.join("")}</g></svg>`;
}

const normSeed = (seed: string) => String(seed || "").trim().toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 80);
export const identiconDataUrl = (seed: string) => `data:image/svg+xml;utf8,${encodeURIComponent(renderIdenticonSvg(seed))}`;
export const identiconAvatarValue = (seed: string) => `${IDENTICON_AVATAR_PREFIX}${normSeed(seed).slice(0, 64) || "justforward"}`;
export const isIdenticonAvatarValue = (value?: string | null) => IDENTICON_RE.test(String(value || "").trim());
export const builtinAvatarValue = (id: BuiltinAvatarId) => `${BUILTIN_AVATAR_PREFIX}${id}`;
const isPreset = (value?: string | null) => PRESET_SET.has(String(value || "").trim());
export const isBuiltinAvatarValue = (value?: string | null) => isIdenticonAvatarValue(value) || isPreset(value);
export const builtinAvatarForSeed = (seed: string | number) => builtinAvatarValue(BUILTIN_AVATARS[fnv1a32(String(seed)) % BUILTIN_AVATARS.length].id);
export const isAvataaarsValue = (value?: string | null) => AVATAAARS_RE.test(String(value || ""));
export const isMultiavatarValue = (value?: string | null) => MULTIAVATAR_RE.test(String(value || ""));
export const isLegacyAvatarPreset = (value?: string | null) => LEGACY_PRESET_RE.test(String(value || ""));

function randomHex10(): string {
  if (typeof globalThis.crypto?.getRandomValues === "function") {
    const b = new Uint8Array(5);
    globalThis.crypto.getRandomValues(b);
    return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  }
  return Array.from({ length: 10 }, () => Math.floor(Math.random() * 16).toString(16)).join("");
}

export function randomBuiltinAvatarValue(exclude?: string | null) {
  let c = `${IDENTICON_AVATAR_PREFIX}${randomHex10()}`;
  while (c === exclude) c = `${IDENTICON_AVATAR_PREFIX}${randomHex10()}`;
  return c;
}

export function builtinAvatarPath(value?: string | null, fallback?: string | number | null) {
  const t = String(value || "").trim();
  if (isIdenticonAvatarValue(t)) return identiconDataUrl(t.slice(IDENTICON_AVATAR_PREFIX.length));
  const n = isPreset(t) ? t : builtinAvatarForSeed(avatarSeedFromValue(t, fallback));
  return identiconDataUrl(n.slice(BUILTIN_AVATAR_PREFIX.length));
}

export function migrateLegacyAvatarValue(value?: string | null, fallback?: string | number | null) {
  const t = String(value || "").trim();
  return isBuiltinAvatarValue(t) || (IMAGE_DATA_URL_RE.test(t) && isValidAvatarValue(t)) ? t : builtinAvatarForSeed(avatarSeedFromValue(t, fallback));
}

export function avatarSeedFromValue(value?: string | null, fallback?: string | number | null) {
  const t = String(value || "").trim();
  if (isIdenticonAvatarValue(t)) return t.slice(IDENTICON_AVATAR_PREFIX.length);
  if (isPreset(t)) return t.slice(BUILTIN_AVATAR_PREFIX.length);
  if (isAvataaarsValue(t)) return t.slice(AVATAAARS_PREFIX.length);
  if (isMultiavatarValue(t)) return t.slice(MULTIAVATAR_PREFIX.length);
  if (isLegacyAvatarPreset(t)) return t.slice(LEGACY_AVATAR_PRESET_PREFIX.length);
  return normSeed(String(fallback || "justforward")) || "justforward";
}
export const multiavatarSeedFromValue = avatarSeedFromValue;

export function getAvatarDataUrlByteLength(value: string) {
  const t = String(value || ""), idx = t.indexOf(";base64,");
  if (idx < 0) return new TextEncoder().encode(t).length;
  const b64 = t.slice(idx + 8).replace(/\s/g, "");
  return Math.floor((b64.length * 3) / 4) - (b64.endsWith("==") ? 2 : b64.endsWith("=") ? 1 : 0);
}

export function isValidAvatarValue(value?: string | null) {
  const t = String(value || "").trim();
  if (!t) return false;
  if (isBuiltinAvatarValue(t) || isAvataaarsValue(t) || isMultiavatarValue(t) || isLegacyAvatarPreset(t)) return true;
  return t.length <= AVATAR_MAX_DATA_URL_LENGTH && IMAGE_DATA_URL_RE.test(t) && getAvatarDataUrlByteLength(t) <= AVATAR_MAX_BYTES;
}

export const normalizeAvatarValue = (value?: string | null) => {
  const t = String(value || "").trim();
  return isValidAvatarValue(t) ? t : null;
};

export const isValidBrandLogoValue = (value?: string | null) => {
  const t = String(value || "").trim();
  return !t || (t.length <= BRAND_LOGO_MAX_DATA_URL_LENGTH && IMAGE_DATA_URL_RE.test(t) && getAvatarDataUrlByteLength(t) <= BRAND_LOGO_MAX_BYTES);
};
