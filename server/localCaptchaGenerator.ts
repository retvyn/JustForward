import { randomInt } from "node:crypto";

export const LOCAL_CAPTCHA_WIDTH = 300, LOCAL_CAPTCHA_HEIGHT = 156, LOCAL_SLIDER_PIECE_SIZE = 44;
export const LOCAL_SLIDER_TOLERANCE_PX = 8, LOCAL_WORD_CLICK_TOLERANCE_PX = 24, LOCAL_ROTATE_TOLERANCE_DEG = 14, LOCAL_CONCAT_TOLERANCE_PX = 8;

const WORD_POOL = [..."春风山川星河云海明月清泉松竹梅兰归林晨光青岚白露长空微澜晴雪飞鸿孤帆远影翠霞秋水"];
type Palette = { skyTop: string; skyBottom: string; ridgeBack: string; ridgeFront: string; accent: string; grid: string; sun: string };
const PALETTES: readonly Palette[] = [
  { skyTop: "#0f172a", skyBottom: "#1e293b", ridgeBack: "#1e3a5f", ridgeFront: "#0d4a5a", accent: "#38bdf8", grid: "#334155", sun: "#7dd3fc" },
  { skyTop: "#111827", skyBottom: "#1f2937", ridgeBack: "#1b3b36", ridgeFront: "#134e4a", accent: "#2dd4bf", grid: "#374151", sun: "#5eead4" },
  { skyTop: "#14161f", skyBottom: "#222736", ridgeBack: "#2c3552", ridgeFront: "#1e293b", accent: "#60a5fa", grid: "#3b4259", sun: "#93c5fd" },
  { skyTop: "#16141c", skyBottom: "#252233", ridgeBack: "#36314d", ridgeFront: "#262338", accent: "#34d399", grid: "#3f3a52", sun: "#6ee7b7" },
];
const svgDoc = (w: number, h: number, body: string) => `data:image/svg+xml;base64,${Buffer.from(`<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}">${body}</svg>`, "utf8").toString("base64")}`;
const randomPalette = () => PALETTES[randomInt(PALETTES.length)];

function scenicLayers(w: number, h: number, p: Palette, seed: number): string {
  const sx = 48 + ((seed * 37) % Math.max(80, w - 96)), sy = 30 + ((seed * 17) % 34);
  const p1 = 70 + ((seed * 19) % 30), p2 = 54 + ((seed * 29) % 36), p3 = 68 + ((seed * 13) % 28), b1 = 96 + ((seed * 23) % 24), b2 = 82 + ((seed * 31) % 28);
  const dots = Array.from({ length: 8 }, (_, i) => `<circle cx="${18 + ((seed * 43 + i * 37) % (w - 36))}" cy="${14 + ((seed * 19 + i * 21) % Math.floor(h * 0.45))}" r="${i % 3 === 0 ? 1.8 : 1.1}" fill="${p.sun}" opacity="${0.35 + (i % 3) * 0.18}"/>`).join("");
  return `<defs><linearGradient id="sky" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${p.skyTop}"/><stop offset="100%" stop-color="${p.skyBottom}"/></linearGradient></defs><rect width="${w}" height="${h}" fill="url(#sky)"/>`
    + `<g stroke="${p.grid}" stroke-width="0.6" opacity="0.35"><line x1="0" y1="39" x2="${w}" y2="39"/><line x1="0" y1="78" x2="${w}" y2="78"/><line x1="0" y1="117" x2="${w}" y2="117"/><line x1="75" y1="0" x2="75" y2="${h}"/><line x1="150" y1="0" x2="150" y2="${h}"/><line x1="225" y1="0" x2="225" y2="${h}"/></g>`
    + `${dots}<circle cx="${sx}" cy="${sy}" r="14" fill="${p.sun}" opacity="0.22"/><circle cx="${sx}" cy="${sy}" r="8" fill="${p.sun}" opacity="0.72"/>`
    + `<path d="M0 ${h} L0 ${p1} L${Math.round(w * 0.28)} ${p2} L${Math.round(w * 0.56)} ${p1 + 14} L${Math.round(w * 0.82)} ${p3} L${w} ${p1 + 6} L${w} ${h} Z" fill="${p.ridgeBack}"/>`
    + `<path d="M0 ${h} L0 ${b1} L${Math.round(w * 0.34)} ${b2} L${Math.round(w * 0.68)} ${b1 + 10} L${w} ${b2 + 8} L${w} ${h} Z" fill="${p.ridgeFront}"/>`
    + `<path d="M18 ${h - 22} Q ${Math.round(w * 0.5)} ${h - 46} ${w - 18} ${h - 20}" stroke="${p.accent}" stroke-width="2" fill="none" opacity="0.65"/>`
    + `<circle cx="${Math.round(w * 0.25)}" cy="${h - 28}" r="3.5" fill="${p.accent}" opacity="0.85"/><circle cx="${Math.round(w * 0.75)}" cy="${h - 28}" r="3.5" fill="${p.sun}" opacity="0.85"/>`;
}

const jigsawPath = (x: number, y: number, s: number) => {
  const t = 8, m = s / 2;
  return `M ${x} ${y} L ${x + m - t} ${y} C ${x + m - t} ${y - t}, ${x + m + t} ${y - t}, ${x + m + t} ${y} L ${x + s} ${y} L ${x + s} ${y + m - t} C ${x + s + t} ${y + m - t}, ${x + s + t} ${y + m + t}, ${x + s} ${y + m + t} L ${x + s} ${y + s} L ${x} ${y + s} Z`;
};

export function generateSliderCaptcha() {
  const p = randomPalette(), size = LOCAL_SLIDER_PIECE_SIZE, targetX = randomInt(82, LOCAL_CAPTCHA_WIDTH - size - 24), targetY = randomInt(24, LOCAL_CAPTCHA_HEIGHT - size - 22);
  const scene = scenicLayers(LOCAL_CAPTCHA_WIDTH, LOCAL_CAPTCHA_HEIGHT, p, randomInt(10, 999)), piecePath = jigsawPath(6, targetY, size), pieceWidth = size + 16;
  return {
    targetX, targetY, width: LOCAL_CAPTCHA_WIDTH, height: LOCAL_CAPTCHA_HEIGHT, pieceWidth, maxSlideX: LOCAL_CAPTCHA_WIDTH - size - 12,
    bgDataUrl: svgDoc(LOCAL_CAPTCHA_WIDTH, LOCAL_CAPTCHA_HEIGHT, `${scene}<path d="${jigsawPath(targetX, targetY, size)}" fill="rgba(6,10,18,0.72)" stroke="#e2e8f0" stroke-width="1.5" stroke-dasharray="3 2"/>`),
    pieceDataUrl: svgDoc(pieceWidth, LOCAL_CAPTCHA_HEIGHT, `<defs><clipPath id="pieceClip"><path d="${piecePath}"/></clipPath></defs><g clip-path="url(#pieceClip)"><g transform="translate(${6 - targetX}, 0)">${scene}</g></g><path d="${piecePath}" fill="none" stroke="${p.accent}" stroke-width="2"/>`),
  };
}

export function generateWordClickCaptcha() {
  const scene = scenicLayers(LOCAL_CAPTCHA_WIDTH, LOCAL_CAPTCHA_HEIGHT, randomPalette(), randomInt(10, 999)), pool = [...WORD_POOL], colors = ["#f8fafc", "#7dd3fc", "#5eead4", "#fde68a"];
  const items = [0, 1, 2, 3].sort(() => randomInt(3) - 1).map((col, i) => ({ char: pool.splice(randomInt(pool.length), 1)[0], x: 36 + col * 68 + randomInt(-10, 11), y: 42 + randomInt(0, 78), angle: randomInt(-24, 25), color: colors[i % 4] }));
  const glyphs = items.map((it) => `<g transform="translate(${it.x}, ${it.y}) rotate(${it.angle})"><circle cx="0" cy="0" r="18" fill="rgba(9,11,15,0.46)" stroke="rgba(248,250,252,0.16)" stroke-width="1"/><text x="0" y="7" text-anchor="middle" font-size="22" font-weight="700" font-family="system-ui, -apple-system, 'PingFang SC', 'Noto Sans CJK SC', sans-serif" fill="${it.color}">${it.char}</text></g>`).join("");
  const targets = items.slice(0, 3).map(({ char, x, y }) => ({ char, x, y }));
  return { width: LOCAL_CAPTCHA_WIDTH, height: LOCAL_CAPTCHA_HEIGHT, promptChars: targets.map((t) => t.char), targets, bgDataUrl: svgDoc(LOCAL_CAPTCHA_WIDTH, LOCAL_CAPTCHA_HEIGHT, scene + glyphs) };
}

export function generateRotateCaptcha() {
  const p = randomPalette(), size = 148, cx = 74, cy = 74, initialAngle = randomInt(55, 306);
  const body = `<defs><clipPath id="disc"><circle cx="${cx}" cy="${cy}" r="62"/></clipPath><linearGradient id="rsky" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${p.skyTop}"/><stop offset="56%" stop-color="${p.skyBottom}"/><stop offset="56%" stop-color="${p.ridgeFront}"/><stop offset="100%" stop-color="${p.ridgeBack}"/></linearGradient></defs>`
    + `<g clip-path="url(#disc)"><rect width="${size}" height="${size}" fill="url(#rsky)"/><line x1="0" y1="${cy + 10}" x2="${size}" y2="${cy + 10}" stroke="${p.accent}" stroke-width="2" opacity="0.8"/><polygon points="${cx},20 ${cx + 22},${cy + 10} ${cx - 22},${cy + 10}" fill="${p.accent}" opacity="0.25"/><path d="M ${cx} 24 L ${cx + 14} ${cy + 8} L ${cx} ${cy} L ${cx - 14} ${cy + 8} Z" fill="#f8fafc"/><path d="M ${cx} 24 L ${cx + 14} ${cy + 8} L ${cx} ${cy} Z" fill="${p.accent}"/><rect x="${cx - 18}" y="${cy + 16}" width="36" height="6" rx="3" fill="#e2e8f0" opacity="0.85"/><rect x="${cx - 10}" y="${cy + 27}" width="20" height="4" rx="2" fill="${p.sun}" opacity="0.7"/><circle cx="${cx - 32}" cy="44" r="5" fill="${p.sun}" opacity="0.85"/></g><circle cx="${cx}" cy="${cy}" r="62" fill="none" stroke="${p.accent}" stroke-width="2" opacity="0.75"/>`;
  return { size, initialAngle, targetAngle: (360 - initialAngle) % 360, imageDataUrl: svgDoc(size, size, body) };
}

export function generateConcatCaptcha() {
  const p = randomPalette(), splitY = randomInt(64, 92), targetX = randomInt(54, LOCAL_CAPTCHA_WIDTH - 64);
  const scene = scenicLayers(LOCAL_CAPTCHA_WIDTH, LOCAL_CAPTCHA_HEIGHT, p, randomInt(10, 999)) + `<g opacity="0.9"><rect x="66" y="28" width="12" height="98" rx="4" fill="${p.accent}" opacity="0.78"/><rect x="144" y="20" width="14" height="108" rx="4" fill="#f8fafc" opacity="0.85"/><rect x="224" y="34" width="12" height="92" rx="4" fill="${p.sun}" opacity="0.78"/></g>`;
  return {
    width: LOCAL_CAPTCHA_WIDTH, height: LOCAL_CAPTCHA_HEIGHT, splitY, targetX, maxSlideX: LOCAL_CAPTCHA_WIDTH,
    bgDataUrl: svgDoc(LOCAL_CAPTCHA_WIDTH, LOCAL_CAPTCHA_HEIGHT, scene),
    topDataUrl: svgDoc(LOCAL_CAPTCHA_WIDTH, splitY, `<g transform="translate(${-targetX}, 0)">${scene}</g><g transform="translate(${LOCAL_CAPTCHA_WIDTH - targetX}, 0)">${scene}</g><line x1="0" y1="${splitY - 1}" x2="${LOCAL_CAPTCHA_WIDTH}" y2="${splitY - 1}" stroke="${p.accent}" stroke-width="1.5"/>`),
  };
}
