import { randomInt } from "node:crypto";

export const LOCAL_CAPTCHA_WIDTH = 300;
export const LOCAL_CAPTCHA_HEIGHT = 156;
export const LOCAL_SLIDER_PIECE_SIZE = 44;
export const LOCAL_SLIDER_TOLERANCE_PX = 8;
export const LOCAL_WORD_CLICK_TOLERANCE_PX = 24;
export const LOCAL_ROTATE_TOLERANCE_DEG = 14;
export const LOCAL_CONCAT_TOLERANCE_PX = 8;

const WORD_POOL = Array.from(
  new Set([..."春风山川星河云海明月清泉松竹梅兰归林晨光青岚白露长空微澜晴雪飞鸿孤帆远影翠霞秋水石桥江舟听雨落花烟波苍穹极光"]),
);

type PlateTheme = {
  name: string;
  mode: "light" | "dark";
  bg: string;
  bgSubtle: string;
  surface: string;
  gridMinor: string;
  gridMajor: string;
  inkFaint: string;
  inkMuted: string;
  inkMid: string;
  inkStrong: string;
  accent: string;
  accentSoft: string;
  cutoutFill: string;
  cutoutHatch: string;
  cutoutStroke: string;
  pieceStroke: string;
  pieceHighlight: string;
  tokenFill: string;
  tokenInk: string;
  tokenStroke: string;
};

const PLATES: readonly PlateTheme[] = [
  {
    name: "paper-white",
    mode: "light",
    bg: "#fafafa",
    bgSubtle: "#f2f2f2",
    surface: "#ffffff",
    gridMinor: "#ebebeb",
    gridMajor: "#d8d8d8",
    inkFaint: "#d4d4d4",
    inkMuted: "#8f8f8f",
    inkMid: "#525252",
    inkStrong: "#171717",
    accent: "#297a3a",
    accentSoft: "rgba(41, 122, 58, 0.14)",
    cutoutFill: "rgba(23, 23, 23, 0.20)",
    cutoutHatch: "rgba(23, 23, 23, 0.24)",
    cutoutStroke: "#171717",
    pieceStroke: "#171717",
    pieceHighlight: "#ffffff",
    tokenFill: "rgba(255, 255, 255, 0.95)",
    tokenInk: "#171717",
    tokenStroke: "#171717",
  },
  {
    name: "paper-draft",
    mode: "light",
    bg: "#f5f5f4",
    bgSubtle: "#eaeae8",
    surface: "#fcfcfb",
    gridMinor: "#e4e4e2",
    gridMajor: "#cfcfcc",
    inkFaint: "#c6c6c2",
    inkMuted: "#858580",
    inkMid: "#4f4f4c",
    inkStrong: "#171717",
    accent: "#297a3a",
    accentSoft: "rgba(41, 122, 58, 0.13)",
    cutoutFill: "rgba(23, 23, 23, 0.22)",
    cutoutHatch: "rgba(23, 23, 23, 0.26)",
    cutoutStroke: "#171717",
    pieceStroke: "#297a3a",
    pieceHighlight: "#ffffff",
    tokenFill: "rgba(252, 252, 251, 0.95)",
    tokenInk: "#171717",
    tokenStroke: "#262626",
  },
  {
    name: "paper-aluminum",
    mode: "light",
    bg: "#efefef",
    bgSubtle: "#e3e3e3",
    surface: "#fafafa",
    gridMinor: "#dddddd",
    gridMajor: "#c4c4c4",
    inkFaint: "#bcbcbc",
    inkMuted: "#7a7a7a",
    inkMid: "#474747",
    inkStrong: "#141414",
    accent: "#297a3a",
    accentSoft: "rgba(41, 122, 58, 0.15)",
    cutoutFill: "rgba(20, 20, 20, 0.24)",
    cutoutHatch: "rgba(20, 20, 20, 0.28)",
    cutoutStroke: "#141414",
    pieceStroke: "#141414",
    pieceHighlight: "#fafafa",
    tokenFill: "rgba(250, 250, 250, 0.95)",
    tokenInk: "#141414",
    tokenStroke: "#141414",
  },
  {
    name: "carbon-obsidian",
    mode: "dark",
    bg: "#0d0d0d",
    bgSubtle: "#151515",
    surface: "#1c1c1c",
    gridMinor: "#1e1e1e",
    gridMajor: "#2d2d2d",
    inkFaint: "#343434",
    inkMuted: "#737373",
    inkMid: "#a6a6a6",
    inkStrong: "#ededed",
    accent: "#3dd68c",
    accentSoft: "rgba(61, 214, 140, 0.16)",
    cutoutFill: "rgba(0, 0, 0, 0.72)",
    cutoutHatch: "rgba(237, 237, 237, 0.14)",
    cutoutStroke: "#ededed",
    pieceStroke: "#3dd68c",
    pieceHighlight: "#0d0d0d",
    tokenFill: "rgba(17, 17, 17, 0.95)",
    tokenInk: "#ededed",
    tokenStroke: "#ededed",
  },
  {
    name: "carbon-graphite",
    mode: "dark",
    bg: "#121212",
    bgSubtle: "#1a1a1a",
    surface: "#222222",
    gridMinor: "#232323",
    gridMajor: "#333333",
    inkFaint: "#3d3d3d",
    inkMuted: "#7c7c7c",
    inkMid: "#b0b0b0",
    inkStrong: "#f2f2f2",
    accent: "#3dd68c",
    accentSoft: "rgba(61, 214, 140, 0.15)",
    cutoutFill: "rgba(0, 0, 0, 0.74)",
    cutoutHatch: "rgba(242, 242, 242, 0.14)",
    cutoutStroke: "#d8d8d8",
    pieceStroke: "#f2f2f2",
    pieceHighlight: "#121212",
    tokenFill: "rgba(18, 18, 18, 0.95)",
    tokenInk: "#f2f2f2",
    tokenStroke: "#d8d8d8",
  },
  {
    name: "carbon-charcoal",
    mode: "dark",
    bg: "#161615",
    bgSubtle: "#1f1f1e",
    surface: "#272725",
    gridMinor: "#282826",
    gridMajor: "#383835",
    inkFaint: "#43433f",
    inkMuted: "#84847e",
    inkMid: "#b5b5ae",
    inkStrong: "#f0f0ec",
    accent: "#3dd68c",
    accentSoft: "rgba(61, 214, 140, 0.16)",
    cutoutFill: "rgba(5, 5, 4, 0.76)",
    cutoutHatch: "rgba(240, 240, 236, 0.14)",
    cutoutStroke: "#e6e6e1",
    pieceStroke: "#3dd68c",
    pieceHighlight: "#161615",
    tokenFill: "rgba(20, 20, 19, 0.95)",
    tokenInk: "#f0f0ec",
    tokenStroke: "#e6e6e1",
  },
];

type Rng = {
  next(): number;
  range(min: number, max: number): number;
  int(min: number, maxInclusive: number): number;
  bool(prob?: number): boolean;
};

function createRng(seed: number): Rng {
  let state = (seed >>> 0) || 0x9e3779b9;
  const next = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    next,
    range: (min, max) => min + next() * (max - min),
    int: (min, maxInclusive) => min + Math.floor(next() * (maxInclusive - min + 1)),
    bool: (prob = 0.5) => next() < prob,
  };
}

const f = (v: number) => Number(v.toFixed(1));
const svgDoc = (w: number, h: number, body: string) =>
  `data:image/svg+xml;base64,${Buffer.from(`<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" shape-rendering="geometricPrecision">${body}</svg>`, "utf8").toString("base64")}`;

// Aesthetic-only shuffled bag memory so consecutive refreshes cycle cleanly through all
// visual scenes, instruments, and light/dark plates without back-to-back repetition.
// Challenge answers (targetX/Y, targets, initialAngle, splitY) always use crypto.randomInt independently.
function createCyclePicker(length: number) {
  let bag: number[] = [];
  let last = -1;
  return () => {
    if (bag.length === 0) {
      bag = Array.from({ length }, (_, i) => i);
      for (let i = bag.length - 1; i > 0; i -= 1) {
        const j = randomInt(i + 1);
        [bag[i], bag[j]] = [bag[j], bag[i]];
      }
      if (length > 1 && bag[bag.length - 1] === last) {
        const swap = randomInt(length - 1);
        [bag[bag.length - 1], bag[swap]] = [bag[swap], bag[bag.length - 1]];
      }
    }
    const next = bag.pop() ?? 0;
    last = next;
    return next;
  };
}

const LIGHT_PLATES = PLATES.filter((p) => p.mode === "light");
const DARK_PLATES = PLATES.filter((p) => p.mode === "dark");
const nextLightPlateIdx = createCyclePicker(LIGHT_PLATES.length);
const nextDarkPlateIdx = createCyclePicker(DARK_PLATES.length);
let nextPlateDark = randomInt(2) === 1;

function pickPlate(): PlateTheme {
  const plate = nextPlateDark ? DARK_PLATES[nextDarkPlateIdx()] : LIGHT_PLATES[nextLightPlateIdx()];
  nextPlateDark = !nextPlateDark;
  return plate;
}

type SceneLayers = { defs: string; body: string };
type SceneBuilder = (w: number, h: number, p: PlateTheme, rng: Rng, id: string) => SceneLayers;

function basePlate(w: number, h: number, p: PlateTheme, step: number, id: string): SceneLayers {
  const defs = `<pattern id="${id}_grid" width="${step}" height="${step}" patternUnits="userSpaceOnUse"><path d="M ${step} 0 L 0 0 0 ${step}" fill="none" stroke="${p.gridMinor}" stroke-width="0.8"/><circle cx="0" cy="0" r="0.8" fill="${p.gridMajor}"/></pattern>`;
  const body =
    `<rect width="${w}" height="${h}" fill="${p.bg}"/>` +
    `<rect width="${w}" height="${h}" fill="url(#${id}_grid)"/>` +
    `<g stroke="${p.inkMuted}" stroke-width="0.9" fill="none" opacity="0.65">` +
    `<path d="M 8 15 L 8 8 L 15 8 M ${w - 15} 8 L ${w - 8} 8 L ${w - 8} 15 M 8 ${h - 15} L 8 ${h - 8} L 15 ${h - 8} M ${w - 15} ${h - 8} L ${w - 8} ${h - 8} L ${w - 8} ${h - 15}"/>` +
    `<line x1="${w / 2}" y1="4" x2="${w / 2}" y2="9"/><line x1="${w / 2}" y1="${h - 9}" x2="${w / 2}" y2="${h - 4}"/>` +
    `<line x1="4" y1="${h / 2}" x2="9" y2="${h / 2}"/><line x1="${w - 9}" y1="${h / 2}" x2="${w - 4}" y2="${h / 2}"/>` +
    `</g>`;
  return { defs, body };
}

// 1. Axonometric Relay Grid
const sceneAxonometricRelayGrid: SceneBuilder = (w, h, p, rng, id) => {
  const base = basePlate(w, h, p, rng.int(16, 24), id);
  const isoStep = rng.int(26, 36);
  const isoLines: string[] = [];
  for (let x = -h; x < w + h; x += isoStep) {
    isoLines.push(`<line x1="${f(x)}" y1="0" x2="${f(x + h * 1.15)}" y2="${h}"/>`);
    isoLines.push(`<line x1="${f(x + h * 1.15)}" y1="0" x2="${f(x)}" y2="${h}"/>`);
  }

  const blockCount = rng.int(3, 4);
  const blocks: Array<{ cx: number; cy: number; rx: number; ry: number; depth: number; accented: boolean }> = [];
  const accentIdx = rng.int(0, blockCount - 1);
  for (let i = 0; i < blockCount; i += 1) {
    const band = (w - 64) / blockCount;
    const cx = 36 + i * band + rng.range(8, Math.max(10, band - 10));
    const cy = rng.range(42, h - 46);
    const rx = rng.range(18, 28);
    const ry = rx * 0.56;
    const depth = rng.range(16, 30);
    blocks.push({ cx, cy, rx, ry, depth, accented: i === accentIdx });
  }

  const conduits: string[] = [];
  for (let i = 0; i < blocks.length - 1; i += 1) {
    const a = blocks[i];
    const b = blocks[i + 1];
    const midX = (a.cx + b.cx) / 2;
    const isAccent = a.accented || b.accented;
    conduits.push(
      `<path d="M ${f(a.cx)} ${f(a.cy)} L ${f(midX)} ${f(a.cy)} L ${f(midX)} ${f(b.cy)} L ${f(b.cx)} ${f(b.cy)}" fill="none" stroke="${isAccent ? p.accent : p.inkMid}" stroke-width="${isAccent ? 1.5 : 1.1}"${isAccent ? "" : ' stroke-dasharray="4 3"'}/>`,
    );
  }

  const prismMarkup = blocks
    .map((b) => {
      const top = `M ${f(b.cx)} ${f(b.cy - b.ry)} L ${f(b.cx + b.rx)} ${f(b.cy)} L ${f(b.cx)} ${f(b.cy + b.ry)} L ${f(b.cx - b.rx)} ${f(b.cy)} Z`;
      const left = `M ${f(b.cx - b.rx)} ${f(b.cy)} L ${f(b.cx)} ${f(b.cy + b.ry)} L ${f(b.cx)} ${f(b.cy + b.ry + b.depth)} L ${f(b.cx - b.rx)} ${f(b.cy + b.depth)} Z`;
      const right = `M ${f(b.cx + b.rx)} ${f(b.cy)} L ${f(b.cx)} ${f(b.cy + b.ry)} L ${f(b.cx)} ${f(b.cy + b.ry + b.depth)} L ${f(b.cx + b.rx)} ${f(b.cy + b.depth)} Z`;
      const innerScale = 0.52;
      const innerTop = `M ${f(b.cx)} ${f(b.cy - b.ry * innerScale)} L ${f(b.cx + b.rx * innerScale)} ${f(b.cy)} L ${f(b.cx)} ${f(b.cy + b.ry * innerScale)} L ${f(b.cx - b.rx * innerScale)} ${f(b.cy)} Z`;
      return (
        `<g>` +
        `<path d="${left}" fill="${p.bgSubtle}" stroke="${p.inkMid}" stroke-width="1"/>` +
        `<path d="${right}" fill="${p.inkFaint}" stroke="${p.inkMid}" stroke-width="1"/>` +
        `<path d="${top}" fill="${p.surface}" stroke="${b.accented ? p.inkStrong : p.inkMid}" stroke-width="${b.accented ? 1.3 : 1}"/>` +
        `<path d="${innerTop}" fill="${b.accented ? p.accentSoft : "none"}" stroke="${b.accented ? p.accent : p.inkMuted}" stroke-width="0.9"/>` +
        (b.accented
          ? `<circle cx="${f(b.cx)}" cy="${f(b.cy)}" r="2.6" fill="${p.accent}"/>`
          : `<circle cx="${f(b.cx)}" cy="${f(b.cy)}" r="2" fill="${p.bg}" stroke="${p.inkStrong}" stroke-width="1"/>`) +
        `</g>`
      );
    })
    .join("");

  return {
    defs: base.defs,
    body: `${base.body}<g stroke="${p.gridMajor}" stroke-width="0.65" opacity="0.5">${isoLines.join("")}</g>${conduits.join("")}${prismMarkup}`,
  };
};

// 2. Concentric Radar Reticle
const sceneConcentricRadarReticle: SceneBuilder = (w, h, p, rng, id) => {
  const base = basePlate(w, h, p, rng.int(18, 26), id);
  const cx = rng.range(84, w - 84);
  const cy = rng.range(44, h - 44);
  const scale = rng.range(0.92, 1.08);
  const rings = [16, 32, 50, 70, 94, 122].map((r) => r * scale);
  const spokeCount = rng.bool() ? 8 : 12;
  const sweepStart = rng.range(0, Math.PI * 2);
  const sweepSpan = rng.range(0.45, 0.85);
  const sweepR = rings[rings.length - 1];
  const sx1 = cx + Math.cos(sweepStart) * sweepR;
  const sy1 = cy + Math.sin(sweepStart) * sweepR;
  const sx2 = cx + Math.cos(sweepStart + sweepSpan) * sweepR;
  const sy2 = cy + Math.sin(sweepStart + sweepSpan) * sweepR;

  const ringSvg = rings
    .map(
      (r, idx) =>
        `<circle cx="${f(cx)}" cy="${f(cy)}" r="${f(r)}" fill="none" stroke="${idx % 2 === 0 ? p.inkMuted : p.gridMajor}" stroke-width="${idx === 2 ? 1.2 : 0.85}" ${idx === 1 || idx === 4 ? 'stroke-dasharray="3 3"' : ""}/>`,
    )
    .join("");

  const spokes = Array.from({ length: spokeCount }, (_, i) => {
    const a = (i * Math.PI * 2) / spokeCount;
    const x1 = cx + Math.cos(a) * rings[0];
    const y1 = cy + Math.sin(a) * rings[0];
    const x2 = cx + Math.cos(a) * sweepR;
    const y2 = cy + Math.sin(a) * sweepR;
    return `<line x1="${f(x1)}" y1="${f(y1)}" x2="${f(x2)}" y2="${f(y2)}" stroke="${p.gridMajor}" stroke-width="0.75"/>`;
  }).join("");

  const axisTicks: string[] = [];
  for (let d = -120; d <= 120; d += 12) {
    if (d === 0) continue;
    if (cx + d > 10 && cx + d < w - 10) {
      axisTicks.push(`<line x1="${f(cx + d)}" y1="${f(cy - 2.5)}" x2="${f(cx + d)}" y2="${f(cy + 2.5)}"/>`);
    }
    if (cy + d > 10 && cy + d < h - 10) {
      axisTicks.push(`<line x1="${f(cx - 2.5)}" y1="${f(cy + d)}" x2="${f(cx + 2.5)}" y2="${f(cy + d)}"/>`);
    }
  }

  const blips = Array.from({ length: 4 }, (_, i) => {
    const angle = sweepStart + i * 1.45 + rng.range(-0.25, 0.25);
    const radius = rings[Math.min(i + 1, rings.length - 2)] * rng.range(0.75, 1.05);
    const bx = Math.max(18, Math.min(w - 18, cx + Math.cos(angle) * radius));
    const by = Math.max(18, Math.min(h - 18, cy + Math.sin(angle) * radius));
    const accentBlip = i === 0;
    return (
      `<g>` +
      `<circle cx="${f(bx)}" cy="${f(by)}" r="${accentBlip ? 7.5 : 5.5}" fill="${accentBlip ? p.accentSoft : "none"}" stroke="${accentBlip ? p.accent : p.inkMid}" stroke-width="1"/>` +
      `<line x1="${f(bx - 10)}" y1="${f(by)}" x2="${f(bx - 5)}" y2="${f(by)}" stroke="${accentBlip ? p.accent : p.inkMid}" stroke-width="0.9"/>` +
      `<line x1="${f(bx + 5)}" y1="${f(by)}" x2="${f(bx + 10)}" y2="${f(by)}" stroke="${accentBlip ? p.accent : p.inkMid}" stroke-width="0.9"/>` +
      `<circle cx="${f(bx)}" cy="${f(by)}" r="2.2" fill="${accentBlip ? p.accent : p.inkStrong}"/>` +
      `</g>`
    );
  }).join("");

  return {
    defs: base.defs,
    body:
      base.body +
      `<path d="M ${f(cx)} ${f(cy)} L ${f(sx1)} ${f(sy1)} A ${f(sweepR)} ${f(sweepR)} 0 0 1 ${f(sx2)} ${f(sy2)} Z" fill="${p.accentSoft}"/>` +
      ringSvg +
      spokes +
      `<g stroke="${p.inkMid}" stroke-width="0.9" opacity="0.8">` +
      `<line x1="0" y1="${f(cy)}" x2="${w}" y2="${f(cy)}"/><line x1="${f(cx)}" y1="0" x2="${f(cx)}" y2="${h}"/>${axisTicks.join("")}` +
      `</g>` +
      `<line x1="${f(cx)}" y1="${f(cy)}" x2="${f(sx2)}" y2="${f(sy2)}" stroke="${p.accent}" stroke-width="1.5"/>` +
      `<circle cx="${f(cx)}" cy="${f(cy)}" r="3.5" fill="${p.bg}" stroke="${p.inkStrong}" stroke-width="1.4"/>` +
      blips,
  };
};

// 3. Waveform Oscilloscope
const sceneWaveformOscilloscope: SceneBuilder = (w, h, p, rng, id) => {
  const base = basePlate(w, h, p, 24, id);
  const midY = h * rng.range(0.44, 0.56);
  const f1 = rng.range(0.032, 0.056);
  const f2 = rng.range(0.075, 0.125);
  const ph1 = rng.range(0, Math.PI * 2);
  const ph2 = rng.range(0, Math.PI * 2);
  const amp1 = rng.range(24, 38);
  const amp2 = rng.range(10, 18);
  const trigY = midY - rng.range(14, 28);

  const graticule: string[] = [];
  for (let x = 30; x < w; x += 30) graticule.push(`<line x1="${x}" y1="10" x2="${x}" y2="${h - 10}"/>`);
  for (let y = 26; y < h; y += 26) graticule.push(`<line x1="10" y1="${y}" x2="${w - 10}" y2="${y}"/>`);
  const subTicks: string[] = [];
  for (let x = 12; x < w - 10; x += 6) subTicks.push(`<line x1="${x}" y1="${f(midY - 2)}" x2="${x}" y2="${f(midY + 2)}"/>`);

  const ptsMain: string[] = [];
  const ptsGhost: string[] = [];
  const ptsAccent: string[] = [];
  const stems: string[] = [];
  const markers: string[] = [];

  for (let x = 8; x <= w - 8; x += 4) {
    const env = 0.65 + 0.35 * Math.sin((x / w) * Math.PI * rng.range(1.1, 2.2) + ph2 * 0.3);
    const yMain = midY + (Math.sin(x * f1 + ph1) * amp1 + Math.cos(x * f2 + ph2) * amp2) * env;
    const yGhost = midY + Math.cos(x * f1 * 0.8 + ph2) * (amp1 * 0.85);
    const yAccent = midY + Math.sin(x * f1 * 1.15 + ph1 + 1.15) * (amp1 * 0.58) - Math.sin(x * f2 * 0.6) * 8;
    ptsMain.push(`${f(x)},${f(yMain)}`);
    ptsGhost.push(`${f(x)},${f(yGhost)}`);
    ptsAccent.push(`${f(x)},${f(yAccent)}`);
    if ((x - 8) % 16 === 0) {
      stems.push(`<line x1="${f(x)}" y1="${f(midY)}" x2="${f(x)}" y2="${f(yMain)}" stroke="${p.inkFaint}" stroke-width="0.9"/>`);
    }
    if (x === 72 || x === 168 || x === 236) {
      markers.push(
        `<line x1="${f(x)}" y1="14" x2="${f(x)}" y2="${h - 14}" stroke="${p.gridMajor}" stroke-width="0.8" stroke-dasharray="2 3"/>` +
        `<circle cx="${f(x)}" cy="${f(yMain)}" r="3.2" fill="${p.bg}" stroke="${p.inkStrong}" stroke-width="1.3"/>` +
        `<circle cx="${f(x)}" cy="${f(yAccent)}" r="2.6" fill="${p.accent}"/>`,
      );
    }
  }

  return {
    defs: base.defs,
    body:
      base.body +
      `<g stroke="${p.gridMajor}" stroke-width="0.7" opacity="0.7">${graticule.join("")}</g>` +
      `<line x1="8" y1="${f(midY)}" x2="${w - 8}" y2="${f(midY)}" stroke="${p.inkMuted}" stroke-width="0.95"/>` +
      `<g stroke="${p.inkMuted}" stroke-width="0.8">${subTicks.join("")}</g>` +
      `<line x1="12" y1="${f(trigY)}" x2="${w - 10}" y2="${f(trigY)}" stroke="${p.accent}" stroke-width="0.9" stroke-dasharray="4 3" opacity="0.75"/>` +
      `<polygon points="6,${f(trigY - 3.5)} 12,${f(trigY)} 6,${f(trigY + 3.5)}" fill="${p.accent}"/>` +
      stems.join("") +
      `<polyline points="${ptsGhost.join(" ")}" fill="none" stroke="${p.inkMuted}" stroke-width="1.1" stroke-dasharray="4 3"/>` +
      `<polyline points="${ptsAccent.join(" ")}" fill="none" stroke="${p.accent}" stroke-width="1.45"/>` +
      `<polyline points="${ptsMain.join(" ")}" fill="none" stroke="${p.inkStrong}" stroke-width="1.85" stroke-linejoin="round"/>` +
      markers.join(""),
  };
};

// 4. Architectural Blueprint Cadence
const sceneArchitecturalBlueprintCadence: SceneBuilder = (w, h, p, rng, id) => {
  const base = basePlate(w, h, p, rng.int(16, 20), id);
  const hatchAngle = rng.bool() ? 45 : -45;
  const defs =
    base.defs +
    `<pattern id="${id}_hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(${hatchAngle})">` +
    `<line x1="0" y1="0" x2="0" y2="6" stroke="${p.inkFaint}" stroke-width="1.4"/></pattern>`;

  const x1 = rng.int(58, 92);
  const x2 = rng.int(142, 184);
  const x3 = rng.int(220, 254);
  const y1 = rng.int(34, 56);
  const y2 = rng.int(94, 120);
  const xs = [16, x1, x2, x3, w - 16];
  const ys = [16, y1, y2, h - 16];

  const hatchColA = rng.int(0, 1);
  const hatchColB = rng.int(2, 3);
  const braceCol = rng.int(1, 2);
  const beamRow = rng.bool() ? y1 : y2;

  const bays: string[] = [];
  for (let c = 0; c < 4; c += 1) {
    for (let r = 0; r < 3; r += 1) {
      const bx = xs[c];
      const by = ys[r];
      const bw = xs[c + 1] - bx;
      const bh = ys[r + 1] - by;
      const isHatch = (c === hatchColA && r === 0) || (c === hatchColB && r === 2);
      const isBrace = c === braceCol && r === 1;
      const isElevated = c === (hatchColA === 0 ? 1 : 0) && r === 2;
      if (isHatch) {
        bays.push(`<rect x="${bx}" y="${by}" width="${bw}" height="${bh}" fill="url(#${id}_hatch)" stroke="${p.inkMid}" stroke-width="1"/>`);
      } else if (isBrace) {
        bays.push(
          `<rect x="${bx}" y="${by}" width="${bw}" height="${bh}" fill="${p.surface}" stroke="${p.inkStrong}" stroke-width="1.2"/>` +
          `<line x1="${bx}" y1="${by}" x2="${bx + bw}" y2="${by + bh}" stroke="${p.inkMuted}" stroke-width="0.95"/>` +
          `<line x1="${bx + bw}" y1="${by}" x2="${bx}" y2="${by + bh}" stroke="${p.inkMuted}" stroke-width="0.95"/>` +
          `<circle cx="${f(bx + bw / 2)}" cy="${f(by + bh / 2)}" r="4" fill="${p.bg}" stroke="${p.accent}" stroke-width="1.4"/>`,
        );
      } else if (isElevated) {
        bays.push(`<rect x="${bx}" y="${by}" width="${bw}" height="${bh}" fill="${p.bgSubtle}" stroke="${p.inkMid}" stroke-width="0.9"/>`);
      } else {
        bays.push(`<rect x="${bx}" y="${by}" width="${bw}" height="${bh}" fill="none" stroke="${p.gridMajor}" stroke-width="0.8"/>`);
      }
    }
  }

  const spineX = xs[braceCol];
  const dimY = 10;
  const dimMarks = xs
    .map((x) => `<line x1="${x}" y1="${dimY - 3}" x2="${x}" y2="${dimY + 3}"/><line x1="${x - 2}" y1="${dimY + 2}" x2="${x + 2}" y2="${dimY - 2}"/>`)
    .join("");

  return {
    defs,
    body:
      base.body +
      bays.join("") +
      `<line x1="12" y1="${beamRow}" x2="${w - 12}" y2="${beamRow}" stroke="${p.inkStrong}" stroke-width="2"/>` +
      `<line x1="${spineX}" y1="12" x2="${spineX}" y2="${h - 12}" stroke="${p.inkStrong}" stroke-width="1.6"/>` +
      `<line x1="${xs[braceCol]}" y1="${beamRow}" x2="${xs[braceCol + 1]}" y2="${beamRow}" stroke="${p.accent}" stroke-width="2.4"/>` +
      `<polygon points="${f(spineX)},${f(beamRow - 9)} ${f(spineX + 5)},${f(beamRow - 2)} ${f(spineX - 5)},${f(beamRow - 2)}" fill="${p.accent}"/>` +
      `<g stroke="${p.inkMuted}" stroke-width="0.85"><line x1="16" y1="${dimY}" x2="${w - 16}" y2="${dimY}"/>${dimMarks}</g>`,
  };
};

// 5. Topographic Elevation Contours
const sceneTopographicElevationContours: SceneBuilder = (w, h, p, rng, id) => {
  const base = basePlate(w, h, p, rng.int(20, 28), id);
  const peaks = [
    { cx: rng.range(64, 128), cy: rng.range(48, 108), rx: rng.range(1.1, 1.45), ry: rng.range(0.75, 1.0), rot: rng.range(-0.4, 0.4), p2: rng.range(0, 6.28), p3: rng.range(0, 6.28) },
    { cx: rng.range(172, 238), cy: rng.range(42, 114), rx: rng.range(1.0, 1.38), ry: rng.range(0.75, 1.05), rot: rng.range(-0.5, 0.5), p2: rng.range(0, 6.28), p3: rng.range(0, 6.28) },
  ];

  const contourPaths: string[] = [];
  peaks.forEach((pk, peakIdx) => {
    const levels = 7;
    for (let lv = levels; lv >= 1; lv -= 1) {
      const baseR = lv * 13.5 + 4;
      const pts: string[] = [];
      const steps = 40;
      for (let s = 0; s < steps; s += 1) {
        const th = (s / steps) * Math.PI * 2;
        const mod = 1 + 0.14 * Math.cos(2 * th + pk.p2) + 0.08 * Math.sin(3 * th + pk.p3);
        const lx = Math.cos(th) * baseR * pk.rx * mod;
        const ly = Math.sin(th) * baseR * pk.ry * mod;
        const x = pk.cx + lx * Math.cos(pk.rot) - ly * Math.sin(pk.rot);
        const y = pk.cy + lx * Math.sin(pk.rot) + ly * Math.cos(pk.rot);
        pts.push(`${s === 0 ? "M" : "L"} ${f(x)} ${f(y)}`);
      }
      const isIndex = lv % 3 === 1;
      const fill = lv === 1 ? (peakIdx === 0 ? p.accentSoft : p.bgSubtle) : "none";
      contourPaths.push(
        `<path d="${pts.join(" ")} Z" fill="${fill}" stroke="${isIndex ? p.inkStrong : p.inkMuted}" stroke-width="${isIndex ? 1.25 : 0.85}" opacity="${isIndex ? 0.9 : 0.72}"/>`,
      );
    }
  });

  const a = peaks[0];
  const b = peaks[1];
  const dx = b.cx - a.cx;
  const dy = b.cy - a.cy;
  const len = Math.hypot(dx, dy) || 1;
  const ux = dx / len;
  const uy = dy / len;
  const tx1 = a.cx - ux * 80;
  const ty1 = a.cy - uy * 80;
  const tx2 = b.cx + ux * 80;
  const ty2 = b.cy + uy * 80;

  const surveyTicks: string[] = [];
  for (let t = -40; t <= len + 40; t += 24) {
    const sx = a.cx + ux * t;
    const sy = a.cy + uy * t;
    if (sx > 12 && sx < w - 12 && sy > 12 && sy < h - 12) {
      surveyTicks.push(`<line x1="${f(sx - uy * 4)}" y1="${f(sy + ux * 4)}" x2="${f(sx + uy * 4)}" y2="${f(sy - ux * 4)}"/>`);
    }
  }

  return {
    defs: base.defs,
    body:
      base.body +
      contourPaths.join("") +
      `<line x1="${f(tx1)}" y1="${f(ty1)}" x2="${f(tx2)}" y2="${f(ty2)}" stroke="${p.inkStrong}" stroke-width="1.15" stroke-dasharray="5 3"/>` +
      `<g stroke="${p.inkMid}" stroke-width="1">${surveyTicks.join("")}</g>` +
      `<polygon points="${f(a.cx)},${f(a.cy - 6)} ${f(a.cx + 5.2)},${f(a.cy + 4)} ${f(a.cx - 5.2)},${f(a.cy + 4)}" fill="${p.accent}"/>` +
      `<circle cx="${f(b.cx)}" cy="${f(b.cy)}" r="3.2" fill="${p.bg}" stroke="${p.inkStrong}" stroke-width="1.4"/>`,
  };
};

// 6. Precision Vernier Matrix
const scenePrecisionVernierMatrix: SceneBuilder = (w, h, p, rng, id) => {
  const base = basePlate(w, h, p, 16, id);
  const trackYs = [rng.int(26, 36), rng.int(72, 84), rng.int(118, 128)];
  const accentTrack = rng.int(0, 2);
  const carriageXs = [rng.int(34, 96), rng.int(114, 186), rng.int(196, 246)];
  // Shuffle carriage horizontal positions so consecutive tracks look varied
  if (rng.bool()) [carriageXs[0], carriageXs[2]] = [carriageXs[2], carriageXs[0]];

  const rails = [rng.int(64, 108), rng.int(192, 238)]
    .map((rx) => `<line x1="${rx}" y1="12" x2="${rx}" y2="${h - 12}" stroke="${p.inkMuted}" stroke-width="0.9" stroke-dasharray="3 3"/>`)
    .join("");

  const tracks = trackYs
    .map((ty, idx) => {
      const ticks: string[] = [];
      for (let x = 16; x <= w - 16; x += 4) {
        const major = (x - 16) % 24 === 0;
        const mid = (x - 16) % 12 === 0;
        const th = major ? 10 : mid ? 6.5 : 3.5;
        ticks.push(`<line x1="${x}" y1="${ty - 8}" x2="${x}" y2="${ty - 8 + th}" stroke="${major ? p.inkStrong : p.inkMuted}" stroke-width="${major ? 1.15 : 0.75}"/>`);
      }
      const cx = carriageXs[idx];
      const cw = rng.int(38, 52);
      const isAcc = idx === accentTrack;
      const pointerX = cx + cw * rng.range(0.32, 0.68);
      const subTicks = Array.from({ length: 7 }, (_, j) => {
        const sx = cx + 6 + j * ((cw - 12) / 6);
        return `<line x1="${f(sx)}" y1="${ty + 3}" x2="${f(sx)}" y2="${ty + 8}" stroke="${p.inkMid}" stroke-width="0.8"/>`;
      }).join("");

      return (
        `<g>` +
        `<rect x="14" y="${ty - 10}" width="${w - 28}" height="20" rx="2" fill="${p.bgSubtle}" stroke="${p.gridMajor}" stroke-width="0.9"/>` +
        ticks.join("") +
        `<rect x="${cx}" y="${ty - 12}" width="${cw}" height="24" rx="2" fill="${p.surface}" stroke="${isAcc ? p.accent : p.inkStrong}" stroke-width="${isAcc ? 1.5 : 1.2}"/>` +
        subTicks +
        `<line x1="${f(pointerX)}" y1="${ty - 14}" x2="${f(pointerX)}" y2="${ty + 14}" stroke="${isAcc ? p.accent : p.inkStrong}" stroke-width="1.3"/>` +
        `<polygon points="${f(pointerX)},${ty - 11} ${f(pointerX - 3.5)},${ty - 16} ${f(pointerX + 3.5)},${ty - 16}" fill="${isAcc ? p.accent : p.inkStrong}"/>` +
        `</g>`
      );
    })
    .join("");

  return { defs: base.defs, body: base.body + rails + tracks };
};

// 7. Orbital Telemetry Nodes
const sceneOrbitalTelemetryNodes: SceneBuilder = (w, h, p, rng, id) => {
  const base = basePlate(w, h, p, rng.int(18, 24), id);
  const fx = rng.range(108, w - 108);
  const fy = rng.range(54, h - 54);
  const orbits = [
    { rx: rng.range(86, 118), ry: rng.range(24, 38), deg: rng.range(-26, -8), dashed: false },
    { rx: rng.range(72, 104), ry: rng.range(30, 48), deg: rng.range(12, 34), dashed: true },
    { rx: rng.range(46, 66), ry: rng.range(20, 32), deg: rng.range(-52, 52), dashed: false },
  ];

  const orbitMarkup: string[] = [];
  const nodeCoords: Array<{ x: number; y: number; accent: boolean }> = [];

  orbits.forEach((orb, oIdx) => {
    const rad = (orb.deg * Math.PI) / 180;
    orbitMarkup.push(
      `<ellipse cx="${f(fx)}" cy="${f(fy)}" rx="${f(orb.rx)}" ry="${f(orb.ry)}" transform="rotate(${f(orb.deg)} ${f(fx)} ${f(fy)})" fill="none" stroke="${oIdx === 0 ? p.inkMid : p.inkMuted}" stroke-width="${oIdx === 0 ? 1.25 : 0.95}" ${orb.dashed ? 'stroke-dasharray="4 3"' : ""}/>`,
    );
    const count = oIdx === 2 ? 2 : 3;
    for (let k = 0; k < count; k += 1) {
      const th = rng.range(0.2, 1.3) + (k * Math.PI * 2) / count;
      const lx = Math.cos(th) * orb.rx;
      const ly = Math.sin(th) * orb.ry;
      const x = fx + lx * Math.cos(rad) - ly * Math.sin(rad);
      const y = fy + lx * Math.sin(rad) + ly * Math.cos(rad);
      if (x > 16 && x < w - 16 && y > 16 && y < h - 16) {
        // Tangent vector
        const tlx = -Math.sin(th) * orb.rx;
        const tly = Math.cos(th) * orb.ry;
        const tx = tlx * Math.cos(rad) - tly * Math.sin(rad);
        const ty = tlx * Math.sin(rad) + tly * Math.cos(rad);
        const tlen = Math.hypot(tx, ty) || 1;
        const isAcc = oIdx === 0 && k === 0;
        nodeCoords.push({ x, y, accent: isAcc });
        if (isAcc) {
          orbitMarkup.push(
            `<line x1="${f(x)}" y1="${f(y)}" x2="${f(x + (tx / tlen) * 20)}" y2="${f(y + (ty / tlen) * 20)}" stroke="${p.accent}" stroke-width="1.4"/>`,
          );
        }
      }
    }
  });

  const chords: string[] = [];
  for (let i = 0; i < Math.min(3, nodeCoords.length - 1); i += 1) {
    const a = nodeCoords[i];
    const b = nodeCoords[i + 1];
    chords.push(`<line x1="${f(a.x)}" y1="${f(a.y)}" x2="${f(b.x)}" y2="${f(b.y)}" stroke="${p.gridMajor}" stroke-width="0.9"/>`);
  }

  const nodes = nodeCoords
    .map((pt, idx) =>
      pt.accent
        ? `<circle cx="${f(pt.x)}" cy="${f(pt.y)}" r="7" fill="${p.accentSoft}" stroke="${p.accent}" stroke-width="1.1"/><circle cx="${f(pt.x)}" cy="${f(pt.y)}" r="2.8" fill="${p.accent}"/>`
        : idx % 2 === 0
          ? `<circle cx="${f(pt.x)}" cy="${f(pt.y)}" r="3.6" fill="${p.bg}" stroke="${p.inkStrong}" stroke-width="1.35"/>`
          : `<circle cx="${f(pt.x)}" cy="${f(pt.y)}" r="2.6" fill="${p.inkStrong}"/>`,
    )
    .join("");

  return {
    defs: base.defs,
    body:
      base.body +
      `<line x1="12" y1="${f(fy)}" x2="${w - 12}" y2="${f(fy)}" stroke="${p.gridMajor}" stroke-width="0.8"/>` +
      `<line x1="${f(fx)}" y1="12" x2="${f(fx)}" y2="${h - 12}" stroke="${p.gridMajor}" stroke-width="0.8"/>` +
      chords.join("") +
      orbitMarkup.join("") +
      `<circle cx="${f(fx)}" cy="${f(fy)}" r="10" fill="${p.surface}" stroke="${p.inkStrong}" stroke-width="1.2"/>` +
      `<circle cx="${f(fx)}" cy="${f(fy)}" r="3.5" fill="${p.inkStrong}"/>` +
      nodes,
  };
};

// 8. Halftone Signal Bars
const sceneHalftoneSignalBars: SceneBuilder = (w, h, p, rng, id) => {
  const base = basePlate(w, h, p, 20, id);
  const count = rng.int(17, 21);
  const marginX = 20;
  const stepX = (w - marginX * 2) / count;
  const barW = Math.max(5, stepX * 0.56);
  const baseline = h - 22;
  const peakA = rng.range(0.18, 0.46);
  const peakB = rng.range(0.58, 0.84);
  const wA = rng.range(0.08, 0.16);
  const wB = rng.range(0.09, 0.17);
  const refY = rng.range(50, 76);

  const heights = Array.from({ length: count }, (_, i) => {
    const u = i / Math.max(1, count - 1);
    const vA = Math.exp(-((u - peakA) ** 2) / (2 * wA * wA));
    const vB = 0.85 * Math.exp(-((u - peakB) ** 2) / (2 * wB * wB));
    const raw = 0.16 + 0.78 * Math.max(vA, vB) + rng.range(-0.06, 0.08);
    return Math.max(18, Math.min(h - 46, raw * (h - 48)));
  });

  const sortedTop = [...heights].sort((a, b) => b - a);
  const accentThreshold = sortedTop[Math.min(2, sortedTop.length - 1)] - 0.1;

  const bars: string[] = [];
  const curvePts: string[] = [];
  heights.forEach((bh, i) => {
    const x = marginX + i * stepX + (stepX - barW) / 2;
    const y = baseline - bh;
    const isPeak = bh >= accentThreshold;
    const segStep = 6;
    const segs: string[] = [];
    for (let sy = baseline - 4; sy > y + 5; sy -= segStep) {
      segs.push(`<rect x="${f(x)}" y="${f(sy)}" width="${f(barW)}" height="3.2" fill="${isPeak ? p.accentSoft : p.inkFaint}" stroke="${isPeak ? p.accent : p.inkMuted}" stroke-width="0.6"/>`);
    }
    bars.push(
      segs.join("") +
      `<rect x="${f(x)}" y="${f(y)}" width="${f(barW)}" height="3.6" fill="${isPeak ? p.accent : p.inkStrong}"/>`,
    );
    curvePts.push(`${f(x + barW / 2)},${f(y - 5)}`);
  });

  return {
    defs: base.defs,
    body:
      base.body +
      `<line x1="14" y1="${baseline + 2}" x2="${w - 14}" y2="${baseline + 2}" stroke="${p.inkStrong}" stroke-width="1.2"/>` +
      `<line x1="14" y1="${f(refY)}" x2="${w - 14}" y2="${f(refY)}" stroke="${p.inkMuted}" stroke-width="0.85" stroke-dasharray="4 3"/>` +
      bars.join("") +
      `<polyline points="${curvePts.join(" ")}" fill="none" stroke="${p.accent}" stroke-width="1.45" stroke-linejoin="round"/>`,
  };
};

const SCENE_FAMILIES: readonly SceneBuilder[] = [
  sceneAxonometricRelayGrid,
  sceneConcentricRadarReticle,
  sceneWaveformOscilloscope,
  sceneArchitecturalBlueprintCadence,
  sceneTopographicElevationContours,
  scenePrecisionVernierMatrix,
  sceneOrbitalTelemetryNodes,
  sceneHalftoneSignalBars,
];

const nextSceneIdx = createCyclePicker(SCENE_FAMILIES.length);

function buildProceduralScene(w: number, h: number, p: PlateTheme, idPrefix: string): { scene: SceneLayers; rng: Rng } {
  const sceneIdx = nextSceneIdx();
  const rng = createRng(randomInt(1, 0x7fffffff));
  return { scene: SCENE_FAMILIES[sceneIdx](w, h, p, rng, idPrefix), rng };
}

// Precision interlocking slider piece profiles strictly bounded inside [x, x+s+8] x [y-8, y+s].
function jigsawPath(x: number, y: number, s: number, variant: number): string {
  const t = 7.5;
  const m = s / 2;
  const topOut = variant !== 2;
  const bottomIn = variant === 1 || variant === 3;
  const leftIn = variant === 2;

  if (variant === 3) {
    // Chamfered architectural keyway profile
    const k = 5.5;
    const topSeg = `L ${x + m - k} ${y} L ${x + m - 3.5} ${y - t} L ${x + m + 3.5} ${y - t} L ${x + m + k} ${y}`;
    const rightSeg = `L ${x + s} ${y + m - k} L ${x + s + t} ${y + m - 3.5} L ${x + s + t} ${y + m + 3.5} L ${x + s} ${y + m + k}`;
    const bottomSeg = `L ${x + m + k} ${y + s} L ${x + m + 3.5} ${y + s - 6.5} L ${x + m - 3.5} ${y + s - 6.5} L ${x + m - k} ${y + s}`;
    return `M ${x} ${y} ${topSeg} L ${x + s} ${y} ${rightSeg} L ${x + s} ${y + s} ${bottomSeg} L ${x} ${y + s} Z`;
  }

  const topSeg = topOut
    ? `L ${x + m - t} ${y} C ${x + m - t} ${y - t}, ${x + m + t} ${y - t}, ${x + m + t} ${y}`
    : `L ${x + m - 6.5} ${y} C ${x + m - 6.5} ${y + 6.5}, ${x + m + 6.5} ${y + 6.5}, ${x + m + 6.5} ${y}`;
  const rightSeg = `L ${x + s} ${y + m - t} C ${x + s + t} ${y + m - t}, ${x + s + t} ${y + m + t}, ${x + s} ${y + m + t}`;
  const bottomSeg = bottomIn
    ? `L ${x + m + 6.5} ${y + s} C ${x + m + 6.5} ${y + s - 6.5}, ${x + m - 6.5} ${y + s - 6.5}, ${x + m - 6.5} ${y + s}`
    : "";
  const leftSeg = leftIn
    ? `L ${x} ${y + m + 6.5} C ${x + 6.5} ${y + m + 6.5}, ${x + 6.5} ${y + m - 6.5}, ${x} ${y + m - 6.5}`
    : "";

  return `M ${x} ${y} ${topSeg} L ${x + s} ${y} ${rightSeg} L ${x + s} ${y + s} ${bottomSeg} L ${x} ${y + s} ${leftSeg} Z`;
}

export function generateSliderCaptcha() {
  const p = pickPlate();
  const size = LOCAL_SLIDER_PIECE_SIZE;
  const targetX = randomInt(84, LOCAL_CAPTCHA_WIDTH - size - 24);
  const targetY = randomInt(24, LOCAL_CAPTCHA_HEIGHT - size - 22);
  const pieceWidth = size + 16;
  const variant = randomInt(4);
  const { scene } = buildProceduralScene(LOCAL_CAPTCHA_WIDTH, LOCAL_CAPTCHA_HEIGHT, p, "sc");

  const socketPath = jigsawPath(targetX, targetY, size, variant);
  const piecePath = jigsawPath(6, targetY, size, variant);
  const cutoutHatchDef = `<pattern id="jf_cut_hatch" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="5" stroke="${p.cutoutHatch}" stroke-width="1.2"/></pattern>`;

  return {
    targetX,
    targetY,
    width: LOCAL_CAPTCHA_WIDTH,
    height: LOCAL_CAPTCHA_HEIGHT,
    pieceWidth,
    maxSlideX: LOCAL_CAPTCHA_WIDTH - size - 12,
    bgDataUrl: svgDoc(
      LOCAL_CAPTCHA_WIDTH,
      LOCAL_CAPTCHA_HEIGHT,
      `<defs>${scene.defs}${cutoutHatchDef}</defs>${scene.body}` +
        `<path d="${socketPath}" fill="${p.cutoutFill}"/>` +
        `<path d="${socketPath}" fill="url(#jf_cut_hatch)" stroke="${p.cutoutStroke}" stroke-width="1.2" stroke-dasharray="3 2.5"/>`,
    ),
    pieceDataUrl: svgDoc(
      pieceWidth,
      LOCAL_CAPTCHA_HEIGHT,
      `<defs>${scene.defs}<clipPath id="jf_piece_clip"><path d="${piecePath}"/></clipPath></defs>` +
        `<g clip-path="url(#jf_piece_clip)"><g transform="translate(${6 - targetX}, 0)">${scene.body}</g></g>` +
        `<path d="${piecePath}" fill="none" stroke="${p.pieceHighlight}" stroke-width="2.6" opacity="0.82"/>` +
        `<path d="${piecePath}" fill="none" stroke="${p.pieceStroke}" stroke-width="1.5"/>`,
    ),
  };
}

export function generateWordClickCaptcha() {
  const p = pickPlate();
  const { scene } = buildProceduralScene(LOCAL_CAPTCHA_WIDTH, LOCAL_CAPTCHA_HEIGHT, p, "sc");
  const pool = [...WORD_POOL];
  const bands = [
    [34, 76],
    [98, 138],
    [160, 202],
    [224, 266],
  ].sort(() => randomInt(3) - 1);

  const items: Array<{ char: string; x: number; y: number; angle: number }> = [];
  for (const [minX, maxX] of bands) {
    let x = randomInt(minX, maxX + 1);
    let y = randomInt(34, LOCAL_CAPTCHA_HEIGHT - 33);
    for (let attempt = 0; attempt < 24; attempt += 1) {
      const cx = randomInt(minX, maxX + 1);
      const cy = randomInt(34, LOCAL_CAPTCHA_HEIGHT - 33);
      if (items.every((prev) => Math.hypot(prev.x - cx, prev.y - cy) >= 58)) {
        x = cx;
        y = cy;
        break;
      }
    }
    const char = pool.splice(randomInt(pool.length), 1)[0];
    items.push({ char, x, y, angle: randomInt(-16, 17) });
  }

  const glyphs = items
    .map(
      (it) =>
        `<g transform="translate(${it.x}, ${it.y})">` +
        `<circle cx="0" cy="0" r="21.5" fill="${p.bg}" opacity="0.72"/>` +
        `<circle cx="0" cy="0" r="19" fill="${p.tokenFill}" stroke="${p.tokenStroke}" stroke-width="1.35"/>` +
        `<g stroke="${p.inkMuted}" stroke-width="0.9" opacity="0.8">` +
        `<line x1="0" y1="-21.5" x2="0" y2="-18.5"/><line x1="0" y1="18.5" x2="0" y2="21.5"/>` +
        `<line x1="-21.5" y1="0" x2="-18.5" y2="0"/><line x1="18.5" y1="0" x2="21.5" y2="0"/>` +
        `</g>` +
        `<text x="0" y="7" text-anchor="middle" transform="rotate(${it.angle})" font-size="20" font-weight="600" font-family="'Geist Sans', system-ui, -apple-system, 'PingFang SC', 'Hiragino Sans GB', 'Noto Sans CJK SC', sans-serif" fill="${p.tokenInk}">${it.char}</text>` +
        `</g>`,
    )
    .join("");

  const targets = items.slice(0, 3).map(({ char, x, y }) => ({ char, x, y }));
  return {
    width: LOCAL_CAPTCHA_WIDTH,
    height: LOCAL_CAPTCHA_HEIGHT,
    promptChars: targets.map((t) => t.char),
    targets,
    bgDataUrl: svgDoc(LOCAL_CAPTCHA_WIDTH, LOCAL_CAPTCHA_HEIGHT, `<defs>${scene.defs}</defs>${scene.body}${glyphs}`),
  };
}

// 8 Distinct Swiss/Braun Rotatable Precision Instruments (every instrument has unmistakable 12-o'clock upright polarity)
type RotateInstrumentBuilder = (size: number, cx: number, cy: number, p: PlateTheme, rng: Rng) => { defs: string; body: string };

function dialTicks(cx: number, cy: number, rOuter: number, stepDeg: number, startDeg: number, endDeg: number, p: PlateTheme): string {
  const out: string[] = [];
  for (let deg = startDeg; deg <= endDeg; deg += stepDeg) {
    const rad = ((deg - 90) * Math.PI) / 180;
    const isMajor = deg % 30 === 0;
    const len = isMajor ? 7 : 3.5;
    const x1 = cx + Math.cos(rad) * (rOuter - len);
    const y1 = cy + Math.sin(rad) * (rOuter - len);
    const x2 = cx + Math.cos(rad) * rOuter;
    const y2 = cy + Math.sin(rad) * rOuter;
    out.push(`<line x1="${f(x1)}" y1="${f(y1)}" x2="${f(x2)}" y2="${f(y2)}" stroke="${isMajor ? p.inkStrong : p.inkMuted}" stroke-width="${isMajor ? 1.25 : 0.8}"/>`);
  }
  return out.join("");
}

// 1. Braun Dial Pointer
const instBraunDialPointer: RotateInstrumentBuilder = (size, cx, cy, p, rng) => {
  const tickStep = rng.bool() ? 10 : 15;
  return {
    defs: "",
    body:
      `<rect width="${size}" height="${size}" fill="${p.bg}"/>` +
      `<circle cx="${cx}" cy="${cy}" r="50" fill="none" stroke="${p.gridMinor}" stroke-width="0.9"/>` +
      `<rect x="0" y="${cy + 24}" width="${size}" height="${size - (cy + 24)}" fill="${p.inkStrong}"/>` +
      `<line x1="0" y1="${cy + 24}" x2="${size}" y2="${cy + 24}" stroke="${p.accent}" stroke-width="1.6"/>` +
      `<circle cx="${cx - 16}" cy="${cy + 38}" r="2.2" fill="${p.bg}" opacity="0.65"/>` +
      `<circle cx="${cx}" cy="${cy + 38}" r="2.5" fill="${p.accent}"/>` +
      `<circle cx="${cx + 16}" cy="${cy + 38}" r="2.2" fill="${p.bg}" opacity="0.65"/>` +
      dialTicks(cx, cy, 64, tickStep, -75, 75, p) +
      `<polygon points="${cx},12 ${cx + 5},21 ${cx - 5},21" fill="${p.accent}"/>` +
      `<path d="M ${cx} 22 L ${cx + 6.5} ${cy + 6} L ${cx} ${cy + 14} L ${cx - 6.5} ${cy + 6} Z" fill="${p.inkStrong}"/>` +
      `<polygon points="${cx},22 ${cx + 3.4},40 ${cx - 3.4},40" fill="${p.accent}"/>` +
      `<circle cx="${cx}" cy="${cy}" r="8" fill="${p.surface}" stroke="${p.inkStrong}" stroke-width="2"/>` +
      `<circle cx="${cx}" cy="${cy}" r="2.6" fill="${p.inkStrong}"/>`,
  };
};

// 2. Gyro Compass Needle
const instGyroCompassNeedle: RotateInstrumentBuilder = (size, cx, cy, p) => ({
  defs: "",
  body:
    `<rect width="${size}" height="${size}" fill="${p.bg}"/>` +
    `<circle cx="${cx}" cy="${cy}" r="54" fill="none" stroke="${p.gridMajor}" stroke-width="0.9" stroke-dasharray="3 3"/>` +
    `<circle cx="${cx}" cy="${cy}" r="34" fill="none" stroke="${p.gridMinor}" stroke-width="0.9"/>` +
    `<line x1="12" y1="${cy}" x2="${size - 12}" y2="${cy}" stroke="${p.inkMuted}" stroke-width="0.9"/>` +
    dialTicks(cx, cy, 65, 15, -60, 60, p) +
    `<rect x="0" y="${cy + 36}" width="${size}" height="40" fill="${p.inkStrong}"/>` +
    `<line x1="18" y1="${cy + 36}" x2="${size - 18}" y2="${cy + 36}" stroke="${p.inkStrong}" stroke-width="1.5"/>` +
    `<polygon points="${cx},15 ${cx + 13},${cy} ${cx},${cy - 8}" fill="${p.accent}"/>` +
    `<polygon points="${cx},15 ${cx - 13},${cy} ${cx},${cy - 8}" fill="${p.inkStrong}"/>` +
    `<path d="M ${cx - 8} ${cy} L ${cx} ${cy + 32} L ${cx + 8} ${cy} L ${cx} ${cy + 8} Z" fill="${p.bg}" stroke="${p.inkMid}" stroke-width="1.5"/>` +
    `<circle cx="${cx}" cy="29" r="2.6" fill="${p.bg}"/>` +
    `<circle cx="${cx}" cy="${cy}" r="6.5" fill="${p.surface}" stroke="${p.inkStrong}" stroke-width="1.8"/>` +
    `<circle cx="${cx}" cy="${cy}" r="2.2" fill="${p.accent}"/>`,
});

// 3. Optical Vernier Disc
const instOpticalVernierDisc: RotateInstrumentBuilder = (size, cx, cy, p) => {
  const vernierTicks = Array.from({ length: 13 }, (_, i) => {
    const x = cx - 42 + i * 7;
    const tall = i % 3 === 0;
    return `<line x1="${x}" y1="${cy + 14}" x2="${x}" y2="${cy + (tall ? 27 : 21)}" stroke="${p.bg}" stroke-width="${tall ? 1.3 : 0.85}" opacity="0.85"/>`;
  }).join("");
  return {
    defs: "",
    body:
      `<rect width="${size}" height="${size}" fill="${p.bg}"/>` +
      `<circle cx="${cx}" cy="${cy - 8}" r="42" fill="${p.surface}" stroke="${p.gridMajor}" stroke-width="1"/>` +
      `<path d="M ${cx - 28} 34 L ${cx - 28} 24 L ${cx - 18} 24 M ${cx + 18} 24 L ${cx + 28} 24 L ${cx + 28} 34" fill="none" stroke="${p.inkMid}" stroke-width="1.3"/>` +
      `<line x1="${cx}" y1="16" x2="${cx}" y2="${cy + 8}" stroke="${p.gridMajor}" stroke-width="0.9" stroke-dasharray="2 2"/>` +
      `<polygon points="${cx},22 ${cx + 16},52 ${cx + 7},52 ${cx},38 ${cx - 7},52 ${cx - 16},52" fill="${p.inkStrong}"/>` +
      `<circle cx="${cx}" cy="64" r="4.5" fill="${p.accent}"/>` +
      `<rect x="0" y="${cy + 10}" width="${size}" height="${size - (cy + 10)}" fill="${p.inkStrong}"/>` +
      `<line x1="0" y1="${cy + 10}" x2="${size}" y2="${cy + 10}" stroke="${p.accent}" stroke-width="1.8"/>` +
      vernierTicks +
      `<polygon points="${cx},${cy + 11} ${cx - 4},${cy + 4} ${cx + 4},${cy + 4}" fill="${p.accent}"/>`,
  };
};

// 4. Relay Vector Prism
const instRelayVectorPrism: RotateInstrumentBuilder = (size, cx, _cy, p) => ({
  defs: "",
  body:
    `<rect width="${size}" height="${size}" fill="${p.bg}"/>` +
    `<path d="M ${cx - 13.8} 20.4 A 18 18 0 0 1 ${cx + 13.8} 20.4" fill="none" stroke="${p.accent}" stroke-width="1.35" opacity="0.8"/>` +
    `<path d="M ${cx - 18.6} 15.3 A 25 25 0 0 1 ${cx + 18.6} 15.3" fill="none" stroke="${p.inkMuted}" stroke-width="1" stroke-dasharray="3 3"/>` +
    `<circle cx="${cx}" cy="22" r="3.2" fill="${p.accent}"/>` +
    `<polygon points="${cx},32 ${cx + 31},90 ${cx - 31},90" fill="${p.inkStrong}"/>` +
    `<polygon points="${cx},50 ${cx + 14},78 ${cx - 14},78" fill="${p.bg}"/>` +
    `<polygon points="${cx},60 ${cx + 6},72 ${cx - 6},72" fill="${p.accent}"/>` +
    `<rect x="${cx - 36}" y="98" width="72" height="9" rx="1.5" fill="${p.inkMid}"/>` +
    `<rect x="${cx - 48}" y="112" width="96" height="14" rx="1.5" fill="${p.inkStrong}"/>` +
    `<line x1="0" y1="130" x2="${size}" y2="130" stroke="${p.gridMajor}" stroke-width="1"/>`,
});

// 5. Calibrated Horizon Indicator
const instCalibratedHorizonIndicator: RotateInstrumentBuilder = (size, cx, cy, p) => {
  const hy = cy + 4;
  const skyFill = p.mode === "dark" ? "#242424" : "#ffffff";
  const groundFill = p.mode === "dark" ? "#090909" : "#dfdfdf";
  return {
    defs: `<pattern id="jf_hor_h" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="6" stroke="${p.inkMid}" stroke-width="1.2" opacity="0.4"/></pattern>`,
    body:
      `<rect width="${size}" height="${hy}" fill="${skyFill}"/>` +
      `<rect y="${hy}" width="${size}" height="${size - hy}" fill="${groundFill}"/>` +
      `<rect y="${hy}" width="${size}" height="${size - hy}" fill="url(#jf_hor_h)"/>` +
      // Perspective ground rays converging to center horizon
      `<g stroke="${p.inkMid}" stroke-width="0.95" opacity="0.72">` +
      `<line x1="${cx}" y1="${hy}" x2="12" y2="${size}"/><line x1="${cx}" y1="${hy}" x2="46" y2="${size}"/>` +
      `<line x1="${cx}" y1="${hy}" x2="${size - 46}" y2="${size}"/><line x1="${cx}" y1="${hy}" x2="${size - 12}" y2="${size}"/>` +
      `</g>` +
      // Sky pitch ladder
      `<g stroke="${p.inkStrong}" stroke-width="1.2" opacity="0.82">` +
      `<line x1="${cx - 22}" y1="${hy - 16}" x2="${cx + 22}" y2="${hy - 16}"/>` +
      `<line x1="${cx - 14}" y1="${hy - 30}" x2="${cx + 14}" y2="${hy - 30}"/>` +
      `<line x1="${cx - 8}" y1="${hy - 44}" x2="${cx + 8}" y2="${hy - 44}"/>` +
      `</g>` +
      `<polygon points="${cx},13 ${cx + 6},23 ${cx - 6},23" fill="${p.accent}"/>` +
      `<line x1="0" y1="${hy}" x2="${size}" y2="${hy}" stroke="${p.accent}" stroke-width="2.2"/>` +
      // Upright aircraft datum silhouette resting on horizon
      `<path d="M ${cx - 34} ${hy} L ${cx - 11} ${hy} L ${cx} ${hy - 11} L ${cx + 11} ${hy} L ${cx + 34} ${hy}" fill="none" stroke="${p.inkStrong}" stroke-width="2.4" stroke-linejoin="round"/>` +
      `<line x1="${cx}" y1="${hy - 11}" x2="${cx}" y2="${hy - 23}" stroke="${p.inkStrong}" stroke-width="2.4"/>` +
      `<circle cx="${cx}" cy="${hy}" r="3.2" fill="${p.inkStrong}"/>`,
  };
};

// 6. Precision Pendulum Gauge
const instPrecisionPendulumGauge: RotateInstrumentBuilder = (size, cx, _cy, p) => ({
  defs: "",
  body:
    `<rect width="${size}" height="${size}" fill="${p.bg}"/>` +
    `<path d="M 29.9 43.3 A 75 75 0 0 1 118.1 43.3" fill="none" stroke="${p.gridMajor}" stroke-width="1.15"/>` +
    `<path d="M 41.1 58.7 A 56 56 0 0 1 106.9 58.7" fill="none" stroke="${p.gridMinor}" stroke-width="0.9" stroke-dasharray="3 3"/>` +
    dialTicks(cx, 104, 84, 12, -36, 36, p) +
    // Standing tapered pendulum tower & sliding bob
    `<polygon points="${cx},18 ${cx + 4.8},104 ${cx - 4.8},104" fill="${p.inkStrong}"/>` +
    `<polygon points="${cx - 12},40 ${cx + 12},40 ${cx + 8},54 ${cx - 8},54" fill="${p.accent}" stroke="${p.inkStrong}" stroke-width="1.2"/>` +
    `<circle cx="${cx}" cy="47" r="2.2" fill="${p.bg}"/>` +
    // Grounded heavy trapezoidal metronome base
    `<polygon points="${cx - 28},104 ${cx + 28},104 ${cx + 42},128 ${cx - 42},128" fill="${p.inkStrong}"/>` +
    `<line x1="${cx - 20}" y1="115" x2="${cx + 20}" y2="115" stroke="${p.bg}" stroke-width="1.4" opacity="0.7"/>` +
    `<rect x="${cx - 38}" y="128" width="16" height="5" fill="${p.inkMid}"/>` +
    `<rect x="${cx + 22}" y="128" width="16" height="5" fill="${p.inkMid}"/>`,
});

// 7. Acoustic Level Meter (Braun VU Face)
const instAcousticLevelMeter: RotateInstrumentBuilder = (size, cx, cy, p) => ({
  defs: "",
  body:
    `<rect width="${size}" height="${size}" fill="${p.surface}"/>` +
    `<path d="M 28.8 50.1 A 59 59 0 0 1 119.2 50.1" fill="none" stroke="${p.gridMajor}" stroke-width="1.15"/>` +
    `<path d="M 55.9 25 A 65.5 65.5 0 0 1 92.1 25" fill="none" stroke="${p.accent}" stroke-width="3.6"/>` +
    dialTicks(cx, cy + 14, 68, 10, -50, 50, p) +
    // Vertical zero-center meter needle pointing straight to 12 o'clock
    `<line x1="${cx}" y1="${cy + 14}" x2="${cx}" y2="21" stroke="${p.inkStrong}" stroke-width="2.4" stroke-linecap="round"/>` +
    `<circle cx="${cx}" cy="26" r="2.8" fill="${p.accent}"/>` +
    // Solid brushed instrument lower chassis block
    `<rect x="0" y="${cy + 14}" width="${size}" height="${size - (cy + 14)}" fill="${p.inkStrong}"/>` +
    `<line x1="0" y1="${cy + 14}" x2="${size}" y2="${cy + 14}" stroke="${p.inkMid}" stroke-width="1.5"/>` +
    `<circle cx="${cx}" cy="${cy + 14}" r="11" fill="${p.inkMid}" stroke="${p.bg}" stroke-width="1.4"/>` +
    `<circle cx="${cx}" cy="${cy + 14}" r="4" fill="${p.bg}"/>` +
    `<circle cx="${cx - 32}" cy="${cy + 34}" r="4.5" fill="none" stroke="${p.bg}" stroke-width="1.2" opacity="0.65"/>` +
    `<line x1="${cx - 35}" y1="${cy + 31}" x2="${cx - 29}" y2="${cy + 37}" stroke="${p.bg}" stroke-width="1.1" opacity="0.65"/>` +
    `<circle cx="${cx + 32}" cy="${cy + 34}" r="4.5" fill="none" stroke="${p.bg}" stroke-width="1.2" opacity="0.65"/>` +
    `<line x1="${cx + 29}" y1="${cy + 37}" x2="${cx + 35}" y2="${cy + 31}" stroke="${p.bg}" stroke-width="1.1" opacity="0.65"/>`,
});

// 8. Architectural Plumb Elevation
const instArchitecturalPlumbElevation: RotateInstrumentBuilder = (size, cx, cy, p) => {
  const groundY = cy + 28;
  return {
    defs: `<pattern id="jf_plumb_h" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(-45)"><line x1="0" y1="0" x2="0" y2="6" stroke="${p.inkMid}" stroke-width="1.3" opacity="0.5"/></pattern>`,
    body:
      `<rect width="${size}" height="${size}" fill="${p.bg}"/>` +
      // Horizontal elevation sky ticks
      `<g stroke="${p.gridMajor}" stroke-width="0.9">` +
      `<line x1="16" y1="36" x2="${size - 16}" y2="36" stroke-dasharray="3 3"/>` +
      `<line x1="16" y1="62" x2="${size - 16}" y2="62" stroke-dasharray="3 3"/>` +
      `<line x1="16" y1="84" x2="${size - 16}" y2="84"/>` +
      `</g>` +
      // Subterranean ground slab
      `<rect x="0" y="${groundY}" width="${size}" height="${size - groundY}" fill="${p.bgSubtle}"/>` +
      `<rect x="0" y="${groundY}" width="${size}" height="${size - groundY}" fill="url(#jf_plumb_h)"/>` +
      `<line x1="0" y1="${groundY}" x2="${size}" y2="${groundY}" stroke="${p.inkStrong}" stroke-width="2.2"/>` +
      // Stepped modernist signal tower anchored firmly on groundY
      `<rect x="${cx - 24}" y="${groundY - 22}" width="48" height="22" fill="${p.inkStrong}"/>` +
      `<rect x="${cx - 15}" y="${groundY - 46}" width="30" height="24" fill="${p.inkMid}" stroke="${p.inkStrong}" stroke-width="1.2"/>` +
      `<rect x="${cx - 7}" y="${groundY - 64}" width="14" height="18" fill="${p.inkStrong}"/>` +
      `<line x1="${cx}" y1="${groundY - 64}" x2="${cx}" y2="21" stroke="${p.inkStrong}" stroke-width="2.2"/>` +
      `<rect x="${cx - 8}" y="${groundY - 14}" width="16" height="6" fill="${p.bg}"/>` +
      `<circle cx="${cx}" cy="20" r="6.5" fill="${p.accentSoft}" stroke="${p.accent}" stroke-width="1.4"/>` +
      `<circle cx="${cx}" cy="20" r="3" fill="${p.accent}"/>`,
  };
};

const ROTATE_INSTRUMENTS: readonly RotateInstrumentBuilder[] = [
  instBraunDialPointer,
  instGyroCompassNeedle,
  instOpticalVernierDisc,
  instRelayVectorPrism,
  instCalibratedHorizonIndicator,
  instPrecisionPendulumGauge,
  instAcousticLevelMeter,
  instArchitecturalPlumbElevation,
];

const nextInstrumentIdx = createCyclePicker(ROTATE_INSTRUMENTS.length);

export function generateRotateCaptcha() {
  const p = pickPlate();
  const size = 148;
  const cx = 74;
  const cy = 74;
  const initialAngle = randomInt(55, 306);
  const instIdx = nextInstrumentIdx();
  const rng = createRng(randomInt(1, 0x7fffffff));
  const inst = ROTATE_INSTRUMENTS[instIdx](size, cx, cy, p, rng);

  const body =
    `<defs><clipPath id="jf_rot_disc"><circle cx="${cx}" cy="${cy}" r="70"/></clipPath>${inst.defs}</defs>` +
    `<g clip-path="url(#jf_rot_disc)">${inst.body}</g>` +
    `<circle cx="${cx}" cy="${cy}" r="70" fill="none" stroke="${p.inkMid}" stroke-width="1.25"/>` +
    `<circle cx="${cx}" cy="${cy}" r="72" fill="none" stroke="${p.gridMajor}" stroke-width="0.75"/>`;

  return {
    size,
    initialAngle,
    targetAngle: (360 - initialAngle) % 360,
    imageDataUrl: svgDoc(size, size, body),
  };
}

// Aperiodic seam-crossing structural registration layer for concat captcha (zero periodic ambiguity).
function concatAlignmentOverlay(_w: number, h: number, splitY: number, p: PlateTheme, rng: Rng): string {
  const xA = rng.int(38, 78);
  const xB = rng.int(124, 174);
  const xC = rng.int(218, 260);
  const shiftOrder = rng.int(0, 2);
  const xs = [xA, xB, xC];
  const xPillar = xs[shiftOrder % 3];
  const xDiamond = xs[(shiftOrder + 1) % 3];
  const xCircle = xs[(shiftOrder + 2) % 3];
  const diagDir = rng.bool() ? 1 : -1;

  return (
    `<g>` +
    // Anchor 1: Hollow framed calibration column with cross-ticks spanning splitY
    `<rect x="${xPillar - 6}" y="20" width="12" height="${h - 40}" rx="1.5" fill="${p.surface}" fill-opacity="0.82" stroke="${p.inkStrong}" stroke-width="1.3"/>` +
    `<line x1="${xPillar - 6}" y1="${splitY - 14}" x2="${xPillar + 6}" y2="${splitY + 14}" stroke="${p.inkStrong}" stroke-width="1.3"/>` +
    `<line x1="${xPillar}" y1="26" x2="${xPillar}" y2="${h - 26}" stroke="${p.inkMuted}" stroke-width="0.9" stroke-dasharray="3 3"/>` +
    // Anchor 2: Solid datum rib + surgical Terminal Green diamond registration gate split right on splitY
    `<rect x="${xDiamond - 3}" y="16" width="6" height="${h - 32}" fill="${p.inkStrong}" opacity="0.88"/>` +
    `<polygon points="${xDiamond},${splitY - 16} ${xDiamond + 10},${splitY} ${xDiamond},${splitY + 16} ${xDiamond - 10},${splitY}" fill="${p.bg}" stroke="${p.accent}" stroke-width="1.8"/>` +
    `<circle cx="${xDiamond}" cy="${splitY}" r="3" fill="${p.accent}"/>` +
    // Anchor 3: Concentric circle + diagonal truss vector straddling splitY
    `<line x1="${xCircle - 20 * diagDir}" y1="${splitY - 36}" x2="${xCircle + 20 * diagDir}" y2="${splitY + 36}" stroke="${p.inkStrong}" stroke-width="1.6"/>` +
    `<circle cx="${xCircle}" cy="${splitY}" r="14" fill="${p.surface}" fill-opacity="0.72" stroke="${p.inkStrong}" stroke-width="1.4"/>` +
    `<circle cx="${xCircle}" cy="${splitY}" r="6" fill="none" stroke="${p.accent}" stroke-width="1.3"/>` +
    `</g>`
  );
}

export function generateConcatCaptcha() {
  const p = pickPlate();
  const splitY = randomInt(64, 92);
  const targetX = randomInt(54, LOCAL_CAPTCHA_WIDTH - 64);
  const { scene, rng } = buildProceduralScene(LOCAL_CAPTCHA_WIDTH, LOCAL_CAPTCHA_HEIGHT, p, "sc");
  const fullBody = scene.body + concatAlignmentOverlay(LOCAL_CAPTCHA_WIDTH, LOCAL_CAPTCHA_HEIGHT, splitY, p, rng);

  return {
    width: LOCAL_CAPTCHA_WIDTH,
    height: LOCAL_CAPTCHA_HEIGHT,
    splitY,
    targetX,
    maxSlideX: LOCAL_CAPTCHA_WIDTH,
    bgDataUrl: svgDoc(LOCAL_CAPTCHA_WIDTH, LOCAL_CAPTCHA_HEIGHT, `<defs>${scene.defs}</defs>${fullBody}`),
    topDataUrl: svgDoc(
      LOCAL_CAPTCHA_WIDTH,
      splitY,
      `<defs>${scene.defs}</defs>` +
        `<g transform="translate(${-targetX}, 0)">${fullBody}</g>` +
        `<g transform="translate(${LOCAL_CAPTCHA_WIDTH - targetX}, 0)">${fullBody}</g>` +
        `<line x1="0" y1="${splitY - 0.75}" x2="${LOCAL_CAPTCHA_WIDTH}" y2="${splitY - 0.75}" stroke="${p.accent}" stroke-width="1.5"/>`,
    ),
  };
}
