import { useEffect, useMemo, useRef, type ReactNode } from "react";
import { useMotionEnabled } from "@/components/MotionPolicy";
import { cn } from "@/lib/utils";

/** Shared theme-mutation observer so multiple Canvas primitives stay synced without duplicating observers. */
const themeListeners = new Set<() => void>();
let themeObserver: MutationObserver | null = null;

function subscribeThemeChange(listener: () => void): () => void {
  if (typeof document === "undefined" || typeof MutationObserver === "undefined") {
    return () => {};
  }
  themeListeners.add(listener);
  if (!themeObserver) {
    themeObserver = new MutationObserver(() => {
      themeListeners.forEach((cb) => cb());
    });
    themeObserver.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["class", "data-mode", "data-theme", "style"],
    });
  }
  return () => {
    themeListeners.delete(listener);
    if (themeListeners.size === 0 && themeObserver) {
      themeObserver.disconnect();
      themeObserver = null;
    }
  };
}

function isDarkDocument(): boolean {
  if (typeof document === "undefined") return false;
  const root = document.documentElement;
  return root.classList.contains("dark") || root.dataset.mode === "dark";
}

function readCssToken(style: CSSStyleDeclaration, name: string, fallback: string): string {
  const value = style.getPropertyValue(name).trim();
  return value || fallback;
}

function safeGet2DContext(canvas: HTMLCanvasElement): CanvasRenderingContext2D | null {
  try {
    return canvas.getContext("2d");
  } catch {
    return null;
  }
}

function prefersReducedMotionNow(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return false;
  try {
    return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  } catch {
    return false;
  }
}

/**
 * Crisp 9px architectural '+' blueprint registration tick (pure CSS hairlines, zero SVG).
 */
export function CrosshairMark({ size = 9, className }: { size?: number; className?: string }) {
  return (
    <span
      aria-hidden="true"
      style={{ width: size, height: size }}
      className={cn(
        "pointer-events-none relative inline-block shrink-0 text-[#c9c9c9] dark:text-[#333333]",
        "before:pointer-events-none before:absolute before:top-0 before:bottom-0 before:left-1/2 before:w-px before:-translate-x-1/2 before:bg-current before:content-['']",
        "after:pointer-events-none after:absolute after:top-1/2 after:right-0 after:left-0 after:h-px after:-translate-y-1/2 after:bg-current after:content-['']",
        className,
      )}
    />
  );
}

export interface CliLine {
  kind: "cmd" | "ok" | "meta";
  text: string;
}

/**
 * Authentic DESIGN.md CLI output panel (#ffffff surface, translucent 1px hairline ring,
 * 6px radius, ▲ commands in #171717, ✓ confirmations in #297a3a, Geist Mono 12px).
 */
export function CliOutputPanel({
  lines,
  title,
  caption,
  action,
  className,
}: {
  lines: ReadonlyArray<CliLine>;
  title?: ReactNode;
  caption?: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "overflow-hidden rounded-[6px] bg-card bg-clip-padding text-foreground [box-shadow:var(--geist-shadow-subtle-2)]",
        className,
      )}
    >
      {title || caption || action ? (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-black/[0.08] px-4 py-2 dark:border-white/[0.08]">
          <div className="flex min-w-0 items-center gap-2">
            {title ? <span className="geist-eyebrow text-foreground">{title}</span> : null}
            {caption ? (
              <span className="font-mono text-[11px] tracking-[0.04em] text-muted-foreground tabular-nums">{caption}</span>
            ) : null}
          </div>
          {action ? <div className="shrink-0">{action}</div> : null}
        </div>
      ) : null}
      <div className="space-y-1.5 p-4 font-mono text-[12px] leading-[1.6] font-normal tabular-nums">
        {lines.map((line, index) => (
          <div key={`${line.kind}-${index}`} className="flex items-start gap-2.5">
            {line.kind === "cmd" ? (
              <span aria-hidden="true" className="mt-[1px] shrink-0 text-[10px] text-foreground select-none">
                ▲
              </span>
            ) : line.kind === "ok" ? (
              <span aria-hidden="true" className="shrink-0 text-[var(--ink-terminal)] select-none">
                ✓
              </span>
            ) : (
              <span aria-hidden="true" className="shrink-0 text-muted-foreground select-none">
                ·
              </span>
            )}
            <span
              className={cn(
                "min-w-0 break-all whitespace-pre-wrap",
                line.kind === "meta" ? "text-muted-foreground" : "text-foreground select-all",
              )}
            >
              {line.text}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

/**
 * High-DPI programmatic HTML5 Canvas monochrome micro-waveform (1.25px crisp hairline stroke).
 */
export function MicroSparkline({
  data,
  width = 160,
  height = 24,
  variant = "light",
  showBaseline = true,
  showDot = true,
  strokeWidth = 1.25,
  className,
  ariaLabel,
}: {
  data: ReadonlyArray<number | null | undefined>;
  width?: number;
  height?: number;
  variant?: "light" | "inverted" | "terminal";
  showBaseline?: boolean;
  showDot?: boolean;
  strokeWidth?: number;
  className?: string;
  ariaLabel?: string;
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  const normalized = useMemo(() => {
    const parsed = data.map((v) => {
      if (v === null || v === undefined) return null;
      const n = Number(v);
      return Number.isFinite(n) ? n : null;
    });
    const valid = parsed.filter((v): v is number => v !== null);
    if (!valid.length) return { parsed, lo: 0, hi: 1, hasValues: false };
    let lo = Math.min(...valid);
    let hi = Math.max(...valid);
    if (hi - lo < 1e-6) {
      const span = Math.max(1, Math.abs(lo) * 0.15);
      lo -= span;
      hi += span;
    }
    return { parsed, lo, hi, hasValues: true };
  }, [data]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const draw = () => {
      const ctx = safeGet2DContext(canvas);
      if (!ctx) return;

      const rect = canvas.getBoundingClientRect();
      const cssW = Math.max(1, Math.round(rect.width || width));
      const cssH = Math.max(1, Math.round(rect.height || height));
      const dpr = Math.min(typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1, 3);

      const pixelW = Math.max(1, Math.round(cssW * dpr));
      const pixelH = Math.max(1, Math.round(cssH * dpr));
      if (canvas.width !== pixelW || canvas.height !== pixelH) {
        canvas.width = pixelW;
        canvas.height = pixelH;
      }

      ctx.save();
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, cssW, cssH);

      const dark = isDarkDocument();
      const cs = getComputedStyle(document.documentElement);
      const strokeColor =
        variant === "inverted"
          ? readCssToken(cs, "--surface-inverted-foreground", dark ? "#0a0a0a" : "#ffffff")
          : variant === "terminal"
            ? readCssToken(cs, "--ink-terminal", dark ? "#3dd68c" : "#297a3a")
            : readCssToken(cs, "--foreground", dark ? "#ededed" : "#171717");

      const baseColor =
        variant === "inverted"
          ? dark
            ? "rgba(0, 0, 0, 0.2)"
            : "rgba(255, 255, 255, 0.24)"
          : variant === "terminal"
            ? dark
              ? "rgba(61, 214, 140, 0.24)"
              : "rgba(41, 122, 58, 0.24)"
            : dark
              ? "rgba(255, 255, 255, 0.14)"
              : "rgba(0, 0, 0, 0.1)";

      const washTop =
        variant === "inverted"
          ? dark
            ? "rgba(0, 0, 0, 0.08)"
            : "rgba(255, 255, 255, 0.1)"
          : variant === "terminal"
            ? dark
              ? "rgba(61, 214, 140, 0.12)"
              : "rgba(41, 122, 58, 0.1)"
            : dark
              ? "rgba(237, 237, 237, 0.07)"
              : "rgba(23, 23, 23, 0.055)";

      if (showBaseline) {
        const baseY = Math.floor(cssH - 2.5) + 0.5;
        ctx.save();
        ctx.strokeStyle = baseColor;
        ctx.lineWidth = 1;
        ctx.setLineDash([2, 2]);
        ctx.beginPath();
        ctx.moveTo(2, baseY);
        ctx.lineTo(cssW - 2, baseY);
        ctx.stroke();
        ctx.restore();
      }

      if (normalized.hasValues) {
        const padX = 3;
        const padY = 3;
        const innerW = Math.max(1, cssW - padX * 2);
        const innerH = Math.max(1, cssH - padY * 2);
        const { parsed, lo, hi } = normalized;
        const denom = Math.max(1, parsed.length - 1);

        const segments: Array<Array<{ x: number; y: number }>> = [];
        let current: Array<{ x: number; y: number }> = [];
        let lastPoint: { x: number; y: number } | null = null;

        for (let i = 0; i < parsed.length; i += 1) {
          const val = parsed[i];
          if (val === null) {
            if (current.length) {
              segments.push(current);
              current = [];
            }
            continue;
          }
          const x = padX + (parsed.length === 1 ? innerW / 2 : (i / denom) * innerW);
          const norm = Math.min(1, Math.max(0, (val - lo) / (hi - lo)));
          const y = padY + (1 - norm) * innerH;
          const pt = { x, y };
          current.push(pt);
          lastPoint = pt;
        }
        if (current.length) segments.push(current);

        // Subtle monochrome vertical gradient wash underneath continuous segments
        const fillGrad = ctx.createLinearGradient(0, padY, 0, cssH - 2);
        fillGrad.addColorStop(0, washTop);
        fillGrad.addColorStop(1, "rgba(0, 0, 0, 0)");

        ctx.lineWidth = strokeWidth;
        ctx.lineCap = "round";
        ctx.lineJoin = "round";
        ctx.strokeStyle = strokeColor;

        for (const seg of segments) {
          if (seg.length > 1) {
            ctx.beginPath();
            ctx.moveTo(seg[0].x, cssH - 2.5);
            for (const pt of seg) ctx.lineTo(pt.x, pt.y);
            ctx.lineTo(seg[seg.length - 1].x, cssH - 2.5);
            ctx.closePath();
            ctx.fillStyle = fillGrad;
            ctx.fill();
          }

          ctx.beginPath();
          if (seg.length === 1) {
            ctx.moveTo(seg[0].x - 0.5, seg[0].y);
            ctx.lineTo(seg[0].x + 0.5, seg[0].y);
          } else {
            ctx.moveTo(seg[0].x, seg[0].y);
            for (let i = 1; i < seg.length; i += 1) ctx.lineTo(seg[i].x, seg[i].y);
          }
          ctx.stroke();
        }

        if (showDot && lastPoint) {
          ctx.beginPath();
          ctx.arc(lastPoint.x, lastPoint.y, 2, 0, Math.PI * 2);
          ctx.fillStyle = strokeColor;
          ctx.fill();
        }
      }

      ctx.restore();
    };

    draw();
    const unsubTheme = subscribeThemeChange(draw);
    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver(draw);
      ro.observe(canvas);
    }
    return () => {
      unsubTheme();
      ro?.disconnect();
    };
  }, [normalized, width, height, variant, showBaseline, showDot, strokeWidth]);

  return (
    <canvas
      ref={canvasRef}
      width={width}
      height={height}
      style={{ height }}
      role={ariaLabel ? "img" : undefined}
      aria-label={ariaLabel}
      aria-hidden={ariaLabel ? undefined : true}
      className={cn("block shrink-0", className)}
    />
  );
}

/* -------------------------------------------------------------------------- */
/* ForwardTopologyPlate — HiDPI Programmatic Swiss Isometric Relay Lithograph */
/* -------------------------------------------------------------------------- */

const PLATE_W = 640;
const PLATE_H = 520;
const ISO_COS = Math.cos(Math.PI / 6); // 0.8660254
const ISO_SIN = 0.5;
const ORIGIN_X = 320;
const ORIGIN_Y = 348;

interface Pt2 {
  x: number;
  y: number;
}

function iso(u: number, v: number, z = 0): Pt2 {
  return {
    x: ORIGIN_X + (u - v) * ISO_COS,
    y: ORIGIN_Y + (u + v) * ISO_SIN - z,
  };
}

interface PlatePalette {
  dark: boolean;
  bg: string;
  card: string;
  faceTop: string;
  faceLeft: string;
  faceRight: string;
  fg: string;
  secondary: string;
  subtle: string;
  faint: string;
  terminal: string;
  terminalHalo: string;
  gridLine: string;
  gridAxis: string;
  footprint: string;
  monoFont: string;
}

function readPlatePalette(): PlatePalette {
  const dark = isDarkDocument();
  const cs = getComputedStyle(document.documentElement);
  const bg = readCssToken(cs, "--background", dark ? "#0a0a0a" : "#fafafa");
  const card = readCssToken(cs, "--card", dark ? "#111111" : "#ffffff");
  const fg = readCssToken(cs, "--foreground", dark ? "#ededed" : "#171717");
  const secondary = readCssToken(cs, "--ink-secondary", dark ? "#a1a1a1" : "#4d4d4d");
  const subtle = readCssToken(cs, "--ink-subtle", dark ? "#666666" : "#8f8f8f");
  const faint = readCssToken(cs, "--ink-faint", dark ? "#2a2a2a" : "#c9c9c9");
  const terminal = readCssToken(cs, "--ink-terminal", dark ? "#3dd68c" : "#297a3a");

  return {
    dark,
    bg,
    card,
    faceTop: card,
    faceLeft: dark ? "#151515" : "#fcfcfc",
    faceRight: dark ? "#0d0d0d" : "#f2f2f2",
    fg,
    secondary,
    subtle,
    faint,
    terminal,
    terminalHalo: dark ? "rgba(61, 214, 140, 0.28)" : "rgba(41, 122, 58, 0.2)",
    gridLine: dark ? "rgba(237, 237, 237, 0.085)" : "rgba(23, 23, 23, 0.075)",
    gridAxis: dark ? "rgba(237, 237, 237, 0.16)" : "rgba(23, 23, 23, 0.14)",
    footprint: dark ? "rgba(237, 237, 237, 0.05)" : "rgba(23, 23, 23, 0.045)",
    monoFont: "'Geist Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
  };
}

function tracePoly(ctx: CanvasRenderingContext2D, pts: ReadonlyArray<Pt2>) {
  if (!pts.length) return;
  ctx.beginPath();
  ctx.moveTo(pts[0].x, pts[0].y);
  for (let i = 1; i < pts.length; i += 1) ctx.lineTo(pts[i].x, pts[i].y);
  ctx.closePath();
}

function drawIsoBox(
  ctx: CanvasRenderingContext2D,
  u0: number,
  u1: number,
  v0: number,
  v1: number,
  z0: number,
  z1: number,
  p: PlatePalette,
  strokeWidth = 1.25,
) {
  // Left face (+v = v1, facing viewer-left)
  const leftFace = [iso(u0, v1, z0), iso(u1, v1, z0), iso(u1, v1, z1), iso(u0, v1, z1)];
  // Right face (+u = u1, facing viewer-right)
  const rightFace = [iso(u1, v1, z0), iso(u1, v0, z0), iso(u1, v0, z1), iso(u1, v1, z1)];
  // Top face (+z = z1)
  const topFace = [iso(u0, v0, z1), iso(u1, v0, z1), iso(u1, v1, z1), iso(u0, v1, z1)];

  ctx.lineJoin = "round";
  ctx.lineWidth = strokeWidth;
  ctx.strokeStyle = p.fg;

  tracePoly(ctx, leftFace);
  ctx.fillStyle = p.faceLeft;
  ctx.fill();
  ctx.stroke();

  tracePoly(ctx, rightFace);
  ctx.fillStyle = p.faceRight;
  ctx.fill();
  ctx.stroke();

  tracePoly(ctx, topFace);
  ctx.fillStyle = p.faceTop;
  ctx.fill();
  ctx.stroke();
}

function measureTrackedTextWidth(ctx: CanvasRenderingContext2D, text: string, trackingPx: number): number {
  const chars = Array.from(text);
  if (!chars.length) return 0;
  let totalW = trackingPx * Math.max(0, chars.length - 1);
  for (let i = 0; i < chars.length; i += 1) totalW += ctx.measureText(chars[i]).width;
  return totalW;
}

function drawTrackedText(
  ctx: CanvasRenderingContext2D,
  text: string,
  x: number,
  y: number,
  trackingPx: number,
  align: "left" | "right",
) {
  const chars = Array.from(text);
  if (!chars.length) return;
  const widths = chars.map((ch) => ctx.measureText(ch).width);
  const totalW = widths.reduce((sum, w) => sum + w, 0) + trackingPx * Math.max(0, chars.length - 1);
  let cursor = align === "right" ? x - totalW : x;
  ctx.textAlign = "left";
  for (let i = 0; i < chars.length; i += 1) {
    ctx.fillText(chars[i], cursor, y);
    cursor += widths[i] + trackingPx;
  }
}

function drawPacketPulse(
  ctx: CanvasRenderingContext2D,
  from: Pt2,
  to: Pt2,
  progress: number,
  color: string,
  animated: boolean,
) {
  const t = Math.max(0.06, Math.min(0.94, progress));
  const hx = from.x + (to.x - from.x) * t;
  const hy = from.y + (to.y - from.y) * t;

  if (animated) {
    const tailT = Math.max(0, t - 0.24);
    const tx = from.x + (to.x - from.x) * tailT;
    const ty = from.y + (to.y - from.y) * tailT;
    const grad = ctx.createLinearGradient(tx, ty, hx, hy);
    grad.addColorStop(0, "rgba(0, 0, 0, 0)");
    grad.addColorStop(1, color);

    ctx.save();
    ctx.strokeStyle = grad;
    ctx.lineWidth = 2;
    ctx.lineCap = "round";
    ctx.beginPath();
    ctx.moveTo(tx, ty);
    ctx.lineTo(hx, hy);
    ctx.stroke();
    ctx.restore();
  }

  ctx.save();
  ctx.fillStyle = color;
  ctx.beginPath();
  ctx.arc(hx, hy, animated ? 2.4 : 2.1, 0, Math.PI * 2);
  ctx.fill();
  ctx.restore();
}

function renderTopologyPlate(ctx: CanvasRenderingContext2D, p: PlatePalette, timeMs: number, animated: boolean) {
  // 1. Corner architectural '+' registration marks & datum center ticks
  ctx.save();
  ctx.strokeStyle = p.subtle;
  ctx.lineWidth = 0.75;
  ctx.lineCap = "square";
  const corners: ReadonlyArray<[number, number]> = [
    [32, 32],
    [608, 32],
    [32, 488],
    [608, 488],
  ];
  for (const [cx, cy] of corners) {
    ctx.beginPath();
    ctx.moveTo(cx - 8, cy);
    ctx.lineTo(cx - 3.2, cy);
    ctx.moveTo(cx + 3.2, cy);
    ctx.lineTo(cx + 8, cy);
    ctx.moveTo(cx, cy - 8);
    ctx.lineTo(cx, cy - 3.2);
    ctx.moveTo(cx, cy + 3.2);
    ctx.lineTo(cx, cy + 8);
    ctx.stroke();

    ctx.beginPath();
    ctx.arc(cx, cy, 2.2, 0, Math.PI * 2);
    ctx.stroke();
  }
  // Subtle top/bottom centerline ticks
  ctx.beginPath();
  ctx.moveTo(320, 27);
  ctx.lineTo(320, 33);
  ctx.moveTo(320, 487);
  ctx.lineTo(320, 493);
  ctx.stroke();
  ctx.restore();

  // 2. 30-degree axonometric ground datum grid
  const GRID = 128;
  const DIVS = 6;
  ctx.save();
  ctx.strokeStyle = p.gridLine;
  ctx.lineWidth = 0.75;
  for (let i = 0; i <= DIVS; i += 1) {
    const k = -GRID + (i / DIVS) * GRID * 2;
    const isOuter = i === 0 || i === DIVS;
    ctx.strokeStyle = isOuter ? p.gridAxis : p.gridLine;

    const a1 = iso(k, -GRID, 0);
    const a2 = iso(k, GRID, 0);
    ctx.beginPath();
    ctx.moveTo(a1.x, a1.y);
    ctx.lineTo(a2.x, a2.y);
    ctx.stroke();

    const b1 = iso(-GRID, k, 0);
    const b2 = iso(GRID, k, 0);
    ctx.beginPath();
    ctx.moveTo(b1.x, b1.y);
    ctx.lineTo(b2.x, b2.y);
    ctx.stroke();
  }

  // Subtle datum intersection dots along center axes
  ctx.fillStyle = p.faint;
  for (let i = 1; i < DIVS; i += 1) {
    const k = -GRID + (i / DIVS) * GRID * 2;
    const ptA = iso(k, 0, 0);
    const ptB = iso(0, k, 0);
    ctx.fillRect(ptA.x - 0.75, ptA.y - 0.75, 1.5, 1.5);
    ctx.fillRect(ptB.x - 0.75, ptB.y - 0.75, 1.5, 1.5);
  }
  ctx.restore();

  // 3. Monolith ground footprints & elevated core shadow projection
  const coreU0 = -110, coreU1 = -42, coreV0 = -110, coreV1 = -42, coreZ0 = 22, coreZ1 = 132;
  const ingU0 = -110, ingU1 = -60, ingV0 = 34, ingV1 = 88, ingZ0 = 0, ingZ1 = 82;
  const egrU0 = 34, egrU1 = 88, egrV0 = -110, egrV1 = -60, egrZ0 = 0, egrZ1 = 82;

  ctx.save();
  ctx.fillStyle = p.footprint;
  // Core projected shadow on ground plane
  const coreFoot = [iso(coreU0, coreV0, 0), iso(coreU1, coreV0, 0), iso(coreU1, coreV1, 0), iso(coreU0, coreV1, 0)];
  tracePoly(ctx, coreFoot);
  ctx.fill();
  ctx.strokeStyle = p.gridAxis;
  ctx.lineWidth = 0.7;
  ctx.setLineDash([2.5, 2.5]);
  ctx.stroke();
  ctx.setLineDash([]);

  // Vertical plumb drop lines anchoring elevated core to datum footprint
  ctx.strokeStyle = p.faint;
  ctx.lineWidth = 0.7;
  for (const [u, v] of [
    [coreU0, coreV1],
    [coreU1, coreV1],
    [coreU1, coreV0],
  ] as const) {
    const gPt = iso(u, v, 0);
    const bPt = iso(u, v, coreZ0);
    ctx.beginPath();
    ctx.moveTo(gPt.x, gPt.y);
    ctx.lineTo(bPt.x, bPt.y);
    ctx.stroke();
  }

  // Ground shadow offsets for Ingress & Egress
  const ingShadow = [iso(ingU0 + 4, ingV0 + 4, 0), iso(ingU1 + 6, ingV0 + 4, 0), iso(ingU1 + 6, ingV1 + 6, 0), iso(ingU0 + 4, ingV1 + 6, 0)];
  tracePoly(ctx, ingShadow);
  ctx.fill();
  const egrShadow = [iso(egrU0 + 4, egrV0 + 4, 0), iso(egrU1 + 6, egrV0 + 4, 0), iso(egrU1 + 6, egrV1 + 6, 0), iso(egrU0 + 4, egrV1 + 6, 0)];
  tracePoly(ctx, egrShadow);
  ctx.fill();
  ctx.restore();

  // Ground-plane dashed conduit projections (z = 0)
  const conduitU = -76;
  const conduitV = -76;
  const conduitZ = 44;
  ctx.save();
  ctx.strokeStyle = p.subtle;
  ctx.lineWidth = 0.85;
  ctx.setLineDash([3, 3]);
  const gIng = iso(conduitU, ingV0, 0);
  const gCoreL = iso(conduitU, coreV1, 0);
  const gCoreR = iso(coreU1, conduitV, 0);
  const gEgr = iso(egrU0, conduitV, 0);
  ctx.beginPath();
  ctx.moveTo(gIng.x, gIng.y);
  ctx.lineTo(gCoreL.x, gCoreL.y);
  ctx.moveTo(gCoreR.x, gCoreR.y);
  ctx.lineTo(gEgr.x, gEgr.y);
  ctx.stroke();
  ctx.restore();

  // 4. Node 2 (Back-most in painter's order): Central Elevated Encrypted Relay Core
  drawIsoBox(ctx, coreU0, coreU1, coreV0, coreV1, coreZ0, coreZ1, p, 1.35);

  ctx.save();
  // Recessed chassis frames on left (+v = coreV1) & right (+u = coreU1) faces
  ctx.strokeStyle = p.secondary;
  ctx.lineWidth = 0.8;
  tracePoly(ctx, [
    iso(coreU0 + 8, coreV1, coreZ0 + 11),
    iso(coreU1 - 8, coreV1, coreZ0 + 11),
    iso(coreU1 - 8, coreV1, coreZ1 - 11),
    iso(coreU0 + 8, coreV1, coreZ1 - 11),
  ]);
  ctx.stroke();
  tracePoly(ctx, [
    iso(coreU1, coreV1 - 8, coreZ0 + 11),
    iso(coreU1, coreV0 + 8, coreZ0 + 11),
    iso(coreU1, coreV0 + 8, coreZ1 - 11),
    iso(coreU1, coreV1 - 8, coreZ1 - 11),
  ]);
  ctx.stroke();

  // Precision cooling louvre slots
  ctx.strokeStyle = p.subtle;
  ctx.lineWidth = 0.75;
  for (const zSlot of [44, 56, 68, 80, 92]) {
    const l1 = iso(coreU0 + 14, coreV1, zSlot);
    const l2 = iso(coreU1 - 14, coreV1, zSlot);
    ctx.beginPath();
    ctx.moveTo(l1.x, l1.y);
    ctx.lineTo(l2.x, l2.y);
    ctx.stroke();

    const r1 = iso(coreU1, coreV1 - 14, zSlot);
    const r2 = iso(coreU1, coreV0 + 14, zSlot);
    ctx.beginPath();
    ctx.moveTo(r1.x, r1.y);
    ctx.lineTo(r2.x, r2.y);
    ctx.stroke();
  }

  // Concentric isometric top intake rings on Core top deck
  const coreTop = iso((coreU0 + coreU1) / 2, (coreV0 + coreV1) / 2, coreZ1);
  const ringSpecs: ReadonlyArray<[number, string, number]> = [
    [25, p.secondary, 0.85],
    [16, p.subtle, 0.7],
    [7.5, p.faint, 0.7],
  ];
  for (const [r, col, lw] of ringSpecs) {
    ctx.strokeStyle = col;
    ctx.lineWidth = lw;
    ctx.beginPath();
    ctx.ellipse(coreTop.x, coreTop.y, r * ISO_COS, r * ISO_SIN, 0, 0, Math.PI * 2);
    ctx.stroke();
  }
  // Subtle crosshair index on Core top deck
  ctx.strokeStyle = p.faint;
  ctx.lineWidth = 0.65;
  const topA = iso(coreU0 + 12, (coreV0 + coreV1) / 2, coreZ1);
  const topB = iso(coreU1 - 12, (coreV0 + coreV1) / 2, coreZ1);
  const topC = iso((coreU0 + coreU1) / 2, coreV0 + 12, coreZ1);
  const topD = iso((coreU0 + coreU1) / 2, coreV1 - 12, coreZ1);
  ctx.beginPath();
  ctx.moveTo(topA.x, topA.y);
  ctx.lineTo(topB.x, topB.y);
  ctx.moveTo(topC.x, topC.y);
  ctx.lineTo(topD.x, topD.y);
  ctx.stroke();

  // Single surgical Terminal Green status LED on Core front-left face
  const ledPt = iso(coreU1 - 16, coreV1, coreZ1 - 21);
  const pulse = animated ? 0.5 + 0.5 * Math.sin(timeMs * 0.0028) : 0.45;
  if (animated) {
    ctx.fillStyle = p.terminalHalo;
    ctx.globalAlpha = 0.35 + pulse * 0.45;
    ctx.beginPath();
    ctx.arc(ledPt.x, ledPt.y, 6.2 + pulse * 1.4, 0, Math.PI * 2);
    ctx.fill();
    ctx.globalAlpha = 1;
  }
  ctx.strokeStyle = p.subtle;
  ctx.lineWidth = 0.65;
  ctx.beginPath();
  ctx.arc(ledPt.x, ledPt.y, 5, 0, Math.PI * 2);
  ctx.stroke();
  ctx.fillStyle = p.terminal;
  ctx.beginPath();
  ctx.arc(ledPt.x, ledPt.y, 2.7, 0, Math.PI * 2);
  ctx.fill();

  // Conduit port sockets on Core faces
  const coreInPort = iso(conduitU, coreV1, conduitZ);
  const coreOutPort = iso(coreU1, conduitV, conduitZ);
  for (const port of [coreInPort, coreOutPort]) {
    ctx.fillStyle = p.card;
    ctx.strokeStyle = p.fg;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.arc(port.x, port.y, 3, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
  }
  ctx.restore();

  // 5. Elevated Relay Conduit Pipes + Live Packet Pulses (between Core and Front Monoliths)
  const ingOutPort = iso(conduitU, ingV0, conduitZ);
  const egrInPort = iso(egrU0, conduitV, conduitZ);

  ctx.save();
  // Parallel secondary carrier rail (subtle offset +6z)
  ctx.strokeStyle = p.subtle;
  ctx.lineWidth = 0.75;
  ctx.setLineDash([2, 3]);
  const ingHi = iso(conduitU, ingV0, conduitZ + 8);
  const coreInHi = iso(conduitU, coreV1, conduitZ + 8);
  const coreOutHi = iso(coreU1, conduitV, conduitZ + 8);
  const egrHi = iso(egrU0, conduitV, conduitZ + 8);
  ctx.beginPath();
  ctx.moveTo(ingHi.x, ingHi.y);
  ctx.lineTo(coreInHi.x, coreInHi.y);
  ctx.moveTo(coreOutHi.x, coreOutHi.y);
  ctx.lineTo(egrHi.x, egrHi.y);
  ctx.stroke();
  ctx.setLineDash([]);

  // Primary active relay conduit rails
  ctx.strokeStyle = p.fg;
  ctx.lineWidth = 1.25;
  ctx.lineCap = "round";
  ctx.beginPath();
  ctx.moveTo(ingOutPort.x, ingOutPort.y);
  ctx.lineTo(coreInPort.x, coreInPort.y);
  ctx.moveTo(coreOutPort.x, coreOutPort.y);
  ctx.lineTo(egrInPort.x, egrInPort.y);
  ctx.stroke();

  // Precision directional arrowheads at span midpoints
  const drawChevron = (a: Pt2, b: Pt2, tPos: number) => {
    const mx = a.x + (b.x - a.x) * tPos;
    const my = a.y + (b.y - a.y) * tPos;
    const ang = Math.atan2(b.y - a.y, b.x - a.x);
    const len = 5.2;
    ctx.beginPath();
    ctx.moveTo(mx - Math.cos(ang - 0.52) * len, my - Math.sin(ang - 0.52) * len);
    ctx.lineTo(mx, my);
    ctx.lineTo(mx - Math.cos(ang + 0.52) * len, my - Math.sin(ang + 0.52) * len);
    ctx.stroke();
  };
  drawChevron(ingOutPort, coreInPort, 0.56);
  drawChevron(coreOutPort, egrInPort, 0.56);
  ctx.restore();

  // Animated or calibrated static packet pulses
  if (animated) {
    const cycle = (timeMs / 2800) % 1;
    drawPacketPulse(ctx, ingOutPort, coreInPort, cycle, p.fg, true);
    drawPacketPulse(ctx, ingOutPort, coreInPort, (cycle + 0.5) % 1, p.secondary, true);
    drawPacketPulse(ctx, coreOutPort, egrInPort, (cycle + 0.18) % 1, p.terminal, true);
    drawPacketPulse(ctx, coreOutPort, egrInPort, (cycle + 0.68) % 1, p.fg, true);
  } else {
    drawPacketPulse(ctx, ingOutPort, coreInPort, 0.34, p.fg, false);
    drawPacketPulse(ctx, coreOutPort, egrInPort, 0.38, p.terminal, false);
  }

  // 6. Node 1 (Left-Front): Ingress Monolith
  drawIsoBox(ctx, ingU0, ingU1, ingV0, ingV1, ingZ0, ingZ1, p, 1.25);
  ctx.save();
  ctx.strokeStyle = p.subtle;
  ctx.lineWidth = 0.75;
  for (const zSlot of [18, 30, 42, 54, 66]) {
    const a = iso(ingU0 + 8, ingV1, zSlot);
    const b = iso(ingU1 - 8, ingV1, zSlot);
    ctx.beginPath();
    ctx.moveTo(a.x, a.y);
    ctx.lineTo(b.x, b.y);
    ctx.stroke();
  }
  for (const zSlot of [22, 34, 46, 58]) {
    const c = iso(ingU1, ingV1 - 8, zSlot);
    const d = iso(ingU1, ingV0 + 8, zSlot);
    ctx.beginPath();
    ctx.moveTo(c.x, c.y);
    ctx.lineTo(d.x, d.y);
    ctx.stroke();
  }
  // Top alignment bevel + status pin
  tracePoly(ctx, [
    iso(ingU0 + 10, ingV0 + 10, ingZ1),
    iso(ingU1 - 10, ingV0 + 10, ingZ1),
    iso(ingU1 - 10, ingV1 - 10, ingZ1),
    iso(ingU0 + 10, ingV1 - 10, ingZ1),
  ]);
  ctx.strokeStyle = p.faint;
  ctx.lineWidth = 0.7;
  ctx.stroke();
  const ingPin = iso(ingU1 - 10, ingV1, ingZ1 - 12);
  ctx.fillStyle = p.fg;
  ctx.beginPath();
  ctx.arc(ingPin.x, ingPin.y, 2.1, 0, Math.PI * 2);
  ctx.fill();
  ctx.restore();

  // 7. Node 3 (Right-Front): Egress Monolith
  drawIsoBox(ctx, egrU0, egrU1, egrV0, egrV1, egrZ0, egrZ1, p, 1.25);
  ctx.save();
  ctx.strokeStyle = p.subtle;
  ctx.lineWidth = 0.75;
  for (const zSlot of [22, 34, 46, 58]) {
    const a = iso(egrU0 + 8, egrV1, zSlot);
    const b = iso(egrU1 - 8, egrV1, zSlot);
    ctx.beginPath();
    ctx.moveTo(a.x, a.y);
    ctx.lineTo(b.x, b.y);
    ctx.stroke();
  }
  for (const zSlot of [18, 30, 42, 54, 66]) {
    const c = iso(egrU1, egrV1 - 8, zSlot);
    const d = iso(egrU1, egrV0 + 8, zSlot);
    ctx.beginPath();
    ctx.moveTo(c.x, c.y);
    ctx.lineTo(d.x, d.y);
    ctx.stroke();
  }
  tracePoly(ctx, [
    iso(egrU0 + 10, egrV0 + 10, egrZ1),
    iso(egrU1 - 10, egrV0 + 10, egrZ1),
    iso(egrU1 - 10, egrV1 - 10, egrZ1),
    iso(egrU0 + 10, egrV1 - 10, egrZ1),
  ]);
  ctx.strokeStyle = p.faint;
  ctx.lineWidth = 0.7;
  ctx.stroke();
  const egrPin = iso(egrU1, egrV1 - 10, egrZ1 - 12);
  ctx.fillStyle = p.fg;
  ctx.beginPath();
  ctx.arc(egrPin.x, egrPin.y, 2.1, 0, Math.PI * 2);
  ctx.fill();
  ctx.restore();

  // 8. Architectural Callout Leader Lines & Anchor Dots (measured against live font metrics for zero text crossing)
  const ingTitle = "▲ INGRESS EDGE";
  const ingSub = "PORT LISTEN · PROXY PROTOCOL";
  const coreTitle = "ENCRYPTED TUNNEL CORE";
  const coreSub = "GOST / REALM / MULTI-HOP";
  const egrTitle = "EGRESS TARGETS";
  const egrSub = "FAILOVER · RATE LIMITING";

  const titleFont = `500 8.5px ${p.monoFont}`;
  const subFont = `400 7.5px ${p.monoFont}`;

  ctx.save();
  ctx.font = titleFont;
  const ingTitleW = measureTrackedTextWidth(ctx, ingTitle, 0.65);
  const coreTitleW = measureTrackedTextWidth(ctx, coreTitle, 0.65);
  const egrTitleW = measureTrackedTextWidth(ctx, egrTitle, 0.65);
  ctx.font = subFont;
  const ingSubW = measureTrackedTextWidth(ctx, ingSub, 0.55);
  const coreSubW = measureTrackedTextWidth(ctx, coreSub, 0.55);
  const egrSubW = measureTrackedTextWidth(ctx, egrSub, 0.55);

  const ingMaxW = Math.max(ingTitleW, ingSubW);
  const coreMaxW = Math.max(coreTitleW, coreSubW);
  const egrMaxW = Math.max(egrTitleW, egrSubW);

  const ingAnchor = iso(ingU1 - 8, ingV0, ingZ1);
  const coreAnchor = iso(coreU1 - 8, coreV0 + 8, coreZ1);
  const egrAnchor = iso(egrU0 + 22, egrV1, 0);

  // Elbows sit strictly outside each two-line text block in open whitespace (never clamped back into text)
  const ingElbowX = Math.max(210, 56 + ingMaxW + 14);
  const coreElbowX = Math.min(418, 584 - coreMaxW - 16);
  const egrElbowX = Math.min(448, 584 - egrMaxW - 16);

  ctx.strokeStyle = p.subtle;
  ctx.lineWidth = 0.7;
  ctx.beginPath();
  // Ingress leader (top-left, turns down-right strictly past subtitle right edge)
  ctx.moveTo(ingAnchor.x, ingAnchor.y);
  ctx.lineTo(ingElbowX, 134);
  ctx.lineTo(56, 134);
  // Core leader (top-right, turns down-left strictly before label left edge)
  ctx.moveTo(coreAnchor.x, coreAnchor.y);
  ctx.lineTo(coreElbowX, 90);
  ctx.lineTo(584, 90);
  // Egress leader (bottom-right, rises up-left strictly before both right-aligned lines)
  ctx.moveTo(egrAnchor.x, egrAnchor.y);
  ctx.lineTo(egrElbowX, 412);
  ctx.lineTo(584, 412);
  ctx.stroke();

  ctx.fillStyle = p.fg;
  for (const pt of [ingAnchor, coreAnchor, egrAnchor]) {
    ctx.beginPath();
    ctx.arc(pt.x, pt.y, 1.8, 0, Math.PI * 2);
    ctx.fill();
  }
  ctx.restore();

  // 9. Clean Non-Overlapping Archival Mono Callouts
  ctx.save();
  ctx.textBaseline = "alphabetic";

  // Top header row
  ctx.font = `400 9px ${p.monoFont}`;
  ctx.fillStyle = p.secondary;
  drawTrackedText(ctx, "FIG. 01 — RELAY TOPOLOGY", 56, 36, 0.75, "left");

  ctx.font = `400 8px ${p.monoFont}`;
  ctx.fillStyle = p.subtle;
  drawTrackedText(ctx, "ISO 30° · SCALE 1:1", 584, 36, 0.65, "right");

  // Ingress callout
  ctx.font = titleFont;
  ctx.fillStyle = p.fg;
  drawTrackedText(ctx, ingTitle, 56, 128, 0.65, "left");
  ctx.font = subFont;
  ctx.fillStyle = p.subtle;
  drawTrackedText(ctx, ingSub, 56, 146, 0.55, "left");

  // Core callout
  ctx.font = titleFont;
  ctx.fillStyle = p.fg;
  drawTrackedText(ctx, coreTitle, 584, 84, 0.65, "right");
  ctx.font = subFont;
  ctx.fillStyle = p.subtle;
  drawTrackedText(ctx, coreSub, 584, 102, 0.55, "right");

  // Egress callout
  ctx.font = titleFont;
  ctx.fillStyle = p.fg;
  drawTrackedText(ctx, egrTitle, 584, 406, 0.65, "right");
  ctx.font = subFont;
  ctx.fillStyle = p.subtle;
  drawTrackedText(ctx, egrSub, 584, 424, 0.55, "right");

  // Bottom footer row
  ctx.font = `400 8px ${p.monoFont}`;
  ctx.fillStyle = p.subtle;
  drawTrackedText(ctx, "AXONOMETRIC DRAFT · CONTROL PLANE", 56, 491, 0.65, "left");

  ctx.font = `400 9px ${p.monoFont}`;
  ctx.fillStyle = p.secondary;
  drawTrackedText(ctx, "▲ PLATE 01/01", 584, 491, 0.75, "right");
  ctx.restore();
}

/**
 * Gallery-grade Swiss industrial isometric relay topology plate rendered programmatically
 * on a HiDPI HTML5 <canvas>. Adapts instantaneously to Paper Light <-> Carbon Dark switches,
 * honors prefers-reduced-motion, and pauses cleanly when the document is hidden.
 */
export function ForwardTopologyPlate({ className }: { className?: string }) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const motionEnabled = useMotionEnabled();

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = safeGet2DContext(canvas);
    if (!ctx) return;

    let palette = readPlatePalette();
    let rafId = 0;
    let disposed = false;

    const shouldAnimate = () =>
      motionEnabled && !prefersReducedMotionNow() && (typeof document === "undefined" || !document.hidden);

    const drawFrame = (timeMs: number, animated: boolean) => {
      const rect = canvas.getBoundingClientRect();
      const cssW = Math.max(1, Math.round(rect.width || PLATE_W));
      const cssH = Math.max(1, Math.round(rect.height || PLATE_H));
      const dpr = Math.min(typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1, 3);

      const pixelW = Math.max(1, Math.round(cssW * dpr));
      const pixelH = Math.max(1, Math.round(cssH * dpr));
      if (canvas.width !== pixelW || canvas.height !== pixelH) {
        canvas.width = pixelW;
        canvas.height = pixelH;
      }

      const scale = Math.min(cssW / PLATE_W, cssH / PLATE_H);
      const offsetX = (cssW - PLATE_W * scale) / 2;
      const offsetY = (cssH - PLATE_H * scale) / 2;

      ctx.save();
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, cssW, cssH);
      ctx.translate(offsetX, offsetY);
      ctx.scale(scale, scale);
      renderTopologyPlate(ctx, palette, timeMs, animated);
      ctx.restore();
    };

    const stopLoop = () => {
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
    };

    const syncRender = () => {
      if (disposed) return;
      stopLoop();
      const live = shouldAnimate();
      if (!live) {
        drawFrame(0, false);
        return;
      }
      const tick = (now: number) => {
        if (disposed || !shouldAnimate()) {
          rafId = 0;
          return;
        }
        drawFrame(now, true);
        rafId = requestAnimationFrame(tick);
      };
      drawFrame(typeof performance !== "undefined" ? performance.now() : 0, true);
      rafId = requestAnimationFrame(tick);
    };

    const onThemeChange = () => {
      palette = readPlatePalette();
      if (!rafId) drawFrame(0, false);
    };

    const onResize = () => {
      if (!rafId) drawFrame(0, false);
    };

    const onVisibilityOrMotion = () => {
      palette = readPlatePalette();
      syncRender();
    };

    syncRender();

    const unsubTheme = subscribeThemeChange(onThemeChange);
    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver(onResize);
      ro.observe(canvas);
    }

    const media =
      typeof window !== "undefined" && typeof window.matchMedia === "function"
        ? window.matchMedia("(prefers-reduced-motion: reduce)")
        : null;
    media?.addEventListener?.("change", onVisibilityOrMotion);
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVisibilityOrMotion);
      if (document.fonts && typeof document.fonts.ready?.then === "function") {
        void document.fonts.ready.then(() => {
          if (!disposed && !rafId) drawFrame(0, false);
        });
      }
    }

    return () => {
      disposed = true;
      stopLoop();
      unsubTheme();
      ro?.disconnect();
      media?.removeEventListener?.("change", onVisibilityOrMotion);
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibilityOrMotion);
      }
    };
  }, [motionEnabled]);

  return (
    <canvas
      ref={canvasRef}
      width={PLATE_W}
      height={PLATE_H}
      aria-hidden="true"
      className={cn("block aspect-[16/13] w-full max-w-[480px] select-none", className)}
    />
  );
}
