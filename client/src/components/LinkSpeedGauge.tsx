import { useEffect, useRef, type ReactNode } from "react";
import { gaugeFraction, gaugeStopLabel } from "@/lib/linkSpeedGauge";

export const LINK_SPEED_UPLOAD_COLOR = "var(--traffic-out)", LINK_SPEED_DOWNLOAD_COLOR = "var(--traffic-in)";

const CANVAS_W = 320, CANVAS_H = 256, CENTER_X = 160, CENTER_Y = 150;
const START_RAD = (135 * Math.PI) / 180, SWEEP_RAD = (270 * Math.PI) / 180;
const DOWNLOAD_RADIUS = 132, UPLOAD_RADIUS = 116, LABEL_RADIUS = 92, STROKE = 10;

function readColor(style: CSSStyleDeclaration, token: string, fallback: string) {
  const val = style.getPropertyValue(token).trim();
  return val || fallback;
}

function drawDial(
  ctx: CanvasRenderingContext2D,
  radius: number,
  color: string,
  trackColor: string,
  bgColor: string,
  f: number,
  pf: number,
  live: boolean,
) {
  ctx.save();
  ctx.lineWidth = STROKE;
  ctx.lineCap = "round";

  // Background track arc
  ctx.strokeStyle = trackColor;
  ctx.beginPath();
  ctx.arc(CENTER_X, CENTER_Y, radius, START_RAD, START_RAD + SWEEP_RAD, false);
  ctx.stroke();

  // Active value arc
  if (f > 0) {
    ctx.strokeStyle = color;
    ctx.beginPath();
    ctx.arc(CENTER_X, CENTER_Y, radius, START_RAD, START_RAD + SWEEP_RAD * f, false);
    ctx.stroke();
  }

  // Peak tick marker
  if (pf > 0 && pf - f > 0.004) {
    const a = START_RAD + SWEEP_RAD * pf;
    const rIn = radius - STROKE / 2 - 1;
    const rOut = radius + STROKE / 2 + 1;
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(CENTER_X + rIn * Math.cos(a), CENTER_Y + rIn * Math.sin(a));
    ctx.lineTo(CENTER_X + rOut * Math.cos(a), CENTER_Y + rOut * Math.sin(a));
    ctx.stroke();
  }

  // Live indicator pip
  if (live) {
    const a = START_RAD + SWEEP_RAD * f;
    const px = CENTER_X + radius * Math.cos(a);
    const py = CENTER_Y + radius * Math.sin(a);
    ctx.fillStyle = bgColor;
    ctx.strokeStyle = color;
    ctx.lineWidth = 3;
    ctx.beginPath();
    ctx.arc(px, py, STROKE / 2 + 2.5, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
  }
  ctx.restore();
}

export function LinkSpeedGauge({ stops, upload, download, uploadPeak, downloadPeak, liveDirection, animated = true, label, children }: {
  stops: readonly number[]; upload?: number; download?: number; uploadPeak?: number; downloadPeak?: number; liveDirection?: "upload" | "download"; animated?: boolean; label: string; children: ReactNode;
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const currentRef = useRef({ dl: 0, ul: 0 });
  const targetRef = useRef({ dl: 0, ul: 0, dlPeak: 0, ulPeak: 0, liveDirection, stops });

  targetRef.current = {
    dl: gaugeFraction(download, stops),
    ul: gaugeFraction(upload, stops),
    dlPeak: gaugeFraction(downloadPeak, stops),
    ulPeak: gaugeFraction(uploadPeak, stops),
    liveDirection,
    stops,
  };

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    let ctx: CanvasRenderingContext2D | null = null;
    try { ctx = canvas.getContext("2d"); } catch { return; }
    if (!ctx) return;

    let rafId = 0;
    let disposed = false;

    const paint = (dlF: number, ulF: number) => {
      if (!ctx) return;
      const rect = canvas.getBoundingClientRect();
      const cssW = Math.max(1, Math.round(rect.width || CANVAS_W));
      const cssH = Math.max(1, Math.round(rect.height || (cssW * CANVAS_H) / CANVAS_W));
      const dpr = Math.min(typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1, 3);
      const pixelW = Math.max(1, Math.round(cssW * dpr));
      const pixelH = Math.max(1, Math.round(cssH * dpr));
      if (canvas.width !== pixelW || canvas.height !== pixelH) {
        canvas.width = pixelW;
        canvas.height = pixelH;
      }

      const cs = getComputedStyle(document.documentElement);
      const dark = document.documentElement.classList.contains("dark") || document.documentElement.dataset.mode === "dark";
      const dlColor = readColor(cs, "--traffic-in", dark ? "#ededed" : "#171717");
      const ulColor = readColor(cs, "--traffic-out", dark ? "#3dd68c" : "#297a3a");
      const trackColor = readColor(cs, "--muted", dark ? "#171717" : "#f2f2f2");
      const bgColor = readColor(cs, "--background", dark ? "#0a0a0a" : "#fafafa");
      const mutedFg = readColor(cs, "--muted-foreground", dark ? "#a1a1a1" : "#666666");
      const monoFont = readColor(cs, "--font-geist-mono", "ui-monospace, SFMono-Regular, Menlo, monospace");

      const scale = Math.min(cssW / CANVAS_W, cssH / CANVAS_H);
      const offsetX = (cssW - CANVAS_W * scale) / 2;
      const offsetY = (cssH - CANVAS_H * scale) / 2;

      ctx.save();
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, cssW, cssH);
      ctx.translate(offsetX, offsetY);
      ctx.scale(scale, scale);

      const { dlPeak, ulPeak, liveDirection: liveDir, stops: curStops } = targetRef.current;
      drawDial(ctx, DOWNLOAD_RADIUS, dlColor, trackColor, bgColor, dlF, dlPeak, liveDir === "download");
      drawDial(ctx, UPLOAD_RADIUS, ulColor, trackColor, bgColor, ulF, ulPeak, liveDir === "upload");

      if (curStops.length > 1) {
        ctx.fillStyle = mutedFg;
        ctx.font = `400 11px ${monoFont}`;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        curStops.forEach((stop, i) => {
          const a = START_RAD + SWEEP_RAD * (i / (curStops.length - 1));
          ctx.fillText(gaugeStopLabel(stop), CENTER_X + LABEL_RADIUS * Math.cos(a), CENTER_Y + LABEL_RADIUS * Math.sin(a));
        });
      }

      ctx.restore();
    };

    const reduceMotion = typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const sync = () => {
      if (disposed) return;
      if (!animated || reduceMotion) {
        currentRef.current.dl = targetRef.current.dl;
        currentRef.current.ul = targetRef.current.ul;
        paint(currentRef.current.dl, currentRef.current.ul);
        return;
      }
      const step = () => {
        if (disposed) return;
        const dDl = targetRef.current.dl - currentRef.current.dl;
        const dUl = targetRef.current.ul - currentRef.current.ul;
        if (Math.abs(dDl) < 0.001 && Math.abs(dUl) < 0.001) {
          currentRef.current.dl = targetRef.current.dl;
          currentRef.current.ul = targetRef.current.ul;
          paint(currentRef.current.dl, currentRef.current.ul);
          rafId = 0;
          return;
        }
        currentRef.current.dl += dDl * 0.28;
        currentRef.current.ul += dUl * 0.28;
        paint(currentRef.current.dl, currentRef.current.ul);
        rafId = requestAnimationFrame(step);
      };
      cancelAnimationFrame(rafId);
      rafId = requestAnimationFrame(step);
    };

    sync();

    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver(() => paint(currentRef.current.dl, currentRef.current.ul));
      ro.observe(canvas);
    }
    const mo = typeof MutationObserver !== "undefined" ? new MutationObserver(() => paint(currentRef.current.dl, currentRef.current.ul)) : null;
    mo?.observe(document.documentElement, { attributes: true, attributeFilter: ["class", "data-mode", "data-theme"] });

    return () => {
      disposed = true;
      cancelAnimationFrame(rafId);
      ro?.disconnect();
      mo?.disconnect();
    };
  }, [stops, upload, download, uploadPeak, downloadPeak, liveDirection, animated]);

  return (
    <div className="relative mx-auto w-full max-w-[340px]">
      <canvas
        ref={canvasRef}
        width={CANVAS_W}
        height={CANVAS_H}
        role="img"
        aria-label={label}
        className="block aspect-[5/4] w-full select-none"
      />
      <div className="pointer-events-none absolute inset-x-0 top-[58.6%] flex -translate-y-1/2 flex-col items-center px-16 text-center">{children}</div>
    </div>
  );
}
