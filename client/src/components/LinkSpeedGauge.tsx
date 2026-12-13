import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { gaugeFraction, gaugeStopLabel } from "@/lib/linkSpeedGauge";

export const LINK_SPEED_UPLOAD_COLOR = "var(--traffic-out)", LINK_SPEED_DOWNLOAD_COLOR = "var(--traffic-in)";
const CENTER_X = 160, CENTER_Y = 150, START_ANGLE = 135, SWEEP = 270, DOWNLOAD_RADIUS = 132, UPLOAD_RADIUS = 116, LABEL_RADIUS = 92, STROKE = 10;
const point = (r: number, f: number) => { const a = ((START_ANGLE + SWEEP * f) * Math.PI) / 180; return { x: CENTER_X + r * Math.cos(a), y: CENTER_Y + r * Math.sin(a) }; };
const arcPath = (r: number) => { const from = point(r, 0), to = point(r, 1); return `M ${from.x.toFixed(2)} ${from.y.toFixed(2)} A ${r} ${r} 0 1 1 ${to.x.toFixed(2)} ${to.y.toFixed(2)}`; };

function Dial({ radius, color, value, peak, live, stops, animated }: { radius: number; color: string; value?: number; peak?: number; live: boolean; stops: readonly number[]; animated: boolean }) {
  const f = gaugeFraction(value, stops), pf = gaugeFraction(peak, stops), path = arcPath(radius), start = point(radius, 0);
  const pi = point(radius - STROKE / 2 - 1, pf), po = point(radius + STROKE / 2 + 1, pf);
  return <g>
    <path d={path} fill="none" strokeWidth={STROKE} strokeLinecap="round" className="stroke-muted" />
    <path d={path} fill="none" pathLength={1} strokeWidth={STROKE} strokeLinecap="round" strokeDasharray={`${f} 1`} className={animated ? "transition-[stroke-dasharray,opacity] duration-100 ease-linear motion-reduce:transition-none" : ""} style={{ stroke: color, opacity: f > 0 ? 1 : 0 }} />
    {pf > 0 && pf - f > 0.004 && <line x1={pi.x} y1={pi.y} x2={po.x} y2={po.y} strokeWidth={2} strokeLinecap="round" style={{ stroke: color }} />}
    {live && <circle cx={start.x} cy={start.y} r={STROKE / 2 + 2.5} strokeWidth={3} className={cn("fill-background", animated && "transition-transform duration-100 ease-linear")} style={{ stroke: color, transformOrigin: `${CENTER_X}px ${CENTER_Y}px`, transform: `rotate(${(SWEEP * f).toFixed(2)}deg)` }} />}
  </g>;
}

export function LinkSpeedGauge({ stops, upload, download, uploadPeak, downloadPeak, liveDirection, animated = true, label, children }: {
  stops: readonly number[]; upload?: number; download?: number; uploadPeak?: number; downloadPeak?: number; liveDirection?: "upload" | "download"; animated?: boolean; label: string; children: ReactNode;
}) {
  return <div className="relative mx-auto w-full max-w-[340px]">
    <svg viewBox="0 0 320 256" className="block w-full" role="img" aria-label={label}>
      <Dial radius={DOWNLOAD_RADIUS} color={LINK_SPEED_DOWNLOAD_COLOR} value={download} peak={downloadPeak} live={liveDirection === "download"} stops={stops} animated={animated} />
      <Dial radius={UPLOAD_RADIUS} color={LINK_SPEED_UPLOAD_COLOR} value={upload} peak={uploadPeak} live={liveDirection === "upload"} stops={stops} animated={animated} />
      {stops.map((stop, i) => { const p = point(LABEL_RADIUS, i / (stops.length - 1)); return <text key={stop} x={p.x} y={p.y} textAnchor="middle" dominantBaseline="central" className="fill-muted-foreground text-[11px] tabular-nums">{gaugeStopLabel(stop)}</text>; })}
    </svg>
    <div className="pointer-events-none absolute inset-x-0 top-[58.6%] flex -translate-y-1/2 flex-col items-center px-16 text-center">{children}</div>
  </div>;
}
