import { memo, type ReactNode } from "react";
import { cn } from "@/lib/utils";

export const BraunTickMeter = memo(function BraunTickMeter({
  value, ticks = 24, label, valueText, detail, warnAt = 75, criticalAt = 90, highLoadAt = 88,
  size = "sm", tone = "auto", inverted = false, showPip = true, compact = false, className,
}: {
  value: number | null | undefined; ticks?: number; label?: ReactNode; valueText?: ReactNode; detail?: ReactNode;
  warnAt?: number; criticalAt?: number; highLoadAt?: number; size?: "sm" | "md"; tone?: "auto" | "primary" | "online" | "warning" | "critical";
  inverted?: boolean; showPip?: boolean; compact?: boolean; className?: string;
}) {
  const valid = value != null && Number.isFinite(value), clamped = valid ? Math.min(100, Math.max(0, value)) : 0;
  const resolved = tone !== "auto" ? tone : !valid ? "primary" : value >= criticalAt ? "critical" : value >= warnAt ? "warning" : "online";
  const count = Math.max(8, Math.min(60, Math.round(ticks))), activeCount = valid && clamped > 0 ? Math.max(1, Math.round((clamped / 100) * count)) : 0;
  const highIdx = Math.floor((Math.min(100, Math.max(0, highLoadAt)) / 100) * count), isHigh = valid && (clamped >= highLoadAt || resolved === "critical");
  const majorStep = count >= 30 ? 10 : count % 6 === 0 ? 6 : count % 4 === 0 ? 4 : 5;
  const labelCls = inverted ? "text-white/60 dark:text-[#0a0a0a]/60" : "text-muted-foreground";
  const pipCls = isHigh ? "bg-[#ff1744]" : resolved === "warning" ? (inverted ? "bg-[#a1a1a1] dark:bg-[#666666]" : "bg-[#666666] dark:bg-[#a1a1a1]") : inverted ? "bg-[#3dd68c] dark:bg-[#297a3a]" : "bg-[#297a3a] dark:bg-[#3dd68c]";
  const valCls = isHigh ? "text-[#d91b38] dark:text-[#ff4d6a]" : inverted ? "text-white dark:text-[#0a0a0a]" : "text-foreground";
  const onCls = inverted ? "bg-white dark:bg-[#0a0a0a]" : "bg-[#171717] dark:bg-[#ededed]", offCls = inverted ? "bg-white/20 dark:bg-black/15" : "bg-black/[0.11] dark:bg-white/[0.14]";
  return (
    <div className={cn("flex flex-col", compact ? "gap-1" : "gap-2", className)}>
      {!compact && (label !== undefined || valueText !== undefined) && (
        <div className="flex items-center justify-between gap-2">
          <span className={cn("truncate font-mono text-[11px] font-normal tracking-[0.04em]", labelCls)}>{label}</span>
          <span className="inline-flex shrink-0 items-center gap-1">{showPip && valid && <span aria-hidden="true" className={cn("size-1 shrink-0 rounded-full", pipCls)} />}<span className={cn("font-mono text-xs font-normal tabular-nums [text-box:trim-both_cap_alphabetic]", valCls)}>{valueText !== undefined ? valueText : valid ? `${Math.round(clamped)}%` : "--"}</span></span>
        </div>
      )}
      <div role="meter" aria-label={typeof label === "string" ? label : undefined} aria-valuemin={0} aria-valuemax={100} aria-valuenow={valid ? Math.round(clamped * 10) / 10 : undefined} className={cn("flex w-full items-end justify-between [contain:layout_style_paint]", size === "md" ? "h-3" : "h-2")}>
        {Array.from({ length: count }, (_, i) => <span key={i} aria-hidden="true" className={cn("shrink-0 transition-[background-color] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none", count <= 28 ? "w-[1.5px]" : "w-px", i === 0 || i === count - 1 || (i + 1) % majorStep === 0 ? "h-full" : "h-[74%]", i < activeCount && isHigh && i >= highIdx ? "bg-[#ff1744]" : i < activeCount ? onCls : offCls)} />)}
      </div>
      {!compact && detail && <div className={cn("truncate font-mono text-[11px] tabular-nums", labelCls)}>{detail}</div>}
    </div>
  );
});
export default BraunTickMeter;
