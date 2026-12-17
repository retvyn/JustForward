import { memo, type ReactNode } from "react";
import { cn } from "@/lib/utils";

type MetricBarTone = "auto" | "primary" | "online" | "warning" | "critical";

export interface BraunTickMeterProps {
  value: number | null | undefined;
  ticks?: number;
  label?: ReactNode;
  valueText?: ReactNode;
  detail?: ReactNode;
  warnAt?: number;
  criticalAt?: number;
  highLoadAt?: number;
  size?: "sm" | "md";
  tone?: MetricBarTone;
  inverted?: boolean;
  showPip?: boolean;
  compact?: boolean;
  className?: string;
}

function resolveMetricBarTone(
  value: number | null | undefined,
  warnAt = 75,
  criticalAt = 90,
): Exclude<MetricBarTone, "auto"> {
  if (value === null || value === undefined || !Number.isFinite(value)) return "primary";
  if (value >= criticalAt) return "critical";
  if (value >= warnAt) return "warning";
  return "online";
}

export const BraunTickMeter = memo(function BraunTickMeter({
  value,
  ticks = 24,
  label,
  valueText,
  detail,
  warnAt = 75,
  criticalAt = 90,
  highLoadAt = 88,
  size = "sm",
  tone = "auto",
  inverted = false,
  showPip = true,
  compact = false,
  className,
}: BraunTickMeterProps) {
  const isValid = value !== null && value !== undefined && Number.isFinite(value);
  const clamped = isValid ? Math.min(100, Math.max(0, value)) : 0;
  const resolvedTone = tone === "auto" ? resolveMetricBarTone(value, warnAt, criticalAt) : tone;
  const tickCount = Math.max(8, Math.min(60, Math.round(ticks)));
  const activeCount = isValid ? (clamped > 0 ? Math.max(1, Math.round((clamped / 100) * tickCount)) : 0) : 0;
  const highThresholdIndex = Math.floor((Math.min(100, Math.max(0, highLoadAt)) / 100) * tickCount);
  const isHighLoad = isValid && (clamped >= highLoadAt || resolvedTone === "critical");

  const displayValue = valueText !== undefined ? valueText : isValid ? `${Math.round(clamped)}%` : "--";

  const pipColorClass = isHighLoad
    ? "bg-[#ff1744]"
    : resolvedTone === "warning"
      ? inverted
        ? "bg-[#a1a1a1] dark:bg-[#666666]"
        : "bg-[#666666] dark:bg-[#a1a1a1]"
      : inverted
        ? "bg-[#3dd68c] dark:bg-[#297a3a]"
        : "bg-[#297a3a] dark:bg-[#3dd68c]";

  const valueTextClass = isHighLoad
    ? "text-[#d91b38] dark:text-[#ff4d6a]"
    : inverted
      ? "text-white dark:text-[#0a0a0a]"
      : "text-foreground";

  const labelTextClass = inverted ? "text-white/60 dark:text-[#0a0a0a]/60" : "text-muted-foreground";
  const activeTickClass = inverted ? "bg-white dark:bg-[#0a0a0a]" : "bg-[#171717] dark:bg-[#ededed]";
  const inactiveTickClass = inverted ? "bg-white/20 dark:bg-black/15" : "bg-black/[0.11] dark:bg-white/[0.14]";

  const heightClass = size === "md" ? "h-3" : "h-2.5";
  const tickWidthClass = tickCount <= 28 ? "w-[1.5px]" : "w-px";
  const majorStep = tickCount >= 30 ? 10 : tickCount % 6 === 0 ? 6 : tickCount % 4 === 0 ? 4 : 5;

  const showHeader = !compact && (label !== undefined || valueText !== undefined);
  const meterAriaLabel = typeof label === "string" ? label : undefined;

  return (
    <div className={cn("flex flex-col", compact ? "gap-1" : "gap-1.5", className)}>
      {showHeader ? (
        <div className="flex items-center justify-between gap-2">
          {label !== undefined ? (
            <span className={cn("truncate font-mono text-[11px] font-normal tracking-[0.04em]", labelTextClass)}>
              {label}
            </span>
          ) : (
            <span />
          )}
          <span className="inline-flex shrink-0 items-center gap-1.5">
            {showPip && isValid ? (
              <span aria-hidden="true" className={cn("size-[5px] shrink-0 rounded-full", pipColorClass)} />
            ) : null}
            <span
              className={cn(
                "font-mono text-xs font-normal tabular-nums [text-box:trim-both_cap_alphabetic]",
                valueTextClass,
              )}
            >
              {displayValue}
            </span>
          </span>
        </div>
      ) : null}

      <div
        role="meter"
        aria-label={meterAriaLabel}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={isValid ? Math.round(clamped * 10) / 10 : undefined}
        className={cn("flex w-full items-end justify-between [contain:layout_style_paint]", heightClass)}
      >
        {Array.from({ length: tickCount }, (_, index) => {
          const isMajor = index === 0 || index === tickCount - 1 || (index + 1) % majorStep === 0;
          const isActive = index < activeCount;
          const isHigh = isActive && isHighLoad && index >= highThresholdIndex;
          return (
            <span
              key={index}
              aria-hidden="true"
              className={cn(
                "shrink-0 transition-[background-color] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none",
                tickWidthClass,
                isMajor ? "h-full" : "h-[74%]",
                isHigh ? "bg-[#ff1744]" : isActive ? activeTickClass : inactiveTickClass,
              )}
            />
          );
        })}
      </div>

      {!compact && detail ? (
        <div className={cn("truncate font-mono text-[11px] tabular-nums", labelTextClass)}>{detail}</div>
      ) : null}
    </div>
  );
});

export default BraunTickMeter;
