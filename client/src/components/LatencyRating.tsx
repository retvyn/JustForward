import { t as translateText } from "@/i18n";
import { PulseIcon, XCircleIcon } from "@phosphor-icons/react";
import { cn } from "@/lib/utils";

export function getLatencyRating(latencyMs: number | null | undefined) {
  if (typeof latencyMs !== "number" || !Number.isFinite(latencyMs)) return { label: "", className: "text-muted-foreground" };
  if (latencyMs < 60) return { label: translateText("优秀"), className: "text-[var(--ink-terminal)]" };
  if (latencyMs < 150) return { label: translateText("良好"), className: "text-foreground" };
  if (latencyMs < 220) return { label: translateText("一般"), className: "text-[var(--ink-secondary)]" };
  return { label: translateText("较差"), className: "text-destructive" };
}

export function LatencyRating({ latencyMs, isTimeout = false, emptyText = translateText("暂无数据"), timeoutText = translateText("超时/不可达"), className, icon = "activity" }: {
  latencyMs?: number | null; isTimeout?: boolean; emptyText?: string; timeoutText?: string; className?: string; icon?: "activity" | "none";
}) {
  if (isTimeout) return <span className={cn("inline-flex items-center gap-1 font-mono text-xs text-destructive", className)}><XCircleIcon className="h-3 w-3" />{timeoutText}</span>;
  if (typeof latencyMs !== "number" || !Number.isFinite(latencyMs)) return <span className={cn("font-mono text-xs text-muted-foreground", className)}>{emptyText}</span>;
  const rating = getLatencyRating(latencyMs);
  return (
    <span className={cn("inline-flex items-center gap-1 font-mono text-xs", rating.className, className)}>
      {icon === "activity" ? <PulseIcon className="h-3 w-3" /> : null}
      <span className="tabular-nums">{latencyMs}ms</span>
      <span className="inline-flex h-4 items-center rounded-[2px] border border-current/25 bg-clip-padding px-1 py-0 text-[10px] font-normal leading-none [text-box:trim-both_cap_alphabetic]">{rating.label}</span>
    </span>
  );
}
