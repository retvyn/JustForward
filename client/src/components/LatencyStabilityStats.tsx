import { getFormatLocale, t as translateText } from "@/i18n";
import type { LatencyStabilityStats as LatencyStabilityStatsValue } from "@/lib/latencyChart";
import type { ReactNode } from "react";
import type { ProbeStatistics } from "@shared/probeStatistics";

type LatencyStabilityStatsProps = { stats: LatencyStabilityStatsValue; sampleLabel?: string; failureLabel?: string; counterStatistics?: ProbeStatistics | null; description?: string };
const fmtMs = (v: number | null) => (v === null ? "--" : `${v} ms`);
const VAL_CLS = "break-words text-xs font-semibold tabular-nums sm:text-sm";

function StatCard({ label, children }: { label: string; children: ReactNode }) {
  return <div className="pearl-hover-card latency-stat-card min-w-0 rounded-[4px] border border-border bg-background bg-clip-padding px-3 py-2"><p title={label} className="break-words text-[11px] leading-snug text-muted-foreground">{label}</p><div className="mt-1 min-w-0">{children}</div></div>;
}

export function LatencyStabilityStats({ stats, sampleLabel = translateText("统计次数"), failureLabel = translateText("探测失败率"), counterStatistics }: LatencyStabilityStatsProps) {
  const cards: Array<[string, ReactNode]> = [
    [sampleLabel, <p className={VAL_CLS}>{counterStatistics !== undefined && !counterStatistics?.available ? "--" : stats.total}</p>],
    [translateText("最大延迟"), <p className={VAL_CLS}>{fmtMs(stats.max)}</p>],
    [failureLabel, <p className={VAL_CLS}>{stats.total === 0 ? "--" : `${stats.lossRate.toFixed(2)}%`}</p>],
    [translateText("最小延迟"), <p className={VAL_CLS}>{fmtMs(stats.min)}</p>],
    [translateText("平均延迟"), <p className={VAL_CLS}>{fmtMs(stats.avg)}</p>],
    [translateText("探测稳定性"), <><p className={VAL_CLS}>{stats.score === null ? "--" : `${stats.score}/100`}</p><p className={`break-words text-[11px] font-medium ${stats.rating.className}`}>{stats.rating.label}</p></>],
  ];
  return <div className="space-y-2" data-latency-stats="true">
    <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,6.5rem),1fr))] gap-2">{cards.map(([label, content]) => <StatCard key={label} label={label}>{content}</StatCard>)}</div>
    {counterStatistics !== undefined && (
      counterStatistics?.available
        ? (counterStatistics.latestAt ? <p className="font-mono text-[11px] tabular-nums text-muted-foreground">{new Date(counterStatistics.latestAt).toLocaleString(getFormatLocale())}</p> : null)
        : <p className="text-[11px] leading-relaxed text-muted-foreground">{translateText("暂无累计探测统计，请升级 Agent 并等待上报。")}</p>
    )}
  </div>;
}
