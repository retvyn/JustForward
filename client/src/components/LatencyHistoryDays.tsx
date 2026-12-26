import { useEffect, useMemo, useState, type ReactNode } from "react";
import { t } from "@/i18n";
import { usePageVisible } from "@/hooks/usePageVisible";
import { useMotionEnabled } from "@/components/MotionPolicy";
import { Button, Select, SelectContent, SelectItem, SelectTrigger, SelectValue, Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui";
import { normalizeLatencyProbeCounts } from "@/lib/latencyChart";
import { cn } from "@/lib/utils";
import { LATENCY_HISTORY_DAYS, type HistoryTrendSegment } from "@shared/diagnostics";

export type LatencyTimeRangeHours = 720 | 336 | 168 | 72 | 24 | 12 | 6 | 3 | 1 | 0.5;
export const DEFAULT_LATENCY_TIME_RANGE_HOURS: LatencyTimeRangeHours = 24;
const RANGE_OPTS = ([[720, "30D"], [336, "14D"], [168, "7D"], [72, "3D"], [24, "24H"], [12, "12H"], [6, "6H"], [3, "3H"], [1, "1H"], [0.5, "0.5H"]] as const).map(([hours, label]) => ({ value: String(hours), hours, label }));
export const latencyTimeRangeLabel = (h: number) => RANGE_OPTS.find((i) => i.hours === h)?.label || `${h}H`;

export function LatencyTimeRangeSelect({ value, onChange, className, daySelected = false }: { value: LatencyTimeRangeHours; onChange: (v: LatencyTimeRangeHours) => void; className?: string; daySelected?: boolean }) {
  return (
    <Select value={daySelected ? "day" : String(value)} onValueChange={(n) => { const o = RANGE_OPTS.find((i) => i.value === n); if (o) onChange(o.hours); }}>
      <SelectTrigger className={cn("h-8 w-24 shrink-0 font-mono text-xs tabular-nums", className)}><SelectValue /></SelectTrigger>
      <SelectContent align="end">{daySelected && <SelectItem value="day" disabled>{t("按天")}</SelectItem>}{RANGE_OPTS.map((o) => <SelectItem key={o.value} value={o.value} className="font-mono tabular-nums">{o.label}</SelectItem>)}</SelectContent>
    </Select>
  );
}

const localDate = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
const buildDays = (now = new Date()) => Array.from({ length: LATENCY_HISTORY_DAYS }, (_, i) => {
  const startAt = new Date(now.getFullYear(), now.getMonth(), now.getDate() - LATENCY_HISTORY_DAYS + 1 + i);
  return { index: i + 1, date: localDate(startAt), label: `${startAt.getMonth() + 1}/${startAt.getDate()}`, startAt, endAt: new Date(startAt.getFullYear(), startAt.getMonth(), startAt.getDate() + 1) };
});
const TREND_COLORS = { good: "#10b98140", warning: "#f59e0b50", bad: "#ef444470", none: "var(--color-muted)" };
const HEALTH_CLS = { good: "bg-[#297a3a]/20 text-[var(--ink-terminal)] hover:bg-[#297a3a]/30 dark:bg-[#3dd68c]/20 dark:hover:bg-[#3dd68c]/30", warning: "bg-foreground/15 text-foreground hover:bg-foreground/25", bad: "bg-destructive/20 text-destructive hover:bg-destructive/30", none: "bg-secondary text-muted-foreground hover:bg-secondary/80" };
type LatencyDaySample = { dayStart?: number; recordedAt: Date | string; latencyMs?: number | null; minLatencyMs?: number | null; maxLatencyMs?: number | null; probeCount?: number | null; probeSuccesses?: number | null; serviceId?: number; seriesKey?: string | null; isTimeout?: boolean | null };

function trendGradient(segs: HistoryTrendSegment[]) {
  if (!segs.length) return undefined;
  const runs: HistoryTrendSegment[] = [];
  for (const s of [...segs].sort((a, b) => a.from - b.from)) { const prev = runs.at(-1); if (prev?.health === s.health && Math.abs(prev.to - s.from) < 1e-9) prev.to = s.to; else runs.push({ ...s }); }
  return `linear-gradient(to right, ${runs.flatMap((s) => [`${TREND_COLORS[s.health]} ${s.from * 100}%`, `${TREND_COLORS[s.health]} ${s.to * 100}%`]).join(", ")})`;
}
const healthOf = (total: number, ok: number): "good" | "warning" | "bad" | "none" => total <= 0 ? "none" : ((total - ok) / total) * 100 <= 1 ? "good" : ((total - ok) / total) * 100 <= 5 ? "warning" : "bad";

function probeDayTrend(day: { startAt: Date; endAt: Date }, samples: LatencyDaySample[], now = Date.now()): HistoryTrendSegment[] {
  const start = day.startAt.getTime(), end = Math.min(day.endAt.getTime(), now);
  if (end <= start) return [];
  const count = 48, buckets = Array.from({ length: count }, () => ({ total: 0, ok: 0 })), hasTotal = samples.some((r) => r.seriesKey === "total");
  for (const r of samples) {
    if (hasTotal && r.seriesKey && r.seriesKey !== "total") continue;
    const at = new Date(r.recordedAt).getTime();
    if (!Number.isFinite(at) || at < start || at >= end) continue;
    const b = buckets[Math.min(count - 1, Math.floor(((at - start) / (end - start)) * count))], p = normalizeLatencyProbeCounts(r);
    b.total += p.probeCount; b.ok += p.probeSuccesses;
  }
  return buckets.map((b, i) => ({ from: i / count, to: (i + 1) / count, health: healthOf(b.total, b.ok) }));
}

export function useLatencyHistoryDays(hours: LatencyTimeRangeHours, open: boolean, recentInterval: number | false) {
  const pageVisible = usePageVisible();
  const [now, setNow] = useState(() => Date.now()), [today, setToday] = useState(() => localDate(new Date()));
  const [selectedDay, setSelectedDay] = useState<string | null>(() => localDate(new Date()));
  useEffect(() => {
    if (!open || !pageVisible) return;
    const update = () => { const cur = Date.now(), next = localDate(new Date(cur)); if (next !== today) setSelectedDay((s) => (s === today ? next : s)); setNow(cur); setToday(next); };
    update();
    const timer = setInterval(update, 30_000);
    return () => { clearInterval(timer); };
  }, [open, pageVisible, today]);
  const days = useMemo(() => buildDays(new Date(`${today}T12:00:00`)), [today]);
  const selected = days.find((d) => d.date === selectedDay);
  const effHours = selected ? 24 : hours;
  return {
    days, selectedDay: selected?.date || null, setSelectedDay, today: () => setSelectedDay(today),
    label: selected ? selected.date : `${hours}H`,
    input: selected ? { hours: 24, startAt: selected.startAt, endAt: selected.endAt } : { hours },
    summaryInput: { hours: 720, startAt: days[0].startAt, endAt: days.at(-1)!.endAt, includeTrend: true, dayBoundaries: [...days.map((d) => d.startAt), days.at(-1)!.endAt] },
    refetchInterval: !open || (selected && selected.date !== today) ? false : effHours > 24 ? 5 * 60_000 : recentInterval,
    filter<T extends { recordedAt: string | Date }>(rows: T[] | null | undefined) {
      const end = Math.min(Date.now(), selected?.endAt.getTime() ?? Date.now()), start = selected?.startAt.getTime() ?? end - hours * 3600_000;
      return (rows || []).filter((r) => { const at = new Date(r.recordedAt).getTime(); return at >= start && at < end; });
    },
    domain: selected ? ([selected.startAt.getTime(), Math.max(selected.startAt.getTime() + 1, Math.min(now, selected.endAt.getTime()))] as [number, number]) : null,
  };
}

export const LatencyHistoryTodayButton = ({ onClick }: { onClick: () => void }) => <Button type="button" size="sm" variant="outline" className="h-8 shrink-0 px-3 text-xs" onClick={onClick}>{t("当天")}</Button>;

export function LatencyHistoryDayStrip({ days, selectedDay, onSelect, samples = [], loading = false, error = false }: {
  days: ReturnType<typeof buildDays>; selectedDay: string | null; onSelect: (date: string) => void; samples?: LatencyDaySample[]; loading?: boolean; error?: boolean;
}) {
  const motionEnabled = useMotionEnabled(), fadeCls = motionEnabled ? "transition-opacity duration-150" : "transition-none";
  const { summaries, trends } = useMemo(() => {
    const sums = new Map<string, { total: number; ok: number; sum: number; weight: number; min: number | null; max: number | null }>(), byDate = new Map<string, LatencyDaySample[]>(), hasTotal = samples.some((s) => s.seriesKey === "total");
    for (const s of samples) {
      const date = localDate(new Date(s.dayStart ?? s.recordedAt));
      (byDate.get(date) || (byDate.set(date, []), byDate.get(date)!)).push(s);
      if (hasTotal && s.seriesKey && s.seriesKey !== "total") continue;
      const e = sums.get(date) || { total: 0, ok: 0, sum: 0, weight: 0, min: null, max: null }, tot = Math.max(0, Number(s.probeCount) || 0), ok = Math.max(0, Math.min(tot, Number(s.probeSuccesses) || 0));
      e.total += tot; e.ok += ok;
      if (ok > 0 && s.latencyMs != null) { e.sum += s.latencyMs * ok; e.weight += ok; e.min = Math.min(e.min ?? Infinity, s.minLatencyMs ?? s.latencyMs); e.max = Math.max(e.max ?? 0, s.maxLatencyMs ?? s.latencyMs); }
      sums.set(date, e);
    }
    return { summaries: sums, trends: new Map(days.map((d) => [d.date, probeDayTrend(d, byDate.get(d.date) || [])])) };
  }, [days, samples]);
  const items = days.map((day) => {
    const s = summaries.get(day.date), health = loading || error ? "none" : healthOf(s?.total || 0, s?.ok || 0);
    const label = error ? t("加载失败") : loading ? t("加载中") : health === "none" ? t("无数据") : health === "good" ? t("优秀") : health === "warning" ? t("一般") : t("异常");
    const tooltip: ReactNode = <div className="space-y-1 font-mono tabular-nums"><p className="font-sans font-medium">{day.date} · {label}</p>{!loading && !error && s && s.total > 0 && <><p>{t("上报探测样本")}：{s.total.toLocaleString()} · {t("失败率")}：{(((s.total - s.ok) / s.total) * 100).toFixed(2)}%</p><p>{t("平均延迟")}：{s.weight ? `${Math.round(s.sum / s.weight)} ms` : "—"}</p><p>{t("最小延迟")}：{s.min == null ? "—" : `${s.min} ms`} · {t("最大延迟")}：{s.max == null ? "—" : `${s.max} ms`}</p></>}</div>;
    return { date: day.date, health, label, gradient: loading || error ? undefined : trendGradient(trends.get(day.date) || []), tooltip };
  });
  const selected = items.find((i) => i.date === selectedDay), ariaLabel = t("延迟历史日期");
  const renderLbl = (i: (typeof items)[number]) => <span className="flex min-w-0 flex-1 items-center gap-2"><span aria-hidden="true" className={cn("h-3 w-3 shrink-0 rounded-[4px]", HEALTH_CLS[i.health])} /><span className="tabular-nums">{i.date}</span><span className="ml-auto truncate text-xs text-muted-foreground">{i.label}</span></span>;
  return (
    <div className="min-w-0 w-full" data-history-day-selector="true">
      <div className="sm:hidden" data-history-day-mobile="true">
        <Select value={selected?.date || ""} onValueChange={onSelect}>
          <SelectTrigger aria-label={ariaLabel} className="h-9 text-xs [&>span]:flex-1"><SelectValue placeholder={ariaLabel}>{selected ? renderLbl(selected) : undefined}</SelectValue></SelectTrigger>
          <SelectContent className="max-h-[min(24rem,var(--available-height))]">{items.map((i) => <SelectItem key={i.date} value={i.date} textValue={i.date} className="min-h-10">{renderLbl(i)}</SelectItem>)}</SelectContent>
        </Select>
      </div>
      <div role="group" aria-label={ariaLabel} data-history-day-strip="true" className="hidden w-full min-w-0 gap-1 rounded-[8px] bg-secondary/70 p-1 sm:flex">
        {items.map((i) => (
          <Tooltip key={i.date}><TooltipTrigger asChild>
            <button type="button" data-history-day={i.date} data-health={i.health} aria-label={`${i.date} ${i.label}`} aria-pressed={selectedDay === i.date} onClick={() => onSelect(i.date)} className={cn("group/day relative h-8 min-w-0 flex-1 rounded-[4px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset active:scale-[0.98] [@media(pointer:coarse)]:h-11", motionEnabled ? "transition-[background-color,color,transform] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none" : "transition-none", HEALTH_CLS[i.health], selectedDay === i.date && "ring-2 ring-primary ring-inset")}>
              <span aria-hidden="true" data-history-trend-preview="true" className={cn("pointer-events-none absolute inset-0 overflow-hidden rounded-[4px] opacity-0 group-hover/day:opacity-100 group-focus-visible/day:opacity-100", fadeCls)}><span aria-hidden="true" data-history-trend="true" className="pointer-events-none absolute inset-0 rounded-[4px] bg-background" style={{ backgroundImage: i.gradient }} /></span>
              <span aria-hidden="true" className={cn("pointer-events-none absolute left-1/2 top-1/2 z-20 block w-fit -translate-x-1/2 -translate-y-1/2 rounded-[2px] bg-popover/90 px-1 whitespace-nowrap font-mono text-[11px] font-medium tabular-nums text-popover-foreground [box-shadow:var(--geist-shadow-subtle-2)] opacity-0 group-hover/day:opacity-100 group-focus-visible/day:opacity-100", fadeCls)}>{i.date.slice(5).replace("-", "/")}</span>
            </button>
          </TooltipTrigger><TooltipContent side="top" className="max-w-80 space-y-1">{i.tooltip}</TooltipContent></Tooltip>
        ))}
      </div>
    </div>
  );
}
