import { useEffect, useMemo, useState } from "react";
import { t } from "@/i18n";
import { usePageVisible } from "@/hooks/usePageVisible";
import { Button } from "@/components/ui/button";
import { HistoryDaySelector } from "@/components/HistoryDaySelector";
import { HistoryDayTrendBand } from "@/components/HistoryDayTrend";
import { probeDayTrend } from "@/lib/historyDayTrend";
import { LATENCY_HISTORY_DAYS } from "@shared/latencyHistory";
import { latencyHistoryPollingInterval, type LatencyTimeRangeHours } from "./LatencyTimeRangeSelect";

export const localHistoryDate = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;

export function latencyHistoryDays(now = new Date()) {
  return Array.from({ length: LATENCY_HISTORY_DAYS }, (_, i) => {
    const startAt = new Date(now.getFullYear(), now.getMonth(), now.getDate() - LATENCY_HISTORY_DAYS + 1 + i);
    const endAt = new Date(startAt.getFullYear(), startAt.getMonth(), startAt.getDate() + 1);
    return { index: i + 1, date: localHistoryDate(startAt), label: `${startAt.getMonth() + 1}/${startAt.getDate()}`, startAt, endAt };
  });
}

export function latencyHistoryDayDomain(day: { startAt: Date; endAt: Date } | undefined, now = Date.now()): [number, number] | null {
  if (!day) return null;
  const start = day.startAt.getTime();
  return [start, Math.max(start + 1, Math.min(now, day.endAt.getTime()))];
}

export function useLatencyHistoryDays(hours: LatencyTimeRangeHours, open: boolean, recentInterval: number | false) {
  const pageVisible = usePageVisible();
  const [now, setNow] = useState(() => Date.now()), [today, setToday] = useState(() => localHistoryDate(new Date()));
  const [selectedDay, setSelectedDay] = useState<string | null>(() => localHistoryDate(new Date()));
  useEffect(() => {
    if (!open || !pageVisible) return;
    const update = () => {
      const cur = Date.now(), next = localHistoryDate(new Date(cur));
      if (next !== today) setSelectedDay((s) => (s === today ? next : s));
      setNow(cur); setToday(next);
    };
    update();
    const timer = setInterval(update, 30_000);
    return () => {
      clearInterval(timer);
    };
  }, [open, pageVisible, today]);
  const days = useMemo(() => latencyHistoryDays(new Date(`${today}T12:00:00`)), [today]);
  const selected = days.find((d) => d.date === selectedDay);
  return {
    days, selectedDay: selected?.date || null, setSelectedDay, today: () => setSelectedDay(today),
    label: selected ? selected.date : `${hours}H`,
    input: selected ? { hours: 24, startAt: selected.startAt, endAt: selected.endAt } : { hours },
    summaryInput: { hours: 720, startAt: days[0].startAt, endAt: days[days.length - 1].endAt, includeTrend: true, dayBoundaries: [...days.map((d) => d.startAt), days[days.length - 1].endAt] },
    refetchInterval: selected && selected.date !== today ? false : latencyHistoryPollingInterval(selected ? 24 : hours, open, recentInterval),
    filter<T extends { recordedAt: string | Date }>(rows: T[] | null | undefined) {
      const end = Math.min(Date.now(), selected?.endAt.getTime() ?? Date.now()), start = selected?.startAt.getTime() ?? end - hours * 3600_000;
      return (rows || []).filter((r) => { const at = new Date(r.recordedAt).getTime(); return at >= start && at < end; });
    },
    domain: latencyHistoryDayDomain(selected, now),
  };
}

export type LatencyDaySample = { dayStart?: number; recordedAt: Date | string; latencyMs?: number | null; minLatencyMs?: number | null; maxLatencyMs?: number | null; probeCount?: number | null; probeSuccesses?: number | null; serviceId?: number; seriesKey?: string | null; isTimeout?: boolean | null };

export function summarizeLatencyDays(samples: LatencyDaySample[]) {
  const summaries = new Map<string, { total: number; successes: number; sum: number; latencyWeight: number; min: number | null; max: number | null }>();
  const hasTotal = samples.some((s) => s.seriesKey === "total");
  for (const s of samples) {
    if (hasTotal && s.seriesKey && s.seriesKey !== "total") continue;
    const date = localHistoryDate(new Date(s.dayStart ?? s.recordedAt));
    const e = summaries.get(date) || { total: 0, successes: 0, sum: 0, latencyWeight: 0, min: null, max: null };
    const total = Math.max(0, Number(s.probeCount) || 0), successes = Math.max(0, Math.min(total, Number(s.probeSuccesses) || 0));
    e.total += total; e.successes += successes;
    if (successes > 0 && s.latencyMs != null) { e.sum += s.latencyMs * successes; e.latencyWeight += successes; e.min = Math.min(e.min ?? Infinity, s.minLatencyMs ?? s.latencyMs); e.max = Math.max(e.max ?? 0, s.maxLatencyMs ?? s.latencyMs); }
    summaries.set(date, e);
  }
  return summaries;
}

export const latencyDayHealth = (total: number, successes: number) => (total <= 0 ? "none" : ((total - successes) / total) * 100 <= 1 ? "good" : ((total - successes) / total) * 100 <= 5 ? "warning" : "bad");
export function LatencyHistoryTodayButton({ onClick }: { onClick: () => void }) { return <Button type="button" size="sm" variant="outline" className="h-8 shrink-0 px-3 text-xs" onClick={onClick}>{t("当天")}</Button>; }

export function LatencyHistoryDayStrip({ days, selectedDay, onSelect, samples = [], loading = false, error = false }: {
  days: ReturnType<typeof latencyHistoryDays>; selectedDay: string | null; onSelect: (date: string) => void; samples?: LatencyDaySample[]; loading?: boolean; error?: boolean;
}) {
  const summaries = useMemo(() => summarizeLatencyDays(samples), [samples]);
  const trends = useMemo(() => {
    const byDate = new Map<string, LatencyDaySample[]>();
    for (const row of samples) { const date = localHistoryDate(new Date(row.dayStart ?? row.recordedAt)); (byDate.get(date) || (byDate.set(date, []), byDate.get(date)!)).push(row); }
    return new Map(days.map((d) => [d.date, probeDayTrend(d, byDate.get(d.date) || [])]));
  }, [days, samples]);
  return <HistoryDaySelector selectedDay={selectedDay} onSelect={onSelect} ariaLabel={t("延迟历史日期")} items={days.map((day) => {
    const s = summaries.get(day.date), health = loading || error ? "none" : latencyDayHealth(s?.total || 0, s?.successes || 0);
    const label = error ? t("加载失败") : loading ? t("加载中") : health === "none" ? t("无数据") : health === "good" ? t("优秀") : health === "warning" ? t("一般") : t("异常");
    const loss = s?.total ? ((s.total - s.successes) / s.total) * 100 : null;
    return {
      date: day.date, health, label, trend: <HistoryDayTrendBand segments={loading || error ? [] : trends.get(day.date) || []} />,
      tooltip: <><p className="font-medium">{day.date} · {label}</p>{!loading && !error && s && s.total > 0 && <><p>{t("上报探测样本")}：{s.total.toLocaleString()} · {t("失败率")}：{loss!.toFixed(2)}%</p><p>{t("平均延迟")}：{s.latencyWeight ? `${Math.round(s.sum / s.latencyWeight)} ms` : "—"}</p><p>{t("最小延迟")}：{s.min == null ? "—" : `${s.min} ms`} · {t("最大延迟")}：{s.max == null ? "—" : `${s.max} ms`}</p></>}<p className="text-[11px] opacity-75">{t("按上报样本失败率：绿色 ≤1%，黄色 ≤5%，红色 >5%。")}</p></>,
    };
  })} />;
}
