import { historyTrendGradient, type HistoryTrendSegment } from "@/lib/historyDayTrend";

export function HistoryDayTrendBand({ segments }: { segments: HistoryTrendSegment[] }) {
  return <span aria-hidden="true" data-history-trend="true" className="pointer-events-none absolute inset-0 rounded-[4px] bg-background" style={{ backgroundImage: historyTrendGradient(segments) }} />;
}
