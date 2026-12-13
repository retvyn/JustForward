export const LATENCY_HISTORY_DAYS = 30;
export const LATENCY_HISTORY_HOURS = LATENCY_HISTORY_DAYS * 24;
export type HistoryTrendSegment = { from: number; to: number; health: "good" | "warning" | "bad" | "none" };
export const latencyChartBucketSeconds = (hours: number, maxPoints = 1440) =>
  Math.max(60, Math.ceil(hours * 3600 / Math.max(1, maxPoints - 1) / 60) * 60);
export const latencyHistoryCacheOptions = (hours: number) => ({ ttlMs: hours > 24 ? 60_000 : 5_000, staleMs: 0 });
