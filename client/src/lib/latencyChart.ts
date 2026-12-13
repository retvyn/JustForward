import { t as translateText } from "@/i18n";
import type { ProbeStatistics } from "@shared/probeStatistics";

export const MAX_LATENCY_CHART_MS = 500;
export type LatencyStabilitySample = { latency: number; minLatencyMs?: number | null; maxLatencyMs?: number | null; isTimeout?: boolean | null; probeCount?: number | null; probeSuccesses?: number | null };
export type LatencyStabilityRating = { label: string; className: string };
export type LatencyStabilityStats = {
  total: number; timeout: number; valid: number; lossRate: number; max: number | null; min: number | null; avg: number | null; p50: number | null; p95: number | null;
  jitter: number | null; spikeRate: number; maxLossRun: number; score: number | null; rating: LatencyStabilityRating;
};
export type NormalizedLatencyProbeCounts = { probeCount: number; probeSuccesses: number; isTimeout: boolean };
export type PeakCutSample = { [key: string]: unknown };
export type PeakCutSeries = { dataKey: string; outputKey?: string; timeoutKey?: string };

export function normalizeLatencyProbeCounts(s: Pick<LatencyStabilitySample, "isTimeout" | "probeCount" | "probeSuccesses"> | null | undefined): NormalizedLatencyProbeCounts {
  const rc = Number(s?.probeCount), probeCount = Number.isSafeInteger(rc) && rc >= 1 && rc <= 1_000_000_000 ? rc : 1;
  const rs = Number(s?.probeSuccesses);
  let probeSuccesses = Math.max(0, Math.min(probeCount, s?.probeSuccesses != null && Number.isInteger(rs) ? rs : (s?.isTimeout ? 0 : probeCount)));
  if (!s?.isTimeout && probeSuccesses === 0) probeSuccesses = probeCount;
  return { probeCount, probeSuccesses, isTimeout: !!s?.isTimeout && probeSuccesses <= 0 };
}

export function isLatencySeriesCacheFresh<T extends { recordedAt: string | Date }>(series: T[] | null | undefined, maxLatestAgeMs = 10 * 60 * 1000) {
  if (!series?.length) return false;
  const latest = series.reduce((m, i) => { const t = new Date(i.recordedAt).getTime(); return Number.isFinite(t) ? Math.max(m, t) : m; }, 0), now = Date.now();
  return latest > 0 && latest >= now - maxLatestAgeMs && latest <= now + 60_000;
}
export const shouldWaitForFreshLatencySeries = <T extends { recordedAt: string | Date }>(o: { open: boolean; isFetching: boolean; isFetchedAfterMount: boolean; series: T[] | null | undefined; maxLatestAgeMs?: number }) =>
  o.open && o.isFetching && !o.isFetchedAfterMount && !isLatencySeriesCacheFresh(o.series, o.maxLatestAgeMs);
export const clipLatencyForChart = (latency: number) => (!Number.isFinite(latency) || latency <= 0 ? 0 : latency);

function getNiceLatencyStep(rawStep: number) {
  if (!Number.isFinite(rawStep) || rawStep <= 1) return 1;
  const mag = 10 ** Math.floor(Math.log10(rawStep)), norm = rawStep / mag;
  return ((mag >= 10 ? [1, 2, 2.5, 5, 10] : [1, 2, 5, 10]).find((s) => norm <= s) ?? 10) * mag;
}
export function getLatencyYAxisMax(maxLatency: number, fallback = 120) {
  if (!Number.isFinite(maxLatency) || maxLatency <= 0) return fallback;
  const c = Math.max(0, maxLatency), pad = c < 20 ? 1.35 : c < 50 ? 1.25 : c < 150 ? 1.2 : c < 300 ? 1.15 : 1.1;
  const padded = Math.max(c + 1, c * pad), step = getNiceLatencyStep(padded / 5);
  return Math.max(1, Math.ceil(Math.ceil(padded / step) * step));
}
export function getLatencyYAxisTicks(yMax: number) {
  if (!Number.isFinite(yMax) || yMax <= 0) return [0];
  const max = Math.ceil(yMax), step = getNiceLatencyStep(max / 6), ticks: number[] = [];
  for (let v = 0; v <= max; v += step) ticks.push(v);
  if (ticks[ticks.length - 1] !== max) ticks.push(max);
  return ticks;
}

const getMedian = (vals: number[]) => { if (!vals.length) return 0; const s = [...vals].sort((a, b) => a - b), m = Math.floor(s.length / 2); return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
function processPeakCutValues(vals: number[], alpha: number) {
  if (!vals.length) return null;
  const med = getMedian(vals);
  if (!Number.isFinite(med) || med <= 0) return null;
  const mad = getMedian(vals.map((v) => Math.abs(v - med))) * 1.4826;
  const valid = vals.filter((v) => (mad <= 0 ? v <= med * 3 : Math.abs(v - med) <= 3 * mad) && v <= med * 3);
  const f = valid.length ? valid : [med];
  return f.slice(1).reduce((e, v) => alpha * v + (1 - alpha) * e, f[0]);
}
export function applyLatencyPeakCut<T extends PeakCutSample>(data: T[], series: PeakCutSeries[], options: { windowSize?: number; alpha?: number } = {}): T[] {
  if (!data.length || !series.length) return data;
  const wSize = Math.max(3, options.windowSize || 11), alpha = Number.isFinite(options.alpha) ? Number(options.alpha) : 0.3, ewma: Record<string, number> = {};
  return data.map((point, index) => {
    if (index < wSize - 1) return point;
    const win = data.slice(index - wSize + 1, index + 1), next: PeakCutSample = { ...point };
    let changed = false;
    for (const item of series) {
      const outKey = item.outputKey || item.dataKey;
      if (item.timeoutKey && point[item.timeoutKey]) continue;
      const p = processPeakCutValues(win.filter((r) => !item.timeoutKey || !r[item.timeoutKey]).map((r) => Number(r[item.dataKey])).filter((v) => Number.isFinite(v) && v > 0), alpha);
      if (p === null) continue;
      ewma[outKey] = ewma[outKey] === undefined ? p : alpha * p + (1 - alpha) * ewma[outKey];
      next[outKey] = Math.max(1, Math.round(ewma[outKey])); changed = true;
    }
    return changed ? (next as T) : point;
  });
}

function weightedPercentile(sorted: Array<{ value: number; weight: number }>, pct: number) {
  const total = sorted.reduce((s, i) => s + Math.max(0, i.weight), 0);
  if (!sorted.length || total <= 0) return 0;
  const target = (Math.max(0, Math.min(100, pct)) / 100) * (total - 1);
  let cum = 0;
  for (const i of sorted) { const w = Math.max(0, i.weight); if (w <= 0) continue; if (target < cum + w) return i.value; cum += w; }
  return sorted[sorted.length - 1].value;
}
export function interpolateScore(value: number, points: Array<[number, number]>) {
  if (!Number.isFinite(value)) return 0;
  if (value <= points[0][0]) return points[0][1];
  for (let i = 1; i < points.length; i++) {
    const [lim, sc] = points[i], [pLim, pSc] = points[i - 1];
    if (value <= lim) return pSc + (sc - pSc) * (lim - pLim > 0 ? (value - pLim) / (lim - pLim) : 1);
  }
  return points[points.length - 1][1];
}
function applyStabilityCaps(score: number, lossRate: number, p50: number | null, maxLossRun: number) {
  let c = Math.max(0, Math.min(100, score));
  for (const [m, cap] of [[20, 10], [10, 25], [5, 45], [1, 70]] as const) if (lossRate >= m) { c = Math.min(c, cap); break; }
  if (maxLossRun >= 12) c = Math.min(c, 35); else if (maxLossRun >= 6) c = Math.min(c, 55);
  if (p50 !== null) for (const [m, cap] of [[1200, 55], [800, 65], [500, 75], [300, 85], [200, 92]] as const) if (p50 >= m) { c = Math.min(c, cap); break; }
  return Math.round(c);
}

const RATINGS: ReadonlyArray<[number, string, string]> = [
  [90, "优秀", "text-emerald-600 dark:text-emerald-400"], [80, "良好", "text-lime-600 dark:text-lime-400"],
  [65, "一般", "text-yellow-600 dark:text-yellow-400"], [45, "较差", "text-orange-600 dark:text-orange-400"],
  [25, "不稳定", "text-rose-600 dark:text-rose-400"],
];
export function getLatencyStabilityRating(score: number | null): LatencyStabilityRating {
  if (score === null) return { label: translateText("暂无"), className: "text-muted-foreground" };
  const hit = RATINGS.find(([min]) => score >= min);
  return hit ? { label: translateText(hit[1]), className: hit[2] } : { label: translateText("探测严重异常"), className: "text-destructive" };
}

export function getLatencyStabilityStats(samples: LatencyStabilitySample[], actual?: ProbeStatistics | null): LatencyStabilityStats {
  const weighted = samples.map((sample) => ({ sample, ...normalizeLatencyProbeCounts(sample) }));
  const cumulative = actual !== undefined;
  const hasCounters = !!actual?.available && Number.isSafeInteger(actual.total) && actual.total > 0 && Number.isSafeInteger(actual.successes) && actual.successes >= 0 && actual.successes <= actual.total;
  const total = cumulative ? (hasCounters ? actual!.total : 0) : weighted.reduce((s, i) => s + i.probeCount, 0);
  const timeout = cumulative ? (hasCounters ? actual!.total - actual!.successes : 0) : weighted.reduce((s, i) => s + i.probeCount - i.probeSuccesses, 0);
  const lossRate = total > 0 ? (timeout / total) * 100 : 0;
  const pos = weighted.filter(({ sample, probeSuccesses }) => probeSuccesses > 0 && Number.isFinite(sample.latency) && sample.latency > 0);
  const wVals = pos.map(({ sample, probeSuccesses }) => ({ value: sample.latency, weight: probeSuccesses })).sort((a, b) => a.value - b.value);
  const latencyValid = wVals.reduce((s, i) => s + i.weight, 0), valid = cumulative ? (hasCounters ? actual!.successes : 0) : latencyValid;
  let maxLossRun = 0, cur = 0;
  if (!cumulative) for (const w of weighted) { if (w.isTimeout || w.probeSuccesses < w.probeCount) { cur++; if (cur > maxLossRun) maxLossRun = cur; } else cur = 0; }
  if (!latencyValid) {
    const score = total === 0 || (cumulative && (!hasCounters || valid > 0)) ? null : applyStabilityCaps(0, lossRate, null, maxLossRun);
    return { total, timeout, valid, lossRate, max: null, min: null, avg: null, p50: null, p95: null, jitter: null, spikeRate: 0, maxLossRun, score, rating: getLatencyStabilityRating(score) };
  }
  const sum = wVals.reduce((a, i) => a + i.value * i.weight, 0);
  const p50 = weightedPercentile(wVals, 50), p95 = weightedPercentile(wVals, 95);
  const jitter = weightedPercentile(wVals.map((i) => ({ value: Math.abs(i.value - p50), weight: i.weight })).sort((a, b) => a.value - b.value), 50);
  const spikeRate = wVals.filter((i) => i.value > p50 + Math.max(50, jitter * 4)).reduce((s, i) => s + i.weight, 0) / Math.max(latencyValid, 1);
  const lossS = interpolateScore(lossRate, [[0, 100], [0.1, 98], [1, 90], [3, 75], [5, 55], [10, 30], [20, 10], [35, 0]]);
  const latS = interpolateScore(p50, [[20, 100], [60, 97], [120, 92], [200, 84], [300, 74], [500, 58], [800, 40], [1200, 22]]);
  const jitS = Math.min(interpolateScore(jitter, [[3, 100], [10, 96], [25, 86], [60, 66], [120, 42], [250, 15]]), interpolateScore(jitter / Math.max(p50, 1), [[0.03, 100], [0.08, 96], [0.16, 84], [0.3, 64], [0.6, 38], [1, 15]]));
  const spkS = Math.min(interpolateScore(p95 / Math.max(p50, 1), [[1.1, 100], [1.35, 92], [1.8, 76], [2.5, 55], [4, 28], [6, 10]]), interpolateScore(spikeRate * 100, [[0, 100], [1, 96], [3, 88], [8, 70], [15, 45], [30, 18]]));
  const contS = interpolateScore(maxLossRun, [[0, 100], [1, 88], [2, 76], [4, 55], [8, 30], [16, 10]]);
  const score = cumulative && !hasCounters ? null : applyStabilityCaps(Math.round(lossS * 0.4 + jitS * 0.2 + spkS * 0.18 + latS * 0.17 + contS * 0.05), lossRate, p50, maxLossRun);
  return {
    total, timeout, valid, lossRate, max: Math.max(...pos.map(({ sample }) => sample.maxLatencyMs ?? sample.latency)), min: Math.min(...pos.map(({ sample }) => sample.minLatencyMs ?? sample.latency)),
    avg: Math.round(sum / latencyValid), p50: Math.round(p50), p95: Math.round(p95), jitter: Math.round(jitter), spikeRate, maxLossRun, score, rating: getLatencyStabilityRating(score),
  };
}
