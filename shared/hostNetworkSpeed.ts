export const HOST_NETWORK_SAMPLE_MAX_AGE_MS = 90_000;

type NetworkMetric = {
  recordedAt?: unknown; networkRecordedAt?: unknown; uptime?: unknown;
  networkIn?: unknown; networkOut?: unknown; networkSpeedIn?: unknown; networkSpeedOut?: unknown;
  networkSampleAgeMs?: unknown; networkSampleReceivedAt?: unknown;
};

const nonNegative = (v: unknown): number | null => {
  if (v === null || v === undefined || v === "") return null;
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 ? n : null;
};
const timestamp = (v: unknown) => {
  const t = v instanceof Date ? v.getTime() : typeof v === "number" ? v : typeof v === "string" && v ? Date.parse(v) : NaN;
  return Number.isFinite(t) ? t : null;
};

export function stampHostNetworkMetrics<T extends NetworkMetric>(metrics: T[], receivedAt: number): T[] {
  return metrics.map((m) => (nonNegative(m.networkSampleAgeMs) === null ? m : { ...m, networkSampleReceivedAt: receivedAt }));
}

export function hostNetworkSampleAgeMs(metric: NetworkMetric, now = Date.now()): number | null {
  const at = timestamp(metric.networkRecordedAt ?? metric.recordedAt);
  return at === null ? null : Math.max(0, now - at);
}

export function hostNetworkSpeed(
  latest: NetworkMetric | null | undefined,
  previous?: NetworkMetric | null,
  options: { now?: number; isOnline?: boolean } = {},
): { in: number | null; out: number | null } {
  const unknown = { in: null, out: null };
  if (!latest || options.isOnline === false) return unknown;
  const now = options.now ?? Date.now();
  const latestAt = timestamp(latest.networkRecordedAt ?? latest.recordedAt);
  const receivedAt = timestamp(latest.networkSampleReceivedAt), sampleAge = nonNegative(latest.networkSampleAgeMs);
  const hasReceipt = receivedAt !== null && sampleAge !== null;
  const age = hasReceipt ? sampleAge + Math.max(0, now - receivedAt) : latestAt === null ? Infinity : now - latestAt;
  if (latestAt === null || age > HOST_NETWORK_SAMPLE_MAX_AGE_MS || (hasReceipt ? receivedAt - now : latestAt - now) > 5_000) return unknown;
  if (Object.hasOwn(latest, "networkSpeedIn") || Object.hasOwn(latest, "networkSpeedOut")) {
    return { in: nonNegative(latest.networkSpeedIn), out: nonNegative(latest.networkSpeedOut) };
  }
  if (!previous) return unknown;
  const previousAt = timestamp(previous.recordedAt);
  if (previousAt === null || latestAt <= previousAt || latestAt - previousAt > HOST_NETWORK_SAMPLE_MAX_AGE_MS) return unknown;
  let seconds = (latestAt - previousAt) / 1000;
  const lu = nonNegative(latest.uptime), pu = nonNegative(previous.uptime);
  if (lu !== null && pu !== null) {
    seconds = lu - pu;
    if (seconds <= 0 || seconds * 1000 > HOST_NETWORK_SAMPLE_MAX_AGE_MS) return unknown;
  }
  const rate = (cur: unknown, prior: unknown) => {
    const a = nonNegative(cur), b = nonNegative(prior);
    return a === null || b === null || a < b ? null : (a - b) / seconds;
  };
  return { in: rate(latest.networkIn, previous.networkIn), out: rate(latest.networkOut, previous.networkOut) };
}
