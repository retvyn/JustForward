export const TRAFFIC_MULTIPLIER_SCALE = 100;
export const TRAFFIC_MULTIPLIER_DEFAULT = 100;
export const TRAFFIC_MULTIPLIER_MIN = 1;
export const TRAFFIC_MULTIPLIER_MAX = 5000;

export function normalizeTrafficMultiplier(value: unknown, fallback = TRAFFIC_MULTIPLIER_DEFAULT): number {
  const n = Math.round(Number(value));
  if (!Number.isFinite(n)) return normalizeTrafficMultiplier(fallback, TRAFFIC_MULTIPLIER_DEFAULT);
  return Math.min(TRAFFIC_MULTIPLIER_MAX, Math.max(TRAFFIC_MULTIPLIER_MIN, n));
}

export const trafficMultiplierFromInput = (value: unknown) =>
  normalizeTrafficMultiplier(Math.round(Number(value) * TRAFFIC_MULTIPLIER_SCALE));

export const trafficMultiplierToInputValue = (value: unknown) =>
  normalizeTrafficMultiplier(value) / TRAFFIC_MULTIPLIER_SCALE;

export function formatTrafficMultiplier(value: unknown) {
  return `${trafficMultiplierToInputValue(value).toFixed(2).replace(/\.?0+$/, "")}x`;
}

export function applyTrafficMultiplier(bytes: number, multiplier: unknown) {
  const raw = Number(bytes);
  if (!Number.isFinite(raw) || raw <= 0) return 0;
  const m = normalizeTrafficMultiplier(multiplier);
  if (m === TRAFFIC_MULTIPLIER_SCALE) return Math.round(raw);
  const q = Math.floor(raw / TRAFFIC_MULTIPLIER_SCALE);
  const r = raw - q * TRAFFIC_MULTIPLIER_SCALE;
  if (Number.isSafeInteger(raw)) {
    const hi = q * m;
    const lo = Math.floor((r * m + 50) / TRAFFIC_MULTIPLIER_SCALE);
    return hi + lo <= Number.MAX_SAFE_INTEGER ? hi + lo : Number((BigInt(raw) * BigInt(m) + 50n) / 100n);
  }
  return q * m + Math.round((r * m) / TRAFFIC_MULTIPLIER_SCALE);
}
