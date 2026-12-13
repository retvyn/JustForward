export type HostTrafficMeasureMode = "both" | "outbound" | "max";
export type HostTrafficPolicy = {
  trafficLimit?: unknown; trafficMeasureMode?: unknown; trafficFailoverEnabled?: unknown;
  trafficFailoverThresholdPercent?: unknown; trafficFailoverExcluded?: unknown;
  trafficAutoReset?: unknown; trafficResetDay?: unknown;
};

export const hostPolicyBool = (value: unknown) => value === true || value === 1 || value === "1" || value === "true";

export function normalizeHostTrafficMeasureMode(value: unknown): HostTrafficMeasureMode {
  const n = String(value || "").trim().toLowerCase();
  return n === "outbound" || n === "max" ? n : "both";
}

export function normalizeHostTrafficResetDay(value: unknown) {
  const day = Number(value ?? 1);
  return Number.isFinite(day) ? Math.min(28, Math.max(1, Math.floor(day))) : 1;
}

export function hostTrafficUsageBytes(traffic: { bytesIn?: unknown; bytesOut?: unknown } | null | undefined, mode: unknown) {
  const bytesIn = Math.max(0, Number(traffic?.bytesIn) || 0), bytesOut = Math.max(0, Number(traffic?.bytesOut) || 0);
  return mode === "outbound" ? bytesOut : mode === "max" ? Math.max(bytesIn, bytesOut) : bytesIn + bytesOut;
}

export function normalizeHostTrafficFailoverPercent(value: unknown) {
  const percent = Number(value ?? 100);
  return Number.isFinite(percent) ? Math.min(100, Math.max(1, Math.floor(percent))) : 100;
}

export function shouldExcludeHostForTraffic(host: HostTrafficPolicy, traffic: { bytesIn?: unknown; bytesOut?: unknown }) {
  const limit = Number(host.trafficLimit) || 0;
  if (!hostPolicyBool(host.trafficFailoverEnabled) || !Number.isFinite(limit) || limit <= 0) return false;
  const pct = normalizeHostTrafficFailoverPercent(host.trafficFailoverThresholdPercent);
  const q = Math.floor(limit / 100), r = limit - q * 100;
  return hostTrafficUsageBytes(traffic, host.trafficMeasureMode) >= q * pct + (r * pct) / 100;
}

export const hostTrafficExcluded = (host: HostTrafficPolicy | null | undefined) =>
  !!host && hostPolicyBool(host.trafficFailoverEnabled) && Number(host.trafficLimit) > 0 && hostPolicyBool(host.trafficFailoverExcluded);
