import { normalizeForwardRuleProtocol } from "./forwardTypes";

export const LINK_PROBE_FRESH_MS = 6 * 60 * 1000;
export const LINK_PROBE_MAX_FUTURE_SKEW_MS = 60 * 1000;
export const LATENCY_HISTORY_DAYS = 30;
export const LATENCY_HISTORY_HOURS = LATENCY_HISTORY_DAYS * 24;

export type HistoryTrendSegment = { from: number; to: number; health: "good" | "warning" | "bad" | "none" };
export type ProbeStatistics = { total: number; successes: number; available: boolean; observedSince: Date | null; latestAt: Date | null };
export type LinkProbeMethod = "tcp" | "connect" | "ping" | "ping_tcp";
export type RuleLatencyProbeMethod = "tcping" | "connect" | "ping";

export const latencyChartBucketSeconds = (hours: number, maxPoints = 1440) => Math.max(60, Math.ceil((hours * 3600) / Math.max(1, maxPoints - 1) / 60) * 60);
export const latencyHistoryCacheOptions = (hours: number) => ({ ttlMs: hours > 24 ? 60_000 : 5_000, staleMs: 0 });
export const isUdpOnlyProtocol = (protocol: unknown) => normalizeForwardRuleProtocol(protocol) === "udp";
export const linkProbeMethodForProtocol = (protocol: unknown): LinkProbeMethod => (isUdpOnlyProtocol(protocol) ? "connect" : "tcp");
export const ruleLatencyProbeMethodForProtocol = (protocol: unknown): RuleLatencyProbeMethod => (isUdpOnlyProtocol(protocol) ? "connect" : "tcping");
export const linkProbeMethodForRule = (rule: { protocol?: unknown } | null | undefined): LinkProbeMethod => linkProbeMethodForProtocol(rule?.protocol);
export const ruleLatencyProbeMethodForRule = (rule: { protocol?: unknown } | null | undefined): RuleLatencyProbeMethod => ruleLatencyProbeMethodForProtocol(rule?.protocol);
export function isRuleLatencyReportMethodCompatible(protocol: unknown, method: unknown) {
  const actual = String(method || "").trim().toLowerCase();
  return isUdpOnlyProtocol(protocol) ? actual === "connect" || actual === "udp" || actual === "ping" : !actual || actual === "tcping" || actual === "tcp" || actual === "connect" || actual === "ping";
}
export function normalizeLinkProbeMethod(method: unknown): LinkProbeMethod {
  const n = String(method || "").trim().toLowerCase();
  return n === "ping_tcp" || n === "icmp_tcp" || n === "icmp" ? "ping_tcp" : n === "ping" ? "ping" : n === "connect" || n === "udp" ? "connect" : "tcp";
}
export function normalizeRuleLatencyProbeMethod(method: unknown): RuleLatencyProbeMethod {
  const n = String(method || "").trim().toLowerCase();
  return n === "ping" ? "ping" : n === "connect" || n === "udp" ? "connect" : "tcping";
}

export type LinkSpeedProtocol = "tcp" | "udp";
export type LinkSpeedDirection = "upload" | "download";
export type LinkSpeedState = "preparing" | "upload" | "download" | "completed" | "cancelled" | "error";
export type LinkSpeedSample = { direction: LinkSpeedDirection; elapsedMs: number; bytes: number; mbps: number };
export type LinkSpeedMeasurement = { bytes: number; durationMs: number; mbps: number; peakMbps: number; packets?: number; sentPackets?: number; lostPackets?: number; lossPercent?: number; jitterMs?: number };
export type LinkSpeedBenchmark = { formatVersion: 1; panelVersion: string; generatedAt: string; durationSeconds: number; offeredRateMbps: number; routeHostIds: number[]; agentVersions: Record<string, string>; methodology: string };
export type LinkSpeedStatus = {
  id: string; resourceType: "tunnel" | "chain"; resourceId: number; name: string; protocol: LinkSpeedProtocol; duration: number; rateMbps: number; state: LinkSpeedState;
  route: { hostId: number; name: string; transport: string; agentVersion?: string; osInfo?: string }[];
  samples: LinkSpeedSample[]; upload?: LinkSpeedMeasurement; download?: LinkSpeedMeasurement; benchmark?: LinkSpeedBenchmark; error?: string; createdAt: string; finishedAt?: string;
};
export const linkSpeedActive = (state?: LinkSpeedState) => state === "preparing" || state === "upload" || state === "download";

export type NetworkTestSummary = { sent?: number; received?: number; lossPercent?: number; minMs?: number; avgMs?: number; maxMs?: number; jitterMs?: number; hops: { hop: number; address: string; lossPercent?: number; avgMs?: number; timedOut: boolean }[] };
export function networkTestSummary(method: string, output: string): NetworkTestSummary {
  const text = output.slice(0, 256_000), result: NetworkTestSummary = { hops: [] };
  if (/^ping6?$/.test(method)) {
    const p = text.match(/(\d+) packets transmitted,\s*(\d+) (?:packets )?received.*?([\d.]+)% packet loss/), t = text.match(/(?:rtt|round-trip).*?=\s*([\d.]+)\/([\d.]+)\/([\d.]+)(?:\/([\d.]+))?\s*ms/);
    if (p) Object.assign(result, { sent: Number(p[1]), received: Number(p[2]), lossPercent: Number(p[3]) });
    if (t) Object.assign(result, { minMs: Number(t[1]), avgMs: Number(t[2]), maxMs: Number(t[3]), ...(t[4] ? { jitterMs: Number(t[4]) } : {}) });
  } else if (/^mtr6?$/.test(method)) {
    for (const line of text.split(/\r?\n/)) {
      const m = line.match(/^\s*(\d+)\.\|--\s+(\S+)\s+([\d.]+)%?\s+(\d+)\s+([\d.]+)\s+([\d.]+)/);
      if (m) result.hops.push({ hop: Number(m[1]), address: m[2], lossPercent: Number(m[3]), avgMs: Number(m[6]), timedOut: m[2] === "???" });
    }
  } else if (/^traceroute6?$/.test(method)) {
    for (const line of text.split(/\r?\n/)) {
      const m = line.match(/^\s*(\d+)\s+(.+)/);
      if (!m || Number(m[1]) > 64) continue;
      const address = m[2].match(/^(\S+)/)?.[1] || "*", times = [...m[2].matchAll(/([\d.]+)\s*ms/g)].map((i) => Number(i[1]));
      result.hops.push({ hop: Number(m[1]), address, timedOut: !times.length, ...(times.length ? { avgMs: times.reduce((a, b) => a + b, 0) / times.length } : {}) });
    }
  } else if (method === "tcp") {
    if (/(?:失败|超时|failed|timeout)/i.test(text)) Object.assign(result, { sent: 1, received: 0, lossPercent: 100 });
    else {
      const val = Number(text.match(/(?:连接延迟|延迟|耗时|latency|time)\s*[:=：]\s*([\d.]+)\s*ms/i)?.[1]);
      if (Number.isFinite(val)) Object.assign(result, { sent: 1, received: 1, lossPercent: 0, minMs: val, avgMs: val, maxMs: val });
    }
  }
  result.hops = result.hops.slice(0, 64);
  return result;
}
export function getNetworkTestHeadlineLatencyMs(method: string, output: string): number | null {
  const s = networkTestSummary(method, output);
  if (/^(?:ping6?|tcp)$/.test(method)) return s.avgMs !== undefined && Number.isFinite(s.avgMs) ? s.avgMs : null;
  if (/^(?:mtr6?|traceroute6?)$/.test(method)) { const last = s.hops.at(-1); return last && !last.timedOut && last.avgMs !== undefined && Number.isFinite(last.avgMs) ? last.avgMs : null; }
  return null;
}

export type PortEntrySyncDiagnostic = { attempts: number; failedRuleCount: number; firstFailedAt: number; lastFailedAt: number; nextRetryAt: number; errors: Array<{ ruleId: number; message: string }> };
export type RuleRuntimeDiagnostic = { message: string; reportedAt: number; consecutiveFailures: number | null; retryNotBefore: number | null };
export type PortEntryNodeRuntime = {
  memberId: number; hostId: number; hostName: string; status: "disabled" | "idle" | "excluded" | "offline" | "running" | "degraded" | "pending"; online: boolean;
  expectedRuleCount: number; runningRuleCount: number; configuredRuleCount: number; syncDiagnostic: PortEntrySyncDiagnostic | null;
  runtimeErrors: Array<Partial<RuleRuntimeDiagnostic> & { ruleId: number; runtimeRuleId: number }>;
  unconfirmedRules?: Array<{ ruleId: number; name: string; sourcePort: number; state: "not-synced" | "unconfirmed" | "disabled" }>;
};
export type PortEntryRuntimeSummary = { expectedHostCount: number; runningHostCount: number; nodes: PortEntryNodeRuntime[] };

function asRecord(value: unknown): Record<string, unknown> | null {
  try { const i: unknown = typeof value === "string" ? JSON.parse(value) : value; return i && typeof i === "object" && !Array.isArray(i) ? (i as Record<string, unknown>) : null; }
  catch { return null; }
}
export function parsePortEntrySyncDiagnostic(value: unknown): PortEntrySyncDiagnostic | null {
  const i = asRecord(value);
  if (!i || !Number.isSafeInteger(i.attempts) || Number(i.attempts) < 1 || !Number.isSafeInteger(i.failedRuleCount) || Number(i.failedRuleCount) < 1 || !Number.isFinite(i.firstFailedAt) || !Number.isFinite(i.lastFailedAt) || !Number.isFinite(i.nextRetryAt)) return null;
  const errors = (Array.isArray(i.errors) ? i.errors.slice(0, 3) : []).map((x) => { const e = asRecord(x); return { ruleId: Number(e?.ruleId) || 0, message: String(e?.message || "").slice(0, 500) }; });
  return { attempts: Math.min(Number(i.attempts), 1_000_000), failedRuleCount: Number(i.failedRuleCount), firstFailedAt: Number(i.firstFailedAt), lastFailedAt: Number(i.lastFailedAt), nextRetryAt: Number(i.nextRetryAt), errors };
}
export function nextPortEntrySyncDiagnostic(previous: unknown, errors: Array<{ ruleId: number; message: string }>, now: number): PortEntrySyncDiagnostic | null {
  if (!errors.length) return null;
  const before = parsePortEntrySyncDiagnostic(previous);
  return { attempts: Math.min(1_000_000, (before?.attempts || 0) + 1), failedRuleCount: errors.length, firstFailedAt: before?.firstFailedAt || now, lastFailedAt: now, nextRetryAt: now + 60_000, errors: errors.slice(0, 3).map((e) => ({ ruleId: e.ruleId, message: e.message.slice(0, 500) })) };
}
export function parseRuleRuntimeDiagnostic(value: unknown): RuleRuntimeDiagnostic | null {
  const i = asRecord(value);
  if (!i || typeof i.message !== "string" || !Number.isFinite(i.reportedAt)) return null;
  const cf = Number(i.consecutiveFailures), rnb = Number(i.retryNotBefore);
  return { message: i.message.slice(0, 500), reportedAt: Number(i.reportedAt), consecutiveFailures: Number.isSafeInteger(i.consecutiveFailures) && cf > 0 ? Math.min(cf, 1_000_000) : null, retryNotBefore: Number.isFinite(i.retryNotBefore) && rnb > 0 ? rnb : null };
}
