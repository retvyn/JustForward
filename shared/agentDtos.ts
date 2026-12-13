export type AgentTrafficStat = { ruleId: number; bytesIn?: number; bytesOut?: number; connections?: number };
export type AgentHostTrafficStat = { bytesIn?: number; bytesOut?: number };
export type AgentProbeCounter = { probeCounterEpoch?: string; probeTotalCount?: number; probeTotalSuccesses?: number };
export type AgentProbeCounts = { probeCount: number; probeSuccesses: number };
export type AgentProbeCountNormalizationOptions = { legacyZeroAsSuccess?: boolean };

type AgentProbeBase = { targetIp?: string; targetPort?: number; probeKey?: string; topologyKey?: string; latencyMs?: number | null; isTimeout?: boolean; probeCount?: number; probeSuccesses?: number };
type AgentHealthFields = { healthStatus?: "unknown" | "healthy" | "unhealthy"; healthPending?: boolean };

export type AgentProbeMethod = "tcp" | "tcping" | "connect" | "ping" | "ping_tcp" | "udp" | "gost-reverse" | "self";
export type AgentForwardGroupProbeType = "chain" | "china" | "entry";
export type AgentTcpingResult = AgentProbeCounter & AgentProbeBase & AgentHealthFields & { ruleId: number; tunnelId?: number; sourcePort?: number; method?: AgentProbeMethod };
export type AgentTunnelTcpingResult = AgentProbeCounter & AgentProbeBase & { tunnelId: number; method?: AgentProbeMethod; hopIndex?: number; hopCount?: number; seriesKey?: string | null; seriesLabel?: string | null };
export type AgentHostProbeServiceResult = AgentProbeBase & { serviceId: number; method?: AgentProbeMethod };
export type AgentForwardGroupLatencyResult = AgentProbeCounter & AgentProbeBase & AgentHealthFields & { groupId: number; memberId?: number; probeType?: AgentForwardGroupProbeType; hopIndex?: number; hopCount?: number; method?: AgentProbeMethod };

export function hasAgentProbeCounter(value: AgentProbeCounter | null | undefined): boolean {
  return !!value && typeof value.probeCounterEpoch === "string" && /^[a-zA-Z0-9_-]{1,64}$/.test(value.probeCounterEpoch)
    && Number.isSafeInteger(value.probeTotalCount) && Number(value.probeTotalCount) >= 1 && Number(value.probeTotalCount) <= 1_000_000_000
    && Number.isSafeInteger(value.probeTotalSuccesses) && Number(value.probeTotalSuccesses) >= 0 && Number(value.probeTotalSuccesses) <= Number(value.probeTotalCount);
}

export function normalizeAgentProbeCounts(
  value: { probeCount?: unknown; probeSuccesses?: unknown; isTimeout?: unknown } | null | undefined,
  options: AgentProbeCountNormalizationOptions = {},
): AgentProbeCounts {
  const rawCount = Number(value?.probeCount);
  const probeCount = Number.isInteger(rawCount) && rawCount >= 1 && rawCount <= 1024 ? rawCount : 1;
  const rawSuccesses = Number(value?.probeSuccesses);
  const hasSuccesses = value?.probeSuccesses !== undefined && value?.probeSuccesses !== null && Number.isInteger(rawSuccesses);
  let probeSuccesses = Math.max(0, Math.min(probeCount, hasSuccesses ? rawSuccesses : (value?.isTimeout === true ? 0 : probeCount)));
  if (probeSuccesses === 0 && value?.isTimeout !== true && (!hasSuccesses || options.legacyZeroAsSuccess !== false)) probeSuccesses = probeCount;
  return { probeCount, probeSuccesses };
}

export function combineAgentProbeCounts(
  samples: Array<{ probeCount?: unknown; probeSuccesses?: unknown; isTimeout?: unknown }>,
  options: AgentProbeCountNormalizationOptions = { legacyZeroAsSuccess: false },
): AgentProbeCounts {
  if (!samples.length) return { probeCount: 1, probeSuccesses: 0 };
  const norm = samples.map((s) => normalizeAgentProbeCounts(s, options));
  const probeCount = Math.max(...norm.map((i) => i.probeCount), 1);
  const ratio = Math.min(...norm.map((i) => i.probeSuccesses / i.probeCount));
  return { probeCount, probeSuccesses: Math.max(0, Math.min(probeCount, Math.floor(ratio * probeCount + 1e-9))) };
}

export const optionalAgentProbeCounts = (counts: AgentProbeCounts, succeeded: boolean): Partial<AgentProbeCounts> =>
  counts.probeCount === 1 && counts.probeSuccesses === (succeeded ? 1 : 0) ? {} : { probeCount: counts.probeCount, probeSuccesses: counts.probeSuccesses };

type ProbeMethod = "tcp" | "connect" | "ping" | "ping_tcp";
export type SelfTestMeta =
  | { kind: "forward-group"; groupId: number; memberId: number; runtimeRuleId: number; forwardType: string; sourcePort: number; targetIp: string; targetPort: number; method: ProbeMethod; sourceLabel?: string; targetLabel?: string }
  | { kind: "tunnel"; tunnelId: number; targetIp?: string; targetPort?: number; method?: ProbeMethod; wireGuardPeerId?: string }
  | { kind: "tunnel-hop"; tunnelId: number; targetIp?: string; targetPort?: number; method?: ProbeMethod; hopLabel?: string; routeLabel?: string; batchId?: string; groupKey?: string; groupLabel?: string; latencyMode?: "sum" | "max" | "multi-source"; wireGuardPeerId?: string }
  | { kind: "forward-via-tunnel"; tunnelId: number; targetIp?: string; targetPort?: number; method?: ProbeMethod; tunnelLatencyBaselineId?: number }
  | { kind: "forward-via-tunnel-entry"; tunnelId: number; entryIp?: string; entrySourcePort?: number; targetIp?: string; targetPort?: number; method?: ProbeMethod }
  | { kind: "forward-chain"; groupId: number; entryIp?: string; entrySourcePort?: number; targetIp?: string; targetPort?: number; method?: ProbeMethod; hopLabel?: string; routeLabel?: string; batchId?: string; groupKey?: string; groupLabel?: string; latencyMode?: "sum" | "max" | "multi-source" | "remaining-path" | "multi-source-remaining-path"; runtimeDependent?: boolean };

export const isAgentTrafficStat = (value: unknown): value is AgentTrafficStat => Boolean(value && Number.isFinite(Number((value as any).ruleId)));
export function isAgentHostTrafficStat(value: unknown): value is AgentHostTrafficStat {
  const i = value as Partial<AgentHostTrafficStat>;
  return !!i && typeof i === "object" && (i.bytesIn === undefined || Number.isFinite(Number(i.bytesIn)))
    && (i.bytesOut === undefined || Number.isFinite(Number(i.bytesOut))) && (i.bytesIn !== undefined || i.bytesOut !== undefined);
}

const optStr = (v: unknown, max: number) => v === undefined || (typeof v === "string" && v.length <= max);
const optInt = (v: unknown, min: number, max = Number.MAX_SAFE_INTEGER) => v === undefined || v === null || (Number.isInteger(Number(v)) && Number(v) >= min && Number(v) <= max);
const optStrictInt = (v: unknown, min: number, max: number) => v === undefined || (Number.isInteger(Number(v)) && Number(v) >= min && Number(v) <= max);
const optHealth = (i: { healthStatus?: unknown; healthPending?: unknown }) =>
  (i.healthStatus === undefined || i.healthStatus === "unknown" || i.healthStatus === "healthy" || i.healthStatus === "unhealthy") && (i.healthPending === undefined || typeof i.healthPending === "boolean");

export const isAgentTcpingResult = (v: unknown): v is AgentTcpingResult => validProbe(v, "ruleId") && optInt((v as any).tunnelId, 0) && optHealth(v as any);
export const isAgentTunnelTcpingResult = (v: unknown): v is AgentTunnelTcpingResult => {
  const i = v as Partial<AgentTunnelTcpingResult>;
  return validProbe(i, "tunnelId") && optInt(i.hopIndex, 0) && optInt(i.hopCount, 1) && (i.seriesKey === undefined || i.seriesKey === null || (typeof i.seriesKey === "string" && i.seriesKey.length <= 64));
};
export const isAgentForwardGroupLatencyResult = (v: unknown): v is AgentForwardGroupLatencyResult => {
  const i = v as Partial<AgentForwardGroupLatencyResult>;
  return validProbe(i, "groupId") && optInt(i.memberId, 1) && optInt(i.hopIndex, 0) && optInt(i.hopCount, 1) && optHealth(i);
};

function validProbe(i: any, idKey: string) {
  if (!i || typeof i !== "object" || Array.isArray(i)) return false;
  const id = Number(i[idKey]);
  if (!Number.isInteger(id) || id <= 0) return false;
  if (i.latencyMs !== undefined && i.latencyMs !== null && !Number.isFinite(Number(i.latencyMs))) return false;
  if (i.isTimeout !== undefined && typeof i.isTimeout !== "boolean") return false;
  if (!optStrictInt(i.probeCount, 1, 1024) || !optStrictInt(i.probeSuccesses, 0, 1024)) return false;
  if (i.probeCount !== undefined && i.probeSuccesses !== undefined && Number(i.probeSuccesses) > Number(i.probeCount)) return false;
  if (!optStrictInt(i.targetPort, 0, 65535) || !optStrictInt(i.sourcePort, 0, 65535)) return false;
  if (!optStr(i.targetIp, 512) || !optStr(i.method, 32) || !optStr(i.probeKey, 1024) || !optStr(i.topologyKey, 2048)) return false;
  if ((i.probeCounterEpoch !== undefined || i.probeTotalCount !== undefined || i.probeTotalSuccesses !== undefined) && !hasAgentProbeCounter(i)) return false;
  if (hasAgentProbeCounter(i)) {
    const c = normalizeAgentProbeCounts(i, { legacyZeroAsSuccess: false });
    if (i.probeTotalCount < c.probeCount || i.probeTotalSuccesses < c.probeSuccesses || i.probeTotalCount - i.probeTotalSuccesses < c.probeCount - c.probeSuccesses) return false;
  }
  return true;
}

const TUNNEL_META_KINDS = new Set(["tunnel", "tunnel-hop", "forward-via-tunnel", "forward-via-tunnel-entry"]);
export function isSelfTestMeta(value: unknown): value is SelfTestMeta {
  const m = value as Partial<SelfTestMeta>;
  if (!m || typeof m !== "object" || typeof m.kind !== "string") return false;
  return m.kind === "forward-chain" || m.kind === "forward-group"
    ? Number.isFinite(Number((m as any).groupId))
    : TUNNEL_META_KINDS.has(m.kind) && Number.isFinite(Number((m as any).tunnelId));
}
