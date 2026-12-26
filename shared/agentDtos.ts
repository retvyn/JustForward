import { z } from "zod";

export type AgentTrafficStat = { ruleId: number; bytesIn?: number; bytesOut?: number; connections?: number };
export type AgentHostTrafficStat = { bytesIn?: number; bytesOut?: number };
export type AgentProbeCounter = { probeCounterEpoch?: string; probeTotalCount?: number; probeTotalSuccesses?: number };
export type AgentProbeCounts = { probeCount: number; probeSuccesses: number };
export type AgentProbeCountNormalizationOptions = { legacyZeroAsSuccess?: boolean };

type ProbeBase = { targetIp?: string; targetPort?: number; probeKey?: string; topologyKey?: string; latencyMs?: number | null; isTimeout?: boolean; probeCount?: number; probeSuccesses?: number };
type HealthFields = { healthStatus?: "unknown" | "healthy" | "unhealthy"; healthPending?: boolean };
export type AgentProbeMethod = "tcp" | "tcping" | "connect" | "ping" | "ping_tcp" | "udp" | "gost-reverse" | "self";
export type AgentForwardGroupProbeType = "chain" | "china" | "entry";
export type AgentTcpingResult = AgentProbeCounter & ProbeBase & HealthFields & { ruleId: number; tunnelId?: number; sourcePort?: number; method?: AgentProbeMethod };
export type AgentTunnelTcpingResult = AgentProbeCounter & ProbeBase & { tunnelId: number; method?: AgentProbeMethod; hopIndex?: number; hopCount?: number; seriesKey?: string | null; seriesLabel?: string | null };
export type AgentHostProbeServiceResult = ProbeBase & { serviceId: number; method?: AgentProbeMethod };
export type AgentForwardGroupLatencyResult = AgentProbeCounter & ProbeBase & HealthFields & { groupId: number; memberId?: number; probeType?: AgentForwardGroupProbeType; hopIndex?: number; hopCount?: number; method?: AgentProbeMethod };

export const hasAgentProbeCounter = (v: AgentProbeCounter | null | undefined): boolean =>
  !!v && typeof v.probeCounterEpoch === "string" && /^[a-zA-Z0-9_-]{1,64}$/.test(v.probeCounterEpoch)
  && Number.isSafeInteger(v.probeTotalCount) && Number(v.probeTotalCount) >= 1 && Number(v.probeTotalCount) <= 1_000_000_000
  && Number.isSafeInteger(v.probeTotalSuccesses) && Number(v.probeTotalSuccesses) >= 0 && Number(v.probeTotalSuccesses) <= Number(v.probeTotalCount);

export function normalizeAgentProbeCounts(value: { probeCount?: unknown; probeSuccesses?: unknown; isTimeout?: unknown } | null | undefined, options: AgentProbeCountNormalizationOptions = {}): AgentProbeCounts {
  const rawC = Number(value?.probeCount), probeCount = Number.isInteger(rawC) && rawC >= 1 && rawC <= 1024 ? rawC : 1;
  const rawS = Number(value?.probeSuccesses), hasS = value?.probeSuccesses !== undefined && value?.probeSuccesses !== null && Number.isInteger(rawS);
  let probeSuccesses = Math.max(0, Math.min(probeCount, hasS ? rawS : (value?.isTimeout === true ? 0 : probeCount)));
  if (probeSuccesses === 0 && value?.isTimeout !== true && (!hasS || options.legacyZeroAsSuccess !== false)) probeSuccesses = probeCount;
  return { probeCount, probeSuccesses };
}
export function combineAgentProbeCounts(samples: Array<{ probeCount?: unknown; probeSuccesses?: unknown; isTimeout?: unknown }>, options: AgentProbeCountNormalizationOptions = { legacyZeroAsSuccess: false }): AgentProbeCounts {
  if (!samples.length) return { probeCount: 1, probeSuccesses: 0 };
  const norm = samples.map((s) => normalizeAgentProbeCounts(s, options)), probeCount = Math.max(...norm.map((i) => i.probeCount), 1);
  return { probeCount, probeSuccesses: Math.max(0, Math.min(probeCount, Math.floor(Math.min(...norm.map((i) => i.probeSuccesses / i.probeCount)) * probeCount + 1e-9))) };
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

const asObj = (v: unknown): Record<string, unknown> | null => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null);
const optStr = (v: unknown, max: number) => v === undefined || (typeof v === "string" && v.length <= max);
const optInt = (v: unknown, min: number, max = Number.MAX_SAFE_INTEGER) => v === undefined || v === null || (Number.isInteger(Number(v)) && Number(v) >= min && Number(v) <= max);
const optStrictInt = (v: unknown, min: number, max: number) => v === undefined || (Number.isInteger(Number(v)) && Number(v) >= min && Number(v) <= max);
const optHealth = (i: Record<string, unknown>) =>
  (i.healthStatus === undefined || i.healthStatus === "unknown" || i.healthStatus === "healthy" || i.healthStatus === "unhealthy") && (i.healthPending === undefined || typeof i.healthPending === "boolean");

export const isAgentTrafficStat = (v: unknown): v is AgentTrafficStat => { const i = asObj(v); return !!i && Number.isFinite(Number(i.ruleId)); };
export const isAgentHostTrafficStat = (v: unknown): v is AgentHostTrafficStat => {
  const i = asObj(v);
  return !!i && (i.bytesIn === undefined || Number.isFinite(Number(i.bytesIn))) && (i.bytesOut === undefined || Number.isFinite(Number(i.bytesOut))) && (i.bytesIn !== undefined || i.bytesOut !== undefined);
};
function validProbe(raw: unknown, idKey: string): Record<string, unknown> | null {
  const i = asObj(raw);
  if (!i || !Number.isInteger(Number(i[idKey])) || Number(i[idKey]) <= 0) return null;
  if (i.latencyMs !== undefined && i.latencyMs !== null && !Number.isFinite(Number(i.latencyMs))) return null;
  if (i.isTimeout !== undefined && typeof i.isTimeout !== "boolean") return null;
  if (!optStrictInt(i.probeCount, 1, 1024) || !optStrictInt(i.probeSuccesses, 0, 1024) || (i.probeCount !== undefined && i.probeSuccesses !== undefined && Number(i.probeSuccesses) > Number(i.probeCount))) return null;
  if (!optStrictInt(i.targetPort, 0, 65535) || !optStrictInt(i.sourcePort, 0, 65535) || !optStr(i.targetIp, 512) || !optStr(i.method, 32) || !optStr(i.probeKey, 1024) || !optStr(i.topologyKey, 2048)) return null;
  const counter = i as AgentProbeCounter;
  if ((i.probeCounterEpoch !== undefined || i.probeTotalCount !== undefined || i.probeTotalSuccesses !== undefined) && !hasAgentProbeCounter(counter)) return null;
  if (hasAgentProbeCounter(counter)) {
    const c = normalizeAgentProbeCounts(i, { legacyZeroAsSuccess: false }), tot = Number(counter.probeTotalCount), succ = Number(counter.probeTotalSuccesses);
    if (tot < c.probeCount || succ < c.probeSuccesses || tot - succ < c.probeCount - c.probeSuccesses) return null;
  }
  return i;
}
export const isAgentTcpingResult = (v: unknown): v is AgentTcpingResult => { const i = validProbe(v, "ruleId"); return !!i && optInt(i.tunnelId, 0) && optHealth(i); };
export const isAgentTunnelTcpingResult = (v: unknown): v is AgentTunnelTcpingResult => {
  const i = validProbe(v, "tunnelId");
  return !!i && optInt(i.hopIndex, 0) && optInt(i.hopCount, 1) && (i.seriesKey === undefined || i.seriesKey === null || (typeof i.seriesKey === "string" && i.seriesKey.length <= 64));
};
export const isAgentForwardGroupLatencyResult = (v: unknown): v is AgentForwardGroupLatencyResult => {
  const i = validProbe(v, "groupId");
  return !!i && optInt(i.memberId, 1) && optInt(i.hopIndex, 0) && optInt(i.hopCount, 1) && optHealth(i);
};
const TUNNEL_META_KINDS = new Set(["tunnel", "tunnel-hop", "forward-via-tunnel", "forward-via-tunnel-entry"]);
export function isSelfTestMeta(value: unknown): value is SelfTestMeta {
  const m = asObj(value);
  if (!m || typeof m.kind !== "string") return false;
  return m.kind === "forward-chain" || m.kind === "forward-group" ? Number.isFinite(Number(m.groupId)) : TUNNEL_META_KINDS.has(m.kind) && Number.isFinite(Number(m.tunnelId));
}

export const ruleTaskActionSchema = z.object({
  operation: z.enum(["create", "update", "toggle", "restart", "delete"]),
  input: z.record(z.string(), z.unknown()),
  conflictStrategy: z.enum(["error", "auto", "skip"]).default("error"),
});
export const enqueueRuleTaskSchema = z.object({ requestId: z.string().min(8).max(80), title: z.string().trim().min(1).max(80), actions: z.array(ruleTaskActionSchema).min(1).max(5000) });
export type RuleTaskAction = z.infer<typeof ruleTaskActionSchema>;
export type RuleTaskResult = { index: number; status: "succeeded" | "failed" | "skipped" | "cancelled"; error?: string; value?: { id?: number; sourcePort?: number; skipped?: boolean } };
export type RuleTaskSnapshot = {
  id: string; requestId: string; title: string; state: "queued" | "running" | "completed" | "cancelled";
  total: number; completed: number; succeeded: number; failed: number; skipped: number; cancelled: number;
  queuePosition: number; createdAt: number; finishedAt?: number; results?: RuleTaskResult[];
};
export const isRuleTaskPortConflict = (reason: unknown) =>
  /(?:端口.*(?:占用|冲突|正在被.*分配)|(?:源|入口|监听|套餐)端口.*(?:必须|仅限|不在|超出).*?(?:范围|区间|允许|内)|(?:source|entry|listener|plan) port.*?(?:range|allowed)|(?:port|entry agent port).*?(?:already (?:used|in use)|being allocated)|EADDRINUSE)/i.test(reason instanceof Error ? reason.message : String(reason || ""));
