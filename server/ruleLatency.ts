import { normalizeForwardRuleProtocol } from "@shared/forwardTypes";
import { isRuleLatencyReportMethodCompatible, ruleLatencyProbeMethodForRule } from "@shared/latencyProbe";

export const TUNNEL_RULE_LATENCY_FRESH_MS = 5 * 60 * 1000;
const CLOCK_SKEW_MS = 60_000, UPDATE_GRACE_MS = 1000;
type TunnelRuleLatencyReport = { targetPort?: unknown; method?: unknown; topologyKey?: unknown };
export type RuleForwardGroupHealthSpec = { groupId: number; memberId: number; failoverSeconds: number; recoverSeconds: number };
const normTarget = (v: unknown) => String(v || "").trim().replace(/^\[|\]$/g, "").toLowerCase();
const validId = (v: unknown) => { const id = Number(v || 0); return Number.isInteger(id) && id > 0 ? id : 0; };
const validPort = (v: unknown) => { const p = Number(v || 0); return Number.isInteger(p) && p > 0 && p <= 65535 ? p : 0; };
const validLatency = (v: unknown) => { if (v == null || typeof v === "boolean" || (typeof v === "string" && v.trim() === "")) return null; const n = Number(v); return Number.isFinite(n) && n >= 0 ? n : null; };
const allowedExits = (t: any, extra?: unknown[]) => new Set([t?.exitHostId, ...(extra || [])].map(validId).filter((id) => id > 0));

export function parseLatencyEpochMs(v: unknown): number {
  if (v == null || v === "") return 0;
  if (v instanceof Date) return Number.isFinite(v.getTime()) ? v.getTime() : 0;
  const text = typeof v === "number" ? "" : String(v).trim(); if (typeof v !== "number" && !text) return 0;
  const num = typeof v === "number" ? v : Number(text);
  if (typeof v === "number" || Number.isFinite(num)) return Number.isFinite(num) && num > 0 ? (num < 1e12 ? num * 1000 : num) : 0;
  const parsed = Date.parse(text); return Number.isFinite(parsed) ? parsed : 0;
}
export function canReuseRecentTunnelLatencySample(input: { sample: any; tunnel: any; nowMs?: number; maxAgeMs?: number }) {
  const { sample, tunnel } = input;
  if (!sample || sample.isTimeout === true || validLatency(sample.latencyMs) === null) return false;
  const recordedAtMs = parseLatencyEpochMs(sample.recordedAt); if (!recordedAtMs) return false;
  const nowMs = Number.isFinite(input.nowMs) ? Number(input.nowMs) : Date.now(), maxAgeMs = Number.isFinite(input.maxAgeMs) ? Math.max(0, Number(input.maxAgeMs)) : TUNNEL_RULE_LATENCY_FRESH_MS;
  if (recordedAtMs > nowMs + CLOCK_SKEW_MS || nowMs - recordedAtMs > maxAgeMs || String(tunnel?.lastTestStatus || "").trim().toLowerCase() !== "success") return false;
  const invalidatedAtMs = Math.max(parseLatencyEpochMs(tunnel?.updatedAt), parseLatencyEpochMs(tunnel?.lastTestAt));
  return !(invalidatedAtMs > 0 && recordedAtMs + UPDATE_GRACE_MS < invalidatedAtMs);
}
export const tunnelRuleLatencyTopologyKey = (rule: any, tunnel: any, targetIp: unknown = rule?.targetIp, probeHostId: unknown = tunnel?.exitHostId) =>
  ["rule-latency-v1", validId(rule?.id), validId(tunnel?.id), validId(probeHostId) || validId(tunnel?.exitHostId), normTarget(targetIp), validPort(rule?.targetPort), normalizeForwardRuleProtocol(rule?.protocol)].join(":");
export function buildTunnelRuleLatencyProbe(input: { hostId: unknown; rule: any; tunnel: any; targetIp?: unknown; allowedExitHostIds?: unknown[]; forwardGroupHealth?: RuleForwardGroupHealthSpec }) {
  const hostId = validId(input.hostId), ruleId = validId(input.rule?.id), tunnelId = validId(input.tunnel?.id), targetIp = String(input.targetIp ?? input.rule?.targetIp ?? "").trim(), targetPort = validPort(input.rule?.targetPort);
  if (!hostId || !ruleId || !tunnelId || !allowedExits(input.tunnel, input.allowedExitHostIds).has(hostId) || !targetIp || !targetPort) return null;
  const topologyKey = tunnelRuleLatencyTopologyKey(input.rule, input.tunnel, input.rule?.targetIp ?? targetIp, hostId);
  return { ruleId, tunnelId, targetIp, targetPort, method: ruleLatencyProbeMethodForRule(input.rule), probeKey: topologyKey, topologyKey, ...(input.forwardGroupHealth ? { forwardGroupHealth: input.forwardGroupHealth } : {}) };
}
export function validateTunnelRuleLatencyReport(input: { hostId: unknown; rule: any; tunnel: any; report: TunnelRuleLatencyReport; allowedExitHostIds?: unknown[] }) {
  const hostId = validId(input.hostId);
  if (!hostId || !allowedExits(input.tunnel, input.allowedExitHostIds).has(hostId) || validId(input.rule?.tunnelId) !== validId(input.tunnel?.id) || input.tunnel?.isEnabled === false || input.rule?.isEnabled === false || input.rule?.pendingDelete) return false;
  const rp = Number(input.report?.targetPort || 0);
  if ((rp > 0 && rp !== validPort(input.rule?.targetPort)) || !isRuleLatencyReportMethodCompatible(input.rule?.protocol, input.report?.method)) return false;
  const key = String(input.report?.topologyKey || "").trim();
  return !key || key === tunnelRuleLatencyTopologyKey(input.rule, input.tunnel, input.rule?.targetIp, hostId);
}
export function combineTunnelRuleLatencySample(input: { targetLatencyMs: unknown; targetIsTimeout: boolean; tunnelLatencyMs?: unknown; tunnelIsTimeout?: boolean; tunnelRecordedAt?: Date | string | number | null; nowMs?: number }) {
  const targetLat = validLatency(input.targetLatencyMs);
  if (input.targetIsTimeout || targetLat === null) return { latencyMs: null, isTimeout: true } as const;
  const recAt = input.tunnelRecordedAt == null ? 0 : parseLatencyEpochMs(input.tunnelRecordedAt), nowMs = Number.isFinite(input.nowMs) ? Number(input.nowMs) : Date.now();
  if (!Number.isFinite(recAt) || recAt <= 0 || nowMs - recAt > TUNNEL_RULE_LATENCY_FRESH_MS) return null;
  if (input.tunnelIsTimeout) return { latencyMs: null, isTimeout: true } as const;
  const tunnelLat = validLatency(input.tunnelLatencyMs);
  return tunnelLat === null ? null : { latencyMs: Math.round((targetLat + tunnelLat) * 10) / 10, isTimeout: false } as const;
}
export const tunnelRuleLatencySampleSucceeded = (targetSucceeded: boolean, combined: { latencyMs: number | null; isTimeout: boolean } | null | undefined) =>
  !!targetSucceeded && !!combined && !combined.isTimeout && validLatency(combined.latencyMs) !== null;
