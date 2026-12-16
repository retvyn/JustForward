import type { AgentForwardGroupLatencyResult, AgentHostProbeServiceResult, AgentTcpingResult, AgentTunnelTcpingResult } from "../shared/agentDtos";
import { pruneMapEntries, setBoundedMapValue } from "./boundedCache";

export const AGENT_TCPING_STEADY_REPORT_MS = 5 * 60 * 1000, AGENT_HEALTH_STEADY_REPORT_MS = 60 * 1000, AGENT_TUNNEL_STEADY_REPORT_MS = 30 * 1000;
const STATE_TTL_MS = 30 * 60 * 1000, MAX_STATES = 20_000, PRUNE_INTERVAL_MS = 60 * 1000;

type ProbeKind = "rule" | "tunnel" | "forwardGroup";
type ProbeResult = AgentTcpingResult | AgentTunnelTcpingResult | AgentForwardGroupLatencyResult;
type GateState = { signature: string; latencyMs: number; acceptedAt: number; lastSeenAt: number; sequence: number };
type UnitLatency = { maxLatencyMs: number; hasTimeout: boolean };
export type AgentTcpingReportGateInput = { hostId: number; force?: boolean; gateRules?: boolean; results: AgentTcpingResult[]; tunnels: AgentTunnelTcpingResult[]; forwardGroups: AgentForwardGroupLatencyResult[]; services: AgentHostProbeServiceResult[] };
export type AgentTcpingReportGatePlan = { results: AgentTcpingResult[]; tunnels: AgentTunnelTcpingResult[]; forwardGroups: AgentForwardGroupLatencyResult[]; services: AgentHostProbeServiceResult[]; transitionRuleIds: Set<number>; commit: (acceptedReports?: Set<unknown>) => void };

const text = (v: unknown, max = 128) => { const s = String(v ?? "").trim(); return s.length > max ? s.slice(0, max) : s; };
const integer = (v: unknown) => (Number.isInteger(Number(v)) ? Number(v) : 0);
const posLat = (v: unknown) => (Number.isFinite(Number(v)) && Number(v) > 0 ? Number(v) : 0);

function isRecovered(prev: number, cur?: UnitLatency) {
  if (!cur || cur.hasTimeout || cur.maxLatencyMs <= 0 || prev <= cur.maxLatencyMs) return false;
  const drop = prev - cur.maxLatencyMs;
  return (prev >= 50 && cur.maxLatencyMs <= Math.floor(prev / 2) && drop >= 35) || (prev >= 100 && cur.maxLatencyMs < 100 && drop >= 40);
}

const probeStateKey = (kind: ProbeKind, r: ProbeResult) => {
  const k = text(r.probeKey);
  if (k) return k;
  const i = r as any;
  return [kind, integer(i.ruleId), integer(i.tunnelId), integer(i.groupId), integer(i.memberId), text(i.targetIp).toLowerCase(), integer(i.targetPort), text(i.method).toLowerCase(), integer(i.hopIndex), integer(i.hopCount), text(i.seriesKey).toLowerCase()].join(":");
};
const unitKey = (hostId: number, kind: ProbeKind, r: ProbeResult) => {
  const i = r as any;
  return kind === "rule" ? `${hostId}:rule:${integer(i.ruleId)}` : kind === "tunnel" ? `${hostId}:tunnel:${integer(i.tunnelId)}:${text(i.topologyKey)}` : `${hostId}:forward-group:${integer(i.groupId)}:${text(i.topologyKey)}`;
};

export class AgentTcpingReportGate {
  private readonly states = new Map<string, GateState>();
  private sequence = 0;
  private lastPrunedAt = 0;
  constructor(private readonly steadyReportMs = AGENT_TCPING_STEADY_REPORT_MS, private readonly stateTtlMs = STATE_TTL_MS, private readonly maxSize = MAX_STATES) {}
  clear() { this.states.clear(); this.lastPrunedAt = 0; }
  size() { return this.states.size; }

  plan(input: AgentTcpingReportGateInput, now = Date.now()): AgentTcpingReportGatePlan {
    const hostId = integer(input.hostId), units = new Map<string, string[]>(), unitLat = new Map<string, UnitLatency>(), unitReps = new Map<string, ProbeResult[]>(), tunnelUnits = new Set<string>(), healthUnits = new Set<string>();
    const ingest = (kind: ProbeKind, reports: ProbeResult[]) => {
      for (const r of reports) {
        const key = unitKey(hostId, kind, r), i = r as any;
        const pc = Number.isInteger(Number(i.probeCount)) ? Number(i.probeCount) : 1;
        const ps = Number.isInteger(Number(i.probeSuccesses)) ? Number(i.probeSuccesses) : (i.isTimeout ? 0 : pc);
        (units.get(key) || (units.set(key, []), units.get(key)!)).push(`${probeStateKey(kind, r)}=${!!r.isTimeout}:${text(i.healthStatus)}:${pc}/${ps}`);
        (unitReps.get(key) || (unitReps.set(key, []), unitReps.get(key)!)).push(r);
        const li = unitLat.get(key) || { maxLatencyMs: 0, hasTimeout: false };
        if (r.isTimeout) li.hasTimeout = true; else li.maxLatencyMs = Math.max(li.maxLatencyMs, posLat(i.latencyMs));
        unitLat.set(key, li);
        if (kind === "tunnel") tunnelUnits.add(key); else if (text(i.healthStatus)) healthUnits.add(key);
      }
    };
    if (input.gateRules !== false) ingest("rule", input.results);
    ingest("tunnel", input.tunnels);
    ingest("forwardGroup", input.forwardGroups);

    if ((now - this.lastPrunedAt >= PRUNE_INTERVAL_MS || now < this.lastPrunedAt) && this.states.size > 0) { this.lastPrunedAt = now; pruneMapEntries(this.states, (s) => now - s.lastSeenAt > this.stateTtlMs); }
    const selected = new Set<string>(), transitions = new Set<string>(), updates: Array<GateState & { key: string; reports: ProbeResult[] }> = [];
    for (const [key, vals] of units.entries()) {
      const sig = [...vals].sort().join("|"), prev = this.states.get(key);
      const activePrev = prev && now - prev.lastSeenAt > this.stateTtlMs ? (this.states.delete(key), undefined) : prev;
      if (activePrev) activePrev.lastSeenAt = now;
      const trans = !activePrev || activePrev.signature !== sig, ul = unitLat.get(key);
      const steadyMs = tunnelUnits.has(key) ? Math.min(this.steadyReportMs, AGENT_TUNNEL_STEADY_REPORT_MS) : healthUnits.has(key) ? Math.min(this.steadyReportMs, AGENT_HEALTH_STEADY_REPORT_MS) : this.steadyReportMs;
      if (!input.force && !trans && !(activePrev && isRecovered(activePrev.latencyMs, ul)) && now - activePrev.acceptedAt < steadyMs) continue;
      selected.add(key);
      if (trans || input.force) transitions.add(key);
      updates.push({ key, signature: sig, latencyMs: ul?.maxLatencyMs ?? 0, acceptedAt: now, lastSeenAt: now, sequence: ++this.sequence, reports: unitReps.get(key) || [] });
    }
    const sel = <T extends ProbeResult>(arr: T[], k: ProbeKind) => arr.filter((r) => selected.has(unitKey(hostId, k, r)));
    const results = input.gateRules === false ? [...input.results] : sel(input.results, "rule");
    let committed = false;
    return {
      results, tunnels: sel(input.tunnels, "tunnel"), forwardGroups: sel(input.forwardGroups, "forwardGroup"), services: [...input.services],
      transitionRuleIds: new Set(results.filter((r) => transitions.has(unitKey(hostId, "rule", r))).map((r) => integer(r.ruleId)).filter((id) => id > 0)),
      commit: (accepted?: Set<unknown>) => {
        if (committed) return; committed = true;
        for (const u of updates) {
          if (accepted && !u.reports.some((r) => accepted.has(r))) continue;
          const cur = this.states.get(u.key);
          if (!cur || cur.sequence < u.sequence) setBoundedMapValue(this.states, u.key, { signature: u.signature, latencyMs: u.latencyMs, acceptedAt: u.acceptedAt, lastSeenAt: u.lastSeenAt, sequence: u.sequence }, this.maxSize);
        }
      },
    };
  }
}

export const agentTcpingReportGate = new AgentTcpingReportGate();
