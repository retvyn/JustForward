import { pruneMapEntries, setBoundedMapValue } from "./boundedCache";
import { bumpTopologyEpoch } from "./topologyEpoch";

const COMPLETED_CACHE_MAX = 10_000;
const STABLE_PLAN_CACHE_MAX = 4_096;
const WAITING_QUEUE_MAX = 4_096;
const SECTION_KEYS = ["runningRules", "ruleLatencyProbes", "tunnelProbes", "forwardGroupProbes", "guardRules", "dnsWatch"] as const;

export const AGENT_PRESENCE_INTERVAL_SECONDS = 5;
export const AGENT_IDLE_HEARTBEAT_INTERVAL_SECONDS = 60;
export const AGENT_PRESENCE_PERSIST_INTERVAL_MS = 90 * 1000;
export const AGENT_TRAFFIC_REPORT_INTERACTIVE_SECONDS = 10;
export const AGENT_TRAFFIC_REPORT_STEADY_SECONDS = 30;
export const AGENT_STABLE_PLAN_AUDIT_INTERVAL_MS = 5 * 60 * 1000;

export class AgentHeartbeatGate {
  private readonly active = new Set<number>();
  private readonly completedAt = new Map<number, number>();
  private readonly waiting: number[] = [];
  private readonly waitingSince = new Map<number, number>();
  private lastPrunedAt = 0;

  constructor(
    private readonly coalesceMs = 5000,
    private readonly now: () => number = Date.now,
    private readonly maxConcurrent = 8,
    private readonly waitingTimeoutMs = 30_000,
    private readonly maxWaiting = WAITING_QUEUE_MAX,
  ) {}

  private pruneExpiredWaiters(t: number) {
    let writeIdx = 0;
    for (let i = 0; i < this.waiting.length; i += 1) {
      const id = this.waiting[i], queuedAt = this.waitingSince.get(id);
      if (queuedAt === undefined || t - queuedAt > this.waitingTimeoutMs || t < queuedAt) {
        this.waitingSince.delete(id);
        continue;
      }
      this.waiting[writeIdx++] = id;
    }
    this.waiting.length = writeIdx;
  }

  waitingSize() { return this.waiting.length; }

  tryAcquire(hostIdValue: unknown, options: { force?: boolean } = {}) {
    const hostId = Number(hostIdValue);
    if (!Number.isInteger(hostId) || hostId <= 0) return null;
    const t = this.now();
    while (this.waiting.length > 0) {
      const head = this.waiting[0], queuedAt = this.waitingSince.get(head);
      if (queuedAt !== undefined && t - queuedAt <= this.waitingTimeoutMs && t >= queuedAt) break;
      this.waiting.shift(); this.waitingSince.delete(head);
    }
    const pruneWin = Math.max(this.coalesceMs * 10, 60_000);
    if ((t - this.lastPrunedAt >= pruneWin || t < this.lastPrunedAt) && (this.completedAt.size > 0 || this.waiting.length > 0)) {
      this.lastPrunedAt = t;
      pruneMapEntries(this.completedAt, (ts) => t - ts >= pruneWin || t < ts);
      if (this.waiting.length > 0) this.pruneExpiredWaiters(t);
    }
    if (this.active.has(hostId) || (!options.force && t - (this.completedAt.get(hostId) || 0) < this.coalesceMs)) return null;
    const enqueue = () => {
      if (this.waitingSince.has(hostId)) { this.waitingSince.set(hostId, t); return; }
      if (this.waiting.length >= this.maxWaiting) this.pruneExpiredWaiters(t);
      if (this.waiting.length >= this.maxWaiting) return;
      this.waiting.push(hostId);
      this.waitingSince.set(hostId, t);
    };
    if (this.active.size >= Math.max(1, this.maxConcurrent)) { enqueue(); return null; }
    if (this.waiting.length > 0) {
      if (!this.waitingSince.has(hostId)) { enqueue(); return null; }
      if (this.waiting[0] !== hostId) { this.waitingSince.set(hostId, t); return null; }
      this.waiting.shift(); this.waitingSince.delete(hostId);
    }
    this.active.add(hostId);
    let released = false;
    return () => {
      if (released) return;
      released = true; this.active.delete(hostId);
      setBoundedMapValue(this.completedAt, hostId, this.now(), COMPLETED_CACHE_MAX);
    };
  }

  clear(hostIdValue?: unknown) {
    if (hostIdValue === undefined) { this.active.clear(); this.completedAt.clear(); this.waiting.length = 0; this.waitingSince.clear(); return; }
    const id = Number(hostIdValue);
    this.active.delete(id); this.completedAt.delete(id);
    if (this.waitingSince.delete(id)) { const idx = this.waiting.indexOf(id); if (idx >= 0) this.waiting.splice(idx, 1); }
  }
}

const emptyTasks = () => ({
  success: true, actions: [], selfTests: [], lookingGlassTests: [], iperf3Tasks: [], linkSpeedTasks: [],
  agentUpgrade: null, compactReports: true, presenceSupported: true,
});

export function buildBusyAgentHeartbeatResponse(input: { requestLocalState: boolean; metricsWatching?: boolean; trafficReportInterval?: number }) {
  const metricsOnly = input.metricsWatching === true && !input.requestLocalState;
  return { ...emptyTasks(), forceTcping: false, nextInterval: metricsOnly ? 3 : 5, requestLocalState: input.requestLocalState, metricsOnly, trafficReportInterval: input.trafficReportInterval };
}
export function buildPresenceAgentHeartbeatResponse(input: { metricsWatching?: boolean }) {
  return { ...emptyTasks(), presence: true, requestLocalState: false, refreshMetrics: input.metricsWatching === true, nextPresenceInterval: AGENT_PRESENCE_INTERVAL_SECONDS };
}
export const shouldDeferAgentWorkForLocalState = (input: { supportsDesiredState: boolean; requestLocalState: boolean }) => input.supportsDesiredState && input.requestLocalState;
export const selectAgentTrafficReportInterval = (input: { metricsWatching: boolean; strictAccounting: boolean }) =>
  input.metricsWatching || input.strictAccounting ? AGENT_TRAFFIC_REPORT_INTERACTIVE_SECONDS : AGENT_TRAFFIC_REPORT_STEADY_SECONDS;

export type AgentStableHeartbeatPlan = {
  plannedAt: number;
  topologyEpoch: number;
  taskQueueFlags: number;
  configRevision: number;
  desiredStateHash: string;
  localStateSignature: string;
  stateSignatures: Record<string, string>;
  agentVersion: string;
  agentBootId: string;
  agentProcessStartedAt: number;
  defaultNetworkInterface: string;
  reportedPanelUrl: string;
  idleNextInterval: number;
  steadyAckPayload?: Record<string, unknown>;
  steadyAckJson?: string;
};

export type AgentStableHeartbeatMatch = {
  now?: number;
  topologyEpoch: number;
  taskQueueFlags: number;
  forceReconcile?: boolean;
  hasBlockingWork?: boolean;
  recoveryTriggered?: boolean;
  addressChanged?: boolean;
  hasDnsChanges?: boolean;
  hasLocalStateUpload?: boolean;
  hasEndpointEvents?: boolean;
  localStateSignature?: string;
  stateSignatures: Record<string, string> | undefined;
  agentVersion: string;
  agentBootId: string;
  agentProcessStartedAt?: number;
  defaultNetworkInterface: string;
  reportedPanelUrl?: string;
  agentLastReceivedRevision: number;
  agentLastAppliedRevision: number;
  agentLastReceivedHash: string;
  agentLastAppliedHash: string;
};

const normHash = (v: unknown) => (typeof v === "string" ? v.trim().toLowerCase() : "");

function signaturesEqualFast(expected: Record<string, string>, actual: Record<string, string> | undefined): boolean {
  if (!actual || typeof actual !== "object") return false;
  for (let i = 0; i < SECTION_KEYS.length; i += 1) {
    const k = SECTION_KEYS[i];
    const exp = expected[k];
    if (exp === undefined) continue;
    const act = actual[k];
    if (act !== exp && normHash(act) !== exp) return false;
  }
  return true;
}

export class AgentStableHeartbeatPlanCache {
  private readonly plans = new Map<number, AgentStableHeartbeatPlan>();

  constructor(private readonly auditIntervalMs = AGENT_STABLE_PLAN_AUDIT_INTERVAL_MS, private readonly now: () => number = Date.now) {}

  remember(hostIdValue: unknown, plan: AgentStableHeartbeatPlan) {
    const id = Number(hostIdValue);
    if (!Number.isInteger(id) || id <= 0 || !plan.desiredStateHash) return false;
    const normSigs: Record<string, string> = {};
    for (const k of Object.keys(plan.stateSignatures)) normSigs[k] = normHash(plan.stateSignatures[k]);
    setBoundedMapValue(this.plans, id, {
      ...plan,
      desiredStateHash: normHash(plan.desiredStateHash),
      localStateSignature: normHash(plan.localStateSignature),
      stateSignatures: normSigs,
    }, STABLE_PLAN_CACHE_MAX);
    return true;
  }

  get(hostId: number): AgentStableHeartbeatPlan | undefined { return this.plans.get(hostId); }

  match(hostIdValue: unknown, input: AgentStableHeartbeatMatch): AgentStableHeartbeatPlan | null {
    const id = Number(hostIdValue);
    if (!Number.isInteger(id) || id <= 0) return null;
    const plan = this.plans.get(id);
    if (!plan) return null;
    if (input.topologyEpoch !== plan.topologyEpoch || input.taskQueueFlags !== plan.taskQueueFlags) return null;
    if ((input.now ?? this.now()) - plan.plannedAt >= this.auditIntervalMs) { this.plans.delete(id); return null; }
    if (input.forceReconcile || input.hasBlockingWork || input.recoveryTriggered || input.addressChanged || input.hasDnsChanges || input.hasLocalStateUpload || input.hasEndpointEvents) return null;
    if (
      input.agentLastReceivedRevision !== plan.configRevision
      || input.agentLastAppliedRevision !== plan.configRevision
      || (input.agentLastReceivedHash !== plan.desiredStateHash && normHash(input.agentLastReceivedHash) !== plan.desiredStateHash)
      || (input.agentLastAppliedHash !== plan.desiredStateHash && normHash(input.agentLastAppliedHash) !== plan.desiredStateHash)
      || input.agentVersion !== plan.agentVersion
      || input.agentBootId !== plan.agentBootId
      || input.defaultNetworkInterface !== plan.defaultNetworkInterface
      || (input.reportedPanelUrl !== undefined && input.reportedPanelUrl !== plan.reportedPanelUrl)
      || (plan.localStateSignature && input.localStateSignature !== undefined && normHash(input.localStateSignature) !== plan.localStateSignature)
      || (input.agentProcessStartedAt !== undefined && input.agentProcessStartedAt !== plan.agentProcessStartedAt)
      || !signaturesEqualFast(plan.stateSignatures, input.stateSignatures)
    ) return null;
    return plan;
  }

  invalidate(hostIdValue?: unknown) {
    if (hostIdValue === undefined) this.plans.clear();
    else this.plans.delete(Number(hostIdValue));
  }
  clear() { this.plans.clear(); }
  size() { return this.plans.size; }
}

export const agentStableHeartbeatPlanCache = new AgentStableHeartbeatPlanCache();
export function invalidateAgentStableHeartbeatPlan(hostId?: unknown) {
  agentStableHeartbeatPlanCache.invalidate(hostId);
  bumpTopologyEpoch(hostId === undefined ? undefined : Number(hostId));
}

export function shouldPersistAgentPresence(input: { wasOnline: boolean; lastHeartbeat: unknown; nowMs?: number }) {
  if (!input.wasOnline) return true;
  const ms = input.lastHeartbeat instanceof Date ? input.lastHeartbeat.getTime() : new Date(input.lastHeartbeat as any).getTime();
  return !Number.isFinite(ms) || (input.nowMs ?? Date.now()) - ms >= AGENT_PRESENCE_PERSIST_INTERVAL_MS;
}

export function selectAgentHeartbeatInterval(input: { requestLocalState: boolean; hasInteractiveTasks: boolean; metricsWatching: boolean; serviceProbeIntervals?: unknown[] }) {
  if (input.requestLocalState || input.hasInteractiveTasks) return 2;
  const probeMin = (input.serviceProbeIntervals || []).reduce<number>((min, v) => {
    const s = Number(v || 30);
    return Math.min(min, Number.isFinite(s) ? Math.max(5, Math.floor(s)) : 30);
  }, AGENT_IDLE_HEARTBEAT_INTERVAL_SECONDS);
  return Math.min(input.metricsWatching ? 3 : AGENT_IDLE_HEARTBEAT_INTERVAL_SECONDS, probeMin);
}

export const agentHeartbeatGate = new AgentHeartbeatGate();
