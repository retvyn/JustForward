import { pruneMapEntries, setBoundedMapValue } from "./boundedCache";

const MAX_HOST_EPOCHS = 8192, hostEpochs = new Map<number, number>();
let anyEpoch = 1, globalEpoch = 1;
export const getTopologyEpoch = () => anyEpoch, getGlobalTopologyEpoch = () => globalEpoch;
export const getHostTopologyEpoch = (hostId: number) => { const v = hostEpochs.get(hostId) || 0; return v > globalEpoch ? v : globalEpoch; };
export function bumpTopologyEpoch(hostId?: number): number {
  anyEpoch += 1; const id = hostId === undefined ? 0 : Number(hostId);
  if (Number.isInteger(id) && id > 0) { if (hostEpochs.size >= MAX_HOST_EPOCHS && !hostEpochs.has(id)) hostEpochs.clear(); hostEpochs.set(id, anyEpoch); }
  else { globalEpoch = anyEpoch; hostEpochs.clear(); }
  return anyEpoch;
}
export function bumpTopologyEpochs(hostIds: Iterable<number>): number {
  const valid = Array.from(hostIds, Number).filter((id) => Number.isInteger(id) && id > 0);
  if (!valid.length) return bumpTopologyEpoch();
  anyEpoch += 1; if (hostEpochs.size + valid.length >= MAX_HOST_EPOCHS) hostEpochs.clear();
  for (const id of valid) hostEpochs.set(id, anyEpoch);
  return anyEpoch;
}
export const resetTopologyEpoch = () => bumpTopologyEpoch();
const SECTION_KEYS = ["runningRules", "ruleLatencyProbes", "tunnelProbes", "forwardGroupProbes", "guardRules", "dnsWatch"] as const;
export const AGENT_PRESENCE_INTERVAL_SECONDS = 5, AGENT_IDLE_HEARTBEAT_INTERVAL_SECONDS = 60, AGENT_PRESENCE_PERSIST_INTERVAL_MS = 90_000;
export const AGENT_TRAFFIC_REPORT_INTERACTIVE_SECONDS = 10, AGENT_TRAFFIC_REPORT_STEADY_SECONDS = 30, AGENT_STABLE_PLAN_AUDIT_INTERVAL_MS = 300_000;
export class AgentHeartbeatGate {
  private readonly active = new Set<number>(); private readonly completedAt = new Map<number, number>();
  private readonly waiting: number[] = []; private readonly waitingSince = new Map<number, number>();
  private lastPrunedAt = 0;
  constructor(private readonly coalesceMs = 5000, private readonly now: () => number = Date.now, private readonly maxConcurrent = 8, private readonly waitingTimeoutMs = 30_000, private readonly maxWaiting = 4_096) {}
  private pruneWaiters(t: number) { let w = 0; for (let i = 0; i < this.waiting.length; i++) { const id = this.waiting[i], at = this.waitingSince.get(id); if (at === undefined || t - at > this.waitingTimeoutMs || t < at) this.waitingSince.delete(id); else this.waiting[w++] = id; } this.waiting.length = w; }
  waitingSize = () => this.waiting.length;
  tryAcquire(hostIdVal: unknown, opts: { force?: boolean } = {}) {
    const id = Number(hostIdVal); if (!Number.isInteger(id) || id <= 0) return null; const t = this.now(), win = Math.max(this.coalesceMs * 10, 60_000);
    while (this.waiting.length) { const h = this.waiting[0], at = this.waitingSince.get(h); if (at !== undefined && t - at <= this.waitingTimeoutMs && t >= at) break; this.waiting.shift(); this.waitingSince.delete(h); }
    if ((t - this.lastPrunedAt >= win || t < this.lastPrunedAt) && (this.completedAt.size || this.waiting.length)) { this.lastPrunedAt = t; pruneMapEntries(this.completedAt, (ts) => t - ts >= win || t < ts); if (this.waiting.length) this.pruneWaiters(t); }
    if (this.active.has(id) || (!opts.force && t - (this.completedAt.get(id) || 0) < this.coalesceMs)) return null;
    const enqueue = () => { if (this.waitingSince.has(id)) { this.waitingSince.set(id, t); return; } if (this.waiting.length >= this.maxWaiting) this.pruneWaiters(t); if (this.waiting.length < this.maxWaiting) { this.waiting.push(id); this.waitingSince.set(id, t); } };
    if (this.active.size >= Math.max(1, this.maxConcurrent)) { enqueue(); return null; }
    if (this.waiting.length) { if (!this.waitingSince.has(id)) { enqueue(); return null; } if (this.waiting[0] !== id) { this.waitingSince.set(id, t); return null; } this.waiting.shift(); this.waitingSince.delete(id); }
    this.active.add(id); let released = false;
    return () => { if (released) return; released = true; this.active.delete(id); setBoundedMapValue(this.completedAt, id, this.now(), 10_000); };
  }
  clear(hostIdVal?: unknown) {
    if (hostIdVal === undefined) { this.active.clear(); this.completedAt.clear(); this.waiting.length = 0; this.waitingSince.clear(); return; }
    const id = Number(hostIdVal); this.active.delete(id); this.completedAt.delete(id);
    if (this.waitingSince.delete(id)) { const i = this.waiting.indexOf(id); if (i >= 0) this.waiting.splice(i, 1); }
  }
}
const emptyTasks = () => ({ success: true, actions: [], selfTests: [], lookingGlassTests: [], iperf3Tasks: [], linkSpeedTasks: [], agentUpgrade: null, compactReports: true, presenceSupported: true });
export const buildBusyAgentHeartbeatResponse = (i: { requestLocalState: boolean; metricsWatching?: boolean; trafficReportInterval?: number }) => { const mo = i.metricsWatching === true && !i.requestLocalState; return { ...emptyTasks(), forceTcping: false, nextInterval: mo ? 3 : 5, requestLocalState: i.requestLocalState, metricsOnly: mo, trafficReportInterval: i.trafficReportInterval }; };
export const buildPresenceAgentHeartbeatResponse = (i: { metricsWatching?: boolean }) => ({ ...emptyTasks(), presence: true, requestLocalState: false, refreshMetrics: i.metricsWatching === true, nextPresenceInterval: AGENT_PRESENCE_INTERVAL_SECONDS });
export const selectAgentTrafficReportInterval = (i: { metricsWatching: boolean; strictAccounting: boolean }) => (i.metricsWatching || i.strictAccounting ? AGENT_TRAFFIC_REPORT_INTERACTIVE_SECONDS : AGENT_TRAFFIC_REPORT_STEADY_SECONDS);
export type AgentStableHeartbeatPlan = { plannedAt: number; topologyEpoch: number; taskQueueFlags: number; configRevision: number; desiredStateHash: string; localStateSignature: string; stateSignatures: Record<string, string>; agentVersion: string; agentBootId: string; agentProcessStartedAt: number; defaultNetworkInterface: string; reportedPanelUrl: string; idleNextInterval: number; steadyAckPayload?: Record<string, unknown>; steadyAckJson?: string };
export type AgentStableHeartbeatMatch = { now?: number; topologyEpoch: number; taskQueueFlags: number; forceReconcile?: boolean; hasBlockingWork?: boolean; recoveryTriggered?: boolean; addressChanged?: boolean; hasDnsChanges?: boolean; hasLocalStateUpload?: boolean; hasEndpointEvents?: boolean; localStateSignature?: string; stateSignatures: Record<string, string> | undefined; agentVersion: string; agentBootId: string; agentProcessStartedAt?: number; defaultNetworkInterface: string; reportedPanelUrl?: string; agentLastReceivedRevision: number; agentLastAppliedRevision: number; agentLastReceivedHash: string; agentLastAppliedHash: string };
const normHash = (v: unknown) => (typeof v === "string" ? v.trim().toLowerCase() : "");
const sigsEqual = (exp: Record<string, string>, act: Record<string, string> | undefined) => !!act && typeof act === "object" && SECTION_KEYS.every((k) => exp[k] === undefined || act[k] === exp[k] || normHash(act[k]) === exp[k]);
export class AgentStableHeartbeatPlanCache {
  private readonly plans = new Map<number, AgentStableHeartbeatPlan>();
  constructor(private readonly auditIntervalMs = AGENT_STABLE_PLAN_AUDIT_INTERVAL_MS, private readonly now: () => number = Date.now) {}
  remember(idVal: unknown, plan: AgentStableHeartbeatPlan) {
    const id = Number(idVal); if (!Number.isInteger(id) || id <= 0 || !plan.desiredStateHash) return false;
    setBoundedMapValue(this.plans, id, { ...plan, desiredStateHash: normHash(plan.desiredStateHash), localStateSignature: normHash(plan.localStateSignature), stateSignatures: Object.fromEntries(Object.entries(plan.stateSignatures).map(([k, v]) => [k, normHash(v)])) }, 4_096);
    return true;
  }
  get = (id: number) => this.plans.get(id);
  match(idVal: unknown, i: AgentStableHeartbeatMatch): AgentStableHeartbeatPlan | null {
    const id = Number(idVal), plan = Number.isInteger(id) && id > 0 ? this.plans.get(id) : undefined;
    if (!plan || i.topologyEpoch !== plan.topologyEpoch || i.taskQueueFlags !== plan.taskQueueFlags) return null;
    if ((i.now ?? this.now()) - plan.plannedAt >= this.auditIntervalMs) { this.plans.delete(id); return null; }
    if (i.forceReconcile || i.hasBlockingWork || i.recoveryTriggered || i.addressChanged || i.hasDnsChanges || i.hasLocalStateUpload || i.hasEndpointEvents) return null;
    if (i.agentLastReceivedRevision !== plan.configRevision || i.agentLastAppliedRevision !== plan.configRevision || (i.agentLastReceivedHash !== plan.desiredStateHash && normHash(i.agentLastReceivedHash) !== plan.desiredStateHash) || (i.agentLastAppliedHash !== plan.desiredStateHash && normHash(i.agentLastAppliedHash) !== plan.desiredStateHash) || i.agentVersion !== plan.agentVersion || i.agentBootId !== plan.agentBootId || i.defaultNetworkInterface !== plan.defaultNetworkInterface || (i.reportedPanelUrl !== undefined && i.reportedPanelUrl !== plan.reportedPanelUrl) || (plan.localStateSignature && i.localStateSignature !== undefined && normHash(i.localStateSignature) !== plan.localStateSignature) || (i.agentProcessStartedAt !== undefined && i.agentProcessStartedAt !== plan.agentProcessStartedAt) || !sigsEqual(plan.stateSignatures, i.stateSignatures)) return null;
    return plan;
  }
  invalidate = (id?: unknown) => { if (id === undefined) this.plans.clear(); else this.plans.delete(Number(id)); };
  clear = () => this.plans.clear();
  size = () => this.plans.size;
}
export const agentStableHeartbeatPlanCache = new AgentStableHeartbeatPlanCache(), agentHeartbeatGate = new AgentHeartbeatGate();
export const invalidateAgentStableHeartbeatPlan = (hostId?: unknown) => { agentStableHeartbeatPlanCache.invalidate(hostId); bumpTopologyEpoch(hostId === undefined ? undefined : Number(hostId)); };
export function shouldPersistAgentPresence(i: { wasOnline: boolean; lastHeartbeat: unknown; nowMs?: number }) {
  if (!i.wasOnline) return true;
  const ms = i.lastHeartbeat instanceof Date ? i.lastHeartbeat.getTime() : new Date(i.lastHeartbeat as any).getTime();
  return !Number.isFinite(ms) || (i.nowMs ?? Date.now()) - ms >= AGENT_PRESENCE_PERSIST_INTERVAL_MS;
}
export function selectAgentHeartbeatInterval(i: { requestLocalState: boolean; hasInteractiveTasks: boolean; metricsWatching: boolean; serviceProbeIntervals?: unknown[] }) {
  if (i.requestLocalState || i.hasInteractiveTasks) return 2;
  return Math.min(i.metricsWatching ? 3 : AGENT_IDLE_HEARTBEAT_INTERVAL_SECONDS, (i.serviceProbeIntervals || []).reduce<number>((min, v) => { const s = Number(v || 30); return Math.min(min, Number.isFinite(s) ? Math.max(5, Math.floor(s)) : 30); }, AGENT_IDLE_HEARTBEAT_INTERVAL_SECONDS));
}
