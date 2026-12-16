import { supportsAgentFeature } from "./agentRouteUtils";
import { clearAuthenticatedAgentActivity } from "./agentActivity";
import { registerDatabaseCloseHook } from "./dbRuntime";

export const AGENT_FAST_LIVENESS_MIN_VERSION = "2.2.171";
export const AGENT_FAST_LIVENESS_SILENCE_MS = 90_000;
export const AGENT_FAST_LIVENESS_STARTUP_GRACE_MS = 90_000;

type TimerHandle = ReturnType<typeof setTimeout>;
type SetTimer = (cb: () => void, ms: number) => TimerHandle;
type ClearTimer = (t: TimerHandle) => void;
type LivenessListener = (event: AgentFastLivenessTransition) => void | Promise<void>;
export type AgentFastLivenessHost = { id?: unknown; hostId?: unknown; agentVersion?: unknown; version?: unknown; isOnline?: unknown; lastHeartbeat?: unknown; createdAt?: unknown; updatedAt?: unknown };
export type AgentFastLivenessState = { hostId: number; agentVersion: string; transitionEpoch: number; lastSeenAt: number | null; deadlineAt: number; offlineAt: number | null; lastOfflineAt: number | null; confirmedOffline: boolean };
export type AgentFastLivenessTransitionKind = "confirmed-offline" | "activity-restored";
export type AgentFastLivenessTransition = AgentFastLivenessState & { kind: AgentFastLivenessTransitionKind; isCurrent: () => boolean };
export type AgentFastLivenessTrackerOptions = { silenceMs?: number; startupGraceMs?: number; now?: () => number; setTimer?: SetTimer; clearTimer?: ClearTimer; onError?: (err: unknown, ev: AgentFastLivenessTransition) => void };
type MutableState = AgentFastLivenessState & { timerGeneration: number; timer: TimerHandle | null };

const posId = (v: unknown) => { const n = Number(v); return Number.isInteger(n) && n > 0 ? n : null; };
const normTs = (v: unknown, now: number) => { const t = v instanceof Date ? v.getTime() : Number.isFinite(Number(v)) && Number(v) > 0 ? Number(v) : new Date(String(v || "")).getTime(); return Number.isFinite(t) && t > 0 ? Math.min(t, now) : null; };
const nextGen = (c: number) => (c >= Number.MAX_SAFE_INTEGER ? 1 : c + 1);
const snap = ({ timer: _t, timerGeneration: _g, ...s }: MutableState): AgentFastLivenessState => s;
export const supportsAgentFastLiveness = (v: unknown) => supportsAgentFeature(String(v || ""), AGENT_FAST_LIVENESS_MIN_VERSION);

export class AgentFastLivenessTracker {
  private readonly silenceMs: number;
  private readonly startupGraceMs: number;
  private readonly now: () => number;
  private readonly setTimer: SetTimer;
  private readonly clearTimer: ClearTimer;
  private readonly onError: (e: unknown, ev: AgentFastLivenessTransition) => void;
  private readonly hosts = new Map<number, MutableState>();
  private readonly listeners = new Set<LivenessListener>();
  private epochCounter = 0;

  constructor(opts: AgentFastLivenessTrackerOptions = {}) {
    this.silenceMs = Math.max(1, Number(opts.silenceMs ?? AGENT_FAST_LIVENESS_SILENCE_MS));
    this.startupGraceMs = Math.max(0, Number(opts.startupGraceMs ?? AGENT_FAST_LIVENESS_STARTUP_GRACE_MS));
    this.now = opts.now ?? Date.now; this.setTimer = opts.setTimer ?? setTimeout; this.clearTimer = opts.clearTimer ?? clearTimeout; this.onError = opts.onError ?? (() => {});
  }

  subscribe(l: LivenessListener) { this.listeners.add(l); return () => { this.listeners.delete(l); }; }
  subscribeOffline(l: LivenessListener) { return this.subscribe((ev) => (ev.kind === "confirmed-offline" ? l(ev) : undefined)); }

  registerHost(host: AgentFastLivenessHost, opts: { startupGrace?: boolean; activityAt?: unknown } = {}) {
    const hostId = posId(host?.hostId ?? host?.id);
    if (!hostId) return false;
    const agentVersion = String(host?.agentVersion ?? host?.version ?? "").trim();
    if (!supportsAgentFastLiveness(agentVersion)) { this.removeHost(hostId); return false; }
    const existing = this.hosts.get(hostId);
    if (existing) { existing.agentVersion = agentVersion; if (opts.activityAt !== undefined) this.observeActivity(hostId, opts.activityAt); return true; }
    const now = this.now(), activityAt = opts.activityAt === undefined ? null : normTs(opts.activityAt, now) ?? now;
    const persistedOffline = opts.startupGrace && (host?.isOnline === false || host?.isOnline === 0 || host?.isOnline === "0");
    const state: MutableState = { hostId, agentVersion, transitionEpoch: 0, lastSeenAt: activityAt ?? normTs(host?.lastHeartbeat, now), deadlineAt: now + (opts.startupGrace && activityAt === null ? this.startupGraceMs : this.silenceMs), offlineAt: null, lastOfflineAt: persistedOffline ? now : null, confirmedOffline: false, timerGeneration: 1, timer: null };
    this.hosts.set(hostId, state); this.arm(state);
    return true;
  }

  primeHosts(hosts: Iterable<AgentFastLivenessHost>) { let n = 0; for (const h of hosts) if (this.registerHost(h, { startupGrace: true })) n += 1; return n; }
  registerPresenceCapableHost(id: unknown, seenAt: unknown = this.now()) { const hid = posId(id); return !hid ? false : this.hosts.has(hid) ? this.observeActivity(hid, seenAt) : this.registerHost({ hostId: hid, agentVersion: AGENT_FAST_LIVENESS_MIN_VERSION }, { activityAt: seenAt }); }

  observeActivity(id: unknown, seenAtVal: unknown = this.now()) {
    const hid = posId(id), s = hid ? this.hosts.get(hid) : null;
    if (!s) return false;
    const now = this.now(), seenAt = normTs(seenAtVal, now) ?? now, wasOffline = s.confirmedOffline;
    if (s.timer) this.clearTimer(s.timer);
    s.timer = null; s.timerGeneration = nextGen(s.timerGeneration); s.lastSeenAt = Math.max(s.lastSeenAt ?? 0, seenAt);
    s.deadlineAt = now + this.silenceMs; s.confirmedOffline = false; s.offlineAt = null;
    if (wasOffline) s.transitionEpoch = (this.epochCounter = nextGen(this.epochCounter));
    this.arm(s);
    if (wasOffline) this.emit("activity-restored", s);
    return true;
  }

  removeHost(id: unknown) { const hid = posId(id), s = hid ? this.hosts.get(hid) : null; if (!hid || !s) return false; if (s.timer) this.clearTimer(s.timer); this.hosts.delete(hid); return true; }
  clear() { for (const s of this.hosts.values()) if (s.timer) this.clearTimer(s.timer); this.hosts.clear(); }
  hasHost(id: unknown) { const hid = posId(id); return !!hid && this.hosts.has(hid); }
  isConfirmedOffline(id: unknown) { const hid = posId(id); return !!hid && this.hosts.get(hid)?.confirmedOffline === true; }
  confirmedOfflineHostIds() { return Array.from(this.hosts.values()).filter((s) => s.confirmedOffline).map((s) => s.hostId); }
  isCurrentTransition(id: unknown, epVal: unknown, offline?: boolean) {
    const hid = posId(id), ep = Number(epVal);
    if (!hid || !Number.isSafeInteger(ep) || ep <= 0) return false;
    const s = this.hosts.get(hid);
    return Boolean(s && s.transitionEpoch === ep && (offline === undefined || s.confirmedOffline === offline));
  }
  state(id: unknown) { const hid = posId(id), s = hid ? this.hosts.get(hid) : null; return s ? snap(s) : null; }
  registeredHostIds() { return Array.from(this.hosts.keys()); }

  private arm(state: MutableState) {
    const gen = state.timerGeneration;
    const timer = this.setTimer(() => {
      const cur = this.hosts.get(state.hostId);
      if (!cur || cur.timerGeneration !== gen || cur.timer !== timer) return;
      cur.timer = null;
      if (this.now() < cur.deadlineAt) { this.arm(cur); return; }
      if (cur.confirmedOffline) return;
      cur.confirmedOffline = true; cur.offlineAt = this.now(); cur.lastOfflineAt = cur.offlineAt;
      cur.transitionEpoch = (this.epochCounter = nextGen(this.epochCounter));
      this.emit("confirmed-offline", cur);
    }, Math.max(0, state.deadlineAt - this.now()));
    timer.unref?.(); state.timer = timer;
  }

  private emit(kind: AgentFastLivenessTransitionKind, s: MutableState) {
    const expOff = kind === "confirmed-offline", ep = s.transitionEpoch;
    const ev: AgentFastLivenessTransition = { ...snap(s), kind, isCurrent: () => this.isCurrentTransition(s.hostId, ep, expOff) };
    for (const l of this.listeners) {
      try { const r = l(ev); if (r && typeof (r as Promise<void>).then === "function") void Promise.resolve(r).catch((e) => { try { this.onError(e, ev); } catch {} }); }
      catch (e) { try { this.onError(e, ev); } catch {} }
    }
  }
}

export const agentFastLivenessTracker = new AgentFastLivenessTracker();
registerDatabaseCloseHook(() => agentFastLivenessTracker.clear());
export const registerPresenceCapableHost = (id: unknown, t: unknown = Date.now()) => agentFastLivenessTracker.registerPresenceCapableHost(id, t);
export const observePresenceCapableHostActivity = (id: unknown, t: unknown = Date.now()) => agentFastLivenessTracker.observeActivity(id, t);
export const primePresenceCapableHosts = (h: Iterable<AgentFastLivenessHost>) => agentFastLivenessTracker.primeHosts(h);
export const removePresenceCapableHost = (id: unknown) => { clearAuthenticatedAgentActivity(id); return agentFastLivenessTracker.removeHost(id); };
export const subscribeAgentFastLivenessOffline = (l: LivenessListener) => agentFastLivenessTracker.subscribeOffline(l);
export const isAgentFastLivenessConfirmedOffline = (id: unknown) => agentFastLivenessTracker.isConfirmedOffline(id);
export const getConfirmedOfflineHostIds = () => agentFastLivenessTracker.confirmedOfflineHostIds();
export const getAgentFastLivenessState = (id: unknown) => agentFastLivenessTracker.state(id);
export const getPresenceCapableHostLivenessSnapshot = getAgentFastLivenessState;
export const isPresenceCapableHostConfirmedOffline = isAgentFastLivenessConfirmedOffline;
export const subscribePresenceCapableHostOffline = subscribeAgentFastLivenessOffline;
