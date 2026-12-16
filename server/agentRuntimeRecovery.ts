import { performance } from "node:perf_hooks";
import { registerDatabaseCloseHook } from "./dbRuntime";

export const AGENT_RUNTIME_RECOVERY_COOLDOWN_MS = 60 * 1000;
export type AgentRuntimeRecoveryOptions = { preserveReportedRuntime?: boolean; force?: boolean };
export type AgentRuntimeRecoveryCoordinatorOptions = { cooldownMs?: number; maxStates?: number; now?: () => number };
type RecoveryState = { lastSuccessAt: number; lastSuccessStrength: number; inFlight?: { strength: number; promise: Promise<void> } };
type RecoveryTask = () => Promise<void> | void;

const MAX_RECOVERY_STATES = 4096;

export class AgentRuntimeRecoveryCoordinator {
  private readonly cooldownMs: number;
  private readonly maxStates: number;
  private readonly now: () => number;
  private readonly states = new Map<number, RecoveryState>();

  constructor(opts: AgentRuntimeRecoveryCoordinatorOptions = {}) {
    const rawCd = Number(opts.cooldownMs);
    this.cooldownMs = opts.cooldownMs !== undefined && Number.isFinite(rawCd) && rawCd >= 0 ? rawCd : AGENT_RUNTIME_RECOVERY_COOLDOWN_MS;
    const rawMax = Number(opts.maxStates);
    this.maxStates = opts.maxStates !== undefined && Number.isFinite(rawMax) && rawMax >= 1 ? Math.floor(rawMax) : MAX_RECOVERY_STATES;
    this.now = opts.now || (() => performance.now());
  }

  private pruneIdle(now: number) {
    if (this.states.size < this.maxStates) return;
    const expiry = Math.max(this.cooldownMs * 2, 60_000);
    for (const [id, e] of this.states) {
      if (!e.inFlight && (now - e.lastSuccessAt >= expiry || now < e.lastSuccessAt)) this.states.delete(id);
    }
    while (this.states.size >= this.maxStates) {
      let evicted = false;
      for (const [id, e] of this.states) if (!e.inFlight) { this.states.delete(id); evicted = true; break; }
      if (!evicted) break;
    }
  }

  async run(hostIdVal: number, opts: AgentRuntimeRecoveryOptions, task: RecoveryTask): Promise<boolean> {
    const hostId = Number(hostIdVal);
    if (!Number.isInteger(hostId) || hostId <= 0) return false;
    const strength = opts?.preserveReportedRuntime ? 0 : 1;
    let state = this.states.get(hostId);
    if (!state) { this.pruneIdle(this.now()); state = { lastSuccessAt: Number.NEGATIVE_INFINITY, lastSuccessStrength: -1 }; this.states.set(hostId, state); }

    if (state.inFlight) {
      const running = state.inFlight;
      if (!opts.force && running.strength >= strength) {
        try { await running.promise; return false; } catch { return this.run(hostId, opts, task); }
      }
      try { await running.promise; } catch {}
      return this.run(hostId, opts, task);
    }

    const now = this.now();
    const elapsed = now - state.lastSuccessAt;
    if (!opts.force && elapsed >= 0 && elapsed < this.cooldownMs && state.lastSuccessStrength >= strength) return false;
    const promise = Promise.resolve().then(task);
    state.inFlight = { strength, promise };
    try {
      await promise;
      state.lastSuccessAt = this.now(); state.lastSuccessStrength = strength;
      return true;
    } finally {
      if (state.inFlight?.promise === promise) state.inFlight = undefined;
      if (!state.inFlight && state.lastSuccessStrength < 0 && this.states.get(hostId) === state) this.states.delete(hostId);
    }
  }

  clear(hostIdVal: number) { const id = Number(hostIdVal); if (Number.isInteger(id) && id > 0) this.states.delete(id); }
  clearAll() { this.states.clear(); }
  size() { return this.states.size; }
}

export const agentRuntimeRecoveryCoordinator = new AgentRuntimeRecoveryCoordinator();
export const runAgentRuntimeRecovery = (hostId: number, opts: AgentRuntimeRecoveryOptions, task: RecoveryTask) => agentRuntimeRecoveryCoordinator.run(hostId, opts, task);
registerDatabaseCloseHook(() => agentRuntimeRecoveryCoordinator.clearAll());
