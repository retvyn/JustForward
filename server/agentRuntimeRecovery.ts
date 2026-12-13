export const AGENT_RUNTIME_RECOVERY_COOLDOWN_MS = 60 * 1000;
export type AgentRuntimeRecoveryOptions = { preserveReportedRuntime?: boolean; force?: boolean };
export type AgentRuntimeRecoveryCoordinatorOptions = { cooldownMs?: number; now?: () => number };
type RecoveryState = { lastSuccessAt: number; lastSuccessStrength: number; inFlight?: { strength: number; promise: Promise<void> } };
type RecoveryTask = () => Promise<void> | void;

const MAX_RECOVERY_STATES = 4096;

export class AgentRuntimeRecoveryCoordinator {
  private readonly cooldownMs: number;
  private readonly now: () => number;
  private readonly states = new Map<number, RecoveryState>();

  constructor(opts: AgentRuntimeRecoveryCoordinatorOptions = {}) {
    this.cooldownMs = Math.max(0, Number(opts.cooldownMs ?? AGENT_RUNTIME_RECOVERY_COOLDOWN_MS));
    this.now = opts.now || (() => Date.now());
  }

  private pruneIdle(now: number) {
    if (this.states.size < MAX_RECOVERY_STATES) return;
    const expiry = Math.max(this.cooldownMs * 2, 60_000);
    for (const [id, e] of this.states) if (!e.inFlight && now - e.lastSuccessAt >= expiry) this.states.delete(id);
    while (this.states.size >= MAX_RECOVERY_STATES) {
      let evicted = false;
      for (const [id, e] of this.states) if (!e.inFlight) { this.states.delete(id); evicted = true; break; }
      if (!evicted) break;
    }
  }

  async run(hostIdVal: number, opts: AgentRuntimeRecoveryOptions, task: RecoveryTask): Promise<boolean> {
    const hostId = Number(hostIdVal);
    if (!Number.isFinite(hostId) || hostId <= 0) return false;
    const strength = opts?.preserveReportedRuntime ? 0 : 1;
    let state = this.states.get(hostId);
    if (!state) { this.pruneIdle(this.now()); state = { lastSuccessAt: 0, lastSuccessStrength: -1 }; this.states.set(hostId, state); }

    if (state.inFlight) {
      const running = state.inFlight;
      if (!opts.force && running.strength >= strength) {
        try { await running.promise; return false; } catch { return this.run(hostId, opts, task); }
      }
      try { await running.promise; } catch {}
      return this.run(hostId, opts, task);
    }

    if (!opts.force && this.now() - state.lastSuccessAt < this.cooldownMs && state.lastSuccessStrength >= strength) return false;
    const promise = Promise.resolve().then(task);
    state.inFlight = { strength, promise };
    try {
      await promise;
      state.lastSuccessAt = this.now(); state.lastSuccessStrength = strength;
      return true;
    } finally {
      if (state.inFlight?.promise === promise) state.inFlight = undefined;
    }
  }

  clear(hostIdVal: number) { const id = Number(hostIdVal); if (Number.isFinite(id) && id > 0) this.states.delete(id); }
  clearAll() { this.states.clear(); }
}

export const agentRuntimeRecoveryCoordinator = new AgentRuntimeRecoveryCoordinator();
export const runAgentRuntimeRecovery = (hostId: number, opts: AgentRuntimeRecoveryOptions, task: RecoveryTask) => agentRuntimeRecoveryCoordinator.run(hostId, opts, task);
