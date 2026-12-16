import { isAgentVersionAtLeast, normalizeVersion } from "./agentRouteUtils";
import { registerDatabaseCloseHook } from "./dbRuntime";

const MAX_ACTIVE_ROLLOUTS = 64;
const MAX_WAVE_CONSECUTIVE_ERRORS = 5;

export const AGENT_UPGRADE_WAVE_SIZE = 5;
export const AGENT_UPGRADE_WAVE_INTERVAL_MS = 15_000;
export const AGENT_UPGRADE_CANARY_SIZE = 1;
export const AGENT_UPGRADE_CANARY_POLL_INTERVAL_MS = 5_000;
export const AGENT_UPGRADE_CANARY_TIMEOUT_MS = 300_000;
export const AGENT_UPGRADE_REQUEST_TTL_MS = 600_000;

export type PlannedUpgradeWaveItem<T> = {
  host: T;
  wave: number;
  isCanary: boolean;
  delayMs: number;
  requestedAt: Date;
};

export function parseUpgradeRequestedAtMs(raw: unknown): number {
  if (raw instanceof Date) {
    const ms = raw.getTime();
    return Number.isFinite(ms) ? ms : 0;
  }
  if (typeof raw === "number") {
    if (!Number.isFinite(raw) || raw <= 0) return 0;
    return raw < 1e12 ? raw * 1000 : raw;
  }
  if (typeof raw === "string" && raw.trim()) {
    const num = Number(raw);
    if (Number.isFinite(num) && num > 0) return num < 1e12 ? num * 1000 : num;
    const ms = new Date(raw).getTime();
    return Number.isFinite(ms) ? ms : 0;
  }
  return 0;
}

export function isAgentUpgradeRequestExpired(
  requestedAt: unknown,
  nowMs = Date.now(),
  ttlMs = AGENT_UPGRADE_REQUEST_TTL_MS,
): boolean {
  const reqAtMs = parseUpgradeRequestedAtMs(requestedAt);
  return reqAtMs > 0 && nowMs - reqAtMs >= Math.max(1_000, ttlMs);
}

export function planAgentUpgradeWaves<T>(
  hosts: T[],
  now = Date.now(),
  waveSize = AGENT_UPGRADE_WAVE_SIZE,
  waveIntervalMs = AGENT_UPGRADE_WAVE_INTERVAL_MS,
): PlannedUpgradeWaveItem<T>[] {
  const normalizedWaveSize = Math.max(1, Math.floor(waveSize));
  const normalizedInterval = Math.max(1_000, Math.floor(waveIntervalMs));
  const useCanary = hosts.length > 1;
  return hosts.map((host, index) => {
    const isCanary = useCanary && index < AGENT_UPGRADE_CANARY_SIZE;
    const wave = useCanary
      ? (isCanary ? 0 : 1 + Math.floor((index - AGENT_UPGRADE_CANARY_SIZE) / normalizedWaveSize))
      : 0;
    const delayMs = wave * normalizedInterval;
    return {
      host,
      wave,
      isCanary,
      delayMs,
      requestedAt: new Date(now + delayMs),
    };
  });
}

export type CanaryHealthCheckHost = {
  id: number;
  isOnline?: boolean | null;
  agentVersion?: string | null;
  agentUpgradeRequested?: boolean | null;
};

export type CanaryGateStatus = "ready" | "pending" | "failed";

export type CanaryGateVerdict = {
  ok: boolean;
  status: CanaryGateStatus;
  reason?: string;
};

/**
 * Gates post-canary upgrade waves (matches formal/tla/AtomicUpgradeRollout.tla):
 * - "ready" (`ok: true`) ONLY when every canary is online (`isOnline === true`) AND
 *   has reached `targetVersion` (`isAgentVersionAtLeast(cur, targetVersion)`).
 * - "pending" (`ok: false`) while all canaries remain online on an older version with upgrade pending.
 * - "failed" (`ok: false`) if any canary is missing, offline (before or after upgrading),
 *   or had its upgrade request cleared before reaching `targetVersion`.
 */
export function evaluateCanaryUpgradeGate(
  canaries: CanaryHealthCheckHost[],
  targetVersion: string,
  expectedCanaryCount?: number,
): CanaryGateVerdict {
  const expected = expectedCanaryCount ?? canaries.length;
  if (expected === 0 && canaries.length === 0) return { ok: true, status: "ready" };
  if (canaries.length < expected) {
    return {
      ok: false,
      status: "failed",
      reason: `canary host missing (${canaries.length}/${expected} found) before reaching v${targetVersion}`,
    };
  }
  let pendingReason: string | undefined;
  for (const c of canaries) {
    const cur = normalizeVersion(c.agentVersion);
    const upgraded = Boolean(cur && isAgentVersionAtLeast(cur, targetVersion));
    if (c.isOnline !== true) {
      return {
        ok: false,
        status: "failed",
        reason: upgraded
          ? `canary host=${c.id} went offline after reaching v${targetVersion}`
          : `canary host=${c.id} went offline before reaching v${targetVersion}`,
      };
    }
    if (!upgraded) {
      if (c.agentUpgradeRequested === false) {
        return {
          ok: false,
          status: "failed",
          reason: `canary host=${c.id} upgrade request cleared before reaching v${targetVersion} (still on ${cur ? `v${cur}` : "unknown"})`,
        };
      }
      pendingReason ??= `canary host=${c.id} is still on ${cur ? `v${cur}` : "unknown"} (waiting for v${targetVersion})`;
    }
  }
  if (pendingReason) {
    return { ok: false, status: "pending", reason: pendingReason };
  }
  return { ok: true, status: "ready" };
}

export type RolloutTimerHandle = ReturnType<typeof setTimeout>;
export type RolloutSetTimer = (cb: () => void, ms: number) => RolloutTimerHandle;
export type RolloutClearTimer = (timer: RolloutTimerHandle) => void;

export type AgentUpgradeRolloutHost = {
  id: number;
  name?: string | null;
  isOnline?: boolean | null;
  agentVersion?: string | null;
  agentUpgradeRequested?: boolean | null;
};

export type AgentUpgradeRolloutDeps = {
  getHostById: (hostId: number) => Promise<AgentUpgradeRolloutHost | null | undefined>;
  requestHostAgentUpgrade: (
    hostId: number,
    targetVersion: string,
    releaseVersion?: string | null,
    requestedAt?: Date | null,
  ) => Promise<unknown>;
  clearHostAgentUpgradeRequest: (hostId: number) => Promise<unknown>;
  pushAgentUpgrade: (
    hostId: number,
    targetVersion: string,
    releaseVersion?: string | null,
    githubAccelerator?: string,
  ) => boolean;
  readGithubAccelerator: () => Promise<{ enabled: boolean; url: string }>;
  log?: (level: "info" | "warn", message: string) => void;
  now?: () => number;
  setTimer?: RolloutSetTimer;
  clearTimer?: RolloutClearTimer;
  pollIntervalMs?: number;
  canaryTimeoutMs?: number;
  waveIntervalMs?: number;
};

type ActiveRollout = {
  id: number;
  targetVersion: string;
  releaseVersion: string;
  canaryHostIds: number[];
  pendingWaves: Array<{ wave: number; hostIds: number[] }>;
  startedAt: number;
  phase: "waiting-canary" | "dispatching-waves";
  consecutiveErrors: number;
  timer: RolloutTimerHandle | null;
  cancelled: boolean;
  deps: AgentUpgradeRolloutDeps;
  now: () => number;
  setTimer: RolloutSetTimer;
  clearTimer: RolloutClearTimer;
  pollIntervalMs: number;
  canaryTimeoutMs: number;
  waveIntervalMs: number;
};

export class AgentUpgradeRolloutManager {
  private readonly rollouts = new Map<number, ActiveRollout>();
  private nextId = 1;

  activeCount(): number {
    return this.rollouts.size;
  }

  pendingHostIds(): number[] {
    const ids = new Set<number>();
    for (const r of this.rollouts.values()) {
      for (const w of r.pendingWaves) for (const hid of w.hostIds) ids.add(hid);
    }
    return Array.from(ids);
  }

  cancelHosts(hostIds: Iterable<number>): void {
    const targets = new Set<number>();
    for (const id of hostIds) {
      const n = Number(id);
      if (Number.isInteger(n) && n > 0) targets.add(n);
    }
    if (targets.size === 0) return;
    for (const rollout of Array.from(this.rollouts.values())) {
      rollout.pendingWaves = rollout.pendingWaves
        .map((w) => ({ wave: w.wave, hostIds: w.hostIds.filter((hid) => !targets.has(hid)) }))
        .filter((w) => w.hostIds.length > 0);
      if (rollout.pendingWaves.length === 0) {
        this.cancelRollout(rollout);
      }
    }
  }

  clearAll(): void {
    for (const rollout of Array.from(this.rollouts.values())) {
      this.cancelRollout(rollout);
    }
  }

  async startRollout<T extends { id: number; name?: string | null; agentVersion?: string | null }>(input: {
    planned: PlannedUpgradeWaveItem<T>[];
    targetVersion: string;
    releaseVersion: string;
    deps: AgentUpgradeRolloutDeps;
  }): Promise<{ requested: number; pushed: number; scheduled: number; rolloutId: number | null }> {
    const { planned, targetVersion, releaseVersion, deps } = input;
    if (planned.length === 0) {
      return { requested: 0, pushed: 0, scheduled: 0, rolloutId: null };
    }
    const now = deps.now ?? Date.now;
    const setTimer = deps.setTimer ?? setTimeout;
    const clearTimer = deps.clearTimer ?? clearTimeout;
    const pollIntervalMs = Math.max(10, Math.floor(deps.pollIntervalMs ?? AGENT_UPGRADE_CANARY_POLL_INTERVAL_MS));
    const canaryTimeoutMs = Math.max(pollIntervalMs, Math.floor(deps.canaryTimeoutMs ?? AGENT_UPGRADE_CANARY_TIMEOUT_MS));
    const waveIntervalMs = Math.max(10, Math.floor(deps.waveIntervalMs ?? AGENT_UPGRADE_WAVE_INTERVAL_MS));

    // Prevent duplicate stacked wave timers when admin re-triggers overlapping upgrades.
    this.cancelHosts(planned.map((p) => Number(p.host.id)));

    const accel = await deps.readGithubAccelerator();
    const accelUrl = accel.enabled ? accel.url : undefined;
    let pushed = 0;
    let scheduled = 0;
    const canaryHostIds: number[] = [];
    const waveMap = new Map<number, number[]>();

    for (const item of planned) {
      const hostId = Number(item.host.id);
      deps.log?.(
        "info",
        `[AgentUpgrade] request host=${hostId} name=${item.host.name || hostId} current=${normalizeVersion(item.host.agentVersion) || "-"} target=${targetVersion} batch=true canary=${item.isCanary} wave=${item.wave + 1} delayMs=${item.delayMs}`,
      );
      if (item.delayMs === 0) {
        if (item.isCanary) canaryHostIds.push(hostId);
        await deps.requestHostAgentUpgrade(hostId, targetVersion, releaseVersion, new Date(now()));
        if (deps.pushAgentUpgrade(hostId, targetVersion, releaseVersion, accelUrl)) pushed += 1;
      } else {
        scheduled += 1;
        const list = waveMap.get(item.wave);
        if (list) list.push(hostId);
        else waveMap.set(item.wave, [hostId]);
      }
    }

    if (waveMap.size === 0) {
      return { requested: planned.length, pushed, scheduled: 0, rolloutId: null };
    }

    const pendingWaves = Array.from(waveMap.entries())
      .sort((a, b) => a[0] - b[0])
      .map(([wave, hostIds]) => ({ wave, hostIds }));

    // Re-cancel overlapping hosts after async awaits so concurrent startRollout calls cannot stack duplicate rollouts.
    this.cancelHosts(planned.map((p) => Number(p.host.id)));
    while (this.rollouts.size >= MAX_ACTIVE_ROLLOUTS) {
      const oldest = this.rollouts.values().next().value;
      if (!oldest) break;
      this.cancelRollout(oldest);
    }

    const rollout: ActiveRollout = {
      id: this.nextId++,
      targetVersion,
      releaseVersion,
      canaryHostIds,
      pendingWaves,
      startedAt: now(),
      phase: canaryHostIds.length > 0 ? "waiting-canary" : "dispatching-waves",
      consecutiveErrors: 0,
      timer: null,
      cancelled: false,
      deps,
      now,
      setTimer,
      clearTimer,
      pollIntervalMs,
      canaryTimeoutMs,
      waveIntervalMs,
    };
    this.rollouts.set(rollout.id, rollout);
    const initialDelay = rollout.phase === "waiting-canary"
      ? Math.min(rollout.pollIntervalMs, rollout.canaryTimeoutMs)
      : rollout.waveIntervalMs;
    this.arm(rollout, initialDelay);
    return { requested: planned.length, pushed, scheduled, rolloutId: rollout.id };
  }

  private cancelRollout(rollout: ActiveRollout): void {
    rollout.cancelled = true;
    if (rollout.timer !== null) {
      rollout.clearTimer(rollout.timer);
      rollout.timer = null;
    }
    this.rollouts.delete(rollout.id);
  }

  private isHostOwnedByAnotherRollout(hostId: number, selfId: number): boolean {
    for (const r of this.rollouts.values()) {
      if (r.id === selfId || r.cancelled) continue;
      if (r.canaryHostIds.includes(hostId)) return true;
      if (r.pendingWaves.some((w) => w.hostIds.includes(hostId))) return true;
    }
    return false;
  }

  private arm(rollout: ActiveRollout, delayMs: number): void {
    if (rollout.cancelled) return;
    if (rollout.timer !== null) {
      rollout.clearTimer(rollout.timer);
      rollout.timer = null;
    }
    const handle = rollout.setTimer(() => {
      if (rollout.timer === handle) rollout.timer = null;
      void this.tick(rollout).catch((err) => {
        const msg = err instanceof Error ? err.message : String(err);
        console.warn(`[AgentUpgrade] rollout=${rollout.id} step failed: ${msg}`);
        if (!rollout.cancelled) {
          rollout.consecutiveErrors += 1;
          const remaining = rollout.canaryTimeoutMs - (rollout.now() - rollout.startedAt);
          if (rollout.phase === "waiting-canary" && remaining <= 0) {
            void this.haltRollout(rollout, `canary health check errored past timeout: ${msg}`);
          } else if (rollout.phase === "dispatching-waves" && rollout.consecutiveErrors >= MAX_WAVE_CONSECUTIVE_ERRORS) {
            void this.haltRollout(rollout, `wave dispatch failed ${rollout.consecutiveErrors} consecutive times: ${msg}`);
          } else {
            this.arm(rollout, rollout.pollIntervalMs);
          }
        }
      });
    }, Math.max(0, delayMs));
    handle.unref?.();
    rollout.timer = handle;
  }

  private async haltRollout(rollout: ActiveRollout, reason: string): Promise<void> {
    if (rollout.cancelled) return;
    const pendingIds = rollout.pendingWaves.flatMap((w) => w.hostIds);
    const canaryIds = [...rollout.canaryHostIds];
    this.cancelRollout(rollout);
    rollout.deps.log?.(
      "warn",
      `[AgentUpgrade] halting rollout target=v${rollout.targetVersion} canaries=${canaryIds.join(",") || "-"} pendingHosts=${pendingIds.length}: ${reason}`,
    );
    const clearIds = Array.from(new Set([...canaryIds, ...pendingIds])).filter(
      (hid) => !this.isHostOwnedByAnotherRollout(hid, rollout.id),
    );
    await Promise.allSettled(
      clearIds.map((hid) => rollout.deps.clearHostAgentUpgradeRequest(hid)),
    );
  }

  private async tick(rollout: ActiveRollout): Promise<void> {
    if (rollout.cancelled) return;
    if (rollout.pendingWaves.length === 0) {
      this.cancelRollout(rollout);
      return;
    }

    if (rollout.canaryHostIds.length > 0) {
      const fetched = await Promise.all(rollout.canaryHostIds.map((cid) => rollout.deps.getHostById(cid)));
      if (rollout.cancelled) return;
      const canaryRows = fetched.filter((h): h is AgentUpgradeRolloutHost => Boolean(h));
      const verdict = evaluateCanaryUpgradeGate(canaryRows, rollout.targetVersion, rollout.canaryHostIds.length);
      if (verdict.status === "failed") {
        await this.haltRollout(rollout, verdict.reason || "canary health check failed");
        return;
      }
      if (verdict.status === "pending") {
        rollout.consecutiveErrors = 0;
        const elapsed = rollout.now() - rollout.startedAt;
        const remaining = rollout.canaryTimeoutMs - elapsed;
        if (remaining <= 0) {
          await this.haltRollout(
            rollout,
            `canary timed out after ${Math.round(rollout.canaryTimeoutMs / 1000)}s (${verdict.reason || "still on old version"})`,
          );
          return;
        }
        this.arm(rollout, Math.min(rollout.pollIntervalMs, remaining));
        return;
      }
      if (rollout.phase === "waiting-canary") {
        rollout.phase = "dispatching-waves";
        rollout.deps.log?.(
          "info",
          `[AgentUpgrade] canary verified online on v${rollout.targetVersion} hosts=${rollout.canaryHostIds.join(",")}; proceeding with ${rollout.pendingWaves.length} wave(s)`,
        );
      }
    }

    const nextWave = rollout.pendingWaves[0];
    if (!nextWave) {
      this.cancelRollout(rollout);
      return;
    }

    const latestAccel = await rollout.deps.readGithubAccelerator();
    if (rollout.cancelled) return;
    if (rollout.pendingWaves[0] === nextWave) rollout.pendingWaves.shift();
    rollout.consecutiveErrors = 0;
    const accelUrl = latestAccel.enabled ? latestAccel.url : undefined;

    for (const hostId of nextWave.hostIds) {
      if (rollout.cancelled) return;
      try {
        const cur = await rollout.deps.getHostById(hostId);
        if (rollout.cancelled) return;
        if (!cur || cur.isOnline !== true) continue;
        const curVer = normalizeVersion(cur.agentVersion);
        if (curVer && isAgentVersionAtLeast(curVer, rollout.targetVersion)) continue;
        await rollout.deps.requestHostAgentUpgrade(hostId, rollout.targetVersion, rollout.releaseVersion, new Date(rollout.now()));
        if (rollout.cancelled) return;
        rollout.deps.pushAgentUpgrade(hostId, rollout.targetVersion, rollout.releaseVersion, accelUrl);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        rollout.deps.log?.("warn", `[AgentUpgrade] rollout=${rollout.id} host=${hostId} dispatch failed: ${msg}`);
      }
    }

    if (rollout.cancelled) return;
    if (rollout.pendingWaves.length > 0) {
      this.arm(rollout, rollout.waveIntervalMs);
    } else {
      this.cancelRollout(rollout);
    }
  }
}

export const agentUpgradeRolloutManager = new AgentUpgradeRolloutManager();
registerDatabaseCloseHook(() => agentUpgradeRolloutManager.clearAll());
