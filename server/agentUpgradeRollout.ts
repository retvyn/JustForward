import { isAgentVersionAtLeast, normalizeVersion } from "./agentRoutes";
import { registerDatabaseCloseHook } from "./dbRuntime";
import { optDate } from "./repositories/repositoryUtils";

export const AGENT_UPGRADE_WAVE_SIZE = 5, AGENT_UPGRADE_WAVE_INTERVAL_MS = 15_000, AGENT_UPGRADE_CANARY_SIZE = 1;
export const AGENT_UPGRADE_CANARY_POLL_INTERVAL_MS = 5_000, AGENT_UPGRADE_CANARY_SOAK_MS = 15_000, AGENT_UPGRADE_CANARY_TIMEOUT_MS = 300_000, AGENT_UPGRADE_REQUEST_TTL_MS = 600_000;
type Timer = ReturnType<typeof setTimeout>;
type SetT = (cb: () => void, ms: number) => Timer;
type ClearT = (t: Timer) => void;
export type PlannedUpgradeWaveItem<T> = { host: T; wave: number; isCanary: boolean; delayMs: number; requestedAt: Date };
export type CanaryHealthCheckHost = { id: number; isOnline?: boolean | null; agentVersion?: string | null; agentUpgradeRequested?: boolean | null };
export type CanaryGateVerdict = { ok: boolean; status: "ready" | "pending" | "failed"; reason?: string };
export type AgentUpgradeRolloutHost = CanaryHealthCheckHost & { name?: string | null };
export type AgentUpgradeRolloutDeps = { getHostById: (hostId: number) => Promise<AgentUpgradeRolloutHost | null | undefined>; requestHostAgentUpgrade: (hostId: number, targetVersion: string, releaseVersion?: string | null, requestedAt?: Date | null) => Promise<unknown>; clearHostAgentUpgradeRequest: (hostId: number) => Promise<unknown>; pushAgentUpgrade: (hostId: number, targetVersion: string, releaseVersion?: string | null, githubAccelerator?: string) => boolean; readGithubAccelerator: () => Promise<{ enabled: boolean; url: string }>; log?: (level: "info" | "warn", message: string) => void; now?: () => number; setTimer?: SetT; clearTimer?: ClearT; pollIntervalMs?: number; canarySoakMs?: number; canaryTimeoutMs?: number; waveIntervalMs?: number };
type ActiveRollout = { id: number; targetVersion: string; releaseVersion: string; canaryHostIds: number[]; pendingWaves: Array<{ wave: number; hostIds: number[] }>; startedAt: number; canaryReadySince: number | null; phase: "waiting-canary" | "dispatching-waves"; consecutiveErrors: number; timer: Timer | null; cancelled: boolean; deps: AgentUpgradeRolloutDeps; now: () => number; setTimer: SetT; clearTimer: ClearT; pollIntervalMs: number; canarySoakMs: number; canaryTimeoutMs: number; waveIntervalMs: number };
export const parseUpgradeRequestedAtMs = (raw: unknown) => optDate(raw)?.getTime() ?? 0;
export const isAgentUpgradeRequestExpired = (requestedAt: unknown, nowMs = Date.now(), ttlMs = AGENT_UPGRADE_REQUEST_TTL_MS) => { const r = parseUpgradeRequestedAtMs(requestedAt); return r > 0 && nowMs - r >= Math.max(1_000, ttlMs); };
export function planAgentUpgradeWaves<T>(hosts: T[], now = Date.now(), waveSize = AGENT_UPGRADE_WAVE_SIZE, waveIntervalMs = AGENT_UPGRADE_WAVE_INTERVAL_MS): PlannedUpgradeWaveItem<T>[] {
  const ws = Math.max(1, Math.floor(waveSize)), iv = Math.max(1_000, Math.floor(waveIntervalMs)), useCanary = hosts.length > 1;
  return hosts.map((host, i) => {
    const isCanary = useCanary && i < AGENT_UPGRADE_CANARY_SIZE, wave = useCanary ? (isCanary ? 0 : 1 + Math.floor((i - AGENT_UPGRADE_CANARY_SIZE) / ws)) : 0, delayMs = wave * iv;
    return { host, wave, isCanary, delayMs, requestedAt: new Date(now + delayMs) };
  });
}
export function evaluateCanaryUpgradeGate(canaries: CanaryHealthCheckHost[], targetVersion: string, expectedCanaryCount?: number, soak?: { soakMs?: number; readySinceMs?: number | null; nowMs?: number }): CanaryGateVerdict {
  const expected = expectedCanaryCount ?? canaries.length;
  if (!expected && !canaries.length) return { ok: true, status: "ready" };
  if (canaries.length < expected) return { ok: false, status: "failed", reason: `canary host missing (${canaries.length}/${expected} found) before reaching v${targetVersion}` };
  let pendingReason: string | undefined;
  for (const c of canaries) {
    const cur = normalizeVersion(c.agentVersion), up = Boolean(cur && isAgentVersionAtLeast(cur, targetVersion));
    if (c.isOnline !== true) return { ok: false, status: "failed", reason: `canary host=${c.id} went offline ${up ? "after" : "before"} reaching v${targetVersion}` };
    if (!up) {
      if (c.agentUpgradeRequested === false) return { ok: false, status: "failed", reason: `canary host=${c.id} upgrade request cleared before reaching v${targetVersion} (still on ${cur ? `v${cur}` : "unknown"})` };
      pendingReason ??= `canary host=${c.id} is still on ${cur ? `v${cur}` : "unknown"} (waiting for v${targetVersion})`;
    }
  }
  if (pendingReason) return { ok: false, status: "pending", reason: pendingReason };
  const soakMs = Math.max(0, Math.floor(soak?.soakMs ?? 0)), nowMs = soak?.nowMs ?? Date.now(), rs = soak?.readySinceMs;
  if (soakMs > 0 && (rs == null || !Number.isFinite(rs) || nowMs - rs < soakMs))
    return { ok: false, status: "pending", reason: `canary on v${targetVersion} soaking (${Math.round((rs != null && Number.isFinite(rs) ? Math.max(0, nowMs - rs) : 0) / 1000)}s/${Math.round(soakMs / 1000)}s)` };
  return { ok: true, status: "ready" };
}
export class AgentUpgradeRolloutManager {
  private readonly rollouts = new Map<number, ActiveRollout>();
  private nextId = 1;
  activeCount = () => this.rollouts.size;
  pendingHostIds = () => Array.from(new Set([...this.rollouts.values()].flatMap((r) => r.pendingWaves.flatMap((w) => w.hostIds))));
  cancelHosts(hostIds: Iterable<number>) {
    const targets = new Set(Array.from(hostIds, Number).filter((n) => Number.isInteger(n) && n > 0));
    if (!targets.size) return;
    for (const r of [...this.rollouts.values()]) {
      r.pendingWaves = r.pendingWaves.map((w) => ({ wave: w.wave, hostIds: w.hostIds.filter((id) => !targets.has(id)) })).filter((w) => w.hostIds.length > 0);
      if (!r.pendingWaves.length) this.cancelRollout(r);
    }
  }
  clearAll() { for (const r of [...this.rollouts.values()]) this.cancelRollout(r); }
  async startRollout<T extends { id: number; name?: string | null; agentVersion?: string | null }>({ planned, targetVersion, releaseVersion, deps }: { planned: PlannedUpgradeWaveItem<T>[]; targetVersion: string; releaseVersion: string; deps: AgentUpgradeRolloutDeps }) {
    if (!planned.length) return { requested: 0, pushed: 0, scheduled: 0, rolloutId: null as number | null };
    const now = deps.now ?? Date.now, setTimer = deps.setTimer ?? setTimeout, clearTimer = deps.clearTimer ?? clearTimeout;
    const pollIntervalMs = Math.max(10, Math.floor(deps.pollIntervalMs ?? AGENT_UPGRADE_CANARY_POLL_INTERVAL_MS)), canarySoakMs = Math.max(0, Math.floor(deps.canarySoakMs ?? AGENT_UPGRADE_CANARY_SOAK_MS));
    const canaryTimeoutMs = Math.max(pollIntervalMs, Math.floor(deps.canaryTimeoutMs ?? AGENT_UPGRADE_CANARY_TIMEOUT_MS)), waveIntervalMs = Math.max(10, Math.floor(deps.waveIntervalMs ?? AGENT_UPGRADE_WAVE_INTERVAL_MS));
    const plannedIds = planned.map((p) => Number(p.host.id));
    this.cancelHosts(plannedIds);
    const accel = await deps.readGithubAccelerator(), accelUrl = accel.enabled ? accel.url : undefined;
    let pushed = 0, scheduled = 0; const canaryHostIds: number[] = [], waveMap = new Map<number, number[]>();
    for (const item of planned) {
      const hid = Number(item.host.id);
      deps.log?.("info", `[AgentUpgrade] request host=${hid} name=${item.host.name || hid} current=${normalizeVersion(item.host.agentVersion) || "-"} target=${targetVersion} batch=true canary=${item.isCanary} wave=${item.wave + 1} delayMs=${item.delayMs}`);
      if (item.delayMs === 0) { if (item.isCanary) canaryHostIds.push(hid); await deps.requestHostAgentUpgrade(hid, targetVersion, releaseVersion, new Date(now())); if (deps.pushAgentUpgrade(hid, targetVersion, releaseVersion, accelUrl)) pushed++; }
      else { scheduled++; (waveMap.get(item.wave) || (waveMap.set(item.wave, []), waveMap.get(item.wave)!)).push(hid); }
    }
    if (!waveMap.size) return { requested: planned.length, pushed, scheduled: 0, rolloutId: null as number | null };
    this.cancelHosts(plannedIds);
    while (this.rollouts.size >= 64) { const o = this.rollouts.values().next().value; if (!o) break; this.cancelRollout(o); }
    const pendingWaves = [...waveMap.entries()].sort((a, b) => a[0] - b[0]).map(([wave, hostIds]) => ({ wave, hostIds }));
    const rollout: ActiveRollout = { id: this.nextId++, targetVersion, releaseVersion, canaryHostIds, pendingWaves, startedAt: now(), canaryReadySince: null, phase: canaryHostIds.length ? "waiting-canary" : "dispatching-waves", consecutiveErrors: 0, timer: null, cancelled: false, deps, now, setTimer, clearTimer, pollIntervalMs, canarySoakMs, canaryTimeoutMs, waveIntervalMs };
    this.rollouts.set(rollout.id, rollout);
    this.arm(rollout, rollout.phase === "waiting-canary" ? Math.min(pollIntervalMs, canaryTimeoutMs) : waveIntervalMs);
    return { requested: planned.length, pushed, scheduled, rolloutId: rollout.id };
  }
  private cancelRollout(r: ActiveRollout) { r.cancelled = true; if (r.timer !== null) { r.clearTimer(r.timer); r.timer = null; } this.rollouts.delete(r.id); }
  private arm(r: ActiveRollout, delayMs: number) {
    if (r.cancelled) return;
    if (r.timer !== null) { r.clearTimer(r.timer); r.timer = null; }
    const h = r.setTimer(() => {
      if (r.timer === h) r.timer = null;
      void this.tick(r).catch((err) => {
        const msg = err instanceof Error ? err.message : String(err); console.warn(`[AgentUpgrade] rollout=${r.id} step failed: ${msg}`);
        if (r.cancelled) return;
        if (r.phase === "waiting-canary" && r.canaryTimeoutMs - (r.now() - r.startedAt) <= 0) void this.haltRollout(r, `canary health check errored past timeout: ${msg}`);
        else if (r.phase === "dispatching-waves" && ++r.consecutiveErrors >= 5) void this.haltRollout(r, `wave dispatch failed ${r.consecutiveErrors} consecutive times: ${msg}`);
        else this.arm(r, r.pollIntervalMs);
      });
    }, Math.max(0, delayMs));
    h.unref?.(); r.timer = h;
  }
  private async haltRollout(r: ActiveRollout, reason: string) {
    if (r.cancelled) return;
    const pendingIds = r.pendingWaves.flatMap((w) => w.hostIds), canaryIds = [...r.canaryHostIds];
    this.cancelRollout(r);
    r.deps.log?.("warn", `[AgentUpgrade] halting rollout target=v${r.targetVersion} canaries=${canaryIds.join(",") || "-"} pendingHosts=${pendingIds.length}: ${reason}`);
    const owned = (hid: number) => [...this.rollouts.values()].some((o) => o.id !== r.id && !o.cancelled && (o.canaryHostIds.includes(hid) || o.pendingWaves.some((w) => w.hostIds.includes(hid))));
    await Promise.allSettled([...new Set([...canaryIds, ...pendingIds])].filter((id) => !owned(id)).map((id) => r.deps.clearHostAgentUpgradeRequest(id)));
  }
  private async tick(r: ActiveRollout) {
    if (r.cancelled || !r.pendingWaves.length) { if (!r.cancelled) this.cancelRollout(r); return; }
    if (r.canaryHostIds.length) {
      const rows = (await Promise.all(r.canaryHostIds.map((cid) => r.deps.getHostById(cid)))).filter((h): h is AgentUpgradeRolloutHost => Boolean(h));
      if (r.cancelled) return;
      const nowMs = r.now(), base = evaluateCanaryUpgradeGate(rows, r.targetVersion, r.canaryHostIds.length);
      if (base.status === "failed") { await this.haltRollout(r, base.reason || "canary health check failed"); return; }
      r.canaryReadySince = base.status === "ready" ? (r.canaryReadySince ?? nowMs) : null;
      const verdict = r.phase === "waiting-canary" && r.canarySoakMs > 0 ? evaluateCanaryUpgradeGate(rows, r.targetVersion, r.canaryHostIds.length, { soakMs: r.canarySoakMs, readySinceMs: r.canaryReadySince, nowMs }) : base;
      if (verdict.status === "pending") {
        r.consecutiveErrors = 0; const rem = r.canaryTimeoutMs - (nowMs - r.startedAt);
        if (rem <= 0) { await this.haltRollout(r, `canary timed out after ${Math.round(r.canaryTimeoutMs / 1000)}s (${verdict.reason || "still on old version"})`); return; }
        this.arm(r, Math.min(r.pollIntervalMs, r.canaryReadySince !== null && r.canarySoakMs > 0 ? Math.max(10, r.canarySoakMs - (nowMs - r.canaryReadySince)) : r.pollIntervalMs, rem)); return;
      }
      if (r.phase === "waiting-canary") { r.phase = "dispatching-waves"; r.deps.log?.("info", `[AgentUpgrade] canary verified online on v${r.targetVersion} hosts=${r.canaryHostIds.join(",")}; proceeding with ${r.pendingWaves.length} wave(s)`); }
    }
    const nextWave = r.pendingWaves[0]; if (!nextWave) { this.cancelRollout(r); return; }
    const latestAccel = await r.deps.readGithubAccelerator(); if (r.cancelled) return;
    if (r.pendingWaves[0] === nextWave) r.pendingWaves.shift();
    r.consecutiveErrors = 0; const accelUrl = latestAccel.enabled ? latestAccel.url : undefined;
    for (const hid of nextWave.hostIds) {
      if (r.cancelled) return;
      try {
        const cur = await r.deps.getHostById(hid); if (r.cancelled) return;
        if (!cur || cur.isOnline !== true || (normalizeVersion(cur.agentVersion) && isAgentVersionAtLeast(normalizeVersion(cur.agentVersion), r.targetVersion))) continue;
        await r.deps.requestHostAgentUpgrade(hid, r.targetVersion, r.releaseVersion, new Date(r.now())); if (r.cancelled) return;
        r.deps.pushAgentUpgrade(hid, r.targetVersion, r.releaseVersion, accelUrl);
      } catch (err) { r.deps.log?.("warn", `[AgentUpgrade] rollout=${r.id} host=${hid} dispatch failed: ${err instanceof Error ? err.message : String(err)}`); }
    }
    if (!r.cancelled) { if (r.pendingWaves.length) this.arm(r, r.waveIntervalMs); else this.cancelRollout(r); }
  }
}
export const agentUpgradeRolloutManager = new AgentUpgradeRolloutManager();
registerDatabaseCloseHook(() => agentUpgradeRolloutManager.clearAll());
