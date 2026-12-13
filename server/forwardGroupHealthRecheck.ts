type HealthWindowMember = { healthy?: boolean; failureSince?: Date | string | number | null; healthySince?: Date | string | number | null; failedLongEnough?: boolean; recoveredLongEnough?: boolean };
export const FORWARD_GROUP_AGENT_HEALTH_FRESHNESS_TTL_MS = 5 * 60 * 1000;
export const FORWARD_GROUP_CHINA_HEALTH_FRESHNESS_TTL_MS = FORWARD_GROUP_AGENT_HEALTH_FRESHNESS_TTL_MS;
export type ForwardGroupChinaHealthState = "healthy" | "unhealthy" | "pending" | "stale";
export type ForwardGroupHostDeadline = { groupId: number; timeoutMs: number };
export type ForwardGroupHostSilenceSchedulerErrorContext = { phase: "resolve" | "trigger"; retryAt: number; hostId?: number; groupIds?: number[] };
export type ForwardGroupHostSilenceSchedulerOptions = { silenceMs?: number; retryMs?: number; now?: () => number; setTimer?: SetTimer; clearTimer?: ClearTimer; onError?: (error: unknown, context: ForwardGroupHostSilenceSchedulerErrorContext) => void };
type TimerHandle = ReturnType<typeof setTimeout>;
type SetTimer = (callback: () => void, delayMs: number) => TimerHandle;
type ClearTimer = (timer: TimerHandle) => void;
type QueueOptions = { debounceMs?: number; retryBaseMs?: number; retryMaxMs?: number; setTimer?: SetTimer; clearTimer?: ClearTimer; onError?: (error: unknown, retryDelayMs: number) => void };
type HostSilenceState = { generation: number; seenAt: number; silentAt: number; attemptAt: number; timer: TimerHandle | null; resolving: boolean };
type HostGroupDeadline = { hostId: number; groupId: number; generation: number; dueAt: number };

const timerDelay = (dueAt: number, now: number) => Math.min(2_147_483_647, Math.max(0, dueAt - now));
const posInt = (v: unknown) => { const n = Number(v); return Number.isInteger(n) && n > 0 ? n : 0; };
const startTimer = (setTimer: SetTimer, fn: () => void, ms: number) => { const t = setTimer(fn, ms); t.unref?.(); return t; };
function timestamp(v: unknown) {
  if (v instanceof Date) return v.getTime();
  const n = Number(v); if (Number.isFinite(n) && n > 0) return n < 1e10 ? n * 1000 : n;
  const p = new Date(String(v || "")).getTime(); return Number.isFinite(p) ? p : 0;
}
function memberHealthStateAt(rawStatus: unknown, rawCheckedAt: unknown, nowVal: number): ForwardGroupChinaHealthState {
  const s = String(rawStatus || "unknown").trim().toLowerCase();
  if (s === "unknown") return "pending";
  if (s !== "healthy" && s !== "unhealthy") return "stale";
  const now = Number(nowVal), at = timestamp(rawCheckedAt);
  return !Number.isFinite(now) || at <= 0 || at > now + 60_000 ? "stale" : now - at < FORWARD_GROUP_AGENT_HEALTH_FRESHNESS_TTL_MS ? s : "stale";
}
export const forwardGroupChinaHealthStateAt = (m: any, now = Date.now()) => memberHealthStateAt(m?.chinaHealthStatus, m?.chinaHealthCheckedAt, now);
export const forwardGroupAgentHealthStateAt = (m: any, now = Date.now()) => memberHealthStateAt(m?.healthStatus, m?.lastCheckedAt, now);
export function nextForwardGroupChinaHealthExpiryAt(input: { enabled: boolean; members: any[]; now?: number }) {
  if (!input.enabled) return null;
  const now = Number.isFinite(input.now) ? Number(input.now) : Date.now(), d: number[] = [];
  for (const m of input.members || []) {
    const e = m?.isEnabled; if (e === false || e === 0 || e === "0" || String(e).toLowerCase() === "false") continue;
    if (forwardGroupChinaHealthStateAt(m, now) === "healthy") d.push(timestamp(m?.chinaHealthCheckedAt) + FORWARD_GROUP_CHINA_HEALTH_FRESHNESS_TTL_MS);
  }
  return d.length ? Math.min(...d) : null;
}
export function isActivityFreshAt(lastSeen: unknown, timeout: unknown, nowVal = Date.now()) {
  const ls = Number(lastSeen), t = Number(timeout), now = Number(nowVal);
  return Number.isFinite(ls) && ls > 0 && Number.isFinite(t) && t >= 0 && Number.isFinite(now) && now - ls < t;
}
export function latestKnownActivityAt(values: Iterable<unknown>, nowVal = Date.now()) {
  const now = Number(nowVal); if (!Number.isFinite(now)) return 0;
  let latest = 0;
  for (const v of values) { const c = Number(v); if (Number.isFinite(c) && c > latest) latest = c; }
  return latest > 0 ? Math.min(now, latest) : 0;
}

export class ForwardGroupEvaluationBatchError extends Error {
  readonly retryGroupIds: number[]; readonly errors: unknown[];
  constructor(failures: Array<{ groupId: unknown; error: unknown }>) {
    const norm = failures.map((f) => ({ groupId: Number(f.groupId), error: f.error })).filter((f) => Number.isInteger(f.groupId) && f.groupId > 0);
    super(`Forward group evaluation failed for ${norm.map((f) => `${f.groupId}: ${f.error instanceof Error ? f.error.message : String(f.error)}`).join("; ") || "unknown group"}`);
    this.name = "ForwardGroupEvaluationBatchError"; this.retryGroupIds = Array.from(new Set(norm.map((f) => f.groupId))); this.errors = norm.map((f) => f.error);
  }
}

export class ForwardGroupEvaluationQueue {
  private readonly pending = new Set<number>(); private readonly retryTimers = new Map<number, TimerHandle>(); private readonly consecutiveFailures = new Map<number, number>();
  private readonly debounceMs: number; private readonly retryBaseMs: number; private readonly retryMaxMs: number;
  private readonly setTimer: SetTimer; private readonly clearTimer: ClearTimer; private readonly onError: (error: unknown, retryDelayMs: number) => void;
  private timer: TimerHandle | null = null; private running = false;
  constructor(private readonly evaluate: (groupIds: number[]) => void | Promise<void>, o: QueueOptions = {}) {
    this.debounceMs = Math.max(0, Number(o.debounceMs ?? 250)); this.retryBaseMs = Math.max(1, Number(o.retryBaseMs ?? 1_000));
    this.retryMaxMs = Math.max(this.retryBaseMs, Number(o.retryMaxMs ?? 30_000));
    this.setTimer = o.setTimer ?? setTimeout; this.clearTimer = o.clearTimer ?? clearTimeout; this.onError = o.onError ?? (() => {});
  }
  enqueue(groupIds: Iterable<unknown>) {
    for (const v of groupIds) { const id = posInt(v || 0); if (id) this.pending.add(id); }
    this.arm(this.debounceMs); return this.pending.size;
  }
  private arm(ms: number) { if (!this.timer && !this.running && this.pending.size) this.timer = startTimer(this.setTimer, () => { this.timer = null; void this.flush(); }, ms); }
  private clearRetry(gid: number) { this.consecutiveFailures.delete(gid); const t = this.retryTimers.get(gid); if (t) this.clearTimer(t); this.retryTimers.delete(gid); }
  private scheduleRetry(gid: number) {
    const prev = this.retryTimers.get(gid); if (prev) this.clearTimer(prev);
    const n = (this.consecutiveFailures.get(gid) || 0) + 1; this.consecutiveFailures.set(gid, n);
    const ms = Math.min(this.retryMaxMs, this.retryBaseMs * (2 ** Math.min(Math.max(0, n - 1), 30)));
    const t = startTimer(this.setTimer, () => { if (this.retryTimers.get(gid) === t) { this.retryTimers.delete(gid); this.pending.add(gid); this.arm(0); } }, ms);
    this.retryTimers.set(gid, t); return ms;
  }
  private async flush() {
    if (this.running || !this.pending.size) return;
    const ids = Array.from(this.pending); this.pending.clear(); this.running = true;
    try { await this.evaluate(ids); for (const id of ids) this.clearRetry(id); } catch (err) {
      const batch = new Set(ids), req = err instanceof ForwardGroupEvaluationBatchError ? err.retryGroupIds.filter((id) => batch.has(id)) : ids;
      const retryIds = req.length ? req : ids, retrySet = new Set(retryIds);
      for (const id of ids) if (!retrySet.has(id)) this.clearRetry(id);
      try { this.onError(err, Math.min(...retryIds.map((id) => this.scheduleRetry(id)))); } catch {}
    } finally { this.running = false; this.arm(this.debounceMs); }
  }
}

export function nextForwardGroupHealthRecheckAt(input: { members: HealthWindowMember[]; failoverMs: number; recoverMs: number; now?: number }) {
  const now = Number.isFinite(input.now) ? Number(input.now) : Date.now(), d: number[] = [];
  for (const m of input.members) {
    if (!m.healthy && !m.failedLongEnough) { const s = timestamp(m.failureSince); if (s > 0) d.push(s + Math.max(0, Number(input.failoverMs) || 0)); }
    if (m.healthy && !m.recoveredLongEnough) { const s = timestamp(m.healthySince); if (s > 0) d.push(s + Math.max(0, Number(input.recoverMs) || 0)); }
  }
  return d.length ? Math.max(now, Math.min(...d)) : null;
}

export class ForwardGroupHealthRecheckScheduler {
  private readonly pending = new Map<number, { dueAt: number; timer: TimerHandle }>();
  constructor(private readonly evaluate: (groupId: number) => void | Promise<void>, private readonly now: () => number = Date.now, private readonly setTimer: SetTimer = setTimeout, private readonly clearTimer: ClearTimer = clearTimeout, private readonly onError: (error: unknown) => void = () => {}) {}
  replace(groupIdVal: unknown, dueAtVal: unknown) {
    const gid = posInt(groupIdVal), dueAt = Number(dueAtVal); if (!gid) return false;
    const cur = this.pending.get(gid);
    if (!Number.isFinite(dueAt) || dueAt <= 0) { if (cur) this.clearTimer(cur.timer); this.pending.delete(gid); return false; }
    if (cur?.dueAt === dueAt) return true;
    if (cur) this.clearTimer(cur.timer);
    const t = startTimer(this.setTimer, () => { if (this.pending.get(gid)?.timer === t) { this.pending.delete(gid); void Promise.resolve(this.evaluate(gid)).catch(this.onError); } }, Math.max(0, dueAt - this.now()) + 25);
    this.pending.set(gid, { dueAt, timer: t }); return true;
  }
  dueAt(groupIdVal: unknown) { return this.pending.get(Number(groupIdVal))?.dueAt ?? null; }
}

export class ForwardGroupHostSilenceScheduler {
  private readonly silenceMs: number; private readonly retryMs: number; private readonly now: () => number;
  private readonly setTimer: SetTimer; private readonly clearTimer: ClearTimer; private readonly onError: (error: unknown, ctx: ForwardGroupHostSilenceSchedulerErrorContext) => void;
  private readonly hosts = new Map<number, HostSilenceState>(); private readonly groupDeadlines = new Map<string, HostGroupDeadline>();
  private groupTimer: TimerHandle | null = null; private groupTimerDueAt: number | null = null; private groupTriggerRunning = false;
  constructor(private readonly resolveDeadlines: (hostId: number) => Iterable<ForwardGroupHostDeadline> | Promise<Iterable<ForwardGroupHostDeadline>>, private readonly trigger: (groupIds: number[]) => void | Promise<void>, o: ForwardGroupHostSilenceSchedulerOptions = {}) {
    this.silenceMs = Math.max(0, Number(o.silenceMs ?? 0)); this.retryMs = Math.max(1, Number(o.retryMs ?? 1_000));
    this.now = o.now ?? Date.now; this.setTimer = o.setTimer ?? setTimeout; this.clearTimer = o.clearTimer ?? clearTimeout; this.onError = o.onError ?? (() => {});
  }
  observe(hostIdVal: unknown, seenAtVal = this.now(), notBeforeVal?: unknown) {
    const hid = posInt(hostIdVal), seenAt = Number(seenAtVal); if (!hid || !Number.isFinite(seenAt) || seenAt < 0) return false;
    const nb = Number(notBeforeVal), silentAt = seenAt + this.silenceMs, attemptAt = Math.max(silentAt, Number.isFinite(nb) && nb > 0 ? nb : 0), cur = this.hosts.get(hid);
    if (cur && seenAt < cur.seenAt) return false;
    if (cur && seenAt === cur.seenAt && silentAt === cur.silentAt) return true;
    if (cur?.timer) this.clearTimer(cur.timer);
    const state: HostSilenceState = { generation: (cur?.generation ?? 0) + 1, seenAt, silentAt, attemptAt, timer: null, resolving: false };
    this.hosts.set(hid, state); this.removeDeadlines(hid); this.armHost(hid, state); return true;
  }
  clear(hostIdVal: unknown) { const hid = Number(hostIdVal), s = this.hosts.get(hid); if (s?.timer) this.clearTimer(s.timer); const rm = this.hosts.delete(hid); this.removeDeadlines(hid); return rm; }
  pendingAt(hostIdVal: unknown) { const s = this.hosts.get(Number(hostIdVal)); return s && (s.timer || s.resolving) ? s.attemptAt : null; }
  pendingHostIds() { return Array.from(this.hosts.entries()).filter(([, s]) => !!s.timer || s.resolving).map(([id]) => id); }
  pendingGroupIds() { return Array.from(new Set(Array.from(this.groupDeadlines.values(), (d) => d.groupId))); }
  dueAt(gidVal: unknown) { let due: number | null = null; for (const d of this.groupDeadlines.values()) if (d.groupId === Number(gidVal)) due = due === null ? d.dueAt : Math.min(due, d.dueAt); return due; }
  dispose() {
    for (const s of this.hosts.values()) if (s.timer) this.clearTimer(s.timer);
    if (this.groupTimer) this.clearTimer(this.groupTimer);
    this.hosts.clear(); this.groupDeadlines.clear(); this.groupTimer = null; this.groupTimerDueAt = null;
  }
  private dKey = (hid: number, gid: number) => `${hid}:${gid}`;
  private report(err: unknown, ctx: ForwardGroupHostSilenceSchedulerErrorContext) { try { this.onError(err, ctx); } catch {} }
  private armHost(hid: number, s: HostSilenceState) {
    if (this.hosts.get(hid) !== s || s.timer || s.resolving) return;
    const t = startTimer(this.setTimer, () => {
      if (this.hosts.get(hid) !== s || s.timer !== t) return;
      s.timer = null; if (this.now() < s.attemptAt) { this.armHost(hid, s); return; }
      void this.resolveHost(hid, s);
    }, timerDelay(s.attemptAt, this.now()));
    s.timer = t;
  }
  private async resolveHost(hid: number, s: HostSilenceState) {
    if (this.hosts.get(hid) !== s || s.resolving) return;
    s.resolving = true;
    try {
      const resolved = await this.resolveDeadlines(hid); if (this.hosts.get(hid) !== s) return;
      const byG = new Map<number, number>();
      for (const v of resolved || []) {
        const gid = posInt(v?.groupId), ms = Number(v?.timeoutMs); if (!gid || !Number.isFinite(ms)) continue;
        const norm = Math.max(0, ms), prev = byG.get(gid); if (prev === undefined || norm < prev) byG.set(gid, norm);
      }
      for (const [gid, ms] of byG) this.groupDeadlines.set(this.dKey(hid, gid), { hostId: hid, groupId: gid, generation: s.generation, dueAt: s.silentAt + ms });
      this.armGroupTimer();
    } catch (err) {
      if (this.hosts.get(hid) !== s) return;
      s.attemptAt = this.now() + this.retryMs; this.report(err, { phase: "resolve", hostId: hid, retryAt: s.attemptAt });
    } finally { s.resolving = false; if (this.hosts.get(hid) === s && s.attemptAt > this.now()) this.armHost(hid, s); }
  }
  private removeDeadlines(hid: number) { let rm = false; for (const [k, d] of this.groupDeadlines) if (d.hostId === hid) { this.groupDeadlines.delete(k); rm = true; } if (rm) this.armGroupTimer(true); }
  private armGroupTimer(force = false) {
    if (this.groupTriggerRunning) return;
    let dueAt: number | null = null; for (const d of this.groupDeadlines.values()) dueAt = dueAt === null ? d.dueAt : Math.min(dueAt, d.dueAt);
    if (dueAt === null) { if (this.groupTimer) this.clearTimer(this.groupTimer); this.groupTimer = null; this.groupTimerDueAt = null; return; }
    if (!force && this.groupTimer && this.groupTimerDueAt === dueAt) return;
    if (this.groupTimer) this.clearTimer(this.groupTimer);
    const target = dueAt;
    const t = startTimer(this.setTimer, () => {
      if (this.groupTimer !== t) return;
      this.groupTimer = null; this.groupTimerDueAt = null;
      if (this.now() < target) { this.armGroupTimer(); return; }
      void this.triggerDueGroups();
    }, timerDelay(dueAt, this.now()));
    this.groupTimer = t; this.groupTimerDueAt = dueAt;
  }
  private async triggerDueGroups() {
    if (this.groupTriggerRunning) return;
    const now = this.now(), due: HostGroupDeadline[] = [];
    for (const [k, d] of this.groupDeadlines) if (d.dueAt <= now) { this.groupDeadlines.delete(k); due.push(d); }
    if (!due.length) { this.armGroupTimer(); return; }
    this.groupTriggerRunning = true;
    const groupIds = Array.from(new Set(due.map((d) => d.groupId)));
    try { await this.trigger(groupIds); } catch (err) {
      const retryAt = this.now() + this.retryMs;
      for (const d of due) {
        if (this.hosts.get(d.hostId)?.generation !== d.generation) continue;
        const k = this.dKey(d.hostId, d.groupId), cur = this.groupDeadlines.get(k);
        if (!cur || retryAt < cur.dueAt) this.groupDeadlines.set(k, { ...d, dueAt: retryAt });
      }
      this.report(err, { phase: "trigger", groupIds, retryAt });
    } finally { this.groupTriggerRunning = false; this.armGroupTimer(true); }
  }
}
