import { createHash, randomUUID } from "node:crypto";
import type { RuleTaskAction, RuleTaskResult, RuleTaskSnapshot } from "../shared/ruleTaskQueue";
import type { SessionKind } from "./session";

export type RuleTaskActor = { userId: number; sid: string | null; kind: SessionKind; dev: boolean; requestId: string };
type Job = { actor: RuleTaskActor; hash: string; actions: RuleTaskAction[]; snapshot: RuleTaskSnapshot; results: RuleTaskResult[]; cancel: boolean; payloadBytes: number };
type Options = { maxJobs?: number; maxPendingItems?: number; maxUserJobs?: number; retentionMs?: number };
export const RULE_TASK_INSTANCE_ID = randomUUID();
export class RuleTaskStopError extends Error {}
export class RuleTaskAuthorizationError extends RuleTaskStopError {}

export class RuleTaskQueue {
  private jobs = new Map<string, Job>(); private ready: string[] = []; private active: string | null = null; private draining = false;
  private pruneTimer: ReturnType<typeof setInterval> | null = null;
  constructor(private execute: (actor: RuleTaskActor, action: RuleTaskAction) => Promise<RuleTaskResult["value"]>, private options: Options = {}) {}
  private stopPruneTimer() { if (this.pruneTimer) { clearInterval(this.pruneTimer); this.pruneTimer = null; } }
  private ensurePruneTimer() {
    if (this.pruneTimer) return;
    this.pruneTimer = setInterval(() => this.prune(), 60_000);
    this.pruneTimer.unref?.();
  }
  private prune(now = Date.now()) {
    const retention = this.options.retentionMs ?? 900_000;
    for (const [id, j] of this.jobs) if (j.snapshot.finishedAt && (now - j.snapshot.finishedAt > retention || now < j.snapshot.finishedAt - 60_000)) this.jobs.delete(id);
    if (this.jobs.size === 0) this.stopPruneTimer();
  }
  clear() {
    for (const j of this.jobs.values()) j.cancel = true;
    this.ready.length = 0;
    this.jobs.clear();
    this.active = null;
    this.stopPruneTimer();
  }
  size() { return this.jobs.size; }
  hasPruneTimer() { return this.pruneTimer !== null; }
  enqueue(actor: RuleTaskActor, request: { requestId: string; title: string; actions: RuleTaskAction[] }) {
    this.prune();
    const json = JSON.stringify(request), payloadBytes = Buffer.byteLength(json);
    if (payloadBytes > 2 * 1024 * 1024 || !request.actions.length || request.actions.length > 5000) throw Error("批量任务过大，请拆分后提交");
    const hash = createHash("sha256").update(json).digest("hex");
    for (const j of this.jobs.values()) if (j.actor.userId === actor.userId && j.snapshot.requestId === request.requestId) { if (j.hash !== hash) throw Error("同一提交标识不能用于不同任务"); return this.snapshot(j); }
    let pending = 0, own = 0, pendingBytes = 0, retained = 0;
    for (const j of this.jobs.values()) { retained += j.snapshot.total; if (!j.snapshot.finishedAt) { pending += j.snapshot.total - j.snapshot.completed; pendingBytes += j.payloadBytes; if (j.actor.userId === actor.userId) own++; } }
    if (own >= (this.options.maxUserJobs ?? 3) || pending + request.actions.length > (this.options.maxPendingItems ?? 20_000) || pendingBytes + payloadBytes > 8 * 1024 * 1024) throw Error("执行队列已满，请等待现有任务完成");
    const maxJobs = this.options.maxJobs ?? 100;
    for (const [id, j] of this.jobs) { if (this.jobs.size < maxJobs && retained + request.actions.length <= 20_000) break; if (j.snapshot.finishedAt) { this.jobs.delete(id); retained -= j.snapshot.total; } }
    if (this.jobs.size >= maxJobs || retained + request.actions.length > 20_000) throw Error("执行队列已满，请稍后再试");
    const id = randomUUID();
    const job: Job = { actor: { ...actor }, hash, actions: structuredClone(request.actions), results: [], cancel: false, payloadBytes, snapshot: { id, requestId: request.requestId, title: request.title, state: "queued", total: request.actions.length, completed: 0, succeeded: 0, failed: 0, skipped: 0, cancelled: 0, queuePosition: 0, createdAt: Date.now() } };
    this.jobs.set(id, job); this.ready.push(id); this.ensurePruneTimer(); setImmediate(() => { void this.drain(); }); return this.snapshot(job);
  }
  private snapshot(j: Job): RuleTaskSnapshot {
    return { ...j.snapshot, queuePosition: j.snapshot.finishedAt || this.active === j.snapshot.id ? 0 : this.ready.indexOf(j.snapshot.id) + 1, ...(j.snapshot.finishedAt ? { results: j.results.map((r) => ({ ...r, ...(r.value ? { value: { ...r.value } } : {}) })) } : {}) };
  }
  get(userId: number, id: string) { this.prune(); const j = this.jobs.get(id); return j?.actor.userId === userId ? this.snapshot(j) : null; }
  lookup(userId: number, requestId: string) { this.prune(); for (const j of this.jobs.values()) if (j.actor.userId === userId && j.snapshot.requestId === requestId) return this.snapshot(j); return null; }
  cancel(userId: number, id: string) { const j = this.jobs.get(id); if (!j || j.actor.userId !== userId) return null; if (!j.snapshot.finishedAt) { j.cancel = true; setImmediate(() => { void this.drain(); }); } return this.snapshot(j); }
  private async drain() {
    if (this.draining) return;
    this.draining = true;
    try {
      while (this.ready.length) {
        const id = this.ready.shift()!, job = this.jobs.get(id);
        if (!job || job.snapshot.finishedAt) { this.active = null; continue; }
        this.active = id;
        if (!job.cancel) {
          const idx = job.snapshot.completed; job.snapshot.state = "running"; let res: RuleTaskResult;
          try { const val = await this.execute(job.actor, job.actions[idx]); res = { index: idx, status: val?.skipped ? "skipped" : "succeeded", value: val }; }
          catch (err) { res = { index: idx, status: "failed", error: (err instanceof Error ? err.message : "执行失败").slice(0, 300) }; if (err instanceof RuleTaskStopError) job.cancel = true; }
          job.results.push(res); job.snapshot.completed++;
          if (res.status === "failed") job.snapshot.failed++; else if (res.status === "skipped") job.snapshot.skipped++; else job.snapshot.succeeded++;
          job.actions[idx] = undefined as any;
        }
        if (job.cancel) while (job.snapshot.completed < job.snapshot.total) { job.results.push({ index: job.snapshot.completed++, status: "cancelled" }); job.snapshot.cancelled++; }
        if (job.snapshot.completed === job.snapshot.total) { job.snapshot.state = job.snapshot.cancelled > 0 ? "cancelled" : "completed"; job.snapshot.finishedAt = Date.now(); job.actions = []; job.payloadBytes = 0; }
        else if (this.jobs.get(id) === job) this.ready.push(id);
        this.active = null; await new Promise<void>((r) => setImmediate(r));
      }
    } finally { this.active = null; this.draining = false; }
  }
}
