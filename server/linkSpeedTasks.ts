import crypto from "node:crypto";
import { TRPCError } from "@trpc/server";
import { pushAgentRefresh } from "./agentEvents";
import { releaseHostPortReservations } from "./portReservations";
import { linkSpeedActive, type LinkSpeedStatus, type LinkSpeedMeasurement, type LinkSpeedSample } from "../shared/linkSpeed";
import type { SpeedPlan, SpeedComponent } from "./linkSpeedPlan";
import { APP_VERSION } from "../shared/versions";
import { pruneMapEntries, setBoundedMapValue } from "./boundedCache";
import { registerDatabaseCloseHook } from "./dbRuntime";

export type LinkSpeedTask = { taskId: string; jobId: string; op: "prepare" | "run" | "stop"; token: string; protocol: "tcp" | "udp"; duration: number; rateMbps: number; expiresAt: number; target?: string; components?: SpeedComponent[] };
type Job = { userId: number; status: LinkSpeedStatus; plan: SpeedPlan; token: string; ready: Set<number>; pending: Map<string, { hostId: number; op: LinkSpeedTask["op"] }>; timer?: ReturnType<typeof setTimeout>; cleanupTimer?: ReturnType<typeof setTimeout>; cleanupUntil?: number };

const MAX_CAPABILITIES = 20_000, MAX_QUEUES = 4096, CAPABILITY_TTL_MS = 15 * 60_000, JOB_RETENTION_MS = 3_600_000;
const jobs = new Map<string, Job>(), queues = new Map<number, LinkSpeedTask[]>(), capabilities = new Map<number, number>();
let sweepTimer: ReturnType<typeof setInterval> | null = null;
function stopSweepTimer() {
  if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; }
}
function ensureSweepTimer() {
  if (sweepTimer) return;
  sweepTimer = setInterval(() => { pruneLinkSpeedTasks(); }, 300_000);
  sweepTimer.unref?.();
}
export function pruneLinkSpeedTasks(now = Date.now()) {
  for (const [id, j] of jobs) {
    if (linkSpeedActive(j.status.state)) continue;
    const refTs = Date.parse(j.status.finishedAt || j.status.createdAt);
    if (Number.isFinite(refTs) && (now - refTs > JOB_RETENTION_MS || refTs - now > JOB_RETENTION_MS)) {
      if (j.cleanupTimer) { clearTimeout(j.cleanupTimer); j.cleanupTimer = undefined; releaseHostPortReservations(j.plan.reservations); }
      jobs.delete(id);
    }
  }
  pruneMapEntries(capabilities, (at) => now - at >= CAPABILITY_TTL_MS || at - now > CAPABILITY_TTL_MS);
  pruneMapEntries(queues, (list) => !list.some((t) => t.expiresAt > now));
  if (jobs.size === 0 && queues.size === 0 && capabilities.size === 0) stopSweepTimer();
}
registerDatabaseCloseHook(() => {
  for (const j of jobs.values()) {
    if (j.timer) clearTimeout(j.timer);
    if (j.cleanupTimer) clearTimeout(j.cleanupTimer);
    releaseHostPortReservations(j.plan.reservations);
  }
  jobs.clear(); queues.clear(); capabilities.clear();
  stopSweepTimer();
});
export const getLinkSpeedCacheStats = () => ({ jobs: jobs.size, queues: queues.size, capabilities: capabilities.size, sweepTimerActive: sweepTimer !== null });
export const recordLinkSpeedCapability = (hostId: number, supported: boolean) => {
  if (supported) { setBoundedMapValue(capabilities, hostId, Date.now(), MAX_CAPABILITIES); ensureSweepTimer(); }
  else { capabilities.delete(hostId); if (jobs.size === 0 && queues.size === 0 && capabilities.size === 0) stopSweepTimer(); }
};
export const linkSpeedHostSupported = (hostId: number) => Date.now() - (capabilities.get(hostId) || 0) < CAPABILITY_TTL_MS;
export const hasQueuedLinkSpeedTasks = (hostId: number) => !!queues.get(hostId)?.length;
export function takeLinkSpeedTasks(hostId: number) {
  const tasks = queues.get(hostId) || []; queues.delete(hostId);
  if (jobs.size === 0 && queues.size === 0 && capabilities.size === 0) stopSweepTimer();
  return tasks.filter((t) => t.expiresAt > Date.now() && (t.op === "stop" || linkSpeedActive(jobs.get(t.jobId)?.status.state)));
}
function enqueue(job: Job, hostId: number, op: LinkSpeedTask["op"]) {
  const { status: s } = job;
  const task: LinkSpeedTask = {
    taskId: crypto.randomUUID(), jobId: s.id, op, token: job.token, protocol: s.protocol, duration: s.duration, rateMbps: s.rateMbps, expiresAt: Date.now() + 150_000,
    ...(op === "prepare" ? { components: job.plan.hosts.get(hostId) } : {}), ...(op === "run" ? { target: job.plan.target } : {}),
  };
  job.pending.set(task.taskId, { hostId, op });
  const now = Date.now();
  const nextTasks = [...(queues.get(hostId) || []).filter((t) => t.expiresAt > now && (t.jobId !== s.id || t.op === op)), task].slice(-16);
  setBoundedMapValue(queues, hostId, nextTasks, MAX_QUEUES);
  pushAgentRefresh(hostId, `link-speed-${op}`, { urgent: true });
}
function finish(job: Job, state: "completed" | "cancelled" | "error", error?: string) {
  if (!linkSpeedActive(job.status.state)) return;
  job.status.state = state; job.status.error = error; job.status.finishedAt = new Date().toISOString(); job.cleanupUntil = Date.now() + 155_000;
  clearTimeout(job.timer); job.timer = undefined;
  for (const [tid, p] of job.pending) if (p.op !== "stop") job.pending.delete(tid);
  for (const hostId of job.plan.hosts.keys()) enqueue(job, hostId, "stop");
  if (job.cleanupTimer) clearTimeout(job.cleanupTimer);
  job.cleanupTimer = setTimeout(() => { job.cleanupTimer = undefined; releaseHostPortReservations(job.plan.reservations); }, 155_000);
  job.cleanupTimer.unref?.();
}

export function createLinkSpeedJob(userId: number, status: Omit<LinkSpeedStatus, "id" | "state" | "route" | "samples" | "createdAt">, plan: SpeedPlan, token: string) {
  const now = Date.now();
  pruneLinkSpeedTasks(now);
  if (jobs.size >= 1000) {
    for (const [id, j] of jobs) {
      if (jobs.size < 1000) break;
      if (!linkSpeedActive(j.status.state) && Number(j.cleanupUntil || 0) <= now) {
        if (j.cleanupTimer) { clearTimeout(j.cleanupTimer); j.cleanupTimer = undefined; releaseHostPortReservations(j.plan.reservations); }
        jobs.delete(id);
      }
    }
  }
  if (jobs.size >= 1000) { releaseHostPortReservations(plan.reservations); throw new Error("测速任务过多，请稍后重试"); }
  for (const j of jobs.values()) if ((linkSpeedActive(j.status.state) || Number(j.cleanupUntil) > now) && [...plan.hosts.keys()].some((id) => j.plan.hosts.has(id))) { releaseHostPortReservations(plan.reservations); throw new Error("链路中有主机正在测速，请等待结束"); }
  const createdAt = new Date().toISOString();
  const job: Job = {
    userId, plan, token, ready: new Set(), pending: new Map(),
    status: {
      ...status, id: crypto.randomUUID(), state: "preparing", route: plan.route, samples: [], createdAt,
      benchmark: { formatVersion: 1, panelVersion: APP_VERSION, generatedAt: createdAt, durationSeconds: status.duration, offeredRateMbps: status.rateMbps, routeHostIds: plan.route.map((n) => n.hostId), agentVersions: Object.fromEntries(plan.route.map((n) => [String(n.hostId), String(n.agentVersion || "unknown")])), methodology: "按所列节点路径建立临时测速链路，分别进行上传和下载实测；不包含用户到入口及出口到业务目标的链路。" },
    },
  };
  jobs.set(job.status.id, job);
  ensureSweepTimer();
  job.timer = setTimeout(() => finish(job, "error", "测速超时，请检查 Agent、链路连通性及临时端口防火墙"), 140_000); job.timer.unref?.();
  for (const hid of plan.hosts.keys()) enqueue(job, hid, "prepare");
  return job.status;
}
export function getLinkSpeedJob(id: string, user: { id: number; role: string }) {
  const j = jobs.get(id);
  if (!j || (user.role !== "admin" && j.userId !== user.id)) throw new TRPCError({ code: "NOT_FOUND", message: "测速任务不存在或无权访问" });
  return j;
}
export const latestLinkSpeedJob = (resourceType: "tunnel" | "chain", resourceId: number, userId: number) =>
  [...jobs.values()].reverse().find((j) => j.userId === userId && j.status.resourceType === resourceType && j.status.resourceId === resourceId)?.status || null;
export function cancelLinkSpeedJob(id: string, user: { id: number; role: string }) { const j = getLinkSpeedJob(id, user); finish(j, "cancelled"); return j.status; }
export function claimLinkSpeedTask(hostId: number, taskId: string, jobId: string) {
  const j = jobs.get(jobId), p = j?.pending.get(taskId);
  return !!j && p?.hostId === hostId && (p.op === "stop" || linkSpeedActive(j.status.state));
}
function measurement(v: any): LinkSpeedMeasurement | undefined {
  if (!v || !Number.isFinite(v.bytes) || v.bytes < 0 || !Number.isFinite(v.durationMs) || v.durationMs <= 0) return undefined;
  const res: LinkSpeedMeasurement = { bytes: v.bytes, durationMs: v.durationMs, mbps: (v.bytes * 8) / v.durationMs / 1000, peakMbps: Number.isFinite(v.peakMbps) ? Math.max(0, v.peakMbps) : 0 };
  for (const k of ["packets", "sentPackets", "lostPackets", "lossPercent", "jitterMs"] as const) if (Number.isFinite(v[k]) && v[k] >= 0) res[k] = v[k];
  return res;
}
export function reportLinkSpeedTask(hostId: number, report: any) {
  if (!report || typeof report.jobId !== "string" || typeof report.taskId !== "string") return false;
  const job = jobs.get(report.jobId), pending = job?.pending.get(report.taskId);
  if (!job || pending?.hostId !== hostId) return false;
  if (pending.op === "stop") {
    if (report.state === "stopped") {
      job.pending.delete(report.taskId);
      if (![...job.pending.values()].some((t) => t.op === "stop")) {
        job.cleanupUntil = 0;
        if (job.cleanupTimer) { clearTimeout(job.cleanupTimer); job.cleanupTimer = undefined; }
        releaseHostPortReservations(job.plan.reservations);
      }
    }
    return true;
  }
  if (!linkSpeedActive(job.status.state)) return false;
  if (report.state === "error") { finish(job, "error", String(report.error || "Agent 测速失败").slice(0, 1000)); return true; }
  if (pending.op === "prepare") {
    if (report.state !== "ready") return false;
    job.ready.add(hostId); job.pending.delete(report.taskId);
    if (job.ready.size === job.plan.hosts.size) { job.status.state = "upload"; enqueue(job, job.plan.sourceHostId, "run"); }
    return true;
  }
  for (const s of (Array.isArray(report.samples) ? report.samples.slice(0, 64) : report.sample ? [report.sample] : []) as LinkSpeedSample[]) {
    if (!s || (s.direction !== "upload" && s.direction !== "download")) continue;
    const last = job.status.samples.at(-1);
    if ([s.elapsedMs, s.bytes, s.mbps].every((n) => Number.isFinite(n) && n >= 0) && s.elapsedMs <= (job.status.duration + 5) * 1000 && job.status.samples.length < 800
      && !(last?.direction === "download" && s.direction === "upload") && (last?.direction !== s.direction || (s.elapsedMs > last.elapsedMs && s.bytes >= last.bytes))) {
      job.status.state = s.direction; job.status.samples.push({ direction: s.direction, elapsedMs: s.elapsedMs, bytes: s.bytes, mbps: s.mbps });
    }
  }
  if (report.upload) job.status.upload = measurement(report.upload);
  if (report.download) job.status.download = measurement(report.download);
  if (report.state === "completed") finish(job, !job.status.upload || !job.status.download ? "error" : "completed", !job.status.upload || !job.status.download ? "测速结果不完整" : undefined);
  return true;
}
