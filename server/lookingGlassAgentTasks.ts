import crypto from "crypto";
import { setBoundedMapValue } from "./boundedCache";
import { registerDatabaseCloseHook } from "./dbRuntime";

export type LookingGlassMethod = "ping" | "ping6" | "traceroute" | "traceroute6" | "mtr" | "mtr6" | "tcp";
export type LookingGlassTaskState = "queued" | "running" | "success" | "error" | "timeout";
export type LookingGlassAgentTask = { taskId: string; method: LookingGlassMethod; target: string; resolvedAddress: string; resolvedAddresses: string[]; family: number; port?: number; createdAt: string };
export type LookingGlassAgentResult = { taskId: string; method: LookingGlassMethod; target: string; port?: number; resolvedAddress: string; resolvedAddresses: string[]; output: string; exitCode: number | null; timedOut: boolean; durationMs: number; startedAt: string; finishedAt: string; error?: string };
export type LookingGlassTaskStatus = LookingGlassAgentResult & { status: LookingGlassTaskState; createdAt: string; updatedAt: string };
type TaskState = Omit<LookingGlassTaskStatus, "taskId" | "method" | "target" | "port" | "resolvedAddress" | "resolvedAddresses" | "createdAt"> & { hostId: number; task: LookingGlassAgentTask; timer: NodeJS.Timeout };

const MAX_LG_STATES = 4096, MAX_LG_QUEUES = 4096;
const queues = new Map<number, LookingGlassAgentTask[]>(), states = new Map<string, TaskState>();
let sweepTimer: ReturnType<typeof setInterval> | null = null;
function stopSweepTimer() {
  if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; }
}
function ensureSweepTimer() {
  if (sweepTimer) return;
  sweepTimer = setInterval(() => { pruneLookingGlassAgentTaskStates(); }, 60_000);
  sweepTimer.unref?.();
}
function removeFromQueue(hostId: number, taskId: string) {
  const cur = queues.get(hostId);
  if (!cur) return;
  const rem = cur.filter((t) => t.taskId !== taskId);
  if (rem.length) queues.set(hostId, rem); else queues.delete(hostId);
}
export const getLookingGlassCacheStats = () => ({ states: states.size, queues: queues.size, sweepTimerActive: sweepTimer !== null });
registerDatabaseCloseHook(() => {
  for (const s of states.values()) clearTimeout(s.timer);
  states.clear(); queues.clear();
  stopSweepTimer();
});
const TERMINAL = new Set<LookingGlassTaskState>(["success", "error", "timeout"]), RETENTION_MS = 15 * 60 * 1000;
const nowIso = () => new Date().toISOString();
const toStatus = ({ task, hostId: _h, timer: _t, ...rest }: TaskState): LookingGlassTaskStatus => ({ taskId: task.taskId, method: task.method, target: task.target, port: task.port, resolvedAddress: task.resolvedAddress, resolvedAddresses: task.resolvedAddresses, createdAt: task.createdAt, ...rest });

function scheduleRemoval(taskId: string) {
  const state = states.get(taskId);
  if (!state) return;
  clearTimeout(state.timer);
  const ts = state.updatedAt;
  state.timer = setTimeout(() => {
    const s = states.get(taskId);
    if (s && TERMINAL.has(s.status) && s.updatedAt === ts) {
      states.delete(taskId);
      if (states.size === 0 && queues.size === 0) stopSweepTimer();
    }
  }, RETENTION_MS);
  state.timer.unref?.();
}

export function pruneLookingGlassAgentTaskStates(now = Date.now()) {
  let deleted = 0;
  for (const [id, s] of states) {
    if (!TERMINAL.has(s.status)) continue;
    const t = new Date(s.updatedAt).getTime();
    if (Number.isFinite(t) && (now - t >= RETENTION_MS || t - now > RETENTION_MS)) {
      clearTimeout(s.timer);
      states.delete(id);
      deleted += 1;
    }
  }
  for (const [hid, list] of queues) {
    const rem = list.filter((t) => { const s = states.get(t.taskId); return !!s && !TERMINAL.has(s.status); });
    if (rem.length !== list.length) {
      if (rem.length) queues.set(hid, rem); else queues.delete(hid);
    }
  }
  if (states.size === 0 && queues.size === 0) stopSweepTimer();
  return deleted;
}

export function enqueueLookingGlassAgentTask(hostId: number, input: Omit<LookingGlassAgentTask, "taskId" | "createdAt">, timeoutMs = 60_000) {
  if (hasActiveLookingGlassTask(hostId)) throw new Error("该测试主机已有网络测试正在执行，请等待完成后再开始新的测试");
  const safeTimeout = Number.isFinite(timeoutMs) ? Math.min(600_000, Math.max(50, Math.floor(timeoutMs))) : 60_000;
  const task: LookingGlassAgentTask = { ...input, taskId: crypto.randomUUID(), createdAt: nowIso() };
  setBoundedMapValue(queues, hostId, [...(queues.get(hostId) || []), task].slice(-20), MAX_LG_QUEUES);
  const timer = setTimeout(() => {
    const s = states.get(task.taskId);
    if (!s || TERMINAL.has(s.status)) return;
    const finishedAt = nowIso();
    Object.assign(s, { status: "timeout", timedOut: true, exitCode: 1, finishedAt, updatedAt: finishedAt, error: "Agent 执行网络测试超时，请确认目标主机在线" });
    s.output = `${s.output ? `${s.output}\n` : ""}${s.error}`;
    removeFromQueue(s.hostId, task.taskId);
    scheduleRemoval(task.taskId);
  }, safeTimeout);
  timer.unref?.();
  const state: TaskState = { hostId, task, status: "queued", output: "任务已创建，等待 Agent 拉取执行...", exitCode: null, timedOut: false, durationMs: 0, startedAt: task.createdAt, finishedAt: "", updatedAt: task.createdAt, timer };
  if (states.size >= MAX_LG_STATES) {
    pruneLookingGlassAgentTaskStates();
    for (const [k, s] of states) {
      if (states.size < MAX_LG_STATES) break;
      if (!TERMINAL.has(s.status)) continue;
      clearTimeout(s.timer);
      states.delete(k);
    }
    while (states.size >= MAX_LG_STATES) {
      const oldestKey = states.keys().next().value;
      if (oldestKey === undefined) break;
      const oldest = states.get(oldestKey);
      if (oldest) { clearTimeout(oldest.timer); removeFromQueue(oldest.hostId, oldestKey); }
      states.delete(oldestKey);
    }
  }
  states.set(task.taskId, state);
  ensureSweepTimer();
  return { task, status: toStatus(state) };
}

export function takeLookingGlassAgentTasks(hostId: number, limit = 1) {
  const q = queues.get(hostId) || [], tasks = q.splice(0, limit);
  if (q.length) queues.set(hostId, q); else queues.delete(hostId);
  for (const t of tasks) {
    const s = states.get(t.taskId);
    if (!s || TERMINAL.has(s.status)) continue;
    const startedAt = nowIso();
    Object.assign(s, { status: "running", startedAt, updatedAt: startedAt, output: "Agent 已拉取任务，正在启动测试命令..." });
  }
  return tasks;
}

export const hasQueuedLookingGlassAgentTasks = (hostId: number) => (queues.get(Number(hostId))?.length || 0) > 0;

export function updateLookingGlassAgentTaskProgress(hostId: number, result: Partial<LookingGlassAgentResult> & { taskId: string }) {
  const s = states.get(result.taskId);
  if (!s || s.hostId !== hostId || TERMINAL.has(s.status)) return false;
  const updatedAt = nowIso();
  Object.assign(s, { status: "running", output: String(result.output ?? s.output), durationMs: Number(result.durationMs ?? s.durationMs) || 0, startedAt: String(result.startedAt || s.startedAt || updatedAt), updatedAt });
  if (result.error) s.error = String(result.error);
  return true;
}

export function completeLookingGlassAgentTask(hostId: number, r: LookingGlassAgentResult) {
  const s = states.get(r.taskId);
  if (!s || s.hostId !== hostId || TERMINAL.has(s.status)) return false;
  clearTimeout(s.timer);
  removeFromQueue(hostId, r.taskId);
  const updatedAt = nowIso();
  Object.assign(s, { status: r.timedOut ? "timeout" : r.exitCode === 0 ? "success" : "error", output: String(r.output || ""), exitCode: r.exitCode === undefined ? null : r.exitCode, timedOut: !!r.timedOut, durationMs: Number(r.durationMs || 0), startedAt: String(r.startedAt || s.startedAt || updatedAt), finishedAt: String(r.finishedAt || updatedAt), updatedAt, error: r.error });
  scheduleRemoval(r.taskId);
  return true;
}

export const getLookingGlassAgentTaskStatus = (hostId: number, taskId: string) => { const s = states.get(taskId); return s && s.hostId === hostId ? toStatus(s) : null; };
export function hasActiveLookingGlassTask(hostId: number) { for (const s of states.values()) if (s.hostId === hostId && !TERMINAL.has(s.status)) return true; return false; }
