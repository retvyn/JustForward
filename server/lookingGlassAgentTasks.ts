import crypto from "crypto";

export type LookingGlassMethod = "ping" | "ping6" | "traceroute" | "traceroute6" | "mtr" | "mtr6" | "tcp";
export type LookingGlassTaskState = "queued" | "running" | "success" | "error" | "timeout";
export type LookingGlassAgentTask = { taskId: string; method: LookingGlassMethod; target: string; resolvedAddress: string; resolvedAddresses: string[]; family: number; port?: number; createdAt: string };
export type LookingGlassAgentResult = { taskId: string; method: LookingGlassMethod; target: string; port?: number; resolvedAddress: string; resolvedAddresses: string[]; output: string; exitCode: number | null; timedOut: boolean; durationMs: number; startedAt: string; finishedAt: string; error?: string };
export type LookingGlassTaskStatus = LookingGlassAgentResult & { status: LookingGlassTaskState; createdAt: string; updatedAt: string };
type TaskState = Omit<LookingGlassTaskStatus, "taskId" | "method" | "target" | "port" | "resolvedAddress" | "resolvedAddresses" | "createdAt"> & { hostId: number; task: LookingGlassAgentTask; timer: NodeJS.Timeout };

const queues = new Map<number, LookingGlassAgentTask[]>(), states = new Map<string, TaskState>();
const TERMINAL = new Set<LookingGlassTaskState>(["success", "error", "timeout"]), RETENTION_MS = 15 * 60 * 1000;
const nowIso = () => new Date().toISOString();
const toStatus = ({ task, hostId: _h, timer: _t, ...rest }: TaskState): LookingGlassTaskStatus => ({ taskId: task.taskId, method: task.method, target: task.target, port: task.port, resolvedAddress: task.resolvedAddress, resolvedAddresses: task.resolvedAddresses, createdAt: task.createdAt, ...rest });

function scheduleRemoval(taskId: string) {
  const ts = states.get(taskId)?.updatedAt;
  setTimeout(() => { const s = states.get(taskId); if (s && TERMINAL.has(s.status) && s.updatedAt === ts) states.delete(taskId); }, RETENTION_MS).unref?.();
}

export function pruneLookingGlassAgentTaskStates(now = Date.now()) {
  let deleted = 0;
  for (const [id, s] of states) {
    if (!TERMINAL.has(s.status)) continue;
    const t = new Date(s.updatedAt).getTime();
    if (Number.isFinite(t) && now - t >= RETENTION_MS) { states.delete(id); deleted += 1; }
  }
  return deleted;
}

export function enqueueLookingGlassAgentTask(hostId: number, input: Omit<LookingGlassAgentTask, "taskId" | "createdAt">, timeoutMs = 60_000) {
  if (hasActiveLookingGlassTask(hostId)) throw new Error("该测试主机已有网络测试正在执行，请等待完成后再开始新的测试");
  const task: LookingGlassAgentTask = { ...input, taskId: crypto.randomUUID(), createdAt: nowIso() };
  queues.set(hostId, [...(queues.get(hostId) || []), task].slice(-20));
  const timer = setTimeout(() => {
    const s = states.get(task.taskId);
    if (!s || TERMINAL.has(s.status)) return;
    const finishedAt = nowIso();
    Object.assign(s, { status: "timeout", timedOut: true, exitCode: 1, finishedAt, updatedAt: finishedAt, error: "Agent 执行网络测试超时，请确认目标主机在线" });
    s.output = `${s.output ? `${s.output}\n` : ""}${s.error}`;
    const rem = (queues.get(s.hostId) || []).filter((t) => t.taskId !== task.taskId);
    if (rem.length) queues.set(s.hostId, rem); else queues.delete(s.hostId);
    scheduleRemoval(task.taskId);
  }, timeoutMs);
  timer.unref?.();
  const state: TaskState = { hostId, task, status: "queued", output: "任务已创建，等待 Agent 拉取执行...", exitCode: null, timedOut: false, durationMs: 0, startedAt: task.createdAt, finishedAt: "", updatedAt: task.createdAt, timer };
  states.set(task.taskId, state);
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
  if (!s || s.hostId !== hostId) return false;
  clearTimeout(s.timer);
  const updatedAt = nowIso();
  Object.assign(s, { status: r.timedOut ? "timeout" : r.exitCode === 0 ? "success" : "error", output: String(r.output || ""), exitCode: r.exitCode === undefined ? null : r.exitCode, timedOut: !!r.timedOut, durationMs: Number(r.durationMs || 0), startedAt: String(r.startedAt || s.startedAt || updatedAt), finishedAt: String(r.finishedAt || updatedAt), updatedAt, error: r.error });
  scheduleRemoval(r.taskId);
  return true;
}

export const getLookingGlassAgentTaskStatus = (hostId: number, taskId: string) => { const s = states.get(taskId); return s && s.hostId === hostId ? toStatus(s) : null; };
export function hasActiveLookingGlassTask(hostId: number) { for (const s of states.values()) if (s.hostId === hostId && !TERMINAL.has(s.status)) return true; return false; }

setInterval(() => pruneLookingGlassAgentTaskStates(), 60_000).unref?.();
