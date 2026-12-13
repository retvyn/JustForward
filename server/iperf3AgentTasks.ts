import crypto from "crypto";
import { setBoundedMapValue } from "./boundedCache";

export type Iperf3TaskOp = "start" | "stop";
export type Iperf3ServerState = "idle" | "queued" | "starting" | "running" | "stopping" | "stopped" | "error";
export type Iperf3AgentTask = { taskId: string; op: Iperf3TaskOp; port: number; createdAt: string };
export type Iperf3AgentResult = { taskId: string; op: Iperf3TaskOp; port: number; status: "running" | "stopped" | "error"; output: string; pid?: number | null; startedAt?: string; updatedAt?: string; error?: string };
export type Iperf3Status = { taskId?: string; state: Iperf3ServerState; port: number; output: string; pid?: number | null; startedAt?: string; updatedAt: string; error?: string };
type Iperf3State = Iperf3Status & { hostId: number; timer?: NodeJS.Timeout };

export const AUTO_IPERF3_SERVER_PORT = 0;
const MAX_IPERF3_STATES = 4096, queues = new Map<number, Iperf3AgentTask[]>(), states = new Map<number, Iperf3State>();
const nowIso = () => new Date().toISOString();

function toStatus(s?: Iperf3State): Iperf3Status {
  if (!s) return { state: "idle", port: AUTO_IPERF3_SERVER_PORT, output: "iperf3 服务端未启动", updatedAt: nowIso() };
  return { taskId: s.taskId, state: s.state, port: s.port, output: s.output, pid: s.pid, startedAt: s.startedAt, updatedAt: s.updatedAt, error: s.error };
}

export function enqueueIperf3AgentTask(hostId: number, input: { op: Iperf3TaskOp; port?: number }, timeoutMs = 30_000) {
  const cur = states.get(hostId);
  if (input.op === "start" && cur && ["queued", "starting", "running", "stopping"].includes(cur.state)) throw new Error("该测试主机已有 iperf3 服务端任务正在执行，请等待完成或停止后再重试");
  if (input.op === "stop" && cur && ["queued", "starting", "stopping"].includes(cur.state)) throw new Error("该测试主机已有 iperf3 服务端任务正在处理，请稍后再试");
  const port = input.port === undefined || input.port === null ? AUTO_IPERF3_SERVER_PORT : Number(input.port);
  const task: Iperf3AgentTask = { taskId: crypto.randomUUID(), op: input.op, port, createdAt: nowIso() };
  queues.set(hostId, [...(queues.get(hostId) || []), task].slice(-10));
  const timer = setTimeout(() => {
    const s = states.get(hostId);
    if (!s || s.taskId !== task.taskId || s.state === "running" || s.state === "stopped") return;
    s.state = "error"; s.error = "Agent 未在超时时间内回报 iperf3 服务端状态"; s.output = s.error; s.updatedAt = nowIso();
  }, timeoutMs);
  timer.unref?.();
  if (cur?.timer) clearTimeout(cur.timer);
  const state: Iperf3State = {
    hostId, taskId: task.taskId, state: input.op === "start" ? "queued" : "stopping", port,
    output: input.op === "start" ? "任务已创建，等待 Agent 启动 iperf3 服务端..." : "任务已创建，等待 Agent 停止 iperf3 服务端...",
    updatedAt: task.createdAt, timer,
  };
  setBoundedMapValue(states, hostId, state, MAX_IPERF3_STATES);
  return { task, status: toStatus(state) };
}

export function takeIperf3AgentTasks(hostId: number, limit = 2) {
  const q = queues.get(hostId) || [], tasks = q.splice(0, limit);
  if (q.length > 0) queues.set(hostId, q); else queues.delete(hostId);
  for (const t of tasks) {
    const s = states.get(hostId);
    if (!s || s.taskId !== t.taskId) continue;
    s.state = t.op === "start" ? "starting" : "stopping";
    s.output = t.op === "start" ? "Agent 已拉取任务，正在启动 iperf3 服务端..." : "Agent 已拉取任务，正在停止 iperf3 服务端...";
    s.updatedAt = nowIso();
  }
  return tasks;
}

export const hasQueuedIperf3AgentTasks = (hostId: number) => (queues.get(Number(hostId))?.length || 0) > 0;

export function completeIperf3AgentTask(hostId: number, result: Iperf3AgentResult) {
  const prev = states.get(hostId);
  if (prev?.taskId && result.taskId && prev.taskId !== result.taskId) return false;
  if (prev?.timer) clearTimeout(prev.timer);
  setBoundedMapValue(states, hostId, {
    hostId, taskId: String(result.taskId || prev?.taskId || ""), state: result.status,
    port: Number(result.port || prev?.port || AUTO_IPERF3_SERVER_PORT), output: String(result.output || ""),
    pid: result.pid === undefined ? prev?.pid : result.pid, startedAt: result.startedAt || prev?.startedAt,
    updatedAt: String(result.updatedAt || nowIso()), error: result.error ? String(result.error) : undefined,
  }, MAX_IPERF3_STATES);
  return true;
}

export const getIperf3Status = (hostId: number) => toStatus(states.get(hostId));
export const hasActiveIperf3Task = (hostId: number) => { const s = states.get(hostId); return !!s && ["queued", "starting", "running", "stopping"].includes(s.state); };
