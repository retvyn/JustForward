import crypto from "crypto";
import { performance } from "node:perf_hooks";
import { setBoundedMapValue } from "./boundedCache";
import { registerDatabaseCloseHook } from "./dbRuntime";

export type Iperf3TaskOp = "start" | "stop";
export type Iperf3ServerState = "idle" | "queued" | "starting" | "running" | "stopping" | "stopped" | "error";
export type Iperf3AgentTask = { taskId: string; op: Iperf3TaskOp; port: number; createdAt: string };
export type Iperf3AgentResult = { taskId: string; op: Iperf3TaskOp; port: number; status: "running" | "stopped" | "error"; output: string; pid?: number | null; startedAt?: string; updatedAt?: string; error?: string };
export type Iperf3Status = { taskId?: string; state: Iperf3ServerState; port: number; output: string; pid?: number | null; startedAt?: string; updatedAt: string; error?: string };
type Iperf3State = Iperf3Status & { hostId: number; updatedMono: number; timer?: NodeJS.Timeout };

export const AUTO_IPERF3_SERVER_PORT = 0;
const MAX_IPERF3_STATES = 4096, TERMINAL_RETENTION_MS = 30 * 60_000, MAX_OUTPUT_CHARS = 256 * 1024, MAX_ERROR_CHARS = 2048;
const TERMINAL_STATES = new Set<Iperf3ServerState>(["stopped", "error"]);
const queues = new Map<number, Iperf3AgentTask[]>(), states = new Map<number, Iperf3State>();
let sweepTimer: ReturnType<typeof setInterval> | null = null;

function stopSweepTimer() {
  if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; }
}
function ensureSweepTimer() {
  if (sweepTimer) return;
  sweepTimer = setInterval(() => pruneIperf3AgentTaskStates(), 60_000);
  sweepTimer.unref?.();
}
function removeFromQueue(hostId: number, taskId: string) {
  const cur = queues.get(hostId);
  if (!cur) return;
  const rem = cur.filter((t) => t.taskId !== taskId);
  if (rem.length > 0) queues.set(hostId, rem); else queues.delete(hostId);
}
function setBoundedState(hostId: number, next: Iperf3State) {
  if (states.has(hostId)) {
    const prev = states.get(hostId);
    if (prev?.timer && prev.timer !== next.timer) clearTimeout(prev.timer);
    states.delete(hostId);
  }
  while (states.size >= MAX_IPERF3_STATES) {
    let victimKey: number | undefined;
    for (const [k, s] of states) if (TERMINAL_STATES.has(s.state)) { victimKey = k; break; }
    if (victimKey === undefined) victimKey = states.keys().next().value;
    if (victimKey === undefined) break;
    const victim = states.get(victimKey);
    if (victim?.timer) clearTimeout(victim.timer);
    if (victim?.taskId) removeFromQueue(victimKey, victim.taskId);
    states.delete(victimKey);
  }
  states.set(hostId, next);
  ensureSweepTimer();
}
export function pruneIperf3AgentTaskStates(nowMono = performance.now()) {
  let deleted = 0;
  for (const [hid, s] of states) {
    if (!TERMINAL_STATES.has(s.state)) continue;
    if (nowMono - s.updatedMono >= TERMINAL_RETENTION_MS) {
      if (s.timer) clearTimeout(s.timer);
      states.delete(hid);
      deleted += 1;
    }
  }
  for (const [hid, list] of queues) {
    const cur = states.get(hid);
    const rem = list.filter((t) => !!cur && cur.taskId === t.taskId && !TERMINAL_STATES.has(cur.state));
    if (rem.length !== list.length) {
      if (rem.length > 0) queues.set(hid, rem); else queues.delete(hid);
    }
  }
  if (states.size === 0 && queues.size === 0) stopSweepTimer();
  return deleted;
}
export const getIperf3CacheStats = () => ({ states: states.size, queues: queues.size, sweepTimerActive: sweepTimer !== null });
registerDatabaseCloseHook(() => {
  for (const s of states.values()) if (s.timer) clearTimeout(s.timer);
  states.clear(); queues.clear();
  stopSweepTimer();
});
const nowIso = () => new Date().toISOString();

function toStatus(s?: Iperf3State): Iperf3Status {
  if (!s) return { state: "idle", port: AUTO_IPERF3_SERVER_PORT, output: "iperf3 服务端未启动", updatedAt: nowIso() };
  return { taskId: s.taskId, state: s.state, port: s.port, output: s.output, pid: s.pid, startedAt: s.startedAt, updatedAt: s.updatedAt, error: s.error };
}

export function enqueueIperf3AgentTask(hostId: number, input: { op: Iperf3TaskOp; port?: number }, timeoutMs = 30_000) {
  const id = Number(hostId);
  const cur = states.get(id);
  if (input.op === "start" && cur && ["queued", "starting", "running", "stopping"].includes(cur.state)) throw new Error("该测试主机已有 iperf3 服务端任务正在执行，请等待完成或停止后再重试");
  if (input.op === "stop" && cur && ["queued", "starting", "stopping"].includes(cur.state)) throw new Error("该测试主机已有 iperf3 服务端任务正在处理，请稍后再试");
  const port = input.port === undefined || input.port === null ? AUTO_IPERF3_SERVER_PORT : Number(input.port);
  const safeTimeout = Number.isFinite(timeoutMs) ? Math.min(600_000, Math.max(50, Math.floor(timeoutMs))) : 30_000;
  const task: Iperf3AgentTask = { taskId: crypto.randomUUID(), op: input.op, port, createdAt: nowIso() };
  setBoundedMapValue(queues, id, [...(queues.get(id) || []), task].slice(-10), MAX_IPERF3_STATES);
  const timer = setTimeout(() => {
    const s = states.get(id);
    if (!s || s.taskId !== task.taskId || s.state === "running" || s.state === "stopped") return;
    s.timer = undefined;
    s.state = "error"; s.error = "Agent 未在超时时间内回报 iperf3 服务端状态"; s.output = s.error; s.updatedAt = nowIso(); s.updatedMono = performance.now();
    removeFromQueue(id, task.taskId);
  }, safeTimeout);
  timer.unref?.();
  if (cur?.timer) clearTimeout(cur.timer);
  const state: Iperf3State = {
    hostId: id, taskId: task.taskId, state: input.op === "start" ? "queued" : "stopping", port,
    output: input.op === "start" ? "任务已创建，等待 Agent 启动 iperf3 服务端..." : "任务已创建，等待 Agent 停止 iperf3 服务端...",
    updatedAt: task.createdAt, updatedMono: performance.now(), timer,
  };
  setBoundedState(id, state);
  return { task, status: toStatus(state) };
}

export function takeIperf3AgentTasks(hostId: number, limit = 2) {
  const id = Number(hostId), q = queues.get(id) || [], tasks = q.splice(0, limit);
  if (q.length > 0) queues.set(id, q); else queues.delete(id);
  for (const t of tasks) {
    const s = states.get(id);
    if (!s || s.taskId !== t.taskId || TERMINAL_STATES.has(s.state)) continue;
    s.state = t.op === "start" ? "starting" : "stopping";
    s.output = t.op === "start" ? "Agent 已拉取任务，正在启动 iperf3 服务端..." : "Agent 已拉取任务，正在停止 iperf3 服务端...";
    s.updatedAt = nowIso(); s.updatedMono = performance.now();
  }
  return tasks;
}

export const hasQueuedIperf3AgentTasks = (hostId: number) => (queues.get(Number(hostId))?.length || 0) > 0;

export function completeIperf3AgentTask(hostId: number, result: Iperf3AgentResult) {
  const id = Number(hostId), prev = states.get(id);
  if (prev?.taskId && result.taskId && prev.taskId !== result.taskId) return false;
  if (prev?.timer) clearTimeout(prev.timer);
  const resolvedTaskId = String(result.taskId || prev?.taskId || "").slice(0, 128);
  if (resolvedTaskId) removeFromQueue(id, resolvedTaskId);
  setBoundedState(id, {
    hostId: id, taskId: resolvedTaskId, state: result.status,
    port: Number(result.port || prev?.port || AUTO_IPERF3_SERVER_PORT), output: String(result.output || "").slice(0, MAX_OUTPUT_CHARS),
    pid: result.pid === undefined ? prev?.pid : result.pid, startedAt: result.startedAt || prev?.startedAt,
    updatedAt: String(result.updatedAt || nowIso()), updatedMono: performance.now(), error: result.error ? String(result.error).slice(0, MAX_ERROR_CHARS) : undefined,
  });
  return true;
}

export const getIperf3Status = (hostId: number) => toStatus(states.get(Number(hostId)));
export const hasActiveIperf3Task = (hostId: number) => { const s = states.get(Number(hostId)); return !!s && ["queued", "starting", "running", "stopping"].includes(s.state); };
