import crypto from "node:crypto";
import { performance } from "node:perf_hooks";
import { TRPCError } from "@trpc/server";
import { NOT_ADMIN_ERR_MSG } from "../shared/const";
import { forwardGroupRouteMembers } from "../shared/forwardGroup";
import { hostTrafficExcluded } from "../shared/hostMeta";
import { linkSpeedActive, type LinkSpeedMeasurement, type LinkSpeedProtocol, type LinkSpeedSample, type LinkSpeedStatus } from "../shared/diagnostics";
import { GOST_TUNNEL_PROTOCOLS, isReverseTunnel, isTunnelRelayFailover } from "../shared/forwardTypes";
import { APP_VERSION } from "../shared/versions";
import * as db from "./db";
import { pushAgentRefresh } from "./agentEvents";
import { getHostExternallyOccupiedPorts, hasRecentAuthenticatedAgentActivity } from "./agentRuntimeState";
import { createHostTaskStore, createLazySweep, pruneMapEntries, setBoundedMapValue } from "./boundedCache";
import { registerDatabaseCloseHook } from "./dbRuntime";
import { defaultTunnelHostAddress, gostMuxKeepaliveMetadata, requireTunnelProtocolEnabled, selectTunnelDialAddress, selectTunnelHopDialAddress } from "./forwardProtocols";
import { canUseForwardRuleResource, getLinkAccessScope } from "./linkAccessView";
import { releaseHostPortReservations, reserveAvailableHostPort, type HostPortReservation } from "./portReservations";
import { requireHostAccess, requireRuleAccess } from "./routers/helpers";

const nowIso = () => new Date().toISOString(), LEASE_MS = 10_000, clampTimeout = (ms: number, fb: number) => (Number.isFinite(ms) ? Math.min(600_000, Math.max(50, Math.floor(ms))) : fb);
const armTimer = (fn: () => void, ms: number) => { const t = setTimeout(fn, ms); t.unref?.(); return t; };
const evictMap = <K, V>(m: Map<K, V>, max: number, isTerm: (v: V) => boolean, onDrop: (k: K, v: V) => void) => {
  for (const [k, v] of m) if (m.size >= max && isTerm(v)) { onDrop(k, v); m.delete(k); }
  while (m.size >= max) { const k = m.keys().next().value; if (k === undefined) break; const v = m.get(k); if (v !== undefined) onDrop(k, v); m.delete(k); }
};
export type LookingGlassMethod = "ping" | "ping6" | "traceroute" | "traceroute6" | "mtr" | "mtr6" | "tcp";
export type LookingGlassTaskState = "queued" | "running" | "success" | "error" | "timeout";
export type LookingGlassAgentTask = { taskId: string; method: LookingGlassMethod; target: string; resolvedAddress: string; resolvedAddresses: string[]; family: number; port?: number; createdAt: string };
export type LookingGlassAgentResult = { taskId: string; method: LookingGlassMethod; target: string; port?: number; resolvedAddress: string; resolvedAddresses: string[]; output: string; exitCode: number | null; timedOut: boolean; durationMs: number; startedAt: string; finishedAt: string; error?: string };
export type LookingGlassTaskStatus = LookingGlassAgentResult & { status: LookingGlassTaskState; createdAt: string; updatedAt: string };
type LgState = Omit<LookingGlassTaskStatus, "taskId" | "method" | "target" | "port" | "resolvedAddress" | "resolvedAddresses" | "createdAt"> & { hostId: number; task: LookingGlassAgentTask; timer: NodeJS.Timeout };
const LG_TERMINAL = new Set<LookingGlassTaskState>(["success", "error", "timeout"]), LG_RETENTION_MS = 15 * 60_000, lgStates = new Map<string, LgState>();
const lgQueue = createHostTaskStore<LookingGlassAgentTask>({ maxHosts: 4096, maxPerHost: 20, leaseMs: LEASE_MS, idOf: (t) => t.taskId, isLive: (t) => { const s = lgStates.get(t.taskId); return !!s && !LG_TERMINAL.has(s.status); } });
const lgSweep = createLazySweep(60_000, () => !lgStates.size && !lgQueue.size(), () => { pruneLookingGlassAgentTaskStates(); });
const toLgStatus = ({ task, hostId: _h, timer: _t, ...rest }: LgState): LookingGlassTaskStatus => ({ taskId: task.taskId, method: task.method, target: task.target, port: task.port, resolvedAddress: task.resolvedAddress, resolvedAddresses: task.resolvedAddresses, createdAt: task.createdAt, ...rest });
const scheduleLgRemoval = (taskId: string) => { const s = lgStates.get(taskId); if (!s) return; clearTimeout(s.timer); const ts = s.updatedAt; s.timer = armTimer(() => { const c = lgStates.get(taskId); if (c && LG_TERMINAL.has(c.status) && c.updatedAt === ts) { lgStates.delete(taskId); lgSweep.sync(); } }, LG_RETENTION_MS); };
export const getLookingGlassCacheStats = () => ({ states: lgStates.size, queues: lgQueue.size(), sweepTimerActive: lgSweep.active() });
export function pruneLookingGlassAgentTaskStates(now = Date.now()) {
  let deleted = 0;
  for (const [id, s] of lgStates) { const t = new Date(s.updatedAt).getTime(); if (LG_TERMINAL.has(s.status) && Number.isFinite(t) && (now - t >= LG_RETENTION_MS || t - now > LG_RETENTION_MS)) { clearTimeout(s.timer); lgStates.delete(id); deleted++; } }
  lgQueue.prune(now); lgSweep.sync(); return deleted;
}
export function enqueueLookingGlassAgentTask(hostId: number, input: Omit<LookingGlassAgentTask, "taskId" | "createdAt">, timeoutMs = 60_000) {
  if (hasActiveLookingGlassTask(hostId)) throw new Error("该测试主机已有网络测试正在执行，请等待完成后再开始新的测试");
  const task: LookingGlassAgentTask = { ...input, taskId: crypto.randomUUID(), createdAt: nowIso() };
  const timer = armTimer(() => {
    const s = lgStates.get(task.taskId); if (!s || LG_TERMINAL.has(s.status)) return;
    const finishedAt = nowIso(); Object.assign(s, { status: "timeout", timedOut: true, exitCode: 1, finishedAt, updatedAt: finishedAt, error: "Agent 执行网络测试超时，请确认目标主机在线" });
    s.output = `${s.output ? `${s.output}\n` : ""}${s.error}`; lgQueue.remove(s.hostId, task.taskId); scheduleLgRemoval(task.taskId);
  }, clampTimeout(timeoutMs, 60_000));
  const state: LgState = { hostId, task, status: "queued", output: "任务已创建，等待 Agent 拉取执行...", exitCode: null, timedOut: false, durationMs: 0, startedAt: task.createdAt, finishedAt: "", updatedAt: task.createdAt, timer };
  if (lgStates.size >= 4096) { pruneLookingGlassAgentTaskStates(); evictMap(lgStates, 4096, (s) => LG_TERMINAL.has(s.status), (k, s) => { clearTimeout(s.timer); lgQueue.remove(s.hostId, k); }); }
  lgStates.set(task.taskId, state); lgQueue.enqueue(hostId, task); lgSweep.sync();
  return { task, status: toLgStatus(state) };
}
export function takeLookingGlassAgentTasks(hostId: number, limit = 1, now = Date.now()) {
  const tasks = lgQueue.take(hostId, limit, now);
  for (const t of tasks) { const s = lgStates.get(t.taskId); if (s && !LG_TERMINAL.has(s.status)) { const startedAt = nowIso(); Object.assign(s, { status: "running", startedAt, updatedAt: startedAt, output: "Agent 已拉取任务，正在启动测试命令..." }); } }
  return tasks;
}
export const ackLookingGlassAgentTasks = (hostId: number, taskIds: Iterable<string>) => lgQueue.ack(hostId, taskIds);
export const hasQueuedLookingGlassAgentTasks = (hostId: number, now = Date.now()) => lgQueue.hasDeliverable(hostId, now);
export function updateLookingGlassAgentTaskProgress(hostId: number, r: Partial<LookingGlassAgentResult> & { taskId: string }) {
  const s = lgStates.get(r.taskId); if (!s || s.hostId !== hostId || LG_TERMINAL.has(s.status)) return false;
  lgQueue.remove(hostId, r.taskId); const updatedAt = nowIso();
  Object.assign(s, { status: "running", output: String(r.output ?? s.output), durationMs: Number(r.durationMs ?? s.durationMs) || 0, startedAt: String(r.startedAt || s.startedAt || updatedAt), updatedAt, ...(r.error ? { error: String(r.error) } : {}) });
  return true;
}
export function completeLookingGlassAgentTask(hostId: number, r: LookingGlassAgentResult) {
  const s = lgStates.get(r.taskId); if (!s || s.hostId !== hostId || LG_TERMINAL.has(s.status)) return false;
  clearTimeout(s.timer); lgQueue.remove(hostId, r.taskId); const updatedAt = nowIso();
  Object.assign(s, { status: r.timedOut ? "timeout" : r.exitCode === 0 ? "success" : "error", output: String(r.output || ""), exitCode: r.exitCode === undefined ? null : r.exitCode, timedOut: !!r.timedOut, durationMs: Number(r.durationMs || 0), startedAt: String(r.startedAt || s.startedAt || updatedAt), finishedAt: String(r.finishedAt || updatedAt), updatedAt, error: r.error });
  scheduleLgRemoval(r.taskId); return true;
}
export const getLookingGlassAgentTaskStatus = (hostId: number, taskId: string) => { const s = lgStates.get(taskId); return s && s.hostId === hostId ? toLgStatus(s) : null; };
export const hasActiveLookingGlassTask = (hostId: number) => [...lgStates.values()].some((s) => s.hostId === hostId && !LG_TERMINAL.has(s.status));
export type Iperf3TaskOp = "start" | "stop";
export type Iperf3ServerState = "idle" | "queued" | "starting" | "running" | "stopping" | "stopped" | "error";
export type Iperf3AgentTask = { taskId: string; op: Iperf3TaskOp; port: number; createdAt: string };
export type Iperf3AgentResult = { taskId: string; op: Iperf3TaskOp; port: number; status: "running" | "stopped" | "error"; output: string; pid?: number | null; startedAt?: string; updatedAt?: string; error?: string };
export type Iperf3Status = { taskId?: string; state: Iperf3ServerState; port: number; output: string; pid?: number | null; startedAt?: string; updatedAt: string; error?: string };
type Iperf3State = Iperf3Status & { hostId: number; updatedMono: number; timer?: NodeJS.Timeout };
export const AUTO_IPERF3_SERVER_PORT = 0;
const IPERF_TERMINAL = new Set<Iperf3ServerState>(["stopped", "error"]), iperfStates = new Map<number, Iperf3State>();
const iperfQueue = createHostTaskStore<Iperf3AgentTask>({ maxHosts: 4096, maxPerHost: 10, leaseMs: LEASE_MS, idOf: (t) => t.taskId, isLive: (t) => [...iperfStates.values()].some((s) => s.taskId === t.taskId && !IPERF_TERMINAL.has(s.state)) });
const iperfSweep = createLazySweep(60_000, () => !iperfStates.size && !iperfQueue.size(), () => { pruneIperf3AgentTaskStates(); });
function setBoundedIperf(hostId: number, next: Iperf3State) {
  const prev = iperfStates.get(hostId); if (prev) { if (prev.timer && prev.timer !== next.timer) clearTimeout(prev.timer); iperfStates.delete(hostId); }
  evictMap(iperfStates, 4096, (s) => IPERF_TERMINAL.has(s.state), (k, v) => { if (v.timer) clearTimeout(v.timer); if (v.taskId) iperfQueue.remove(k, v.taskId); });
  iperfStates.set(hostId, next); iperfSweep.sync();
}
export function pruneIperf3AgentTaskStates(nowMono = performance.now()) {
  let deleted = 0; for (const [hid, s] of iperfStates) if (IPERF_TERMINAL.has(s.state) && nowMono - s.updatedMono >= 30 * 60_000) { if (s.timer) clearTimeout(s.timer); iperfStates.delete(hid); deleted++; }
  iperfQueue.prune(); iperfSweep.sync(); return deleted;
}
export const getIperf3CacheStats = () => ({ states: iperfStates.size, queues: iperfQueue.size(), sweepTimerActive: iperfSweep.active() });
const toIperfStatus = (s?: Iperf3State): Iperf3Status => s ? { taskId: s.taskId, state: s.state, port: s.port, output: s.output, pid: s.pid, startedAt: s.startedAt, updatedAt: s.updatedAt, error: s.error } : { state: "idle", port: AUTO_IPERF3_SERVER_PORT, output: "iperf3 服务端未启动", updatedAt: nowIso() };
export function enqueueIperf3AgentTask(hostId: number, input: { op: Iperf3TaskOp; port?: number }, timeoutMs = 30_000) {
  const id = Number(hostId), cur = iperfStates.get(id);
  if (input.op === "start" && cur && ["queued", "starting", "running", "stopping"].includes(cur.state)) throw new Error("该测试主机已有 iperf3 服务端任务正在执行，请等待完成或停止后再重试");
  if (input.op === "stop" && cur && ["queued", "starting", "stopping"].includes(cur.state)) throw new Error("该测试主机已有 iperf3 服务端任务正在处理，请稍后再试");
  const port = input.port == null ? AUTO_IPERF3_SERVER_PORT : Number(input.port), task: Iperf3AgentTask = { taskId: crypto.randomUUID(), op: input.op, port, createdAt: nowIso() };
  const timer = armTimer(() => { const s = iperfStates.get(id); if (!s || s.taskId !== task.taskId || s.state === "running" || s.state === "stopped") return; s.timer = undefined; s.state = "error"; s.error = s.output = "Agent 未在超时时间内回报 iperf3 服务端状态"; s.updatedAt = nowIso(); s.updatedMono = performance.now(); iperfQueue.remove(id, task.taskId); }, clampTimeout(timeoutMs, 30_000));
  if (cur?.timer) clearTimeout(cur.timer);
  const state: Iperf3State = { hostId: id, taskId: task.taskId, state: input.op === "start" ? "queued" : "stopping", port, output: input.op === "start" ? "任务已创建，等待 Agent 启动 iperf3 服务端..." : "任务已创建，等待 Agent 停止 iperf3 服务端...", updatedAt: task.createdAt, updatedMono: performance.now(), timer };
  setBoundedIperf(id, state); iperfQueue.enqueue(id, task);
  return { task, status: toIperfStatus(state) };
}
export function takeIperf3AgentTasks(hostId: number, limit = 2, now = Date.now()) {
  const id = Number(hostId), tasks = iperfQueue.take(id, limit, now);
  for (const t of tasks) { const s = iperfStates.get(id); if (s && s.taskId === t.taskId && !IPERF_TERMINAL.has(s.state)) { s.state = t.op === "start" ? "starting" : "stopping"; s.output = t.op === "start" ? "Agent 已拉取任务，正在启动 iperf3 服务端..." : "Agent 已拉取任务，正在停止 iperf3 服务端..."; s.updatedAt = nowIso(); s.updatedMono = performance.now(); } }
  return tasks;
}
export const ackIperf3AgentTasks = (hostId: number, taskIds: Iterable<string>) => iperfQueue.ack(hostId, taskIds);
export const hasQueuedIperf3AgentTasks = (hostId: number, now = Date.now()) => iperfQueue.hasDeliverable(hostId, now);
export function completeIperf3AgentTask(hostId: number, r: Iperf3AgentResult) {
  const id = Number(hostId), prev = iperfStates.get(id); if (prev?.taskId && r.taskId && prev.taskId !== r.taskId) return false;
  if (prev?.timer) clearTimeout(prev.timer);
  const tid = String(r.taskId || prev?.taskId || "").slice(0, 128); if (tid) iperfQueue.remove(id, tid);
  setBoundedIperf(id, { hostId: id, taskId: tid, state: r.status, port: Number(r.port || prev?.port || AUTO_IPERF3_SERVER_PORT), output: String(r.output || "").slice(0, 262_144), pid: r.pid === undefined ? prev?.pid : r.pid, startedAt: r.startedAt || prev?.startedAt, updatedAt: String(r.updatedAt || nowIso()), updatedMono: performance.now(), error: r.error ? String(r.error).slice(0, 2048) : undefined });
  return true;
}
export const getIperf3Status = (hostId: number) => toIperfStatus(iperfStates.get(Number(hostId)));
export const hasActiveIperf3Task = (hostId: number) => { const s = iperfStates.get(Number(hostId)); return !!s && ["queued", "starting", "running", "stopping"].includes(s.state); };
export type SpeedComponent = { kind: "receiver" | "proxy" | "gost" | "fxp"; port: number; listenHost: string; target?: string; tlsClient?: boolean; serverName?: string; certPem?: string; keyPem?: string; config?: any };
export type SpeedPlan = { hosts: Map<number, SpeedComponent[]>; sourceHostId: number; target: string; route: LinkSpeedStatus["route"]; reservations: HostPortReservation[]; limitMbps: number };
export type LinkSpeedTask = { taskId: string; jobId: string; op: "prepare" | "run" | "stop"; token: string; protocol: "tcp" | "udp"; duration: number; rateMbps: number; expiresAt: number; target?: string; components?: SpeedComponent[] };
type SpeedJob = { userId: number; status: LinkSpeedStatus; plan: SpeedPlan; token: string; ready: Set<number>; pending: Map<string, { hostId: number; op: LinkSpeedTask["op"] }>; timer?: ReturnType<typeof setTimeout>; cleanupTimer?: ReturnType<typeof setTimeout>; cleanupUntil?: number };
const speedEndpoint = (host: string, port: number) => `${host.includes(":") && !host.startsWith("[") ? `[${host}]` : host}:${port}`;
const spEnabled = (v: unknown) => ![false, 0, "0", "false"].includes(v as any), GOST_TRANSPORTS = new Set<string>(GOST_TUNNEL_PROTOCOLS);
export async function buildLinkSpeedPlan(resource: any, type: "tunnel" | "chain", protocol: LinkSpeedProtocol, token: string, options: { entryHostId?: number; exitHostId?: number } = {}): Promise<SpeedPlan> {
  const plan: SpeedPlan = { hosts: new Map(), sourceHostId: 0, target: "", route: [], reservations: [], limitMbps: 0 }, hostCache = new Map<number, any>();
  const limit = (v: unknown) => { const n = Number(v); if (n > 0) plan.limitMbps = plan.limitMbps > 0 ? Math.min(plan.limitMbps, n) : n; };
  const host = async (id: number) => {
    if (!hostCache.has(id)) { const row = await db.getHostById(id); if (!row?.agentToken || !row.isOnline || hostTrafficExcluded(row)) throw new Error(`主机 ${row?.name || id} 离线、未绑定 Agent 或因月流量达限已在隧道中禁用`); hostCache.set(id, row); }
    return hostCache.get(id);
  };
  const allocate = async (id: number, tunnel?: any, lp: LinkSpeedProtocol | "both" = "both") => {
    const row = await host(id), res = await reserveAvailableHostPort({ hostId: id, protocol: lp, findPort: (r) => db.findAvailablePort(id, tunnel?.portRangeStart, tunnel?.portRangeEnd, lp, [...r, ...getHostExternallyOccupiedPorts(id, lp)]), isUsed: (p) => db.isPortUsedOnHost(id, p, undefined, lp) });
    if (!res) throw new Error(`主机 ${row.name} 没有可用的测速端口`); plan.reservations.push(res); return res.port;
  };
  const add = (id: number, c: SpeedComponent) => { plan.hosts.set(id, [...(plan.hosts.get(id) || []), c]); };
  const routeNode = async (id: number, transport: string) => { const r = await host(id); return { hostId: id, name: String(r.name || `#${id}`), transport, agentVersion: String(r.agentVersion || "").trim() || undefined, osInfo: String(r.osInfo || "").trim().slice(0, 160) || undefined }; };
  try {
    if (!spEnabled(resource.isEnabled)) throw new Error("请先启用链路");
    if (type === "tunnel" && isReverseTunnel(resource) && resource.mode === "tls") throw new Error("GOST TLS 反向隧道支持链路自测，吞吐量测速暂未适配");
    limit(resource.rateLimitMbps);
    const segments: Array<{ hostId: number; tunnel?: any; connectHost?: string }> = [], checkHost = (r: any) => !!r?.agentToken && !!r.isOnline && !hostTrafficExcluded(r);
    if (type === "tunnel") {
      const cfgEntries = await db.resolveTunnelEntryHostIds(resource), entryIds = cfgEntries.length ? cfgEntries : (Number(resource.entryHostId) > 0 ? [Number(resource.entryHostId)] : []);
      const extraExits = ((await db.getTunnelExitNodes(Number(resource.id))) as any[]).filter((n) => spEnabled(n?.isEnabled ?? true) && Number(n?.hostId || 0) > 0).sort((a, b) => Number(a?.seq || 0) - Number(b?.seq || 0));
      const exitEndpoints = Array.from(new Map([{ hostId: Number(resource.exitHostId || 0), connectHost: resource.connectHost ?? null }, ...extraExits.map((ex) => ({ hostId: Number(ex.hostId), connectHost: ex.connectHost ?? null }))].filter((e) => e.hostId > 0).map((e) => [e.hostId, e])).values());
      const candIds = Array.from(new Set([...entryIds, ...exitEndpoints.map((e) => e.hostId)])), hostRows = new Map<number, any>((candIds.length ? await db.getHostsByIds(candIds) as any[] : []).map((h) => [Number(h.id), h]));
      const ready = (hid: number) => checkHost(hostRows.get(hid)), optIn = Number(options.entryHostId || 0), optOut = Number(options.exitHostId || 0);
      if (optIn > 0 && !entryIds.includes(optIn)) throw new Error("所选入口主机不属于当前隧道");
      const selEntry = optIn > 0 ? optIn : (entryIds.find(ready) ?? entryIds[0] ?? Number(resource.entryHostId || 0));
      const selExit = (optOut > 0 ? exitEndpoints.find((e) => e.hostId === optOut) : (exitEndpoints.find((e) => ready(e.hostId)) ?? exitEndpoints[0])) ?? (optOut > 0 ? null : { hostId: Number(resource.exitHostId || 0), connectHost: resource.connectHost ?? null });
      if (!selExit) throw new Error("所选出口主机不属于当前隧道");
      if (selEntry <= 0 || selExit.hostId <= 0) throw new Error("隧道缺少有效的入口或出口主机");
      if (selEntry === selExit.hostId) throw new Error("测速入口主机和出口主机不能相同");
      segments.push({ hostId: selEntry, tunnel: { ...resource, entryHostId: selEntry, exitHostId: selExit.hostId, connectHost: selExit.connectHost } });
    } else {
      if (resource.groupMode !== "chain") throw new Error("请选择转发链进行测速");
      if (resource.protocol && resource.protocol !== "both" && resource.protocol !== protocol) throw new Error(`此转发链未启用 ${protocol.toUpperCase()}`);
      if (resource.entryGroupId) { const g = await db.getForwardGroupById(Number(resource.entryGroupId)), entry = g && spEnabled(g.isEnabled) && forwardGroupRouteMembers(g).find((m: any) => m.memberType === "host"); if (!entry) throw new Error("入口组没有可用入口"); segments.push({ hostId: Number(entry.hostId), connectHost: entry.connectHost }); }
      for (const m of forwardGroupRouteMembers(resource)) {
        if (m.memberType === "tunnel") { const t = await db.getTunnelById(Number(m.tunnelId)); if (!t) throw new Error("转发链中的隧道不存在"); segments.push({ hostId: Number(t.entryHostId), tunnel: t, connectHost: m.connectHost }); }
        else segments.push({ hostId: Number(m.hostId), connectHost: m.connectHost });
      }
    }
    if (!segments.length) throw new Error("没有可测速的节点");
    const last = segments.at(-1)!, finalHostId = Number(last.tunnel?.exitHostId || last.hostId), receiverPort = await allocate(finalHostId, undefined, protocol);
    add(finalHostId, { kind: "receiver", port: receiverPort, listenHost: last.tunnel ? "127.0.0.1" : "" });
    let next = { hostId: finalHostId, host: last.tunnel ? "127.0.0.1" : String(last.connectHost || defaultTunnelHostAddress(await host(finalHostId))), port: receiverPort }, orderedRoute: LinkSpeedStatus["route"] = last.tunnel ? [] : [await routeNode(finalHostId, "接收端")];
    for (let s = segments.length - 1; s >= 0; s--) {
      const { hostId: entryId, tunnel, connectHost } = segments[s]; if (!tunnel && s === segments.length - 1) continue;
      const entryPort = await allocate(entryId, tunnel, protocol), localOnly = s === 0, targetFor = (hid: number) => speedEndpoint(next.hostId === hid ? "127.0.0.1" : next.host, next.port);
      if (!tunnel) { add(entryId, { kind: "proxy", port: entryPort, listenHost: localOnly ? "127.0.0.1" : "", target: targetFor(entryId) }); orderedRoute.unshift(await routeNode(entryId, `直连 ${protocol.toUpperCase()}`)); }
      else {
        if (!spEnabled(tunnel.isEnabled)) throw new Error(`隧道 ${tunnel.name} 已停用`);
        await requireTunnelProtocolEnabled(tunnel); limit(tunnel.rateLimitMbps);
        const storedHops = await db.getTunnelHops(Number(tunnel.id)), hasMultiHops = storedHops.length >= 3;
        let hops: any[] = hasMultiHops ? [{ hostId: entryId }, ...storedHops.slice(1, -1), { ...storedHops.at(-1), hostId: Number(tunnel.exitHostId), connectHost: tunnel.connectHost ?? storedHops.at(-1)?.connectHost ?? null }] : [{ hostId: entryId }, { hostId: Number(tunnel.exitHostId), connectHost: tunnel.connectHost ?? null }];
        if (isTunnelRelayFailover(tunnel, hops)) hops = [hops[0], hops[1], hops.at(-1)];
        if (Number(hops[0].hostId) !== entryId || Number(hops.at(-1).hostId) !== Number(tunnel.exitHostId)) throw new Error("隧道拓扑已变化，请刷新后重试");
        if (new Set(hops.map((h) => Number(h.hostId))).size !== hops.length) throw new Error("隧道存在重复节点");
        const ports = [entryPort], addresses = ["127.0.0.1"];
        for (const h of hops.slice(1)) ports.push(await allocate(Number(h.hostId), undefined, "tcp"));
        for (let i = 1; i < hops.length; i++) { const row = await host(Number(hops[i].hostId)), addr = hasMultiHops ? selectTunnelHopDialAddress(hops[i], row, tunnel) : selectTunnelDialAddress(tunnel, row); if (!addr) throw new Error(`主机 ${row.name} 缺少链路地址`); addresses.push(addr); }
        const transport = String(tunnel.mode);
        if (transport === "justforward" || transport === "nginx_stream") throw new Error("不支持已移除的隧道模式，仅支持 GOST 隧道");
        if (!GOST_TRANSPORTS.has(transport)) throw new Error(`暂不支持 ${transport} 链路测速`);
        const auth = { username: "link-speed", password: token }, muxMeta = gostMuxKeepaliveMetadata(transport), relayMeta = { nodelay: true, ...(muxMeta || {}) };
        for (let i = 1; i < hops.length; i++) add(Number(hops[i].hostId), { kind: "gost", port: ports[i], listenHost: "", config: { services: [{ name: `speed-hop-${i}`, addr: `:${ports[i]}`, handler: { type: "relay", auth, metadata: { ...relayMeta } }, listener: { type: transport, ...(muxMeta ? { metadata: { ...muxMeta } } : {}) } }] } });
        const chain = { name: "speed-chain", hops: hops.slice(1).map((_, idx) => ({ name: `hop-${idx}`, nodes: [{ name: `node-${idx}`, addr: speedEndpoint(addresses[idx + 1], ports[idx + 1]), connector: { type: "relay", auth, metadata: { ...relayMeta } }, dialer: { type: transport, ...(muxMeta ? { metadata: { ...muxMeta } } : {}) } }] })) };
        add(entryId, { kind: "gost", port: entryPort, listenHost: localOnly ? "127.0.0.1" : "", config: { services: [{ name: "speed-entry", addr: speedEndpoint(localOnly ? "127.0.0.1" : "", entryPort), handler: { type: protocol, chain: chain.name, metadata: { "chain.strict": true } }, listener: { type: protocol, ...(protocol === "udp" ? { metadata: { keepalive: true, ttl: "90s", readBufferSize: "65535", readQueueSize: "1024" } } : {}) }, forwarder: { nodes: [{ name: "target", addr: targetFor(Number(tunnel.exitHostId)), connector: { type: protocol }, dialer: { type: protocol } }] } }], chains: [chain] } });
        orderedRoute = [...(await Promise.all(hops.map((h) => routeNode(Number(h.hostId), transport)))), ...orderedRoute];
      }
      next = { hostId: entryId, host: String(connectHost || defaultTunnelHostAddress(await host(entryId))), port: entryPort };
    }
    plan.sourceHostId = segments[0].hostId; plan.target = speedEndpoint("127.0.0.1", next.port);
    plan.route = orderedRoute.filter((n, i, all) => i === 0 || all[i - 1].hostId !== n.hostId);
    if (plan.route.length < 2) throw new Error("链路测速至少需要两台主机");
    return plan;
  } catch (error) { releaseHostPortReservations(plan.reservations); throw error; }
}
const CAPABILITY_TTL_MS = 15 * 60_000, JOB_RETENTION_MS = 3_600_000, speedJobs = new Map<string, SpeedJob>(), speedCaps = new Map<number, number>();
const speedQueue = createHostTaskStore<LinkSpeedTask>({ maxHosts: 4096, maxPerHost: 16, leaseMs: LEASE_MS, idOf: (t) => t.taskId, isLive: (t, now) => t.expiresAt > now && (t.op === "stop" || linkSpeedActive(speedJobs.get(t.jobId)?.status.state)) });
const speedSweep = createLazySweep(300_000, () => !speedJobs.size && !speedQueue.size() && !speedCaps.size, () => { pruneLinkSpeedTasks(); });
const releaseSpeedCleanup = (j: SpeedJob) => { if (j.cleanupTimer) { clearTimeout(j.cleanupTimer); j.cleanupTimer = undefined; } releaseHostPortReservations(j.plan.reservations); };
export function pruneLinkSpeedTasks(now = Date.now()) {
  for (const [id, j] of speedJobs) { const refTs = Date.parse(j.status.finishedAt || j.status.createdAt); if (!linkSpeedActive(j.status.state) && Number.isFinite(refTs) && (now - refTs > JOB_RETENTION_MS || refTs - now > JOB_RETENTION_MS)) { releaseSpeedCleanup(j); speedJobs.delete(id); } }
  pruneMapEntries(speedCaps, (at) => now - at >= CAPABILITY_TTL_MS || at - now > CAPABILITY_TTL_MS); speedQueue.prune(now); speedSweep.sync();
}
registerDatabaseCloseHook(() => {
  for (const s of lgStates.values()) clearTimeout(s.timer); lgStates.clear(); lgQueue.clear(); lgSweep.sync();
  for (const s of iperfStates.values()) if (s.timer) clearTimeout(s.timer); iperfStates.clear(); iperfQueue.clear(); iperfSweep.sync();
  for (const j of speedJobs.values()) { if (j.timer) clearTimeout(j.timer); releaseSpeedCleanup(j); }
  speedJobs.clear(); speedQueue.clear(); speedCaps.clear(); speedSweep.sync();
});
export const getLinkSpeedCacheStats = () => ({ jobs: speedJobs.size, queues: speedQueue.size(), capabilities: speedCaps.size, sweepTimerActive: speedSweep.active() });
export const recordLinkSpeedCapability = (hostId: number, supported: boolean) => { if (supported) setBoundedMapValue(speedCaps, hostId, Date.now(), 20_000); else speedCaps.delete(hostId); speedSweep.sync(); };
export const linkSpeedHostSupported = (hostId: number) => Date.now() - (speedCaps.get(hostId) || 0) < CAPABILITY_TTL_MS;
export const hasQueuedLinkSpeedTasks = (hostId: number, now = Date.now()) => speedQueue.hasDeliverable(hostId, now);
export const ackLinkSpeedTasks = (hostId: number, taskIds: Iterable<string>) => speedQueue.ack(hostId, taskIds);
export const takeLinkSpeedTasks = (hostId: number, now = Date.now()) => { const tasks = speedQueue.take(hostId, 16, now); speedSweep.sync(); return tasks; };
function enqueueSpeed(job: SpeedJob, hostId: number, op: LinkSpeedTask["op"]) {
  const s = job.status, task: LinkSpeedTask = { taskId: crypto.randomUUID(), jobId: s.id, op, token: job.token, protocol: s.protocol, duration: s.duration, rateMbps: s.rateMbps, expiresAt: Date.now() + 150_000, ...(op === "prepare" ? { components: job.plan.hosts.get(hostId) } : {}), ...(op === "run" ? { target: job.plan.target } : {}) };
  job.pending.set(task.taskId, { hostId, op }); speedQueue.enqueue(hostId, task, (ex) => ex.jobId === s.id && ex.op !== op); pushAgentRefresh(hostId, `link-speed-${op}`, { urgent: true });
}
function finishSpeed(job: SpeedJob, state: "completed" | "cancelled" | "error", error?: string) {
  if (!linkSpeedActive(job.status.state)) return;
  job.status.state = state; job.status.error = error; job.status.finishedAt = nowIso(); job.cleanupUntil = Date.now() + 155_000;
  clearTimeout(job.timer); job.timer = undefined;
  for (const [tid, p] of job.pending) if (p.op !== "stop") job.pending.delete(tid);
  for (const hid of job.plan.hosts.keys()) enqueueSpeed(job, hid, "stop");
  if (job.cleanupTimer) clearTimeout(job.cleanupTimer);
  job.cleanupTimer = armTimer(() => { job.cleanupTimer = undefined; releaseHostPortReservations(job.plan.reservations); }, 155_000);
}
export function createLinkSpeedJob(userId: number, status: Omit<LinkSpeedStatus, "id" | "state" | "route" | "samples" | "createdAt">, plan: SpeedPlan, token: string) {
  const now = Date.now(); pruneLinkSpeedTasks(now);
  if (speedJobs.size >= 1000) for (const [id, j] of speedJobs) if (speedJobs.size >= 1000 && !linkSpeedActive(j.status.state) && Number(j.cleanupUntil || 0) <= now) { releaseSpeedCleanup(j); speedJobs.delete(id); }
  if (speedJobs.size >= 1000) { releaseHostPortReservations(plan.reservations); throw new Error("测速任务过多，请稍后重试"); }
  for (const j of speedJobs.values()) if ((linkSpeedActive(j.status.state) || Number(j.cleanupUntil) > now) && [...plan.hosts.keys()].some((id) => j.plan.hosts.has(id))) { releaseHostPortReservations(plan.reservations); throw new Error("链路中有主机正在测速，请等待结束"); }
  const createdAt = nowIso(), job: SpeedJob = { userId, plan, token, ready: new Set(), pending: new Map(), status: { ...status, id: crypto.randomUUID(), state: "preparing", route: plan.route, samples: [], createdAt, benchmark: { formatVersion: 1, panelVersion: APP_VERSION, generatedAt: createdAt, durationSeconds: status.duration, offeredRateMbps: status.rateMbps, routeHostIds: plan.route.map((n) => n.hostId), agentVersions: Object.fromEntries(plan.route.map((n) => [String(n.hostId), String(n.agentVersion || "unknown")])), methodology: "按所列节点路径建立临时测速链路，分别进行上传和下载实测；不包含用户到入口及出口到业务目标的链路。" } } };
  speedJobs.set(job.status.id, job); speedSweep.sync();
  job.timer = armTimer(() => finishSpeed(job, "error", "测速超时，请检查 Agent、链路连通性及临时端口防火墙"), 140_000);
  for (const hid of plan.hosts.keys()) enqueueSpeed(job, hid, "prepare");
  return job.status;
}
export function getLinkSpeedJob(id: string, user: { id: number; role: string }) { const j = speedJobs.get(id); if (!j || (user.role !== "admin" && j.userId !== user.id)) throw new TRPCError({ code: "NOT_FOUND", message: "测速任务不存在或无权访问" }); return j; }
export const latestLinkSpeedJob = (rt: "tunnel" | "chain", rid: number, uid: number) => [...speedJobs.values()].reverse().find((j) => j.userId === uid && j.status.resourceType === rt && j.status.resourceId === rid)?.status || null;
export function cancelLinkSpeedJob(id: string, user: { id: number; role: string }) { const j = getLinkSpeedJob(id, user); finishSpeed(j, "cancelled"); return j.status; }
export function claimLinkSpeedTask(hostId: number, taskId: string, jobId: string) { const j = speedJobs.get(jobId), p = j?.pending.get(taskId), ok = !!j && p?.hostId === hostId && (p.op === "stop" || linkSpeedActive(j.status.state)); if (ok) speedQueue.remove(hostId, taskId); return ok; }
function toMeasurement(v: any): LinkSpeedMeasurement | undefined {
  if (!v || !Number.isFinite(v.bytes) || v.bytes < 0 || !Number.isFinite(v.durationMs) || v.durationMs <= 0) return undefined;
  const res: LinkSpeedMeasurement = { bytes: v.bytes, durationMs: v.durationMs, mbps: (v.bytes * 8) / v.durationMs / 1000, peakMbps: Number.isFinite(v.peakMbps) ? Math.max(0, v.peakMbps) : 0 };
  for (const k of ["packets", "sentPackets", "lostPackets", "lossPercent", "jitterMs"] as const) if (Number.isFinite(v[k]) && v[k] >= 0) res[k] = v[k];
  return res;
}
export function reportLinkSpeedTask(hostId: number, report: any) {
  if (!report || typeof report.jobId !== "string" || typeof report.taskId !== "string") return false;
  const job = speedJobs.get(report.jobId), pending = job?.pending.get(report.taskId); if (!job || pending?.hostId !== hostId) return false;
  speedQueue.remove(hostId, report.taskId);
  if (pending.op === "stop") { if (report.state === "stopped") { job.pending.delete(report.taskId); if (![...job.pending.values()].some((t) => t.op === "stop")) { job.cleanupUntil = 0; releaseSpeedCleanup(job); } } return true; }
  if (!linkSpeedActive(job.status.state)) return false;
  if (report.state === "error") { finishSpeed(job, "error", String(report.error || "Agent 测速失败").slice(0, 1000)); return true; }
  if (pending.op === "prepare") { if (report.state !== "ready") return false; job.ready.add(hostId); job.pending.delete(report.taskId); if (job.ready.size === job.plan.hosts.size) { job.status.state = "upload"; enqueueSpeed(job, job.plan.sourceHostId, "run"); } return true; }
  for (const s of (Array.isArray(report.samples) ? report.samples.slice(0, 64) : report.sample ? [report.sample] : []) as LinkSpeedSample[]) {
    if (!s || (s.direction !== "upload" && s.direction !== "download")) continue;
    const last = job.status.samples.at(-1);
    if ([s.elapsedMs, s.bytes, s.mbps].every((n) => Number.isFinite(n) && n >= 0) && s.elapsedMs <= (job.status.duration + 5) * 1000 && job.status.samples.length < 800 && !(last?.direction === "download" && s.direction === "upload") && (last?.direction !== s.direction || (s.elapsedMs > last.elapsedMs && s.bytes >= last.bytes))) { job.status.state = s.direction; job.status.samples.push({ direction: s.direction, elapsedMs: s.elapsedMs, bytes: s.bytes, mbps: s.mbps }); }
  }
  if (report.upload) job.status.upload = toMeasurement(report.upload);
  if (report.download) job.status.download = toMeasurement(report.download);
  if (report.state === "completed") finishSpeed(job, !job.status.upload || !job.status.download ? "error" : "completed", !job.status.upload || !job.status.download ? "测速结果不完整" : undefined);
  return true;
}
export type DiagnosticCheck = { name: string; status: "ok" | "warning" | "error" | "unknown"; message: string; messageTemplate?: string; messageArgs?: string[] };
export async function diagnoseNetwork(actor: { id: number; role: string }, input: { hostId?: number; ruleId?: number }) {
  if (actor.role !== "admin") throw new TRPCError({ code: "FORBIDDEN", message: NOT_ADMIN_ERR_MSG });
  const checks: DiagnosticCheck[] = [], add = (name: string, status: DiagnosticCheck["status"], message: string, messageTemplate?: string, messageArgs?: string[]) => checks.push({ name, status, message, ...(messageTemplate ? { messageTemplate, messageArgs } : {}) });
  let hostId = input.hostId, resourceName = "";
  if (input.ruleId) {
    const rule: any = await requireRuleAccess({ user: actor }, input.ruleId), allowed = actor.role === "admin" || canUseForwardRuleResource(rule, await getLinkAccessScope(actor)), expired = rule.expiresAt && new Date(rule.expiresAt).getTime() <= Date.now();
    const owner: any = await db.getUserById(rule.userId), ownerExp = owner?.expiresAt && new Date(owner.expiresAt).getTime() <= Date.now();
    resourceName = rule.name || `#${rule.id}`; hostId = rule.hostId;
    add("资源授权", allowed ? "ok" : "error", allowed ? "当前账户可使用该规则资源" : "资源权限已撤销，可编辑规则改用有权限的资源");
    add("规则开关", rule.isEnabled ? "ok" : "warning", rule.isEnabled ? "规则已启用" : "规则已停用");
    add("运行状态", rule.isRunning ? "ok" : "warning", rule.isRunning ? "Agent 已上报运行；不代表目标业务一定可用" : "尚未确认运行，请检查同步和 Agent 状态");
    add("规则有效期", expired ? "error" : "ok", expired ? "规则已到期" : "未发现规则自身到期");
    add("账户状态", !owner || owner.accountEnabled === false || ownerExp ? "error" : "ok", !owner || owner.accountEnabled === false ? "所属账户不可用" : ownerExp ? "所属账户已到期" : "所属账户启用且未到期");
    add("目标配置", rule.targetIp && Number(rule.targetPort) > 0 ? "ok" : "error", rule.targetIp && Number(rule.targetPort) > 0 ? "目标地址与端口已填写；未执行目标连通性探测" : "缺少目标地址或端口");
  }
  if (hostId) {
    const host: any = await requireHostAccess({ user: actor }, hostId), seen = host.lastHeartbeat ? new Date(host.lastHeartbeat).getTime() : 0, online = hasRecentAuthenticatedAgentActivity(host.id) || (host.isOnline && seen > Date.now() - 120_000);
    if (!resourceName) resourceName = host.name || `#${host.id}`;
    add("Agent 通讯", online ? "ok" : "warning", online ? "近期收到 Agent 通讯" : "近期未确认通讯，请核对 Agent 状态，不据此推断业务链路必然断开");
    add("Agent 安装", host.agentToken ? "ok" : "error", host.agentToken ? `已绑定 Agent，版本 ${host.agentVersion || "未上报"}` : "主机尚未绑定 Agent", host.agentToken ? "已绑定 Agent，版本 {0}" : undefined, host.agentToken ? [host.agentVersion || "—"] : undefined);
    const [metric] = await db.getLatestHostMetrics(host.id, 1);
    if (!metric || Date.now() - new Date(metric.recordedAt).getTime() > 120_000) add("资源采样", "unknown", "缺少近期指标，不能据旧数据判断当前资源状态");
    else for (const [k, name] of [["cpuUsage", "CPU"], ["memoryUsage", "内存"], ["diskUsage", "磁盘"]]) { const v = (metric as any)[k]; add(name, v == null ? "unknown" : Number(v) >= 90 ? "warning" : "ok", v == null ? "未上报" : `最近使用率 ${Number(v).toFixed(1)}%`, v == null ? undefined : "最近使用率 {0}%", v == null ? undefined : [Number(v).toFixed(1)]); }
  }
  add("诊断边界", "unknown", "配置体检不发送探测、不验证目标业务成功；请结合 Ping、TCP、MTR 和真实业务测试。报告不含密码或密钥，资源名称仍可能包含个人信息。");
  return { resourceName, sampledAt: nowIso(), checks };
}
