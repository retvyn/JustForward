import crypto from "node:crypto";
import type { Response } from "express";
import { AGENT_VERSION, isReleaseSemver } from "../shared/versions";
import { agentTokenFingerprint, encryptPayload } from "./agentCrypto";
import { invalidateAgentStableHeartbeatPlan } from "./agentHeartbeatGate";
import { createLazySweep, createLogThrottle, pruneMapEntries, setBoundedMapValue } from "./boundedCache";
import { registerDatabaseCloseHook } from "./dbRuntime";

const VERBOSE = /^(1|true|yes|on)$/i.test(String(process.env.JUSTFORWARD_VERBOSE_AGENT_EVENTS || ""));
type Client = { hostId: number; token: string; res: Response; closed: boolean; backpressured: boolean; pendingFrames: string[]; pendingBytes: number; drainTimer: ReturnType<typeof setTimeout> | null; heartbeatMs: number; lastWriteAt: number; closeListeners: Set<() => void>; onDrain: () => void; onResponseClose: () => void; onResponseError: () => void };
export type AgentEventStreamHandle = { writeEvent: (e: string, d: any) => boolean; writeComment: (c?: string) => boolean; close: () => void; onClose: (l: () => void) => () => void };
export type AgentUninstallTombstoneInfo = { hostId: number; token: string; reason: string };
export type AgentPanelUrlPushPayload = { targetPanelUrl: string; rolloutId: string; issuedAt: number };
type TombstoneRec = AgentUninstallTombstoneInfo & { tokenHashHex: string; tokenSha256: Buffer; fingerprint: string; expiresAt: number };
const clients = new Map<number, Client>(), heartbeatBuckets = new Map<number, { timer: ReturnType<typeof setInterval>; clients: Set<Client> }>();
const watchUntil = new Map<number, number>(), tcpingUntil = new Map<number, number>(), refreshAt = new Map<number, number>(), issueLogs = createLogThrottle(4096, 300_000);
const tombstones = new Map<string, TombstoneRec>(), tombstonesByFp = new Map<string, TombstoneRec>(), DEFAULT_MAX_PENDING = 32 * 1024 * 1024, DEFAULT_MAX_CLIENTS = 10_000;
let globalMaxPendingBytes = DEFAULT_MAX_PENDING, globalMaxClients = DEFAULT_MAX_CLIENTS, pendingBytes = 0;
const normToken = (v: unknown) => { const t = String(v || "").trim(); return t && t.length <= 256 ? t : ""; };
const sha256Buf = (t: string) => crypto.createHash("sha256").update(t, "utf8").digest();
const toTomb = (e: TombstoneRec): AgentUninstallTombstoneInfo => ({ hostId: e.hostId, token: e.token, reason: e.reason });
const delTomb = (hex: string, e?: TombstoneRec) => { tombstones.delete(hex); if (e && tombstonesByFp.get(e.fingerprint) === e) tombstonesByFp.delete(e.fingerprint); };
const pruneTombstones = (now = Date.now()) => { for (const [k, e] of tombstones) if (e.expiresAt <= now) delTomb(k, e); };
const maint = createLazySweep(600_000, () => !refreshAt.size && !watchUntil.size && !tcpingUntil.size && !issueLogs.size() && !tombstones.size, () => {
  const now = Date.now();
  pruneMapEntries(refreshAt, (t) => now - t >= 3_600_000 || t - now > 3_600_000);
  pruneMapEntries(watchUntil, (u) => u <= now); pruneMapEntries(tcpingUntil, (u) => u <= now); pruneTombstones(now); maint.sync();
});
export const isAgentEventMaintenanceTimerActive = () => maint.active();
export function registerAgentUninstallTombstone(hostId: number, rawToken: string, reason = "host-deleted", opts: { ttlMs?: number; now?: number } = {}) {
  const token = normToken(rawToken); if (!token) return false;
  const now = opts.now ?? Date.now(), sha = sha256Buf(token), hex = sha.toString("hex"), fp = agentTokenFingerprint(token).toLowerCase();
  pruneTombstones(now); delTomb(hex, tombstones.get(hex));
  while (tombstones.size >= 1024) { const k = tombstones.keys().next().value; if (k === undefined) break; delTomb(k, tombstones.get(k)); }
  const rec: TombstoneRec = { hostId: Math.max(0, Math.floor(Number(hostId) || 0)), token, reason: String(reason || "host-deleted"), tokenHashHex: hex, tokenSha256: sha, fingerprint: fp, expiresAt: now + Math.max(1_000, Number(opts.ttlMs ?? 900_000)) };
  tombstones.set(hex, rec); tombstonesByFp.set(fp, rec); maint.sync(); return true;
}
export function clearAgentUninstallTombstone(rawToken: string) {
  const token = normToken(rawToken), hex = token ? sha256Buf(token).toString("hex") : "", ex = hex ? tombstones.get(hex) : undefined;
  if (!ex) return false;
  delTomb(hex, ex); maint.sync(); return true;
}
export const clearAllAgentUninstallTombstones = () => { tombstones.clear(); tombstonesByFp.clear(); maint.sync(); };
export function closeAllAgentEventClients() {
  for (const c of [...clients.values()]) closeClient(c, "end");
  clients.clear(); for (const b of heartbeatBuckets.values()) clearInterval(b.timer); heartbeatBuckets.clear();
  watchUntil.clear(); tcpingUntil.clear(); refreshAt.clear(); issueLogs.clear(); pendingBytes = 0; maint.sync();
}
registerDatabaseCloseHook(() => { clearAllAgentUninstallTombstones(); closeAllAgentEventClients(); });
export const hasAgentUninstallTombstones = (now = Date.now()) => Boolean(tombstones.size && (pruneTombstones(now), tombstones.size));
export function resolveAgentUninstallTombstoneByToken(raw: unknown, now = Date.now()): AgentUninstallTombstoneInfo | null {
  const token = tombstones.size ? normToken(raw) : ""; if (!token) return null;
  pruneTombstones(now); const sha = sha256Buf(token), e = tombstones.get(sha.toString("hex"));
  return e && e.tokenSha256.length === sha.length && crypto.timingSafeEqual(e.tokenSha256, sha) ? toTomb(e) : null;
}
export function resolveAgentUninstallTombstoneByFingerprint(raw: unknown, now = Date.now()): AgentUninstallTombstoneInfo | null {
  const fp = String(raw || "").trim().toLowerCase(); if (!tombstones.size || !/^[a-f0-9]{32}$/.test(fp)) return null;
  pruneTombstones(now); const e = tombstonesByFp.get(fp); return e ? toTomb(e) : null;
}
export const getAgentUninstallTombstoneTokens = (now = Date.now()): string[] => tombstones.size ? (pruneTombstones(now), Array.from(tombstones.values(), (e) => e.token)) : [];
export const getAgentEventQueueStats = () => ({ clients: clients.size, maxClients: globalMaxClients, pendingBytes, maxPendingBytes: globalMaxPendingBytes });
export const getAgentEventHeartbeatTimerCount = () => heartbeatBuckets.size;
export function setAgentEventLimitsForTest(limits?: { maxClients?: number; maxPendingBytes?: number }) {
  globalMaxClients = limits?.maxClients && limits.maxClients > 0 ? Math.floor(limits.maxClients) : DEFAULT_MAX_CLIENTS;
  globalMaxPendingBytes = limits?.maxPendingBytes && limits.maxPendingBytes > 0 ? Math.floor(limits.maxPendingBytes) : DEFAULT_MAX_PENDING;
}
function attachHeartbeat(c: Client, hbMs: number) {
  let iv = Math.max(10, Math.round(hbMs)), bucket = heartbeatBuckets.get(iv);
  if (!bucket && heartbeatBuckets.size >= 64) {
    let bestKey = -1, bestDist = Infinity;
    for (const k of heartbeatBuckets.keys()) { const d = Math.abs(k - iv); if (d < bestDist) { bestDist = d; bestKey = k; } }
    if (bestKey > 0) { iv = bestKey; bucket = heartbeatBuckets.get(bestKey); }
  }
  c.heartbeatMs = iv;
  if (!bucket) {
    const set = new Set<Client>(), minQuiet = Math.floor(iv * 0.5);
    const timer = setInterval(() => {
      const now = Date.now();
      for (const cl of [...set]) { if (cl.closed) set.delete(cl); else if (now - cl.lastWriteAt >= minQuiet) writeFrame(cl, ": ping\n\n", false); }
      if (!set.size && heartbeatBuckets.get(iv) === bucket) { clearInterval(timer); heartbeatBuckets.delete(iv); }
    }, iv);
    timer.unref?.(); bucket = { timer, clients: set }; heartbeatBuckets.set(iv, bucket);
  }
  bucket.clients.add(c);
}
const detachHeartbeat = (c: Client) => { const iv = c.heartbeatMs, b = iv > 0 ? heartbeatBuckets.get(iv) : undefined; c.heartbeatMs = 0; if (b) { b.clients.delete(c); if (!b.clients.size) { clearInterval(b.timer); heartbeatBuckets.delete(iv); } } };
const logIssue = (hid: number, ev: string, reason: string) => { if (issueLogs.allow(`${hid}:${ev}:${reason}`)) { maint.sync(); console.warn(`[AgentEvent] host=${hid} event=${ev} delivery issue reason=${reason}`); } };
const resGone = (res: Response) => { const r = res as any; return r.destroyed === true || r.writableEnded === true || r.writableFinished === true; };
function closeClient(c: Client, term: "none" | "end" | "destroy" = "none") {
  if (c.closed) return;
  c.closed = true; c.backpressured = false; pendingBytes = Math.max(0, pendingBytes - c.pendingBytes); c.pendingFrames.length = 0; c.pendingBytes = 0;
  if (c.drainTimer) clearTimeout(c.drainTimer); c.drainTimer = null; detachHeartbeat(c);
  const t = c.res as any, off = typeof t.off === "function" ? t.off : typeof t.removeListener === "function" ? t.removeListener : null;
  if (off) for (const [ev, fn] of [["drain", c.onDrain], ["close", c.onResponseClose], ["finish", c.onResponseClose], ["error", c.onResponseError]] as const) off.call(t, ev, fn);
  if (clients.get(c.hostId) === c) clients.delete(c.hostId);
  for (const l of c.closeListeners) try { l(); } catch {}
  c.closeListeners.clear();
  if (term !== "none" && !resGone(c.res)) try { if (term === "destroy" && typeof (c.res as any).destroy === "function") (c.res as any).destroy(); else c.res.end(); } catch {}
}
function writeNow(c: Client, frame: string) {
  if (c.closed || resGone(c.res)) { closeClient(c); return false; }
  try {
    c.lastWriteAt = Date.now(); const ok = c.res.write(frame);
    if (c.closed || resGone(c.res)) { closeClient(c); return false; }
    if (ok === false) {
      c.backpressured = true; const r = c.res as any; if (typeof r.once !== "function") { closeClient(c, "destroy"); return false; }
      r.once("drain", c.onDrain);
      if (!c.drainTimer && !c.closed) { c.drainTimer = setTimeout(() => { c.drainTimer = null; if (!c.closed && c.backpressured) { logIssue(c.hostId, "stream", "drain-timeout"); closeClient(c, "destroy"); } }, 30_000); c.drainTimer.unref?.(); }
    }
    return !c.closed;
  } catch { closeClient(c, "destroy"); return false; }
}
function evictSlowest(exclude?: Client): boolean {
  let victim: Client | null = null;
  for (const o of clients.values()) if (o !== exclude && !o.closed && o.backpressured && (!victim || o.pendingBytes > victim.pendingBytes || (o.pendingBytes === victim.pendingBytes && o.lastWriteAt < victim.lastWriteAt))) victim = o;
  if (!victim) return false;
  logIssue(victim.hostId, "stream", "slow-client-evicted"); closeClient(victim, "destroy"); return true;
}
function writeFrame(c: Client, frame: string, queue = true) {
  if (c.closed || resGone(c.res)) { closeClient(c); return false; }
  if (!c.backpressured) return writeNow(c, frame);
  if (!queue) return true;
  const b = Buffer.byteLength(frame);
  if (c.pendingFrames.length >= 16 || c.pendingBytes + b > 1024 * 1024) { logIssue(c.hostId, "stream", "backlog-exceeded"); closeClient(c, "destroy"); return false; }
  while (pendingBytes + b > globalMaxPendingBytes && evictSlowest(c)) {}
  if (pendingBytes + b > globalMaxPendingBytes) { logIssue(c.hostId, "stream", "global-backlog-exceeded"); closeClient(c, "destroy"); return false; }
  c.pendingFrames.push(frame); c.pendingBytes += b; pendingBytes += b; return true;
}
const encFrame = (event: string, data: any, token: string) => `event: message\ndata: ${JSON.stringify(encryptPayload({ type: event, data }, token))}\n\n`;
const closedHandle = (): AgentEventStreamHandle => ({ writeEvent: () => false, writeComment: () => false, close: () => undefined, onClose: (l) => { l(); return () => undefined; } });
export function registerAgentEventClient(hostId: number, token: string, res: Response, opts: { heartbeatIntervalMs?: number } = {}): AgentEventStreamHandle {
  const id = Number(hostId), prev = clients.get(id); if (prev) closeClient(prev, prev.backpressured ? "destroy" : "end");
  if (resGone(res)) return closedHandle();
  while (clients.size >= globalMaxClients) { if (!evictSlowest()) { logIssue(id, "stream", "global-client-cap-exceeded"); try { if (!resGone(res)) res.end(); } catch {} return closedHandle(); } }
  let c!: Client;
  const onDrain = () => {
    if (c.closed) return; c.backpressured = false; if (c.drainTimer) clearTimeout(c.drainTimer); c.drainTimer = null;
    while (!c.closed && !c.backpressured && c.pendingFrames.length) { const f = c.pendingFrames.shift()!, b = Buffer.byteLength(f); c.pendingBytes = Math.max(0, c.pendingBytes - b); pendingBytes = Math.max(0, pendingBytes - b); if (!writeNow(c, f)) return; }
  };
  const onResponseClose = () => closeClient(c), onResponseError = () => closeClient(c, "destroy");
  c = { hostId: id, token, res, closed: false, backpressured: false, pendingFrames: [], pendingBytes: 0, drainTimer: null, heartbeatMs: 0, lastWriteAt: Date.now(), closeListeners: new Set(), onDrain, onResponseClose, onResponseError };
  clients.set(id, c); const r = res as any; r.once?.("close", onResponseClose); r.once?.("finish", onResponseClose); r.once?.("error", onResponseError);
  const hbMs = Number(opts.heartbeatIntervalMs || 0); if (Number.isFinite(hbMs) && hbMs > 0) attachHeartbeat(c, hbMs);
  return { writeEvent: (e, d) => writeFrame(c, encFrame(e, d, token)), writeComment: (cm = "ping") => writeFrame(c, `: ${String(cm).replace(/[\r\n]+/g, " ")}\n\n`, false), close: () => closeClient(c), onClose: (l) => (c.closed ? (l(), () => undefined) : (c.closeListeners.add(l), () => c.closeListeners.delete(l))) };
}
export function supersedeAgentEventClient(hostId: number) { const c = clients.get(Number(hostId)); if (c) { writeFrame(c, encFrame("agent-superseded", { preserveForwarding: true }, c.token)); closeClient(c, "end"); } }
function sendEvent(hostId: number, event: string, data: any) {
  const id = Number(hostId), c = clients.get(id);
  if (!c) { if (event === "agent-upgrade" || event === "agent-uninstall") logIssue(id, event, "no-active-stream"); else if (event !== "agent-refresh" && VERBOSE) console.info(`[AgentEvent] host=${id} event=${event} no active event stream`); return false; }
  if (!writeFrame(c, encFrame(event, data, c.token))) return false;
  if (event === "agent-upgrade" || event === "agent-uninstall" || event === "agent-panel-url") console.info(`[AgentEvent] host=${id} event=${event} pushed`);
  return true;
}
export function pushAgentRefresh(hostId: number, reason: string, opts: { urgent?: boolean } = {}) {
  const id = Number(hostId), now = Date.now(), urgent = opts.urgent === true, last = refreshAt.get(id) || 0;
  invalidateAgentStableHeartbeatPlan(id);
  if (!urgent && now >= last && now - last < 1500) return true;
  setBoundedMapValue(refreshAt, id, now, 20_000); maint.sync();
  return sendEvent(hostId, "agent-refresh", { reason, ts: Date.now(), urgent });
}
export function pushAgentUpgrade(hostId: number, targetVersion: string | null, releaseVersion?: string | null, githubAccelerator?: string | null) {
  const target = targetVersion || (isReleaseSemver(AGENT_VERSION) ? AGENT_VERSION : ""); if (!target) return false;
  invalidateAgentStableHeartbeatPlan(hostId);
  return sendEvent(hostId, "agent-upgrade", { targetVersion: target, releaseVersion: releaseVersion || null, ...(githubAccelerator ? { githubAccelerator } : {}) });
}
export const evictAgentEventClient = (hostId: number) => { const c = clients.get(Number(hostId)); return c ? (closeClient(c, c.backpressured ? "destroy" : "end"), true) : false; };
export function pushAgentUninstall(hostId: number, reason = "host-deleted") {
  invalidateAgentStableHeartbeatPlan(hostId);
  const sent = sendEvent(hostId, "agent-uninstall", { requested: true, reason }), c = clients.get(Number(hostId));
  if (c && !c.closed) { if (!resGone(c.res)) for (const f of c.pendingFrames) try { c.res.write(f); } catch { closeClient(c, "destroy"); return sent; } closeClient(c, "end"); }
  return sent;
}
const isActive = (m: Map<number, number>, id: number, now = Date.now()) => ((m.get(id) || 0) <= now ? (m.delete(id), false) : true);
export function markHostMetricsWatching(hostIds: number[], ttlMs = 15_000, now = Date.now()) {
  const newly: number[] = [];
  for (const id of hostIds) if (Number.isFinite(id) && id > 0) { if ((watchUntil.get(id) || 0) <= now) newly.push(id); setBoundedMapValue(watchUntil, id, now + ttlMs, 20_000); }
  if (watchUntil.size) maint.sync();
  return newly;
}
export const isHostMetricsWatching = (hostId: number, now = Date.now()) => isActive(watchUntil, hostId, now);
export const requestHostTcping = (hostId: number, ttlMs = 60_000) => { const id = Number(hostId); return Number.isFinite(id) && id > 0 ? (setBoundedMapValue(tcpingUntil, id, Date.now() + ttlMs, 20_000), maint.sync(), true) : false; };
export const hasHostTcpingRequest = (hostId: number) => isActive(tcpingUntil, Number(hostId));
export const clearHostTcpingRequest = (hostId: number) => { tcpingUntil.delete(Number(hostId)); maint.sync(); };
export function pushAgentPanelUrl(hostId: number, p: AgentPanelUrlPushPayload) {
  const id = Number(hostId), url = String(p?.targetPanelUrl || "").trim(), rid = String(p?.rolloutId || "").trim();
  if (!Number.isFinite(id) || id <= 0 || !url || !rid) return false;
  invalidateAgentStableHeartbeatPlan(id);
  return sendEvent(id, "agent-panel-url", { targetPanelUrl: url, rolloutId: rid, issuedAt: Number(p?.issuedAt || Date.now()) });
}
