import crypto from "crypto";
import type { Response } from "express";
import { AGENT_VERSION } from "./_core/systemRouter";
import { isReleaseSemver } from "../shared/versions";
import { agentTokenFingerprint, encryptPayload } from "./agentCrypto";
import { invalidateAgentStableHeartbeatPlan } from "./agentHeartbeatGate";
import { pruneMapEntries, setBoundedMapValue } from "./boundedCache";
import { registerDatabaseCloseHook } from "./dbRuntime";

const VERBOSE = /^(1|true|yes|on)$/i.test(String(process.env.JUSTFORWARD_VERBOSE_AGENT_EVENTS || ""));

type Client = {
  hostId: number; token: string; res: Response; closed: boolean; backpressured: boolean; pendingFrames: string[]; pendingBytes: number;
  drainTimer: ReturnType<typeof setTimeout> | null; heartbeatMs: number; lastWriteAt: number; closeListeners: Set<() => void>;
  onDrain: () => void; onResponseClose: () => void; onResponseError: () => void;
};
export type AgentEventStreamHandle = { writeEvent: (e: string, d: any) => boolean; writeComment: (c?: string) => boolean; close: () => void; onClose: (l: () => void) => () => void };
export type AgentUninstallTombstoneInfo = { hostId: number; token: string; reason: string };
export type AgentPanelUrlPushPayload = { targetPanelUrl: string; rolloutId: string; issuedAt: number };
type TombstoneRec = AgentUninstallTombstoneInfo & { tokenHashHex: string; tokenSha256: Buffer; fingerprint: string; expiresAt: number };

const clients = new Map<number, Client>();
const heartbeatBuckets = new Map<number, { timer: ReturnType<typeof setInterval>; clients: Set<Client> }>();
const watchUntil = new Map<number, number>(), tcpingUntil = new Map<number, number>(), refreshAt = new Map<number, number>(), logAt = new Map<string, number>();
const tombstones = new Map<string, TombstoneRec>(), tombstonesByFp = new Map<string, TombstoneRec>();
const DEFAULT_GLOBAL_MAX_PENDING = 32 * 1024 * 1024;
const DEFAULT_MAX_SSE_CLIENTS = 10_000;
const MAX_HEARTBEAT_BUCKETS = 64;
let globalMaxPendingBytes = DEFAULT_GLOBAL_MAX_PENDING;
let globalMaxClients = DEFAULT_MAX_SSE_CLIENTS;
let pendingBytes = 0;

const sha256Buf = (t: string) => crypto.createHash("sha256").update(t, "utf8").digest();
const toTomb = (e: TombstoneRec): AgentUninstallTombstoneInfo => ({ hostId: e.hostId, token: e.token, reason: e.reason });
const delTomb = (hex: string, e: TombstoneRec | undefined) => { tombstones.delete(hex); if (e && tombstonesByFp.get(e.fingerprint) === e) tombstonesByFp.delete(e.fingerprint); };

export function pruneAgentUninstallTombstones(now = Date.now()) { for (const [k, e] of tombstones) if (e.expiresAt <= now) delTomb(k, e); }
export function registerAgentUninstallTombstone(hostId: number, rawToken: string, reason = "host-deleted", opts: { ttlMs?: number; now?: number } = {}) {
  const token = String(rawToken || "").trim(); if (!token || token.length > 256) return false;
  const now = opts.now ?? Date.now(), ttl = Math.max(1_000, Number(opts.ttlMs ?? 900_000));
  pruneAgentUninstallTombstones(now);
  const sha = sha256Buf(token), hex = sha.toString("hex"), fp = agentTokenFingerprint(token).toLowerCase();
  delTomb(hex, tombstones.get(hex));
  while (tombstones.size >= 1024) { const k = tombstones.keys().next().value; if (k === undefined) break; delTomb(k, tombstones.get(k)); }
  const rec: TombstoneRec = { hostId: Math.max(0, Math.floor(Number(hostId) || 0)), token, reason: String(reason || "host-deleted"), tokenHashHex: hex, tokenSha256: sha, fingerprint: fp, expiresAt: now + ttl };
  tombstones.set(hex, rec); tombstonesByFp.set(fp, rec); ensureMaintenanceTimer(); return true;
}
export function clearAgentUninstallTombstone(rawToken: string) {
  const token = String(rawToken || "").trim(); if (!token || token.length > 256) return false;
  const hex = sha256Buf(token).toString("hex"), ex = tombstones.get(hex); if (!ex) return false;
  delTomb(hex, ex); maybeStopMaintenanceTimer(); return true;
}
export function clearAllAgentUninstallTombstones() { tombstones.clear(); tombstonesByFp.clear(); maybeStopMaintenanceTimer(); }
export function closeAllAgentEventClients() {
  for (const c of Array.from(clients.values())) closeClient(c, "end");
  clients.clear();
  for (const b of heartbeatBuckets.values()) clearInterval(b.timer);
  heartbeatBuckets.clear();
  watchUntil.clear(); tcpingUntil.clear(); refreshAt.clear(); logAt.clear();
  pendingBytes = 0;
  maybeStopMaintenanceTimer();
}
registerDatabaseCloseHook(() => {
  clearAllAgentUninstallTombstones();
  closeAllAgentEventClients();
});
export function hasAgentUninstallTombstones(now = Date.now()) { if (!tombstones.size) return false; pruneAgentUninstallTombstones(now); return tombstones.size > 0; }
export function resolveAgentUninstallTombstoneByToken(raw: unknown, now = Date.now()): AgentUninstallTombstoneInfo | null {
  const token = String(raw || "").trim(); if (!tombstones.size || !token || token.length > 256) return null;
  pruneAgentUninstallTombstones(now);
  const sha = sha256Buf(token), e = tombstones.get(sha.toString("hex"));
  return e && e.tokenSha256.length === sha.length && crypto.timingSafeEqual(e.tokenSha256, sha) ? toTomb(e) : null;
}
export function resolveAgentUninstallTombstoneByFingerprint(raw: unknown, now = Date.now()): AgentUninstallTombstoneInfo | null {
  const fp = String(raw || "").trim().toLowerCase(); if (!tombstones.size || !/^[a-f0-9]{32}$/.test(fp)) return null;
  pruneAgentUninstallTombstones(now); const e = tombstonesByFp.get(fp); return e ? toTomb(e) : null;
}
export function getAgentUninstallTombstoneTokens(now = Date.now()): string[] { if (!tombstones.size) return []; pruneAgentUninstallTombstones(now); return Array.from(tombstones.values(), (e) => e.token); }
export const getAgentEventQueueStats = () => ({ clients: clients.size, maxClients: globalMaxClients, pendingBytes, maxPendingBytes: globalMaxPendingBytes });
export const getAgentEventHeartbeatTimerCount = () => heartbeatBuckets.size;
export function setAgentEventLimitsForTest(limits?: { maxClients?: number; maxPendingBytes?: number }) {
  globalMaxClients = limits?.maxClients && limits.maxClients > 0 ? Math.floor(limits.maxClients) : DEFAULT_MAX_SSE_CLIENTS;
  globalMaxPendingBytes = limits?.maxPendingBytes && limits.maxPendingBytes > 0 ? Math.floor(limits.maxPendingBytes) : DEFAULT_GLOBAL_MAX_PENDING;
}

function attachHeartbeatClient(c: Client, hbMs: number) {
  let intervalMs = Math.max(10, Math.round(hbMs));
  let bucket = heartbeatBuckets.get(intervalMs);
  if (!bucket && heartbeatBuckets.size >= MAX_HEARTBEAT_BUCKETS) {
    let bestKey = -1, bestDist = Infinity;
    for (const k of heartbeatBuckets.keys()) {
      const dist = Math.abs(k - intervalMs);
      if (dist < bestDist) { bestDist = dist; bestKey = k; }
    }
    if (bestKey > 0) { intervalMs = bestKey; bucket = heartbeatBuckets.get(bestKey); }
  }
  c.heartbeatMs = intervalMs;
  if (!bucket) {
    const bucketClients = new Set<Client>();
    const minQuietMs = Math.floor(intervalMs * 0.5);
    const timer = setInterval(() => {
      const now = Date.now();
      for (const client of Array.from(bucketClients)) {
        if (client.closed) { bucketClients.delete(client); continue; }
        if (now - client.lastWriteAt >= minQuietMs) writeFrame(client, ": ping\n\n", false);
      }
      if (bucketClients.size === 0 && heartbeatBuckets.get(intervalMs) === bucket) {
        clearInterval(timer);
        heartbeatBuckets.delete(intervalMs);
      }
    }, intervalMs);
    timer.unref?.();
    bucket = { timer, clients: bucketClients };
    heartbeatBuckets.set(intervalMs, bucket);
  }
  bucket.clients.add(c);
}

function detachHeartbeatClient(c: Client) {
  if (c.heartbeatMs <= 0) return;
  const intervalMs = c.heartbeatMs;
  c.heartbeatMs = 0;
  const bucket = heartbeatBuckets.get(intervalMs);
  if (!bucket) return;
  bucket.clients.delete(c);
  if (bucket.clients.size === 0) {
    clearInterval(bucket.timer);
    heartbeatBuckets.delete(intervalMs);
  }
}

let maintenanceTimer: ReturnType<typeof setInterval> | null = null;
const hasMaintenanceEntries = () => refreshAt.size > 0 || watchUntil.size > 0 || tcpingUntil.size > 0 || logAt.size > 0 || tombstones.size > 0;
const maybeStopMaintenanceTimer = () => {
  if (maintenanceTimer && !hasMaintenanceEntries()) { clearInterval(maintenanceTimer); maintenanceTimer = null; }
};
const ensureMaintenanceTimer = () => {
  if (maintenanceTimer) return;
  maintenanceTimer = setInterval(() => {
    const now = Date.now();
    pruneMapEntries(refreshAt, (t) => now - t >= 3_600_000 || t - now > 3_600_000);
    pruneMapEntries(watchUntil, (u) => u <= now);
    pruneMapEntries(tcpingUntil, (u) => u <= now);
    pruneMapEntries(logAt, (t) => now - t >= 3_600_000 || t - now > 3_600_000);
    pruneAgentUninstallTombstones(now);
    maybeStopMaintenanceTimer();
  }, 600_000);
  maintenanceTimer.unref?.();
};
export const isAgentEventMaintenanceTimerActive = () => maintenanceTimer !== null;

function logIssue(hid: number, ev: string, reason: string) {
  const k = `${hid}:${ev}:${reason}`, now = Date.now(), prev = logAt.get(k) || 0;
  if (now >= prev && now - prev < 300_000) return;
  setBoundedMapValue(logAt, k, now, 4096);
  ensureMaintenanceTimer();
  console.warn(`[AgentEvent] host=${hid} event=${ev} delivery issue reason=${reason}`);
}

const resGone = (res: Response) => { const r = res as any; return r.destroyed === true || r.writableEnded === true || r.writableFinished === true; };

function closeClient(c: Client, term: "none" | "end" | "destroy" = "none") {
  if (c.closed) return;
  c.closed = true; c.backpressured = false; pendingBytes = Math.max(0, pendingBytes - c.pendingBytes); c.pendingFrames.length = 0; c.pendingBytes = 0;
  if (c.drainTimer) clearTimeout(c.drainTimer);
  c.drainTimer = null; detachHeartbeatClient(c);
  const t = c.res as any, off = typeof t.off === "function" ? t.off : typeof t.removeListener === "function" ? t.removeListener : null;
  if (off) { off.call(t, "drain", c.onDrain); off.call(t, "close", c.onResponseClose); off.call(t, "finish", c.onResponseClose); off.call(t, "error", c.onResponseError); }
  if (clients.get(c.hostId) === c) clients.delete(c.hostId);
  for (const l of c.closeListeners) try { l(); } catch {}
  c.closeListeners.clear();
  if (term === "none" || resGone(c.res)) return;
  try { if (term === "destroy" && typeof (c.res as any).destroy === "function") (c.res as any).destroy(); else c.res.end(); } catch {}
}

function writeNow(c: Client, frame: string) {
  if (c.closed || resGone(c.res)) { closeClient(c); return false; }
  try {
    c.lastWriteAt = Date.now();
    const ok = c.res.write(frame);
    if (c.closed || resGone(c.res)) { closeClient(c); return false; }
    if (ok === false) {
      c.backpressured = true;
      const r = c.res as any; if (typeof r.once !== "function") { closeClient(c, "destroy"); return false; }
      r.once("drain", c.onDrain);
      if (!c.drainTimer && !c.closed) {
        c.drainTimer = setTimeout(() => { c.drainTimer = null; if (!c.closed && c.backpressured) { logIssue(c.hostId, "stream", "drain-timeout"); closeClient(c, "destroy"); } }, 30_000);
        c.drainTimer.unref?.();
      }
    }
    return !c.closed;
  } catch { closeClient(c, "destroy"); return false; }
}

function evictSlowestBackpressuredClient(exclude?: Client): boolean {
  let victim: Client | null = null;
  for (const other of clients.values()) {
    if (other === exclude || other.closed || !other.backpressured) continue;
    if (!victim || other.pendingBytes > victim.pendingBytes || (other.pendingBytes === victim.pendingBytes && other.lastWriteAt < victim.lastWriteAt)) victim = other;
  }
  if (!victim) return false;
  logIssue(victim.hostId, "stream", "slow-client-evicted");
  closeClient(victim, "destroy");
  return true;
}

function writeFrame(c: Client, frame: string, queue = true) {
  if (c.closed || resGone(c.res)) { closeClient(c); return false; }
  if (!c.backpressured) return writeNow(c, frame);
  if (!queue) return true;
  const b = Buffer.byteLength(frame);
  if (c.pendingFrames.length >= 16 || c.pendingBytes + b > 1024 * 1024) { logIssue(c.hostId, "stream", "backlog-exceeded"); closeClient(c, "destroy"); return false; }
  while (pendingBytes + b > globalMaxPendingBytes) {
    if (!evictSlowestBackpressuredClient(c)) break;
  }
  if (pendingBytes + b > globalMaxPendingBytes) { logIssue(c.hostId, "stream", "global-backlog-exceeded"); closeClient(c, "destroy"); return false; }
  c.pendingFrames.push(frame); c.pendingBytes += b; pendingBytes += b; return true;
}
const encFrame = (event: string, data: any, token: string) => `event: message\ndata: ${JSON.stringify(encryptPayload({ type: event, data }, token))}\n\n`;
const closedStreamHandle = (): AgentEventStreamHandle => ({
  writeEvent: () => false,
  writeComment: () => false,
  close: () => undefined,
  onClose: (l) => { l(); return () => undefined; },
});

export function registerAgentEventClient(hostId: number, token: string, res: Response, opts: { heartbeatIntervalMs?: number } = {}): AgentEventStreamHandle {
  const id = Number(hostId);
  const prev = clients.get(id); if (prev) closeClient(prev, prev.backpressured ? "destroy" : "end");
  if (resGone(res)) return closedStreamHandle();
  while (clients.size >= globalMaxClients) {
    if (!evictSlowestBackpressuredClient()) {
      logIssue(id, "stream", "global-client-cap-exceeded");
      try { if (!resGone(res)) res.end(); } catch {}
      return closedStreamHandle();
    }
  }
  let c!: Client;
  const onDrain = () => {
    if (c.closed) return;
    c.backpressured = false; if (c.drainTimer) clearTimeout(c.drainTimer); c.drainTimer = null;
    while (!c.closed && !c.backpressured && c.pendingFrames.length) {
      const f = c.pendingFrames.shift()!, b = Buffer.byteLength(f); c.pendingBytes = Math.max(0, c.pendingBytes - b); pendingBytes = Math.max(0, pendingBytes - b);
      if (!writeNow(c, f)) return;
    }
  };
  const onResponseClose = () => closeClient(c), onResponseError = () => closeClient(c, "destroy");
  c = { hostId: id, token, res, closed: false, backpressured: false, pendingFrames: [], pendingBytes: 0, drainTimer: null, heartbeatMs: 0, lastWriteAt: Date.now(), closeListeners: new Set(), onDrain, onResponseClose, onResponseError };
  clients.set(id, c);
  const r = res as any; r.once?.("close", onResponseClose); r.once?.("finish", onResponseClose); r.once?.("error", onResponseError);
  const hbMs = Number(opts.heartbeatIntervalMs || 0);
  if (Number.isFinite(hbMs) && hbMs > 0) attachHeartbeatClient(c, hbMs);
  return {
    writeEvent: (e, d) => writeFrame(c, encFrame(e, d, token)),
    writeComment: (cm = "ping") => writeFrame(c, `: ${String(cm).replace(/[\r\n]+/g, " ")}\n\n`, false),
    close: () => closeClient(c),
    onClose: (l) => { if (c.closed) { l(); return () => undefined; } c.closeListeners.add(l); return () => c.closeListeners.delete(l); },
  };
}

export function supersedeAgentEventClient(hostId: number) {
  const c = clients.get(Number(hostId)); if (!c) return;
  writeFrame(c, encFrame("agent-superseded", { preserveForwarding: true }, c.token));
  closeClient(c, "end");
}

function sendEvent(hostId: number, event: string, data: any) {
  const id = Number(hostId), c = clients.get(id);
  if (!c) { if (event === "agent-upgrade" || event === "agent-uninstall") logIssue(id, event, "no-active-stream"); else if (event !== "agent-refresh" && VERBOSE) console.info(`[AgentEvent] host=${id} event=${event} no active event stream`); return false; }
  if (!writeFrame(c, encFrame(event, data, c.token))) return false;
  if (event === "agent-upgrade" || event === "agent-uninstall" || event === "agent-panel-url" || (event === "agent-desired-state" && VERBOSE)) console.info(`[AgentEvent] host=${id} event=${event} pushed`);
  return true;
}

export function pushAgentRefresh(hostId: number, reason: string, opts: { urgent?: boolean } = {}) {
  const id = Number(hostId); invalidateAgentStableHeartbeatPlan(id);
  const now = Date.now(), urgent = opts.urgent === true, last = refreshAt.get(id) || 0;
  if (!urgent && now >= last && now - last < 1500) return true;
  setBoundedMapValue(refreshAt, id, now, 20_000);
  ensureMaintenanceTimer();
  return sendEvent(hostId, "agent-refresh", { reason, ts: Date.now(), urgent });
}
export function pushAgentUpgrade(hostId: number, targetVersion: string | null, releaseVersion?: string | null, githubAccelerator?: string | null) {
  const target = targetVersion || (isReleaseSemver(AGENT_VERSION) ? AGENT_VERSION : "");
  if (!target) return false;
  invalidateAgentStableHeartbeatPlan(hostId);
  return sendEvent(hostId, "agent-upgrade", { targetVersion: target, releaseVersion: releaseVersion || null, ...(githubAccelerator ? { githubAccelerator } : {}) });
}
export function evictAgentEventClient(hostId: number) { const c = clients.get(Number(hostId)); if (!c) return false; closeClient(c, c.backpressured ? "destroy" : "end"); return true; }
export function pushAgentUninstall(hostId: number, reason = "host-deleted") {
  invalidateAgentStableHeartbeatPlan(hostId);
  const sent = sendEvent(hostId, "agent-uninstall", { requested: true, reason }), c = clients.get(Number(hostId));
  if (c && !c.closed) {
    if (!resGone(c.res)) for (const f of c.pendingFrames) try { c.res.write(f); } catch { closeClient(c, "destroy"); return sent; }
    closeClient(c, "end");
  }
  return sent;
}

const isActive = (m: Map<number, number>, id: number, now = Date.now()) => { if ((m.get(id) || 0) <= now) { m.delete(id); return false; } return true; };
export function markHostMetricsWatching(hostIds: number[], ttlMs = 15_000, now = Date.now()) {
  const newly: number[] = [];
  for (const id of hostIds) if (Number.isFinite(id) && id > 0) { if ((watchUntil.get(id) || 0) <= now) newly.push(id); setBoundedMapValue(watchUntil, id, now + ttlMs, 20_000); }
  if (watchUntil.size > 0) ensureMaintenanceTimer();
  return newly;
}
export const isHostMetricsWatching = (hostId: number, now = Date.now()) => isActive(watchUntil, hostId, now);
export function requestHostTcping(hostId: number, ttlMs = 60_000) { const id = Number(hostId); if (!Number.isFinite(id) || id <= 0) return false; setBoundedMapValue(tcpingUntil, id, Date.now() + ttlMs, 20_000); ensureMaintenanceTimer(); return true; }
export const hasHostTcpingRequest = (hostId: number) => isActive(tcpingUntil, Number(hostId));
export const clearHostTcpingRequest = (hostId: number) => { tcpingUntil.delete(Number(hostId)); maybeStopMaintenanceTimer(); };
export function pushAgentPanelUrl(hostId: number, p: AgentPanelUrlPushPayload) {
  const id = Number(hostId), url = String(p?.targetPanelUrl || "").trim(), rid = String(p?.rolloutId || "").trim();
  if (!Number.isFinite(id) || id <= 0 || !url || !rid) return false;
  invalidateAgentStableHeartbeatPlan(id);
  return sendEvent(id, "agent-panel-url", { targetPanelUrl: url, rolloutId: rid, issuedAt: Number(p?.issuedAt || Date.now()) });
}
export const pushAgentDesiredState = (hostId: number, payload: { desiredState?: unknown; runningRules?: unknown[]; ruleLatencyProbes?: unknown[]; guardRules?: unknown[]; stateSignatures?: Record<string, string> }) =>
  Number.isFinite(Number(hostId)) && Number(hostId) > 0 ? sendEvent(Number(hostId), "agent-desired-state", payload) : false;
