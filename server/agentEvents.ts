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
  drainTimer: ReturnType<typeof setTimeout> | null; heartbeatTimer: ReturnType<typeof setInterval> | null; closeListeners: Set<() => void>;
  onDrain: () => void; onResponseClose: () => void; onResponseError: () => void;
};
export type AgentEventStreamHandle = { writeEvent: (e: string, d: any) => boolean; writeComment: (c?: string) => boolean; close: () => void; onClose: (l: () => void) => () => void };
export type AgentUninstallTombstoneInfo = { hostId: number; token: string; reason: string };
export type AgentPanelUrlPushPayload = { targetPanelUrl: string; rolloutId: string; issuedAt: number };
type TombstoneRec = AgentUninstallTombstoneInfo & { tokenHashHex: string; tokenSha256: Buffer; fingerprint: string; expiresAt: number };

const clients = new Map<number, Client>();
const watchUntil = new Map<number, number>(), tcpingUntil = new Map<number, number>(), refreshAt = new Map<number, number>(), logAt = new Map<string, number>();
const tombstones = new Map<string, TombstoneRec>(), tombstonesByFp = new Map<string, TombstoneRec>();
const GLOBAL_MAX_PENDING = 32 * 1024 * 1024;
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
  tombstones.set(hex, rec); tombstonesByFp.set(fp, rec); return true;
}
export function clearAgentUninstallTombstone(rawToken: string) {
  const token = String(rawToken || "").trim(); if (!token || token.length > 256) return false;
  const hex = sha256Buf(token).toString("hex"), ex = tombstones.get(hex); if (!ex) return false;
  delTomb(hex, ex); return true;
}
export function clearAllAgentUninstallTombstones() { tombstones.clear(); tombstonesByFp.clear(); }
registerDatabaseCloseHook(clearAllAgentUninstallTombstones);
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
export const getAgentEventQueueStats = () => ({ clients: clients.size, pendingBytes, maxPendingBytes: GLOBAL_MAX_PENDING });

function logIssue(hid: number, ev: string, reason: string) {
  const k = `${hid}:${ev}:${reason}`, now = Date.now();
  if (now - (logAt.get(k) || 0) < 300_000) return;
  setBoundedMapValue(logAt, k, now, 4096);
  console.warn(`[AgentEvent] host=${hid} event=${ev} delivery issue reason=${reason}`);
}
setInterval(() => {
  const now = Date.now();
  pruneMapEntries(refreshAt, (t) => now - t >= 3_600_000); pruneMapEntries(watchUntil, (u) => u <= now);
  pruneMapEntries(tcpingUntil, (u) => u <= now); pruneMapEntries(logAt, (t) => now - t >= 3_600_000);
  pruneAgentUninstallTombstones(now);
}, 600_000).unref?.();

const resGone = (res: Response) => { const r = res as any; return r.destroyed === true || r.writableEnded === true || r.writableFinished === true; };

function closeClient(c: Client, term: "none" | "end" | "destroy" = "none") {
  if (c.closed) return;
  c.closed = true; c.backpressured = false; pendingBytes -= c.pendingBytes; c.pendingFrames.length = 0; c.pendingBytes = 0;
  if (c.drainTimer) clearTimeout(c.drainTimer); if (c.heartbeatTimer) clearInterval(c.heartbeatTimer);
  c.drainTimer = null; c.heartbeatTimer = null;
  const t = c.res as any; t.off?.("drain", c.onDrain); t.off?.("close", c.onResponseClose); t.off?.("finish", c.onResponseClose); t.off?.("error", c.onResponseError);
  if (clients.get(c.hostId) === c) clients.delete(c.hostId);
  for (const l of c.closeListeners) try { l(); } catch {}
  c.closeListeners.clear();
  if (term === "none" || resGone(c.res)) return;
  try { if (term === "destroy" && typeof (c.res as any).destroy === "function") (c.res as any).destroy(); else c.res.end(); } catch {}
}

function writeNow(c: Client, frame: string) {
  if (c.closed || resGone(c.res)) { closeClient(c); return false; }
  try {
    if (c.res.write(frame) === false) {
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

function writeFrame(c: Client, frame: string, queue = true) {
  if (c.closed || resGone(c.res)) { closeClient(c); return false; }
  if (!c.backpressured) return writeNow(c, frame);
  if (!queue) return true;
  const b = Buffer.byteLength(frame), globOver = pendingBytes + b > GLOBAL_MAX_PENDING;
  if (c.pendingFrames.length >= 16 || c.pendingBytes + b > 1024 * 1024 || globOver) { logIssue(c.hostId, "stream", globOver ? "global-backlog-exceeded" : "backlog-exceeded"); closeClient(c, "destroy"); return false; }
  c.pendingFrames.push(frame); c.pendingBytes += b; pendingBytes += b; return true;
}
const encFrame = (event: string, data: any, token: string) => `event: message\ndata: ${JSON.stringify(encryptPayload({ type: event, data }, token))}\n\n`;

export function registerAgentEventClient(hostId: number, token: string, res: Response, opts: { heartbeatIntervalMs?: number } = {}): AgentEventStreamHandle {
  const prev = clients.get(hostId); if (prev) closeClient(prev, prev.backpressured ? "destroy" : "end");
  let c!: Client;
  const onDrain = () => {
    if (c.closed) return;
    c.backpressured = false; if (c.drainTimer) clearTimeout(c.drainTimer); c.drainTimer = null;
    while (!c.closed && !c.backpressured && c.pendingFrames.length) {
      const f = c.pendingFrames.shift()!, b = Buffer.byteLength(f); c.pendingBytes -= b; pendingBytes -= b;
      if (!writeNow(c, f)) return;
    }
  };
  const onResponseClose = () => closeClient(c), onResponseError = () => closeClient(c, "destroy");
  c = { hostId, token, res, closed: false, backpressured: false, pendingFrames: [], pendingBytes: 0, drainTimer: null, heartbeatTimer: null, closeListeners: new Set(), onDrain, onResponseClose, onResponseError };
  clients.set(hostId, c);
  const r = res as any; r.once?.("close", onResponseClose); r.once?.("finish", onResponseClose); r.once?.("error", onResponseError);
  const hbMs = Number(opts.heartbeatIntervalMs || 0);
  if (Number.isFinite(hbMs) && hbMs > 0) { c.heartbeatTimer = setInterval(() => { writeFrame(c, ": ping\n\n", false); }, hbMs); c.heartbeatTimer.unref?.(); }
  return {
    writeEvent: (e, d) => writeFrame(c, encFrame(e, d, token)),
    writeComment: (cm = "ping") => writeFrame(c, `: ${String(cm).replace(/[\r\n]+/g, " ")}\n\n`, false),
    close: () => closeClient(c),
    onClose: (l) => { if (c.closed) { l(); return () => undefined; } c.closeListeners.add(l); return () => c.closeListeners.delete(l); },
  };
}

export function supersedeAgentEventClient(hostId: number) {
  const c = clients.get(hostId); if (!c) return;
  writeFrame(c, encFrame("agent-superseded", { preserveForwarding: true }, c.token));
  closeClient(c, "end");
}

function sendEvent(hostId: number, event: string, data: any) {
  const c = clients.get(hostId);
  if (!c) { if (event === "agent-upgrade" || event === "agent-uninstall") logIssue(hostId, event, "no-active-stream"); else if (event !== "agent-refresh" && VERBOSE) console.info(`[AgentEvent] host=${hostId} event=${event} no active event stream`); return false; }
  if (!writeFrame(c, encFrame(event, data, c.token))) return false;
  if (event === "agent-upgrade" || event === "agent-uninstall" || event === "agent-panel-url" || (event === "agent-desired-state" && VERBOSE)) console.info(`[AgentEvent] host=${hostId} event=${event} pushed`);
  return true;
}

export function pushAgentRefresh(hostId: number, reason: string, opts: { urgent?: boolean } = {}) {
  const id = Number(hostId); invalidateAgentStableHeartbeatPlan(id);
  const now = Date.now(), urgent = opts.urgent === true;
  if (!urgent && now - (refreshAt.get(id) || 0) < 1500) return true;
  setBoundedMapValue(refreshAt, id, now, 20_000);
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
  return newly;
}
export const isHostMetricsWatching = (hostId: number, now = Date.now()) => isActive(watchUntil, hostId, now);
export function requestHostTcping(hostId: number, ttlMs = 60_000) { const id = Number(hostId); if (!Number.isFinite(id) || id <= 0) return false; setBoundedMapValue(tcpingUntil, id, Date.now() + ttlMs, 20_000); return true; }
export const hasHostTcpingRequest = (hostId: number) => isActive(tcpingUntil, Number(hostId));
export const clearHostTcpingRequest = (hostId: number) => { tcpingUntil.delete(Number(hostId)); };
export function pushAgentPanelUrl(hostId: number, p: AgentPanelUrlPushPayload) {
  const id = Number(hostId), url = String(p?.targetPanelUrl || "").trim(), rid = String(p?.rolloutId || "").trim();
  if (!Number.isFinite(id) || id <= 0 || !url || !rid) return false;
  invalidateAgentStableHeartbeatPlan(id);
  return sendEvent(id, "agent-panel-url", { targetPanelUrl: url, rolloutId: rid, issuedAt: Number(p?.issuedAt || Date.now()) });
}
export const pushAgentDesiredState = (hostId: number, payload: { desiredState?: unknown; runningRules?: unknown[]; ruleLatencyProbes?: unknown[]; guardRules?: unknown[]; stateSignatures?: Record<string, string> }) =>
  Number.isFinite(Number(hostId)) && Number(hostId) > 0 ? sendEvent(Number(hostId), "agent-desired-state", payload) : false;
