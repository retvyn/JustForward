import crypto from "crypto";
import * as db from "./db";
import { appendPanelLog } from "./_core/panelLogger";
import { normalizePanelUrl } from "./agentPanelUrl";
import { pushAgentPanelUrl, pushAgentRefresh, type AgentPanelUrlPushPayload } from "./agentEvents";
import { registerDatabaseCloseHook } from "./dbRuntime";
import { pruneMapEntries, setBoundedMapValue } from "./boundedCache";
import { hostAgentPanelUrlOverride } from "../shared/agentPanelUrl";

export type PanelUrlHostRolloutStatus = "testing" | "applied" | "failed" | "timeout" | "offline";
export type PanelUrlRolloutOverallStatus = "idle" | "running" | "success" | "warning" | "error";
export type PanelUrlRolloutHostState = { hostId: number; hostName: string; ip: string; wasOnline: boolean; status: PanelUrlHostRolloutStatus; previousPanelUrl: string; currentPanelUrl: string; verifiedAt: number | null; updatedAt: number; error: string | null };
export type PanelUrlRolloutCounts = { total: number; online: number; testing: number; applied: number; failed: number; timeout: number; offline: number };
export type PanelUrlRolloutSummary = { rolloutId: string | null; targetPanelUrl: string; previousPanelUrl: string; status: PanelUrlRolloutOverallStatus; hasAlert: boolean; dismissed: boolean; startedAt: number | null; finishedAt: number | null; counts: PanelUrlRolloutCounts; hosts: PanelUrlRolloutHostState[] };
export type AgentPanelUrlUpdateDirective = { targetPanelUrl: string; rolloutId: string; issuedAt: number };
export type PanelUrlRolloutHostInput = { id: number; name?: string | null; ip?: string | null; isOnline?: boolean | null; lastHeartbeat?: unknown; agentPanelUrlEnabled?: boolean | number | string | null; agentPanelUrl?: string | null };
export type StartPanelUrlRolloutOptions = { targetPanelUrl: string; previousPanelUrl?: string; hosts?: PanelUrlRolloutHostInput[]; loadHosts?: () => Promise<PanelUrlRolloutHostInput[]>; timeoutMs?: number; now?: () => number; pushPanelUrl?: (h: number, p: AgentPanelUrlPushPayload) => boolean; pushRefresh?: (h: number, r: string, o?: { urgent?: boolean }) => boolean; log?: (l: "log" | "info" | "warn" | "error", m: string) => void };

type ActiveRollout = {
  rolloutId: string; targetPanelUrl: string; previousPanelUrl: string; startedAt: number; finishedAt: number | null;
  hasAlert: boolean; dismissed: boolean; timeoutMs: number; now: () => number; log: (l: "log" | "info" | "warn" | "error", m: string) => void;
  hosts: Map<number, PanelUrlRolloutHostState>; hostDeadlines: Map<number, number>; deadlineTimer: ReturnType<typeof setTimeout> | null;
};

const DEFAULT_TIMEOUT_MS = 15_000, MAX_TIMEOUT_MS = 3_600_000, MAX_TIMER_DELAY_MS = 2_147_483_647, BACKOFF_MS = 60_000, MAX_FAILURE_BACKOFF = 20_000, MAX_ROLLOUT_HOSTS = 20_000;
const OFFLINE_REASON = "主机当前离线，恢复上线后将自动同步新地址";
const TIMEOUT_REASON = "通信测试超时：Agent 无法连通新连接地址，或 Agent 版本较旧不支持远程更新";

let activeRollout: ActiveRollout | null = null;
let rolloutSeq = 0;
const failureBackoff = new Map<number, { targetPanelUrl: string; until: number }>();
export const getPanelUrlFailureBackoffSize = () => failureBackoff.size;

const clean = (v: unknown) => String(v ?? "").replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s{2,}/g, " ").trim();
const safeLog = (v: unknown, lim = 160) => clean(v).slice(0, lim) || "-";
const safeErr = (v: unknown, lim = 300) => { const c = clean(v); return c.length > lim ? `${c.slice(0, lim)}...` : c; };
const hostNameOf = (h: { id: number; name?: string | null }) => String(h?.name || "").trim() || `Host #${h.id}`;
const driftId = (u: string) => `drift-${crypto.createHash("sha256").update(u).digest("hex").slice(0, 10)}`;
const matchesRollout = (r: ActiveRollout | null, rid: string, target: string) => Boolean(r && ((rid && r.rolloutId === rid) || (target && r.targetPanelUrl === target)));
const clearTimer = (r: ActiveRollout | null) => { if (r?.deadlineTimer) { clearTimeout(r.deadlineTimer); r.deadlineTimer = null; } };

function armDeadline(r: ActiveRollout, hid: number, now: number) { r.finishedAt = null; r.hostDeadlines.set(hid, now + r.timeoutMs); scheduleDeadline(r); }
function scheduleDeadline(r: ActiveRollout) {
  clearTimer(r); if (activeRollout !== r) return;
  let earliest = Number.POSITIVE_INFINITY;
  for (const [hid, d] of r.hostDeadlines) { if (r.hosts.get(hid)?.status !== "testing") { r.hostDeadlines.delete(hid); continue; } if (d < earliest) earliest = d; }
  if (!Number.isFinite(earliest)) return;
  r.deadlineTimer = setTimeout(() => { r.deadlineTimer = null; expireOverdue(r); }, Math.min(MAX_TIMER_DELAY_MS, Math.max(1, earliest - r.now())));
  r.deadlineTimer.unref?.();
}

function reconcileDone(r: ActiveRollout, now: number) {
  let testing = false, failed = false;
  for (const e of r.hosts.values()) { if (e.status === "testing") testing = true; if (e.status === "failed" || e.status === "timeout") failed = true; }
  if (!testing) { clearTimer(r); r.hostDeadlines.clear(); if (r.finishedAt === null) r.finishedAt = now; }
  if (!failed && r.hasAlert) r.hasAlert = false;
}

function expireOverdue(r: ActiveRollout) {
  if (activeRollout !== r) return;
  const now = r.now(); let timedOut = false;
  for (const [hid, deadline] of Array.from(r.hostDeadlines.entries())) {
    const e = r.hosts.get(hid);
    if (!e || e.status !== "testing") { r.hostDeadlines.delete(hid); continue; }
    if (deadline > now) continue;
    r.hostDeadlines.delete(hid); Object.assign(e, { status: "timeout", error: TIMEOUT_REASON, updatedAt: now });
    r.hasAlert = true; r.dismissed = false; timedOut = true;
    r.log("error", `[PanelURL] rollout=${r.rolloutId} host=${e.hostId} name=${safeLog(e.hostName, 96)} status=timeout target=${safeLog(r.targetPanelUrl, 200)}`);
  }
  reconcileDone(r, now);
  if (r.hostDeadlines.size > 0) scheduleDeadline(r); else if (timedOut && r.finishedAt === null) r.finishedAt = now;
}

function summarize(r: ActiveRollout | null): PanelUrlRolloutSummary {
  const counts: PanelUrlRolloutCounts = { total: 0, online: 0, testing: 0, applied: 0, failed: 0, timeout: 0, offline: 0 };
  if (!r) return { rolloutId: null, targetPanelUrl: "", previousPanelUrl: "", status: "idle", hasAlert: false, dismissed: false, startedAt: null, finishedAt: null, counts, hosts: [] };
  const hosts = Array.from(r.hosts.values(), (e) => ({ ...e }));
  counts.total = hosts.length;
  for (const e of hosts) { if (e.wasOnline) counts.online += 1; counts[e.status] += 1; }
  const status: PanelUrlRolloutOverallStatus = counts.testing > 0 ? "running" : (counts.failed > 0 || counts.timeout > 0) ? "error" : counts.offline > 0 ? "warning" : "success";
  return { rolloutId: r.rolloutId, targetPanelUrl: r.targetPanelUrl, previousPanelUrl: r.previousPanelUrl, status, hasAlert: r.hasAlert, dismissed: r.dismissed, startedAt: r.startedAt, finishedAt: r.finishedAt, counts, hosts };
}

export function clearPanelUrlRollout() { rolloutSeq += 1; clearTimer(activeRollout); activeRollout = null; failureBackoff.clear(); }
registerDatabaseCloseHook(clearPanelUrlRollout);
export function getPanelUrlRolloutStatus(): PanelUrlRolloutSummary { if (activeRollout?.hostDeadlines.size) expireOverdue(activeRollout); return summarize(activeRollout); }
export function dismissPanelUrlRolloutAlert(rolloutId?: string): PanelUrlRolloutSummary { if (activeRollout && (!rolloutId || activeRollout.rolloutId === rolloutId)) activeRollout.dismissed = true; return summarize(activeRollout); }

export async function startPanelUrlRollout(opts: StartPanelUrlRolloutOptions): Promise<PanelUrlRolloutSummary> {
  const target = normalizePanelUrl(opts.targetPanelUrl);
  if (!target) throw new Error("Agent 连接地址必须是有效的 http:// 或 https:// 地址");
  const prev = normalizePanelUrl(opts.previousPanelUrl || ""), nowFn = opts.now ?? Date.now, now = nowFn();
  const rawTimeout = Number(opts.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  const timeoutMs = Number.isFinite(rawTimeout) ? Math.min(MAX_TIMEOUT_MS, Math.max(100, Math.floor(rawTimeout))) : DEFAULT_TIMEOUT_MS;
  const pushUrl = opts.pushPanelUrl ?? pushAgentPanelUrl, pushRef = opts.pushRefresh ?? pushAgentRefresh, log = opts.log ?? appendPanelLog;
  const seq = ++rolloutSeq;
  clearTimer(activeRollout);
  const allHosts = opts.hosts ?? (await (opts.loadHosts ?? (() => db.getHosts() as Promise<PanelUrlRolloutHostInput[]>))());
  if (seq !== rolloutSeq) return summarize(activeRollout);
  clearTimer(activeRollout);
  pruneMapEntries(failureBackoff, (entry) => entry.until <= now);
  const rolloutId = `purl-${now.toString(36)}-${crypto.randomBytes(4).toString("hex")}`;
  const r: ActiveRollout = { rolloutId, targetPanelUrl: target, previousPanelUrl: prev, startedAt: now, finishedAt: null, hasAlert: false, dismissed: false, timeoutMs, now: nowFn, log, hosts: new Map(), hostDeadlines: new Map(), deadlineTimer: null };
  for (const h of allHosts) {
    const hid = Number(h?.id || 0); if (!Number.isInteger(hid) || hid <= 0 || hostAgentPanelUrlOverride(h)) continue;
    if (!r.hosts.has(hid) && r.hosts.size >= MAX_ROLLOUT_HOSTS) break;
    const online = Boolean(h.isOnline);
    r.hosts.set(hid, { hostId: hid, hostName: hostNameOf({ id: hid, name: h.name }), ip: String(h.ip || "").trim(), wasOnline: online, status: online ? "testing" : "offline", previousPanelUrl: prev, currentPanelUrl: prev, verifiedAt: null, updatedAt: now, error: online ? null : OFFLINE_REASON });
    failureBackoff.delete(hid);
    if (online) { r.hostDeadlines.set(hid, now + timeoutMs); pushUrl(hid, { targetPanelUrl: target, rolloutId, issuedAt: now }); pushRef(hid, "panel-url-updated", { urgent: true }); }
  }
  activeRollout = r;
  if (r.hostDeadlines.size > 0) scheduleDeadline(r); else r.finishedAt = now;
  log("info", `[PanelURL] rollout=${rolloutId} started target=${safeLog(target, 200)} eligible=${r.hosts.size} online=${r.hostDeadlines.size}`);
  return summarize(r);
}

export function recordPanelUrlVerification(input: { host: { id: number; name?: string | null; ip?: string | null }; rolloutId?: string; targetPanelUrl?: string; previousPanelUrl?: string; now?: number }) {
  const hid = Number(input.host?.id || 0), now = input.now ?? (activeRollout?.now() ?? Date.now());
  const target = normalizePanelUrl(input.targetPanelUrl || ""), prev = normalizePanelUrl(input.previousPanelUrl || ""), rid = String(input.rolloutId || "").trim();
  if (hid > 0 && matchesRollout(activeRollout, rid, target)) {
    const r = activeRollout!; let e = r.hosts.get(hid);
    if (!e) {
      if (r.hosts.size >= MAX_ROLLOUT_HOSTS) return { success: true, hostId: hid, verifiedPanelUrl: target || String(input.targetPanelUrl || "").trim() };
      const p = prev || r.previousPanelUrl;
      e = { hostId: hid, hostName: hostNameOf({ id: hid, name: input.host.name }), ip: String(input.host.ip || "").trim(), wasOnline: true, status: "testing", previousPanelUrl: p, currentPanelUrl: p, verifiedAt: now, updatedAt: now, error: null };
      r.hosts.set(hid, e); armDeadline(r, hid, now);
    } else {
      if (e.status === "offline" || !e.wasOnline) { e.wasOnline = true; if (e.status === "offline") { e.status = "testing"; e.error = null; armDeadline(r, hid, now); } }
      e.verifiedAt = now; e.updatedAt = now; if (prev && !e.previousPanelUrl) e.previousPanelUrl = prev;
    }
    r.log("info", `[PanelURL] rollout=${r.rolloutId} host=${hid} name=${safeLog(e.hostName, 96)} verified target=${safeLog(target || r.targetPanelUrl, 200)}`);
  }
  return { success: true, hostId: hid, verifiedPanelUrl: target || String(input.targetPanelUrl || "").trim() };
}

export function recordPanelUrlStatus(input: { host: { id: number; name?: string | null; ip?: string | null }; rolloutId?: string; status: "applied" | "failed"; targetPanelUrl?: string; currentPanelUrl?: string; error?: string; now?: number; log?: (l: "log" | "info" | "warn" | "error", m: string) => void }) {
  const hid = Number(input.host?.id || 0), now = input.now ?? (activeRollout?.now() ?? Date.now());
  const rid = String(input.rolloutId || "").trim(), target = normalizePanelUrl(input.targetPanelUrl || ""), cur = normalizePanelUrl(input.currentPanelUrl || "");
  const errTxt = safeErr(input.error), hName = hostNameOf({ id: hid, name: input.host?.name }), log = input.log ?? activeRollout?.log ?? appendPanelLog;
  if (input.status === "failed") {
    const bt = target || activeRollout?.targetPanelUrl || "";
    if (hid > 0 && bt) {
      if (failureBackoff.size >= 1024) pruneMapEntries(failureBackoff, (entry) => entry.until <= now);
      setBoundedMapValue(failureBackoff, hid, { targetPanelUrl: bt, until: now + BACKOFF_MS }, MAX_FAILURE_BACKOFF);
    }
    log("error", `[PanelURL] rollout=${safeLog(rid || activeRollout?.rolloutId || "-", 64)} host=${hid} name=${safeLog(hName, 96)} status=failed target=${safeLog(bt || input.targetPanelUrl, 200)} current=${safeLog(cur || input.currentPanelUrl, 200)} error=${safeLog(errTxt || "unknown", 240)}`);
  } else {
    if (hid > 0) failureBackoff.delete(hid);
    log("info", `[PanelURL] rollout=${safeLog(rid || activeRollout?.rolloutId || "-", 64)} host=${hid} name=${safeLog(hName, 96)} status=applied target=${safeLog(target || cur || activeRollout?.targetPanelUrl, 200)}`);
  }
  let r = activeRollout;
  if (!r && input.status === "failed" && target && hid > 0) {
    r = { rolloutId: rid || driftId(target), targetPanelUrl: target, previousPanelUrl: cur, startedAt: now, finishedAt: now, hasAlert: true, dismissed: false, timeoutMs: DEFAULT_TIMEOUT_MS, now: Date.now, log, hosts: new Map(), hostDeadlines: new Map(), deadlineTimer: null };
    activeRollout = r;
  }
  if (hid > 0 && matchesRollout(r, rid, target)) {
    const tr = r!, ex = tr.hosts.get(hid), wasFail = Boolean(ex && (ex.status === "failed" || ex.status === "timeout"));
    if (!ex) {
      if (tr.hosts.size >= MAX_ROLLOUT_HOSTS) return { success: true };
      tr.hosts.set(hid, { hostId: hid, hostName: hName, ip: String(input.host?.ip || "").trim(), wasOnline: true, status: input.status, previousPanelUrl: cur || tr.previousPanelUrl, currentPanelUrl: cur || (input.status === "applied" ? tr.targetPanelUrl : tr.previousPanelUrl), verifiedAt: input.status === "applied" ? now : null, updatedAt: now, error: input.status === "failed" ? (errTxt || "无法连通新的连接地址") : null });
    } else {
      ex.hostName = hName; if (input.host?.ip) ex.ip = String(input.host.ip).trim(); if (ex.status === "offline" || !ex.wasOnline) ex.wasOnline = true;
      ex.status = input.status; ex.updatedAt = now;
      if (input.status === "applied") { ex.currentPanelUrl = cur || target || tr.targetPanelUrl; ex.verifiedAt = ex.verifiedAt ?? now; ex.error = null; }
      else { if (cur) ex.currentPanelUrl = cur; ex.error = errTxt || "无法连通新的连接地址"; }
    }
    tr.hostDeadlines.delete(hid);
    if (input.status === "failed") { tr.hasAlert = true; if (!wasFail) tr.dismissed = false; }
    reconcileDone(tr, now);
    if (tr.hostDeadlines.size > 0) scheduleDeadline(tr);
  }
  return { success: true };
}

export function evaluateAgentHeartbeatPanelUrl(input: { host: PanelUrlRolloutHostInput; reportedPanelUrl: unknown; configuredPanelUrl: unknown; now?: number }): AgentPanelUrlUpdateDirective | null {
  const cfg = normalizePanelUrl(String(input.configuredPanelUrl || ""));
  if (!cfg || hostAgentPanelUrlOverride(input.host)) return null;
  const rep = normalizePanelUrl(String(input.reportedPanelUrl || "")), hid = Number(input.host?.id || 0);
  if (!rep || !Number.isInteger(hid) || hid <= 0) return null;
  const now = input.now ?? (activeRollout?.now() ?? Date.now());
  if (rep === cfg) {
    failureBackoff.delete(hid);
    if (activeRollout?.targetPanelUrl === cfg) {
      const e = activeRollout.hosts.get(hid);
      if (e && e.status !== "applied") {
        if (e.status === "offline" || !e.wasOnline) e.wasOnline = true;
        Object.assign(e, { status: "applied", currentPanelUrl: rep, verifiedAt: e.verifiedAt ?? now, updatedAt: now, error: null });
        activeRollout.hostDeadlines.delete(hid); reconcileDone(activeRollout, now);
        if (activeRollout.hostDeadlines.size > 0) scheduleDeadline(activeRollout);
      }
    }
    return null;
  }
  const bo = failureBackoff.get(hid);
  if (bo) { if (bo.targetPanelUrl === cfg && now < bo.until) return null; if (now >= bo.until) failureBackoff.delete(hid); }
  let rolloutId = driftId(cfg), issuedAt = now;
  if (activeRollout?.targetPanelUrl === cfg) {
    rolloutId = activeRollout.rolloutId; issuedAt = activeRollout.startedAt;
    const e = activeRollout.hosts.get(hid);
    if (e?.status === "offline") { Object.assign(e, { status: "testing", wasOnline: true, previousPanelUrl: e.previousPanelUrl || rep, currentPanelUrl: rep, updatedAt: now, error: null }); armDeadline(activeRollout, hid, now); }
  }
  return { targetPanelUrl: cfg, rolloutId, issuedAt };
}
