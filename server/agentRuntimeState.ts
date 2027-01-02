import { performance } from "node:perf_hooks";
import { FORWARD_TYPES, normalizeForwardRuleProtocol, type ForwardType } from "../shared/forwardTypes";
import { HOST_NETWORK_SAMPLE_MAX_AGE_MS, HOST_ONLINE_TTL_MS, hostNetworkSpeed, normalizeHostIp, parseHostAddresses, withHostPrimary, type HostConnectionStats, type HostIpFamily, type HostSocketCount } from "../shared/hostMeta";
import { appendPanelLog } from "./_core/panelLogger";
import { pruneMapEntries, setBoundedMapValue } from "./boundedCache";
import { registerDatabaseCloseHook } from "./dbRuntime";
import * as db from "./db";
import { pushAgentRefresh } from "./agentEvents";
import { optDate, posInt } from "./repositories/repositoryUtils";
import { clearTunnelRuntimeStatusForHost } from "./linkLatencyState";

const HOST_OR_IP_RE = /^[a-zA-Z0-9]([a-zA-Z0-9\-_.]*[a-zA-Z0-9])?$|^[a-fA-F0-9:.]+$/;
export const AGENT_PLUGIN_TASK_VERSION = "0.0.0", AGENT_PANEL_MIGRATION_VERSION = "0.0.0", JUSTFORWARD_BASE_AGENT_VERSION = "0.0.0";
const normalizeAgentAddress = (v: unknown) => { const t = String(v || "").trim(); return !t || t.toLowerCase() === "unknown" || t.length > 253 || !HOST_OR_IP_RE.test(t) ? "" : t; };
export const normalizeAgentText = (v: unknown, max: number) => String(v || "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, Math.max(1, max));
export const normalizeNetworkInterface = (v: unknown) => { const t = normalizeAgentText(v, 32); return /^[a-zA-Z0-9_.:@-]+$/.test(t) ? t : ""; };
export const normalizeVersion = (v: string | null | undefined) => String(v || "").trim().replace(/^v/i, "");
export function compareVersions(a: string | null | undefined, b: string | null | undefined) {
  const sp = (raw: string | null | undefined) => { const n = normalizeVersion(raw), d = n.indexOf("-"); return { c: (d >= 0 ? n.slice(0, d) : n).split(".").map((x) => Number.parseInt(x, 10) || 0), p: d >= 0 ? n.slice(d + 1) : "" }; };
  const va = sp(a), vb = sp(b);
  for (let i = 0; i < Math.max(va.c.length, vb.c.length); i++) { const d = (va.c[i] || 0) - (vb.c[i] || 0); if (d !== 0) return d > 0 ? 1 : -1; }
  return !va.p && !vb.p ? 0 : !va.p ? 1 : !vb.p ? -1 : va.p.localeCompare(vb.p, undefined, { numeric: true });
}
export const isAgentVersionAtLeast = (v: string | null | undefined, t: string | null | undefined) => Boolean(v && t && compareVersions(v, t) >= 0);
export const isAgentVersionBehind = (v: string | null | undefined, t: string | null | undefined) => Boolean(v && t && compareVersions(v, t) < 0);
export const hasAgentVersionChanged = (prev: string | null | undefined, rep: string | null | undefined) => { const r = normalizeVersion(rep); return Boolean(r && r !== normalizeVersion(prev)); };
export function supportsAgentFeature(version: string | null | undefined, legacyMin: string, jfMin = JUSTFORWARD_BASE_AGENT_VERSION) {
  const n = normalizeVersion(version); if (!n) return false; if (n.toLowerCase() === "dev") return true; const major = Number.parseInt(n.split(".")[0] || "", 10);
  return Number.isFinite(major) && compareVersions(n, major === 2 ? legacyMin : jfMin) >= 0;
}
export const isAgentUpgradeTargetSatisfied = (v: string | null | undefined, t: string | null | undefined, cur?: string | null) => { const nv = normalizeVersion(v), nt = normalizeVersion(t); return Boolean(nv && nt && (cur && compareVersions(nt, cur) < 0 ? nv === nt : compareVersions(nv, nt) >= 0)); };
export type AgentReportedAddress = { ip: string; ipv4: string | null; ipv6: string | null; ipv4Addresses: string; ipv6Addresses: string };
export function mergeAgentReportedAddress(body: any, existingHost?: any): AgentReportedAddress {
  const resolve = (family: HostIpFamily) => {
    const rep = normalizeHostIp(body?.[family], family), prev = normalizeHostIp(existingHost?.[family], family), field = `${family}Addresses`, pref = normalizeHostIp(existingHost?.[family === "ipv4" ? "preferredIpv4" : "preferredIpv6"], family), fresh = Array.isArray(body?.[field]);
    const inv = parseHostAddresses(fresh ? body[field] : existingHost?.[field], family);
    const addrs = parseHostAddresses([...(inv.length || rep ? inv : parseHostAddresses(existingHost?.[field], family)), rep || (!fresh ? prev : "")], family);
    const primary = pref && addrs.includes(pref) ? pref : rep || (addrs.includes(prev) ? prev : "") || addrs[0] || prev || null;
    return { primary, addresses: JSON.stringify(withHostPrimary(addrs, primary, family)) };
  };
  const v4 = resolve("ipv4"), v6 = resolve("ipv6");
  return { ip: v4.primary || v6.primary || normalizeAgentAddress(body?.ip) || normalizeAgentAddress(existingHost?.ip) || "unknown", ipv4: v4.primary, ipv6: v6.primary, ipv4Addresses: v4.addresses, ipv6Addresses: v6.addresses };
}
const seenAtMap = new Map<number, number>(), TOOL_TTL_MS = 180_000, CONN_TTL_MS = 900_000, OCC_TTL_MS = 900_000;
const inventories = new Map<number, { tools: Partial<Record<ForwardType, boolean>>; reasons: Partial<Record<ForwardType, string>>; checkedAt: number }>(), loggedInventories = new Map<number, { signature: string; at: number }>();
const connSnapshots = new Map<number, { stats: HostConnectionStats; receivedAt: number }>(), occupiedSnapshots = new Map<number, { tcp: number[]; udp: number[]; tcpSet: Set<number>; udpSet: Set<number>; updatedAt: number }>();
const pruneTimers = { tool: 0, conn: 0, occ: 0 };
const maybePeriodicPrune = (k: keyof typeof pruneTimers, now: number, fn: () => void) => { if (now - pruneTimers[k] >= 60_000) { fn(); pruneTimers[k] = now; } };
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const isCnt = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
export const recordAuthenticatedAgentActivity = (v: unknown, seenAt = Date.now()) => { const id = posInt(v); if (id && Number.isFinite(seenAt)) setBoundedMapValue(seenAtMap, id, Math.max(seenAtMap.get(id) || 0, seenAt), 20_000); };
export const getLastAuthenticatedAgentActivity = (v: unknown) => { const id = posInt(v); return id ? (seenAtMap.get(id) ?? null) : null; };
export const hasRecentAuthenticatedAgentActivity = (v: unknown, now = Date.now(), ttlMs = HOST_ONLINE_TTL_MS) => { const id = Number(v), seen = seenAtMap.get(id); if (seen === undefined) return false; if (now - seen <= ttlMs) return true; seenAtMap.delete(id); return false; };
export const pruneAuthenticatedAgentActivity = (now = Date.now(), ttlMs = HOST_ONLINE_TTL_MS) => pruneMapEntries(seenAtMap, (seen) => now - seen > ttlMs);
export function updateAgentToolInventory(hostId: number, value: unknown, checkedAtValue: unknown, now = Date.now(), reasonsValue?: unknown) {
  const checkedAt = Number(checkedAtValue); if (!posInt(hostId) || !isObj(value) || !Number.isSafeInteger(checkedAt) || checkedAt > now + 30_000 || checkedAt < now - TOOL_TTL_MS) return;
  const ex = inventories.get(hostId); if (ex && ex.checkedAt > checkedAt) return;
  const tools: Partial<Record<ForwardType, boolean>> = {}, reasons: Partial<Record<ForwardType, string>> = {}, rawR = isObj(reasonsValue) ? reasonsValue : null;
  let hasTool = false;
  for (const t of FORWARD_TYPES) { if (typeof value[t] === "boolean") { tools[t] = value[t] as boolean; hasTool = true; } if (typeof rawR?.[t] === "string" && (rawR[t] as string).trim()) reasons[t] = (rawR[t] as string).trim().slice(0, 200); }
  if (!hasTool || (ex && ex.checkedAt === checkedAt && FORWARD_TYPES.every((t) => ex.tools[t] === tools[t] && (ex.reasons[t] || "") === (reasons[t] || "")))) return;
  maybePeriodicPrune("tool", now, () => pruneMapEntries(inventories, (inv) => now - inv.checkedAt > TOOL_TTL_MS));
  setBoundedMapValue(inventories, hostId, { tools, reasons, checkedAt }, 5000);
  const sig = FORWARD_TYPES.map((t) => `${t}:${tools[t] ?? "unknown"}`).join(","), logged = loggedInventories.get(hostId);
  if ((!logged || logged.signature !== sig) && (!logged || now - logged.at >= 60_000)) { setBoundedMapValue(loggedInventories, hostId, { signature: sig, at: now }, 5000); appendPanelLog(logged ? "warn" : "info", `[AgentTools] host=${hostId} executable inventory ${logged ? "changed" : "received"} ${sig}; discovery only, not a runtime health check`); }
}
const freshInv = (hostId: number, now: number) => { const inv = inventories.get(hostId); return !inv || now - inv.checkedAt > TOOL_TTL_MS ? (inventories.delete(hostId), null) : inv; };
export function getAgentToolAvailability(hostId: number, type: ForwardType, now = Date.now()) {
  const inv = freshInv(hostId, now); if (!inv) return { status: "unknown" as const, checkedAt: null, reason: undefined as string | undefined }; const v = inv.tools[type];
  return v === true ? { status: "available" as const, checkedAt: inv.checkedAt, reason: undefined as string | undefined } : v === false ? { status: "missing" as const, checkedAt: inv.checkedAt, reason: inv.reasons[type] } : type === "justforward" ? { status: "missing" as const, checkedAt: inv.checkedAt, reason: inv.reasons[type] || "请升级 Agent 后使用 JustForward 转发引擎" } : { status: "unknown" as const, checkedAt: inv.checkedAt, reason: inv.reasons[type] };
}
export const getAgentToolInventory = (hostId: number, now = Date.now()): Partial<Record<ForwardType, boolean>> | undefined => { const inv = freshInv(hostId, now); return inv ? { ...inv.tools } : undefined; };
export const getAgentToolReasons = (hostId: number, now = Date.now()): Partial<Record<ForwardType, string>> | undefined => { const inv = freshInv(hostId, now); return inv && Object.keys(inv.reasons).length ? { ...inv.reasons } : undefined; };
const connReasons = new Set(["unsupported-platform", "permission-denied", "summary-missing", "summary-unreadable", "summary-invalid", "ipv6-summary-missing"]);
function normSock(v: unknown, tcp: boolean): HostSocketCount | null {
  if (!isObj(v) || typeof v.ipv6Included !== "boolean") return null;
  if (v.status === "unavailable") return typeof v.reason === "string" && connReasons.has(v.reason) ? { status: "unavailable", ipv6Included: false, reason: v.reason as HostSocketCount["reason"] } : null;
  if (v.status !== "ok" || !isCnt(v.total) || !isCnt(v.inUse) || (tcp ? !isCnt(v.timeWait) || v.inUse + v.timeWait !== v.total : v.inUse !== v.total)) return null;
  return { status: "ok", total: v.total, inUse: v.inUse, ...(tcp ? { timeWait: v.timeWait as number } : {}), ipv6Included: v.ipv6Included };
}
export function recordAgentConnectionStats(hostId: number, v: unknown, now = Date.now()): boolean {
  if (!posInt(hostId) || !isObj(v) || v.version !== 1 || v.scope !== "network-namespace" || v.source !== "proc-sockstat" || !isCnt(v.sampledAt) || v.sampledAt * 1000 > now + 30_000 || v.sampledAt * 1000 < now - CONN_TTL_MS) return false;
  const tcp = normSock(v.tcp, true), udp = normSock(v.udp, false); if (!tcp || !udp) return false;
  maybePeriodicPrune("conn", now, () => pruneMapEntries(connSnapshots, (s) => s.receivedAt + CONN_TTL_MS <= now));
  const prev = connSnapshots.get(hostId); if (prev && prev.stats.sampledAt > v.sampledAt) return false;
  setBoundedMapValue(connSnapshots, hostId, { stats: { version: 1, scope: "network-namespace", source: "proc-sockstat", sampledAt: v.sampledAt, tcp, udp }, receivedAt: now }, 5000);
  return true;
}
export const getAgentConnectionStats = (hostId: number, now = Date.now()) => { const s = connSnapshots.get(hostId); return !s || s.receivedAt + CONN_TTL_MS <= now || s.stats.sampledAt * 1000 + CONN_TTL_MS <= now ? (connSnapshots.delete(hostId), null) : structuredClone(s); };
const FAST_LIVE_MIN_VER = "2.2.171", FAST_LIVE_SILENCE_MS = 90_000;
export type AgentFastLivenessHost = { id?: unknown; hostId?: unknown; agentVersion?: unknown; version?: unknown; isOnline?: unknown; lastHeartbeat?: unknown };
export type AgentFastLivenessState = { hostId: number; agentVersion: string; transitionEpoch: number; lastSeenAt: number | null; deadlineAt: number; offlineAt: number | null; lastOfflineAt: number | null; confirmedOffline: boolean };
const normTs = (v: unknown, now: number) => { const d = optDate(v); return d ? Math.min(d.getTime(), now) : null; };
export class AgentFastLivenessTracker {
  private readonly silenceMs: number; private readonly startupGraceMs: number; private readonly now: () => number;
  private readonly hosts = new Map<number, AgentFastLivenessState>(); private epochCounter = 0;
  constructor(opts: { silenceMs?: number; startupGraceMs?: number; now?: () => number } = {}) {
    this.silenceMs = Math.max(1, Number(opts.silenceMs ?? FAST_LIVE_SILENCE_MS)); this.startupGraceMs = Math.max(0, Number(opts.startupGraceMs ?? FAST_LIVE_SILENCE_MS)); this.now = opts.now ?? Date.now;
  }
  private bumpEpoch = () => (this.epochCounter >= Number.MAX_SAFE_INTEGER ? (this.epochCounter = 1) : ++this.epochCounter);
  private evaluate(s: AgentFastLivenessState) { if (!s.confirmedOffline && this.now() >= s.deadlineAt) { s.confirmedOffline = true; s.offlineAt = s.lastOfflineAt = s.deadlineAt; s.transitionEpoch = this.bumpEpoch(); } return s; }
  registerHost(host: AgentFastLivenessHost, opts: { startupGrace?: boolean; activityAt?: unknown } = {}) {
    const hostId = posInt(host?.hostId ?? host?.id), agentVersion = String(host?.agentVersion ?? host?.version ?? "").trim();
    if (!hostId) return false;
    if (!supportsAgentFeature(agentVersion, FAST_LIVE_MIN_VER)) { this.hosts.delete(hostId); return false; }
    const ex = this.hosts.get(hostId);
    if (ex) { ex.agentVersion = agentVersion; if (opts.activityAt !== undefined) this.observeActivity(hostId, opts.activityAt); return true; }
    const now = this.now(), actAt = opts.activityAt === undefined ? null : normTs(opts.activityAt, now) ?? now;
    const persistedOffline = opts.startupGrace && (host?.isOnline === false || host?.isOnline === 0 || host?.isOnline === "0");
    this.hosts.set(hostId, { hostId, agentVersion, transitionEpoch: 0, lastSeenAt: actAt ?? normTs(host?.lastHeartbeat, now), deadlineAt: now + (opts.startupGrace && actAt === null ? this.startupGraceMs : this.silenceMs), offlineAt: null, lastOfflineAt: persistedOffline ? now : null, confirmedOffline: false });
    return true;
  }
  registerPresenceCapableHost(id: unknown, seenAt: unknown = this.now()) { const hid = posInt(id); return !hid ? false : this.hosts.has(hid) ? this.observeActivity(hid, seenAt) : this.registerHost({ hostId: hid, agentVersion: FAST_LIVE_MIN_VER }, { activityAt: seenAt }); }
  observeActivity(id: unknown, seenAtVal: unknown = this.now()) {
    const s = this.hosts.get(posInt(id)); if (!s) return false; const now = this.now(), seenAt = normTs(seenAtVal, now) ?? now, wasOffline = this.evaluate(s).confirmedOffline;
    s.lastSeenAt = Math.max(s.lastSeenAt ?? 0, seenAt); s.deadlineAt = now + this.silenceMs; s.confirmedOffline = false; s.offlineAt = null;
    if (wasOffline) s.transitionEpoch = this.bumpEpoch();
    return true;
  }
  removeHost = (id: unknown) => { const hid = posInt(id); return !!hid && this.hosts.delete(hid); };
  hasHost = (id: unknown) => { const hid = posInt(id); return !!hid && this.hosts.has(hid); };
  clear = () => this.hosts.clear();
  isConfirmedOffline = (id: unknown) => { const s = this.hosts.get(posInt(id)); return !!s && this.evaluate(s).confirmedOffline; };
  confirmedOfflineHostIds = () => [...this.hosts.values()].filter((s) => this.evaluate(s).confirmedOffline).map((s) => s.hostId);
  state = (id: unknown) => { const s = this.hosts.get(posInt(id)); return s ? { ...this.evaluate(s) } : null; };
}
export const agentFastLivenessTracker = new AgentFastLivenessTracker();
export const registerPresenceCapableHost = (id: unknown, t: unknown = Date.now()) => agentFastLivenessTracker.registerPresenceCapableHost(id, t);
export const observePresenceCapableHostActivity = (id: unknown, t: unknown = Date.now()) => agentFastLivenessTracker.observeActivity(id, t);
export const removePresenceCapableHost = (id: unknown) => { seenAtMap.delete(Number(id)); return agentFastLivenessTracker.removeHost(id); };
export const isPresenceCapableHostConfirmedOffline = (id: unknown) => agentFastLivenessTracker.isConfirmedOffline(id);
export const getConfirmedOfflineHostIds = () => agentFastLivenessTracker.confirmedOfflineHostIds();
export const getPresenceCapableHostLivenessSnapshot = (id: unknown) => agentFastLivenessTracker.state(id);
export type AgentRuntimeRecoveryOptions = { preserveReportedRuntime?: boolean; force?: boolean };
type RecoveryState = { lastSuccessAt: number; lastSuccessStrength: number; inFlight?: { strength: number; promise: Promise<void> } };
export class AgentRuntimeRecoveryCoordinator {
  private readonly cooldownMs: number; private readonly maxStates: number; private readonly now: () => number;
  private readonly states = new Map<number, RecoveryState>();
  constructor(opts: { cooldownMs?: number; maxStates?: number; now?: () => number } = {}) {
    const cd = Number(opts.cooldownMs), mx = Number(opts.maxStates);
    this.cooldownMs = opts.cooldownMs !== undefined && Number.isFinite(cd) && cd >= 0 ? cd : 60_000;
    this.maxStates = opts.maxStates !== undefined && Number.isFinite(mx) && mx >= 1 ? Math.floor(mx) : 4096;
    this.now = opts.now || (() => performance.now());
  }
  async run(hostIdVal: number, opts: AgentRuntimeRecoveryOptions, task: () => Promise<void> | void): Promise<boolean> {
    const hostId = posInt(hostIdVal); if (!hostId) return false; const strength = opts?.preserveReportedRuntime ? 0 : 1; let state = this.states.get(hostId);
    if (!state) {
      if (this.states.size >= this.maxStates) {
        const now = this.now(), exp = Math.max(this.cooldownMs * 2, 60_000);
        for (const [id, e] of this.states) if (!e.inFlight && (now - e.lastSuccessAt >= exp || now < e.lastSuccessAt)) this.states.delete(id);
        for (const [id, e] of this.states) if (this.states.size >= this.maxStates && !e.inFlight) this.states.delete(id);
      }
      state = { lastSuccessAt: Number.NEGATIVE_INFINITY, lastSuccessStrength: -1 }; this.states.set(hostId, state);
    }
    if (state.inFlight) {
      const running = state.inFlight;
      if (!opts.force && running.strength >= strength) { try { await running.promise; return false; } catch { return this.run(hostId, opts, task); } }
      try { await running.promise; } catch {} return this.run(hostId, opts, task);
    }
    const elapsed = this.now() - state.lastSuccessAt;
    if (!opts.force && elapsed >= 0 && elapsed < this.cooldownMs && state.lastSuccessStrength >= strength) return false;
    const promise = Promise.resolve().then(task); state.inFlight = { strength, promise };
    try { await promise; state.lastSuccessAt = this.now(); state.lastSuccessStrength = strength; return true; }
    finally { if (state.inFlight?.promise === promise) state.inFlight = undefined; if (!state.inFlight && state.lastSuccessStrength < 0 && this.states.get(hostId) === state) this.states.delete(hostId); }
  }
  clear = (id: number) => { const n = posInt(id); if (n) this.states.delete(n); };
  clearAll = () => this.states.clear();
  size = () => this.states.size;
}
export const agentRuntimeRecoveryCoordinator = new AgentRuntimeRecoveryCoordinator();
export const runAgentRuntimeRecovery = (hostId: number, opts: AgentRuntimeRecoveryOptions, task: () => Promise<void> | void) => agentRuntimeRecoveryCoordinator.run(hostId, opts, task);
const normOccPort = (v: unknown) => { const n = typeof v === "number" ? v : typeof v === "string" && /^\d+$/.test(v.trim()) ? Number(v.trim()) : 0; return Number.isInteger(n) && n >= 1 && n <= 65_535 ? n : 0; };
const sanitizePorts = (raw: unknown) => { if (!Array.isArray(raw) || !raw.length) return []; const u = new Set<number>(); for (let i = 0; i < Math.min(raw.length, 65_536); i++) { const p = normOccPort(raw[i]); if (p) u.add(p); } return u.size ? [...u].sort((a, b) => a - b).slice(0, 8_192) : []; };
export const pruneHostOccupiedPorts = (now = Date.now(), ttlMs = OCC_TTL_MS) => pruneMapEntries(occupiedSnapshots, (e) => now - e.updatedAt >= Math.max(1, Number(ttlMs) || OCC_TTL_MS));
const freshOcc = (idVal: unknown, now = Date.now(), ttlMs = OCC_TTL_MS) => { const id = posInt(idVal), e = id ? occupiedSnapshots.get(id) : undefined; return !e || now - e.updatedAt >= Math.max(1, Number(ttlMs) || OCC_TTL_MS) ? (e && occupiedSnapshots.delete(id), null) : e; };
export function updateHostOccupiedPorts(idVal: unknown, raw: unknown, now = Date.now()) {
  const id = posInt(idVal); if (!id || !isObj(raw)) return null;
  maybePeriodicPrune("occ", now, () => pruneHostOccupiedPorts(now));
  const tcp = sanitizePorts(raw.tcp), udp = sanitizePorts(raw.udp);
  setBoundedMapValue(occupiedSnapshots, id, { tcp, udp, tcpSet: new Set(tcp), udpSet: new Set(udp), updatedAt: now }, 5_000);
  return { tcp: [...tcp], udp: [...udp], updatedAt: now };
}
export function getHostExternallyOccupiedPorts(id: unknown, protocol?: unknown, now = Date.now(), ttlMs = OCC_TTL_MS): Set<number> {
  const e = freshOcc(id, now, ttlMs); if (!e) return new Set();
  const n = normalizeForwardRuleProtocol(protocol, "both"); return new Set(n === "tcp" ? e.tcp : n === "udp" ? e.udp : [...e.tcp, ...e.udp]);
}
export function isHostPortExternallyOccupied(id: unknown, portVal: unknown, protocol?: unknown, now = Date.now(), ttlMs = OCC_TTL_MS): boolean {
  const p = normOccPort(portVal), e = p ? freshOcc(id, now, ttlMs) : null; if (!e) return false;
  const n = normalizeForwardRuleProtocol(protocol, "both"); return n === "tcp" ? e.tcpSet.has(p) : n === "udp" ? e.udpSet.has(p) : e.tcpSet.has(p) || e.udpSet.has(p);
}
export const clearHostOccupiedPorts = (idVal: unknown) => { const id = posInt(idVal); return !!id && occupiedSnapshots.delete(id); };
export const clearAllHostOccupiedPorts = () => { occupiedSnapshots.clear(); pruneTimers.occ = 0; };
type NetSample = { recordedAt: number; uptime: number; networkIn: number; networkOut: number };
export class HostNetworkLive {
  private readonly hosts = new Map<number, { latest: NetSample; previous?: NetSample; bootId: string }>();
  constructor(private readonly now = Date.now, private readonly maxHosts = 4096) {}
  clear = () => this.hosts.clear();
  size = () => this.hosts.size;
  record(hostId: number, raw: any, bootId = "") {
    if (!posInt(hostId) || !raw) return false;
    const vals = [raw.networkIn, raw.networkOut, raw.uptime];
    if (vals.some((v) => v == null || v === "" || !Number.isFinite(Number(v)) || Number(v) < 0)) return false;
    const nowMs = this.now(), normBoot = String(bootId || "").slice(0, 128), sample: NetSample = { networkIn: Number(vals[0]), networkOut: Number(vals[1]), uptime: Number(vals[2]), recordedAt: nowMs };
    const entry = this.hosts.get(hostId), reboot = !!entry && !!normBoot && !!entry.bootId && normBoot !== entry.bootId;
    if (entry && !reboot && sample.uptime < entry.latest.uptime) return false;
    this.hosts.delete(hostId); this.hosts.set(hostId, { latest: sample, previous: entry && !reboot ? (sample.uptime === entry.latest.uptime ? entry.previous : entry.latest) : undefined, bootId: normBoot || entry?.bootId || "" });
    if (this.hosts.size > this.maxHosts) { pruneMapEntries(this.hosts, (e) => nowMs - e.latest.recordedAt > HOST_NETWORK_SAMPLE_MAX_AGE_MS); while (this.hosts.size > this.maxHosts) { const o = this.hosts.keys().next().value; if (o === undefined) break; this.hosts.delete(o); } }
    return true;
  }
  snapshots(hostId: number) {
    const e = this.hosts.get(hostId); if (!e || Math.abs(this.now() - e.latest.recordedAt) > HOST_NETWORK_SAMPLE_MAX_AGE_MS) { if (e) this.hosts.delete(hostId); return null; }
    return [e.latest, e.previous].filter((s): s is NetSample => !!s).map((s, i) => ({ ...s, hostId, id: 0, rn: i + 1, recordedAt: new Date(s.recordedAt) }));
  }
  merge<T extends { hostId?: unknown; recordedAt?: unknown }>(row: T): T {
    const samples = this.snapshots(Number(row.hostId)); if (!samples) return row;
    const [latest, previous] = samples, storedAt = new Date(row.recordedAt as any).getTime();
    if (Number.isFinite(storedAt) && storedAt > latest.recordedAt.getTime()) return row;
    const speed = hostNetworkSpeed(latest, previous, { now: this.now() });
    return { ...row, networkIn: latest.networkIn, networkOut: latest.networkOut, uptime: latest.uptime, networkRecordedAt: latest.recordedAt, networkSpeedIn: speed.in, networkSpeedOut: speed.out };
  }
}
export const hostNetworkLive = new HostNetworkLive();
var desiredStateInvalidator: ((hostId: number) => void) | undefined;
export function registerDesiredStateInvalidator(fn: (hostId: number) => void) { desiredStateInvalidator = fn; }
registerDatabaseCloseHook(() => { seenAtMap.clear(); inventories.clear(); loggedInventories.clear(); connSnapshots.clear(); pruneTimers.tool = pruneTimers.conn = 0; agentFastLivenessTracker.clear(); agentRuntimeRecoveryCoordinator.clearAll(); hostNetworkLive.clear(); });
export async function refreshAgentsAffectedByHostAddress(hostId: number, reason: string) {
  const affected = new Set<number>([posInt(hostId)].filter(Boolean));
  for (const ids of await Promise.all(((await db.getTunnelsByHost(Number(hostId))) as any[]).map((t) => db.resolveTunnelAffectedHostIds(t)))) for (const hid of ids) affected.add(hid);
  for (const hid of affected) {
    desiredStateInvalidator?.(hid);
    pushAgentRefresh(hid, reason, { urgent: true });
  }
}
export async function refreshHostAddressRuntime(hostId: number, previousHost: any, reason: string) { await db.syncForwardChainsForHost(hostId, previousHost); await db.syncTunnelsForHostAddress(hostId, previousHost); await db.resetAgentRuntimeStateForHost(hostId); clearTunnelRuntimeStatusForHost(hostId); await refreshAgentsAffectedByHostAddress(hostId, reason); }
export async function handleHostAddressChanged(hostId: number, _cur: any, prev: any, reason: string, opts: { forceRuntimeRefresh?: boolean; retryDdnsFailures?: boolean } = {}) { if (opts.forceRuntimeRefresh || !String(prev?.entryIp || "").trim()) await refreshHostAddressRuntime(hostId, prev, reason); }
