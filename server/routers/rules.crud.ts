import { protectedProcedure, router } from "../_core/trpc";
import { z } from "zod";
import { TRPCError } from "@trpc/server";
import { FORWARD_TYPES, JUSTFORWARD_TCP_MODES, isJustForwardTunnelProtocol, justForwardTunnelTcpMode, normalizeJustForwardTcpMode } from "../../shared/forwardTypes";
import { missingPortForwardToolMessage, portForwardToolPreflight } from "../portForwardToolPreflight";
import { assertRuleWritable, isAdminManagedRule } from "../../shared/ruleLimits";
import { JUSTFORWARD_BASE_AGENT_VERSION, supportsAgentFeature } from "../agentRouteUtils";
import { assertNoDirectSelfForwardLoop } from "../directForwardLoop";
import { reconcileRuleLimits } from "../ruleLimits";
import * as db from "../db";
import { pushAgentRefresh } from "../agentEvents";
import { pushTunnelEndpointRefresh, requireHostUseAccess, requireTunnelUseOrTrafficBillingAccess } from "./helpers";
import { requireRuleProtocolEnabled } from "../forwardProtocolSettings";
import { combineHostPortPolicyWithRange, combinePortPolicies, isPortAllowedByPolicy, pickAvailablePort, portPolicyErrorMessage, portPolicyFrom } from "../portPolicy";
import { assertSafeOutboundHost } from "../ssrf";
import { releaseHostPortReservations, reserveAvailableHostPort, reserveSpecificHostPort, reservedHostPorts, tryReserveHostPort, type HostPortReservation } from "../portReservations";
import { ensureTunnelListenerPortPolicy, reserveTunnelExitPort, tunnelRuleNeedsExitPort, usesSharedGostTunnelListener, usesSharedTunnelPrimaryListener } from "../repositories/tunnelRepository";
import { rowBool as dbBool, uniquePositiveIds } from "../repositories/repositoryUtils";
import { isRealmTunnelMode, realmTunnelSupportsUdp } from "../realmTunnelProtocol";
import { withKeyedTaskLock } from "../keyedTaskLock";
import { mapWithConcurrency } from "../asyncPool";
import { reserveRuleCreateQuota, type RuleQuotaReservation } from "../ruleQuotaReservations";
import { resolveRuleOperationOwner } from "../ruleOperationOwner";

const forwardTypeSchema = z.enum(FORWARD_TYPES), justforwardTcpModeSchema = z.enum(JUSTFORWARD_TCP_MODES), protocolSchema = z.enum(["tcp", "udp", "both"]), failoverStrategySchema = z.enum(["fallback", "round_robin", "random", "ip_hash"]);
const targetHostSchema = z.string().min(1).max(253).refine((v) => /^[a-zA-Z0-9]([a-zA-Z0-9\-_.]*[a-zA-Z0-9])?$|^[a-fA-F0-9:.]+$/.test(v.trim()), "请输入有效的 IP 地址或域名");
const strictFailoverTargetSchema = z.object({ targetIp: targetHostSchema, targetPort: z.number().int().min(1).max(65535) });
const MAX_FAILOVER_TARGETS = 20, MAIN_BACKUP_MODES = new Set(["tls", "wss", "tcp", "mtls", "mwss", "mtcp", "realm_tls", "realm_wss", "realm_ws", "realm_tcp", "jf_sockmap", "jf_tc_l4"]);
const isMainBackupMode = (m: unknown) => MAIN_BACKUP_MODES.has(String(m || "").toLowerCase());
const ENABLE_CLEAR = { disabledByUser: false, disabledByTunnel: false, disabledByGroup: false, protocolBlockReason: null } as const, DIRECT_GOST_RESET = { gostMode: "direct", gostRelayHost: null, gostRelayPort: null } as const;
const NO_BLOCKS = { blockHttp: false, blockSocks: false, blockTls: false } as const, NO_GROUP = { forwardGroupId: null, forwardGroupRuleId: null, forwardGroupMemberId: null, isForwardGroupTemplate: false } as const;
const FAILOVER_KEYS = ["failoverEnabled", "failoverStrategy", "failoverTargets", "failoverSeconds", "recoverSeconds", "autoFailback"] as const;
const PROXY_KEYS = ["proxyProtocolReceive", "proxyProtocolSend", "proxyProtocolExitReceive", "proxyProtocolExitSend", "proxyProtocolVersion"] as const, TRANSPORT_KEYS = ["tcpFastOpen", "zeroCopy", "udpOverTcp", "udpOverTcpPort"] as const;
const TEMPLATE_WATCHED = ["rateLimitMbps", "sourcePort", "targetIp", "targetPort", "forwardType", "justforwardTcpMode", "protocol", ...PROXY_KEYS, ...TRANSPORT_KEYS, ...FAILOVER_KEYS] as const;
const DIRECT_WATCHED = [...TEMPLATE_WATCHED, "gostMode", "gostRelayHost", "gostRelayPort", "tunnelId", "tunnelExitPort", "hostId"] as const;
const FAILOVER_HOT = new Set(["targetIp", "targetPort", "failoverStrategy", "failoverTargets", "failoverSeconds", "recoverSeconds", "autoFailback"]);
const ruleLimitShape = { rateLimitMbps: z.number().int().min(0).max(1_000_000).optional(), trafficLimit: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER).optional(), trafficMode: z.enum(["outbound", "both", "max"]).optional(), createdAt: z.coerce.date().optional(), expiresAt: z.coerce.date().nullable().optional() };
const ruleLimitPatch = (i: Record<string, any>) => Object.fromEntries([...Object.keys(ruleLimitShape), "adminManaged"].filter((k) => i[k] !== undefined).map((k) => [k, i[k]]));
const hasRuleLimitInput = (i: Record<string, any>) => Object.keys(ruleLimitShape).some((k) => i[k] !== undefined);
const validateRuleLimitInput = (role: string, i: Record<string, any>, existing?: Record<string, any>) => {
  if (hasRuleLimitInput(i) && role !== "admin") throw new Error("仅管理员可修改单条规则的限额和有效期");
  const createdAt = i.createdAt ?? existing?.createdAt ?? new Date(), expiresAt = i.expiresAt !== undefined ? i.expiresAt : existing?.expiresAt;
  if (expiresAt && new Date(expiresAt).getTime() <= new Date(createdAt).getTime()) throw new Error("到期时间必须晚于创建时间");
};
async function validateRuleRateLimitTargets(rule: Record<string, any>) {
  if (!(Number(rule.rateLimitMbps) > 0)) return;
  let hostIds: number[] = [];
  if (rule.forwardGroupId) hostIds = await db.getForwardGroupRuleEntryHostIds(Number(rule.forwardGroupId));
  else if (rule.tunnelId) { const t = await db.getTunnelById(Number(rule.tunnelId)); hostIds = t?.entryGroupId ? await db.getForwardGroupRuleEntryHostIds(Number(t.entryGroupId)) : t ? [Number(t.entryHostId)] : []; }
  else if (rule.hostId) hostIds = [Number(rule.hostId)];
  const uniqIds = Array.from(new Set(hostIds.filter((id) => Number.isInteger(id) && id > 0)));
  const hostById = new Map<number, any>((uniqIds.length ? await db.getHostsByIds(uniqIds) as any[] : []).map((h) => [Number(h.id), h]));
  for (const id of uniqIds) if (!supportsAgentFeature(hostById.get(id)?.agentVersion, "2.2.187", JUSTFORWARD_BASE_AGENT_VERSION)) throw new Error(`单条规则限速需要入口 Agent ${JUSTFORWARD_BASE_AGENT_VERSION} 或以上，请先升级 Agent`);
}
const commonRuleOptionalShape = {
  hostId: z.number().optional(), justforwardTcpMode: justforwardTcpModeSchema.optional(), gostRelayHost: z.string().max(128).nullable().optional(), gostRelayPort: z.number().int().min(1).max(65535).nullable().optional(),
  tunnelId: z.number().nullable().optional(), forwardGroupId: z.number().nullable().optional(), blockHttp: z.boolean().optional(), blockSocks: z.boolean().optional(), blockTls: z.boolean().optional(),
  failoverEnabled: z.boolean().optional(), failoverStrategy: failoverStrategySchema.optional(),
  failoverTargets: z.array(z.object({ targetIp: z.string().max(253).optional().default(""), targetPort: z.number().int().min(0).max(65535).optional().default(0) })).max(MAX_FAILOVER_TARGETS).optional(),
  failoverSeconds: z.number().int().min(10).max(3600).optional(), recoverSeconds: z.number().int().min(10).max(3600).optional(), autoFailback: z.boolean().optional(),
  proxyProtocolReceive: z.boolean().optional(), proxyProtocolSend: z.boolean().optional(), proxyProtocolExitReceive: z.boolean().optional(), proxyProtocolExitSend: z.boolean().optional(), proxyProtocolVersion: z.union([z.literal(1), z.literal(2)]).optional(),
  tcpFastOpen: z.boolean().optional(), zeroCopy: z.boolean().optional(), udpOverTcp: z.boolean().optional(), udpOverTcpPort: z.number().int().min(0).max(65535).nullable().optional(),
} as const;
const mergeDefined = (b: Record<string, any>, p: Record<string, any>) => ({ ...b, ...Object.fromEntries(Object.entries(p).filter(([, v]) => v !== undefined)) });
const hasAnyKey = (o: Record<string, unknown>, keys: readonly string[]) => keys.some((k) => o[k] !== undefined);
const stripBlocks = (o: Record<string, any>) => { delete o.blockHttp; delete o.blockSocks; delete o.blockTls; };
const resolveEffectiveTunnelProtocol = <T extends string>(t: any, p: T): T | "tcp" => { if (t && isRealmTunnelMode(t.mode) && !realmTunnelSupportsUdp(t.mode)) { if (p === "udp") throw new Error("Realm TLS/WS/WSS 加密隧道仅支持 TCP 协议（如需转发 UDP 请选择 Realm TCP 或 GOST 隧道）"); return "tcp"; } return p; };
const resolveDirectRouteSelection = (rule: any, i: { forwardType?: string; tunnelId?: number | null }) => { const raw = i.forwardType ?? rule.forwardType, nextForwardType = raw === "realm" && i.forwardType === undefined && Number(rule?.tunnelId || 0) > 0 ? "gost" : raw; return { nextForwardType, nextTunnelId: Number((nextForwardType === "gost" ? (i.tunnelId !== undefined ? i.tunnelId : rule.tunnelId) : null) || 0) || null }; };
const stopAndRefreshTunnel = async (tid: number, reason: string, tunnel?: any, opts?: { urgent?: boolean }) => { const t = tunnel ?? await db.getTunnelById(tid); await db.updateTunnel(tid, { isRunning: false } as any); if (t) await pushTunnelEndpointRefresh(t, reason, opts); return t; };
const requireOwnedEditableRule = async (actor: { id: number; role: string }, ruleId: number, groupChildMsg: string) => {
  const rule = await db.getForwardRuleById(ruleId);
  if (!rule || dbBool((rule as any).pendingDelete)) throw new TRPCError({ code: "NOT_FOUND", message: "规则不存在或已删除" });
  if (actor.role !== "admin" && rule.userId !== actor.id) throw new TRPCError({ code: "FORBIDDEN", message: "无权操作此规则" });
  assertRuleWritable(actor, rule);
  if ((rule as any).forwardGroupRuleId) throw new Error(groupChildMsg);
  return rule;
};
const requireForwardAccessReady = async (uid: number) => { const c = await db.ensureUserForwardAccessReady(uid); if (!c.allowed) throw new Error(c.message || "转发权限已暂停，请联系管理员"); return c.user || await db.getUserById(uid); };
const requireNonAdminActiveOwner = async (uid: number, expiredMsg: string) => { const owner = await requireForwardAccessReady(uid); if (owner?.expiresAt && new Date(owner.expiresAt) <= new Date()) throw new Error(expiredMsg); return owner; };
const assertGroupAccess = async (ctx: { user: { id: number; role: string } }, gid: number, checkEnabled = false, expiredMsg = "") => {
  if (ctx.user.role === "admin") return;
  if (!await db.getForwardGroupById(gid)) throw new Error("端口转发不存在");
  if (!await db.checkUserForwardGroupPermission(ctx.user.id, gid)) throw new Error("无权使用该端口转发");
  if (checkEnabled) await requireNonAdminActiveOwner(ctx.user.id, expiredMsg);
};
const assertNoGroupSelfLoop = async (gid: number, sp: number, tip: string, tp: number) => {
  const hids = Array.from(new Set(await db.getForwardGroupRuleEntryHostIds(gid)));
  const hostById = new Map<number, any>((hids.length ? await db.getHostsByIds(hids) as any[] : []).map((h) => [Number(h.id), h]));
  for (const hid of hids) assertNoDirectSelfForwardLoop({ host: hostById.get(hid), sourcePort: sp, targetIp: tip, targetPort: tp, tunnelId: null });
};
const reserveQuotaIfNonAdmin = (actor: { id: number; role: string }, user: any) => actor.role === "admin" ? Promise.resolve(null) : reserveRuleCreateQuota({ userId: actor.id, maxRules: Number(user?.maxRules || 0), maxPorts: Number(user?.maxPorts || 0), getRuleCount: () => db.getUserRuleCount(actor.id), getPortCount: () => db.getUserPortCount(actor.id) });
const assertNoExitProxy = (i: { proxyProtocolExitReceive?: boolean; proxyProtocolExitSend?: boolean }) => { if (i.proxyProtocolExitReceive === true || i.proxyProtocolExitSend === true) throw new TRPCError({ code: "BAD_REQUEST", message: "隧道出口独立 PROXY Protocol 已不支持，请使用入口或转发端 PROXY Protocol 配置" }); };
const assertRuleTargetAllowed = async (actor: { role: string }, targetIp: string | null | undefined, failoverTargets?: Array<{ targetIp?: string; targetPort?: number }>) => {
  if (actor.role === "admin" || (await db.getSetting("allowPrivateRuleTargets")) === "true") return;
  try {
    if (targetIp?.trim()) await assertSafeOutboundHost(targetIp.trim(), { allowPrivate: false, purpose: "转发目标地址" });
    for (const item of failoverTargets || []) if (item?.targetIp?.trim()) await assertSafeOutboundHost(item.targetIp.trim(), { allowPrivate: false, purpose: "备选转发目标地址" });
  } catch (err) { throw new TRPCError({ code: "BAD_REQUEST", message: err instanceof Error ? err.message : "不允许转发到内网或保留目标地址" }); }
};
const requireForwardTypeAllowed = (actor: { role: string; allowedForwardTypes?: string | null }, ft: string) => { if (actor.role !== "admin" && actor.allowedForwardTypes != null && !new Set(actor.allowedForwardTypes.split(",").map((v) => v.trim()).filter(Boolean)).has(ft)) throw new Error(`您没有使用 ${ft} 转发方式的权限，请联系管理员`); };
const parseFailoverTargets = (raw: unknown) => { if (!raw || typeof raw !== "string") return []; try { const p = JSON.parse(raw); return Array.isArray(p) ? p.map((t) => ({ targetIp: String(t?.targetIp || "").trim(), targetPort: Number(t?.targetPort) })).filter((t) => t.targetIp && t.targetPort >= 1 && t.targetPort <= 65535).slice(0, MAX_FAILOVER_TARGETS) : []; } catch { return []; } };

export function normalizeFailoverInput(input: { failoverEnabled?: boolean; failoverStrategy?: z.infer<typeof failoverStrategySchema>; failoverTargets?: Array<{ targetIp?: string; targetPort?: number }>; failoverSeconds?: number; recoverSeconds?: number; autoFailback?: boolean }, _protocol?: string | null) {
  const enabled = !!input.failoverEnabled, targets: Array<{ targetIp: string; targetPort: number }> = [];
  if (enabled) {
    for (const t of input.failoverTargets || []) {
      const targetIp = String(t.targetIp || "").trim(), targetPort = Number(t.targetPort || 0);
      if (!targetIp && !targetPort) continue;
      if (!targetIp || !targetPort) throw new Error("远程地址需要同时填写地址和端口");
      const p = strictFailoverTargetSchema.safeParse({ targetIp, targetPort });
      if (!p.success) throw new Error("远程地址或端口格式不正确");
      targets.push(p.data); if (targets.length >= MAX_FAILOVER_TARGETS) break;
    }
    if (!targets.length) throw new Error("多地址负载模式至少需要配置 2 个远程地址");
  }
  return { failoverEnabled: enabled, failoverStrategy: input.failoverStrategy || "fallback", failoverTargets: enabled ? JSON.stringify(targets) : null, failoverSeconds: input.failoverSeconds ?? 60, recoverSeconds: input.recoverSeconds ?? 120, autoFailback: input.autoFailback ?? true };
}
export function normalizeProxyProtocolInput(i: { proxyProtocolReceive?: boolean; proxyProtocolSend?: boolean; proxyProtocolExitReceive?: boolean; proxyProtocolExitSend?: boolean; proxyProtocolVersion?: number; failoverEnabled?: boolean; justforwardTcpMode?: unknown }, protocol?: string | null, forwardType?: string | null, isForwardChain?: boolean, o?: { clearUnsupported?: boolean; tunnelRoute?: boolean }) {
  const protoOk = !protocol || protocol === "tcp" || protocol === "both", typeOk = forwardType === "gost" || forwardType === "realm" || forwardType === "justforward", canBase = !isForwardChain && protoOk;
  const receive = canBase && typeOk && dbBool(i.proxyProtocolReceive), send = canBase && typeOk && dbBool(i.proxyProtocolSend);
  const canExit = canBase && !!o?.tunnelRoute && forwardType === "gost", exitReceive = canExit && dbBool(i.proxyProtocolExitReceive), exitSend = canExit && dbBool(i.proxyProtocolExitSend);
  const empty = { proxyProtocolReceive: false, proxyProtocolSend: false, proxyProtocolExitReceive: false, proxyProtocolExitSend: false, proxyProtocolVersion: 1 };
  if (!receive && !send && !exitReceive && !exitSend) {
    if (o?.clearUnsupported || !(dbBool(i.proxyProtocolReceive) || dbBool(i.proxyProtocolSend) || dbBool(i.proxyProtocolExitReceive) || dbBool(i.proxyProtocolExitSend))) return empty;
    if (!protoOk) throw new Error("PROXY Protocol 仅支持 TCP 协议");
    if (!typeOk) throw new Error("PROXY Protocol 仅支持 JustForward、GOST 与 Realm 转发");
    return empty;
  }
  return { proxyProtocolReceive: receive, proxyProtocolSend: send, proxyProtocolExitReceive: exitReceive, proxyProtocolExitSend: exitSend, proxyProtocolVersion: Number(i.proxyProtocolVersion) === 2 ? 2 : 1 };
}
export function assertJustForwardRuleConstraints(o: { host: any; forwardType: string; justforwardTcpMode?: unknown; protocol?: string | null; targetIp?: string | null; failoverEnabled?: boolean; failoverTargets?: unknown; isEnabled?: boolean; proxyProtocolReceive?: boolean; proxyProtocolSend?: boolean; blockHttp?: boolean; blockSocks?: boolean; blockTls?: boolean }) {
  if (o.forwardType !== "justforward") return;
  if (o.isEnabled !== false && o.host) {
    const msg = missingPortForwardToolMessage(portForwardToolPreflight([o.host], "justforward"), "justforward");
    if (msg) throw new Error(msg);
  }
}
export function normalizeTransportTuningInput(i: { tcpFastOpen?: boolean; zeroCopy?: boolean; udpOverTcp?: boolean; udpOverTcpPort?: number | null }, protocol?: string | null, forwardType?: string | null, isForwardChain?: boolean, o?: { clearUnsupported?: boolean; tunnelRoute?: boolean; justforwardTunnel?: boolean }) {
  const tcpOk = !protocol || protocol === "tcp" || protocol === "both", udpOk = protocol === "udp" || protocol === "both", canJf = !isForwardChain && forwardType === "gost" && !!o?.tunnelRoute && !!o?.justforwardTunnel;
  const tcpFastOpen = canJf && tcpOk && dbBool(i.tcpFastOpen), udpOverTcp = canJf && udpOk && dbBool(i.udpOverTcp);
  if (dbBool(i.udpOverTcp) && !(canJf && udpOk) && !o?.clearUnsupported) throw new Error(!udpOk ? "UDP 混淆仅支持 UDP 或 TCP+UDP 规则" : "UDP 混淆仅支持 JustForward 自定义加密隧道的 UDP/TCP+UDP 规则");
  if (!tcpFastOpen && !udpOverTcp && !o?.clearUnsupported) {
    if ((dbBool(i.tcpFastOpen) || dbBool(i.zeroCopy)) && !tcpOk) throw new Error("TCP Fast Open 和 zero-copy 仅支持 TCP 协议");
    if (dbBool(i.tcpFastOpen) && !(canJf && tcpOk)) throw new Error("当前转发方式不支持 TCP Fast Open");
    if (dbBool(i.zeroCopy)) throw new Error("当前转发方式不支持 zero-copy");
  }
  return { tcpFastOpen, zeroCopy: false, udpOverTcp, udpOverTcpPort: null };
}
export function requireMainBackupAllowed(o: { enabled?: boolean; protocol?: string | null; forwardType?: string | null; tunnelId?: number | null; tunnelMode?: string | null; isTunnelRoute?: boolean; isPortForwardGroup?: boolean; isAdmin: boolean }) {
  if (!o.enabled) return;
  if (o.isTunnelRoute || Number(o.tunnelId || 0) > 0) { if (o.tunnelMode !== undefined && !isMainBackupMode(o.tunnelMode)) throw new Error("当前隧道协议不支持多远程地址负载"); return; }
  if (o.forwardType !== "gost" && o.forwardType !== "realm" && o.forwardType !== "justforward") throw new Error("iptables / nftables / socat 仅支持单个远程地址，多地址负载请使用 JustForward、GOST / Realm 端口转发或隧道转发");
}
const tunnelRuntimeOpts = (t: any) => !t ? {} : { proxyProtocolReceive: dbBool(t.proxyProtocolReceive), proxyProtocolSend: dbBool(t.proxyProtocolSend), proxyProtocolExitReceive: dbBool(t.proxyProtocolExitReceive), proxyProtocolExitSend: dbBool(t.proxyProtocolExitSend), proxyProtocolVersion: Number(t.proxyProtocolVersion) === 2 ? 2 : 1, tcpFastOpen: dbBool(t.tcpFastOpen), zeroCopy: false, udpOverTcp: dbBool(t.udpOverTcp), udpOverTcpPort: null };
const buildRuntimeOpts = (src: any, proto: string, fwdType: string, isChain: boolean, o: { tunnelRoute: boolean; clearUnsupported: boolean; justforwardTunnel?: boolean }) => ({
  ...normalizeProxyProtocolInput(src, proto, fwdType, isChain, { tunnelRoute: o.tunnelRoute, clearUnsupported: o.clearUnsupported }),
  ...normalizeTransportTuningInput(src, proto, fwdType, isChain, { tunnelRoute: o.tunnelRoute, clearUnsupported: o.clearUnsupported, justforwardTunnel: !!o.justforwardTunnel }),
});
const buildFailoverPatch = (enabled: boolean, reset: boolean, i: any, rule: any, proto: string) => normalizeFailoverInput({
  failoverEnabled: enabled, failoverStrategy: reset ? "fallback" : i.failoverStrategy ?? rule?.failoverStrategy ?? "fallback",
  failoverTargets: enabled && !reset ? (i.failoverTargets ?? parseFailoverTargets(rule?.failoverTargets)) : [],
  failoverSeconds: reset ? 60 : i.failoverSeconds ?? rule?.failoverSeconds, recoverSeconds: reset ? 120 : i.recoverSeconds ?? rule?.recoverSeconds, autoFailback: reset ? true : i.autoFailback ?? rule?.autoFailback,
}, proto);
const lockedForwardTypeForGroup = (g: any, fb: unknown = "iptables") => String(g?.groupMode || "failover") !== "chain" && String(g?.groupType || "host") === "tunnel" ? ("gost" as const) : (forwardTypeSchema.safeParse(String(g?.forwardType || fb || "")).data ?? "iptables");
async function groupTunnelsSupportMainBackup(g: any) {
  const members = (Array.isArray(g?.members) ? g.members : []).filter((m: any) => dbBool(m?.isEnabled, true) && Number(m?.tunnelId || 0) > 0);
  if (!members.length) return false;
  const tids = uniquePositiveIds(members.map((m: any) => m.tunnelId));
  const tunnelById = new Map<number, any>((tids.length ? await db.getTunnelsByIds(tids) as any[] : []).map((t) => [Number(t.id), t]));
  for (const m of members) if (!isMainBackupMode(tunnelById.get(Number(m.tunnelId))?.mode)) return false;
  return true;
}
function isFailoverHotUpdate(i: Record<string, unknown>, rule: any, nextHid: number, nextTid: number | null) {
  const watched = ["sourcePort", "targetIp", "targetPort", "forwardType", "protocol", "gostMode", "gostRelayHost", "gostRelayPort", "tunnelId", "tunnelExitPort", "hostId", ...FAILOVER_KEYS];
  const changed = watched.filter((f) => i[f] !== undefined && i[f] !== rule?.[f]);
  if (!changed.length || !dbBool(rule?.isEnabled) || !dbBool(rule?.isRunning) || !dbBool(rule?.failoverEnabled) || i.failoverEnabled === false || String(i.forwardType ?? rule.forwardType) !== "gost" || String(i.protocol ?? rule.protocol) !== "tcp") return false;
  return nextHid === Number(rule.hostId) && Number(nextTid || 0) === Number(rule.tunnelId || 0) && changed.every((f) => FAILOVER_HOT.has(f));
}
async function reservePortOnHosts(hostIds: number[], port: number, protocol: string, isUsed: (hid: number, p: number) => Promise<boolean>, existingHeld?: HostPortReservation[]) {
  const added: HostPortReservation[] = [];
  try {
    for (const hid of uniquePositiveIds(hostIds)) {
      if (existingHeld?.some((r) => r.hostId === hid && r.port === port && r.protocol === protocol)) continue;
      const r = await reserveSpecificHostPort({ hostId: hid, port, protocol, isUsed: (p) => isUsed(hid, p) });
      if (!r) { releaseHostPortReservations(added); return null; }
      added.push(r);
    }
    existingHeld?.push(...added); return added;
  } catch (err) { releaseHostPortReservations(added); throw err; }
}
async function acquireRuleTunnelExitPort(tunnel: any, o: { ruleId: number; isEnabled: boolean; currentPort?: number; excludeRuleIds?: number[]; noListenerMsg?: string; noPortMsg?: string }) {
  const exit = await db.getHostById(tunnel.exitHostId), sharedPrimary = usesSharedTunnelPrimaryListener(tunnel);
  const repair = sharedPrimary ? await ensureTunnelListenerPortPolicy(tunnel, { hostId: Number(tunnel.exitHostId), syncSharedPrimaryRule: true }) : null;
  if (sharedPrimary && !repair) throw new Error(o.noListenerMsg || "出口 Agent 已无可用隧道监听端口");
  let res: HostPortReservation | null = repair?.reservation ?? null;
  try {
    let sharedPort: number | null = null;
    const tid = Number(tunnel?.id || 0), lp = Number(tunnel?.listenPort || 0);
    if (sharedPrimary && tid > 0 && lp > 0 && (usesSharedGostTunnelListener(tunnel) || dbBool(o.isEnabled, true))) {
      if (usesSharedGostTunnelListener(tunnel)) sharedPort = lp;
      else {
        const activeIds = uniquePositiveIds(((await db.getForwardRulesByTunnel(tid)) as any[]).filter((c) => c && !dbBool(c.isForwardGroupTemplate) && !dbBool(c.pendingDelete) && dbBool(c.isEnabled) && String(c.forwardType || "").trim().toLowerCase() === "gost" && (!o.ruleId || Number(c.id) !== o.ruleId)).map((c) => c.id));
        sharedPort = (o.ruleId > 0 ? Math.min(...activeIds, o.ruleId) === o.ruleId : !activeIds.length) ? lp : null;
      }
    }
    if (!(repair?.reservation && Number(sharedPort || 0) === repair.port)) { res?.release(); res = null; }
    res ??= await reserveTunnelExitPort({ hostId: Number(tunnel.exitHostId), preferredStart: (exit as any)?.portRangeStart, preferredEnd: (exit as any)?.portRangeEnd, currentPort: sharedPort ?? (o.currentPort || 0), excludeRuleIds: o.excludeRuleIds, allowSameTunnelListener: Number(sharedPort || 0) > 0, excludeTunnelId: Number(tunnel.id), protocol: "both" });
    if (!res) throw new Error(o.noPortMsg || "出口 Agent 已无可用隧道端口");
    return { port: res.port, reservation: res };
  } catch (err) { res?.release(); throw err; }
}
async function reserveForwardGroupEntryPort(gid: number, proto: string, o: { requestedPort?: number; excludeTemplateRuleId?: number; excludeRuleIds?: number[] } = {}) {
  const entryHostIds = await db.getForwardGroupRuleEntryHostIds(gid), checkUsed = (hid: number, p: number) => o.excludeRuleIds ? db.isPortUsedOnHost(hid, p, o.excludeRuleIds, proto, undefined, false) : db.isPortUsedOnHost(hid, p, undefined, proto);
  const reqPort = Number(o.requestedPort || 0);
  if (reqPort > 0) { const list = await reservePortOnHosts(entryHostIds, reqPort, proto, checkUsed); if (!list) throw new Error(`入口 Agent 端口 ${reqPort} 已被占用或正在分配`); return { port: reqPort, reservations: list }; }
  const unavailable = new Set(entryHostIds.flatMap((hid) => reservedHostPorts(hid, proto)));
  for (let i = 0; i < 256; i++) {
    const cand = await db.findAvailableForwardGroupPort(gid, o.excludeTemplateRuleId, null, proto, unavailable);
    if (!cand) break;
    unavailable.add(cand);
    const list = await reservePortOnHosts(entryHostIds, cand, proto, checkUsed);
    if (list) return { port: cand, reservations: list };
  }
  throw new Error("转发组入口端口区间内已无可用端口");
}
async function reserveRandomEntryPortForHosts(o: { hostId: number; entryHostIds: number[]; entryHosts?: any[]; rangeStart?: number | null; rangeEnd?: number | null; protocol: string; excludeRuleIds?: number[]; excludeRuleExitPorts?: boolean; maxAttempts?: number; singleErrMsg: string; multiErrMsg: string }) {
  if (o.entryHostIds.length <= 1) {
    const r = await reserveAvailableHostPort({ hostId: o.hostId, protocol: o.protocol, maxAttempts: o.maxAttempts, findPort: (reserved) => db.findAvailablePort(o.hostId, o.rangeStart, o.rangeEnd, o.protocol, reserved, o.excludeRuleIds || [], []), isUsed: (p) => o.excludeRuleExitPorts === false ? db.isPortUsedOnHost(o.hostId, p, o.excludeRuleIds, o.protocol, undefined, false) : db.isPortUsedOnHost(o.hostId, p, o.excludeRuleIds, o.protocol) });
    if (!r) throw new Error(o.singleErrMsg);
    return { port: r.port, reservations: [r] };
  }
  const hosts = o.entryHosts ?? await db.getHostsByIds(o.entryHostIds), excludeIds = o.excludeRuleIds || [], policy = combinePortPolicies(...hosts.map((h) => combineHostPortPolicyWithRange(h as any, o.rangeStart, o.rangeEnd)));
  if (policy.denyAll) throw new Error(o.multiErrMsg);
  const baseUsed = new Set<number>((await Promise.all(o.entryHostIds.map((hid) => db.getUsedPortsOnHost(hid, excludeIds, o.protocol, undefined, false)))).flatMap((s) => [...s])), attempted = new Set<number>();
  for (let i = 0; i < 64; i++) {
    const cand = pickAvailablePort(policy, new Set([...baseUsed, ...attempted, ...o.entryHostIds.flatMap((hid) => reservedHostPorts(hid, o.protocol))]), { start: 10000, end: 65535 }, { sequential: false });
    if (!cand) break;
    attempted.add(cand);
    const list = await reservePortOnHosts(o.entryHostIds, cand, o.protocol, (hid, p) => db.isPortUsedOnHost(hid, p, excludeIds, o.protocol, undefined, false));
    if (list) return { port: cand, reservations: list };
  }
  throw new Error(o.multiErrMsg);
}
async function assertRulePortWithinEntryPolicy(o: { hostId: number; sourcePort: number; tunnelId?: number | null; tunnel?: any }) {
  const port = Number(o.sourcePort || 0); if (!port) return;
  if (Number(o.tunnelId || 0) > 0) {
    const tunnel = o.tunnel || await db.getTunnelById(Number(o.tunnelId));
    for (const h of await db.getHostsByIds(await db.resolveTunnelEntryHostIds(tunnel, o.hostId)) as any[]) { const p = combineHostPortPolicyWithRange(h, (tunnel as any)?.portRangeStart, (tunnel as any)?.portRangeEnd); if (!isPortAllowedByPolicy(port, p)) throw new Error(portPolicyErrorMessage(p, `入口主机「${h?.name || `#${h?.id}`}」入口端口`)); }
    return;
  }
  const p = portPolicyFrom((await db.getHostById(Number(o.hostId))) as any);
  if (!isPortAllowedByPolicy(port, p)) throw new Error(portPolicyErrorMessage(p, "源端口"));
}
async function prepareDirectRoute(actor: { id: number; role: string; allowedForwardTypes?: string | null }, i: { forwardType: string; tunnelId?: number | null; hostId?: number | null }) {
  requireForwardTypeAllowed(actor, i.forwardType);
  if (i.tunnelId && i.forwardType !== "gost") throw new Error("隧道转发必须使用已创建的隧道协议，请先创建隧道后再选择使用。");
  const tunnelId = i.forwardType === "gost" ? Number(i.tunnelId || 0) || null : null, ctx = { user: actor };
  let hostId = Number(i.hostId || 0), selectedTunnelForRule: any = null, isTrafficBillingRule = false;
  if (tunnelId) {
    const access = await requireTunnelUseOrTrafficBillingAccess(ctx, tunnelId);
    selectedTunnelForRule = access.tunnel; isTrafficBillingRule = !!access.isTrafficBillingResource;
    if (!dbBool(selectedTunnelForRule.isEnabled)) throw new Error("所选隧道已停用");
    const entryHid = Number(selectedTunnelForRule.entryHostId || 0);
    if (hostId > 0 && hostId !== entryHid) throw new Error("所选隧道的入口 Agent 必须与规则所属主机一致");
    hostId = entryHid;
  } else { if (!hostId) throw new Error("请选择所属主机"); await requireHostUseAccess(ctx, hostId); }
  return { currentUser: actor.role !== "admin" ? await requireNonAdminActiveOwner(actor.id, "您的账户已到期，无法添加或启用规则") : await db.getUserById(actor.id), hostId, tunnelId, selectedTunnelForRule, isTrafficBillingRule };
}
const refreshTemplateChildren = async (children: any[], reason: string) => {
  const tids = uniquePositiveIds(children.map((c) => c?.tunnelId));
  const tunnelById = new Map<number, any>((tids.length ? await db.getTunnelsByIds(tids) as any[] : []).map((t) => [Number(t.id), t]));
  for (const tid of tids) { const t = tunnelById.get(tid); if (t) await pushTunnelEndpointRefresh(t, reason); }
  for (const hid of uniquePositiveIds(children.map((c) => c?.hostId))) pushAgentRefresh(hid, reason);
};
const markTemplateChildrenPendingDelete = async (tplId: number, reason: string, deferRefresh = false) => {
  const children = await db.getForwardGroupChildRulesForTemplate(tplId) as any[];
  for (const c of children) { await db.markForwardRulePendingDelete(Number(c.id)); if (Number(c.tunnelId || 0) > 0) await db.updateTunnel(Number(c.tunnelId), { isRunning: false } as any); }
  if (!deferRefresh) await refreshTemplateChildren(children, reason);
  return children;
};
async function validateGroupRuleTarget(ctx: { user: { id: number; role: string; allowedForwardTypes?: string | null } }, o: { groupId: number; sourcePort: number; protocol: string; forwardTypeFallback: unknown; excludeTemplateRuleId?: number; checkForwardType: boolean; failoverEnabled?: boolean; failoverTargets?: unknown; targetIp: string; targetPort: number; ruleRef?: any; proxyProtocolReceive?: boolean; proxyProtocolSend?: boolean }) {
  const group = await db.validateForwardGroupRuleConfig(o.groupId, { sourcePort: o.sourcePort, protocol: o.protocol, excludeTemplateRuleId: o.excludeTemplateRuleId });
  const isForwardChain = (group as any).groupMode === "chain", isPortGroup = (group as any).groupMode === "port", groupIsTunnel = !isForwardChain && (group as any).groupType === "tunnel";
  const forwardType = lockedForwardTypeForGroup(group, o.forwardTypeFallback);
  const justforwardTcpMode = normalizeJustForwardTcpMode((group as any).justforwardTcpMode);
  if (o.checkForwardType) requireForwardTypeAllowed(ctx.user, forwardType);
  const effectiveFailover = !isForwardChain && (forwardType === "gost" || forwardType === "realm" || forwardType === "justforward") && (!groupIsTunnel || await groupTunnelsSupportMainBackup(group)) ? !!o.failoverEnabled : false;
  requireMainBackupAllowed({ enabled: effectiveFailover, protocol: o.protocol, forwardType, isTunnelRoute: groupIsTunnel, isPortForwardGroup: isPortGroup, isAdmin: ctx.user.role === "admin" });
  await requireRuleProtocolEnabled({ ...(o.ruleRef || {}), forwardType, tunnelId: null });
  const hostId = await db.getForwardGroupDefaultHostId(o.groupId);
  if (!isForwardChain && !groupIsTunnel) {
    await assertNoGroupSelfLoop(o.groupId, o.sourcePort, o.targetIp, o.targetPort);
    if (forwardType === "justforward") {
      const entryHostIds = uniquePositiveIds(await db.getForwardGroupRuleEntryHostIds(o.groupId));
      const entryHosts = entryHostIds.length ? (await db.getHostsByIds(entryHostIds) as any[]) : [];
      for (const eh of entryHosts) {
        assertJustForwardRuleConstraints({ host: eh, forwardType, justforwardTcpMode, protocol: o.protocol, targetIp: o.targetIp, failoverEnabled: effectiveFailover, failoverTargets: o.failoverTargets, isEnabled: true, proxyProtocolReceive: o.proxyProtocolReceive, proxyProtocolSend: o.proxyProtocolSend });
      }
    }
  }
  return { group, isForwardChain, isPortGroup, groupIsTunnel, forwardType, justforwardTcpMode, effectiveFailover, hostId };
}

export async function deleteForwardRuleForActor(actor: { id: number; role: string }, ruleId: number, options: { reasonPrefix?: string } = {}) {
  return withKeyedTaskLock(`rule:${ruleId}`, async () => {
    const rule = await requireOwnedEditableRule(actor, ruleId, "转发组成员规则由系统维护，不能直接删除"), prefix = String(options.reasonPrefix || "forward-rule").trim() || "forward-rule";
    if ((rule as any).isForwardGroupTemplate) {
      const childRules = await db.getForwardGroupChildRulesForTemplate(ruleId) as any[];
      const childTids = uniquePositiveIds(childRules.map((c) => c?.tunnelId));
      const childTunnelById = new Map<number, any>((childTids.length ? await db.getTunnelsByIds(childTids) as any[] : []).map((t) => [Number(t.id), t]));
      for (const c of childRules) { const tid = Number(c.tunnelId || 0); await db.markForwardRulePendingDelete(Number(c.id)); if (tid > 0) await stopAndRefreshTunnel(tid, `${prefix}-group-deleted`, childTunnelById.get(tid)); pushAgentRefresh(Number(c.hostId), `${prefix}-group-deleted`); }
      await db.markForwardRulePendingDelete(Number(rule.id)); await db.runForwardGroupFailover(Number((rule as any).forwardGroupId || 0)); await db.finalizeForwardRuleDelete(ruleId);
      return { success: true, rule, childRules, chargedCents: 0, balanceAfterCents: null };
    }
    await db.markForwardRulePendingDelete(Number(rule.id));
    if ((rule as any).tunnelId) await stopAndRefreshTunnel((rule as any).tunnelId, `${prefix}-deleted`);
    pushAgentRefresh(rule.hostId, `${prefix}-deleted`);
    return { success: true, rule, childRules: [] as any[], chargedCents: 0, balanceAfterCents: null };
  });
}

export async function toggleForwardRuleForActor(actor: { id: number; role: string }, ruleId: number, isEnabled: boolean, options: { reasonPrefix?: string; restartOnly?: boolean } = {}) {
  return withKeyedTaskLock(`rule:${ruleId}`, async () => {
    const held: HostPortReservation[] = [];
    try {
      const rule = await requireOwnedEditableRule(actor, ruleId, "转发组成员规则由系统维护，不能直接开关");
      if (options.restartOnly && !dbBool(rule.isEnabled)) return { success: true, rule, skipped: true };
      if ((rule as any).isForwardGroupTemplate) {
        const gid = Number((rule as any).forwardGroupId || 0);
        if (isEnabled) {
          if (!gid) throw new Error("转发组不存在");
          await assertGroupAccess({ user: actor }, gid, true, "账户已到期，请联系管理员后再启用规则");
          const g = await db.validateForwardGroupRuleConfig(gid, { sourcePort: rule.sourcePort, protocol: (rule as any).protocol, excludeTemplateRuleId: rule.id });
          const isChain = (g as any).groupMode === "chain", gTunnel = !isChain && (g as any).groupType === "tunnel";
          requireMainBackupAllowed({ enabled: isChain || (gTunnel && !(await groupTunnelsSupportMainBackup(g))) ? false : (rule as any).failoverEnabled, protocol: (rule as any).protocol, forwardType: gTunnel ? "gost" : (rule as any).forwardType, isTunnelRoute: gTunnel, isPortForwardGroup: (g as any).groupMode === "port", isAdmin: actor.role === "admin" });
        }
        await db.withForwardGroupSyncTransaction(gid, () => isEnabled ? db.updateForwardRule(ruleId, { isEnabled: true, isRunning: false, ...ENABLE_CLEAR } as any) : db.toggleForwardRule(ruleId, false), { preserveRuntime: true, templateRuleId: ruleId });
        if (options.restartOnly) {
          const children = await db.getForwardGroupChildRulesForTemplate(ruleId) as any[], cids = children.filter((c) => dbBool(c.isEnabled) && !dbBool(c.pendingDelete)).map((c) => Number(c.id));
          await db.markForwardGroupRulesSyncPending(cids); await db.markForwardRulesNotRunning(cids); await refreshTemplateChildren(children, "forward-rule-restarted");
        }
        await db.runForwardGroupFailover(gid, { skipRuleSync: true });
        return { success: true, rule };
      }
      if (isEnabled) await requireRuleProtocolEnabled(rule);
      const prefix = String(options.reasonPrefix || "forward-rule").trim() || "forward-rule", toggleTunnel = (rule as any).tunnelId ? await db.getTunnelById((rule as any).tunnelId) : null;
      if (isEnabled) {
        requireMainBackupAllowed({ enabled: (rule as any).failoverEnabled, protocol: (rule as any).protocol, forwardType: (rule as any).forwardType, tunnelId: (rule as any).tunnelId, tunnelMode: toggleTunnel?.mode, isAdmin: actor.role === "admin" });
        if (!toggleTunnel && String((rule as any).forwardType || "") === "justforward") {
          const ruleHost = await db.getHostById(Number(rule.hostId));
          assertJustForwardRuleConstraints({ host: ruleHost, forwardType: "justforward", justforwardTcpMode: (rule as any).justforwardTcpMode, protocol: (rule as any).protocol, targetIp: (rule as any).targetIp, failoverEnabled: (rule as any).failoverEnabled, failoverTargets: (rule as any).failoverTargets, isEnabled: true, proxyProtocolReceive: (rule as any).proxyProtocolReceive, proxyProtocolSend: (rule as any).proxyProtocolSend, blockHttp: (rule as any).blockHttp, blockSocks: (rule as any).blockSocks, blockTls: (rule as any).blockTls });
        }
        await assertRulePortWithinEntryPolicy({ hostId: Number(rule.hostId), sourcePort: Number(rule.sourcePort), tunnelId: Number((rule as any).tunnelId || 0) || null });
        if (actor.role !== "admin") {
          if (Number((rule as any).tunnelId || 0)) await requireTunnelUseOrTrafficBillingAccess({ user: actor }, Number((rule as any).tunnelId)); else await requireHostUseAccess({ user: actor }, rule.hostId);
          await requireNonAdminActiveOwner(actor.id, "账户已到期，请联系管理员后再启用规则");
        }
        if (!await reservePortOnHosts(toggleTunnel ? await db.resolveTunnelEntryHostIds(toggleTunnel, Number(rule.hostId)) : [Number(rule.hostId)], Number(rule.sourcePort), (rule as any).protocol, (hid, p) => db.isPortUsedOnHost(hid, p, Number(rule.id), (rule as any).protocol, undefined, false), held)) {
          throw new Error(`端口 ${rule.sourcePort} 已被占用，请更换端口后再启用`);
        }
        await db.updateForwardRule(ruleId, { isEnabled: true, isRunning: false, ...ENABLE_CLEAR } as any);
      } else await db.toggleForwardRule(ruleId, false);
      if (toggleTunnel) await stopAndRefreshTunnel((rule as any).tunnelId, `${prefix}-toggled`, toggleTunnel);
      pushAgentRefresh(Number(rule.hostId), `${prefix}-${isEnabled ? "enabled" : "disabled"}`);
      return { success: true, rule };
    } finally { releaseHostPortReservations(held); }
  });
}

export async function createDirectForwardRuleForActor(actor: { id: number; role: string; allowedForwardTypes?: string | null }, input: any, options: { reasonPrefix?: string } = {}) {
  assertNoExitProxy(input); await assertRuleTargetAllowed(actor, input.targetIp, input.failoverTargets);
  const { currentUser, hostId, tunnelId, selectedTunnelForRule: selT, isTrafficBillingRule } = await prepareDirectRoute(actor, input);
  requireMainBackupAllowed({ enabled: input.failoverEnabled, protocol: input.protocol, forwardType: input.forwardType, tunnelId, tunnelMode: selT?.mode, isAdmin: actor.role === "admin" });
  await requireRuleProtocolEnabled({ forwardType: input.forwardType, tunnelId }, selT);
  if (!isTrafficBillingRule && Number((currentUser as any)?.trafficLimit || 0) > 0 && Number((currentUser as any)?.trafficUsed || 0) >= Number((currentUser as any)?.trafficLimit || 0)) throw new Error("您的流量已用完，无法添加规则");
  const host = await db.getHostById(hostId);
  if (!host) throw new Error("主机不存在");
  if (!tunnelId) assertJustForwardRuleConstraints({ host, forwardType: input.forwardType, justforwardTcpMode: input.justforwardTcpMode, protocol: input.protocol, targetIp: input.targetIp, failoverEnabled: input.failoverEnabled, failoverTargets: input.failoverTargets, isEnabled: input.isEnabled, proxyProtocolReceive: input.proxyProtocolReceive, proxyProtocolSend: input.proxyProtocolSend, blockHttp: input.blockHttp, blockSocks: input.blockSocks, blockTls: input.blockTls });
  const entryHostIds = selT ? await db.resolveTunnelEntryHostIds(selT, hostId) : [hostId], entryHosts = entryHostIds.length > 1 ? await db.getHostsByIds(entryHostIds) : [host];
  const entryHostById = new Map<number, any>((entryHosts as any[]).map((h) => [Number(h.id), h]));
  let sourcePort = Number(input.sourcePort || 0), exitRes: HostPortReservation | null = null, quotaRes: RuleQuotaReservation | null = null;
  const entryRes: HostPortReservation[] = [];
  try {
    if (sourcePort === 0) {
      const a = await reserveRandomEntryPortForHosts({ hostId, entryHostIds, entryHosts, rangeStart: selT?.portRangeStart ?? null, rangeEnd: selT?.portRangeEnd ?? null, protocol: input.protocol, singleErrMsg: "该主机端口区间内已无可用端口", multiErrMsg: "所有入口主机共同端口区间内已无可用端口" });
      entryRes.push(...a.reservations); sourcePort = a.port;
    } else {
      await assertRulePortWithinEntryPolicy({ hostId, sourcePort, tunnelId, tunnel: selT });
      for (const ehid of entryHostIds) {
        const res = tryReserveHostPort(ehid, sourcePort, input.protocol);
        if (!res) throw new Error(`端口 ${sourcePort} 正在被其他请求分配，请稍后重试`);
        entryRes.push(res);
        if (await db.isPortUsedOnHost(ehid, sourcePort, undefined, input.protocol)) throw new Error(`端口 ${sourcePort} 在入口主机「${entryHostById.get(ehid)?.name || `#${ehid}`}」已被其他规则占用`);
      }
    }
    quotaRes = await reserveQuotaIfNonAdmin(actor, currentUser);
    let tunnelExitPort: number | null = null;
    assertNoDirectSelfForwardLoop({ host, sourcePort, targetIp: input.targetIp, targetPort: input.targetPort, tunnelId });
    if (tunnelId) {
      if (!dbBool(selT.isEnabled)) throw new Error("所选隧道已停用");
      if (Number(selT.entryHostId) !== hostId) throw new Error("所选隧道的入口 Agent 必须与规则所属主机一致");
      resolveEffectiveTunnelProtocol(selT, input.protocol);
      if (tunnelRuleNeedsExitPort(selT)) { const a = await acquireRuleTunnelExitPort(selT, { ruleId: 0, isEnabled: input.isEnabled !== false }); exitRes = a.reservation; tunnelExitPort = a.port; }
    }
    const rtFwd = tunnelId && selT ? (isRealmTunnelMode(selT.mode) ? "realm" : isJustForwardTunnelProtocol(selT.mode) ? "justforward" : "gost") : input.forwardType, proto = resolveEffectiveTunnelProtocol(tunnelId ? selT : null, input.protocol);
    const effJfMode = tunnelId && selT && isJustForwardTunnelProtocol(selT.mode) ? justForwardTunnelTcpMode(selT.mode) : normalizeJustForwardTcpMode(input.justforwardTcpMode);
    const id = await db.createForwardRule({
      ...input, forwardType: tunnelId ? "gost" : input.forwardType, justforwardTcpMode: effJfMode, protocol: proto, ...normalizeFailoverInput(input, proto),
      ...buildRuntimeOpts(tunnelId ? { ...tunnelRuntimeOpts(selT), justforwardTcpMode: effJfMode } : input, proto, rtFwd, false, { tunnelRoute: !!tunnelId, clearUnsupported: !!tunnelId, justforwardTunnel: String(selT?.mode || "").toLowerCase() === "justforward" }),
      telegramErrorNotifyEnabled: !!input.telegramErrorNotifyEnabled, ...NO_BLOCKS, sourcePort, hostId, targetIp: String(input.targetIp || "").trim(), ...DIRECT_GOST_RESET, tunnelId, tunnelExitPort, userId: actor.id,
    });
    await quotaRes?.release(); quotaRes = null;
    if (tunnelId) {
      const t = await db.getTunnelById(tunnelId); exitRes?.release(); exitRes = null;
      if (t) await db.reconcileForwardRuleTunnelExits({ ...input, id, hostId, tunnelExitPort, sourcePort, tunnelId }, t);
      await stopAndRefreshTunnel(tunnelId, `${options.reasonPrefix || "forward-rule"}-created`, t);
    } else pushAgentRefresh(hostId, `${options.reasonPrefix || "forward-rule"}-created`);
    return { id, sourcePort };
  } finally { await quotaRes?.release(); exitRes?.release(); releaseHostPortReservations(entryRes); }
}

export const crudRulesRouter = router({
  create: protectedProcedure
    .input(z.object({
      ...ruleLimitShape, ...commonRuleOptionalShape, userId: z.number().int().positive().optional(), name: z.string().min(1).max(128),
      forwardType: forwardTypeSchema.default("iptables"), protocol: protocolSchema.default("both"), gostMode: z.enum(["direct"]).default("direct"),
      sourcePort: z.number().int().min(0).max(65535), targetIp: targetHostSchema, targetPort: z.number().int().min(1).max(65535),
      isEnabled: z.boolean().optional().default(true), telegramErrorNotifyEnabled: z.boolean().optional().default(false),
    }))
    .use(async ({ input, next }) => { const r = await next(); if (r.ok && (hasRuleLimitInput(input) || (input as any).adminManaged)) await reconcileRuleLimits([Number((r.data as any).id)], true); return r; })
    .mutation(async ({ input, ctx }) => {
      assertNoExitProxy(input); validateRuleLimitInput(ctx.user.role, input); await validateRuleRateLimitTargets(input);
      if (ctx.user.role === "admin" && (hasRuleLimitInput(input) || (input.userId && input.userId !== ctx.user.id))) Object.assign(input, { adminManaged: true });
      ctx = { ...ctx, user: await resolveRuleOperationOwner(ctx.user, input.userId) };
      await assertRuleTargetAllowed(ctx.user, input.targetIp, input.failoverTargets);
      if (!input.forwardGroupId) return createDirectForwardRuleForActor(ctx.user, input);
      const gid = Number(input.forwardGroupId);
      return withKeyedTaskLock(`forward-group:${gid}`, async () => {
        const groupRes: HostPortReservation[] = []; let quotaRes: RuleQuotaReservation | null = null;
        try {
          await assertGroupAccess(ctx, gid, true, "您的账户已到期，无法添加规则");
          const currentUser = await db.getUserById(ctx.user.id), alloc = await reserveForwardGroupEntryPort(gid, input.protocol, { requestedPort: input.sourcePort });
          const sourcePort = alloc.port; groupRes.push(...alloc.reservations);
          const spec = await validateGroupRuleTarget(ctx, { groupId: gid, sourcePort, protocol: input.protocol, forwardTypeFallback: input.forwardType, checkForwardType: true, failoverEnabled: input.failoverEnabled, failoverTargets: input.failoverTargets, targetIp: input.targetIp, targetPort: input.targetPort, proxyProtocolReceive: input.proxyProtocolReceive, proxyProtocolSend: input.proxyProtocolSend });
          quotaRes = await reserveQuotaIfNonAdmin(ctx.user, currentUser);
          const id = await db.withForwardGroupSyncTransaction(gid, () => db.createForwardRule({
            ...ruleLimitPatch(input), hostId: spec.hostId, name: input.name, forwardType: spec.forwardType, justforwardTcpMode: spec.justforwardTcpMode, protocol: input.protocol,
            ...DIRECT_GOST_RESET, tunnelId: null, tunnelExitPort: null, forwardGroupId: gid, forwardGroupRuleId: null, forwardGroupMemberId: null, isForwardGroupTemplate: true,
            sourcePort, targetIp: String(input.targetIp || "").trim(), targetPort: input.targetPort, isEnabled: input.isEnabled, telegramErrorNotifyEnabled: !!input.telegramErrorNotifyEnabled,
            ...NO_BLOCKS, ...buildRuntimeOpts({ ...input, justforwardTcpMode: spec.justforwardTcpMode }, input.protocol, spec.forwardType, spec.isForwardChain, { tunnelRoute: spec.groupIsTunnel, clearUnsupported: true }),
            ...normalizeFailoverInput({ ...input, failoverEnabled: spec.effectiveFailover, failoverTargets: spec.effectiveFailover ? input.failoverTargets : [] }, input.protocol), isRunning: false, userId: ctx.user.id,
          } as any), (templateRuleId) => ({ preserveRuntime: true, templateRuleId }));
          await quotaRes?.release(); quotaRes = null;
          await db.runForwardGroupFailover(gid, { skipRuleSync: true });
          return { id, sourcePort };
        } finally { await quotaRes?.release(); releaseHostPortReservations(groupRes); }
      });
    }),
  update: protectedProcedure
    .input(z.object({
      ...ruleLimitShape, ...commonRuleOptionalShape, id: z.number(), name: z.string().min(1).max(128).optional(),
      forwardType: forwardTypeSchema.optional(), protocol: protocolSchema.optional(), gostMode: z.enum(["direct"]).optional(),
      tunnelExitPort: z.number().int().min(1).max(65535).nullable().optional(), sourcePort: z.number().int().min(0).max(65535).optional(),
      targetIp: targetHostSchema.optional(), targetPort: z.number().int().min(1).max(65535).optional(), telegramErrorNotifyEnabled: z.boolean().optional(), isEnabled: z.boolean().optional(),
    }))
    .use(async ({ input, next }) => { const r = await next(); if (r.ok && hasRuleLimitInput(input)) await reconcileRuleLimits([input.id], true); return r; })
    .mutation(({ input, ctx }) => withKeyedTaskLock(`rule:${input.id}`, async () => {
      assertNoExitProxy(input); await assertRuleTargetAllowed(ctx.user, input.targetIp, input.failoverTargets);
      const held: HostPortReservation[] = []; let exitRes: HostPortReservation | null = null;
      const reserveAcross = (hids: number[], port: number, proto: string, exIds: number | number[]) => reservePortOnHosts(hids, port, proto, (hid, c) => db.isPortUsedOnHost(hid, c, exIds, proto, undefined, false), held);
      try {
        const rule = await requireOwnedEditableRule(ctx.user, input.id, "转发组成员规则由系统维护，不能直接修改");
        validateRuleLimitInput(ctx.user.role, input, rule);
        if (ctx.user.role === "admin" && (isAdminManagedRule(rule) || hasRuleLimitInput(input))) Object.assign(input, { adminManaged: true });
        await validateRuleRateLimitTargets({ ...rule, ...input });
        if (input.sourcePort === 0) {
          const nextProto = input.protocol ?? (rule as any).protocol, excludeIds = uniquePositiveIds([rule.id, ...((rule as any).isForwardGroupTemplate ? await db.getForwardGroupChildRulesForTemplate(Number(rule.id)) as any[] : []).map((c) => c.id)]);
          const nextGid = input.forwardGroupId !== undefined ? Number(input.forwardGroupId || 0) : ((rule as any).isForwardGroupTemplate ? Number((rule as any).forwardGroupId || 0) : 0);
          if (nextGid > 0) {
            await assertGroupAccess(ctx, nextGid);
            const a = await reserveForwardGroupEntryPort(nextGid, nextProto, { excludeTemplateRuleId: Number(rule.id), excludeRuleIds: excludeIds });
            held.push(...a.reservations); input.sourcePort = a.port;
          } else {
            const { nextTunnelId } = resolveDirectRouteSelection(rule, input);
            let nextHid = Number(input.hostId ?? (rule as any).hostId), entryHids = [nextHid], rangeStart: number | null | undefined, rangeEnd: number | null | undefined;
            if (nextTunnelId) { const { tunnel } = await requireTunnelUseOrTrafficBillingAccess(ctx, nextTunnelId); nextHid = Number((tunnel as any).entryHostId || 0); entryHids = await db.resolveTunnelEntryHostIds(tunnel, nextHid); rangeStart = (tunnel as any).portRangeStart; rangeEnd = (tunnel as any).portRangeEnd; }
            else await requireHostUseAccess(ctx, nextHid);
            const a = await reserveRandomEntryPortForHosts({ hostId: nextHid, entryHostIds: entryHids, rangeStart, rangeEnd, protocol: nextProto, excludeRuleIds: excludeIds, excludeRuleExitPorts: false, maxAttempts: 256, singleErrMsg: "入口 Agent 端口区间内已无可用端口", multiErrMsg: "隧道所有入口主机端口区间内已无共同可用端口" });
            held.push(...a.reservations); input.sourcePort = a.port;
          }
        }
        if ((rule as any).isForwardGroupTemplate && input.forwardGroupId === null) {
          const gid = Number((rule as any).forwardGroupId || 0); if (!gid) throw new Error("Forward group does not exist");
          const excludeIds = uniquePositiveIds([rule.id, ...(await db.getForwardGroupChildRulesForTemplate(input.id) as any[]).map((c) => c.id)]), nextFwd = input.forwardType ?? (rule as any).forwardType, reqTid = nextFwd === "gost" ? Number(input.tunnelId !== undefined ? input.tunnelId : (rule as any).tunnelId) || null : null;
          const { tunnelId: nextTid, selectedTunnelForRule: selT, hostId: nextHid } = await prepareDirectRoute(ctx.user as any, { forwardType: nextFwd, tunnelId: reqTid, hostId: input.hostId !== undefined ? Number(input.hostId) : (reqTid ? null : Number((rule as any).hostId)) });
          const nextProto = resolveEffectiveTunnelProtocol(nextTid ? selT : null, input.protocol ?? (rule as any).protocol), nextPort = Number(input.sourcePort ?? (rule as any).sourcePort), nextEnabled = input.isEnabled !== undefined ? dbBool(input.isEnabled) : dbBool((rule as any).isEnabled);
          const supportsMb = nextTid ? isMainBackupMode(selT?.mode) : (nextFwd === "gost" || nextFwd === "realm" || nextFwd === "justforward"), reqMb = input.failoverEnabled !== undefined ? dbBool(input.failoverEnabled) : dbBool((rule as any).failoverEnabled), nextMb = supportsMb ? reqMb : false;
          requireMainBackupAllowed({ enabled: nextMb, protocol: nextProto, forwardType: nextFwd, tunnelId: nextTid, tunnelMode: selT?.mode, isAdmin: ctx.user.role === "admin" });
          await requireRuleProtocolEnabled({ ...rule, forwardType: nextFwd, tunnelId: nextTid }, selT);
          await assertRulePortWithinEntryPolicy({ hostId: nextHid, sourcePort: nextPort, tunnelId: nextTid, tunnel: selT });
          if (!await reserveAcross(selT ? await db.resolveTunnelEntryHostIds(selT, nextHid) : [nextHid], nextPort, nextProto, excludeIds)) throw new Error(`Port ${nextPort} is already used or being allocated`);
          const nextHostObj = !nextTid ? await db.getHostById(nextHid) : null;
          if (!nextTid) {
            assertNoDirectSelfForwardLoop({ host: nextHostObj, sourcePort: nextPort, targetIp: input.targetIp ?? (rule as any).targetIp, targetPort: Number(input.targetPort ?? (rule as any).targetPort), tunnelId: null });
            assertJustForwardRuleConstraints({ host: nextHostObj, forwardType: nextFwd, justforwardTcpMode: input.justforwardTcpMode ?? (rule as any).justforwardTcpMode, protocol: nextProto, targetIp: input.targetIp ?? (rule as any).targetIp, failoverEnabled: nextMb, failoverTargets: input.failoverTargets ?? (rule as any).failoverTargets, isEnabled: nextEnabled, proxyProtocolReceive: input.proxyProtocolReceive ?? (rule as any).proxyProtocolReceive, proxyProtocolSend: input.proxyProtocolSend ?? (rule as any).proxyProtocolSend });
          }
          let tunnelExitPort: number | null = null;
          if (nextTid && tunnelRuleNeedsExitPort(selT)) { const a = await acquireRuleTunnelExitPort(selT, { ruleId: Number(rule.id), isEnabled: nextEnabled, currentPort: Number((rule as any).tunnelExitPort || 0), excludeRuleIds: excludeIds, noListenerMsg: "Tunnel exit agent has no available listener port", noPortMsg: "Tunnel exit agent has no available port" }); exitRes = a.reservation; tunnelExitPort = a.port; }
          const rtFwd = nextTid && selT ? (isRealmTunnelMode(selT.mode) ? "realm" : isJustForwardTunnelProtocol(selT.mode) ? "justforward" : "gost") : nextFwd;
          const nextJfTcpMode = nextTid && selT && isJustForwardTunnelProtocol(selT.mode) ? justForwardTunnelTcpMode(selT.mode) : normalizeJustForwardTcpMode(input.justforwardTcpMode ?? (rule as any).justforwardTcpMode);
          const data: any = { ...ruleLimitPatch(input), name: input.name ?? (rule as any).name, hostId: nextHid, forwardType: nextFwd, justforwardTcpMode: nextJfTcpMode, protocol: nextProto, ...DIRECT_GOST_RESET, tunnelId: nextTid, tunnelExitPort, ...NO_GROUP, sourcePort: nextPort, targetIp: String(input.targetIp ?? (rule as any).targetIp ?? "").trim(), targetPort: Number(input.targetPort ?? (rule as any).targetPort), telegramErrorNotifyEnabled: input.telegramErrorNotifyEnabled ?? (rule as any).telegramErrorNotifyEnabled, ...NO_BLOCKS, ...buildRuntimeOpts(nextTid ? { ...tunnelRuntimeOpts(selT), justforwardTcpMode: nextJfTcpMode } : { ...input, justforwardTcpMode: nextJfTcpMode }, nextProto, rtFwd, false, { clearUnsupported: true, tunnelRoute: !!nextTid, justforwardTunnel: String(selT?.mode || "").toLowerCase() === "justforward" }), ...buildFailoverPatch(nextMb, !supportsMb, input, rule, nextProto), isEnabled: nextEnabled, isRunning: false, pendingDelete: false, ...(nextEnabled ? ENABLE_CLEAR : {}) };
          await db.updateForwardRule(input.id, data); exitRes?.release(); exitRes = null;
          if (nextTid && selT) { await db.reconcileForwardRuleTunnelExits({ ...rule, ...data, id: input.id, tunnelId: nextTid, tunnelExitPort }, selT); await db.updateTunnel(nextTid, { isRunning: false } as any); } else await db.clearForwardRuleTunnelExits(input.id);
          await refreshTemplateChildren(await markTemplateChildrenPendingDelete(input.id, "forward-group-rule-converted", true), "forward-group-rule-converted");
          if (nextTid && selT) await pushTunnelEndpointRefresh(selT, "forward-group-rule-converted"); else pushAgentRefresh(nextHid, "forward-group-rule-converted");
          await db.runForwardGroupFailover(gid);
          return { success: true, reset: true, sourcePort: nextPort };
        }
        if ((rule as any).isForwardGroupTemplate || (input.forwardGroupId !== undefined && input.forwardGroupId !== null)) {
          const isTpl = !!(rule as any).isForwardGroupTemplate, oldGid = Number((rule as any).forwardGroupId || 0), activeGid = isTpl ? (input.forwardGroupId === undefined ? oldGid : Number(input.forwardGroupId || 0)) : Number(input.forwardGroupId || 0);
          if (isTpl && (!oldGid || !activeGid)) throw new Error("转发组不存在"); if (!isTpl && !activeGid) throw new Error("请选择转发链或转发组");
          const groupChanged = !isTpl || activeGid !== oldGid, nextEnabled = input.isEnabled !== undefined ? dbBool(input.isEnabled) : dbBool((rule as any).isEnabled), sourcePort = Number(input.sourcePort ?? (rule as any).sourcePort), nextProto = input.protocol ?? (rule as any).protocol;
          await assertGroupAccess(ctx, activeGid, nextEnabled, "套餐已到期，请续费后再启用规则");
          const excludeIds = isTpl ? uniquePositiveIds([rule.id, ...(await db.getForwardGroupChildRulesForTemplate(input.id) as any[]).map((c) => c.id)]) : [Number(rule.id)];
          const spec = await validateGroupRuleTarget(ctx, { groupId: activeGid, sourcePort, protocol: nextProto, forwardTypeFallback: input.forwardType ?? (rule as any).forwardType, excludeTemplateRuleId: rule.id, checkForwardType: groupChanged || String(input.forwardType ?? (rule as any).forwardType) !== String((rule as any).forwardType), failoverEnabled: input.failoverEnabled !== undefined ? dbBool(input.failoverEnabled) : dbBool((rule as any).failoverEnabled), failoverTargets: input.failoverTargets ?? (rule as any).failoverTargets, targetIp: input.targetIp ?? (rule as any).targetIp, targetPort: Number(input.targetPort ?? (rule as any).targetPort), ruleRef: rule, proxyProtocolReceive: input.proxyProtocolReceive ?? (rule as any).proxyProtocolReceive, proxyProtocolSend: input.proxyProtocolSend ?? (rule as any).proxyProtocolSend });
          if (!await reserveAcross(await db.getForwardGroupRuleEntryHostIds(activeGid), sourcePort, nextProto, excludeIds)) throw new Error(`Port ${sourcePort} is already used or being allocated on a forward-group entry host`);
          const data: any = {
            ...(isTpl ? input : { name: input.name ?? (rule as any).name, ...ruleLimitPatch(input), protocol: nextProto, sourcePort, targetIp: String(input.targetIp ?? (rule as any).targetIp ?? "").trim(), targetPort: Number(input.targetPort ?? (rule as any).targetPort), telegramErrorNotifyEnabled: input.telegramErrorNotifyEnabled ?? (rule as any).telegramErrorNotifyEnabled, ...NO_BLOCKS, isEnabled: nextEnabled, pendingDelete: false }),
            ...(isTpl && input.targetIp !== undefined ? { targetIp: String(input.targetIp).trim() } : {}),
            ...(groupChanged || spec.isForwardChain || spec.isPortGroup || !spec.effectiveFailover || !isTpl || hasAnyKey(input, FAILOVER_KEYS) ? buildFailoverPatch(spec.effectiveFailover, !spec.effectiveFailover, input, rule, nextProto) : {}),
            forwardType: spec.forwardType, justforwardTcpMode: spec.justforwardTcpMode, ...DIRECT_GOST_RESET, tunnelId: null, tunnelExitPort: null, hostId: spec.hostId, forwardGroupId: activeGid, forwardGroupRuleId: null, forwardGroupMemberId: null, isForwardGroupTemplate: true,
            ...buildRuntimeOpts(groupChanged ? { justforwardTcpMode: spec.justforwardTcpMode } : { ...rule, ...input, justforwardTcpMode: spec.justforwardTcpMode }, nextProto, spec.forwardType, spec.isForwardChain, { clearUnsupported: true, tunnelRoute: spec.groupIsTunnel }),
          };
          delete data.id; stripBlocks(data);
          const keyChanged = !isTpl || TEMPLATE_WATCHED.some((f) => data[f] !== undefined && data[f] !== (rule as any)[f]);
          if (dbBool(data.isEnabled)) Object.assign(data, ENABLE_CLEAR);
          if (keyChanged || groupChanged || data.isEnabled !== undefined) data.isRunning = false;
          if (!isTpl) {
            await db.updateForwardRule(input.id, data); await db.clearForwardRuleTunnelExits(input.id);
            if ((rule as any).tunnelId) await stopAndRefreshTunnel((rule as any).tunnelId, "forward-rule-route-changed"); else if (Number((rule as any).hostId || 0) > 0) pushAgentRefresh(Number((rule as any).hostId), "forward-rule-route-changed");
            await db.syncForwardGroupTemplateRule(input.id);
          } else if (!groupChanged) await db.withForwardGroupSyncTransaction(activeGid, () => db.updateForwardRule(input.id, data), { preserveRuntime: true, templateRuleId: input.id });
          else { await markTemplateChildrenPendingDelete(input.id, "forward-group-rule-route-changed"); await db.updateForwardRule(input.id, data); await db.syncForwardGroupRules(oldGid, { preserveRuntime: true }); await db.runForwardGroupFailover(oldGid, { skipRuleSync: true }); await db.syncForwardGroupTemplateRule(input.id); }
          await db.runForwardGroupFailover(activeGid, { skipRuleSync: true });
          return { success: true, reset: keyChanged || groupChanged, sourcePort: Number(data.sourcePort ?? rule.sourcePort) };
        }
        const { nextForwardType: nextFwd, nextTunnelId: nextTid } = resolveDirectRouteSelection(rule, input);
        let selT: any = null, nextHid = Number(input.hostId ?? rule.hostId);
        if (nextTid) {
          selT = (await requireTunnelUseOrTrafficBillingAccess(ctx, nextTid)).tunnel;
          if (!dbBool(selT.isEnabled)) throw new Error("Selected tunnel is disabled");
          nextHid = Number(selT.entryHostId);
          if (ctx.user.role !== "admin" && String(selT.mode).toLowerCase() === "justforward" && !(await requireForwardAccessReady(ctx.user.id) as any)?.canAddRules) throw new Error("No permission to use custom encrypted tunnels");
        }
        const routeChanged = String(nextFwd) !== String((rule as any).forwardType) || Number(nextTid || 0) !== Number((rule as any).tunnelId || 0), reqMb = input.failoverEnabled !== undefined ? dbBool(input.failoverEnabled) : dbBool((rule as any).failoverEnabled), nextProto = input.protocol ?? (rule as any).protocol;
        if (routeChanged || nextHid !== Number((rule as any).hostId)) requireForwardTypeAllowed(ctx.user, nextFwd);
        await requireRuleProtocolEnabled({ ...rule, forwardType: nextFwd, tunnelId: nextTid }, selT);
        const supportsMb = nextTid ? isMainBackupMode(selT?.mode) : (nextFwd === "gost" || nextFwd === "realm" || nextFwd === "justforward"), nextMb = supportsMb ? reqMb : false, nextEnabled = input.isEnabled !== undefined ? dbBool(input.isEnabled) : dbBool((rule as any).isEnabled);
        requireMainBackupAllowed({ enabled: nextMb, protocol: nextProto, forwardType: nextFwd, tunnelId: nextTid, tunnelMode: selT?.mode, isAdmin: ctx.user.role === "admin" });
        if (!nextTid) {
          await requireHostUseAccess(ctx, nextHid);
          const nextHost = await db.getHostById(nextHid);
          assertJustForwardRuleConstraints({
            host: nextHost, forwardType: nextFwd, justforwardTcpMode: input.justforwardTcpMode ?? (rule as any).justforwardTcpMode, protocol: nextProto,
            targetIp: input.targetIp ?? (rule as any).targetIp, failoverEnabled: nextMb, failoverTargets: input.failoverTargets ?? (rule as any).failoverTargets, isEnabled: nextEnabled,
            proxyProtocolReceive: input.proxyProtocolReceive ?? (rule as any).proxyProtocolReceive, proxyProtocolSend: input.proxyProtocolSend ?? (rule as any).proxyProtocolSend,
            blockHttp: input.blockHttp ?? (rule as any).blockHttp, blockSocks: input.blockSocks ?? (rule as any).blockSocks, blockTls: input.blockTls ?? (rule as any).blockTls,
          });
        }
        if (nextEnabled && ctx.user.role !== "admin") { if (nextTid) await requireTunnelUseOrTrafficBillingAccess(ctx, nextTid); else await requireHostUseAccess(ctx, nextHid); await requireNonAdminActiveOwner(ctx.user.id, "套餐已到期，请续费后再启用规则"); }
        const nextPort = input.sourcePort ?? rule.sourcePort, entryHids = selT ? await db.resolveTunnelEntryHostIds(selT, nextHid) : [nextHid];
        if (!nextTid) assertNoDirectSelfForwardLoop({ host: await db.getHostById(nextHid), sourcePort: nextPort, targetIp: input.targetIp ?? (rule as any).targetIp, targetPort: Number(input.targetPort ?? (rule as any).targetPort), tunnelId: null });
        if (input.sourcePort !== undefined || input.protocol !== undefined || nextHid !== Number(rule.hostId) || Number(nextTid || 0) !== Number((rule as any).tunnelId || 0)) {
          await assertRulePortWithinEntryPolicy({ hostId: nextHid, sourcePort: nextPort, tunnelId: nextTid, tunnel: selT });
          if (!await reserveAcross(entryHids, nextPort, nextProto, rule.id)) throw new Error(`端口 ${nextPort} 已被其他规则占用`);
        }
        const { id, ...data } = input as any;
        stripBlocks(data); data.hostId = nextHid; if (nextTid && (data.forwardType ?? rule.forwardType) !== "gost") data.forwardType = "gost"; if (input.targetIp !== undefined) data.targetIp = String(input.targetIp).trim();
        if (hasAnyKey(input, FAILOVER_KEYS) || !supportsMb || nextMb !== reqMb) Object.assign(data, buildFailoverPatch(nextMb, !supportsMb, input, rule, nextProto));
        const rtSrc = routeChanged ? {} : nextTid && selT ? tunnelRuntimeOpts(selT) : mergeDefined(rule as any, input as any);
        if (hasAnyKey(input, [...PROXY_KEYS, ...TRANSPORT_KEYS]) || input.protocol !== undefined || input.forwardType !== undefined || input.justforwardTcpMode !== undefined || input.failoverEnabled !== undefined || routeChanged) Object.assign(data, normalizeProxyProtocolInput({ ...rtSrc, failoverEnabled: nextMb }, nextProto, nextFwd, false, { clearUnsupported: true, tunnelRoute: !!nextTid }));
        if (hasAnyKey(input, TRANSPORT_KEYS) || input.protocol !== undefined || input.forwardType !== undefined || routeChanged) Object.assign(data, normalizeTransportTuningInput(rtSrc, nextProto, nextFwd, false, { clearUnsupported: true, tunnelRoute: !!nextTid, justforwardTunnel: String(selT?.mode || "").toLowerCase() === "justforward" }));
        Object.assign(data, DIRECT_GOST_RESET);
        if ((data.forwardType ?? rule.forwardType) !== "gost") {
          data.tunnelId = null; data.tunnelExitPort = null; data.proxyProtocolExitReceive = false; data.proxyProtocolExitSend = false;
          const effFt = data.forwardType ?? rule.forwardType;
          const effJfMode = normalizeJustForwardTcpMode(data.justforwardTcpMode ?? (rule as any).justforwardTcpMode);
          if (effFt === "justforward") data.justforwardTcpMode = effJfMode;
          if (effFt !== "realm" && !(effFt === "justforward" && effJfMode === "sockmap")) { data.proxyProtocolReceive = false; data.proxyProtocolSend = false; }
          if (!data.proxyProtocolReceive && !data.proxyProtocolSend) data.proxyProtocolVersion = 1;
        } else {
          const effTid = data.tunnelId !== undefined ? data.tunnelId : (rule as any).tunnelId;
          if (effTid) {
            const tunnel = selT ?? (await requireTunnelUseOrTrafficBillingAccess(ctx, effTid)).tunnel;
            if (!dbBool(tunnel.isEnabled)) throw new Error("所选隧道已停用"); if (Number(tunnel.entryHostId) !== nextHid) throw new Error("所选隧道的入口 Agent 必须与规则所属主机一致");
            if (isJustForwardTunnelProtocol(tunnel.mode)) data.justforwardTcpMode = justForwardTunnelTcpMode(tunnel.mode);
            const rProto = resolveEffectiveTunnelProtocol(tunnel, data.protocol ?? (rule as any).protocol); if (rProto !== (data.protocol ?? (rule as any).protocol)) data.protocol = rProto;
            const sameT = Number(effTid) === Number((rule as any).tunnelId || 0), prevExit = Number((rule as any).tunnelExitPort || 0);
            if (!tunnelRuleNeedsExitPort(tunnel)) data.tunnelExitPort = null;
            else if (!nextEnabled && sameT && !routeChanged && prevExit > 0) data.tunnelExitPort = prevExit;
            else { const a = await acquireRuleTunnelExitPort(tunnel, { ruleId: Number(rule.id), isEnabled: nextEnabled, currentPort: sameT ? prevExit : 0, excludeRuleIds: [Number(rule.id)] }); exitRes = a.reservation; data.tunnelExitPort = a.port; }
          } else data.tunnelExitPort = null;
        }
        if (dbBool(data.isEnabled)) {
          const sp = Number(data.sourcePort ?? rule.sourcePort);
          await assertRulePortWithinEntryPolicy({ hostId: nextHid, sourcePort: sp, tunnelId: nextTid, tunnel: selT });
          if (!await reserveAcross(entryHids, sp, nextProto, rule.id)) throw new Error(`端口 ${sp} 已被占用，请更换端口后再启用`);
          Object.assign(data, ENABLE_CLEAR);
        }
        const keyChanged = DIRECT_WATCHED.some((f) => data[f] !== undefined && data[f] !== (rule as any)[f]), hotUpd = keyChanged && isFailoverHotUpdate(data, rule, nextHid, nextTid), oldHid = Number(rule.hostId);
        if (keyChanged && !hotUpd) data.isRunning = false;
        await db.updateForwardRule(id, data); exitRes?.release(); exitRes = null;
        if ((data.forwardType ?? rule.forwardType) === "gost" && Number(nextTid || 0) > 0) { const t = selT ?? await db.getTunnelById(Number(nextTid)); if (t) await db.reconcileForwardRuleTunnelExits({ ...rule, ...data, id, tunnelId: Number(nextTid), tunnelExitPort: data.tunnelExitPort ?? (rule as any).tunnelExitPort }, t); }
        else await db.clearForwardRuleTunnelExits(id);
        if (keyChanged) {
          if (!hotUpd) for (const tid of uniquePositiveIds([rule.tunnelId, nextTid])) await stopAndRefreshTunnel(tid, "forward-rule-updated", undefined, { urgent: true });
          if (oldHid !== nextHid) { pushAgentRefresh(oldHid, "forward-rule-updated-old-host", { urgent: true }); pushAgentRefresh(nextHid, "forward-rule-updated-new-host", { urgent: true }); }
          else if (!nextTid) pushAgentRefresh(nextHid, "forward-rule-updated", { urgent: true });
          else if (hotUpd) { const t = await db.getTunnelById(nextTid); if (t) await pushTunnelEndpointRefresh(t, "forward-rule-failover-hot-update"); else pushAgentRefresh(nextHid, "forward-rule-failover-hot-update"); }
        }
        return { success: true, reset: keyChanged && !hotUpd, hotUpdated: hotUpd, sourcePort: Number(data.sourcePort ?? rule.sourcePort) };
      } finally { exitRes?.release(); releaseHostPortReservations(held); }
    })),
  delete: protectedProcedure.input(z.object({ id: z.number() })).mutation(({ input, ctx }) => deleteForwardRuleForActor(ctx.user, input.id)),
  deleteBatch: protectedProcedure.input(z.object({ ids: z.array(z.number().int().positive()).min(1).max(500) })).mutation(async ({ input, ctx }) => {
    const ids = Array.from(new Set(input.ids.map(Number)));
    const results = await mapWithConcurrency(ids, 8, async (id) => {
      try { await deleteForwardRuleForActor(ctx.user, id, { reasonPrefix: "batch-forward-rule" }); return { id, success: true as const }; }
      catch (err) { return { id, success: false as const, error: err instanceof Error ? err.message : String(err || "删除失败") }; }
    });
    return { success: results.every((i) => i.success), requested: ids.length, deletedIds: results.filter((i) => i.success).map((i) => i.id), failures: results.filter((i): i is Extract<typeof i, { success: false }> => !i.success) };
  }),
  toggle: protectedProcedure.input(z.object({ id: z.number(), isEnabled: z.boolean() })).mutation(({ input, ctx }) => toggleForwardRuleForActor(ctx.user, input.id, input.isEnabled)),
  restart: protectedProcedure.input(z.object({ id: z.number().int().positive() })).mutation(({ input, ctx }) => toggleForwardRuleForActor(ctx.user, input.id, true, { restartOnly: true, reasonPrefix: "forward-rule-restart" })),
});
