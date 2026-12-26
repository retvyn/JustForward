import crypto from "node:crypto";
import { isIP } from "node:net";
import { TRPCError } from "@trpc/server";
import { z } from "zod";
import { FORWARD_TYPE_LABELS, type ForwardType } from "../../shared/forwardTypes";
import { hostAddressOptions, hostPolicyBool, normalizeHostIp } from "../../shared/hostMeta";
import { buildLinkAvailabilityIndex, type LinkAvailabilityResult, type LinkAvailabilitySource, type LinkAvailabilityStatus } from "../../shared/forwardGroup";
import * as db from "../db";
import { executeRaw, getDatabaseKind, queryRaw, quoteIdentifier as q, rawAffectedRows } from "../dbRuntime";
import { withKeyedTaskLock } from "../boundedCache";
import { pushAgentRefresh, requestHostTcping } from "../agentEvents";
import { getAgentToolAvailability } from "../agentRuntimeState";
import { appendPanelLog } from "../_core/panelLogger";
import { getForwardProtocolSettings, isTunnelProtocolEnabled } from "../forwardProtocols";
import { clearTunnelAutoHopLatencyState, clearTunnelMultiEntryLatencyState, clearTunnelRuntimeStatus, latencyHistoryQueryCache, ruleLatencySeriesQueryCache, tunnelLatencyProbeSourceHostIds, type resolveLatencyHistoryWindow } from "../linkLatencyState";
import { displayQueries } from "../displayQueryCache";
import { groupByNum, posInt, uniquePositiveIds } from "../repositories/repositoryUtils";

export const clientRequestIdSchema = z.string().trim().min(1).max(128).optional();
export const pageInputShape = { page: z.number().int().positive().max(100_000).default(1), pageSize: z.number().int().min(1).max(100).default(12) };
export const reorderInputShape = { ids: z.array(z.number().int().positive()).min(1).max(2000), startIndex: z.number().int().min(0).max(1_000_000).optional().default(0) };
export const cachedLatencyQuery = <T>(user: { id: number; role: string }, id: number, w: ReturnType<typeof resolveLatencyHistoryWindow>, opts: { longPrefix: string; shortKey?: string }, load: () => Promise<T>): Promise<T> =>
  w.longHistory ? latencyHistoryQueryCache.get(`${opts.longPrefix}:${user.id}:${id}:${w.cacheKey}`, w.cacheOptions, load) : opts.shortKey ? displayQueries.get(user, opts.shortKey, [id, w.cacheKey], load, w.cacheOptions) : ruleLatencySeriesQueryCache.get(`${opts.longPrefix}:${user.id}:${id}:${w.cacheKey}`, w.cacheOptions, load);
const loopAddrToken = (v: unknown) => { const t = String(v || "").trim().replace(/^\[(.*)\]$/, "$1").replace(/\.$/, "").toLowerCase(); return normalizeHostIp(t, "ipv6") || t; };
function isLocalLoopAddr(target: string) {
  if (["localhost", "ip6-localhost", "0.0.0.0", "::", "0:0:0:0:0:0:0:0", "::1", "0:0:0:0:0:0:0:1"].includes(target)) return true;
  if (/^(?:0x[0-9a-f]+|\d+)$/.test(target)) { const v = target.startsWith("0x") ? Number.parseInt(target.slice(2), 16) : Number(target); if (Number.isSafeInteger(v) && v >= 0 && v <= 0xffffffff && Math.floor(v / 0x1000000) === 127) return true; }
  return isIP(target) === 4 && target.startsWith("127.");
}
export function assertNoDirectSelfForwardLoop(options: { host?: any; sourcePort: number; targetIp: unknown; targetPort: number; tunnelId?: number | null }) {
  const port = Number(options.sourcePort || 0); if (port <= 0 || port !== Number(options.targetPort || 0) || Number(options.tunnelId || 0) > 0) return;
  const target = loopAddrToken(options.targetIp); if (!target) return;
  const h = options.host, addresses = [h?.ip, ...hostAddressOptions(h, "ipv4"), ...hostAddressOptions(h, "ipv6"), h?.entryIp, h?.tunnelEntryIp, h?.ddnsDomain].map(loopAddrToken).filter(Boolean);
  if (isLocalLoopAddr(target) || addresses.includes(target)) throw new Error(`禁止将本机 ${port} 端口转发回自身同端口，这会造成转发死循环`);
}
export class MissingPortForwardToolError extends Error { override name = "MissingPortForwardToolError"; }
export const portForwardToolPreflight = (hosts: any[], forwardType: ForwardType) => hosts.map((h) => ({ hostId: Number(h.id), hostName: String(h.name || ""), forwardType, ...(hostPolicyBool(h.isOnline) ? getAgentToolAvailability(Number(h.id), forwardType) : { status: "unknown" as const, checkedAt: null, reason: undefined as string | undefined }) }));
export function missingPortForwardToolMessage(rows: ReturnType<typeof portForwardToolPreflight>, type: ForwardType) {
  const missing = rows.filter((r) => r.status === "missing"); if (!missing.length) return null;
  const label = FORWARD_TYPE_LABELS[type] || type, detail = missing.map((r) => `${r.hostName || `#${r.hostId}`}${r.reason ? `（${r.reason}）` : ""}`).join("、");
  return type === "justforward" ? `所选入口不支持 ${label} 转发引擎：${detail}` : `所选入口缺少转发工具 ${label}：${detail}`;
}
export type LinkAvailabilitySummaryIndex = { tunnelAvailabilityById: Map<number, LinkAvailabilityResult>; groupAvailabilityById: Map<number, LinkAvailabilityResult> };
export function publicLinkAvailabilitySummary(state: LinkAvailabilityResult | null | undefined, visibleMemberIds?: Iterable<number>): { status: LinkAvailabilityStatus; available: boolean; source: LinkAvailabilitySource; message: string; usableMemberIds?: number[] } | null {
  if (!state) return null;
  const vis = visibleMemberIds === undefined ? null : new Set(uniquePositiveIds(visibleMemberIds)), usableMemberIds = uniquePositiveIds(state.usableMemberIds).filter((id) => !vis || vis.has(id));
  return { status: state.status, available: state.available, source: state.source, message: state.message, ...(usableMemberIds.length ? { usableMemberIds } : {}) };
}
export const buildLinkAvailabilitySummaryIndex = (i: { hosts?: any[]; tunnels?: any[]; groups?: any[]; isTunnelSupported?: (tunnel: any) => boolean }): LinkAvailabilitySummaryIndex => buildLinkAvailabilityIndex({ hosts: i.hosts || [], tunnels: i.tunnels || [], groups: i.groups || [], isTunnelSupported: i.isTunnelSupported });
export async function buildForwardGroupAvailabilitySummaryIndex(groups: any[], supportingGroups: any[] = []): Promise<LinkAvailabilitySummaryIndex> {
  let allGroups = [...new Map([...groups, ...supportingGroups].map((g) => [Number(g.id), g])).values()];
  const tunnelIds = uniquePositiveIds(allGroups.flatMap((g) => (g.members || []).filter((m: any) => m?.memberType === "tunnel").map((m: any) => m?.tunnelId)));
  if (!tunnelIds.length) return buildLinkAvailabilitySummaryIndex({ groups: allGroups });
  const tunnels = await db.getTunnelsByIds(tunnelIds) as any[], [hops, exits, latestByTunnel, protocolSettings] = await Promise.all([db.getTunnelHopsByTunnelIds(tunnelIds), db.getTunnelExitNodesByTunnelIds(tunnelIds), db.getLatestTunnelLatencies(tunnelIds), getForwardProtocolSettings()]);
  const knownIds = new Set(allGroups.map((g) => Number(g.id))), epIds = uniquePositiveIds(tunnels.flatMap((t) => [t.entryGroupId, t.exitGroupId])).filter((id) => !knownIds.has(id));
  if (epIds.length) allGroups = [...new Map([...allGroups, ...((await db.getForwardGroups(undefined, { includeRuntime: false, ids: epIds })) as any[])].map((g) => [Number(g.id), g])).values()];
  const hopIdsByT = groupByNum(hops as any[], (h) => posInt(h.tunnelId)), exitsByT = groupByNum(exits as any[], (e) => posInt(e.tunnelId));
  const hostIds = uniquePositiveIds([...tunnels.flatMap((t) => [t.entryHostId, t.exitHostId]), ...(hops as any[]).map((h) => h.hostId), ...(exits as any[]).map((e) => e.hostId), ...allGroups.flatMap((g) => (g.members || []).map((m: any) => m?.host?.id || m?.hostId))]);
  const availabilityTunnels = tunnels.map((t) => { const tid = Number(t.id), latest = latestByTunnel.get(tid), fb = typeof t.lastLatencyMs === "number" && Number.isFinite(t.lastLatencyMs) ? Number(t.lastLatencyMs) : null; return { ...t, hopHostIds: (hopIdsByT.get(tid) || []).map((h: any) => Number(h.hostId)), loadBalanceExits: exitsByT.get(tid) || [], latestLatencyMs: latest ? (latest.isTimeout ? null : latest.latencyMs) : fb, latestLatencyIsTimeout: latest ? latest.isTimeout : t.lastTestStatus === "failed" && fb === null, latestLatencyAt: latest?.recordedAt ?? t.lastTestAt ?? null }; });
  return buildLinkAvailabilitySummaryIndex({ hosts: await db.getHostStatusRows({ hostIds }), tunnels: availabilityTunnels, groups: allGroups, isTunnelSupported: (t) => isTunnelProtocolEnabled(protocolSettings, t) });
}
let idemCallCounter = 0;
function stableJson(v: unknown): string {
  if (v == null) return "null"; if (v instanceof Date) return JSON.stringify(v.toISOString()); if (typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(stableJson).join(",")}]`;
  const o = v as Record<string, unknown>; return `{${Object.keys(o).filter((k) => k !== "clientRequestId" && o[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${stableJson(o[k])}`).join(",")}}`;
}
export const hashIdempotencyPayload = (payload: unknown) => crypto.createHash("sha256").update(stableJson(payload)).digest("hex");
export const cleanExpiredApiIdempotencyKeys = async (nowSec = Math.floor(Date.now() / 1000)) => (await db.getDb()) ? rawAffectedRows(await executeRaw(`DELETE FROM ${q("api_idempotency_keys")} WHERE ${q("expiresAt")} <= ?`, [nowSec])) : 0;
/** S-02 (INV-17): Atomic API idempotency backed by `api_idempotency_keys` UNIQUE(scope, key). */
export async function withApiIdempotency<T>(opts: { scope: string; userId: number; clientRequestId?: string | null; payload: unknown; ttlSeconds?: number; nowSec?: number; execute: () => Promise<T> }): Promise<T> {
  const key = String(opts.clientRequestId || "").trim().slice(0, 128); if (!key) return opts.execute();
  const scope = String(opts.scope || "default").trim().slice(0, 64) || "default", userId = Math.max(0, Math.floor(Number(opts.userId) || 0)), requestHash = hashIdempotencyPayload(opts.payload), ttl = Math.max(1, Math.floor(opts.ttlSeconds ?? 86_400));
  return withKeyedTaskLock(`api-idem:${scope}:${key}`, async () => {
    const now = Math.floor(opts.nowSec ?? (Date.now() / 1000)), expiresAt = now + ttl, tbl = q("api_idempotency_keys");
    if (++idemCallCounter % 256 === 0) void cleanExpiredApiIdempotencyKeys(now).catch(() => undefined);
    const cols = `(${q("key")}, ${q("scope")}, ${q("userId")}, ${q("requestHash")}, ${q("responseJson")}, ${q("createdAt")}, ${q("expiresAt")})`;
    const insertSql = getDatabaseKind() === "mysql" ? `INSERT IGNORE INTO ${tbl} ${cols} VALUES (?, ?, ?, ?, NULL, ?, ?)` : `INSERT INTO ${tbl} ${cols} VALUES (?, ?, ?, ?, NULL, ?, ?) ON CONFLICT (${q("scope")}, ${q("key")}) DO NOTHING`;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      await executeRaw(`DELETE FROM ${tbl} WHERE ${q("scope")} = ? AND ${q("key")} = ? AND ${q("expiresAt")} <= ?`, [scope, key, now]);
      if (rawAffectedRows(await executeRaw(insertSql, [key, scope, userId, requestHash, now, expiresAt])) > 0) {
        try { const result = await opts.execute(); await executeRaw(`UPDATE ${tbl} SET ${q("responseJson")} = ? WHERE ${q("scope")} = ? AND ${q("key")} = ?`, [JSON.stringify(result), scope, key]); return result; }
        catch (err) { await executeRaw(`DELETE FROM ${tbl} WHERE ${q("scope")} = ? AND ${q("key")} = ? AND ${q("responseJson")} IS NULL`, [scope, key]).catch(() => undefined); throw err; }
      }
      const existing = (await queryRaw<{ requestHash: string; responseJson: string | null; expiresAt: number }>(`SELECT ${q("requestHash")} AS ${q("requestHash")}, ${q("responseJson")} AS ${q("responseJson")}, ${q("expiresAt")} AS ${q("expiresAt")} FROM ${tbl} WHERE ${q("scope")} = ? AND ${q("key")} = ? LIMIT 1`, [scope, key]))[0];
      if (!existing || Number(existing.expiresAt || 0) <= now) continue;
      if (String(existing.requestHash || "") !== requestHash) throw new TRPCError({ code: "CONFLICT", message: "请求幂等键冲突：同一 clientRequestId 不能用于不同的请求参数" });
      if (existing.responseJson != null) return JSON.parse(existing.responseJson) as T;
      throw new TRPCError({ code: "CONFLICT", message: "相同幂等请求正在处理中，请稍后重试" });
    }
    throw new TRPCError({ code: "CONFLICT", message: "相同幂等请求冲突，请稍后重试" });
  });
}
type UserCtx = { user: { id: number; role: string } };
export const ensureAdminOrSelf = (ctx: UserCtx, userId: number) => { if (ctx.user.role !== "admin" && ctx.user.id !== userId) throw new TRPCError({ code: "FORBIDDEN", message: "无权访问该用户的数据" }); };
export function maskIdentifier(value?: string | null) { const t = String(value || "").trim(); if (!t) return "unknown"; const [n, d] = t.split("@"); return d ? `${n.length <= 2 ? `${n[0] || "*"}*` : `${n.slice(0, 2)}***`}@${d}` : t.length <= 3 ? `${t[0] || "*"}***` : `${t.slice(0, 2)}***${t.slice(-1)}`; }
export async function requireHostAccess(ctx: UserCtx, hostId: number, forbiddenMessage = "无权访问该主机") {
  const host = await db.getHostById(hostId); if (!host) throw new TRPCError({ code: "NOT_FOUND", message: "主机不存在" });
  if (ctx.user.role !== "admin" && host.userId !== ctx.user.id && !(await db.checkUserHostPermission(ctx.user.id, host.id))) throw new TRPCError({ code: "FORBIDDEN", message: forbiddenMessage });
  return host;
}
export async function requireHostsAccess(ctx: UserCtx, hostIds: number[]) {
  const ids = [...new Set(hostIds)]; if (!ids.length) return []; const hosts = await db.getHostsByIds(ids), byId = new Map(hosts.map((h) => [h.id, h]));
  for (const id of ids) if (!byId.has(id)) throw new TRPCError({ code: "NOT_FOUND", message: "主机不存在" });
  const shared = ctx.user.role === "admin" ? [] : hosts.filter((h) => h.userId !== ctx.user.id);
  if (shared.length) { let allowed = new Set(await db.getUserAllowedHostIds(ctx.user.id)); if (shared.some((h) => !allowed.has(h.id))) allowed = new Set(await db.getUserEffectiveAllowedHostIds(ctx.user.id)); if (shared.some((h) => !allowed.has(h.id))) throw new TRPCError({ code: "FORBIDDEN", message: "无权访问该主机" }); }
  return ids.map((id) => byId.get(id)!);
}
export async function requireRuleAccess(ctx: UserCtx, ruleId: number) {
  const rule = await db.getForwardRuleById(ruleId); if (!rule) throw new TRPCError({ code: "NOT_FOUND", message: "规则不存在" });
  if (ctx.user.role !== "admin" && rule.userId !== ctx.user.id) throw new TRPCError({ code: "FORBIDDEN", message: "无权访问该规则" });
  return rule;
}
export const requireHostUseAccess = async (ctx: UserCtx, hostId: number) => ({ host: await requireHostAccess(ctx, hostId, "您没有使用该主机的权限，请联系管理员授权"), isTrafficBillingResource: false });
export async function requireTunnelUseOrTrafficBillingAccess(ctx: UserCtx, tunnelId: number) {
  const tunnel = await db.getTunnelById(tunnelId); if (!tunnel) throw new TRPCError({ code: "NOT_FOUND", message: "隧道不存在" });
  if (ctx.user.role !== "admin" && tunnel.connectionDirection === "reverse") throw new TRPCError({ code: "FORBIDDEN", message: "反向隧道仅管理员可用" });
  if (ctx.user.role !== "admin" && tunnel.userId !== ctx.user.id && !(await db.checkUserTunnelPermission(ctx.user.id, tunnel.id))) throw new TRPCError({ code: "FORBIDDEN", message: "无权使用该隧道" });
  return { tunnel, isTrafficBillingResource: false };
}
export async function pushTunnelEndpointRefresh(tunnel: any, reason: string, options?: { urgent?: boolean; forceTcping?: boolean; refreshMode?: "runtime" | "probe" }) {
  const probeOnly = options?.refreshMode === "probe", forceTcping = probeOnly || options?.forceTcping === true;
  if (tunnel?.id && !probeOnly) clearTunnelRuntimeStatus(Number(tunnel.id));
  const [hopRows, extraExitRows, entryHostIds] = await Promise.all([tunnel?.id ? db.getTunnelHops(Number(tunnel.id)) : [], tunnel?.id ? db.getTunnelExitNodes(Number(tunnel.id)) : [], db.resolveTunnelEntryHostIds(tunnel)]);
  const hopHostIds = uniquePositiveIds((hopRows as any[]).map((h) => h.hostId)), extraExitHostIds = uniquePositiveIds((extraExitRows as any[]).map((e) => e.hostId));
  const uniqueHostIds = uniquePositiveIds([...(hopHostIds.length >= 3 ? [...entryHostIds, ...hopHostIds] : [...entryHostIds, tunnel?.exitHostId]), ...extraExitHostIds]);
  const tcpingHostIds = forceTcping ? tunnelLatencyProbeSourceHostIds(entryHostIds, hopRows) : [];
  if (forceTcping) { clearTunnelAutoHopLatencyState(Number(tunnel?.id)); clearTunnelMultiEntryLatencyState(Number(tunnel?.id)); }
  for (const hid of tcpingHostIds) requestHostTcping(hid);
  const pushed = uniqueHostIds.map((hostId) => ({ hostId, pushed: pushAgentRefresh(hostId, `${reason}-host-${hostId}`, { urgent: options?.urgent === true }) }));
  appendPanelLog(pushed.every((i) => i.pushed) ? "info" : "warn", `[Tunnel] refresh tunnel=${tunnel.id} name=${String(tunnel?.name || `隧道 #${tunnel?.id || "-"}`).trim()} reason=${reason} refreshMode=${probeOnly ? "probe" : "runtime"} urgent=${options?.urgent === true} forceTcping=${forceTcping} tcpingHosts=${tcpingHostIds.join(",") || "-"} entry=${Number(tunnel?.entryHostId || 0) || "-"} exit=${Number(tunnel?.exitHostId || 0) || "-"} loadBalance=${!!tunnel?.loadBalanceEnabled} hops=${hopHostIds.join("->") || "-"} extraExits=${extraExitHostIds.join(",") || "-"} hosts=${pushed.map((i) => `${i.hostId}:${i.pushed}`).join(",") || "-"}`);
  const entrySet = new Set(entryHostIds);
  return { entryPushed: pushed.some((i) => entrySet.has(i.hostId) && i.pushed), exitPushed: pushed.some((i) => i.hostId === Number(tunnel.exitHostId) && i.pushed), hostPushed: pushed };
}
export async function refreshUserForwardEndpoints(userId: number, reason: string, options: { urgent?: boolean; preserveOrdinaryRuntime?: boolean } = {}) {
  const rules = [...await db.getForwardRulesForUserSync(userId)] as any[];
  if (options.preserveOrdinaryRuntime) await db.markForwardRulesNotRunning(rules.filter((r) => r.tunnelId).map((r) => Number(r.id))); else await db.resetForwardRulesForUserSync(userId);
  for (const hid of uniquePositiveIds(rules.map((r) => r.hostId))) pushAgentRefresh(hid, reason, { urgent: options.urgent === true });
  const tids = uniquePositiveIds(rules.map((r) => r.tunnelId));
  for (const tunnel of (tids.length ? await db.getTunnelsByIds(tids) as any[] : [])) { await db.updateTunnel(Number(tunnel.id), { isRunning: false } as any); await pushTunnelEndpointRefresh(tunnel, reason, { urgent: options.urgent === true }); }
}
