import { TRPCError } from "@trpc/server";
import * as db from "../db";
import { pushAgentRefresh, requestHostTcping } from "../agentEvents";
import { appendPanelLog } from "../_core/panelLogger";
import { clearTunnelRuntimeStatus } from "../tunnelRuntimeStatus";
import { tunnelLatencyProbeSourceHostIds } from "../tunnelLatencyDetails";
import { clearTunnelAutoHopLatencyState } from "../tunnelAutoLatencyState";
import { clearTunnelMultiEntryLatencyState } from "../tunnelMultiEntryLatencyState";

type UserCtx = { user: { id: number; role: string } };
const posIds = (vals: unknown[]) => vals.map((v) => Number(v)).filter((id) => Number.isFinite(id) && id > 0);

export function ensureAdminOrSelf(ctx: UserCtx, userId: number) {
  if (ctx.user.role !== "admin" && ctx.user.id !== userId) throw new TRPCError({ code: "FORBIDDEN", message: "无权访问该用户的数据" });
}
export function maskIdentifier(value?: string | null) {
  const text = String(value || "").trim();
  if (!text) return "unknown";
  const [name, domain] = text.split("@");
  if (domain) return `${name.length <= 2 ? `${name[0] || "*"}*` : `${name.slice(0, 2)}***`}@${domain}`;
  return text.length <= 3 ? `${text[0] || "*"}***` : `${text.slice(0, 2)}***${text.slice(-1)}`;
}
export async function requireHostAccess(ctx: UserCtx, hostId: number, forbiddenMessage = "无权访问该主机") {
  const host = await db.getHostById(hostId);
  if (!host) throw new TRPCError({ code: "NOT_FOUND", message: "主机不存在" });
  if (ctx.user.role !== "admin" && host.userId !== ctx.user.id && !(await db.checkUserHostPermission(ctx.user.id, host.id))) {
    throw new TRPCError({ code: "FORBIDDEN", message: forbiddenMessage });
  }
  return host;
}
export async function requireHostsAccess(ctx: UserCtx, hostIds: number[]) {
  const ids = Array.from(new Set(hostIds));
  if (!ids.length) return [];
  const hosts = await db.getHostsByIds(ids), byId = new Map(hosts.map((h) => [h.id, h]));
  for (const id of ids) if (!byId.has(id)) throw new TRPCError({ code: "NOT_FOUND", message: "主机不存在" });
  const shared = ctx.user.role === "admin" ? [] : hosts.filter((h) => h.userId !== ctx.user.id);
  if (shared.length) {
    let allowed = new Set(await db.getUserAllowedHostIds(ctx.user.id));
    if (shared.some((h) => !allowed.has(h.id))) allowed = new Set(await db.getUserEffectiveAllowedHostIds(ctx.user.id));
    if (shared.some((h) => !allowed.has(h.id))) throw new TRPCError({ code: "FORBIDDEN", message: "无权访问该主机" });
  }
  return ids.map((id) => byId.get(id)!);
}
export async function requireRuleAccess(ctx: UserCtx, ruleId: number) {
  const rule = await db.getForwardRuleById(ruleId);
  if (!rule) throw new TRPCError({ code: "NOT_FOUND", message: "规则不存在" });
  if (ctx.user.role !== "admin" && rule.userId !== ctx.user.id) throw new TRPCError({ code: "FORBIDDEN", message: "无权访问该规则" });
  return rule;
}
export async function requireHostUseAccess(ctx: UserCtx, hostId: number) {
  return { host: await requireHostAccess(ctx, hostId, "您没有使用该主机的权限，请联系管理员授权"), isTrafficBillingResource: false };
}
export async function requireTunnelUseOrTrafficBillingAccess(ctx: UserCtx, tunnelId: number) {
  const tunnel = await db.getTunnelById(tunnelId);
  if (!tunnel) throw new TRPCError({ code: "NOT_FOUND", message: "隧道不存在" });
  if (ctx.user.role !== "admin" && tunnel.connectionDirection === "reverse") throw new TRPCError({ code: "FORBIDDEN", message: "反向隧道仅管理员可用" });
  if (ctx.user.role !== "admin" && tunnel.userId !== ctx.user.id && !(await db.checkUserTunnelPermission(ctx.user.id, tunnel.id))) {
    throw new TRPCError({ code: "FORBIDDEN", message: "无权使用该隧道" });
  }
  return { tunnel, isTrafficBillingResource: false };
}

export async function pushTunnelEndpointRefresh(tunnel: any, reason: string, options?: { urgent?: boolean; forceTcping?: boolean; refreshMode?: "runtime" | "probe" }) {
  const probeOnly = options?.refreshMode === "probe", forceTcping = probeOnly || options?.forceTcping === true;
  if (tunnel?.id && !probeOnly) clearTunnelRuntimeStatus(Number(tunnel.id));
  const [hopRows, extraExitRows] = tunnel?.id ? await Promise.all([db.getTunnelHops(Number(tunnel.id)), db.getTunnelExitNodes(Number(tunnel.id))]) : [[], []];
  const hopHostIds = Array.isArray(hopRows) ? posIds(hopRows.map((h: any) => h.hostId)) : [];
  const extraExitHostIds = Array.isArray(extraExitRows) ? posIds(extraExitRows.map((e: any) => e.hostId)) : [];
  let entryHostIds = posIds([tunnel?.entryHostId]);
  const entryGroupId = Number(tunnel?.entryGroupId || 0);
  if (entryGroupId > 0) {
    const eg = await db.getForwardGroupById(entryGroupId) as any;
    const gids = eg?.isEnabled && String(eg.groupMode || "") === "entry" ? posIds((eg.members || []).filter((m: any) => m?.isEnabled !== false && m.memberType === "host").map((m: any) => m.hostId)) : [];
    if (gids.length) entryHostIds = Array.from(new Set([...entryHostIds, ...gids]));
  }
  const uniqueHostIds = Array.from(new Set([...(hopHostIds.length >= 3 ? [...entryHostIds, ...hopHostIds] : [...entryHostIds, ...posIds([tunnel?.exitHostId])]), ...extraExitHostIds]));
  const tcpingHostIds = forceTcping ? tunnelLatencyProbeSourceHostIds(entryHostIds, hopRows) : [];
  if (forceTcping) { clearTunnelAutoHopLatencyState(Number(tunnel?.id)); clearTunnelMultiEntryLatencyState(Number(tunnel?.id)); }
  for (const hid of tcpingHostIds) requestHostTcping(hid);
  const pushed = uniqueHostIds.map((hostId) => ({ hostId, pushed: pushAgentRefresh(hostId, `${reason}-host-${hostId}`, { urgent: options?.urgent === true }) }));
  appendPanelLog(
    pushed.every((i) => i.pushed) ? "info" : "warn",
    `[Tunnel] refresh tunnel=${tunnel.id} name=${String(tunnel?.name || `隧道 #${tunnel?.id || "-"}`).trim()} reason=${reason} refreshMode=${probeOnly ? "probe" : "runtime"} urgent=${options?.urgent === true} forceTcping=${forceTcping} tcpingHosts=${tcpingHostIds.join(",") || "-"} entry=${Number(tunnel?.entryHostId || 0) || "-"} exit=${Number(tunnel?.exitHostId || 0) || "-"} loadBalance=${!!tunnel?.loadBalanceEnabled} hops=${hopHostIds.join("->") || "-"} extraExits=${extraExitHostIds.join(",") || "-"} hosts=${pushed.map((i) => `${i.hostId}:${i.pushed}`).join(",") || "-"}`,
  );
  const entrySet = new Set(entryHostIds);
  return { entryPushed: pushed.some((i) => entrySet.has(i.hostId) && i.pushed), exitPushed: pushed.some((i) => i.hostId === Number(tunnel.exitHostId) && i.pushed), hostPushed: pushed };
}

export async function refreshUserForwardEndpoints(userId: number, reason: string, options: { urgent?: boolean; preserveOrdinaryRuntime?: boolean } = {}) {
  const rules = [...await db.getForwardRulesForUserSync(userId)] as any[];
  if (options.preserveOrdinaryRuntime) await db.markForwardRulesNotRunning(rules.filter((r) => r.tunnelId).map((r) => Number(r.id)));
  else await db.resetForwardRulesForUserSync(userId);
  const hostIds = new Set<number>(), tunnelIds = new Set<number>();
  for (const r of rules) { hostIds.add(Number(r.hostId)); if (r.tunnelId) tunnelIds.add(Number(r.tunnelId)); }
  for (const hid of hostIds) if (hid > 0) pushAgentRefresh(hid, reason, { urgent: options.urgent === true });
  const tids = Array.from(tunnelIds).filter((id) => Number.isInteger(id) && id > 0);
  const tunnelById = new Map<number, any>((tids.length ? await db.getTunnelsByIds(tids) as any[] : []).map((t) => [Number(t.id), t]));
  for (const tid of tids) {
    const tunnel = tunnelById.get(tid); if (!tunnel) continue;
    await db.updateTunnel(tid, { isRunning: false } as any);
    await pushTunnelEndpointRefresh(tunnel, reason, { urgent: options.urgent === true });
  }
}
