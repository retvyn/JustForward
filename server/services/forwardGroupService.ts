import * as db from "../db";
import { appendPanelLog } from "../_core/panelLogger";
import { pushAgentRefresh } from "../agentEvents";
import { invalidateAgentDesiredStateCache } from "../agentHeartbeatRoute";
import { clearForwardGroupAutoHopLatencyState } from "../forwardGroupAutoLatencyState";
import { randomUUID } from "node:crypto";
import { normalizeTrafficMultiplier } from "../../shared/trafficMultiplier";
import { FORWARD_TYPES, normalizeForwardRuleProtocol, normalizeJustForwardTcpMode, type ForwardRuleProtocol, type ForwardType, type JustForwardTcpMode } from "../../shared/forwardTypes";
import type { ExitGroupStrategy } from "../../shared/exitStrategy";
import { portForwardToolPreflight, missingPortForwardToolMessage } from "../portForwardToolPreflight";
import { MAX_FORWARD_GROUP_MEMBERS } from "../../shared/forwardGroup";
import { combinePortPolicies, describePortPolicy, isPortAllowedByPolicy, normalizePortRange, portPolicyFrom } from "../portPolicy";

export type ForwardGroupMode = "port";
export type ForwardGroupType = "host" | "tunnel";
export type ForwardGroupMemberRequest = { memberType: ForwardGroupType; hostId?: number | null; tunnelId?: number | null; connectHost?: string | null; priority?: number; isEnabled?: boolean };
export type ForwardGroupInput = {
  name: string; remark?: string | null; groupMode?: ForwardGroupMode; exitStrategy?: ExitGroupStrategy; entryGroupId?: number | null; groupType: ForwardGroupType;
  protocol?: ForwardRuleProtocol; forwardType?: ForwardType; justforwardTcpMode?: JustForwardTcpMode; proxyProtocolReceive?: boolean; proxyProtocolSend?: boolean; proxyProtocolExitReceive?: boolean;
  proxyProtocolExitSend?: boolean; proxyProtocolVersion?: number; tcpFastOpen?: boolean; zeroCopy?: boolean; udpOverTcp?: boolean; udpOverTcpPort?: number | null;
  failoverEnabled?: boolean; failoverStrategy?: "fallback" | "round_robin" | "random" | "ip_hash"; failoverTargets?: Array<{ targetIp?: string; targetPort?: number }>;
  domain?: string | null; recordType?: "A" | "AAAA" | "BOTH" | "CNAME"; failoverSeconds: number; recoverSeconds: number; rateLimitMbps?: number;
  trafficMultiplier?: number; portRangeStart?: number | null; portRangeEnd?: number | null; chinaHealthCheckEnabled?: boolean; chinaHealthCheckTarget?: string | null;
  telegramSwitchNotifyEnabled?: boolean; ddnsAutoResolveEnabled?: boolean; autoFailback: boolean; isEnabled: boolean; members: ForwardGroupMemberRequest[];
};
const hostIdsOf = (members: ForwardGroupMemberRequest[]) => members.filter((m) => m.memberType === "host").map((m) => Number(m.hostId || 0)).filter((id) => Number.isFinite(id) && id > 0);
export function normalizeForwardGroupMembers(groupMode: ForwardGroupMode, _groupType: ForwardGroupType, members: ForwardGroupMemberRequest[], _options: { externalEntry?: boolean } = {}) {
  if (groupMode !== "port") throw new Error("仅支持端口转发模式");
  if (!Array.isArray(members) || members.length < 1 || members.length > MAX_FORWARD_GROUP_MEMBERS) throw new Error(`端口转发需要选择 1-${MAX_FORWARD_GROUP_MEMBERS} 台入口主机`);
  const seen = new Set<number>(), normalized: Array<{ memberType: "host"; hostId: number; tunnelId: null; connectHost: null; priority: number; isEnabled: boolean }> = [];
  for (const m of members) {
    if (m.memberType !== "host") throw new Error("端口转发仅支持选择主机");
    const hostId = Number(m.hostId || 0);
    if (!Number.isInteger(hostId) || hostId <= 0) throw new Error("请选择有效的入口主机");
    if (seen.has(hostId)) continue;
    seen.add(hostId);
    normalized.push({ memberType: "host", hostId, tunnelId: null, connectHost: null, priority: normalized.length, isEnabled: true });
  }
  if (!normalized.length) throw new Error("请至少选择 1 台入口主机");
  return normalized;
}
const memberRuntimeSignature = (members: ForwardGroupMemberRequest[]) => members
  .map((m, i) => ({ key: `${m.memberType}:${m.memberType === "host" ? Number(m.hostId || 0) : Number(m.tunnelId || 0)}`, enabled: m.isEnabled !== false && Number(m.isEnabled as any) !== 0, priority: Number(m.priority ?? i), connectHost: String(m.connectHost || "").trim() }))
  .sort((a, b) => a.priority - b.priority).map((m) => `${m.key}:${m.enabled ? 1 : 0}:${m.connectHost}`).join("|");
async function normalizeForwardGroupInput(input: ForwardGroupInput, userId?: number) {
  if (String(input.groupMode || "port") !== "port") throw new Error("仅支持端口转发模式，不支持转发链/转发组/入口组/出口组");
  if (input.entryGroupId) throw new Error("端口转发不支持入口组，请直接选择入口主机");
  const members = normalizeForwardGroupMembers("port", "host", input.members), { portRangeStart, portRangeEnd } = normalizePortRange(input.portRangeStart, input.portRangeEnd);
  const protocol = normalizeForwardRuleProtocol(input.protocol, "both");
  if (input.forwardType && !(FORWARD_TYPES as readonly string[]).includes(input.forwardType)) throw new Error("不支持的转发方式，仅支持 JustForward、iptables、nftables、realm、socat、gost");
  const forwardType: ForwardType = (input.forwardType as ForwardType | undefined) || "iptables";
  const justforwardTcpMode: JustForwardTcpMode = normalizeJustForwardTcpMode(input.justforwardTcpMode);
  const memberHostIds = Array.from(new Set(members.map((m) => Number(m.hostId)).filter((id) => Number.isInteger(id) && id > 0)));
  const hostById = new Map<number, any>((memberHostIds.length ? await db.getHostsByIds(memberHostIds) as any[] : []).map((h) => [Number(h.id), h]));
  const selectedHosts = members.map((m) => hostById.get(Number(m.hostId)));
  if (selectedHosts.some((h) => !h)) throw new Error("所选入口主机不存在");
  const validHosts = selectedHosts.filter(Boolean) as any[], groupRangePolicy = portPolicyFrom({ portRangeStart, portRangeEnd });
  const effectivePolicy = combinePortPolicies(...validHosts.map((host) => {
    const p = combinePortPolicies(portPolicyFrom(host), groupRangePolicy);
    if (p.denyAll) throw new Error(`端口范围 ${portRangeStart}-${portRangeEnd} 与入口主机「${host?.name || `#${host?.id}`}」允许端口无交集`);
    return p;
  }));
  if (effectivePolicy.denyAll) throw new Error(portRangeStart != null && portRangeEnd != null ? `端口范围 ${portRangeStart}-${portRangeEnd} 与所选入口主机的共同允许端口无交集` : "所选入口主机之间没有共同可用的端口区间");
  if (input.isEnabled !== false) { const msg = missingPortForwardToolMessage(portForwardToolPreflight(validHosts, forwardType), forwardType); if (msg) throw new Error(msg); }
  const ppOk = protocol !== "udp" && (forwardType === "gost" || forwardType === "realm" || forwardType === "justforward");
  const commonData = {
    name: input.name, remark: input.remark?.trim() || null, groupMode: "port" as const, exitStrategy: "round_robin" as const, entryGroupId: null, groupType: "host" as const,
    protocol, forwardType, justforwardTcpMode, failoverRuntimeInheritanceEnabled: true, proxyProtocolReceive: ppOk && !!input.proxyProtocolReceive, proxyProtocolSend: ppOk && !!input.proxyProtocolSend,
    proxyProtocolExitReceive: false, proxyProtocolExitSend: false, proxyProtocolVersion: ppOk && Number(input.proxyProtocolVersion) === 2 ? 2 : 1,
    tcpFastOpen: false, zeroCopy: false, udpOverTcp: false, udpOverTcpPort: null, failoverEnabled: false, failoverStrategy: "fallback", failoverTargets: null,
    domain: null, recordType: "A" as const, rateLimitMbps: Math.max(0, Math.floor(Number(input.rateLimitMbps) || 0)), trafficMultiplier: normalizeTrafficMultiplier(input.trafficMultiplier),
    portRangeStart, portRangeEnd, failoverSeconds: input.failoverSeconds, recoverSeconds: input.recoverSeconds,
    chinaHealthCheckEnabled: false, chinaHealthCheckTarget: null, telegramSwitchNotifyEnabled: false, ddnsAutoResolveEnabled: false, autoFailback: false, isEnabled: input.isEnabled,
  };
  return { data: { ...commonData, ...(userId ? { userId } : {}) }, createData: { ...commonData, sourcePort: 1, protocol, targetIp: "0.0.0.0", targetPort: 1, userId }, members, effectivePolicy };
}
export async function createForwardGroupFromInput(input: ForwardGroupInput, userId: number) {
  const n = await normalizeForwardGroupInput(input, userId);
  const id = await db.createForwardGroup(n.createData as any, n.members as any);
  await db.syncForwardGroupRules(id);
  return id;
}
export async function updateForwardGroupFromInput(id: number, input: ForwardGroupInput) {
  const existing = await db.getForwardGroupById(id) as any;
  if (!existing) throw new Error("转发资源不存在");
  const n = await normalizeForwardGroupInput(input, Number(existing.userId));
  const desiredEnabled = !!n.data.isEnabled, enabledChanged = !!existing.isEnabled !== desiredEnabled;
  const existingMembers = (existing?.members || []) as ForwardGroupMemberRequest[];
  const membersChanged = memberRuntimeSignature(existingMembers) !== memberRuntimeSignature(n.members);
  const portRangeChanged = (existing?.portRangeStart ?? null) !== (n.data.portRangeStart ?? null) || (existing?.portRangeEnd ?? null) !== (n.data.portRangeEnd ?? null);
  if (portRangeChanged || membersChanged) {
    for (const rule of ((await db.getForwardGroupTemplateRules(id)) as any[]).filter((r) => !r?.pendingDelete && Number(r?.pendingDelete || 0) !== 1)) {
      const sp = Number(rule.sourcePort || 0);
      if (sp > 0 && !isPortAllowedByPolicy(sp, n.effectivePolicy)) throw new Error(`规则「${rule.name || `#${rule.id}`}」的入口端口 ${sp} 不在更新后的允许范围（${describePortPolicy(n.effectivePolicy)}）内`);
    }
  }
  const rateLimitChanged = Number(existing?.rateLimitMbps || 0) !== Number(n.data.rateLimitMbps || 0);
  const previousHostIds = hostIdsOf(existingMembers), affectedHostIds = Array.from(new Set([...previousHostIds, ...hostIdsOf(n.members)]));
  const notifyHosts = (reason: string) => { for (const hid of affectedHostIds) { invalidateAgentDesiredStateCache(hid); pushAgentRefresh(hid, reason, { urgent: true }); } };
  const persist = async (opts: { deferRefresh?: boolean; skipMemberSync?: boolean } = {}) => {
    await db.updateForwardGroup(id, { ...n.data, isEnabled: enabledChanged ? !!existing.isEnabled : desiredEnabled } as any, { skipSync: true });
    if (membersChanged) await db.replaceForwardGroupMembers(id, n.members as any, { skipSync: enabledChanged || opts.skipMemberSync, deferRefresh: opts.deferRefresh });
  };
  if (!enabledChanged) {
    await db.withForwardGroupSyncTransaction(id, () => persist({ deferRefresh: true, skipMemberSync: true }), { preserveRuntime: true });
    if (rateLimitChanged) await db.refreshForwardGroupRuntime(id, "forward-group-rate-limit-updated");
    notifyHosts("port-forward-updated");
    return db.getForwardGroupById(id);
  }
  await persist();
  await db.setForwardGroupEnabled(id, desiredEnabled);
  if (membersChanged) await db.refreshForwardGroupReferences(id, { reason: "port-group-members-and-state-updated", previousHostIds });
  notifyHosts("port-forward-state-updated");
  return db.getForwardGroupById(id);
}
export async function getForwardGroupDeleteImpact(groupId: number) {
  const tpl = ((await db.getForwardGroupTemplateRules(groupId)) as any[]).filter((r) => !r.pendingDelete);
  const children = ((await db.getForwardGroupChildRules(groupId)) as any[]).filter((r) => !r.pendingDelete);
  return {
    templateRuleCount: tpl.length, childRuleCount: children.length, forwardRuleCount: tpl.length + children.length,
    forwardRules: [...tpl, ...children].slice(0, 8).map((r) => ({ id: Number(r.id), name: String(r.name || `规则 #${r.id}`), sourcePort: Number(r.sourcePort || 0), targetIp: String(r.targetIp || ""), targetPort: Number(r.targetPort || 0), managed: !r.isForwardGroupTemplate })),
  };
}
export async function deleteForwardGroupWithImpact(id: number, confirmRules?: boolean) {
  if (!await db.getForwardGroupById(id)) throw new Error("转发组不存在");
  const impact = await getForwardGroupDeleteImpact(id);
  if (impact.forwardRuleCount > 0 && !confirmRules) throw new Error(`此转发组仍有关联转发规则 ${impact.forwardRuleCount} 条，请确认后再删除`);
  await db.deleteForwardGroup(id);
  clearForwardGroupAutoHopLatencyState(id);
  return { success: true };
}
export async function runForwardGroupChainSelfTest(groupId: number) {
  const group = await db.getForwardGroupById(groupId) as any;
  if (!group) throw new Error("转发链不存在");
  if (String(group.groupMode || "failover") !== "chain") throw new Error("仅转发链支持链路自测");
  const probes = await db.getForwardGroupChainProbes(groupId, { includeFinalTarget: false });
  if (!probes.length) throw new Error("转发链没有可测试的有效链路");
  const batchId = `fc-${randomUUID()}`, testHostIds = new Set<number>();
  await db.withDatabaseTransaction(async () => {
    for (const p of probes) {
      await db.createForwardTest({
        ruleId: 0, hostId: p.fromHostId, userId: Number(group.userId), status: "pending", listenOk: false, targetReachable: false, forwardOk: false, message: null, batchId,
        requestMessage: JSON.stringify({ kind: "forward-chain", groupId, entryIp: p.targetIp, entrySourcePort: p.targetPort, targetIp: p.targetIp, targetPort: p.targetPort, method: p.method, hopLabel: p.hopLabel, routeLabel: p.routeLabel, batchId, runtimeDependent: p.runtimeDependent }),
      } as any);
      testHostIds.add(p.fromHostId);
    }
  });
  appendPanelLog("info", `[SelfTest] forward-chain=${groupId} batch=${batchId} queued segments=${probes.length} sourceHosts=${testHostIds.size}`);
  for (const hostId of testHostIds) pushAgentRefresh(hostId, "forward-chain-selftest", { urgent: true });
  return { success: false, pending: true, queued: probes.length };
}
