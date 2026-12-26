import { LINK_PROBE_FRESH_MS, LINK_PROBE_MAX_FUTURE_SKEW_MS } from "./diagnostics";
import { normalizeExitGroupStrategy } from "./forwardTypes";
import { hostTrafficExcluded, normalizeHostIp, type HostTrafficPolicy } from "./hostMeta";

export { LINK_PROBE_FRESH_MS };
export const MAX_FORWARD_GROUP_MEMBERS = 20;

export type ForwardGroupMemberLike = {
  id?: unknown; priority?: unknown; isEnabled?: unknown; memberType?: unknown; hostId?: unknown; tunnelId?: unknown; connectHost?: string;
  host?: { isOnline?: unknown; [key: string]: unknown } | null; tunnel?: unknown;
};
export type ForwardGroupLike<M extends ForwardGroupMemberLike = ForwardGroupMemberLike> = { activeMemberId?: unknown; groupMode?: unknown; members?: ReadonlyArray<M> | null };

export function forwardGroupRouteMembers<M extends ForwardGroupMemberLike>(group: ForwardGroupLike<M> | null | undefined): M[] {
  const activeId = Number(group?.activeMemberId || 0), mode = String(group?.groupMode || "failover");
  return [...(group?.members || [])]
    .filter((m) => m.isEnabled !== false && m.isEnabled !== 0 && m.isEnabled !== "0" && m.isEnabled !== "false")
    .sort((a, b) => {
      if (mode !== "chain" && activeId > 0) { const d = Number(Number(b.id) === activeId) - Number(Number(a.id) === activeId); if (d) return d; }
      if (mode !== "chain" && !activeId) { const d = Number(b.host?.isOnline === true) - Number(a.host?.isOnline === true); if (d) return d; }
      return Number(a.priority || 0) - Number(b.priority || 0) || Number(a.id || 0) - Number(b.id || 0);
    });
}
export function forwardGroupSelfTestSource(test: { requestMessage?: unknown; hostId?: unknown; batchId?: unknown } | null | undefined) {
  if (String(test?.batchId || "").startsWith("pe-")) return null;
  try {
    const req = JSON.parse(String(test?.requestMessage || "")) as Record<string, unknown> | null, hostId = Number(test?.hostId || 0);
    return req?.kind === "forward-group" && Number.isInteger(hostId) && hostId > 0 ? { hostId, label: String(req.sourceLabel || `主机 #${hostId}`), targetLabel: String(req.targetLabel || "") } : null;
  } catch { return null; }
}

export type ForwardGroupRecordType = "A" | "AAAA" | "BOTH" | "CNAME";
export type ForwardGroupDdnsHost = { entryIp?: unknown; ip?: unknown; ipv4?: unknown; ipv6?: unknown; ddnsEnabled?: unknown; ddnsDomain?: unknown };
export const normalizeForwardGroupRecordType = (v: unknown): ForwardGroupRecordType => { const t = String(v || "A").trim().toUpperCase(); return t === "AAAA" || t === "BOTH" || t === "CNAME" ? t : "A"; };
export const splitForwardGroupDdnsValues = (value: string): string[] => [...new Set(value.split(",").map((i) => i.trim()).filter(Boolean))];
export function forwardGroupDdnsHostValue(host: ForwardGroupDdnsHost | null | undefined, recordType: ForwardGroupRecordType): string {
  const unb = (v: unknown) => String(v || "").trim().replace(/^\[([^\]]+)\]$/, "$1"), manual = unb(host?.entryIp);
  if (recordType === "CNAME") return manual && !normalizeHostIp(manual, "ipv4") && !normalizeHostIp(manual, "ipv6") ? manual : host?.ddnsEnabled ? String(host?.ddnsDomain || "").trim() : "";
  const families = recordType === "BOTH" ? (["ipv4", "ipv6"] as const) : ([recordType === "AAAA" ? "ipv6" : "ipv4"] as const);
  return families.map((f) => normalizeHostIp(manual, f) || normalizeHostIp(unb(f === "ipv4" ? host?.ipv4 : host?.ipv6), f) || normalizeHostIp(unb(host?.ip), f)).filter(Boolean).join(",");
}

export type LinkAvailabilityStatus = "disabled" | "available" | "degraded" | "pending" | "unavailable";
export type LinkAvailabilitySource = "probe" | "hosts" | "config";
export type LinkAvailabilityResult = { status: LinkAvailabilityStatus; available: boolean; source: LinkAvailabilitySource; message: string; usableHostIds: Set<number>; usableMemberIds: Set<number> };
type Translate = (template: string, args?: ReadonlyArray<string | number>) => string;
type Node = { id: number; available: boolean };
type AltSet = { label: string; nodes: Node[] };
type ProbeInput = { latestLatencyMs?: number | null; latestLatencyIsTimeout?: boolean | null; latestLatencyAt?: Date | string | number | null };
type SummaryIn = { status?: string; available?: boolean; source?: string; message?: string; usableMemberIds?: ReadonlyArray<unknown> };

export type LinkHostLike = HostTrafficPolicy & ForwardGroupDdnsHost & { id?: unknown; isOnline?: unknown };
export type LinkGroupMemberLike = { id?: unknown; hostId?: unknown; tunnelId?: unknown; isEnabled?: unknown; chinaHealthStatus?: unknown; host?: LinkHostLike | null };
export type LinkGroupLike = ProbeInput & {
  id?: unknown; name?: unknown; groupMode?: unknown; mode?: unknown; isEnabled?: unknown; domain?: unknown; recordType?: unknown;
  entryGroupId?: unknown; exitStrategy?: unknown; lastStatus?: unknown; lastMessage?: unknown; chinaHealthCheckEnabled?: unknown;
  members?: ReadonlyArray<LinkGroupMemberLike> | null; availability?: SummaryIn | null;
};
export type LinkTunnelLike = ProbeInput & {
  id?: unknown; isEnabled?: unknown; entryHostId?: unknown; exitHostId?: unknown; relayMode?: unknown; loadBalanceEnabled?: unknown; loadBalanceStrategy?: unknown;
  hopHostIds?: ReadonlyArray<unknown> | null; hopHosts?: ReadonlyArray<LinkHostLike | null | undefined> | null;
  entryHostIds?: ReadonlyArray<unknown> | null; entryHosts?: ReadonlyArray<LinkHostLike | null | undefined> | null; exitHosts?: ReadonlyArray<LinkHostLike | null | undefined> | null;
  entryHost?: LinkHostLike | null; exitHost?: LinkHostLike | null; entryGroupId?: unknown; exitGroupId?: unknown; entryGroup?: LinkGroupLike | null; exitGroup?: LinkGroupLike | null;
  loadBalanceExits?: ReadonlyArray<{ isEnabled?: unknown; hostId?: unknown; host?: LinkHostLike | null }> | null; availability?: SummaryIn | null;
};

const defaultTr: Translate = (t, args) => (args ? t.replace(/\{(\d+)\}/g, (_, i) => String(args[Number(i)] ?? "")) : t);
const STATUSES = new Set<string>(["disabled", "available", "degraded", "pending", "unavailable"]);
const SOURCES = new Set<string>(["probe", "hosts", "config"]);
const tsMillis = (v: unknown) => v instanceof Date ? v.getTime() : typeof v === "number" && Number.isFinite(v) ? (v > 0 && v < 1e12 ? v * 1000 : v) : (Number.isFinite(new Date(String(v || "")).getTime()) ? new Date(String(v || "")).getTime() : 0);
const mkRes = (status: LinkAvailabilityStatus, source: LinkAvailabilitySource, message: string, usableHostIds: Iterable<number> = []): LinkAvailabilityResult => ({
  status, available: status === "available" || status === "degraded", source, message,
  usableHostIds: new Set(Array.from(usableHostIds).filter((id) => Number.isFinite(id) && id > 0)), usableMemberIds: new Set<number>(),
});

export function resolveFreshLinkProbe(probe: ProbeInput | null | undefined, now = Date.now()): "available" | "unavailable" | null {
  if (!probe) return null;
  const at = tsMillis(probe.latestLatencyAt);
  if (!(at > 0 && at <= now + LINK_PROBE_MAX_FUTURE_SKEW_MS && now - at <= LINK_PROBE_FRESH_MS)) return null;
  if (probe.latestLatencyIsTimeout) return "unavailable";
  const ms = Number(probe.latestLatencyMs);
  return probe.latestLatencyMs != null && Number.isFinite(ms) && ms >= 0 ? "available" : null;
}

function resultFromSummary(s: SummaryIn | null | undefined) {
  if (!s?.status || !s.source || !STATUSES.has(s.status) || !SOURCES.has(s.source)) return null;
  const status = s.status as LinkAvailabilityStatus, state = mkRes(status, s.source as LinkAvailabilitySource, String(s.message || ""));
  state.available = s.available === undefined ? (status === "available" || status === "degraded") : s.available === true;
  for (const raw of s.usableMemberIds || []) { const id = Number(raw); if (Number.isInteger(id) && id > 0) state.usableMemberIds.add(id); }
  return state;
}

export function resolveLinkAvailability(input: {
  label: string; enabled: boolean; configurationValid?: boolean; configurationMessage?: string;
  probe?: ProbeInput | null; hostsLoaded: boolean; requiredNodes?: Node[]; alternativeNodeSets?: AltSet[];
}, now = Date.now(), tr: Translate = defaultTr): LinkAvailabilityResult {
  if (!input.enabled) return mkRes("disabled", "config", tr("{0}已停用", [input.label]));
  if (input.configurationValid === false) return mkRes("unavailable", "config", input.configurationMessage || tr("{0}配置不完整", [input.label]));
  const probe = resolveFreshLinkProbe(input.probe, now);
  if (probe === "available") return mkRes("available", "probe", tr("最近一次独立探测可达（{0}ms）", [Math.round(Number(input.probe?.latestLatencyMs) || 0)]));
  if (probe === "unavailable") return mkRes("unavailable", "probe", tr("最近一次独立探测不可达"));
  if (!input.hostsLoaded) return mkRes("pending", "hosts", tr("等待主机状态同步"));
  const required = input.requiredNodes || [], alternatives = input.alternativeNodeSets || [], usable = new Set<number>();
  for (const n of required) if (n.available) usable.add(n.id);
  for (const s of alternatives) for (const n of s.nodes) if (n.available) usable.add(n.id);
  if (required.some((n) => !n.available)) return mkRes("unavailable", "hosts", tr("{0}包含离线的必经主机", [input.label]), usable);
  let degraded = false;
  for (const s of alternatives) {
    if (!s.nodes.length) return mkRes("unavailable", "config", tr("{0}没有已启用主机", [s.label]), usable);
    const online = s.nodes.filter((n) => n.available).length;
    if (online === 0) return mkRes("unavailable", "hosts", tr("{0}主机均离线", [s.label]), usable);
    if (online < s.nodes.length) degraded = true;
  }
  return mkRes(degraded ? "degraded" : "available", "hosts", tr(degraded ? "{0}可用，部分备用主机离线" : "{0}包含的主机均在线", [input.label]), usable);
}

const normMode = (g: LinkGroupLike): "port" | "chain" | "failover" | "entry" | "exit" => { const m = String(g.groupMode || g.mode || "failover").toLowerCase(); return m === "port" || m === "chain" || m === "entry" || m === "exit" ? m : "failover"; };
const enabledMembers = (g: LinkGroupLike) => (Array.isArray(g.members) ? g.members : []).filter((m) => m?.isEnabled !== false);
const uniqPos = (vals: ReadonlyArray<unknown>) => Array.from(new Set<number>(vals.map(Number).filter((id) => Number.isFinite(id) && id > 0)));
const tunnelRouteIds = (t: LinkTunnelLike): number[] => {
  const explicit = Array.isArray(t.hopHostIds) ? uniqPos(t.hopHostIds) : [];
  if (explicit.length) return explicit;
  const embedded = Array.isArray(t.hopHosts) ? uniqPos(t.hopHosts.map((h) => h?.id)) : [];
  return embedded.length ? embedded : uniqPos([t.entryHostId, t.exitHostId]);
};

export function buildLinkAvailabilityIndex<T extends LinkTunnelLike = LinkTunnelLike>(
  input: { hosts?: ReadonlyArray<LinkHostLike | null | undefined>; tunnels?: ReadonlyArray<T>; groups?: ReadonlyArray<LinkGroupLike>; isTunnelSupported?: (tunnel: T) => boolean; now?: number },
  tr: Translate = defaultTr,
) {
  const hostsLoaded = Array.isArray(input.hosts), tunnels = input.tunnels || [], now = input.now ?? Date.now();
  const hostById = new Map<number, LinkHostLike>(), groupById = new Map<number, LinkGroupLike>();
  const addHost = (h: LinkHostLike | null | undefined, preferExisting = true) => { const id = Number(h?.id || 0); if (!h || id <= 0) return; const prev = hostById.get(id); hostById.set(id, preferExisting && prev ? { ...h, ...prev } : { ...prev, ...h }); };
  for (const h of input.hosts || []) addHost(h, false);
  for (const t of tunnels) {
    for (const h of [...(t.hopHosts || []), ...(t.entryHosts || []), ...(t.exitHosts || []), t.entryHost, t.exitHost, ...(t.loadBalanceExits || []).map((e) => e?.host)]) addHost(h);
    for (const g of [t.entryGroup, t.exitGroup]) if (g && Number(g.id || 0) > 0) { groupById.set(Number(g.id), g); for (const m of g.members || []) addHost(m?.host); }
  }
  for (const g of input.groups || []) { groupById.set(Number(g.id), g); for (const m of g.members || []) addHost(m?.host); }
  const groups = Array.from(groupById.values()), tunnelById = new Map<number, T>(tunnels.map((t) => [Number(t.id), t]));
  const tunnelAvailabilityById = new Map<number, LinkAvailabilityResult>(), groupAvailabilityById = new Map<number, LinkAvailabilityResult>();
  const hostNode = (id: number): Node => ({ id, available: hostById.get(id)?.isOnline === true });
  const tunNode = (id: number): Node => { const h = hostById.get(id); return { id, available: h?.isOnline === true && !hostTrafficExcluded(h) }; };
  const hasRecord = (g: LinkGroupLike, m: LinkGroupMemberLike) => !!forwardGroupDdnsHostValue(hostById.get(Number(m.hostId || (Number(m.tunnelId || 0) > 0 ? tunnelById.get(Number(m.tunnelId))?.entryHostId : 0) || 0)), normalizeForwardGroupRecordType(g.recordType));
  const epMembers = (g: LinkGroupLike) => { const hasDom = !!String(g.domain || "").trim(); return enabledMembers(g).filter((m) => Number(m.hostId || 0) > 0 && (normMode(g) !== "entry" || !hasDom || hasRecord(g, m))); };

  for (const t of tunnels) {
    const route = tunnelRouteIds(t), req = new Set<number>(route), alts: AltSet[] = [];
    const eId = Number(t.entryGroupId || 0), xId = Number(t.exitGroupId || 0), eGrp = eId > 0 ? groupById.get(eId) : null, xGrp = xId > 0 ? groupById.get(xId) : null;
    let valid = route.length >= 2, msg = tr("隧道至少需要入口和出口主机");
    if (String(t.relayMode || "").toLowerCase() === "failover" && route.length >= 4) { const r = route.slice(1, -1); r.forEach((id) => req.delete(id)); alts.push({ label: tr("中转"), nodes: r.map(tunNode) }); }
    const multiEntry = Array.isArray(t.entryHostIds) ? uniqPos(t.entryHostIds) : [];
    const dropEntry = (label: string, ids: number[]) => { if (route.length) req.delete(route[0]); alts.push({ label, nodes: ids.map(tunNode) }); };
    if (eId > 0 && !eGrp) { if (multiEntry.length > 0) dropEntry(tr("多入口"), multiEntry); else { valid = false; msg = tr("关联入口组不存在"); } }
    else if (eGrp) {
      const isInt = String(eGrp.name || "").startsWith("__tunnel_entry_");
      if (!eGrp.isEnabled || normMode(eGrp) !== "entry" || (!isInt && !String(eGrp.domain || "").trim())) { valid = false; msg = tr("关联入口组配置不可用"); }
      dropEntry(tr(isInt ? "多入口" : "入口组"), epMembers(eGrp).map((m) => Number(m.hostId)));
    } else if (multiEntry.length > 1) dropEntry(tr("多入口"), multiEntry);
    if (xId > 0 && !xGrp) { valid = false; msg = tr("关联出口组不存在"); }
    else if (xGrp) {
      const gm = epMembers(xGrp), ms = normalizeExitGroupStrategy(xGrp.exitStrategy) === "none" ? gm.slice(0, 1) : gm;
      if (!xGrp.isEnabled || normMode(xGrp) !== "exit") { valid = false; msg = tr("关联出口组配置不可用"); }
      if (route.length) req.delete(route[route.length - 1]);
      alts.push({ label: tr("出口组"), nodes: ms.map((m) => tunNode(Number(m.hostId))) });
    } else if (t.loadBalanceEnabled && normalizeExitGroupStrategy(t.loadBalanceStrategy) !== "none") {
      const exits = uniqPos([route[route.length - 1] || t.exitHostId || 0, ...(t.loadBalanceExits || []).filter((i) => i?.isEnabled !== false).map((i) => i?.hostId || i?.host?.id || 0)]);
      exits.forEach((id) => req.delete(id));
      alts.push({ label: tr("多出口"), nodes: exits.map(tunNode) });
    }
    const reqNodes = Array.from(req).map(tunNode), blocked = (n: Node) => !n.available && hostById.get(n.id)?.isOnline === true && hostTrafficExcluded(hostById.get(n.id));
    const trafficOff = reqNodes.some(blocked) || alts.some((s) => s.nodes.length > 0 && s.nodes.every((n) => !n.available) && s.nodes.some(blocked));
    tunnelAvailabilityById.set(Number(t.id), resolveLinkAvailability({ label: tr("隧道"), enabled: t.isEnabled !== false && input.isTunnelSupported?.(t) !== false, configurationValid: valid && !trafficOff, configurationMessage: trafficOff ? tr("隧道入口或出口主机月流量已达限，已自动禁用") : msg, probe: trafficOff ? null : t, hostsLoaded, requiredNodes: reqNodes, alternativeNodeSets: alts }, now, tr));
  }

  for (const g of groups) {
    const mode = normMode(g), members = enabledMembers(g), mNodes = new Map<number, Node>();
    for (const m of members) {
      const tid = Number(m.tunnelId || 0), hid = Number(m.hostId || 0);
      const node = tid > 0 ? { id: tid, available: tunnelAvailabilityById.get(tid)?.available ?? (Number(m.host?.id || 0) > 0 && m.host?.isOnline === true) } : hid > 0 ? hostNode(hid) : null;
      if (node) mNodes.set(Number(m.id), node);
    }
    let eligible = new Set<number>(members.map((m) => Number(m.id))), healthSel: Set<number> | null = null, state: LinkAvailabilityResult;
    if (mode === "chain") {
      const eId = Number(g.entryGroupId || 0), eGrp = eId > 0 ? groupById.get(eId) : null;
      const valid = members.length >= (eId > 0 ? 1 : 2) && mNodes.size === members.length && (eId <= 0 || !!eGrp) && (!eGrp || (eGrp.isEnabled !== false && normMode(eGrp) === "entry" && !!String(eGrp.domain || "").trim()));
      state = resolveLinkAvailability({ label: tr("转发链"), enabled: g.isEnabled !== false, configurationValid: valid, configurationMessage: eId > 0 && !eGrp ? tr("关联入口组不存在") : eGrp ? tr("转发链至少需要一个链路成员及可用入口组") : tr("转发链至少需要两个链路成员"), probe: g, hostsLoaded, requiredNodes: Array.from(mNodes.values()), alternativeNodeSets: eGrp ? [{ label: tr("入口组"), nodes: epMembers(eGrp).map((m) => hostNode(Number(m.hostId))) }] : [] }, now, tr);
    } else if (mode === "port") {
      const eId = Number(g.entryGroupId || 0), eGrp = eId > 0 ? groupById.get(eId) : null, par = eId > 0, nodes = Array.from(mNodes.values()), multi = !par && nodes.length > 1;
      state = resolveLinkAvailability({ label: tr("端口转发"), enabled: g.isEnabled !== false, configurationValid: members.length > 0 && mNodes.size === members.length && (!par || (!!eGrp && eGrp.isEnabled !== false && normMode(eGrp) === "entry")), configurationMessage: par ? tr("端口转发需要配置入口主机或有效入口组") : tr("端口转发需要至少一台所属主机"), hostsLoaded, requiredNodes: par || multi ? [] : nodes, alternativeNodeSets: par ? [{ label: tr("入口组"), nodes }] : multi ? [{ label: tr("入口主机"), nodes }] : [] }, now, tr);
    } else {
      const label = tr(mode === "entry" ? "入口组" : mode === "exit" ? "出口组" : "转发组");
      let cands = members, valid = members.length > 0, msg = tr("{0}没有已启用成员", [label]);
      if ((mode === "entry" || mode === "failover") && !String(g.domain || "").trim()) { valid = false; msg = mode === "entry" ? tr("入口组需要指定入口域名") : tr("转发组需要指定 DDNS 域名"); }
      if (mode === "entry" || mode === "failover") { cands = cands.filter((m) => hasRecord(g, m)); if (members.length > 0 && !cands.length) { valid = false; msg = tr("{0} 记录缺少可用成员地址", [String(g.recordType || "A").toUpperCase()]); } }
      if (mode === "exit" && normalizeExitGroupStrategy(g.exitStrategy) === "none") cands = cands.slice(0, 1);
      if (String(g.lastStatus || "").toLowerCase() === "error") { valid = false; msg = String(g.lastMessage || tr("DDNS 同步异常")); }
      if (g.chinaHealthCheckEnabled) {
        const st = (m: LinkGroupMemberLike) => String(m.chinaHealthStatus || "unknown").toLowerCase();
        const healthy = cands.filter((m) => st(m) === "healthy"), pending = cands.some((m) => st(m) !== "healthy" && st(m) !== "unhealthy");
        if (healthy.length > 0) { cands = healthy; if (mode === "entry") healthSel = new Set(healthy.map((m) => Number(m.id))); }
        else if (pending && valid && g.isEnabled !== false) { groupAvailabilityById.set(Number(g.id), mkRes("pending", "probe", tr("等待入口健康度检测结果"))); continue; }
        else if (valid) { valid = false; msg = tr("入口健康度检测未通过"); }
      }
      eligible = new Set<number>(cands.map((m) => Number(m.id)));
      const candNodes: Node[] = [];
      for (const m of cands) { const id = Number(m.id), n = mNodes.get(id); if (n) candNodes.push({ ...n, available: healthSel ? healthSel.has(id) : n.available }); }
      state = resolveLinkAvailability({ label, enabled: g.isEnabled !== false, configurationValid: valid && candNodes.length > 0, configurationMessage: msg, hostsLoaded, alternativeNodeSets: [{ label, nodes: candNodes }] }, now, tr);
    }
    if (state.source === "probe" && state.available) eligible.forEach((id) => state.usableMemberIds.add(id));
    else if (healthSel && state.available) healthSel.forEach((id) => state.usableMemberIds.add(id));
    else members.forEach((m) => { const id = Number(m.id); if (eligible.has(id) && mNodes.get(id)?.available) state.usableMemberIds.add(id); });
    groupAvailabilityById.set(Number(g.id), state);
  }
  for (const t of tunnels) if (input.isTunnelSupported?.(t) !== false) { const s = resultFromSummary(t.availability); if (s) tunnelAvailabilityById.set(Number(t.id), s); }
  for (const g of groups) { const s = resultFromSummary(g.availability); if (s) groupAvailabilityById.set(Number(g.id), s); }
  return { tunnelAvailabilityById, groupAvailabilityById };
}
