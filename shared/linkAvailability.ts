import { normalizeExitGroupStrategy } from "./exitStrategy";
import { forwardGroupDdnsHostValue, normalizeForwardGroupRecordType } from "./forwardGroupDdns";
import { hostTrafficExcluded } from "./hostTrafficPolicy";
import { LINK_PROBE_FRESH_MS, LINK_PROBE_MAX_FUTURE_SKEW_MS } from "./linkProbePolicy";

export { LINK_PROBE_FRESH_MS } from "./linkProbePolicy";

export type LinkAvailabilityStatus = "disabled" | "available" | "degraded" | "pending" | "unavailable";
export type LinkAvailabilitySource = "probe" | "hosts" | "config";
export type LinkAvailabilityResult = {
  status: LinkAvailabilityStatus; available: boolean; source: LinkAvailabilitySource; message: string;
  usableHostIds: Set<number>; usableMemberIds: Set<number>;
};
type LinkAvailabilityTranslate = (template: string, args?: ReadonlyArray<string | number>) => string;
type AvailabilityNode = { id: number; available: boolean };
type AlternativeNodeSet = { label: string; nodes: AvailabilityNode[] };
type ProbeInput = { latestLatencyMs?: number | null; latestLatencyIsTimeout?: boolean; latestLatencyAt?: Date | string | number | null };
type AvailabilitySummaryInput = { status?: LinkAvailabilityStatus; available?: boolean; source?: LinkAvailabilitySource; message?: string; usableMemberIds?: unknown[] };

const defaultTranslate: LinkAvailabilityTranslate = (t, args) => (args ? t.replace(/\{(\d+)\}/g, (_, i) => String(args[Number(i)] ?? "")) : t);
const VALID_STATUSES = new Set<LinkAvailabilityStatus>(["disabled", "available", "degraded", "pending", "unavailable"]);
const VALID_SOURCES = new Set<LinkAvailabilitySource>(["probe", "hosts", "config"]);

const timestampMillis = (v: unknown) => {
  if (v instanceof Date) return v.getTime();
  if (typeof v === "number" && Number.isFinite(v)) return v > 0 && v < 1_000_000_000_000 ? v * 1000 : v;
  const ts = new Date(String(v || "")).getTime();
  return Number.isFinite(ts) ? ts : 0;
};

export function resolveFreshLinkProbe(probe: ProbeInput | null | undefined, now = Date.now()): "available" | "unavailable" | null {
  if (!probe) return null;
  const at = timestampMillis(probe.latestLatencyAt);
  if (!(at > 0 && at <= now + LINK_PROBE_MAX_FUTURE_SKEW_MS && now - at <= LINK_PROBE_FRESH_MS)) return null;
  if (probe.latestLatencyIsTimeout) return "unavailable";
  const ms = Number(probe.latestLatencyMs);
  return probe.latestLatencyMs != null && Number.isFinite(ms) && ms >= 0 ? "available" : null;
}

const mkResult = (status: LinkAvailabilityStatus, source: LinkAvailabilitySource, message: string, usableHostIds: Iterable<number> = []): LinkAvailabilityResult => ({
  status, available: status === "available" || status === "degraded", source, message,
  usableHostIds: new Set(Array.from(usableHostIds).filter((id) => Number.isFinite(id) && id > 0)), usableMemberIds: new Set<number>(),
});

function resultFromSummary(s: AvailabilitySummaryInput | null | undefined) {
  if (!s || !VALID_STATUSES.has(s.status as LinkAvailabilityStatus) || !VALID_SOURCES.has(s.source as LinkAvailabilitySource)) return null;
  const status = s.status as LinkAvailabilityStatus;
  const state = mkResult(status, s.source as LinkAvailabilitySource, String(s.message || ""));
  state.available = s.available === undefined ? (status === "available" || status === "degraded") : s.available === true;
  for (const raw of s.usableMemberIds || []) { const id = Number(raw); if (Number.isInteger(id) && id > 0) state.usableMemberIds.add(id); }
  return state;
}

export function resolveLinkAvailability(input: {
  label: string; enabled: boolean; configurationValid?: boolean; configurationMessage?: string;
  probe?: ProbeInput | null; hostsLoaded: boolean; requiredNodes?: AvailabilityNode[]; alternativeNodeSets?: AlternativeNodeSet[];
}, now = Date.now(), tr: LinkAvailabilityTranslate = defaultTranslate): LinkAvailabilityResult {
  if (!input.enabled) return mkResult("disabled", "config", tr("{0}已停用", [input.label]));
  if (input.configurationValid === false) return mkResult("unavailable", "config", input.configurationMessage || tr("{0}配置不完整", [input.label]));
  const probe = resolveFreshLinkProbe(input.probe, now);
  if (probe === "available") return mkResult("available", "probe", tr("最近一次独立探测可达（{0}ms）", [Math.round(Number(input.probe?.latestLatencyMs) || 0)]));
  if (probe === "unavailable") return mkResult("unavailable", "probe", tr("最近一次独立探测不可达"));
  if (!input.hostsLoaded) return mkResult("pending", "hosts", tr("等待主机状态同步"));
  const required = input.requiredNodes || [], alternatives = input.alternativeNodeSets || [], usable = new Set<number>();
  for (const n of required) if (n.available) usable.add(n.id);
  for (const s of alternatives) for (const n of s.nodes) if (n.available) usable.add(n.id);
  if (required.some((n) => !n.available)) return mkResult("unavailable", "hosts", tr("{0}包含离线的必经主机", [input.label]), usable);
  let degraded = false;
  for (const s of alternatives) {
    if (!s.nodes.length) return mkResult("unavailable", "config", tr("{0}没有已启用主机", [s.label]), usable);
    const online = s.nodes.filter((n) => n.available).length;
    if (online === 0) return mkResult("unavailable", "hosts", tr("{0}主机均离线", [s.label]), usable);
    if (online < s.nodes.length) degraded = true;
  }
  return mkResult(degraded ? "degraded" : "available", "hosts", tr(degraded ? "{0}可用，部分备用主机离线" : "{0}包含的主机均在线", [input.label]), usable);
}

const normMode = (g: any): "port" | "chain" | "failover" | "entry" | "exit" => {
  const m = String(g?.groupMode || g?.mode || "failover").toLowerCase();
  return m === "port" || m === "chain" || m === "entry" || m === "exit" ? m : "failover";
};
const enabledMembers = (g: any) => (Array.isArray(g?.members) ? g.members : []).filter((m: any) => m?.isEnabled !== false);
const uniqPos = (vals: unknown[]) => Array.from(new Set<number>(vals.map(Number).filter((id) => Number.isFinite(id) && id > 0)));
const tunnelRouteIds = (t: any): number[] => {
  const explicit = Array.isArray(t?.hopHostIds) ? uniqPos(t.hopHostIds) : [];
  if (explicit.length) return explicit;
  const embedded = Array.isArray(t?.hopHosts) ? uniqPos(t.hopHosts.map((h: any) => h?.id)) : [];
  return embedded.length ? embedded : uniqPos([t?.entryHostId, t?.exitHostId]);
};
const memberHasRecord = (g: any, m: any, hosts: Map<number, any>, tunnels: Map<number, any>) => {
  const t = Number(m?.tunnelId || 0) > 0 ? tunnels.get(Number(m.tunnelId)) : null;
  return !!forwardGroupDdnsHostValue(hosts.get(Number(m?.hostId || t?.entryHostId || 0)), normalizeForwardGroupRecordType(g?.recordType));
};
const endpointMembers = (g: any, hosts: Map<number, any>, tunnels: Map<number, any>) => {
  const hasDomain = !!String(g?.domain || "").trim();
  return enabledMembers(g).filter((m: any) => Number(m?.hostId || 0) > 0 && (normMode(g) !== "entry" || !hasDomain || memberHasRecord(g, m, hosts, tunnels)));
};
const toMemberNode = (m: any, hosts: Map<number, any>, tAvail: Map<number, LinkAvailabilityResult>): AvailabilityNode | null => {
  const tid = Number(m?.tunnelId || 0);
  if (tid > 0) { const ts = tAvail.get(tid); return { id: tid, available: ts ? ts.available : Number(m?.host?.id || 0) > 0 && m?.host?.isOnline === true }; }
  const hid = Number(m?.hostId || 0);
  return hid > 0 ? { id: hid, available: hosts.get(hid)?.isOnline === true } : null;
};

export function buildLinkAvailabilityIndex(
  input: { hosts?: any[]; tunnels?: any[]; groups?: any[]; isTunnelSupported?: (tunnel: any) => boolean; now?: number },
  tr: LinkAvailabilityTranslate = defaultTranslate,
) {
  const hostsLoaded = Array.isArray(input.hosts), tunnels = input.tunnels || [], now = input.now ?? Date.now();
  const hostById = new Map<number, any>(), groupById = new Map<number, any>();
  const addHost = (h: any, preferExisting = true) => {
    const id = Number(h?.id || 0);
    if (id <= 0) return;
    const prev = hostById.get(id);
    hostById.set(id, preferExisting && prev ? { ...h, ...prev } : { ...prev, ...h });
  };
  for (const h of input.hosts || []) addHost(h, false);
  for (const t of tunnels) {
    for (const h of [...(t?.hopHosts || []), ...(t?.entryHosts || []), ...(t?.exitHosts || []), t?.entryHost, t?.exitHost, ...(Array.isArray(t?.loadBalanceExits) ? t.loadBalanceExits.map((e: any) => e?.host) : [])]) addHost(h);
    for (const g of [t?.entryGroup, t?.exitGroup]) { if (Number(g?.id || 0) > 0) groupById.set(Number(g.id), g); for (const m of g?.members || []) addHost(m?.host); }
  }
  for (const g of input.groups || []) { groupById.set(Number(g.id), g); for (const m of g?.members || []) addHost(m?.host); }
  const groups = Array.from(groupById.values()), tunnelById = new Map<number, any>(tunnels.map((t: any) => [Number(t.id), t]));
  const tunnelAvailabilityById = new Map<number, LinkAvailabilityResult>(), groupAvailabilityById = new Map<number, LinkAvailabilityResult>();
  const hostNode = (id: number): AvailabilityNode => ({ id, available: hostById.get(id)?.isOnline === true });
  const tunnelHostNode = (id: number): AvailabilityNode => {
    const h = hostById.get(id);
    return { id, available: h?.isOnline === true && !hostTrafficExcluded(h) };
  };

  for (const tunnel of tunnels) {
    const route = tunnelRouteIds(tunnel), req = new Set<number>(route), alts: AlternativeNodeSet[] = [];
    const eId = Number(tunnel?.entryGroupId || 0), xId = Number(tunnel?.exitGroupId || 0);
    const eGrp = eId > 0 ? groupById.get(eId) : null, xGrp = xId > 0 ? groupById.get(xId) : null;
    let valid = route.length >= 2, msg = tr("隧道至少需要入口和出口主机");
    if (String(tunnel?.relayMode || "").toLowerCase() === "failover" && route.length >= 4) {
      const relays = route.slice(1, -1);
      relays.forEach((id) => req.delete(id));
      alts.push({ label: tr("中转"), nodes: relays.map(tunnelHostNode) });
    }
    const multiEntry = Array.isArray(tunnel?.entryHostIds) ? uniqPos(tunnel.entryHostIds) : [];
    if (eId > 0 && !eGrp) {
      if (multiEntry.length > 0) { if (route.length) req.delete(route[0]); alts.push({ label: tr("多入口"), nodes: multiEntry.map(tunnelHostNode) }); }
      else { valid = false; msg = tr("关联入口组不存在"); }
    } else if (eGrp) {
      const isInt = String(eGrp.name || "").startsWith("__tunnel_entry_");
      if (!eGrp.isEnabled || normMode(eGrp) !== "entry" || (!isInt && !String(eGrp.domain || "").trim())) { valid = false; msg = tr("关联入口组配置不可用"); }
      if (route.length) req.delete(route[0]);
      alts.push({ label: tr(isInt ? "多入口" : "入口组"), nodes: endpointMembers(eGrp, hostById, tunnelById).map((m: any) => tunnelHostNode(Number(m.hostId))) });
    } else if (multiEntry.length > 1) {
      if (route.length) req.delete(route[0]);
      alts.push({ label: tr("多入口"), nodes: multiEntry.map(tunnelHostNode) });
    }
    if (xId > 0 && !xGrp) { valid = false; msg = tr("关联出口组不存在"); }
    else if (xGrp) {
      const gm = endpointMembers(xGrp, hostById, tunnelById);
      const members = normalizeExitGroupStrategy(xGrp.exitStrategy) === "none" ? gm.slice(0, 1) : gm;
      if (!xGrp.isEnabled || normMode(xGrp) !== "exit") { valid = false; msg = tr("关联出口组配置不可用"); }
      if (route.length) req.delete(route[route.length - 1]);
      alts.push({ label: tr("出口组"), nodes: members.map((m: any) => tunnelHostNode(Number(m.hostId))) });
    } else if (tunnel?.loadBalanceEnabled && normalizeExitGroupStrategy(tunnel?.loadBalanceStrategy) !== "none") {
      const exits = uniqPos([route[route.length - 1] || tunnel?.exitHostId || 0, ...(Array.isArray(tunnel?.loadBalanceExits) ? tunnel.loadBalanceExits.filter((i: any) => i?.isEnabled !== false).map((i: any) => i?.hostId || i?.host?.id || 0) : [])]);
      exits.forEach((id) => req.delete(id));
      alts.push({ label: tr("多出口"), nodes: exits.map(tunnelHostNode) });
    }
    const reqNodes = Array.from(req).map(tunnelHostNode);
    const anyTrafficDisabled = reqNodes.some((n) => !n.available && hostById.get(n.id)?.isOnline === true && hostTrafficExcluded(hostById.get(n.id)))
      || alts.some((s) => s.nodes.length > 0 && s.nodes.every((n) => !n.available) && s.nodes.some((n) => hostById.get(n.id)?.isOnline === true && hostTrafficExcluded(hostById.get(n.id))));
    tunnelAvailabilityById.set(Number(tunnel.id), resolveLinkAvailability({
      label: tr("隧道"), enabled: tunnel?.isEnabled !== false && input.isTunnelSupported?.(tunnel) !== false,
      configurationValid: valid && !anyTrafficDisabled, configurationMessage: anyTrafficDisabled ? tr("隧道入口或出口主机月流量已达限，已自动禁用") : msg, probe: anyTrafficDisabled ? null : tunnel, hostsLoaded,
      requiredNodes: reqNodes, alternativeNodeSets: alts,
    }, now, tr));
  }

  for (const group of groups) {
    const mode = normMode(group), members = enabledMembers(group), mNodes = new Map<number, AvailabilityNode>();
    for (const m of members) { const n = toMemberNode(m, hostById, tunnelAvailabilityById); if (n) mNodes.set(Number(m.id), n); }
    let eligible = new Set<number>(members.map((m: any) => Number(m.id))), healthSelected: Set<number> | null = null, state: LinkAvailabilityResult;
    if (mode === "chain") {
      const eId = Number(group?.entryGroupId || 0), eGrp = eId > 0 ? groupById.get(eId) : null;
      const valid = members.length >= (eId > 0 ? 1 : 2) && mNodes.size === members.length && (eId <= 0 || !!eGrp) && (!eGrp || (eGrp.isEnabled !== false && normMode(eGrp) === "entry" && !!String(eGrp.domain || "").trim()));
      state = resolveLinkAvailability({
        label: tr("转发链"), enabled: group?.isEnabled !== false, configurationValid: valid,
        configurationMessage: eId > 0 && !eGrp ? tr("关联入口组不存在") : eGrp ? tr("转发链至少需要一个链路成员及可用入口组") : tr("转发链至少需要两个链路成员"),
        probe: group, hostsLoaded, requiredNodes: Array.from(mNodes.values()),
        alternativeNodeSets: eGrp ? [{ label: tr("入口组"), nodes: endpointMembers(eGrp, hostById, tunnelById).map((m: any) => hostNode(Number(m.hostId))) }] : [],
      }, now, tr);
    } else if (mode === "port") {
      const eId = Number(group?.entryGroupId || 0), eGrp = eId > 0 ? groupById.get(eId) : null, parallel = eId > 0, nodes = Array.from(mNodes.values());
      const multiHost = !parallel && nodes.length > 1;
      state = resolveLinkAvailability({
        label: tr("端口转发"), enabled: group?.isEnabled !== false,
        configurationValid: parallel ? members.length > 0 && mNodes.size === members.length && !!eGrp && eGrp.isEnabled !== false && normMode(eGrp) === "entry" : members.length > 0 && mNodes.size === members.length,
        configurationMessage: parallel ? tr("端口转发需要配置入口主机或有效入口组") : tr("端口转发需要至少一台所属主机"),
        hostsLoaded, requiredNodes: parallel || multiHost ? [] : nodes, alternativeNodeSets: parallel ? [{ label: tr("入口组"), nodes }] : multiHost ? [{ label: tr("入口主机"), nodes }] : [],
      }, now, tr);
    } else {
      const modeLabel = tr(mode === "entry" ? "入口组" : mode === "exit" ? "出口组" : "转发组");
      let cands = members, valid = members.length > 0, msg = tr("{0}没有已启用成员", [modeLabel]);
      if ((mode === "entry" || mode === "failover") && !String(group?.domain || "").trim()) { valid = false; msg = mode === "entry" ? tr("入口组需要指定入口域名") : tr("转发组需要指定 DDNS 域名"); }
      if (mode === "entry" || mode === "failover") {
        cands = cands.filter((m: any) => memberHasRecord(group, m, hostById, tunnelById));
        if (members.length > 0 && cands.length === 0) { valid = false; msg = tr("{0} 记录缺少可用成员地址", [String(group?.recordType || "A").toUpperCase()]); }
      }
      if (mode === "exit" && normalizeExitGroupStrategy(group?.exitStrategy) === "none") cands = cands.slice(0, 1);
      if (String(group?.lastStatus || "").toLowerCase() === "error") { valid = false; msg = String(group?.lastMessage || tr("DDNS 同步异常")); }
      if (group?.chinaHealthCheckEnabled) {
        const st = (m: any) => String(m?.chinaHealthStatus || "unknown").toLowerCase();
        const healthy = cands.filter((m: any) => st(m) === "healthy"), pending = cands.some((m: any) => st(m) !== "healthy" && st(m) !== "unhealthy");
        if (healthy.length > 0) { cands = healthy; if (mode === "entry") healthSelected = new Set(healthy.map((m: any) => Number(m.id))); }
        else if (pending && valid && group?.isEnabled !== false) { groupAvailabilityById.set(Number(group.id), mkResult("pending", "probe", tr("等待入口健康度检测结果"))); continue; }
        else if (valid) { valid = false; msg = tr("入口健康度检测未通过"); }
      }
      eligible = new Set<number>(cands.map((m: any) => Number(m.id)));
      const candNodes = cands.map((m: any) => ({ id: Number(m.id), node: mNodes.get(Number(m.id)) }))
        .filter((i: any) => !!i.node).map((i: any) => ({ ...i.node, available: healthSelected ? healthSelected.has(i.id) : !!i.node.available }));
      state = resolveLinkAvailability({ label: modeLabel, enabled: group?.isEnabled !== false, configurationValid: valid && candNodes.length > 0, configurationMessage: msg, hostsLoaded, alternativeNodeSets: [{ label: modeLabel, nodes: candNodes }] }, now, tr);
    }
    if (state.source === "probe" && state.available) eligible.forEach((id) => state.usableMemberIds.add(id));
    else if (healthSelected && state.available) healthSelected.forEach((id) => state.usableMemberIds.add(id));
    else members.forEach((m: any) => { const id = Number(m.id); if (eligible.has(id) && mNodes.get(id)?.available) state.usableMemberIds.add(id); });
    groupAvailabilityById.set(Number(group.id), state);
  }

  for (const t of tunnels) { if (input.isTunnelSupported?.(t) !== false) { const s = resultFromSummary(t?.availability); if (s) tunnelAvailabilityById.set(Number(t.id), s); } }
  for (const g of groups) { const s = resultFromSummary(g?.availability); if (s) groupAvailabilityById.set(Number(g.id), s); }
  return { tunnelAvailabilityById, groupAvailabilityById };
}
