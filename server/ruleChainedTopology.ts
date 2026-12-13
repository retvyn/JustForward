import * as db from "./db";
import { registerDatabaseCloseHook } from "./dbRuntime";
import { canUseForwardRuleResource, getLinkAccessScope, type LinkAccessScope } from "./linkAccessView";
import { planManualTunnelProbes, type ManualTunnelProbe } from "./tunnelManualProbe";
import { tunnelProbeMethod } from "./linkTestMessages";
import { queryLatestHistoryRows } from "./repositories/latencyHistoryRepository";
import { rowBool as dbBool } from "./repositories/repositoryUtils";
import { parseLatencyEpochMs, TUNNEL_RULE_LATENCY_FRESH_MS } from "./ruleLatency";
import { hostGeoForDisplay } from "./hostGeoDisplay";
import { hostAddressOptions, normalizeHostIp } from "../shared/hostAddresses";
import { linkProbeMethodForRule, normalizeLinkProbeMethod, type LinkProbeMethod } from "../shared/latencyProbe";

export type RuleChainedRouteType = "tunnel" | "port" | "chain" | "group";
export type RuleChainedHopItem = { ruleId: number; ruleName: string; routeType: RuleChainedRouteType; sourcePort: number; targetIp: string; targetPort: number };
export type ChainedNodeMeta = { label?: string | null; emoji?: string | null; countryCode?: string | null; region?: string | null; address?: string | null };
export type ChainedNodeTooltipItem = { kind: "cross" | "same-virtual" | "same-dnat"; routeType: RuleChainedRouteType; ruleName: string; sourcePort: number; targetAddr: string; hostLabel?: string };
export type ChainedNodeTooltip = { title: string; lines: string[]; items?: ChainedNodeTooltipItem[] };
export type ChainedPlannedSegment = { from: string; to: string; fromHostId: number | null; toHostId: number | null; hopIndex: number | null; hopCount: number | null; fromMeta?: ChainedNodeMeta; toMeta?: ChainedNodeMeta; method?: LinkProbeMethod | null };
export type ChainedProbeRequest = { edgeKey: string; kind: "tunnel-hop" | "forward-via-tunnel"; dispatchHostId: number; fromHostId: number | null; toHostId: number | null; from: string; to: string; targetIp: string; targetPort: number; method: LinkProbeMethod; hopIndex: number; hopCount: number; hopLabel: string; routeLabel: string; pathKeys: string[]; dnatPassthrough?: boolean; nextEdgeKeys?: string[]; preFailedError?: string | null; downstreamRuleId?: number | null; probeTunnelId?: number | null };
export type ChainedPeriodicLeg = { ruleId: number; childRuleIds: number[]; isDnatPassthrough: boolean };
export type ResolvedRuleChainedPlan = { isChained: boolean; chainItems: RuleChainedHopItem[]; finalTarget: string; finalTargetIp: string; sourceLabel: string; targetLabel: string; nodeMeta: Record<string, ChainedNodeMeta>; nodeTooltips: Record<string, ChainedNodeTooltip>; plannedSegments: ChainedPlannedSegment[]; probes: ChainedProbeRequest[]; downstreamPeriodicLegs: ChainedPeriodicLeg[] };
export type ViewerContext = { id: number; role: string } | null | undefined;

type Candidate = { rule: any; routeType: RuleChainedRouteType; sourcePort: number; isActive: boolean; entryHostIds: number[]; domainTokens: string[]; group: any | null; entryGroup: any | null; tunnel: any | null; effectiveForwardType: string; runtimeRule: any | null };
type EdgeDraft = { kind: "tunnel-hop" | "forward-via-tunnel"; dispatchHostId: number; fromHostId: number | null; toHostId: number | null; from: string; to: string; targetIp: string; targetPort: number; method: LinkProbeMethod; dnatPassthrough?: boolean; preFailedError?: string | null; downstreamRuleId?: number | null; probeTunnelId?: number | null };
type CompletePath = { key: string; edges: EdgeDraft[]; chainItems: RuleChainedHopItem[]; finalTarget: string; finalTargetIp: string; finalTargetLabel: string; periodicLegs: ChainedPeriodicLeg[] };
type TopoCtx = { hostById: Map<number, any>; hostTokensById: Map<number, Set<string>>; viewerVisibleHostIds: Set<number> | null; tunnelById: Map<number, any>; groupById: Map<number, any>; tunnelHopsById: Map<number, any[]>; tunnelExitsById: Map<number, any[]>; childRulesByTemplateId: Map<number, any[]>; candidates: Candidate[]; nodeMeta: Record<string, ChainedNodeMeta>; nodeTooltips: Record<string, ChainedNodeTooltip> };

const periodicCache = new Map<string, { expiresAt: number; value: { isChained: boolean; legs: ChainedPeriodicLeg[] } }>();
registerDatabaseCloseHook(() => periodicCache.clear());

const posId = (v: unknown) => { const n = Number(v || 0); return Number.isInteger(n) && n > 0 ? n : 0; };
export function normalizeAddressToken(v: unknown): string {
  const raw = String(v || "").trim().replace(/^tcp:\/\//i, "").replace(/^\[(.*)\]$/, "$1").replace(/\.$/, "").toLowerCase();
  return raw ? (normalizeHostIp(raw, "ipv6") || normalizeHostIp(raw, "ipv4") || raw) : "";
}
export function isLoopbackAddressToken(t: string): boolean {
  return !!t && (["localhost", "ip6-localhost", "::1", "0:0:0:0:0:0:0:1", "127.0.0.1"].includes(t) || (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(t) && t.startsWith("127.")));
}
const fmtAddrPort = (addr: string, port: number) => { const c = String(addr || "").trim().replace(/^\[|\]$/g, ""); if (!c) return port > 0 ? `:${port}` : ""; const h = c.includes(":") ? `[${c}]` : c; return port > 0 ? `${h}:${port}` : h; };
const protoOverlap = (a: unknown, b: unknown) => { const x = String(a || "both").trim().toLowerCase(), y = String(b || "both").trim().toLowerCase(); return !x || x === "both" || !y || y === "both" || x === y; };
const hostLabel = (h: any, id?: number) => { const hid = posId(h?.id ?? id); return String(h?.name || (hid > 0 ? `主机 #${hid}` : "")).trim() || "节点"; };
const normCC = (v: unknown) => { const c = String(v || "").trim().toUpperCase(); return /^[A-Z]{2}$/.test(c) ? c : ""; };
const ccEmoji = (v: unknown) => { const c = normCC(v); return c ? String.fromCodePoint(...[...c].map((ch) => 127397 + ch.charCodeAt(0))) : ""; };
const safeAddrs = (h: any) => h ? Array.from(new Set([h.entryIp, h.ipv4, h.ipv6, h.ip, h.tunnelEntryIp].map((v) => String(v || "").trim()).filter(Boolean))) : [];

function buildMeta(host: any, fb?: string): ChainedNodeMeta | undefined {
  const label = host ? hostLabel(host) : String(fb || "").trim();
  if (!label) return undefined;
  const cc = normCC(host?.geoCountryCodeOverride || host?.geoCountryCode);
  return { label, emoji: String(host?.geoEmoji || "").trim() || ccEmoji(cc) || null, countryCode: cc || null, region: [host?.geoCountryName || cc, host?.geoRegion].map((v) => String(v || "").trim()).filter(Boolean).join(" / ") || null, address: safeAddrs(host).join(" / ") || null };
}
function addMetaAliases(target: Record<string, ChainedNodeMeta>, aliases: Array<unknown>, meta: ChainedNodeMeta | undefined) {
  if (!meta) return;
  for (const raw of [...aliases, meta.label]) { const t = String(raw || "").trim(); if (t) { target[t] = meta; target[t.toLowerCase()] = meta; } }
}
function recHostMeta(target: Record<string, ChainedNodeMeta>, host: any, hostId?: number) {
  const id = posId(host?.id ?? hostId), meta = buildMeta(host, id > 0 ? `主机 #${id}` : undefined);
  if (meta) addMetaAliases(target, [id > 0 ? String(id) : "", id > 0 ? `主机 #${id}` : "", id > 0 ? `主机${id}` : "", ...safeAddrs(host)], meta);
  return meta;
}
function addTip(tips: Record<string, ChainedNodeTooltip>, label: string, title: string, line: string, item?: ChainedNodeTooltipItem) {
  const k = String(label || "").trim(); if (!k || !line) return;
  const ex = tips[k];
  if (!ex) tips[k] = { title, lines: [line], ...(item ? { items: [item] } : {}) };
  else if (!ex.lines.includes(line)) { ex.lines.push(line); if (item) (ex.items ||= []).push(item); }
}
const addTokens = (set: Set<string>, vals: Iterable<unknown>) => { for (const v of vals) { const t = normalizeAddressToken(v); if (t) set.add(t); } };
const hostTokens = (h: any) => { const s = new Set<string>(); if (h) { addTokens(s, [h.ip, ...hostAddressOptions(h, "ipv4"), ...hostAddressOptions(h, "ipv6"), h.entryIp, h.tunnelEntryIp, h.ddnsDomain]); addTokens(s, String(h.lastDdnsValue || "").split(/[,\s]+/)); } return s; };
const groupTokens = (g: any, eg?: any) => { const s = new Set<string>(); addTokens(s, [g?.domain, eg?.domain]); for (const src of [g?.lastDdnsValue, eg?.lastDdnsValue]) addTokens(s, String(src || "").split(/[,\s]+/)); return Array.from(s); };
const enabledHostIds = (g: any) => {
  if (!g || !Array.isArray(g.members)) return [] as number[];
  const seen = new Set<number>(), ids: number[] = [];
  for (const m of [...g.members].sort((a, b) => Number(a?.priority || 0) - Number(b?.priority || 0))) {
    if (m?.memberType !== "host" || (m?.isEnabled != null && !dbBool(m.isEnabled, true))) continue;
    const hid = posId(m?.hostId); if (hid > 0 && !seen.has(hid)) { seen.add(hid); ids.push(hid); }
  }
  return ids;
};
const tunnelEntryIds = (t: any, gMap: Map<number, any>) => {
  if (!t) return [] as number[];
  const eg = posId(t.entryGroupId) > 0 ? gMap.get(posId(t.entryGroupId)) : null;
  if (eg && dbBool(eg.isEnabled, true) && String(eg.groupMode || "") === "entry") { const ids = enabledHostIds(eg); if (ids.length) return ids; }
  const p = posId(t.entryHostId); return p > 0 ? [p] : [];
};
const isActiveRule = (r: any, g?: any, t?: any) => !!r && !dbBool(r.pendingDelete) && dbBool(r.isEnabled, true) && !dbBool(r.disabledByTunnel) && !dbBool(r.disabledByGroup) && !dbBool(r.disabledByUser) && (!g || dbBool(g.isEnabled, true)) && (!t || dbBool(t.isEnabled, true));
const isDnatType = (ft: unknown) => ["iptables", "nftables"].includes(String(ft || "").trim().toLowerCase());
const RT_LABELS: Record<RuleChainedRouteType, string> = { tunnel: "隧道转发", chain: "转发链", group: "转发组", port: "端口转发" };
const cachedRows = async (m: Map<number, any[]>, id: number, fn: () => Promise<any>) => { let r = m.get(id); if (!r) { r = (await fn().catch(() => [])) as any[]; m.set(id, r); } return r; };

function buildTunnelSeqs(tunnel: any, probes: ManualTunnelProbe[], hostById: Map<number, any>) {
  const method = tunnelProbeMethod(tunnel), order: string[] = [], byPath = new Map<string, ManualTunnelProbe[]>();
  for (const p of probes) for (const pk of p.pathKeys || ["default"]) { const l = byPath.get(pk); if (l) l.push(p); else { byPath.set(pk, [p]); order.push(pk); } }
  return order.map((key) => {
    const ord = [...(byPath.get(key) || [])].sort((a, b) => a.hopIndex - b.hopIndex);
    if (!ord.length) return null;
    const edges: EdgeDraft[] = ord.map((p) => ({ kind: "tunnel-hop", dispatchHostId: p.fromHostId, fromHostId: p.fromHostId, toHostId: p.toHostId, from: hostLabel(hostById.get(p.fromHostId), p.fromHostId), to: hostLabel(hostById.get(p.toHostId), p.toHostId), targetIp: p.targetIp, targetPort: p.targetPort, method, probeTunnelId: Number(tunnel.id) }));
    return { key, exitHostId: Number(ord[ord.length - 1].toHostId), edges };
  }).filter((x): x is NonNullable<typeof x> => !!x);
}

async function buildTopoCtx(viewer: ViewerContext): Promise<TopoCtx> {
  const isAdmin = !viewer || viewer.role === "admin", scope: LinkAccessScope | null = isAdmin ? null : await getLinkAccessScope(viewer);
  const [rawRules, hostRows, tunnelRows, groupRows] = await Promise.all([db.getForwardRules(isAdmin ? undefined : viewer.id), db.getHosts(), db.getTunnels(), db.getForwardGroups()]);
  const visRules = isAdmin ? (rawRules as any[]) : (rawRules as any[]).filter((r) => Number(r?.userId) === Number(viewer.id) && canUseForwardRuleResource(r, scope!));
  const hostById = new Map<number, any>(), hostTokensById = new Map<number, Set<string>>();
  for (const rh of hostRows as any[]) { const id = posId(rh?.id); if (id > 0) { const h = hostGeoForDisplay(rh); hostById.set(id, h); hostTokensById.set(id, hostTokens(h)); } }
  let visHosts: Set<number> | null = null;
  if (!isAdmin && scope) { visHosts = new Set<number>(scope.hostIds); for (const gh of scope.groupHostIds?.values() || []) for (const hid of gh) visHosts.add(hid); }
  const idxMap = (rows: any[]) => new Map<number, any>(rows.map((r) => [posId(r?.id), r]).filter(([id]) => id > 0) as Array<[number, any]>);
  const tunnelById = idxMap(tunnelRows as any[]), groupById = idxMap(groupRows as any[]), candidates: Candidate[] = [];

  for (const rule of visRules) {
    const sp = Number(rule?.sourcePort || 0); if (!Number.isInteger(sp) || sp <= 0 || sp > 65535) continue;
    if (dbBool(rule?.isForwardGroupTemplate) && posId(rule?.forwardGroupId) > 0) {
      const g = groupById.get(posId(rule.forwardGroupId)) || null; if (!g) continue;
      const mode = String(g.groupMode || "failover").trim().toLowerCase(), eg = posId(g.entryGroupId) > 0 ? groupById.get(posId(g.entryGroupId)) || null : null;
      const gft = String(g.forwardType || rule.forwardType || "").trim().toLowerCase();
      if (mode === "port" || mode === "chain") {
        const mIds = enabledHostIds(g), extIds = mode === "chain" && eg && dbBool(eg.isEnabled, true) && String(eg.groupMode || "") === "entry" ? enabledHostIds(eg) : [];
        const eIds = mode === "chain" ? (extIds.length ? extIds : mIds.slice(0, 1)) : mIds;
        if (eIds.length && mIds.length) candidates.push({ rule, routeType: mode, sourcePort: sp, isActive: isActiveRule(rule, g), entryHostIds: eIds, domainTokens: groupTokens(g, eg), group: g, entryGroup: eg, tunnel: null, effectiveForwardType: gft, runtimeRule: null });
      } else if (mode === "failover") {
        const rr = (await db.getForwardGroupRuleForSelfTest(rule, g).catch(() => null))?.rule || null, tid = posId(rr?.tunnelId);
        if (tid > 0) {
          const t = tunnelById.get(tid) || null; if (!t) continue;
          const teg = posId(t.entryGroupId) > 0 ? groupById.get(posId(t.entryGroupId)) || null : null;
          candidates.push({ rule, routeType: "group", sourcePort: sp, isActive: isActiveRule(rule, g, t), entryHostIds: tunnelEntryIds(t, groupById), domainTokens: groupTokens(g, teg), group: g, entryGroup: teg, tunnel: t, effectiveForwardType: "gost-tunnel", runtimeRule: rr });
        } else {
          const fb = Array.isArray(g.members) ? g.members.find((m: any) => m?.isEnabled !== false && posId(m?.hostId) > 0) : null;
          const hid = posId(rr?.hostId ?? fb?.hostId ?? rule.hostId);
          if (hid > 0) candidates.push({ rule, routeType: "group", sourcePort: sp, isActive: isActiveRule(rule, g), entryHostIds: [hid], domainTokens: groupTokens(g, eg), group: g, entryGroup: eg, tunnel: null, effectiveForwardType: String(rr?.forwardType || gft).trim().toLowerCase(), runtimeRule: rr });
        }
      }
      continue;
    }
    const tid = posId(rule?.tunnelId);
    if (tid > 0) {
      const t = tunnelById.get(tid) || null; if (!t) continue;
      const eg = posId(t.entryGroupId) > 0 ? groupById.get(posId(t.entryGroupId)) || null : null, eIds = tunnelEntryIds(t, groupById);
      if (eIds.length) candidates.push({ rule, routeType: "tunnel", sourcePort: sp, isActive: isActiveRule(rule, null, t), entryHostIds: eIds, domainTokens: groupTokens(null, eg), group: null, entryGroup: eg, tunnel: t, effectiveForwardType: "gost-tunnel", runtimeRule: rule });
      continue;
    }
    const hid = posId(rule?.hostId);
    if (hid > 0) candidates.push({ rule, routeType: "port", sourcePort: sp, isActive: isActiveRule(rule), entryHostIds: [hid], domainTokens: [], group: null, entryGroup: null, tunnel: null, effectiveForwardType: String(rule.forwardType || "").trim().toLowerCase(), runtimeRule: rule });
  }
  candidates.sort((a, b) => (a.isActive !== b.isActive ? (a.isActive ? -1 : 1) : Number(a.rule.id) - Number(b.rule.id)));
  return { hostById, hostTokensById, viewerVisibleHostIds: visHosts, tunnelById, groupById, tunnelHopsById: new Map(), tunnelExitsById: new Map(), childRulesByTemplateId: new Map(), candidates, nodeMeta: {}, nodeTooltips: {} };
}

function matchDownstream(ctx: TopoCtx, fromHid: number, targetIp: unknown, targetPort: unknown, upProto: unknown, visited: Set<number>) {
  const port = Number(targetPort || 0), token = normalizeAddressToken(targetIp);
  if (!Number.isInteger(port) || port <= 0 || port > 65535 || !token) return null;
  const lo = isLoopbackAddressToken(token);
  for (const d of ctx.candidates) {
    const cid = posId(d.rule?.id);
    if (cid <= 0 || visited.has(cid) || d.sourcePort !== port || !protoOverlap(upProto, d.rule?.protocol)) continue;
    if (lo) { if (fromHid > 0 && d.entryHostIds.includes(fromHid)) return { descriptor: d, matchedEntryHostIds: [fromHid] }; continue; }
    const mIds = d.entryHostIds.filter((hid) => ctx.hostTokensById.get(hid)?.has(token));
    if (mIds.length) return { descriptor: d, matchedEntryHostIds: mIds };
    if (d.domainTokens.includes(token)) return { descriptor: d, matchedEntryHostIds: d.entryHostIds };
  }
  return null;
}

const edgeKey = (e: EdgeDraft) => [e.kind, e.dispatchHostId, e.fromHostId ?? e.from, e.toHostId ?? e.to, e.targetIp, e.targetPort, e.method, e.preFailedError || ""].join("|");
const toHopItem = (r: any, rt: RuleChainedRouteType): RuleChainedHopItem => ({ ruleId: Number(r.id), ruleName: String(r.name || `规则 #${r.id}`), routeType: rt, sourcePort: Number(r.sourcePort || 0), targetIp: String(r.targetIp || "").trim(), targetPort: Number(r.targetPort || 0) });
const emptyPlan = (): ResolvedRuleChainedPlan => ({ isChained: false, chainItems: [], finalTarget: "", finalTargetIp: "", sourceLabel: "", targetLabel: "", nodeMeta: {}, nodeTooltips: {}, plannedSegments: [], probes: [], downstreamPeriodicLegs: [] });

export async function resolveRuleChainedPlan(rootRule: any, viewer: ViewerContext, options: { runtimeRule?: any } = {}): Promise<ResolvedRuleChainedPlan> {
  if (!rootRule) return emptyPlan();
  let rtRule = options.runtimeRule || rootRule;
  if (!posId(rtRule?.tunnelId) && dbBool(rootRule?.isForwardGroupTemplate) && posId(rootRule?.forwardGroupId) > 0) {
    const g = await db.getForwardGroupById(posId(rootRule.forwardGroupId)).catch(() => null) as any;
    if (g && String(g.groupMode || "failover") === "failover") {
      try { const sel = await db.getForwardGroupRuleForSelfTest(rootRule, g); if (sel?.rule) rtRule = sel.rule; } catch { return emptyPlan(); }
    }
  }
  const rootTid = posId(rtRule?.tunnelId); if (rootTid <= 0) return emptyPlan();
  const ctx = await buildTopoCtx(viewer), rootTun = ctx.tunnelById.get(rootTid) || await db.getTunnelById(rootTid).catch(() => null);
  if (!rootTun) return emptyPlan();
  const [rootHops, rootExits] = await Promise.all([cachedRows(ctx.tunnelHopsById, rootTid, () => db.getTunnelHops(rootTid)), cachedRows(ctx.tunnelExitsById, rootTid, () => db.getTunnelExitNodes(rootTid))]);
  let rootProbes: ManualTunnelProbe[];
  try { rootProbes = planManualTunnelProbes({ tunnel: rootTun, hops: rootHops, exits: rootExits, entryHostIds: tunnelEntryIds(rootTun, ctx.groupById), hosts: ctx.hostById }); } catch { return emptyPlan(); }
  const rootSeqs = buildTunnelSeqs(rootTun, rootProbes, ctx.hostById);
  if (!rootSeqs.length) return emptyPlan();

  const rootItem = toHopItem(rootRule, posId(rootRule.forwardGroupId) > 0 ? "group" : "tunnel");
  const complete: CompletePath[] = []; let matchedAny = false, pSeq = 0;
  const pushPath = (d: Omit<CompletePath, "key">) => { if (complete.length < 32) complete.push({ key: `cp-${++pSeq}`, ...d }); };
  const addCross = (lbl: string, rt: RuleChainedRouteType, item: RuleChainedHopItem, tAddr: string) =>
    addTip(ctx.nodeTooltips, lbl, lbl, `${RT_LABELS[rt]}：${item.ruleName} (:${item.sourcePort} → ${tAddr})`, { kind: "cross", routeType: rt, ruleName: item.ruleName, sourcePort: item.sourcePort, targetAddr: tAddr });

  type St = { curHid: number; curLbl: string; curUiHid: number | null; curRule: any; edges: EdgeDraft[]; items: RuleChainedHopItem[]; visited: Set<number>; legs: ChainedPeriodicLeg[]; collectLegs: boolean; depth: number };

  const expand = async (st: St): Promise<void> => {
    if (complete.length >= 32) return;
    const tip = String(st.curRule?.targetIp || "").trim().replace(/^\[(.*)\]$/, "$1"), tport = Number(st.curRule?.targetPort || 0), curM = linkProbeMethodForRule(st.curRule);
    const matched = st.depth < 8 ? matchDownstream(ctx, st.curHid, tip, tport, st.curRule?.protocol, st.visited) : null;
    const mkEdge = (to: string, toHid: number | null, ex?: Partial<EdgeDraft>): EdgeDraft => ({ kind: "forward-via-tunnel", dispatchHostId: st.curHid, fromHostId: st.curUiHid, toHostId: toHid, from: st.curLbl, to, targetIp: tip, targetPort: tport, method: curM, probeTunnelId: rootTid, ...ex });

    if (!matched) {
      const tok = normalizeAddressToken(tip);
      let tHost: any = null;
      if (tok && !isLoopbackAddressToken(tok)) for (const [hid, toks] of ctx.hostTokensById) if ((ctx.viewerVisibleHostIds === null || ctx.viewerVisibleHostIds.has(hid)) && toks.has(tok)) { tHost = ctx.hostById.get(hid) || null; break; }
      const tAddr = fmtAddrPort(tip, tport), tLbl = tHost ? hostLabel(tHost) : tAddr ? `目标 ${tAddr}` : "目标";
      if (tHost) recHostMeta(ctx.nodeMeta, tHost); else addMetaAliases(ctx.nodeMeta, [tLbl, tAddr, tip, `目标 ${tAddr}`], { label: tLbl, address: tAddr || tip || null });
      pushPath({ edges: [...st.edges, mkEdge(tLbl, tHost ? Number(tHost.id) : null)], chainItems: st.items, finalTarget: tAddr || tip, finalTargetIp: tip, finalTargetLabel: tLbl, periodicLegs: st.legs });
      return;
    }

    matchedAny = true;
    const { descriptor: desc, matchedEntryHostIds: mEids } = matched, dRule = desc.rule, dRid = Number(dRule.id), dItem = toHopItem(dRule, desc.routeType);
    const nextItems = [...st.items, dItem], nextVis = new Set(st.visited).add(dRid), dM = linkProbeMethodForRule(dRule);
    const dAddr = fmtAddrPort(String(dRule.targetIp || "").trim(), Number(dRule.targetPort || 0));
    const nextLegs = (leg: ChainedPeriodicLeg) => (st.collectLegs ? [...st.legs, leg] : st.legs);

    if (desc.tunnel) {
      const nt = desc.tunnel, ntid = Number(nt.id), disErr = !desc.isActive ? "下游隧道转发规则已停用" : null;
      const [nh, ne] = await Promise.all([cachedRows(ctx.tunnelHopsById, ntid, () => db.getTunnelHops(ntid)), cachedRows(ctx.tunnelExitsById, ntid, () => db.getTunnelExitNodes(ntid))]);
      let tp: ManualTunnelProbe[] = []; try { tp = planManualTunnelProbes({ tunnel: nt, hops: nh, exits: ne, entryHostIds: mEids, hosts: ctx.hostById }); } catch {}
      const seqs = buildTunnelSeqs(nt, tp, ctx.hostById);
      if (!seqs.length) {
        const ehid = mEids[0], eh = ctx.hostById.get(ehid), el = hostLabel(eh, ehid); recHostMeta(ctx.nodeMeta, eh, ehid);
        pushPath({ edges: [...st.edges, mkEdge(el, ehid, { preFailedError: disErr || "下游隧道没有可测试的有效链路", downstreamRuleId: dRid })], chainItems: nextItems, finalTarget: dAddr, finalTargetIp: String(dRule.targetIp || "").trim(), finalTargetLabel: el, periodicLegs: [...st.legs, { ruleId: dRid, childRuleIds: [], isDnatPassthrough: false }] });
        return;
      }
      for (const seq of seqs) {
        if (complete.length >= 32) break;
        const feHid = Number(seq.edges[0].fromHostId || mEids[0]), eh = ctx.hostById.get(feHid), el = hostLabel(eh, feHid);
        recHostMeta(ctx.nodeMeta, eh, feHid); addCross(el, desc.routeType, dItem, dAddr);
        const nEdges = [...st.edges];
        if (st.curHid !== feHid) nEdges.push(mkEdge(el, feHid, { preFailedError: disErr, downstreamRuleId: dRid }));
        for (const he of seq.edges) { if (he.toHostId) recHostMeta(ctx.nodeMeta, ctx.hostById.get(he.toHostId), he.toHostId); nEdges.push({ ...he, preFailedError: disErr, downstreamRuleId: dRid }); }
        const exH = ctx.hostById.get(seq.exitHostId), exL = hostLabel(exH, seq.exitHostId); recHostMeta(ctx.nodeMeta, exH, seq.exitHostId);
        await expand({ curHid: seq.exitHostId, curLbl: exL, curUiHid: seq.exitHostId, curRule: dRule, edges: nEdges, items: nextItems, visited: nextVis, legs: nextLegs({ ruleId: dRid, childRuleIds: [], isDnatPassthrough: false }), collectLegs: false, depth: st.depth + 1 });
      }
      return;
    }

    if (desc.routeType === "chain" && desc.group) {
      const cProbes = await db.getForwardGroupChainProbes(Number(desc.group.id), { includeFinalTarget: false, templateRule: dRule }).catch(() => [] as any[]);
      const disErr = !desc.isActive ? "下游端口转发规则已停用" : null, isDnat = isDnatType(desc.effectiveForwardType) && curM === "tcp" && dM === "tcp";
      const childIds = (await cachedRows(ctx.childRulesByTemplateId, dRid, () => db.getForwardGroupChildRulesForTemplate(dRid))).filter((c: any) => !dbBool(c?.pendingDelete) && dbBool(c?.isEnabled, true)).map((c: any) => Number(c.id));
      for (const ehid of mEids) {
        if (complete.length >= 32) break;
        const eh = ctx.hostById.get(ehid), el = hostLabel(eh, ehid); recHostMeta(ctx.nodeMeta, eh, ehid); addCross(el, "chain", dItem, dAddr);
        const nEdges = [...st.edges]; let tHid = ehid, tLbl = el, tUiHid: number | null = ehid;
        if (st.curHid !== ehid) nEdges.push(mkEdge(el, ehid, { dnatPassthrough: isDnat, preFailedError: disErr, downstreamRuleId: dRid }));
        for (const p of cProbes) {
          const pf = posId(p.fromHostId), m = String(p.hopLabel || "").match(/(\d+)\s*->\s*(\d+)/), pt = m ? posId(m[2]) : 0;
          if (pf <= 0 || pt <= 0 || (p.hopIndex === 0 && pf !== ehid)) continue;
          const pfh = ctx.hostById.get(pf), pth = ctx.hostById.get(pt); recHostMeta(ctx.nodeMeta, pfh, pf); recHostMeta(ctx.nodeMeta, pth, pt);
          nEdges.push({ kind: "forward-via-tunnel", dispatchHostId: pf, fromHostId: pf, toHostId: pt, from: hostLabel(pfh, pf), to: hostLabel(pth, pt), targetIp: String(p.targetIp || ""), targetPort: Number(p.targetPort || 0), method: normalizeLinkProbeMethod(p.method), dnatPassthrough: isDnat, preFailedError: disErr, downstreamRuleId: dRid, probeTunnelId: rootTid });
          tHid = pt; tLbl = hostLabel(pth, pt); tUiHid = pt;
        }
        await expand({ curHid: tHid, curLbl: tLbl, curUiHid: tUiHid, curRule: dRule, edges: nEdges, items: nextItems, visited: nextVis, legs: nextLegs({ ruleId: dRid, childRuleIds: childIds, isDnatPassthrough: isDnat && st.curHid !== ehid }), collectLegs: st.collectLegs, depth: st.depth + 1 });
      }
      return;
    }

    const isPortG = desc.group && String(desc.group.groupMode || "") === "port";
    const children = isPortG ? await cachedRows(ctx.childRulesByTemplateId, dRid, () => db.getForwardGroupChildRulesForTemplate(dRid)) : [];
    for (const ehid of mEids) {
      if (complete.length >= 32) break;
      const eh = ctx.hostById.get(ehid), el = hostLabel(eh, ehid); recHostMeta(ctx.nodeMeta, eh, ehid);
      let preErr: string | null = !desc.isActive ? "下游端口转发规则已停用" : null, matchChild = 0;
      if (!preErr && isPortG) { const ch = children.find((r: any) => Number(r?.hostId) === ehid && !dbBool(r?.pendingDelete) && dbBool(r?.isEnabled, true)); if (!ch) preErr = "下游端口转发规则尚未同步"; else matchChild = Number(ch.id); }
      const isDnat = isDnatType(desc.effectiveForwardType) && curM === "tcp" && dM === "tcp";
      const cIds = matchChild > 0 ? [matchChild] : desc.runtimeRule && Number(desc.runtimeRule.id) !== dRid ? [Number(desc.runtimeRule.id)] : [];
      if (st.curHid !== ehid) {
        addCross(el, desc.routeType, dItem, dAddr);
        await expand({ curHid: ehid, curLbl: el, curUiHid: ehid, curRule: dRule, edges: [...st.edges, mkEdge(el, ehid, { dnatPassthrough: isDnat, preFailedError: preErr, downstreamRuleId: dRid })], items: nextItems, visited: nextVis, legs: nextLegs({ ruleId: dRid, childRuleIds: cIds, isDnatPassthrough: isDnat }), collectLegs: st.collectLegs, depth: st.depth + 1 });
      } else if (!isDnat) {
        const vl = `${dItem.ruleName} (:${dItem.sourcePort})`;
        addMetaAliases(ctx.nodeMeta, [vl], { ...(buildMeta(eh, el) || {}), label: vl, address: fmtAddrPort(tip, dItem.sourcePort) });
        addTip(ctx.nodeTooltips, vl, dItem.ruleName, `${el} · ${RT_LABELS[desc.routeType]} :${dItem.sourcePort} → ${dAddr}`, { kind: "same-virtual", routeType: desc.routeType, ruleName: dItem.ruleName, sourcePort: dItem.sourcePort, targetAddr: dAddr, hostLabel: el });
        await expand({ curHid: ehid, curLbl: vl, curUiHid: null, curRule: dRule, edges: [...st.edges, mkEdge(vl, null, { preFailedError: preErr, downstreamRuleId: dRid })], items: nextItems, visited: nextVis, legs: nextLegs({ ruleId: dRid, childRuleIds: cIds, isDnatPassthrough: false }), collectLegs: st.collectLegs, depth: st.depth + 1 });
      } else {
        addTip(ctx.nodeTooltips, st.curLbl, st.curLbl, `本机串联 ${RT_LABELS[desc.routeType]}：${dItem.ruleName} (:${dItem.sourcePort} → ${dAddr})`, { kind: "same-dnat", routeType: desc.routeType, ruleName: dItem.ruleName, sourcePort: dItem.sourcePort, targetAddr: dAddr });
        await expand({ curHid: ehid, curLbl: st.curLbl, curUiHid: st.curUiHid, curRule: dRule, edges: [...st.edges], items: nextItems, visited: nextVis, legs: nextLegs({ ruleId: dRid, childRuleIds: cIds, isDnatPassthrough: false }), collectLegs: st.collectLegs, depth: st.depth + 1 });
      }
    }
  };

  for (const seq of rootSeqs) {
    if (complete.length >= 32) break;
    for (const e of seq.edges) { if (e.fromHostId) recHostMeta(ctx.nodeMeta, ctx.hostById.get(e.fromHostId), e.fromHostId); if (e.toHostId) recHostMeta(ctx.nodeMeta, ctx.hostById.get(e.toHostId), e.toHostId); }
    const exH = ctx.hostById.get(seq.exitHostId), exL = hostLabel(exH, seq.exitHostId); recHostMeta(ctx.nodeMeta, exH, seq.exitHostId);
    await expand({ curHid: seq.exitHostId, curLbl: exL, curUiHid: seq.exitHostId, curRule: rootRule, edges: [...seq.edges], items: [rootItem], visited: new Set([Number(rootRule.id)]), legs: [], collectLegs: true, depth: 0 });
  }
  if (!matchedAny || !complete.length) return emptyPlan();

  const edgeMap = new Map<string, { draft: EdgeDraft; hi: number; hc: number; pKeys: Set<string>; next: Set<string>; ord: number }>();
  let ordSeq = 0;
  for (const p of complete) {
    const keys = p.edges.map(edgeKey);
    for (let i = 0; i < p.edges.length; i += 1) {
      const e = p.edges[i], k = keys[i];
      let rec = edgeMap.get(k);
      if (!rec) { rec = { draft: e, hi: i, hc: p.edges.length, pKeys: new Set(), next: new Set(), ord: ordSeq++ }; edgeMap.set(k, rec); }
      rec.pKeys.add(p.key);
      if (e.dnatPassthrough && i + 1 < keys.length) rec.next.add(keys[i + 1]);
    }
  }
  const probes: ChainedProbeRequest[] = Array.from(edgeMap.values()).sort((a, b) => a.hi - b.hi || a.ord - b.ord).map(({ draft: d, hi, hc, pKeys, next }) => ({
    edgeKey: edgeKey(d), kind: d.kind, dispatchHostId: d.dispatchHostId, fromHostId: d.fromHostId, toHostId: d.toHostId, from: d.from, to: d.to, targetIp: d.targetIp, targetPort: d.targetPort, method: d.method,
    hopIndex: hi, hopCount: hc, hopLabel: `${hi + 1}/${hc} ${d.fromHostId ?? "rule"}->${d.toHostId ?? "target"}`, routeLabel: `${d.from} -> ${d.to}`, pathKeys: Array.from(pKeys),
    ...(d.dnatPassthrough ? { dnatPassthrough: true, nextEdgeKeys: Array.from(next) } : {}), ...(d.preFailedError ? { preFailedError: d.preFailedError } : {}), ...(d.downstreamRuleId ? { downstreamRuleId: d.downstreamRuleId } : {}), ...(d.probeTunnelId ? { probeTunnelId: d.probeTunnelId } : {}),
  }));
  const findMeta = (hid: number | null, l: string) => (hid ? ctx.nodeMeta[String(hid)] : undefined) || ctx.nodeMeta[l] || ctx.nodeMeta[l.toLowerCase()];
  const plannedSegments: ChainedPlannedSegment[] = probes.map((p) => ({ from: p.from, to: p.to, fromHostId: p.fromHostId, toHostId: p.toHostId, hopIndex: p.hopIndex, hopCount: p.hopCount, fromMeta: findMeta(p.fromHostId, p.from), toMeta: findMeta(p.toHostId, p.to), method: p.method }));
  const legByRid = new Map<number, ChainedPeriodicLeg>();
  for (const p of complete) for (const leg of p.periodicLegs) {
    const ex = legByRid.get(leg.ruleId);
    if (!ex) legByRid.set(leg.ruleId, { ruleId: leg.ruleId, childRuleIds: [...leg.childRuleIds], isDnatPassthrough: leg.isDnatPassthrough });
    else { ex.childRuleIds = Array.from(new Set([...ex.childRuleIds, ...leg.childRuleIds])); ex.isDnatPassthrough = ex.isDnatPassthrough && leg.isDnatPassthrough; }
  }
  const primary = complete[0], sources = Array.from(new Set(probes.filter((p) => p.hopIndex === 0).map((p) => p.from).filter(Boolean)));
  return { isChained: true, chainItems: primary.chainItems, finalTarget: primary.finalTarget, finalTargetIp: primary.finalTargetIp, sourceLabel: sources.join(" / ") || primary.edges[0]?.from || "", targetLabel: primary.finalTargetLabel, nodeMeta: ctx.nodeMeta, nodeTooltips: ctx.nodeTooltips, plannedSegments, probes, downstreamPeriodicLegs: Array.from(legByRid.values()) };
}

export async function resolveChainedPeriodicDownstreamLatency(rule: any, nowMs = Date.now()): Promise<{ latencyMs: number | null; isTimeout: boolean } | null> {
  const rid = posId(rule?.id), tid = posId(rule?.tunnelId); if (rid <= 0 || tid <= 0) return null;
  const k = `${rid}:${tid}:${String(rule.targetIp || "").trim().toLowerCase()}:${Number(rule.targetPort || 0)}`;
  let cached = periodicCache.get(k);
  if (!cached || cached.expiresAt <= nowMs) {
    const owner = posId(rule?.userId) > 0 ? await db.getUserById(posId(rule.userId)).catch(() => null) : null;
    const plan = await resolveRuleChainedPlan(rule, owner ? { id: Number(owner.id), role: String(owner.role || "user") } : { id: Number(rule.userId || 0), role: "user" }).catch(() => emptyPlan());
    if (periodicCache.size >= 1024) periodicCache.clear();
    cached = { expiresAt: nowMs + 5_000, value: { isChained: plan.isChained, legs: plan.downstreamPeriodicLegs } };
    periodicCache.set(k, cached);
  }
  if (!cached.value.isChained) return null;
  const legs = cached.value.legs.filter((l) => !l.isDnatPassthrough);
  const ids = Array.from(new Set(legs.flatMap((l) => [l.ruleId, ...l.childRuleIds]).filter((id) => id > 0)));
  if (!ids.length) return null;
  const latest = new Map<number, any>((await queryLatestHistoryRows("tcping_stats", "ruleId", ids, { orderByTime: true }).catch(() => [] as any[])).map((r) => [posId(r?.ruleId), r]).filter(([id]) => id > 0) as Array<[number, any]>);
  let extra = 0, anyFresh = false;
  for (const leg of legs) {
    const cands = [leg.ruleId, ...leg.childRuleIds].map((id) => latest.get(id)).filter((r) => { const ts = r ? parseLatencyEpochMs(r.recordedAt) : 0; return ts > 0 && nowMs - ts <= TUNNEL_RULE_LATENCY_FRESH_MS; }).sort((a, b) => parseLatencyEpochMs(b.recordedAt) - parseLatencyEpochMs(a.recordedAt));
    if (!cands.length) continue;
    anyFresh = true;
    if (dbBool(cands[0].isTimeout) || cands[0].latencyMs == null) return { latencyMs: null, isTimeout: true };
    const lat = Number(cands[0].latencyMs); if (Number.isFinite(lat) && lat >= 0) extra += lat;
  }
  return anyFresh ? { latencyMs: Math.round(extra), isTimeout: false } : null;
}
