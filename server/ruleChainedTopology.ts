import * as db from "./db";
import { registerDatabaseCloseHook } from "./dbRuntime";
import { getTopologyEpoch } from "./agentHeartbeatGate";
import { canUseForwardRuleResource, getLinkAccessScope, type LinkAccessScope } from "./linkAccessView";
import { parseLatencyEpochMs, planManualTunnelProbes, TUNNEL_RULE_LATENCY_FRESH_MS, tunnelProbeMethod, type ManualTunnelProbe } from "./linkLatencyState";
import { groupByNum, posInt as posId, rowBool as dbBool } from "./repositories/repositoryUtils";
import { countryCodeToEmoji, hostGeoForDisplay } from "./hostGeo";
import { hostAddressOptions, normalizeHostIp } from "../shared/hostMeta";
import { linkProbeMethodForRule, normalizeLinkProbeMethod, type LinkProbeMethod } from "../shared/diagnostics";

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
type GlobalTopoSnapshot = { epoch: number; hostById: Map<number, any>; hostTokensById: Map<number, Set<string>>; hostIdsByToken: Map<string, number[]>; tunnelById: Map<number, any>; groupById: Map<number, any>; tunnelHopsById: Map<number, any[]>; tunnelExitsById: Map<number, any[]>; childRulesByTemplateId: Map<number, any[]>; candidates: Candidate[]; candidatesByPort: Map<number, Candidate[]>; targetTokensByPort: Map<number, Set<string>> };
type TopoCtx = GlobalTopoSnapshot & { viewerVisibleHostIds: Set<number> | null; viewerId: number; viewerScope: LinkAccessScope | null; nodeMeta: Record<string, ChainedNodeMeta>; nodeTooltips: Record<string, ChainedNodeTooltip> };
const PERIODIC_CACHE_TTL_MS = 30_000, PERIODIC_CACHE_MAX = 1024, GLOBAL_TOPO_TTL_MS = 10_000;
const periodicCache = new Map<string, { epoch: number; expiresAt: number; value: { isChained: boolean; legs: ChainedPeriodicLeg[] } }>(), periodicInFlight = new Map<string, Promise<{ isChained: boolean; legs: ChainedPeriodicLeg[] }>>();
let globalTopoCache: { epoch: number; expiresAt: number; value: GlobalTopoSnapshot } | null = null, globalTopoInFlight: { epoch: number; promise: Promise<GlobalTopoSnapshot> } | null = null;
const topoStats = { builds: 0, fastExits: 0 };
export const getGlobalTopoSnapshotStats = () => ({ ...topoStats, cached: globalTopoCache !== null });
export function resetGlobalTopoSnapshotStats() { topoStats.builds = topoStats.fastExits = 0; }
registerDatabaseCloseHook(() => { periodicCache.clear(); periodicInFlight.clear(); globalTopoCache = null; globalTopoInFlight = null; });
export function normalizeAddressToken(v: unknown): string { const raw = String(v || "").trim().replace(/^tcp:\/\//i, "").replace(/^\[(.*)\]$/, "$1").replace(/\.$/, "").toLowerCase(); return raw ? (normalizeHostIp(raw, "ipv6") || normalizeHostIp(raw, "ipv4") || raw) : ""; }
export const isLoopbackAddressToken = (t: string): boolean => !!t && (["localhost", "ip6-localhost", "::1", "0:0:0:0:0:0:0:1", "127.0.0.1"].includes(t) || (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(t) && t.startsWith("127.")));
const fmtAddrPort = (addr: string, port: number) => { const c = String(addr || "").trim().replace(/^\[|\]$/g, ""); return !c ? (port > 0 ? `:${port}` : "") : `${c.includes(":") ? `[${c}]` : c}${port > 0 ? `:${port}` : ""}`; };
const protoOverlap = (a: unknown, b: unknown) => { const x = String(a || "both").trim().toLowerCase(), y = String(b || "both").trim().toLowerCase(); return !x || x === "both" || !y || y === "both" || x === y; };
const hostLabel = (h: any, id?: number) => { const hid = posId(h?.id ?? id); return String(h?.name || (hid ? `主机 #${hid}` : "")).trim() || "节点"; };
const normCC = (v: unknown) => { const c = String(v || "").trim().toUpperCase(); return /^[A-Z]{2}$/.test(c) ? c : ""; };
const safeAddrs = (h: any) => h ? Array.from(new Set([h.entryIp, h.ipv4, h.ipv6, h.ip, h.tunnelEntryIp].map((v) => String(v || "").trim()).filter(Boolean))) : [];
const buildMeta = (host: any, fb?: string): ChainedNodeMeta | undefined => { const label = host ? hostLabel(host) : String(fb || "").trim(); if (!label) return undefined; const cc = normCC(host?.geoCountryCodeOverride || host?.geoCountryCode); return { label, emoji: String(host?.geoEmoji || "").trim() || countryCodeToEmoji(cc) || null, countryCode: cc || null, region: [host?.geoCountryName || cc, host?.geoRegion].map((v) => String(v || "").trim()).filter(Boolean).join(" / ") || null, address: safeAddrs(host).join(" / ") || null }; };
const addMetaAliases = (target: Record<string, ChainedNodeMeta>, aliases: Array<unknown>, meta?: ChainedNodeMeta) => { if (!meta) return; for (const raw of [...aliases, meta.label]) { const t = String(raw || "").trim(); if (t) target[t] = target[t.toLowerCase()] = meta; } };
const recHostMeta = (target: Record<string, ChainedNodeMeta>, host: any, hostId?: number) => { const id = posId(host?.id ?? hostId), meta = buildMeta(host, id ? `主机 #${id}` : undefined); addMetaAliases(target, [id ? String(id) : "", id ? `主机 #${id}` : "", id ? `主机${id}` : "", ...safeAddrs(host)], meta); return meta; };
const addTip = (tips: Record<string, ChainedNodeTooltip>, label: string, title: string, line: string, item?: ChainedNodeTooltipItem) => { const k = String(label || "").trim(); if (!k || !line) return; const ex = tips[k]; if (!ex) tips[k] = { title, lines: [line], ...(item ? { items: [item] } : {}) }; else if (!ex.lines.includes(line)) { ex.lines.push(line); if (item) (ex.items ||= []).push(item); } };
const addTokens = (set: Set<string>, vals: Iterable<unknown>) => { for (const v of vals) { const t = normalizeAddressToken(v); if (t) set.add(t); } };
const hostTokens = (h: any) => { const s = new Set<string>(); if (h) { addTokens(s, [h.ip, ...hostAddressOptions(h, "ipv4"), ...hostAddressOptions(h, "ipv6"), h.entryIp, h.tunnelEntryIp, h.ddnsDomain]); addTokens(s, String(h.lastDdnsValue || "").split(/[,\s]+/)); } return s; };
const groupTokens = (g: any, eg?: any) => { const s = new Set<string>(); addTokens(s, [g?.domain, eg?.domain]); for (const src of [g?.lastDdnsValue, eg?.lastDdnsValue]) addTokens(s, String(src || "").split(/[,\s]+/)); return Array.from(s); };
const enabledHostIds = (g: any) => Array.from(new Set((Array.isArray(g?.members) ? [...g.members] : []).sort((a, b) => Number(a?.priority || 0) - Number(b?.priority || 0)).filter((m) => m?.memberType === "host" && (m?.isEnabled == null || dbBool(m.isEnabled, true))).map((m) => posId(m?.hostId)).filter(Boolean)));
const tunnelEntryIds = (t: any, gMap: Map<number, any>) => { if (!t) return [] as number[]; const eg = posId(t.entryGroupId) ? gMap.get(posId(t.entryGroupId)) : null; if (eg && dbBool(eg.isEnabled, true) && String(eg.groupMode || "") === "entry") { const ids = enabledHostIds(eg); if (ids.length) return ids; } const p = posId(t.entryHostId); return p ? [p] : []; };
const isActiveRule = (r: any, g?: any, t?: any) => !!r && !dbBool(r.pendingDelete) && dbBool(r.isEnabled, true) && !dbBool(r.disabledByTunnel) && !dbBool(r.disabledByGroup) && !dbBool(r.disabledByUser) && (!g || dbBool(g.isEnabled, true)) && (!t || dbBool(t.isEnabled, true));
const isDnatType = (ft: unknown) => ["iptables", "nftables"].includes(String(ft || "").trim().toLowerCase());
const RT_LABELS: Record<RuleChainedRouteType, string> = { tunnel: "隧道转发", chain: "转发链", group: "转发组", port: "端口转发" };
const cachedRows = async (m: Map<number, any[]>, id: number, fn: () => Promise<any>) => { let r = m.get(id); if (!r) { r = (await fn().catch(() => [])) as any[]; m.set(id, r); } return r; };
function buildTunnelSeqs(tunnel: any, probes: ManualTunnelProbe[], hostById: Map<number, any>) {
  const method = tunnelProbeMethod(tunnel), order: string[] = [], byPath = new Map<string, ManualTunnelProbe[]>();
  for (const p of probes) for (const pk of p.pathKeys || ["default"]) { const l = byPath.get(pk); if (l) l.push(p); else { byPath.set(pk, [p]); order.push(pk); } }
  return order.map((key) => {
    const ord = [...(byPath.get(key) || [])].sort((a, b) => a.hopIndex - b.hopIndex);
    return !ord.length ? null : { key, exitHostId: Number(ord[ord.length - 1].toHostId), edges: ord.map((p): EdgeDraft => ({ kind: "tunnel-hop", dispatchHostId: p.fromHostId, fromHostId: p.fromHostId, toHostId: p.toHostId, from: hostLabel(hostById.get(p.fromHostId), p.fromHostId), to: hostLabel(hostById.get(p.toHostId), p.toHostId), targetIp: p.targetIp, targetPort: p.targetPort, method, probeTunnelId: Number(tunnel.id) })) };
  }).filter((x): x is NonNullable<typeof x> => !!x);
}
async function buildGlobalTopoSnapshot(epoch: number): Promise<GlobalTopoSnapshot> {
  topoStats.builds++;
  const [rawRules, hostRows, tunnelRows, groupRows] = await Promise.all([db.getForwardRules(), db.getHosts(), db.getTunnels(), db.getForwardGroups(undefined, { includeRuntime: false, full: false })]);
  const hostById = new Map<number, any>(), hostTokensById = new Map<number, Set<string>>(), hostIdsByToken = new Map<string, number[]>();
  for (const rh of hostRows as any[]) {
    const id = posId(rh?.id); if (!id) continue; const h = hostGeoForDisplay(rh), toks = hostTokens(h);
    hostById.set(id, h); hostTokensById.set(id, toks);
    for (const tok of toks) (hostIdsByToken.get(tok) || (hostIdsByToken.set(tok, []), hostIdsByToken.get(tok)!)).push(id);
  }
  const idxMap = (rows: any[]) => new Map<number, any>(rows.map((r) => [posId(r?.id), r]).filter(([id]) => id > 0) as Array<[number, any]>);
  const tunnelById = idxMap(tunnelRows as any[]), groupById = idxMap(groupRows as any[]), candidates: Candidate[] = [], allTunnelIds = Array.from(tunnelById.keys());
  const [allHops, allExits] = allTunnelIds.length ? await Promise.all([db.getTunnelHopsByTunnelIds(allTunnelIds).catch(() => [] as any[]), db.getTunnelExitNodesByTunnelIds(allTunnelIds).catch(() => [] as any[])]) : [[], []];
  const tunnelHopsById = groupByNum(allHops as any[], (r) => posId(r?.tunnelId)), tunnelExitsById = groupByNum(allExits as any[], (r) => posId(r?.tunnelId));
  for (const tid of allTunnelIds) { if (!tunnelHopsById.has(tid)) tunnelHopsById.set(tid, []); if (!tunnelExitsById.has(tid)) tunnelExitsById.set(tid, []); }
  for (const rule of rawRules as any[]) {
    const sp = Number(rule?.sourcePort || 0); if (!Number.isInteger(sp) || sp <= 0 || sp > 65535) continue;
    if (dbBool(rule?.isForwardGroupTemplate) && posId(rule?.forwardGroupId)) {
      const g = groupById.get(posId(rule.forwardGroupId)); if (!g) continue;
      const mode = String(g.groupMode || "failover").trim().toLowerCase(), eg = posId(g.entryGroupId) ? groupById.get(posId(g.entryGroupId)) || null : null, gft = String(g.forwardType || rule.forwardType || "").trim().toLowerCase();
      if (mode === "port" || mode === "chain") {
        const mIds = enabledHostIds(g), extIds = mode === "chain" && eg && dbBool(eg.isEnabled, true) && String(eg.groupMode || "") === "entry" ? enabledHostIds(eg) : [], eIds = mode === "chain" ? (extIds.length ? extIds : mIds.slice(0, 1)) : mIds;
        if (eIds.length && mIds.length) candidates.push({ rule, routeType: mode, sourcePort: sp, isActive: isActiveRule(rule, g), entryHostIds: eIds, domainTokens: groupTokens(g, eg), group: g, entryGroup: eg, tunnel: null, effectiveForwardType: gft, runtimeRule: null });
      } else if (mode === "failover") {
        const rr = (await db.getForwardGroupRuleForSelfTest(rule, g).catch(() => null))?.rule || null, tid = posId(rr?.tunnelId);
        if (tid) { const t = tunnelById.get(tid); if (!t) continue; const teg = posId(t.entryGroupId) ? groupById.get(posId(t.entryGroupId)) || null : null; candidates.push({ rule, routeType: "group", sourcePort: sp, isActive: isActiveRule(rule, g, t), entryHostIds: tunnelEntryIds(t, groupById), domainTokens: groupTokens(g, teg), group: g, entryGroup: teg, tunnel: t, effectiveForwardType: "gost-tunnel", runtimeRule: rr }); }
        else { const hid = posId(rr?.hostId ?? (Array.isArray(g.members) ? g.members.find((m: any) => m?.isEnabled !== false && posId(m?.hostId))?.hostId : 0) ?? rule.hostId); if (hid) candidates.push({ rule, routeType: "group", sourcePort: sp, isActive: isActiveRule(rule, g), entryHostIds: [hid], domainTokens: groupTokens(g, eg), group: g, entryGroup: eg, tunnel: null, effectiveForwardType: String(rr?.forwardType || gft).trim().toLowerCase(), runtimeRule: rr }); }
      }
      continue;
    }
    const tid = posId(rule?.tunnelId);
    if (tid) { const t = tunnelById.get(tid); if (!t) continue; const eg = posId(t.entryGroupId) ? groupById.get(posId(t.entryGroupId)) || null : null, eIds = tunnelEntryIds(t, groupById); if (eIds.length) candidates.push({ rule, routeType: "tunnel", sourcePort: sp, isActive: isActiveRule(rule, null, t), entryHostIds: eIds, domainTokens: groupTokens(null, eg), group: null, entryGroup: eg, tunnel: t, effectiveForwardType: "gost-tunnel", runtimeRule: rule }); continue; }
    const hid = posId(rule?.hostId);
    if (hid) candidates.push({ rule, routeType: "port", sourcePort: sp, isActive: isActiveRule(rule), entryHostIds: [hid], domainTokens: [], group: null, entryGroup: null, tunnel: null, effectiveForwardType: String(rule.forwardType || "").trim().toLowerCase(), runtimeRule: rule });
  }
  candidates.sort((a, b) => (a.isActive !== b.isActive ? (a.isActive ? -1 : 1) : Number(a.rule.id) - Number(b.rule.id)));
  const candidatesByPort = new Map<number, Candidate[]>(), targetTokensByPort = new Map<number, Set<string>>();
  for (const c of candidates) {
    (candidatesByPort.get(c.sourcePort) || (candidatesByPort.set(c.sourcePort, []), candidatesByPort.get(c.sourcePort)!)).push(c);
    const tSet = targetTokensByPort.get(c.sourcePort) || (targetTokensByPort.set(c.sourcePort, new Set()), targetTokensByPort.get(c.sourcePort)!);
    for (const hid of c.entryHostIds) for (const tok of hostTokensById.get(hid) || []) tSet.add(tok);
    for (const dt of c.domainTokens) tSet.add(dt);
  }
  return { epoch, hostById, hostTokensById, hostIdsByToken, tunnelById, groupById, tunnelHopsById, tunnelExitsById, childRulesByTemplateId: new Map(), candidates, candidatesByPort, targetTokensByPort };
}
export async function getGlobalTopoSnapshot(now = Date.now()): Promise<GlobalTopoSnapshot> {
  const epoch = getTopologyEpoch();
  if (globalTopoCache && globalTopoCache.epoch === epoch && globalTopoCache.expiresAt > now) return globalTopoCache.value;
  if (globalTopoInFlight && globalTopoInFlight.epoch === epoch) return globalTopoInFlight.promise;
  const promise = buildGlobalTopoSnapshot(epoch).then((value) => { if (getTopologyEpoch() === epoch) globalTopoCache = { epoch, expiresAt: Date.now() + GLOBAL_TOPO_TTL_MS, value }; return value; }).finally(() => { if (globalTopoInFlight?.promise === promise) globalTopoInFlight = null; });
  globalTopoInFlight = { epoch, promise };
  return promise;
}
export function mayMatchDownstreamRuleSync(targetIp: unknown, targetPort: unknown, now = Date.now()): boolean {
  const snap = globalTopoCache; if (!snap || snap.epoch !== getTopologyEpoch() || snap.expiresAt <= now) return true;
  const port = Number(targetPort || 0), tokens = Number.isInteger(port) && port > 0 && port <= 65535 ? snap.value.targetTokensByPort.get(port) : undefined, tok = tokens ? normalizeAddressToken(targetIp) : "";
  if (tok && (isLoopbackAddressToken(tok) || tokens!.has(tok))) return true;
  topoStats.fastExits++; return false;
}
function matchDownstream(ctx: TopoCtx, fromHid: number, targetIp: unknown, targetPort: unknown, upProto: unknown, visited: Set<number>) {
  const port = Number(targetPort || 0), token = normalizeAddressToken(targetIp), cands = Number.isInteger(port) && port > 0 && port <= 65535 && token ? ctx.candidatesByPort.get(port) : null;
  if (!cands) return null;
  const lo = isLoopbackAddressToken(token);
  for (const d of cands) {
    const cid = posId(d.rule?.id);
    if (!cid || visited.has(cid) || !protoOverlap(upProto, d.rule?.protocol)) continue;
    if (ctx.viewerScope && (Number(d.rule?.userId) !== ctx.viewerId || !canUseForwardRuleResource(d.rule, ctx.viewerScope))) continue;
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
  if (!posId(rtRule?.tunnelId) && dbBool(rootRule?.isForwardGroupTemplate) && posId(rootRule?.forwardGroupId)) {
    const g = await db.getForwardGroupById(posId(rootRule.forwardGroupId)).catch(() => null) as any;
    if (g && String(g.groupMode || "failover") === "failover") try { const sel = await db.getForwardGroupRuleForSelfTest(rootRule, g); if (sel?.rule) rtRule = sel.rule; } catch { return emptyPlan(); }
  }
  const rootTid = posId(rtRule?.tunnelId); if (!rootTid || !mayMatchDownstreamRuleSync(rootRule?.targetIp, rootRule?.targetPort)) return emptyPlan();
  const snap = await getGlobalTopoSnapshot(); if (!mayMatchDownstreamRuleSync(rootRule?.targetIp, rootRule?.targetPort)) return emptyPlan();
  const isAdmin = !viewer || viewer.role === "admin", scope: LinkAccessScope | null = isAdmin ? null : await getLinkAccessScope(viewer);
  const visHosts = !isAdmin && scope ? new Set<number>([...scope.hostIds, ...Array.from(scope.groupHostIds?.values() || []).flatMap((s) => [...s])]) : null;
  const ctx: TopoCtx = { ...snap, viewerVisibleHostIds: visHosts, viewerId: isAdmin ? 0 : Number(viewer.id), viewerScope: scope, nodeMeta: {}, nodeTooltips: {} };
  const rootTun = ctx.tunnelById.get(rootTid) || await db.getTunnelById(rootTid).catch(() => null); if (!rootTun) return emptyPlan();
  const [rootHops, rootExits] = await Promise.all([cachedRows(ctx.tunnelHopsById, rootTid, () => db.getTunnelHops(rootTid)), cachedRows(ctx.tunnelExitsById, rootTid, () => db.getTunnelExitNodes(rootTid))]);
  let rootProbes: ManualTunnelProbe[];
  try { rootProbes = planManualTunnelProbes({ tunnel: rootTun, hops: rootHops, exits: rootExits, entryHostIds: tunnelEntryIds(rootTun, ctx.groupById), hosts: ctx.hostById }); } catch { return emptyPlan(); }
  const rootSeqs = buildTunnelSeqs(rootTun, rootProbes, ctx.hostById); if (!rootSeqs.length) return emptyPlan();
  const rootItem = toHopItem(rootRule, posId(rootRule.forwardGroupId) ? "group" : "tunnel"), complete: CompletePath[] = [];
  let matchedAny = false, pSeq = 0;
  const pushPath = (d: Omit<CompletePath, "key">) => { if (complete.length < 32) complete.push({ key: `cp-${++pSeq}`, ...d }); };
  const addCross = (lbl: string, rt: RuleChainedRouteType, item: RuleChainedHopItem, tAddr: string) => addTip(ctx.nodeTooltips, lbl, lbl, `${RT_LABELS[rt]}：${item.ruleName} (:${item.sourcePort} → ${tAddr})`, { kind: "cross", routeType: rt, ruleName: item.ruleName, sourcePort: item.sourcePort, targetAddr: tAddr });
  type St = { curHid: number; curLbl: string; curUiHid: number | null; curRule: any; edges: EdgeDraft[]; items: RuleChainedHopItem[]; visited: Set<number>; legs: ChainedPeriodicLeg[]; collectLegs: boolean; depth: number };
  const expand = async (st: St): Promise<void> => {
    if (complete.length >= 32) return;
    const tip = String(st.curRule?.targetIp || "").trim().replace(/^\[(.*)\]$/, "$1"), tport = Number(st.curRule?.targetPort || 0), curM = linkProbeMethodForRule(st.curRule);
    const matched = st.depth < 8 ? matchDownstream(ctx, st.curHid, tip, tport, st.curRule?.protocol, st.visited) : null;
    const mkEdge = (to: string, toHid: number | null, ex?: Partial<EdgeDraft>): EdgeDraft => ({ kind: "forward-via-tunnel", dispatchHostId: st.curHid, fromHostId: st.curUiHid, toHostId: toHid, from: st.curLbl, to, targetIp: tip, targetPort: tport, method: curM, probeTunnelId: rootTid, ...ex });
    if (!matched) {
      const tok = normalizeAddressToken(tip), hids = tok && !isLoopbackAddressToken(tok) ? ctx.hostIdsByToken.get(tok) : undefined;
      const tHost = hids ? ctx.hostById.get(hids.find((hid) => ctx.viewerVisibleHostIds === null || ctx.viewerVisibleHostIds.has(hid)) || 0) || null : null;
      const tAddr = fmtAddrPort(tip, tport), tLbl = tHost ? hostLabel(tHost) : tAddr ? `目标 ${tAddr}` : "目标";
      if (tHost) recHostMeta(ctx.nodeMeta, tHost); else addMetaAliases(ctx.nodeMeta, [tLbl, tAddr, tip, `目标 ${tAddr}`], { label: tLbl, address: tAddr || tip || null });
      pushPath({ edges: [...st.edges, mkEdge(tLbl, tHost ? Number(tHost.id) : null)], chainItems: st.items, finalTarget: tAddr || tip, finalTargetIp: tip, finalTargetLabel: tLbl, periodicLegs: st.legs }); return;
    }
    matchedAny = true;
    const { descriptor: desc, matchedEntryHostIds: mEids } = matched, dRule = desc.rule, dRid = Number(dRule.id), dItem = toHopItem(dRule, desc.routeType);
    const nextItems = [...st.items, dItem], nextVis = new Set(st.visited).add(dRid), dM = linkProbeMethodForRule(dRule), dAddr = fmtAddrPort(String(dRule.targetIp || "").trim(), Number(dRule.targetPort || 0));
    const nextLegs = (leg: ChainedPeriodicLeg) => (st.collectLegs ? [...st.legs, leg] : st.legs);
    if (desc.tunnel) {
      const nt = desc.tunnel, ntid = Number(nt.id), disErr = !desc.isActive ? "下游隧道转发规则已停用" : null;
      const [nh, ne] = await Promise.all([cachedRows(ctx.tunnelHopsById, ntid, () => db.getTunnelHops(ntid)), cachedRows(ctx.tunnelExitsById, ntid, () => db.getTunnelExitNodes(ntid))]);
      let tp: ManualTunnelProbe[] = []; try { tp = planManualTunnelProbes({ tunnel: nt, hops: nh, exits: ne, entryHostIds: mEids, hosts: ctx.hostById }); } catch {}
      const seqs = buildTunnelSeqs(nt, tp, ctx.hostById);
      if (!seqs.length) {
        const ehid = mEids[0], eh = ctx.hostById.get(ehid), el = hostLabel(eh, ehid); recHostMeta(ctx.nodeMeta, eh, ehid);
        pushPath({ edges: [...st.edges, mkEdge(el, ehid, { preFailedError: disErr || "下游隧道没有可测试的有效链路", downstreamRuleId: dRid })], chainItems: nextItems, finalTarget: dAddr, finalTargetIp: String(dRule.targetIp || "").trim(), finalTargetLabel: el, periodicLegs: [...st.legs, { ruleId: dRid, childRuleIds: [], isDnatPassthrough: false }] }); return;
      }
      for (const seq of seqs) {
        if (complete.length >= 32) break;
        const feHid = Number(seq.edges[0].fromHostId || mEids[0]), eh = ctx.hostById.get(feHid), el = hostLabel(eh, feHid);
        recHostMeta(ctx.nodeMeta, eh, feHid); addCross(el, desc.routeType, dItem, dAddr);
        const nEdges = [...st.edges, ...(st.curHid !== feHid ? [mkEdge(el, feHid, { preFailedError: disErr, downstreamRuleId: dRid })] : []), ...seq.edges.map((he) => { if (he.toHostId) recHostMeta(ctx.nodeMeta, ctx.hostById.get(he.toHostId), he.toHostId); return { ...he, preFailedError: disErr, downstreamRuleId: dRid }; })];
        const exH = ctx.hostById.get(seq.exitHostId), exL = hostLabel(exH, seq.exitHostId); recHostMeta(ctx.nodeMeta, exH, seq.exitHostId);
        await expand({ curHid: seq.exitHostId, curLbl: exL, curUiHid: seq.exitHostId, curRule: dRule, edges: nEdges, items: nextItems, visited: nextVis, legs: nextLegs({ ruleId: dRid, childRuleIds: [], isDnatPassthrough: false }), collectLegs: false, depth: st.depth + 1 });
      }
      return;
    }
    const isDnat = isDnatType(desc.effectiveForwardType) && curM === "tcp" && dM === "tcp";
    if (desc.routeType === "chain" && desc.group) {
      const cProbes = await db.getForwardGroupChainProbes(Number(desc.group.id), { includeFinalTarget: false, templateRule: dRule }).catch(() => [] as any[]), disErr = !desc.isActive ? "下游端口转发规则已停用" : null;
      const childIds = (await cachedRows(ctx.childRulesByTemplateId, dRid, () => db.getForwardGroupChildRulesForTemplate(dRid))).filter((c: any) => !dbBool(c?.pendingDelete) && dbBool(c?.isEnabled, true)).map((c: any) => Number(c.id));
      for (const ehid of mEids) {
        if (complete.length >= 32) break;
        const eh = ctx.hostById.get(ehid), el = hostLabel(eh, ehid); recHostMeta(ctx.nodeMeta, eh, ehid); addCross(el, "chain", dItem, dAddr);
        const nEdges = [...st.edges, ...(st.curHid !== ehid ? [mkEdge(el, ehid, { dnatPassthrough: isDnat, preFailedError: disErr, downstreamRuleId: dRid })] : [])];
        let tHid = ehid, tLbl = el, tUiHid: number | null = ehid;
        for (const p of cProbes) {
          const pf = posId(p.fromHostId), m = String(p.hopLabel || "").match(/(\d+)\s*->\s*(\d+)/), pt = m ? posId(m[2]) : 0; if (!pf || !pt || (p.hopIndex === 0 && pf !== ehid)) continue;
          const pfh = ctx.hostById.get(pf), pth = ctx.hostById.get(pt); recHostMeta(ctx.nodeMeta, pfh, pf); recHostMeta(ctx.nodeMeta, pth, pt);
          nEdges.push({ kind: "forward-via-tunnel", dispatchHostId: pf, fromHostId: pf, toHostId: pt, from: hostLabel(pfh, pf), to: hostLabel(pth, pt), targetIp: String(p.targetIp || ""), targetPort: Number(p.targetPort || 0), method: normalizeLinkProbeMethod(p.method), dnatPassthrough: isDnat, preFailedError: disErr, downstreamRuleId: dRid, probeTunnelId: rootTid });
          tHid = pt; tLbl = hostLabel(pth, pt); tUiHid = pt;
        }
        await expand({ curHid: tHid, curLbl: tLbl, curUiHid: tUiHid, curRule: dRule, edges: nEdges, items: nextItems, visited: nextVis, legs: nextLegs({ ruleId: dRid, childRuleIds: childIds, isDnatPassthrough: isDnat && st.curHid !== ehid }), collectLegs: st.collectLegs, depth: st.depth + 1 });
      }
      return;
    }
    const isPortG = desc.group && String(desc.group.groupMode || "") === "port", children = isPortG ? await cachedRows(ctx.childRulesByTemplateId, dRid, () => db.getForwardGroupChildRulesForTemplate(dRid)) : [];
    for (const ehid of mEids) {
      if (complete.length >= 32) break;
      const eh = ctx.hostById.get(ehid), el = hostLabel(eh, ehid); recHostMeta(ctx.nodeMeta, eh, ehid);
      let preErr: string | null = !desc.isActive ? "下游端口转发规则已停用" : null, matchChild = 0;
      if (!preErr && isPortG) { const ch = children.find((r: any) => Number(r?.hostId) === ehid && !dbBool(r?.pendingDelete) && dbBool(r?.isEnabled, true)); if (!ch) preErr = "下游端口转发规则尚未同步"; else matchChild = Number(ch.id); }
      const cIds = matchChild ? [matchChild] : desc.runtimeRule && Number(desc.runtimeRule.id) !== dRid ? [Number(desc.runtimeRule.id)] : [];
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
  const edgeMap = new Map<string, { draft: EdgeDraft; hi: number; hc: number; pKeys: Set<string>; next: Set<string>; ord: number }>(); let ordSeq = 0;
  for (const p of complete) {
    const keys = p.edges.map(edgeKey);
    for (let i = 0; i < p.edges.length; i++) {
      const e = p.edges[i], k = keys[i], rec = edgeMap.get(k) || (edgeMap.set(k, { draft: e, hi: i, hc: p.edges.length, pKeys: new Set(), next: new Set(), ord: ordSeq++ }), edgeMap.get(k)!);
      rec.pKeys.add(p.key); if (e.dnatPassthrough && i + 1 < keys.length) rec.next.add(keys[i + 1]);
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
  const rid = posId(rule?.id), tid = posId(rule?.tunnelId);
  if (!rid || !tid || !mayMatchDownstreamRuleSync(rule?.targetIp, rule?.targetPort, nowMs)) return null;
  const epoch = getTopologyEpoch(), k = `${rid}:${tid}:${String(rule.targetIp || "").trim().toLowerCase()}:${Number(rule.targetPort || 0)}`;
  let cached = periodicCache.get(k);
  if (!cached || cached.epoch !== epoch || cached.expiresAt <= nowMs) {
    const flightKey = `${epoch}:${k}`; let flight = periodicInFlight.get(flightKey);
    if (!flight) {
      flight = (async () => {
        const uid = posId(rule?.userId), owner = uid ? await db.getUserById(uid).catch(() => null) : null;
        const plan = await resolveRuleChainedPlan(rule, owner ? { id: Number(owner.id), role: String(owner.role || "user") } : { id: uid, role: "user" }).catch(() => emptyPlan());
        const value = { isChained: plan.isChained, legs: plan.downstreamPeriodicLegs };
        if (getTopologyEpoch() === epoch) { if (periodicCache.size >= PERIODIC_CACHE_MAX) periodicCache.clear(); periodicCache.set(k, { epoch, expiresAt: nowMs + PERIODIC_CACHE_TTL_MS, value }); }
        return value;
      })().finally(() => { if (periodicInFlight.get(flightKey) === flight) periodicInFlight.delete(flightKey); });
      periodicInFlight.set(flightKey, flight);
    }
    cached = { epoch, expiresAt: nowMs + PERIODIC_CACHE_TTL_MS, value: await flight };
  }
  if (!cached.value.isChained) return null;
  const legs = cached.value.legs.filter((l) => !l.isDnatPassthrough), ids = Array.from(new Set(legs.flatMap((l) => [l.ruleId, ...l.childRuleIds]).filter(Boolean)));
  if (!ids.length) return null;
  const latest = new Map<number, any>((await db.getLatestTcpingByRuleIds(ids).catch(() => [] as any[])).map((r) => [posId(r?.ruleId), r]).filter(([id]) => id > 0) as Array<[number, any]>);
  let extra = 0, anyFresh = false;
  for (const leg of legs) {
    const cands = [leg.ruleId, ...leg.childRuleIds].map((id) => latest.get(id)).filter((r) => { const ts = r ? parseLatencyEpochMs(r.recordedAt) : 0; return ts > 0 && nowMs - ts <= TUNNEL_RULE_LATENCY_FRESH_MS; }).sort((a, b) => parseLatencyEpochMs(b.recordedAt) - parseLatencyEpochMs(a.recordedAt));
    if (!cands.length) continue;
    anyFresh = true; if (dbBool(cands[0].isTimeout) || cands[0].latencyMs == null) return { latencyMs: null, isTimeout: true };
    const lat = Number(cands[0].latencyMs); if (Number.isFinite(lat) && lat >= 0) extra += lat;
  }
  return anyFresh ? { latencyMs: Math.round(extra), isTimeout: false } : null;
}
