import { getLanguage, t, type Language } from "@/i18n";
import { lsGet, lsSet } from "@/lib/utils";
import { formatAddressWithPort, isValidRuleTargetHost, splitRuleTargetLine } from "@/lib/ruleTargetAddress";
import { getTunnelHopIds, getTunnelRouteText } from "@/lib/tunnelDisplay";
import { FORWARD_TYPES, FORWARD_TYPE_LABELS, formatForwardRuleProtocol, type ForwardType } from "@shared/forwardTypes";
import { buildLinkAvailabilityIndex as buildSharedLinkAvail, resolveLinkAvailability as resolveSharedLinkAvail } from "@shared/forwardGroup";
import { trafficMultiplierToInputValue } from "@shared/trafficMultiplier";

export interface IndexedEntityMaps { hostById: Map<number, any>; tunnelById: Map<number, any>; forwardGroupById: Map<number, any>; userById: Map<number, any>; probeByRuleId: Map<number, any>; tunnelRouteById: Map<number, string> }
export type RuleCategoryKind = "local" | "tunnel" | "chain" | "group";
export type RuleProtocol = "tcp" | "udp" | "both";
export type RuleViewMode = "card" | "table";
export type RulePageSize = 12 | 24 | 36 | 48;
export type RuleGroupType = RuleCategoryKind;
export type RuleGroupCollapsedState = Partial<Record<RuleGroupType, boolean>>;
export type RuleCategory = "all" | RuleCategoryKind;
export type RuleCategoryCounts = Record<RuleCategory, number>;
export type RuleTransferScopeType = RuleCategoryKind;
export type RuleResourceFilter = "all" | `${RuleTransferScopeType}` | `${RuleTransferScopeType}:${number}`;
export type RuleEntryAddress = { label: string; value: string };
export type RuleFilterState = {
  filterUser: string; filterResource: RuleResourceFilter; ruleCategory: RuleCategory; searchQuery: string; isAdmin: boolean; userId?: number | null;
  hostById: Map<number, any>; tunnelById: Map<number, any>; userById: Map<number, any>; forwardGroupById: Map<number, any>;
  getRuleEntryHostId: (rule: any) => number; getHostEntryAddresses: (host: any | null | undefined) => RuleEntryAddress[];
  getRuleCategory: (rule: any, forwardGroupById: Map<number, any>) => RuleCategoryKind; getRuleForwardGroupKind: (rule: any, forwardGroupById: Map<number, any>) => "local" | "chain" | "group" | null;
  getForwardGroupKindLabel: (group: any | null | undefined) => string; normalizeForwardGroupModeForRule: (group: any | null | undefined) => "port" | "chain" | "entry" | "exit" | "failover"; isForwardChainGroup: (group: any | null | undefined) => boolean;
};
export interface RuleViewModel { id: number; rule: any; entryHostId: number; entryHost: any | null; tunnel: any | null; forwardGroup: any | null; owner: any | null; probe: any | null; routeLabel: string; category: RuleCategoryKind; searchText: string }
export interface RuleViewCatalog { all: RuleViewModel[]; byId: Map<number, RuleViewModel>; byHostId: Map<number, RuleViewModel[]>; byUserId: Map<number, RuleViewModel[]>; byCategory: Record<RuleCategoryKind, RuleViewModel[]>; index: IndexedEntityMaps }
export interface RuleViewQuery { search?: string; category?: "all" | RuleCategoryKind; userId?: number | null; hostId?: number | null; sortBy?: "order" | "port" | "latency" | "name" }
export type BatchSelectionAction = { type: "toggle"; id: number } | { type: "selectAll"; ids: readonly number[] } | { type: "deselect"; ids: readonly number[] } | { type: "prune"; validIds: ReadonlySet<number> } | { type: "clear" };

export function buildIdMap<T extends { id?: unknown }>(items: readonly T[] | null | undefined): Map<number, T> {
  const map = new Map<number, T>();
  if (!items) return map;
  for (let i = 0; i < items.length; i++) { const id = Number(items[i]?.id); if (Number.isInteger(id) && id > 0) map.set(id, items[i]); }
  return map;
}

export function createEntityIndex(input: { hosts?: readonly any[]; tunnels?: readonly any[]; forwardGroups?: readonly any[]; users?: readonly any[]; probes?: readonly any[] }): IndexedEntityMaps {
  const hostById = buildIdMap(input.hosts), tunnelById = buildIdMap(input.tunnels), forwardGroupById = buildIdMap(input.forwardGroups), userById = buildIdMap(input.users);
  const probeByRuleId = new Map<number, any>(), tunnelRouteById = new Map<number, string>();
  if (input.probes) for (let i = 0; i < input.probes.length; i++) { const p = input.probes[i], rid = Number(p?.ruleId ?? p?.id); if (Number.isInteger(rid) && rid > 0) probeByRuleId.set(rid, p); }
  for (const [tid, tunnel] of tunnelById) tunnelRouteById.set(tid, getTunnelRouteText(tunnel, hostById, Number(tunnel?.exitGroupId) > 0 ? forwardGroupById.get(Number(tunnel.exitGroupId))?.name : undefined));
  return { hostById, tunnelById, forwardGroupById, userById, probeByRuleId, tunnelRouteById };
}

const resolveCategory = (rule: any, group: any): RuleCategoryKind => {
  if (group) { const m = String(group.groupMode || "failover"); return m === "port" ? "local" : m === "chain" ? "chain" : "group"; }
  return (rule?.forwardType === "gost" || rule?.forwardType === "realm") && Number(rule?.tunnelId || 0) > 0 ? "tunnel" : "local";
};
const pushBucket = (map: Map<number, RuleViewModel[]>, key: number, vm: RuleViewModel) => { let b = map.get(key); if (!b) { b = []; map.set(key, b); } b.push(vm); };

export function createRuleViewCatalog(rules: readonly any[], index: IndexedEntityMaps): RuleViewCatalog {
  const n = rules.length, all = new Array<RuleViewModel>(n);
  const byId = new Map<number, RuleViewModel>(), byHostId = new Map<number, RuleViewModel[]>(), byUserId = new Map<number, RuleViewModel[]>();
  const byCategory: Record<RuleCategoryKind, RuleViewModel[]> = { local: [], tunnel: [], chain: [], group: [] };
  for (let i = 0; i < n; i++) {
    const rule = rules[i], id = Number(rule.id || 0), fgId = Number(rule.forwardGroupId || 0), forwardGroup = fgId > 0 ? (index.forwardGroupById.get(fgId) ?? null) : null;
    const category = resolveCategory(rule, forwardGroup), tid = Number(rule.tunnelId || 0), tunnel = tid > 0 ? (index.tunnelById.get(tid) ?? null) : null;
    const entryHostId = Number(tunnel?.entryHostId || rule.hostId || 0), entryHost = entryHostId > 0 ? (index.hostById.get(entryHostId) ?? null) : null;
    const uid = Number(rule.userId || 0), owner = uid > 0 ? (index.userById.get(uid) ?? null) : null, probe = index.probeByRuleId.get(id) ?? null;
    const routeLabel = tunnel ? (index.tunnelRouteById.get(tid) ?? tunnel.name ?? "") : forwardGroup ? String(forwardGroup.name || "") : String(entryHost?.name || t("主机 #{0}", [entryHostId]));
    const vm: RuleViewModel = { id, rule, entryHostId, entryHost, tunnel, forwardGroup, owner, probe, routeLabel, category, searchText: `${rule.name || ""} ${rule.sourcePort || ""} ${rule.targetIp || ""}:${rule.targetPort || ""} ${routeLabel} ${entryHost?.ip || ""} ${owner?.username || ""}`.toLowerCase() };
    all[i] = vm; byId.set(id, vm);
    if (entryHostId > 0) pushBucket(byHostId, entryHostId, vm);
    if (uid > 0) pushBucket(byUserId, uid, vm);
    byCategory[category].push(vm);
  }
  return { all, byId, byHostId, byUserId, byCategory, index };
}

export function queryRuleViewCatalog(catalog: RuleViewCatalog, query?: RuleViewQuery): RuleViewModel[] {
  const filterCat = query?.category && query.category !== "all" ? query.category : null, filterUser = query?.userId && query.userId > 0 ? query.userId : 0, filterHost = query?.hostId && query.hostId > 0 ? query.hostId : 0;
  const tokens = query?.search ? query.search.trim().toLowerCase().split(/\s+/).filter(Boolean) : [];
  let source: RuleViewModel[] = catalog.all, picked: "all" | "host" | "user" | "cat" = "all";
  if (filterHost) { const b = catalog.byHostId.get(filterHost); if (!b) return []; source = b; picked = "host"; }
  if (filterUser) { const b = catalog.byUserId.get(filterUser); if (!b) return []; if (picked === "all" || b.length < source.length) { source = b; picked = "user"; } }
  if (filterCat) { const b = catalog.byCategory[filterCat]; if (!b.length) return []; if (picked === "all" || b.length < source.length) { source = b; picked = "cat"; } }
  const remHost = filterHost && picked !== "host" ? filterHost : 0, remUser = filterUser && picked !== "user" ? filterUser : 0, remCat = filterCat && picked !== "cat" ? filterCat : null;
  let out: RuleViewModel[];
  if (!remHost && !remUser && !remCat && !tokens.length) out = query?.sortBy && query.sortBy !== "order" ? source.slice() : source;
  else {
    out = [];
    for (let i = 0; i < source.length; i++) {
      const vm = source[i];
      if ((remHost && vm.entryHostId !== remHost) || (remUser && Number(vm.rule.userId || 0) !== remUser) || (remCat && vm.category !== remCat)) continue;
      if (tokens.length) { let ok = true; for (let k = 0; k < tokens.length; k++) if (!vm.searchText.includes(tokens[k])) { ok = false; break; } if (!ok) continue; }
      out.push(vm);
    }
  }
  if (query?.sortBy && query.sortBy !== "order") {
    const by = query.sortBy;
    out.sort((a, b) => by === "port" ? (Number(a.rule.sourcePort) - Number(b.rule.sourcePort)) || (a.id - b.id)
      : by === "latency" ? ((typeof a.probe?.latencyMs === "number" ? a.probe.latencyMs : Infinity) - (typeof b.probe?.latencyMs === "number" ? b.probe.latencyMs : Infinity)) || (a.id - b.id)
      : String(a.rule.name || "").localeCompare(String(b.rule.name || "")) || (a.id - b.id));
  }
  return out;
}

export const projectRuleViewModels = (rules: readonly any[], index: IndexedEntityMaps, query?: RuleViewQuery) => queryRuleViewCatalog(createRuleViewCatalog(rules, index), query);
export function applyBatchSelection(current: Set<number>, action: BatchSelectionAction): Set<number> {
  if (action.type === "clear") current.clear();
  else if (action.type === "toggle") current.has(action.id) ? current.delete(action.id) : current.add(action.id);
  else if (action.type === "selectAll") for (let i = 0; i < action.ids.length; i++) current.add(action.ids[i]);
  else if (action.type === "deselect") for (let i = 0; i < action.ids.length; i++) current.delete(action.ids[i]);
  else for (const id of current) if (!action.validIds.has(id)) current.delete(id);
  return current;
}

export const RULE_CATEGORIES = ["all", "local", "tunnel"] as const;
export const RULE_CATEGORY_STORAGE_KEY = "justforward.rules.category", RULE_FILTER_RESOURCE_STORAGE_KEY = "justforward.rules.filterResource";
export const EMPTY_RULE_CATEGORY_COUNTS: RuleCategoryCounts = { all: 0, local: 0, tunnel: 0, chain: 0, group: 0 };
const RULE_VIEW_MODE_KEY = "justforward.rules.viewMode", RULE_PAGE_SIZE_KEY = "justforward.rules.pageSize", RULE_GROUP_COLLAPSED_KEY = "justforward.rules.groupCollapsed", RULE_CATEGORY_COUNTS_CACHE_PREFIX = "justforward.rules.categoryCounts.v2.";
const VALID_RULE_PAGE_SIZES: readonly RulePageSize[] = [12, 24, 36, 48], RULE_TRANSFER_SCOPE_VALUES = new Set<string>(["tunnel", "local"]);

export const getDesktopRuleTypeLabels = () => ({ local: t("端口转发"), tunnel: t("隧道转发"), chain: t("端口转发"), group: t("端口转发") } as const);
export function clearRuleTrafficStatCaches() {
  if (typeof window === "undefined") return;
  try { Object.keys(window.localStorage).filter((k) => /^justforward\.stat\.(?:[^.]+\.)?rules\.traffic\./.test(k)).forEach((k) => window.localStorage.removeItem(k)); } catch {}
}
export const localizePortPolicyRangeText = (r?: string | null) => (!r ? "" : r === "不限制" || r === "无可用端口" ? t(r) : r);
export function parseRuleResourceFilter(value: unknown): { type: RuleTransferScopeType | null; id: number | null } {
  const raw = String(value || "").trim();
  if (!raw || raw === "all") return { type: null, id: null };
  const [type, idText] = raw.split(":", 2);
  if (!RULE_TRANSFER_SCOPE_VALUES.has(type)) return { type: null, id: null };
  const id = idText ? Number(idText) : 0;
  return { type: type as RuleTransferScopeType, id: Number.isInteger(id) && id > 0 ? id : null };
}
export const normalizeRuleResourceFilter = (v: unknown): RuleResourceFilter => { const p = parseRuleResourceFilter(v); return !p.type ? "all" : p.id ? `${p.type}:${p.id}` : p.type; };
export function normalizeRuleCategoryCounts(value: unknown): RuleCategoryCounts {
  const src = value && typeof value === "object" ? (value as Record<string, unknown>) : {}, cnt = (k: RuleCategory) => Math.max(0, Math.floor(Number(src[k]) || 0));
  const local = cnt("local"), tunnel = cnt("tunnel"), chain = cnt("chain"), group = cnt("group");
  return { all: Math.max(0, Math.floor(Number(src.all) || local + tunnel + chain + group)), local, tunnel, chain, group };
}
export const readCachedRuleCategoryCounts = (k: string): RuleCategoryCounts | null => { const r = lsGet(`${RULE_CATEGORY_COUNTS_CACHE_PREFIX}${k}`); if (!r) return null; try { return normalizeRuleCategoryCounts(JSON.parse(r)); } catch { return null; } };
export const writeCachedRuleCategoryCounts = (k: string, c: RuleCategoryCounts) => lsSet(`${RULE_CATEGORY_COUNTS_CACHE_PREFIX}${k}`, JSON.stringify(c));
export const getStoredRuleViewMode = (): RuleViewMode => (lsGet(RULE_VIEW_MODE_KEY) === "table" ? "table" : "card");
export const storeRuleViewMode = (m: RuleViewMode) => lsSet(RULE_VIEW_MODE_KEY, m);
export const getStoredRulePageSize = (fb: RulePageSize = 12): RulePageSize => { const v = Number(lsGet(RULE_PAGE_SIZE_KEY)) as RulePageSize; return VALID_RULE_PAGE_SIZES.includes(v) ? v : fb; };
export const storeRulePageSize = (s: RulePageSize) => lsSet(RULE_PAGE_SIZE_KEY, String(s));
export function getStoredRuleGroupCollapsed(): RuleGroupCollapsedState {
  const raw = lsGet(RULE_GROUP_COLLAPSED_KEY); if (!raw) return {};
  try { const p = JSON.parse(raw), next: RuleGroupCollapsedState = {}; if (p && typeof p === "object") (["local", "tunnel", "chain", "group"] as RuleGroupType[]).forEach((k) => { if (typeof p[k] === "boolean") next[k] = p[k]; }); return next; } catch { return {}; }
}
export const storeRuleGroupCollapsed = (s: RuleGroupCollapsedState) => lsSet(RULE_GROUP_COLLAPSED_KEY, JSON.stringify(s));
export const getStoredString = (k: string, fb: string) => lsGet(k) || fb;
export const storeString = (k: string, v: string) => lsSet(k, v);
export const ruleFilterStorageKey = (k: string, u: { id?: number; role?: string } | null | undefined) => `${k}.${u?.id ? `${String(u.role || "user")}-${Number(u.id)}` : "guest"}`;
export const isValidPort = (p: number, allowZero = false) => Number.isInteger(p) && p >= (allowZero ? 0 : 1) && p <= 65535;
export const normalizeRuleProtocol = (v: unknown): RuleProtocol => (v === "tcp" || v === "udp" || v === "both" ? v : "both");
export const normalizeRuleForwardType = (v: unknown): ForwardType => (FORWARD_TYPES.includes(v as ForwardType) ? (v as ForwardType) : "iptables");
export const normalizePositiveRuleNumber = (v: unknown, fb: number) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? n : fb; };
export const sanitizeRuleTransferFilePart = (v: string) => v.trim().replace(/[\\/:*?"<>|]+/g, "-").replace(/\s+/g, "-").replace(/-+/g, "-").replace(/^-|-$/g, "").slice(0, 48) || "rules";
export const formatTrafficMultiplierInput = (v: unknown) => trafficMultiplierToInputValue(v).toFixed(2).replace(/\.?0+$/, "") || "1";
export const tunnelRuleForwardType = (_tunnel?: unknown): ForwardType => "gost";
export function parseRuleFailoverTargets(raw: unknown) {
  if (!raw) return [];
  try { const p = typeof raw === "string" ? JSON.parse(raw) : raw; return Array.isArray(p) ? p.map((x: any) => ({ targetIp: String(x?.targetIp || "").trim(), targetPort: Number(x?.targetPort || 0) })).filter((x) => x.targetIp && isValidPort(x.targetPort)).slice(0, 20) : []; } catch { return []; }
}
const fmtHostPort = (ip: string, port: number) => `${ip.includes(":") ? `[${ip}]` : ip}:${port}`;
export function parseRemoteAddressesInput(text: string): { targets: Array<{ targetIp: string; targetPort: number }>; error?: string } {
  const lines = String(text || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (!lines.length) return { targets: [] };
  if (lines.length > 21) return { targets: [], error: t("远程地址最多支持 21 个（1 个主地址 + 20 个扩展地址）") };
  const targets: Array<{ targetIp: string; targetPort: number }> = [];
  for (let i = 0; i < lines.length; i++) {
    const p = splitRuleTargetLine(lines[i]); if (!p) continue;
    if ("error" in p) return { targets: [], error: t("第 {0} 行：{1}", [i + 1, p.error]) };
    if (!isValidRuleTargetHost(p.targetIp)) return { targets: [], error: t("第 {0} 行：地址格式不正确", [i + 1]) };
    if (!isValidPort(p.targetPort)) return { targets: [], error: t("第 {0} 行：端口必须在 1-65535 之间", [i + 1]) };
    targets.push({ targetIp: p.targetIp, targetPort: p.targetPort });
  }
  return { targets };
}
export function formatRuleRemoteAddressesText(targetIp: unknown, targetPort: unknown, failoverTargetsRaw: unknown): string {
  const lines: string[] = [], ip = String(targetIp || "").trim(), port = Number(targetPort || 0);
  if (ip && port > 0) lines.push(fmtHostPort(ip, port));
  for (const extra of parseRuleFailoverTargets(failoverTargetsRaw)) lines.push(fmtHostPort(extra.targetIp, extra.targetPort));
  return lines.join("\n");
}

const addParts = (parts: string[], ...vals: unknown[]) => { for (const v of vals) { const s = String(v ?? "").trim(); if (s) parts.push(s); } };
const addPort = (parts: string[], port: unknown, label: string) => { const s = String(port ?? "").trim(); if (s && s !== "0") addParts(parts, s, `${label}${s}`, `:${s}`); };
function addHostParts(parts: string[], host: any | null | undefined, filters: RuleFilterState, port?: number | string) {
  if (!host) return;
  addParts(parts, host.name, host.displayRemark, host.remark, host.description, host.hostname, host.ip, host.ipv4, host.ipv6, host.entryIp, host.tunnelEntryIp, host.ddnsDomain, host.geoCountryName, host.geoRegion);
  filters.getHostEntryAddresses(host).forEach((e) => addParts(parts, e.label, e.value, port !== undefined ? formatAddressWithPort(e.value, port) : ""));
}
function addTunnelParts(parts: string[], tunnel: any | null | undefined, filters: RuleFilterState) {
  if (!tunnel) return;
  addParts(parts, tunnel.name, tunnel.mode, tunnel.id ? `隧道 #${tunnel.id}` : "");
  try { addParts(parts, getTunnelRouteText(tunnel, filters.hostById)); } catch {}
  getTunnelHopIds(tunnel).forEach((id: number) => addHostParts(parts, filters.hostById.get(Number(id)), filters));
}
function addGroupParts(parts: string[], group: any | null | undefined, filters: RuleFilterState, port?: number | string) {
  if (!group) return;
  const kindLabel = filters.getForwardGroupKindLabel(group);
  addParts(parts, group.name, group.domain, group.remark, group.displayRemark, group.description, group.id ? `${kindLabel} #${group.id}` : "", kindLabel, getDesktopRuleTypeLabels()[filters.getRuleForwardGroupKind({ forwardGroupId: group.id }, filters.forwardGroupById) || "group"], group.domain && port !== undefined ? formatAddressWithPort(group.domain, port) : "");
  const entryGroup = (filters.isForwardChainGroup(group) || filters.normalizeForwardGroupModeForRule(group) === "port") && Number(group.entryGroupId || 0) > 0 ? filters.forwardGroupById.get(Number(group.entryGroupId)) : null;
  if (entryGroup) addGroupParts(parts, entryGroup, filters, port);
  (group.members || []).forEach((m: any) => {
    addParts(parts, m.entryAddress, m.connectHost, m.entryAddress && port !== undefined ? formatAddressWithPort(m.entryAddress, port) : "");
    if (Number(m.hostId || 0) > 0) addHostParts(parts, filters.hostById.get(Number(m.hostId)), filters, port);
    if (Number(m.tunnelId || 0) > 0) addTunnelParts(parts, filters.tunnelById.get(Number(m.tunnelId)), filters);
  });
}

type RuleSearchCacheEntry = { language: Language; hostById: Map<number, any>; tunnelById: Map<number, any>; forwardGroupById: Map<number, any>; userById: Map<number, any>; updatedAt: unknown; text: string };
const ruleSearchTextCache = new WeakMap<object, RuleSearchCacheEntry>();
function buildRuleSearchText(rule: any, filters: RuleFilterState): string {
  const language = getLanguage(), cacheable = rule !== null && typeof rule === "object";
  if (cacheable) { const c = ruleSearchTextCache.get(rule); if (c && c.language === language && c.hostById === filters.hostById && c.tunnelById === filters.tunnelById && c.forwardGroupById === filters.forwardGroupById && c.userById === filters.userById && c.updatedAt === rule?.updatedAt) return c.text; }
  const parts: string[] = [], sp = Number(rule?.sourcePort || 0), tp = Number(rule?.targetPort || 0), tip = String(rule?.targetIp || "").trim();
  const cat = filters.getRuleCategory(rule, filters.forwardGroupById), grp = rule?.forwardGroupId ? filters.forwardGroupById.get(Number(rule.forwardGroupId)) : null, tun = rule?.tunnelId ? filters.tunnelById.get(Number(rule.tunnelId)) : null;
  const entryId = filters.getRuleEntryHostId(rule), storedId = Number(rule?.hostId || 0);
  addParts(parts, rule?.name, rule?.id ? `规则 #${rule.id}` : "", getDesktopRuleTypeLabels()[cat], rule?.forwardType, FORWARD_TYPE_LABELS[rule?.forwardType as ForwardType], formatForwardRuleProtocol(rule?.protocol), rule?.protocol, tip);
  addPort(parts, sp, "入口端口"); addPort(parts, tp, "目标端口");
  if (tip && tp > 0) { const ta = formatAddressWithPort(tip, tp); addParts(parts, ta, sp > 0 ? `${sp}->${ta}` : ""); }
  addHostParts(parts, filters.hostById.get(!entryId || entryId === storedId ? storedId : entryId), filters, sp);
  addTunnelParts(parts, tun, filters); addGroupParts(parts, grp, filters, sp);
  const owner = filters.userById.get(Number(rule?.userId || 0));
  if (owner) addParts(parts, owner.name, owner.username, owner.displayRemark, owner.email, owner.id ? `用户 #${owner.id}` : "");
  parseRuleFailoverTargets(rule?.failoverTargets).forEach((x) => { addParts(parts, x.targetIp, x.targetIp && x.targetPort > 0 ? formatAddressWithPort(x.targetIp, x.targetPort) : ""); addPort(parts, x.targetPort, "备用端口"); });
  const text = parts.join("\n").toLowerCase();
  if (cacheable) ruleSearchTextCache.set(rule, { language, hostById: filters.hostById, tunnelById: filters.tunnelById, forwardGroupById: filters.forwardGroupById, userById: filters.userById, updatedAt: rule?.updatedAt, text });
  return text;
}
export function isForwardRuleVisibleByFilters(rule: any, filters: RuleFilterState): boolean {
  if (filters.isAdmin && ((filters.filterUser === "self" && Number(rule.userId) !== Number(filters.userId)) || (filters.filterUser !== "all" && filters.filterUser !== "self" && Number(rule.userId) !== Number(filters.filterUser)))) return false;
  const rf = parseRuleResourceFilter(filters.filterResource);
  if (rf.type) {
    const grp = rule?.forwardGroupId ? filters.forwardGroupById.get(Number(rule.forwardGroupId)) : null, rt = filters.getRuleCategory(rule, filters.forwardGroupById);
    if (rt !== rf.type || (rf.id && ((rt === "tunnel" ? Number(rule?.tunnelId || 0) : Number(rule?.forwardGroupId || 0)) !== rf.id || (rt !== "tunnel" && !grp)))) return false;
  }
  if (filters.ruleCategory !== "all" && filters.getRuleCategory(rule, filters.forwardGroupById) !== filters.ruleCategory) return false;
  const tokens = String(filters.searchQuery || "").trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (!tokens.length) return true;
  const text = buildRuleSearchText(rule, filters);
  return tokens.every((tok) => text.includes(tok));
}

export function resolveAllowedForwardTypes(user: { role?: string | null; allowedForwardTypes?: string | null } | null | undefined): ForwardType[] {
  const all = [...FORWARD_TYPES];
  if (!user || user.role === "admin" || user.allowedForwardTypes == null) return all;
  const set = new Set(user.allowedForwardTypes.split(",").map((s) => s.trim()).filter(Boolean));
  return all.filter((ft) => set.has(ft));
}
export function isTunnelRuleProtocolSupported<TKey>(
  rule: { forwardType?: string | null; tunnelId?: number | null } | null | undefined,
  tunnels: ReadonlyMap<number, { id?: number | string | null; mode?: string | null }> | Array<{ id?: number | string | null; mode?: string | null }> | null | undefined,
  getTunnelProtocolKey: (tunnel: any | null | undefined) => TKey | null, isProtocolEnabled: (key: TKey | null | undefined) => boolean,
): boolean {
  if ((rule?.forwardType === "gost" || rule?.forwardType === "realm") && Number(rule?.tunnelId || 0) > 0) {
    const tid = Number(rule?.tunnelId), tun = Array.isArray(tunnels) ? tunnels.find((x) => Number(x.id) === tid) : tunnels?.get(tid);
    return !tun || isProtocolEnabled(getTunnelProtocolKey(tun));
  }
  return isProtocolEnabled((rule?.forwardType || null) as TKey | null);
}
export function resolveEditRuleRouteState(rule: { forwardGroupId?: number | null; forwardType?: string | null; tunnelId?: number | null; resourceAccessAllowed?: boolean | null }, editForwardGroup: { groupMode?: string | null } | null | undefined, forwardGroupsFetched: boolean): { routeMode: RuleCategoryKind; forwardGroupId: number | null } {
  const gid = Number(rule?.forwardGroupId || 0);
  if (gid > 0) {
    if (!editForwardGroup) return { routeMode: "local", forwardGroupId: rule?.resourceAccessAllowed === false || forwardGroupsFetched ? null : gid };
    const mode = String(editForwardGroup.groupMode || "failover");
    return { routeMode: mode === "port" ? "local" : mode === "chain" ? "chain" : "group", forwardGroupId: gid };
  }
  return { routeMode: (rule?.forwardType === "gost" || rule?.forwardType === "realm") && Number(rule?.tunnelId || 0) > 0 ? "tunnel" : "local", forwardGroupId: null };
}
export function resolveResetTrafficAffectedRuleIds(data: { clearedRuleIds?: number[] | null; requestedRuleIds?: number[] | null } | null | undefined, variables: { scope?: string; ruleId?: number | null; ruleIds?: number[] | null }, fallbackRuleIds: number[]): number[] {
  if (Array.isArray(data?.clearedRuleIds) && data.clearedRuleIds.length) return data.clearedRuleIds;
  if (Array.isArray(data?.requestedRuleIds) && data.requestedRuleIds.length) return data.requestedRuleIds;
  if (variables.scope === "rule" && variables.ruleId) return [Number(variables.ruleId)];
  return Array.isArray(variables.ruleIds) && variables.ruleIds.length ? variables.ruleIds : fallbackRuleIds;
}
export const resolveLinkAvailability = (input: Parameters<typeof resolveSharedLinkAvail>[0], now?: number) => resolveSharedLinkAvail(input, now, t);
export const buildLinkAvailabilityIndex = (input: Parameters<typeof buildSharedLinkAvail>[0]) => buildSharedLinkAvail(input, t);
export function buildUserRuleLimitBadges(user: { maxRules?: number | string | null; maxPorts?: number | string | null; maxConnections?: number | string | null; maxIPs?: number | string | null; gostRateLimitIn?: number | string | null; gostRateLimitOut?: number | string | null }, translate: (text: string, args?: Array<string | number>) => string, formatRateLimit: (rateIn?: number | string | null, rateOut?: number | string | null) => string): string[] {
  const items: string[] = [], rules = Number(user.maxRules) || 0, ports = Number(user.maxPorts) || 0, conns = Number(user.maxConnections) || 0, ips = Number(user.maxIPs) || 0;
  if (rules > 0) items.push(`${translate("规则 ")}${translate("{0} 条", [rules])}`);
  if (ports > 0) items.push(`${translate("端口 ")}${translate("{0} 个", [ports])}`);
  if (conns > 0) items.push(`${translate("连接 ")}${conns}`);
  if (ips > 0) items.push(`${translate("IP ")}${ips}`);
  if ((Number(user.gostRateLimitIn) || 0) > 0 || (Number(user.gostRateLimitOut) || 0) > 0) items.push(`${translate("转发限速 ")}${formatRateLimit(user.gostRateLimitIn, user.gostRateLimitOut)}`);
  return items;
}
