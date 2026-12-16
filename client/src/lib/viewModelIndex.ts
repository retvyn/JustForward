import { t } from "@/i18n";
import { getTunnelRouteText } from "@/lib/tunnelDisplay";

export interface IndexedEntityMaps {
  hostById: Map<number, any>;
  tunnelById: Map<number, any>;
  forwardGroupById: Map<number, any>;
  userById: Map<number, any>;
  probeByRuleId: Map<number, any>;
  tunnelRouteById: Map<number, string>;
}

export type RuleCategoryKind = "local" | "tunnel" | "chain" | "group";

export interface RuleViewModel {
  id: number;
  rule: any;
  entryHostId: number;
  entryHost: any | null;
  tunnel: any | null;
  forwardGroup: any | null;
  owner: any | null;
  probe: any | null;
  routeLabel: string;
  category: RuleCategoryKind;
  searchText: string;
}

export interface RuleViewCatalog {
  all: RuleViewModel[];
  byId: Map<number, RuleViewModel>;
  byHostId: Map<number, RuleViewModel[]>;
  byUserId: Map<number, RuleViewModel[]>;
  byCategory: Record<RuleCategoryKind, RuleViewModel[]>;
  index: IndexedEntityMaps;
}

export interface RuleViewQuery {
  search?: string;
  category?: "all" | RuleCategoryKind;
  userId?: number | null;
  hostId?: number | null;
  sortBy?: "order" | "port" | "latency" | "name";
}

export function buildIdMap<T extends { id?: unknown }>(items: readonly T[] | null | undefined): Map<number, T> {
  const map = new Map<number, T>();
  if (!items) return map;
  for (let i = 0; i < items.length; i++) {
    const id = Number(items[i]?.id);
    if (Number.isInteger(id) && id > 0) map.set(id, items[i]);
  }
  return map;
}

export function createEntityIndex(input: {
  hosts?: readonly any[];
  tunnels?: readonly any[];
  forwardGroups?: readonly any[];
  users?: readonly any[];
  probes?: readonly any[];
}): IndexedEntityMaps {
  const hostById = buildIdMap(input.hosts);
  const tunnelById = buildIdMap(input.tunnels);
  const forwardGroupById = buildIdMap(input.forwardGroups);
  const userById = buildIdMap(input.users);
  const probeByRuleId = new Map<number, any>();
  if (input.probes) {
    for (let i = 0; i < input.probes.length; i++) {
      const p = input.probes[i];
      const rid = Number(p?.ruleId ?? p?.id);
      if (Number.isInteger(rid) && rid > 0) probeByRuleId.set(rid, p);
    }
  }
  const tunnelRouteById = new Map<number, string>();
  for (const [tid, tunnel] of tunnelById) {
    const exitGroup = Number(tunnel?.exitGroupId) > 0 ? forwardGroupById.get(Number(tunnel.exitGroupId)) : null;
    tunnelRouteById.set(tid, getTunnelRouteText(tunnel, hostById, exitGroup?.name));
  }
  return { hostById, tunnelById, forwardGroupById, userById, probeByRuleId, tunnelRouteById };
}

function resolveCategory(rule: any, group: any): RuleCategoryKind {
  if (group) {
    const mode = String(group.groupMode || "failover");
    return mode === "port" ? "local" : mode === "chain" ? "chain" : "group";
  }
  return (rule?.forwardType === "gost" || rule?.forwardType === "realm") && Number(rule?.tunnelId || 0) > 0 ? "tunnel" : "local";
}

function pushBucket(map: Map<number, RuleViewModel[]>, key: number, vm: RuleViewModel) {
  let bucket = map.get(key);
  if (!bucket) { bucket = []; map.set(key, bucket); }
  bucket.push(vm);
}

export function createRuleViewCatalog(rules: readonly any[], index: IndexedEntityMaps): RuleViewCatalog {
  const n = rules.length;
  const all = new Array<RuleViewModel>(n);
  const byId = new Map<number, RuleViewModel>();
  const byHostId = new Map<number, RuleViewModel[]>();
  const byUserId = new Map<number, RuleViewModel[]>();
  const byCategory: Record<RuleCategoryKind, RuleViewModel[]> = { local: [], tunnel: [], chain: [], group: [] };

  for (let i = 0; i < n; i++) {
    const rule = rules[i];
    const id = Number(rule.id || 0);
    const fgId = Number(rule.forwardGroupId || 0);
    const forwardGroup = fgId > 0 ? (index.forwardGroupById.get(fgId) ?? null) : null;
    const category = resolveCategory(rule, forwardGroup);
    const tid = Number(rule.tunnelId || 0);
    const tunnel = tid > 0 ? (index.tunnelById.get(tid) ?? null) : null;
    const entryHostId = Number(tunnel?.entryHostId || rule.hostId || 0);
    const entryHost = entryHostId > 0 ? (index.hostById.get(entryHostId) ?? null) : null;
    const uid = Number(rule.userId || 0);
    const owner = uid > 0 ? (index.userById.get(uid) ?? null) : null;
    const probe = index.probeByRuleId.get(id) ?? null;
    const routeLabel = tunnel
      ? (index.tunnelRouteById.get(tid) ?? tunnel.name ?? "")
      : forwardGroup
        ? String(forwardGroup.name || "")
        : String(entryHost?.name || t("主机 #{0}", [entryHostId]));
    const searchText = `${rule.name || ""} ${rule.sourcePort || ""} ${rule.targetIp || ""}:${rule.targetPort || ""} ${routeLabel} ${entryHost?.ip || ""} ${owner?.username || ""}`.toLowerCase();
    const vm: RuleViewModel = { id, rule, entryHostId, entryHost, tunnel, forwardGroup, owner, probe, routeLabel, category, searchText };
    all[i] = vm;
    byId.set(id, vm);
    if (entryHostId > 0) pushBucket(byHostId, entryHostId, vm);
    if (uid > 0) pushBucket(byUserId, uid, vm);
    byCategory[category].push(vm);
  }
  return { all, byId, byHostId, byUserId, byCategory, index };
}

export function queryRuleViewCatalog(catalog: RuleViewCatalog, query?: RuleViewQuery): RuleViewModel[] {
  const filterCat = query?.category && query.category !== "all" ? query.category : null;
  const filterUser = query?.userId && query.userId > 0 ? query.userId : 0;
  const filterHost = query?.hostId && query.hostId > 0 ? query.hostId : 0;
  const tokens = query?.search ? query.search.trim().toLowerCase().split(/\s+/).filter(Boolean) : [];

  // Pick the smallest pre-indexed candidate bucket in O(1)
  let source: RuleViewModel[] = catalog.all;
  let picked: "all" | "host" | "user" | "cat" = "all";
  if (filterHost) {
    const b = catalog.byHostId.get(filterHost);
    if (!b) return [];
    source = b;
    picked = "host";
  }
  if (filterUser) {
    const b = catalog.byUserId.get(filterUser);
    if (!b) return [];
    if (picked === "all" || b.length < source.length) { source = b; picked = "user"; }
  }
  if (filterCat) {
    const b = catalog.byCategory[filterCat];
    if (!b.length) return [];
    if (picked === "all" || b.length < source.length) { source = b; picked = "cat"; }
  }

  const remHost = filterHost && picked !== "host" ? filterHost : 0;
  const remUser = filterUser && picked !== "user" ? filterUser : 0;
  const remCat = filterCat && picked !== "cat" ? filterCat : null;

  let out: RuleViewModel[];
  if (!remHost && !remUser && !remCat && tokens.length === 0) {
    out = query?.sortBy && query.sortBy !== "order" ? source.slice() : source;
  } else {
    out = [];
    for (let i = 0; i < source.length; i++) {
      const vm = source[i];
      if (remHost && vm.entryHostId !== remHost) continue;
      if (remUser && Number(vm.rule.userId || 0) !== remUser) continue;
      if (remCat && vm.category !== remCat) continue;
      if (tokens.length > 0) {
        let ok = true;
        for (let k = 0; k < tokens.length; k++) if (!vm.searchText.includes(tokens[k])) { ok = false; break; }
        if (!ok) continue;
      }
      out.push(vm);
    }
  }

  if (query?.sortBy && query.sortBy !== "order") {
    const by = query.sortBy;
    out.sort((a, b) => {
      if (by === "port") return (Number(a.rule.sourcePort) - Number(b.rule.sourcePort)) || (a.id - b.id);
      if (by === "latency") {
        const la = typeof a.probe?.latencyMs === "number" ? a.probe.latencyMs : Number.POSITIVE_INFINITY;
        const lb = typeof b.probe?.latencyMs === "number" ? b.probe.latencyMs : Number.POSITIVE_INFINITY;
        return (la - lb) || (a.id - b.id);
      }
      return String(a.rule.name || "").localeCompare(String(b.rule.name || "")) || (a.id - b.id);
    });
  }
  return out;
}

export function projectRuleViewModels(rules: readonly any[], index: IndexedEntityMaps, query?: RuleViewQuery): RuleViewModel[] {
  return queryRuleViewCatalog(createRuleViewCatalog(rules, index), query);
}

export type BatchSelectionAction =
  | { type: "toggle"; id: number }
  | { type: "selectAll"; ids: readonly number[] }
  | { type: "deselect"; ids: readonly number[] }
  | { type: "prune"; validIds: ReadonlySet<number> }
  | { type: "clear" };

export function applyBatchSelection(current: Set<number>, action: BatchSelectionAction): Set<number> {
  if (action.type === "clear") { current.clear(); return current; }
  if (action.type === "toggle") {
    if (current.has(action.id)) current.delete(action.id);
    else current.add(action.id);
    return current;
  }
  if (action.type === "selectAll") {
    for (let i = 0; i < action.ids.length; i++) current.add(action.ids[i]);
    return current;
  }
  if (action.type === "deselect") {
    for (let i = 0; i < action.ids.length; i++) current.delete(action.ids[i]);
    return current;
  }
  for (const id of current) if (!action.validIds.has(id)) current.delete(id);
  return current;
}
