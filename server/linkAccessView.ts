import { inArray } from "drizzle-orm";
import { forwardGroups, forwardGroupMembers, hosts, tunnelExitNodes, tunnelHops, tunnels, users, userForwardGroupPermissions, userHostPermissions, userTunnelPermissions } from "../drizzle/schema";
import { getDb, registerDatabaseCloseHook } from "./dbRuntime";
import { applyRuleLimitsForRuntime } from "./ruleLimits";
import { createQueryCache } from "./queryCache";
import { chunkedQuery, inChunks, rowBool, uniquePositiveIds } from "./repositories/repositoryUtils";

export type LinkAccessScope = { hostIds: Set<number>; tunnelIds: Set<number>; groupIds: Set<number>; useHostIds?: Set<number>; useTunnelIds?: Set<number>; useGroupIds?: Set<number>; groupHostIds?: Map<number, Set<number>>; groupTunnelIds?: Map<number, Set<number>> };
type LinkAccessClosureInput = { hostIds?: Iterable<unknown>; tunnelIds?: Iterable<unknown>; groupIds?: Iterable<unknown>; groups?: Iterable<any>; members?: Iterable<any>; tunnels?: Iterable<any>; tunnelHops?: Iterable<any>; tunnelExitNodes?: Iterable<any> };

const linkAccessQueryCache = createQueryCache(500);
const posId = (v: unknown) => { const id = Number(v || 0); return Number.isInteger(id) && id > 0 ? id : 0; };
const dbBool = (v: unknown, fb = false) => (v === undefined || v === null || v === "" ? fb : rowBool(v));
const allowedHost = (scope: LinkAccessScope, hid: unknown) => { const id = Number(hid || 0); return id > 0 && scope.hostIds.has(id); };

export function expandLinkAccessScope(input: LinkAccessClosureInput): LinkAccessScope {
  const toSet = (v?: Iterable<unknown>) => new Set(uniquePositiveIds(Array.from(v || [])));
  const hostIds = toSet(input.hostIds), tunnelIds = toSet(input.tunnelIds), groupIds = toSet(input.groupIds);
  const directTunnelIds = new Set(tunnelIds), useHostIds = new Set(hostIds), useTunnelIds = new Set(tunnelIds), useGroupIds = new Set(groupIds);
  const groupHostIds = new Map<number, Set<number>>(), groupTunnelIds = new Map<number, Set<number>>(), groupsById = new Map<number, any>(), membersByGroup = new Map<number, any[]>(), tunnelsById = new Map<number, any>(), tunnelHosts = new Map<number, Set<number>>();
  for (const g of input.groups || []) { const id = posId(g?.id); if (id) groupsById.set(id, g); }
  for (const m of input.members || []) { const gid = posId(m?.groupId); if (gid) (membersByGroup.get(gid) || (membersByGroup.set(gid, []), membersByGroup.get(gid)!)).push(m); }
  for (const t of input.tunnels || []) { const id = posId(t?.id); if (id) tunnelsById.set(id, t); }
  const addTH = (tv: unknown, hv: unknown) => { const tid = posId(tv), hid = posId(hv); if (tid && hid) (tunnelHosts.get(tid) || (tunnelHosts.set(tid, new Set()), tunnelHosts.get(tid)!)).add(hid); };
  for (const t of tunnelsById.values()) { addTH(t.id, t.entryHostId); addTH(t.id, t.exitHostId); }
  for (const hop of input.tunnelHops || []) addTH(hop?.tunnelId, hop?.hostId);
  for (const ex of input.tunnelExitNodes || []) if (ex?.isEnabled === undefined || dbBool(ex.isEnabled, true)) addTH(ex?.tunnelId, ex?.hostId);
  const pG = Array.from(groupIds), pT = Array.from(tunnelIds), seenG = new Set<number>(), seenT = new Set<number>();
  for (let gi = 0, ti = 0; gi < pG.length || ti < pT.length; ) {
    while (gi < pG.length) {
      const gid = posId(pG[gi++]); if (!gid || seenG.has(gid)) continue;
      seenG.add(gid);
      const gh = groupHostIds.get(gid) || new Set<number>(), gt = groupTunnelIds.get(gid) || new Set<number>();
      groupHostIds.set(gid, gh); groupTunnelIds.set(gid, gt);
      const eg = posId(groupsById.get(gid)?.entryGroupId); if (eg && !groupIds.has(eg)) { groupIds.add(eg); pG.push(eg); }
      for (const m of membersByGroup.get(gid) || []) {
        if (m?.isEnabled !== undefined && !dbBool(m.isEnabled, true)) continue;
        if (m?.memberType === "tunnel") {
          const tid = posId(m?.tunnelId); if (!tid || !tunnelsById.has(tid)) continue;
          gt.add(tid); if (!seenT.has(tid)) pT.push(tid);
          for (const hid of tunnelHosts.get(tid) || []) gh.add(hid);
        } else { const hid = posId(m?.hostId); if (hid) gh.add(hid); }
      }
    }
    while (ti < pT.length) {
      const tid = posId(pT[ti++]); if (!tid || seenT.has(tid)) continue;
      seenT.add(tid);
      if (directTunnelIds.has(tid)) for (const hid of tunnelHosts.get(tid) || []) hostIds.add(hid);
      const t = tunnelsById.get(tid);
      for (const rel of [t?.entryGroupId, t?.exitGroupId]) { const gid = posId(rel); if (gid && !groupIds.has(gid)) { groupIds.add(gid); pG.push(gid); } }
    }
  }
  return { hostIds, tunnelIds, groupIds, useHostIds, useTunnelIds, useGroupIds, groupHostIds, groupTunnelIds };
}

export async function loadLinkAccessScopesBatch(userIds: number[]): Promise<Map<number, LinkAccessScope>> {
  const uniqUsers = uniquePositiveIds(userIds);
  const out = new Map<number, LinkAccessScope>();
  if (!uniqUsers.length) return out;
  const db = await getDb(); if (!db) throw new Error("Database not available");
  const inBatches = async (ids: number[], load: (b: number[]) => PromiseLike<any[]>) => { const rows: any[] = []; for (const c of inChunks(ids, 300)) rows.push(...await load(c)); return rows; };
  const [ownedH, ownedT, ownedG, permH, permT, permG] = await Promise.all([
    inBatches(uniqUsers, (b) => db.select({ userId: hosts.userId, id: hosts.id }).from(hosts).where(inArray(hosts.userId, b))),
    inBatches(uniqUsers, (b) => db.select({ userId: tunnels.userId, id: tunnels.id }).from(tunnels).where(inArray(tunnels.userId, b))),
    inBatches(uniqUsers, (b) => db.select({ userId: forwardGroups.userId, id: forwardGroups.id }).from(forwardGroups).where(inArray(forwardGroups.userId, b))),
    inBatches(uniqUsers, (b) => db.select({ userId: userHostPermissions.userId, id: userHostPermissions.hostId }).from(userHostPermissions).where(inArray(userHostPermissions.userId, b))),
    inBatches(uniqUsers, (b) => db.select({ userId: userTunnelPermissions.userId, id: userTunnelPermissions.tunnelId }).from(userTunnelPermissions).where(inArray(userTunnelPermissions.userId, b))),
    inBatches(uniqUsers, (b) => db.select({ userId: userForwardGroupPermissions.userId, id: userForwardGroupPermissions.forwardGroupId }).from(userForwardGroupPermissions).where(inArray(userForwardGroupPermissions.userId, b))),
  ]);
  const addByUser = (rows: any[], map: Map<number, Set<number>>) => {
    for (const r of rows) {
      const uid = posId(r?.userId), id = posId(r?.id);
      if (!uid || !id) continue;
      let set = map.get(uid);
      if (!set) { set = new Set<number>(); map.set(uid, set); }
      set.add(id);
    }
  };
  const hByU = new Map<number, Set<number>>(), tByU = new Map<number, Set<number>>(), gByU = new Map<number, Set<number>>();
  addByUser(ownedH, hByU); addByUser(permH, hByU);
  addByUser(ownedT, tByU); addByUser(permT, tByU);
  addByUser(ownedG, gByU); addByUser(permG, gByU);

  const pG = new Set<number>(), pT = new Set<number>();
  for (const s of gByU.values()) for (const id of s) pG.add(id);
  for (const s of tByU.values()) for (const id of s) pT.add(id);
  const seenG = new Set<number>(), seenT = new Set<number>(), revT = new Set<number>(), topG: any[] = [], topM: any[] = [], topT: any[] = [];
  while (pG.size || pT.size) {
    const gIds = [...pG].filter((id) => !seenG.has(id)), tIds = [...pT].filter((id) => !seenT.has(id));
    pG.clear(); pT.clear(); gIds.forEach((id) => seenG.add(id)); tIds.forEach((id) => seenT.add(id));
    const [gRows, mRows, tRows] = await Promise.all([
      inBatches(gIds, (b) => db.select({ id: forwardGroups.id, entryGroupId: forwardGroups.entryGroupId }).from(forwardGroups).where(inArray(forwardGroups.id, b))),
      inBatches(gIds, (b) => db.select({ groupId: forwardGroupMembers.groupId, memberType: forwardGroupMembers.memberType, hostId: forwardGroupMembers.hostId, tunnelId: forwardGroupMembers.tunnelId, isEnabled: forwardGroupMembers.isEnabled }).from(forwardGroupMembers).where(inArray(forwardGroupMembers.groupId, b))),
      inBatches(tIds, (b) => db.select({ id: tunnels.id, entryHostId: tunnels.entryHostId, exitHostId: tunnels.exitHostId, entryGroupId: tunnels.entryGroupId, exitGroupId: tunnels.exitGroupId, connectionDirection: tunnels.connectionDirection }).from(tunnels).where(inArray(tunnels.id, b))),
    ]);
    const fwdT = tRows.filter((r) => (r.connectionDirection === "reverse" ? (revT.add(Number(r.id)), false) : true));
    topG.push(...gRows); topM.push(...mRows); topT.push(...fwdT);
    for (const r of gRows) { const id = posId(r.entryGroupId); if (id && !seenG.has(id)) pG.add(id); }
    for (const r of mRows) { const id = r.memberType === "tunnel" && dbBool(r.isEnabled, true) ? posId(r.tunnelId) : 0; if (id && !seenT.has(id)) pT.add(id); }
    for (const r of fwdT) for (const v of [r.entryGroupId, r.exitGroupId]) { const id = posId(v); if (id && !seenG.has(id)) pG.add(id); }
  }
  const [topHops, topExits] = await Promise.all([
    inBatches([...seenT], (b) => db.select({ tunnelId: tunnelHops.tunnelId, hostId: tunnelHops.hostId }).from(tunnelHops).where(inArray(tunnelHops.tunnelId, b))),
    inBatches([...seenT], (b) => db.select({ tunnelId: tunnelExitNodes.tunnelId, hostId: tunnelExitNodes.hostId, isEnabled: tunnelExitNodes.isEnabled }).from(tunnelExitNodes).where(inArray(tunnelExitNodes.tunnelId, b))),
  ]);
  for (const uid of uniqUsers) {
    const uTunnels = Array.from(tByU.get(uid) || []).filter((id) => !revT.has(id));
    out.set(uid, expandLinkAccessScope({
      hostIds: hByU.get(uid) || [],
      tunnelIds: uTunnels,
      groupIds: gByU.get(uid) || [],
      groups: topG, members: topM, tunnels: topT, tunnelHops: topHops, tunnelExitNodes: topExits,
    }));
  }
  return out;
}

async function loadLinkAccessScope(userId: number): Promise<LinkAccessScope> {
  const scopes = await loadLinkAccessScopesBatch([userId]);
  return scopes.get(posId(userId)) || expandLinkAccessScope({});
}

export const getLinkAccessScope = (user: { id: number; role: string }): Promise<LinkAccessScope | null> =>
  user.role === "admin" ? Promise.resolve(null) : linkAccessQueryCache.get(`user:${Number(user.id)}`, { ttlMs: 1_000, staleMs: 0 }, () => loadLinkAccessScope(Number(user.id)));
export const clearLinkAccessScopeCache = () => { linkAccessQueryCache.clear(); };
registerDatabaseCloseHook(clearLinkAccessScopeCache);

export function canUseForwardRuleResource(rule: any, scope: LinkAccessScope | null) {
  if (!scope) return true;
  const gid = posId(rule?.forwardGroupId); if (gid > 0) return (scope.useGroupIds || scope.groupIds).has(gid);
  const tid = posId(rule?.tunnelId); if (tid > 0) return (scope.useTunnelIds || scope.tunnelIds).has(tid);
  const hid = posId(rule?.hostId); return hid > 0 && (scope.useHostIds || scope.hostIds).has(hid);
}

export async function gateForwardRulesForRuntime<T extends Record<string, any>>(rules: T[]): Promise<T[]> {
  rules = await applyRuleLimitsForRuntime(rules);
  const userIds = uniquePositiveIds(rules.map((r) => r?.userId)); if (!userIds.length) return rules;
  const db = await getDb(); if (!db) throw new Error("Database not available");
  const roleById = new Map(((await chunkedQuery(userIds, (c) => db.select({ id: users.id, role: users.role }).from(users).where(inArray(users.id, c)))) as any[]).map((u) => [posId(u?.id), String(u?.role || "user")] as const));
  const scopeById = new Map<number, LinkAccessScope | null | undefined>();
  const missingNonAdminIds: number[] = [];
  for (const uid of userIds) {
    const role = roleById.get(uid);
    if (!role) { scopeById.set(uid, undefined); continue; }
    if (role === "admin") { scopeById.set(uid, null); continue; }
    const cached = linkAccessQueryCache.getSync<LinkAccessScope>(`user:${uid}`);
    if (cached !== undefined) { scopeById.set(uid, cached); continue; }
    missingNonAdminIds.push(uid);
  }
  if (missingNonAdminIds.length === 1) {
    const uid = missingNonAdminIds[0];
    scopeById.set(uid, await getLinkAccessScope({ id: uid, role: roleById.get(uid)! }));
  } else if (missingNonAdminIds.length > 1) {
    let batchPromise: Promise<Map<number, LinkAccessScope>> | null = null;
    const getBatch = () => (batchPromise ??= loadLinkAccessScopesBatch(missingNonAdminIds));
    const loaded = await Promise.all(
      missingNonAdminIds.map(async (uid) => [
        uid,
        await linkAccessQueryCache.get(`user:${uid}`, { ttlMs: 1_000, staleMs: 0 }, () => getBatch().then((m) => m.get(uid) || expandLinkAccessScope({}))),
      ] as const),
    );
    for (const [uid, scope] of loaded) scopeById.set(uid, scope);
  }
  return rules.map((r) => { const s = scopeById.get(posId(r?.userId)); return s !== undefined && canUseForwardRuleResource(r, s) ? r : { ...r, isEnabled: false, resourceAccessDenied: true }; });
}

const filterHost = (h: any) => !h ? null : {
  id: h.id, name: h.name, ip: h.ip, ipv4: h.ipv4, ipv6: h.ipv6, entryIp: h.entryIp, tunnelEntryIp: h.tunnelEntryIp,
  ddnsEnabled: !!h.ddnsEnabled, ddnsDomain: h.ddnsDomain ?? null, ddnsIpVersion: h.ddnsIpVersion ?? "ipv4", ddnsRecordType: h.ddnsRecordType ?? "A",
  geoCountryCode: h.geoCountryCode ?? null, geoCountryName: h.geoCountryName ?? null, geoRegion: h.geoRegion ?? null, geoEmoji: h.geoEmoji ?? null,
  isOnline: !!h.isOnline, lastHeartbeat: h.lastHeartbeat ?? null, portRangeStart: h.portRangeStart ?? null, portRangeEnd: h.portRangeEnd ?? null,
  trafficLimit: Number(h.trafficLimit || 0), trafficMeasureMode: String(h.trafficMeasureMode || "both"),
  trafficFailoverEnabled: !!h.trafficFailoverEnabled, trafficFailoverExcluded: !!h.trafficFailoverExcluded,
};
function filterGroup(group: any, scope: LinkAccessScope) {
  const gid = posId(group?.id); if (!gid || !scope.groupIds.has(gid)) return null;
  const vis = new Set(visibleForwardGroupMemberIds(group, scope)), gh = scope.groupHostIds?.get(gid);
  return {
    id: group.id, name: group.name, groupMode: group.groupMode, exitStrategy: group.exitStrategy, domain: group.domain ?? null,
    recordType: group.recordType ?? "A", isEnabled: group.isEnabled !== false, lastStatus: group.lastStatus ?? null, chinaHealthCheckEnabled: !!group.chinaHealthCheckEnabled,
    members: (Array.isArray(group.members) ? group.members : []).filter((m: any) => vis.has(Number(m?.id || 0))).map((m: any) => {
      const hid = Number(m?.host?.id || m?.hostId || 0);
      return { id: m.id, groupId: m.groupId, memberType: m.memberType, hostId: m.hostId ?? null, tunnelId: m.tunnelId ?? null, priority: Number(m.priority || 0), isEnabled: m.isEnabled !== false, chinaHealthStatus: m.chinaHealthStatus ?? null, host: hid > 0 && (allowedHost(scope, hid) || !!gh?.has(hid)) ? filterHost(m.host) : null };
    }),
  };
}

export function filterTunnelFieldsForUser(tunnel: any, scope: LinkAccessScope) {
  const { certPem, certKeyPem, secret, reverseCertPem, reverseKeyPem, entryGroup, exitGroup, lastTestMessage, latestLatencySeries, effectiveDialAddresses, ...rest } = tunnel || {};
  const rawHops = Array.isArray(rest.hopHostIds) ? rest.hopHostIds : [], rawHopConn = Array.isArray(rest.hopConnectHosts) ? rest.hopConnectHosts : [];
  const visHops = rawHops.map((hid: unknown, i: number) => (allowedHost(scope, hid) ? i : -1)).filter((i: number) => i >= 0);
  const eVis = allowedHost(scope, rest.entryHostId), xVis = allowedHost(scope, rest.exitHostId), visEG = filterGroup(entryGroup, scope), egHosts = scope.groupHostIds?.get(Number(rest.entryGroupId || 0));
  const eAllowed = (hid: unknown) => { const id = posId(hid); return id > 0 && (allowedHost(scope, id) || !!egHosts?.has(id)); };
  const hAllowed = (id: unknown) => allowedHost(scope, id);
  const fHosts = (arr: any, p: (hid: unknown) => boolean) => arr.filter((h: any) => p(h?.id)).map(filterHost).filter(Boolean);
  return {
    ...rest, entryHostId: eVis ? rest.entryHostId : null, exitHostId: xVis ? rest.exitHostId : null,
    entryGroupId: scope.groupIds.has(Number(rest.entryGroupId || 0)) ? rest.entryGroupId : null,
    exitGroupId: scope.groupIds.has(Number(rest.exitGroupId || 0)) ? rest.exitGroupId : null,
    connectHost: xVis ? rest.connectHost ?? null : null, entryHost: eVis ? filterHost(rest.entryHost) : null, exitHost: xVis ? filterHost(rest.exitHost) : null,
    ...(Array.isArray(rest.entryHostIds) ? { entryHostIds: rest.entryHostIds.map(Number).filter(eAllowed) } : {}),
    ...(Array.isArray(rest.entryHosts) ? { entryHosts: fHosts(rest.entryHosts, eAllowed) } : {}),
    ...(Array.isArray(rest.exitHostIds) ? { exitHostIds: rest.exitHostIds.map(Number).filter(hAllowed) } : {}),
    ...(Array.isArray(rest.exitHosts) ? { exitHosts: fHosts(rest.exitHosts, hAllowed) } : {}),
    ...(Array.isArray(rest.linkLatencies) ? { linkLatencies: rest.linkLatencies.filter((l: any) => eAllowed(l?.entryHostId) && hAllowed(l?.exitHostId)) } : {}),
    ...(Array.isArray(effectiveDialAddresses) ? { effectiveDialAddresses: effectiveDialAddresses.filter((e: any) => hAllowed(e?.hostId)) } : {}),
    ...(visEG ? { entryGroup: visEG } : {}),
    hopHostIds: visHops.map((i: number) => Number(rawHops[i])), hopConnectHosts: visHops.map((i: number) => rawHopConn[i] ?? null),
    hopHosts: fHosts(Array.isArray(rest.hopHosts) ? rest.hopHosts : [], hAllowed),
    loadBalanceExits: (Array.isArray(rest.loadBalanceExits) ? rest.loadBalanceExits : []).filter((e: any) => hAllowed(e?.hostId)).map((e: any) => ({ ...e, host: hAllowed(e?.hostId) ? filterHost(e?.host) : null })),
  };
}

export function visibleForwardGroupMemberIds(group: any, scope: LinkAccessScope | null) {
  const members = Array.isArray(group?.members) ? group.members : [];
  if (!scope) return members.map((m: any) => Number(m.id));
  const gid = posId(group?.id), gh = scope.groupHostIds?.get(gid), gt = scope.groupTunnelIds?.get(gid);
  const allowedH = gh || gt ? gh : scope.hostIds, allowedT = gh || gt ? gt : scope.tunnelIds;
  return members.filter((m: any) => m?.memberType === "tunnel" ? !!allowedT?.has(Number(m.tunnelId || 0)) : !!allowedH?.has(Number(m.hostId || 0))).map((m: any) => Number(m.id));
}
