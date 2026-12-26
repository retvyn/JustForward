import { and, asc, desc, eq, inArray, isNull, ne, notInArray, or, sql } from "drizzle-orm";
import { forwardGroupMembers, forwardGroups, forwardRules, forwardRuleTunnelExits, hosts, type InsertForwardRuleTunnelExit, type InsertTunnel, type InsertTunnelExitNode, tunnelExitNodes, tunnelHops, tunnelLatencyStats, tunnels, userTunnelPermissions, type ForwardRule } from "../../drizzle/schema";
import { afterDatabaseCommit, afterDatabaseTransactionSettled, boolValue, executeRaw, getDatabaseKind, getDb, insertAndGetId, nowDate, queryRaw, quoteIdentifier as q, withDatabaseTransaction } from "../dbRuntime";
import { dashboardSummaries } from "../backgroundSummaryCache";
import { displayQueries } from "../displayQueryCache";
import { combineHostPortPolicyWithRange, combinePortPolicies, isPortAllowedByPolicy, pickAvailablePort, portPolicyFrom, releaseHostPortReservations, reserveAvailableHostPort, reserveSpecificHostPort, type HostPortReservation } from "../portReservations";
import { isForwardRuleProtocolTcpEnabled, isForwardRuleProtocolUdpEnabled, isReverseTunnel, normalizeExitGroupStrategy, normalizeForwardRuleProtocol } from "../../shared/forwardTypes";
import { getHostExternallyOccupiedPorts, isHostPortExternallyOccupied } from "../agentRuntimeState";
import { getHostById } from "./hostRepository";
import { deleteForwardRulesCascade, getForwardRulesByTunnel, getForwardRulesForAgent, updateForwardRule } from "./forwardRuleRepository";
import { chunkedQuery, groupByNum, inChunks, likeExpr, likePattern, nowSec, parseOrderedIds, posInt, recordConfigAuditEvent, requireDb, rowBool as dbBool, searchTokens, shouldAuditConfigPatch, sortByOrderAndCreatedAt, sqlBool, touchHostsTopology, touchTopology, uniquePositiveIds, validInt32Token, writeSortOrder } from "./repositoryUtils";
import { mapWithConcurrency, withKeyedTaskLock } from "../boundedCache";
import { pageResult, pageWindowForTotal, type PageRequest } from "../../shared/const";
import { HOST_ONLINE_TTL_MS } from "../../shared/hostMeta";
import { LINK_PROBE_FRESH_MS, LINK_PROBE_MAX_FUTURE_SKEW_MS } from "../../shared/diagnostics";
import { pushAgentRefresh } from "../agentEvents";
import { clearLinkAccessScopeCache } from "../linkAccessView";
import { planExitGroupTunnelEndpoints, type ExitGroupTunnelMember } from "../forwardProtocols";

type ListenerKind = "primary" | "extra" | "hop";
type ListenerExemption = { tunnelId: number; port: number; kind?: ListenerKind; resourceId?: number };
type ExemptionInput = ListenerExemption | ListenerExemption[];
type TunnelListQuery = PageRequest & { ownerUserId?: number; allowedTunnelIds?: number[]; search?: string };
type HostPortExcl = { hostId: number; excludedRuleIds: number[]; excludedTunnelId: number; excludeRuleExitPorts: boolean; listenerExemptions?: ListenerExemption[]; protocol?: unknown };
const TUNNEL_ORDER = [asc(tunnels.sortOrder), desc(tunnels.createdAt), desc(tunnels.id)] as const, SHARED_GOST_MODES = ["tls", "wss", "tcp", "mtls", "mwss", "mtcp"];
const addPort = (s: Set<number>, v: unknown) => { const p = Number(v); if (Number.isInteger(p) && p >= 1 && p <= 65535) s.add(p); };
const normExclIds = (v?: number | number[]) => uniquePositiveIds(Array.isArray(v) ? v : [v]), notInIds = (col: any, ids: number[]) => (ids.length ? notInArray(col, ids) : undefined);
const activeRuleConds = () => [eq(forwardRules.isForwardGroupTemplate, false), eq(forwardRules.isEnabled, true), eq(forwardRules.pendingDelete, false)];
const activeExitConds = () => [notInArray(tunnels.mode, ["justforward", ...SHARED_GOST_MODES]), ...activeRuleConds()];
const isActiveGost = (r: any, defOn = false) => !!r && !dbBool(r.pendingDelete) && !dbBool(r.isForwardGroupTemplate) && dbBool(r.isEnabled, defOn) && String(r.forwardType || "").trim().toLowerCase() === "gost";
const filterGostRules = (rows: any[], incDisabled = false) => rows.filter((r) => !!r && !dbBool(r.pendingDelete) && !dbBool(r.isForwardGroupTemplate) && (incDisabled || dbBool(r.isEnabled)) && String(r.forwardType || "").trim().toLowerCase() === "gost").sort((a, b) => Number(a.id || 0) - Number(b.id || 0));
export const usesSharedGostTunnelListener = (t: any) => !isReverseTunnel(t) && SHARED_GOST_MODES.includes(String(t?.mode || "").trim().toLowerCase());
export const tunnelRuleNeedsExitPort = (t: any) => !isReverseTunnel(t) && String(t?.mode || "").trim().toLowerCase() !== "justforward";
export const usesSharedTunnelPrimaryListener = (t: any) => usesSharedGostTunnelListener(t) || String(t?.mode || "").trim().toLowerCase() === "nginx_stream";
function normExemptions(v: unknown): ListenerExemption[] | undefined {
  if (v === undefined) return undefined;
  const out: ListenerExemption[] = [];
  for (const c of (Array.isArray(v) ? v : [v]) as any[]) {
    if (!c || typeof c !== "object") continue;
    const tid = posInt(c.tunnelId), port = posInt(c.port), rid = posInt(c.resourceId);
    const rk = String(c.kind || "primary").trim().toLowerCase(), kind: ListenerKind = rk === "extra" || rk === "hop" ? rk : "primary";
    if (tid && port && port <= 65535 && (kind === "primary" || rid)) out.push({ tunnelId: tid, port, kind, ...(rid ? { resourceId: rid } : {}) });
  }
  return out.length || Array.isArray(v) ? out : undefined;
}
const matchExemption = (exs: ListenerExemption[] | undefined, kind: ListenerKind, tid: unknown, rid: unknown, lp: unknown, cand?: number) =>
  !!exs?.some((e) => e.kind === kind && Number(tid) === Number(e.tunnelId) && (!e.resourceId || Number(rid) === Number(e.resourceId)) && Number(lp) === Number(e.port) && (cand === undefined || Number(lp) === Number(cand)));
const loadGroupHostIds = async (gid: number, mode: "entry" | "exit") => {
  const db = gid ? await getDb() : null; if (!db) return [];
  const [g] = await db.select({ isEnabled: forwardGroups.isEnabled, groupMode: forwardGroups.groupMode }).from(forwardGroups).where(eq(forwardGroups.id, gid)).limit(1);
  if (!g || !dbBool(g.isEnabled, true) || String(g.groupMode || mode) !== mode) return [];
  const ms = await db.select({ memberType: forwardGroupMembers.memberType, hostId: forwardGroupMembers.hostId, isEnabled: forwardGroupMembers.isEnabled }).from(forwardGroupMembers).where(eq(forwardGroupMembers.groupId, gid)).orderBy(asc(forwardGroupMembers.priority), asc(forwardGroupMembers.id));
  return uniquePositiveIds((ms as any[]).filter((m) => m.memberType === "host" && dbBool(m.isEnabled, true)).map((m) => posInt(m.hostId)));
};
export async function resolveTunnelEntryHostIds(tunnel: any, fallbackHostId = 0, entryGroupById?: Map<number, any>): Promise<number[]> {
  const pid = posInt(tunnel?.entryHostId || fallbackHostId), egid = posInt(tunnel?.entryGroupId);
  if (egid) {
    const memberIds = entryGroupById?.has(egid)
      ? (() => { const eg = entryGroupById.get(egid); return eg && dbBool(eg.isEnabled) && String(eg.groupMode || "") === "entry" ? uniquePositiveIds((eg.members || []).filter((m: any) => m?.memberType === "host" && dbBool(m?.isEnabled, true)).map((m: any) => posInt(m?.hostId))) : []; })()
      : await loadGroupHostIds(egid, "entry");
    const ids = uniquePositiveIds([...memberIds, ...(pid ? [pid] : [])]);
    if (ids.length) return ids;
  }
  return pid ? [pid] : [];
}
export async function resolveTunnelAffectedHostIds(tunnel: any): Promise<number[]> {
  const tid = posInt(tunnel?.id), [entryIds, exitGroupIds, hops, exits] = await Promise.all([resolveTunnelEntryHostIds(tunnel), loadGroupHostIds(posInt(tunnel?.exitGroupId), "exit"), tid ? getTunnelHops(tid) : [], tid ? getTunnelExitNodes(tid) : []]);
  return uniquePositiveIds([...entryIds, tunnel?.exitHostId, ...exitGroupIds, ...(hops as any[]).map((h) => h?.hostId), ...(exits as any[]).map((n) => n?.hostId)]);
}
export async function getTunnels(userId?: number) { const db = await getDb(); if (!db) return []; const qry = db.select().from(tunnels); return (userId ? qry.where(eq(tunnels.userId, userId)) : qry).orderBy(...TUNNEL_ORDER); }
function tunnelCond(input: Omit<TunnelListQuery, keyof PageRequest>) {
  const conds: any[] = [];
  if (posInt(input.ownerUserId)) {
    const uid = posInt(input.ownerUserId), ids = uniquePositiveIds(input.allowedTunnelIds);
    conds.push(eq(tunnels.connectionDirection, "forward"), ids.length ? or(eq(tunnels.userId, uid), inArray(tunnels.id, ids)) : eq(tunnels.userId, uid));
  }
  for (const token of searchTokens(input.search)) {
    const pat = likePattern(token), like = (c: any) => likeExpr(c, pat), num = validInt32Token(token);
    conds.push(or(
      ...[tunnels.name, tunnels.mode, tunnels.protocolVersion, tunnels.v3Transport, tunnels.v3Host, tunnels.v3Path, tunnels.v3UserAgent, tunnels.v3ServerName, tunnels.networkType, tunnels.connectHost, tunnels.reverseConnectHost, tunnels.connectionDirection, tunnels.certDomain].map(like),
      ...(num ? [eq(tunnels.id, num), ...(num <= 65535 ? [eq(tunnels.listenPort, num), eq(tunnels.mimicPort, num), eq(tunnels.reverseListenPort, num)] : [])] : []),
      sql`EXISTS (SELECT 1 FROM ${hosts} WHERE ${hosts.id} IN (${tunnels.entryHostId}, ${tunnels.exitHostId}) AND (${like(hosts.name)} OR ${like(hosts.ip)} OR ${like(hosts.ipv4)} OR ${like(hosts.ipv6)}))`,
      sql`EXISTS (SELECT 1 FROM ${tunnelHops} INNER JOIN ${hosts} ON ${hosts.id} = ${tunnelHops.hostId} WHERE ${tunnelHops.tunnelId} = ${tunnels.id} AND (${like(hosts.name)} OR ${like(hosts.ip)} OR ${like(tunnelHops.connectHost)}))`,
      sql`EXISTS (SELECT 1 FROM ${tunnelExitNodes} INNER JOIN ${hosts} ON ${hosts.id} = ${tunnelExitNodes.hostId} WHERE ${tunnelExitNodes.tunnelId} = ${tunnels.id} AND (${like(hosts.name)} OR ${like(hosts.ip)} OR ${like(tunnelExitNodes.connectHost)}))`,
      sql`EXISTS (SELECT 1 FROM ${forwardGroups} WHERE ${forwardGroups.id} IN (${tunnels.entryGroupId}, ${tunnels.exitGroupId}) AND (${like(forwardGroups.name)} OR ${like(forwardGroups.remark)}))`,
    ));
  }
  return conds.length ? and(...conds) : undefined;
}
export async function getTunnelsPage(input: TunnelListQuery) {
  const db = await getDb(); if (!db) return { ...pageResult([], 0, input), scopeTotalItems: 0, enabledItems: 0, availableItems: 0 };
  const cond = tunnelCond(input), now = Date.now(), cut = Math.floor((now - HOST_ONLINE_TTL_MS) / 1000), pCut = Math.floor((now - LINK_PROBE_FRESH_MS) / 1000), pFut = Math.floor((now + LINK_PROBE_MAX_FUTURE_SKEW_MS) / 1000);
  const fresh = sql`${tunnels.lastTestAt} IS NOT NULL AND ${tunnels.lastTestAt} >= ${pCut} AND ${tunnels.lastTestAt} <= ${pFut}`;
  const hOn = sql`${hosts.isOnline} = ${sqlBool(true)} AND ${hosts.lastHeartbeat} IS NOT NULL AND ${hosts.lastHeartbeat} >= ${cut} AND NOT (${hosts.trafficFailoverEnabled} = ${sqlBool(true)} AND ${hosts.trafficLimit} > 0 AND ${hosts.trafficFailoverExcluded} = ${sqlBool(true)})`;
  const rHop = sql`${tunnelHops.tunnelId} = ${tunnels.id} AND ${tunnelHops.seq} > 0 AND ${tunnelHops.seq} < (SELECT COUNT(*) - 1 FROM ${tunnelHops} WHERE ${tunnelHops.tunnelId} = ${tunnels.id})`;
  const routeOk = sql`((EXISTS (SELECT 1 FROM ${hosts} WHERE ${hosts.id} = ${tunnels.entryHostId} AND ${hOn}) OR (${tunnels.entryGroupId} IS NOT NULL AND EXISTS (SELECT 1 FROM ${forwardGroupMembers} INNER JOIN ${hosts} ON ${hosts.id} = ${forwardGroupMembers.hostId} WHERE ${forwardGroupMembers.groupId} = ${tunnels.entryGroupId} AND ${forwardGroupMembers.memberType} = 'host' AND ${forwardGroupMembers.isEnabled} = ${sqlBool(true)} AND ${hOn}))) AND (EXISTS (SELECT 1 FROM ${hosts} WHERE ${hosts.id} = ${tunnels.exitHostId} AND ${hOn}) OR (${tunnels.loadBalanceEnabled} = ${sqlBool(true)} AND LOWER(COALESCE(${tunnels.loadBalanceStrategy}, 'none')) <> 'none' AND EXISTS (SELECT 1 FROM ${tunnelExitNodes} INNER JOIN ${hosts} ON ${hosts.id} = ${tunnelExitNodes.hostId} WHERE ${tunnelExitNodes.tunnelId} = ${tunnels.id} AND ${tunnelExitNodes.isEnabled} = ${sqlBool(true)} AND ${hOn}))) AND (NOT EXISTS (SELECT 1 FROM ${tunnelHops} WHERE ${tunnelHops.tunnelId} = ${tunnels.id}) OR (LOWER(COALESCE(${tunnels.relayMode}, 'chain')) = 'failover' AND EXISTS (SELECT 1 FROM ${tunnelHops} INNER JOIN ${hosts} ON ${hosts.id} = ${tunnelHops.hostId} WHERE ${rHop} AND ${hOn})) OR (LOWER(COALESCE(${tunnels.relayMode}, 'chain')) <> 'failover' AND NOT EXISTS (SELECT 1 FROM ${tunnelHops} INNER JOIN ${hosts} ON ${hosts.id} = ${tunnelHops.hostId} WHERE ${rHop} AND NOT (${hOn})))))`;
  const avail = sql<number>`CASE WHEN ${tunnels.isEnabled} = ${sqlBool(true)} AND ((${fresh} AND LOWER(COALESCE(${tunnels.lastTestStatus}, '')) = 'success' AND ${tunnels.lastLatencyMs} IS NOT NULL) OR (NOT (${fresh} AND LOWER(COALESCE(${tunnels.lastTestStatus}, '')) = 'failed') AND ${routeOk})) THEN 1 ELSE 0 END`;
  const agg = db.select({ totalItems: sql<number>`COUNT(*)`, enabledItems: sql<number>`COALESCE(SUM(CASE WHEN ${tunnels.isEnabled} = ${sqlBool(true)} THEN 1 ELSE 0 END), 0)`, availableItems: sql<number>`COALESCE(SUM(${avail}), 0)` }).from(tunnels);
  const [totals] = await (cond ? agg.where(cond) : agg), totalItems = Number(totals?.totalItems || 0);
  let scopeTotalItems = totalItems;
  if (String(input.search || "").trim()) { const sc = tunnelCond({ ownerUserId: input.ownerUserId, allowedTunnelIds: input.allowedTunnelIds }), sq = db.select({ c: sql<number>`COUNT(*)` }).from(tunnels); scopeTotalItems = Number((await (sc ? sq.where(sc) : sq))[0]?.c || 0); }
  const win = pageWindowForTotal(input, totalItems), list = db.select().from(tunnels);
  return { ...pageResult(await (cond ? list.where(cond) : list).orderBy(...TUNNEL_ORDER).limit(win.pageSize).offset(win.offset), totalItems, win), scopeTotalItems, enabledItems: Number(totals?.enabledItems || 0), availableItems: Number(totals?.availableItems || 0) };
}
export async function getTunnelListCount(input: Omit<TunnelListQuery, keyof PageRequest>) { const db = await getDb(); if (!db) return 0; const c = tunnelCond(input), qry = db.select({ n: sql<number>`COUNT(*)` }).from(tunnels); return Number((await (c ? qry.where(c) : qry))[0]?.n || 0); }
export async function getTunnelOptionRows(ownerUserId?: number, allowedTunnelIds?: number[]) { const db = await getDb(); if (!db) return []; const c = tunnelCond({ ownerUserId, allowedTunnelIds }), qry = db.select().from(tunnels); return (c ? qry.where(c) : qry).orderBy(...TUNNEL_ORDER); }
const hostEntryGroupsSql = (hostId: number) => sql`SELECT ${forwardGroups.id} FROM ${forwardGroups} INNER JOIN ${forwardGroupMembers} ON ${forwardGroupMembers.groupId} = ${forwardGroups.id} WHERE ${forwardGroups.groupMode} = 'entry' AND ${forwardGroups.isEnabled} = ${sqlBool(true)} AND ${forwardGroupMembers.memberType} = 'host' AND ${forwardGroupMembers.hostId} = ${hostId} AND ${forwardGroupMembers.isEnabled} = ${sqlBool(true)}`;
export async function getTunnelsByHost(hostId: number) {
  const db = await getDb(); if (!db) return [];
  const [direct, hops, ex, eg] = await Promise.all([
    db.select({ id: tunnels.id }).from(tunnels).where(sql`${tunnels.entryHostId} = ${hostId} OR ${tunnels.exitHostId} = ${hostId}`),
    db.select({ id: tunnelHops.tunnelId }).from(tunnelHops).where(eq(tunnelHops.hostId, hostId)),
    db.select({ id: tunnelExitNodes.tunnelId }).from(tunnelExitNodes).where(eq(tunnelExitNodes.hostId, hostId)),
    db.select({ id: tunnels.id }).from(tunnels).where(sql`${tunnels.entryGroupId} IN (${hostEntryGroupsSql(hostId)})`),
  ]);
  const ids = uniquePositiveIds([...direct, ...hops, ...ex, ...eg].map((r: any) => r.id));
  if (!ids.length) return [];
  return ids.length <= 400 ? db.select().from(tunnels).where(inArray(tunnels.id, ids)).orderBy(...TUNNEL_ORDER) : sortByOrderAndCreatedAt(await chunkedQuery(ids, (c) => db.select().from(tunnels).where(inArray(tunnels.id, c)), 400));
}
export const getTunnelById = async (id: number) => { const db = await getDb(); return db ? (await db.select().from(tunnels).where(eq(tunnels.id, id)).limit(1))[0] : undefined; };
export const getTunnelsByIds = async (tunnelIds: number[]): Promise<Array<typeof tunnels.$inferSelect>> => { const db = await getDb(); return db ? chunkedQuery(uniquePositiveIds(tunnelIds), (c) => db.select().from(tunnels).where(inArray(tunnels.id, c))) : []; };
export async function backfillTunnelExitGroupReferences() {
  const db = await getDb(); if (!db) return 0;
  const gids = uniquePositiveIds((await db.select({ id: forwardGroups.id }).from(forwardGroups).where(eq(forwardGroups.groupMode, "exit")) as any[]).map((g) => g.id));
  if (!gids.length) return 0;
  const members = await chunkedQuery(gids, (c) => db.select({ groupId: forwardGroupMembers.groupId, hostId: forwardGroupMembers.hostId, priority: forwardGroupMembers.priority, isEnabled: forwardGroupMembers.isEnabled }).from(forwardGroupMembers).where(inArray(forwardGroupMembers.groupId, c)), 400);
  const bySig = new Map<string, number[]>();
  for (const gid of gids) { const sig = (members as any[]).filter((m) => Number(m.groupId) === gid && dbBool(m.isEnabled, true) && posInt(m.hostId)).sort((a, b) => Number(a.priority || 0) - Number(b.priority || 0)).map((m) => Number(m.hostId)).join(","); if (sig) (bySig.get(sig) || (bySig.set(sig, []), bySig.get(sig)!)).push(gid); }
  let updated = 0;
  for (const t of await db.select({ id: tunnels.id, exitHostId: tunnels.exitHostId }).from(tunnels).where(and(isNull(tunnels.exitGroupId), eq(tunnels.connectionDirection, "forward"))) as any[]) {
    const sig = [posInt(t.exitHostId), ...(await getTunnelExitNodes(Number(t.id)) as any[]).filter((n) => dbBool(n.isEnabled, true) && posInt(n.hostId)).sort((a, b) => Number(a.seq || 0) - Number(b.seq || 0)).map((n) => Number(n.hostId))].filter(Boolean).join(",");
    const matches = bySig.get(sig) || [];
    if (matches.length === 1) { await db.update(tunnels).set({ exitGroupId: matches[0], updatedAt: nowDate() } as any).where(eq(tunnels.id, Number(t.id))); updated++; }
  }
  if (updated) touchTopology();
  return updated;
}
export async function createTunnel(data: InsertTunnel) {
  await requireDb();
  const payload = { ...data } as any;
  if (payload.sortOrder === undefined) {
    const uid = posInt(payload.userId), rows = await queryRaw<{ n: number }>(`SELECT COALESCE(MAX(${q("sortOrder")}), -1) + 1 AS ${q("n")} FROM ${q("tunnels")}${uid ? ` WHERE ${q("userId")} = ?` : ""}`, uid ? [uid] : []).catch(() => []);
    payload.sortOrder = Math.max(0, Math.floor(Number(rows[0]?.n || 0) || 0));
  }
  const id = await insertAndGetId("tunnels", payload); touchTopology(); const created = await getTunnelById(id).catch(() => undefined);
  await recordConfigAuditEvent({ resourceType: "tunnel", resourceId: id, hostId: posInt((created as any)?.entryHostId), action: "create", after: created });
  return id;
}
export async function updateTunnel(id: number, data: Partial<InsertTunnel>) {
  const db = await getDb(); if (!db) return; const audit = shouldAuditConfigPatch(data as any), before = audit ? await getTunnelById(id).catch(() => undefined) : undefined;
  await db.update(tunnels).set({ ...data, updatedAt: nowDate() }).where(eq(tunnels.id, id)); touchTopology();
  if (audit && before) await recordConfigAuditEvent({ resourceType: "tunnel", resourceId: id, hostId: posInt((await getTunnelById(id).catch(() => undefined) as any)?.entryHostId || (before as any).entryHostId), action: "update", before, after: await getTunnelById(id).catch(() => undefined) });
}
export async function reorderTunnels(ids: number[], startIndex = 0) {
  const db = await requireDb(), ordered = parseOrderedIds(ids);
  if ((await chunkedQuery(ordered, (c) => db.select({ id: tunnels.id }).from(tunnels).where(inArray(tunnels.id, c)), 400)).length !== ordered.length) throw new Error("排序中包含不存在的隧道");
  await writeSortOrder("tunnels", ordered, startIndex);
}
const nextConnectHost = (stored: unknown, cur: any, prev?: any) => {
  const v = String(stored || "").trim(), pPriv = String(prev?.tunnelEntryIp || "").trim(), pV6 = String(prev?.ipv6 || "").trim(), pPub = String(prev?.entryIp || prev?.ipv4 || prev?.ipv6 || prev?.ip || "").trim();
  return pPriv && v === pPriv ? (String(cur?.tunnelEntryIp || "").trim() || null) : pV6 && v === pV6 ? (String(cur?.ipv6 || "").trim() || null) : pPub && v === pPub ? null : undefined;
};
export async function syncTunnelsForHostAddress(hostId: number, previousHost?: any) {
  const db = await getDb(), id = posInt(hostId), cur = db && id ? await getHostById(id) : null; if (!db || !cur) return;
  const now = nowDate(), priv = String(cur?.tunnelEntryIp || "").trim(); let changed = false;
  for (const t of await getTunnelsByHost(id) as any[]) if (posInt(t.exitHostId) === id) {
    const stored = String(t.connectHost || "").trim(), mig = nextConnectHost(stored, cur, previousHost), next = mig !== undefined ? mig : (String(t.networkType || "public") === "private" && !stored ? (priv || null) : undefined);
    if (next !== undefined && (stored || null) !== next) { await db.update(tunnels).set({ connectHost: next, networkType: next && priv && next === priv ? "private" : "public", isRunning: false, updatedAt: now } as any).where(eq(tunnels.id, Number(t.id))); changed = true; }
  }
  for (const [tbl, hostCol, idCol, withUpd] of [[tunnelHops, tunnelHops.hostId, tunnelHops.id, false], [tunnelExitNodes, tunnelExitNodes.hostId, tunnelExitNodes.id, true]] as const) {
    for (const r of await db.select().from(tbl as any).where(eq(hostCol as any, id)) as any[]) {
      const stored = String(r.connectHost || "").trim(), next = nextConnectHost(stored, cur, previousHost);
      if (next !== undefined && (stored || null) !== next) { await db.update(tbl as any).set({ connectHost: next, ...(withUpd ? { updatedAt: now } : {}) } as any).where(eq(idCol as any, Number(r.id))); changed = true; }
    }
  }
  if (changed) touchTopology();
}
export async function deleteTunnel(id: number) {
  return withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) return { deletedRuleCount: 0, affectedHostIds: [] as number[] }; const before = await getTunnelById(id).catch(() => undefined);
    const assoc = await db.select({ id: forwardRules.id, userId: forwardRules.userId, hostId: forwardRules.hostId }).from(forwardRules).where(eq(forwardRules.tunnelId, id)) as any[];
    const rSet = new Set(uniquePositiveIds(assoc.map((r) => r.id))), uSet = new Set(uniquePositiveIds(assoc.map((r) => r.userId))), hSet = new Set(uniquePositiveIds(assoc.map((r) => r.hostId)));
    for (const c of inChunks(Array.from(rSet), 400)) for (const ch of await db.select({ id: forwardRules.id, userId: forwardRules.userId, hostId: forwardRules.hostId }).from(forwardRules).where(inArray(forwardRules.forwardGroupRuleId, c)) as any[]) { if (posInt(ch.id)) rSet.add(posInt(ch.id)); if (posInt(ch.userId)) uSet.add(posInt(ch.userId)); if (posInt(ch.hostId)) hSet.add(posInt(ch.hostId)); }
    const ruleIds = Array.from(rSet), userIds = Array.from(uSet);
    await deleteForwardRulesCascade(db, ruleIds);
    for (const c of inChunks(uniquePositiveIds((await db.select({ id: forwardGroupMembers.id }).from(forwardGroupMembers).where(eq(forwardGroupMembers.tunnelId, id)) as any[]).map((r) => r.id)), 400)) await db.update(forwardGroups).set({ activeMemberId: null, updatedAt: nowDate() } as any).where(inArray(forwardGroups.activeMemberId, c));
    for (const [tbl, col] of [[forwardRuleTunnelExits, forwardRuleTunnelExits.tunnelId], [tunnelExitNodes, tunnelExitNodes.tunnelId], [tunnelHops, tunnelHops.tunnelId], [tunnelLatencyStats, tunnelLatencyStats.tunnelId], [userTunnelPermissions, userTunnelPermissions.tunnelId], [forwardGroupMembers, forwardGroupMembers.tunnelId], [tunnels, tunnels.id]] as const) await db.delete(tbl).where(eq(col, id));
    touchTopology();
    if (before) await recordConfigAuditEvent({ resourceType: "tunnel", resourceId: id, hostId: posInt((before as any).entryHostId), action: "delete", before });
    await afterDatabaseCommit(() => { clearLinkAccessScopeCache(); displayQueries.invalidate(); if (userIds.length) dashboardSummaries.clear(userIds); else dashboardSummaries.clear(); });
    return { deletedRuleCount: ruleIds.length, affectedHostIds: Array.from(hSet) };
  });
}
export async function resetForwardRulesByTunnel(tunnelId: number) { const db = await getDb(); if (db) { await db.update(forwardRules).set({ isRunning: false, updatedAt: nowDate() }).where(and(eq(forwardRules.tunnelId, tunnelId), eq(forwardRules.pendingDelete, false))); touchTopology(); } }
const directEntryRules = () => and(inArray(forwardRules.forwardType, ["gost", "realm"]), eq(forwardRules.pendingDelete, false), eq(forwardRules.isForwardGroupTemplate, false), isNull(forwardRules.forwardGroupId), isNull(forwardRules.forwardGroupRuleId), isNull(forwardRules.forwardGroupMemberId), sql`NOT EXISTS (SELECT 1 FROM ${forwardGroupMembers} WHERE ${forwardGroupMembers.ruleId} = ${forwardRules.id})`);
const ruleEntryHostCond = (hostId: number) => sql`(${forwardRules.hostId} = ${hostId} OR ${forwardRules.tunnelId} IN (SELECT ${tunnels.id} FROM ${tunnels} WHERE ${tunnels.entryGroupId} IN (${hostEntryGroupsSql(hostId)})))`;
async function syncTunnelRuleEntryHosts(tunnelId: number, formerHostId?: number) {
  return withDatabaseTransaction(async () => {
    const db = await getDb(), tunnel = await getTunnelById(tunnelId); if (!db || !tunnel) return []; const entryHostId = Number(tunnel.entryHostId);
    const rules = await db.select().from(forwardRules).where(and(directEntryRules(), eq(forwardRules.tunnelId, tunnelId), ne(forwardRules.hostId, entryHostId), formerHostId === undefined ? undefined : eq(forwardRules.hostId, formerHostId), sql`NOT EXISTS (SELECT 1 FROM ${forwardGroupMembers} INNER JOIN ${forwardGroups} ON ${forwardGroups.id} = ${forwardGroupMembers.groupId} WHERE ${forwardGroups.id} = ${tunnel.entryGroupId ?? 0} AND ${forwardGroups.groupMode} = 'entry' AND ${forwardGroupMembers.memberType} = 'host' AND ${forwardGroupMembers.hostId} = ${forwardRules.hostId})`)).orderBy(asc(forwardRules.id));
    if (!rules.length) return [];
    const entry = await getHostById(entryHostId); if (!entry) return [];
    const policy = portPolicyFrom(entry), entryRules: ForwardRule[] = await getForwardRulesForAgent(entryHostId), affected = new Set<number>();
    for (const r of rules) {
      const port = Number(r.sourcePort), en = dbBool(r.isEnabled), ok = isPortAllowedByPolicy(port, policy);
      const overlap = en && entryRules.some((c) => Number(c.id) !== Number(r.id) && !dbBool(c.pendingDelete) && dbBool(c.isEnabled) && Number(c.sourcePort) === port);
      const res = ok && !overlap && en ? await reserveSpecificHostPort({ hostId: entryHostId, port, protocol: r.protocol, isUsed: (c) => isPortUsedOnHost(entryHostId, c, Number(r.id), r.protocol) }) : null;
      if (!ok || (en && !res)) { if (formerHostId !== undefined) continue; throw new Error(`无法迁移转发规则 ${r.name} (#${r.id})：新入口 ${entry.name} 的端口 ${port} 不可用`); }
      if (res) await afterDatabaseTransactionSettled(() => res.release());
      await updateForwardRule(Number(r.id), { hostId: entryHostId, isRunning: false });
      affected.add(Number(r.hostId)); affected.add(entryHostId);
    }
    return Array.from(affected);
  });
}
export async function repairTunnelRuleEntryHostsForHost(hostId: number) {
  const db = await getDb(); if (!db) return;
  for (const row of await db.selectDistinct({ id: tunnels.id }).from(forwardRules).innerJoin(tunnels, eq(tunnels.id, forwardRules.tunnelId)).where(and(directEntryRules(), eq(forwardRules.hostId, hostId), ne(tunnels.entryHostId, hostId)))) {
    for (const hid of await withKeyedTaskLock(`tunnel:${Number(row.id)}`, () => syncTunnelRuleEntryHosts(Number(row.id), hostId))) pushAgentRefresh(hid, "tunnel-rule-entry-host-repaired", { urgent: true });
  }
}
export async function resetAgentRuntimeStateForHost(hostId: number) {
  const id = posInt(hostId); if (!id || !await getDb()) return;
  const now = nowSec(), tw = `${q("entryHostId")} = ? OR ${q("exitHostId")} = ? OR ${q("id")} IN (SELECT ${q("tunnelId")} FROM ${q("tunnel_hops")} WHERE ${q("hostId")} = ?) OR ${q("id")} IN (SELECT ${q("tunnelId")} FROM ${q("tunnel_exit_nodes")} WHERE ${q("hostId")} = ?) OR ${q("entryGroupId")} IN (SELECT g.${q("id")} FROM ${q("forward_groups")} g INNER JOIN ${q("forward_group_members")} m ON m.${q("groupId")} = g.${q("id")} WHERE g.${q("groupMode")} = ? AND g.${q("isEnabled")} = ? AND m.${q("memberType")} = ? AND m.${q("hostId")} = ? AND m.${q("isEnabled")} = ?)`;
  const params = [id, id, id, id, "entry", boolValue(true), "host", id, boolValue(true)];
  await executeRaw(`UPDATE ${q("tunnels")} SET ${q("isRunning")} = ?, ${q("updatedAt")} = ? WHERE ${q("isRunning")} = ? AND (${tw})`, [boolValue(false), now, boolValue(true), ...params]);
  await executeRaw(`UPDATE ${q("forward_rules")} SET ${q("isRunning")} = ?, ${q("updatedAt")} = ? WHERE ${q("isRunning")} = ? AND (${q("hostId")} = ? OR ${q("tunnelId")} IN (SELECT ${q("id")} FROM ${q("tunnels")} WHERE ${tw}))`, [boolValue(false), now, boolValue(true), id, ...params]);
  touchTopology(id);
}
export async function disableForwardRulesByTunnel(tunnelId: number) {
  const db = await getDb(); if (!db) return;
  await db.update(forwardRules).set({ isEnabled: false, isRunning: false, disabledByTunnel: true, updatedAt: nowDate() }).where(and(eq(forwardRules.tunnelId, tunnelId), eq(forwardRules.pendingDelete, false), or(eq(forwardRules.isEnabled, true), eq(forwardRules.disabledByGroup, true), eq(forwardRules.disabledByTunnel, true))));
  touchTopology();
}
async function canRestoreAfterTunnel(db: any, r: any) {
  if (dbBool(r.disabledByUser) || dbBool(r.disabledByGroup) || String(r.protocolBlockReason || "").trim()) return false;
  const gid = posInt(r.forwardGroupId), tid = posInt(r.forwardGroupRuleId), mid = posInt(r.forwardGroupMemberId);
  if (gid) {
    const g = (await db.select({ isEnabled: forwardGroups.isEnabled, groupMode: forwardGroups.groupMode, entryGroupId: forwardGroups.entryGroupId }).from(forwardGroups).where(eq(forwardGroups.id, gid)).limit(1))[0] as any;
    if (!g || !dbBool(g.isEnabled)) return false;
    if (String(g.groupMode || "") === "chain" && posInt(g.entryGroupId)) { const eg = (await db.select({ isEnabled: forwardGroups.isEnabled, groupMode: forwardGroups.groupMode }).from(forwardGroups).where(eq(forwardGroups.id, posInt(g.entryGroupId))).limit(1))[0] as any; if (!dbBool(eg?.isEnabled) || String(eg.groupMode || "") !== "entry") return false; }
  }
  if (tid) { const t = (await db.select({ isEnabled: forwardRules.isEnabled, pendingDelete: forwardRules.pendingDelete, disabledByGroup: forwardRules.disabledByGroup, disabledByUser: forwardRules.disabledByUser, protocolBlockReason: forwardRules.protocolBlockReason }).from(forwardRules).where(eq(forwardRules.id, tid)).limit(1))[0] as any; if (!t || dbBool(t.pendingDelete) || !dbBool(t.isEnabled) || dbBool(t.disabledByGroup) || dbBool(t.disabledByUser) || String(t.protocolBlockReason || "").trim()) return false; }
  return !(mid && !dbBool((await db.select({ isEnabled: forwardGroupMembers.isEnabled }).from(forwardGroupMembers).where(eq(forwardGroupMembers.id, mid)).limit(1))[0]?.isEnabled));
}
export async function restoreForwardRulesByTunnel(tunnelId: number) {
  const db = await getDb(); if (!db) return;
  const rules = await db.select().from(forwardRules).where(and(eq(forwardRules.tunnelId, tunnelId), eq(forwardRules.pendingDelete, false), or(eq(forwardRules.disabledByTunnel, true), and(sql`${forwardRules.forwardGroupRuleId} IS NOT NULL`, eq(forwardRules.isEnabled, false)))));
  for (const r of rules as any[]) await db.update(forwardRules).set({ isEnabled: await canRestoreAfterTunnel(db, r), disabledByTunnel: false, isRunning: false, updatedAt: nowDate() }).where(eq(forwardRules.id, Number(r.id)));
  if (rules.length) touchTopology();
}
const hasExcl = (o: Pick<HostPortExcl, "excludedRuleIds" | "excludedTunnelId" | "listenerExemptions">) => o.excludedRuleIds.length > 0 || (o.listenerExemptions !== undefined ? o.listenerExemptions.length > 0 : o.excludedTunnelId > 0);
const queryHostListeners = (db: any, hostId: number, extra: { enabledOnly?: boolean; tunnelIds?: number[]; cp?: number } = {}) => {
  const en = extra.enabledOnly ? eq(tunnels.isEnabled, true) : undefined, tids = extra.tunnelIds;
  const tCond = (col: any) => tids ? (tids.length === 1 ? eq(col, tids[0]) : inArray(col, tids)) : undefined;
  const pCond = (lp: any, mp: any) => extra.cp !== undefined ? sql`(${lp} = ${extra.cp} OR ${mp} = ${extra.cp})` : undefined;
  return Promise.all([
    db.select({ id: tunnels.id, listenPort: tunnels.listenPort, mimicPort: tunnels.mimicPort }).from(tunnels).where(and(eq(tunnels.exitHostId, hostId), en, tCond(tunnels.id), pCond(tunnels.listenPort, tunnels.mimicPort))),
    db.select({ id: tunnelExitNodes.id, tunnelId: tunnelExitNodes.tunnelId, listenPort: tunnelExitNodes.listenPort, mimicPort: tunnelExitNodes.mimicPort }).from(tunnelExitNodes).innerJoin(tunnels, eq(tunnelExitNodes.tunnelId, tunnels.id)).where(and(eq(tunnelExitNodes.hostId, hostId), extra.enabledOnly ? eq(tunnelExitNodes.isEnabled, true) : undefined, en, tCond(tunnelExitNodes.tunnelId), pCond(tunnelExitNodes.listenPort, tunnelExitNodes.mimicPort))),
    db.select({ id: tunnelHops.id, tunnelId: tunnelHops.tunnelId, listenPort: tunnelHops.listenPort, mimicPort: tunnelHops.mimicPort }).from(tunnelHops).innerJoin(tunnels, eq(tunnelHops.tunnelId, tunnels.id)).where(and(eq(tunnelHops.hostId, hostId), en, tCond(tunnelHops.tunnelId), pCond(tunnelHops.listenPort, tunnelHops.mimicPort))),
    db.select({ id: tunnels.id, port: tunnels.reverseListenPort }).from(tunnels).where(and(eq(tunnels.entryHostId, hostId), eq(tunnels.connectionDirection, "reverse"), en, tCond(tunnels.id), extra.cp !== undefined ? eq(tunnels.reverseListenPort, extra.cp) : undefined)),
  ]);
};
async function collectSelfPorts(db: any, opts: HostPortExcl & { candidatePort?: number }) {
  const tcp = new Set<number>(), udp = new Set<number>(), both = (v: unknown) => { addPort(tcp, v); addPort(udp, v); };
  if (!hasExcl(opts)) return { tcp, udp };
  const { hostId, excludedRuleIds, excludedTunnelId, excludeRuleExitPorts, listenerExemptions: exs, candidatePort: cp } = opts;
  for (const chunk of inChunks(excludedRuleIds, 200)) {
    const rm = or(inArray(forwardRules.id, chunk), inArray(forwardRules.forwardGroupRuleId, chunk));
    for (const r of await db.select({ port: forwardRules.sourcePort, protocol: forwardRules.protocol }).from(forwardRules).where(and(ruleEntryHostCond(hostId), ...activeRuleConds(), rm, cp !== undefined ? eq(forwardRules.sourcePort, cp) : undefined)) as any[]) {
      if (isForwardRuleProtocolTcpEnabled(r.protocol, "both")) addPort(tcp, r.port);
      if (isForwardRuleProtocolUdpEnabled(r.protocol, "both")) addPort(udp, r.port);
    }
    if (excludeRuleExitPorts) {
      const [pEx, mEx] = await Promise.all([
        db.select({ port: forwardRules.tunnelExitPort }).from(forwardRules).innerJoin(tunnels, eq(forwardRules.tunnelId, tunnels.id)).where(and(eq(tunnels.exitHostId, hostId), eq(tunnels.isEnabled, true), ...activeExitConds(), rm, cp !== undefined ? eq(forwardRules.tunnelExitPort, cp) : undefined)),
        db.select({ port: forwardRuleTunnelExits.tunnelExitPort }).from(forwardRuleTunnelExits).innerJoin(forwardRules, eq(forwardRuleTunnelExits.ruleId, forwardRules.id)).innerJoin(tunnels, eq(forwardRules.tunnelId, tunnels.id)).where(and(eq(forwardRuleTunnelExits.exitHostId, hostId), eq(tunnels.isEnabled, true), ...activeExitConds(), rm, cp !== undefined ? eq(forwardRuleTunnelExits.tunnelExitPort, cp) : undefined)),
      ]);
      for (const r of [...pEx, ...mEx] as any[]) both(r.port);
    }
  }
  if (exs !== undefined) {
    for (const c of inChunks(uniquePositiveIds(exs.map((i) => i.tunnelId)), 400)) {
      const [ts, xs, hs] = await queryHostListeners(db, hostId, { enabledOnly: true, tunnelIds: c });
      for (const [rows, kind, k] of [[ts, "primary", "id"], [xs, "extra", "tunnelId"], [hs, "hop", "tunnelId"]] as const) for (const r of rows as any[]) if (matchExemption(exs, kind, r[k], r.id, r.listenPort)) both(r.listenPort);
    }
  } else if (excludedTunnelId > 0) {
    const [ts, xs, hs, rev] = await queryHostListeners(db, hostId, { enabledOnly: true, tunnelIds: [excludedTunnelId] });
    for (const r of [...ts, ...xs, ...hs] as any[]) { both(r.listenPort); both(r.mimicPort); }
    for (const r of rev as any[]) both(r.port);
  }
  return { tcp, udp };
}
async function queryUsedPorts(db: any, opts: { hostId: number; excludedRuleIds: number[]; dbExcludedTunnelId: number; externalExcludedTunnelId: number; excludeRuleExitPorts: boolean; listenerExemptions?: ListenerExemption[]; protocol?: unknown; reservedPorts?: number[]; candidatePort?: number }): Promise<Set<number>> {
  const { hostId, excludedRuleIds, dbExcludedTunnelId, excludeRuleExitPorts, listenerExemptions: exs, candidatePort: cp } = opts;
  const er = notInIds(forwardRules.id, excludedRuleIds), em = notInIds(forwardRuleTunnelExits.ruleId, excludedRuleIds);
  const [[uR, uPE, uME], [uT, uX, uH, uRev]] = await Promise.all([
    Promise.all([
      db.select({ port: forwardRules.sourcePort }).from(forwardRules).where(and(ruleEntryHostCond(hostId), ...activeRuleConds(), er, cp !== undefined ? eq(forwardRules.sourcePort, cp) : undefined)),
      db.select({ port: forwardRules.tunnelExitPort }).from(forwardRules).innerJoin(tunnels, eq(forwardRules.tunnelId, tunnels.id)).where(and(eq(tunnels.exitHostId, hostId), ...activeExitConds(), excludeRuleExitPorts ? er : undefined, cp !== undefined ? eq(forwardRules.tunnelExitPort, cp) : undefined)),
      db.select({ port: forwardRuleTunnelExits.tunnelExitPort }).from(forwardRuleTunnelExits).innerJoin(forwardRules, eq(forwardRuleTunnelExits.ruleId, forwardRules.id)).innerJoin(tunnels, eq(forwardRules.tunnelId, tunnels.id)).where(and(eq(forwardRuleTunnelExits.exitHostId, hostId), ...activeExitConds(), excludeRuleExitPorts ? em : undefined, cp !== undefined ? eq(forwardRuleTunnelExits.tunnelExitPort, cp) : undefined)),
    ]),
    queryHostListeners(db, hostId, { cp }),
  ]);
  const used = new Set<number>();
  for (const p of opts.reservedPorts || []) addPort(used, p);
  for (const r of [...uR, ...uPE, ...uME] as any[]) addPort(used, r.port);
  for (const r of uRev as any[]) if (dbExcludedTunnelId <= 0 || Number(r.id) !== dbExcludedTunnelId) addPort(used, r.port);
  for (const [rows, kind, k] of [[uT, "primary", "id"], [uX, "extra", "tunnelId"], [uH, "hop", "tunnelId"]] as const) {
    for (const r of rows as any[]) {
      if (exs !== undefined) { if (!matchExemption(exs, kind, r[k], r.id, r.listenPort, cp)) addPort(used, r.listenPort); addPort(used, r.mimicPort); }
      else if (!(dbExcludedTunnelId > 0 && Number(r[k]) === dbExcludedTunnelId)) { addPort(used, r.listenPort); addPort(used, r.mimicPort); }
    }
  }
  const proto = normalizeForwardRuleProtocol(opts.protocol, "both"), excl: HostPortExcl = { hostId, excludedRuleIds, excludedTunnelId: opts.externalExcludedTunnelId, excludeRuleExitPorts, listenerExemptions: exs, protocol: opts.protocol };
  if (cp !== undefined) {
    if (!used.has(cp) && isHostPortExternallyOccupied(hostId, cp, opts.protocol)) {
      if (!hasExcl(excl)) used.add(cp);
      else { const self = await collectSelfPorts(db, { ...excl, candidatePort: cp }); if ((proto !== "udp" && isHostPortExternallyOccupied(hostId, cp, "tcp") && !self.tcp.has(cp)) || (proto !== "tcp" && isHostPortExternallyOccupied(hostId, cp, "udp") && !self.udp.has(cp))) used.add(cp); }
    }
  } else {
    const extT = proto !== "udp" ? getHostExternallyOccupiedPorts(hostId, "tcp") : new Set<number>(), extU = proto !== "tcp" ? getHostExternallyOccupiedPorts(hostId, "udp") : new Set<number>();
    if (extT.size || extU.size) { const self = hasExcl(excl) ? await collectSelfPorts(db, excl) : null; for (const p of extT) if (!self?.tcp.has(p)) used.add(p); for (const p of extU) if (!self?.udp.has(p)) used.add(p); }
  }
  return used;
}
export async function getUsedPortsOnHost(hostId: number, excludeRuleId?: number | number[], protocol?: unknown, excludeTunnelId?: number, excludeRuleExitPorts = true): Promise<Set<number>> {
  const db = await getDb(), tid = posInt(excludeTunnelId);
  return db ? queryUsedPorts(db, { hostId, excludedRuleIds: normExclIds(excludeRuleId), dbExcludedTunnelId: tid, externalExcludedTunnelId: tid, excludeRuleExitPorts, protocol }) : new Set();
}
export async function isPortUsedOnHost(hostId: number, sourcePort: number, excludeRuleId?: number | number[], protocol?: unknown, excludeTunnelId?: number, excludeRuleExitPorts = true, allowTunnelListener?: ExemptionInput): Promise<boolean> {
  const db = await getDb(), tid = posInt(excludeTunnelId);
  return db ? (await queryUsedPorts(db, { hostId, excludedRuleIds: normExclIds(excludeRuleId), dbExcludedTunnelId: tid, externalExcludedTunnelId: tid, excludeRuleExitPorts, listenerExemptions: normExemptions(allowTunnelListener), protocol, candidatePort: sourcePort })).has(sourcePort) : false;
}
export async function findAvailablePort(hostId: number, rangeStart?: number | null, rangeEnd?: number | null, protocol?: unknown, reservedPorts: number[] = [], excludeRuleIds: number | number[] = [], allowedRanges: Array<{ start: number; end: number }> = [], options?: { sequential?: boolean; excludePorts?: Iterable<number> }): Promise<number | null> {
  const db = await getDb(); if (!db) return null;
  let policy = combineHostPortPolicyWithRange((await getHostById(hostId)) as any, rangeStart, rangeEnd);
  if (allowedRanges.length) policy = combinePortPolicies(policy, portPolicyFrom({ portRanges: allowedRanges }));
  const used = await getUsedPortsOnHost(hostId, excludeRuleIds, protocol, undefined, false), seq = options?.sequential ?? true, prefExcl = new Set<number>();
  for (const p of reservedPorts) addPort(used, p);
  for (const r of await db.select({ port: forwardRules.sourcePort }).from(forwardRules).where(and(ruleEntryHostCond(hostId), eq(forwardRules.isEnabled, false), eq(forwardRules.pendingDelete, false), notInIds(forwardRules.id, normExclIds(excludeRuleIds)))) as any[]) addPort(prefExcl, r.port);
  for (const p of options?.excludePorts || []) addPort(prefExcl, p);
  return (prefExcl.size ? pickAvailablePort(policy, new Set([...used, ...prefExcl]), { start: 10000, end: 65535 }, { sequential: seq }) : null) ?? pickAvailablePort(policy, used, { start: 10000, end: 65535 }, { sequential: seq });
}
export async function reserveTunnelExitPort(options: { hostId: number; preferredStart?: number | null; preferredEnd?: number | null; currentPort?: unknown; reservedPorts?: number[]; excludeRuleIds?: number | number[]; allowSameTunnelListener?: boolean; sameTunnelResource?: ExemptionInput; excludeTunnelId?: number; protocol?: unknown }): Promise<HostPortReservation | null> {
  const hostId = posInt(options.hostId), host = hostId ? await getHostById(hostId) as any : null; if (!host) return null;
  const { preferredStart: ps, preferredEnd: pe } = options, hasRange = Number.isInteger(Number(ps)) && Number.isInteger(Number(pe)) && Number(ps) >= 1 && Number(pe) <= 65535 && Number(ps) <= Number(pe);
  const policy = combineHostPortPolicyWithRange(host, ps, pe), protocol = options.protocol ?? "both", cp = posInt(options.currentPort), reserved = Array.isArray(options.reservedPorts) ? options.reservedPorts : [];
  const same = options.sameTunnelResource !== undefined ? normExemptions(options.sameTunnelResource) : (options.allowSameTunnelListener && posInt(options.excludeTunnelId) && cp ? [{ tunnelId: posInt(options.excludeTunnelId), port: cp, kind: "primary" as const }] : undefined);
  const explicit = new Set(reserved.map(Number).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)), isUsed = (port: number) => isPortUsedOnHost(hostId, port, options.excludeRuleIds, protocol, undefined, true, same);
  if (cp > 0 && !explicit.has(cp) && isPortAllowedByPolicy(cp, policy)) { const p = await reserveSpecificHostPort({ hostId, port: cp, protocol, isUsed }); if (p) return p; }
  return reserveAvailableHostPort({ hostId, protocol, isUsed, findPort: async (pr) => {
    const db = await getDb(); if (!db) return null; const pol = combineHostPortPolicyWithRange(host, hasRange ? Number(ps) : undefined, hasRange ? Number(pe) : undefined);
    const used = await queryUsedPorts(db, { hostId, excludedRuleIds: normExclIds(options.excludeRuleIds), dbExcludedTunnelId: 0, externalExcludedTunnelId: same !== undefined ? 0 : posInt(options.excludeTunnelId), excludeRuleExitPorts: true, listenerExemptions: same, protocol, reservedPorts: [...reserved, ...pr] });
    return pickAvailablePort(pol, used, { start: 20000, end: 65535 }, { sequential: true });
  } });
}
export async function ensureTunnelListenerPortPolicy(tunnelInput: any, options: { hostId?: number; currentPort?: unknown; excludeRuleIds?: number | number[]; protocol?: unknown; syncSharedPrimaryRule?: boolean } = {}): Promise<{ tunnel: any; port: number; changed: boolean; reservation: HostPortReservation } | null> {
  const tid = posInt(tunnelInput?.id); if (!tid) return null; const cur = await getTunnelById(tid) || tunnelInput, hostId = posInt(options.hostId || cur?.exitHostId); if (!hostId) return null;
  let excl = options.excludeRuleIds;
  if (excl == null) { const db = await getDb(); if (db) { const pid = posInt(filterGostRules(await db.select({ id: forwardRules.id, isEnabled: forwardRules.isEnabled, pendingDelete: forwardRules.pendingDelete, isForwardGroupTemplate: forwardRules.isForwardGroupTemplate, forwardType: forwardRules.forwardType }).from(forwardRules).where(eq(forwardRules.tunnelId, tid)) as any[])[0]?.id); excl = pid ? [pid] : []; } }
  const host = await getHostById(hostId) as any, cp = posInt(options.currentPort ?? cur?.listenPort);
  let same: ListenerExemption[] | undefined;
  if (cp > 0) {
    same = [{ tunnelId: tid, port: cp, kind: "primary", resourceId: tid }];
    const fh = (await getTunnelHops(tid)).filter((h: any) => posInt(h?.hostId) === hostId).sort((a: any, b: any) => Number(b?.seq || 0) - Number(a?.seq || 0))[0];
    if (fh && posInt(fh.listenPort) === cp && posInt(fh.id)) same.push({ tunnelId: tid, port: cp, kind: "hop", resourceId: posInt(fh.id) });
  }
  const res = await reserveTunnelExitPort({ hostId, preferredStart: host?.portRangeStart, preferredEnd: host?.portRangeEnd, currentPort: cp, excludeRuleIds: excl, allowSameTunnelListener: true, sameTunnelResource: same, excludeTunnelId: tid, protocol: options.protocol ?? "both" });
  if (!res) return null;
  const nextPort = Number(res.port), changed = nextPort !== cp || posInt(cur?.exitHostId) !== hostId;
  try {
    if (changed) {
      await updateTunnel(tid, { listenPort: nextPort, isRunning: false } as any);
      const db = await getDb();
      if (db) {
        const fh = (await db.select({ id: tunnelHops.id, hostId: tunnelHops.hostId }).from(tunnelHops).where(eq(tunnelHops.tunnelId, tid)).orderBy(desc(tunnelHops.seq)))[0];
        if (fh && posInt(fh.hostId) === hostId) { await db.update(tunnelHops).set({ listenPort: nextPort } as any).where(eq(tunnelHops.id, Number(fh.id))); touchTopology(); }
        if (options.syncSharedPrimaryRule ?? usesSharedTunnelPrimaryListener(cur)) {
          const rules = await db.select({ id: forwardRules.id, isEnabled: forwardRules.isEnabled, pendingDelete: forwardRules.pendingDelete, isForwardGroupTemplate: forwardRules.isForwardGroupTemplate, forwardType: forwardRules.forwardType }).from(forwardRules).where(eq(forwardRules.tunnelId, tid));
          const shared = usesSharedGostTunnelListener(await getTunnelById(tid)), elig = filterGostRules(rules as any[], shared);
          for (const r of shared ? elig : elig.slice(0, 1)) await db.update(forwardRules).set({ tunnelExitPort: nextPort, isRunning: false, updatedAt: nowDate() } as any).where(eq(forwardRules.id, Number(r.id)));
          if (elig.length) touchTopology();
        }
      }
    }
    tunnelInput.listenPort = nextPort; if (posInt(tunnelInput.exitHostId) === hostId) tunnelInput.exitHostId = hostId;
    return { tunnel: tunnelInput, port: nextPort, changed, reservation: res };
  } catch (e) { res.release(); throw e; }
}
export async function acquireRuleTunnelExitPort(tunnel: any, o: { ruleId: number; isEnabled: boolean; currentPort?: number; excludeRuleIds?: number[]; exitHost?: any; noListenerMsg?: string; noPortMsg?: string }): Promise<{ port: number; reservation: HostPortReservation }> {
  const exit = o.exitHost !== undefined ? o.exitHost : await getHostById(tunnel.exitHostId), sharedPrimary = usesSharedTunnelPrimaryListener(tunnel);
  const repair = sharedPrimary ? await ensureTunnelListenerPortPolicy(tunnel, { hostId: Number(tunnel.exitHostId), syncSharedPrimaryRule: true }) : null;
  if (sharedPrimary && !repair) throw new Error(o.noListenerMsg || "出口 Agent 已无可用隧道监听端口");
  let res: HostPortReservation | null = repair?.reservation ?? null;
  try {
    let sharedPort: number | null = null;
    const tid = posInt(tunnel?.id), lp = posInt(tunnel?.listenPort);
    if (sharedPrimary && tid && lp && (usesSharedGostTunnelListener(tunnel) || dbBool(o.isEnabled, true))) {
      if (usesSharedGostTunnelListener(tunnel)) sharedPort = lp;
      else {
        const activeIds = uniquePositiveIds(((await getForwardRulesByTunnel(tid)) as any[]).filter((c) => isActiveGost(c) && (!o.ruleId || posInt(c.id) !== o.ruleId)).map((c) => c.id));
        sharedPort = (o.ruleId > 0 ? Math.min(...activeIds, o.ruleId) === o.ruleId : !activeIds.length) ? lp : null;
      }
    }
    if (!(repair?.reservation && Number(sharedPort || 0) === repair.port)) { res?.release(); res = null; }
    res ??= await reserveTunnelExitPort({ hostId: Number(tunnel.exitHostId), preferredStart: (exit as any)?.portRangeStart, preferredEnd: (exit as any)?.portRangeEnd, currentPort: sharedPort ?? posInt(o.currentPort), excludeRuleIds: o.excludeRuleIds, allowSameTunnelListener: Number(sharedPort || 0) > 0, excludeTunnelId: tid, protocol: "both" });
    if (!res) throw new Error(o.noPortMsg || "出口 Agent 已无可用隧道端口");
    return { port: res.port, reservation: res };
  } catch (err) { res?.release(); throw err; }
}
export async function updateTunnelRunningStatus(id: number, isRunning: boolean) { const db = await getDb(); if (db) await db.update(tunnels).set({ isRunning, updatedAt: nowDate() }).where(eq(tunnels.id, id)); }
export async function updateTunnelTestResult(id: number, data: { status: string; latencyMs?: number | null; message?: string | null }) {
  const db = await getDb(); if (!db) return; const now = nowDate();
  await db.update(tunnels).set({ lastTestStatus: data.status, lastTestMessage: data.message ?? null, lastTestAt: now, updatedAt: now, ...(data.status !== "pending" && data.status !== "running" ? { lastLatencyMs: data.latencyMs ?? null } : {}) } as any).where(eq(tunnels.id, id));
}
const byIdAsc = async (tbl: any, fk: any, ord: any, id: number) => { const db = await getDb(); return db ? db.select().from(tbl).where(eq(fk, id)).orderBy(asc(ord)) : []; };
const byIdsAsc = async (tbl: any, fk: any, ord: any, ids: number[]) => { const u = uniquePositiveIds(ids).sort((a, b) => a - b), db = u.length ? await getDb() : null; return db ? chunkedQuery(u, (c) => db.select().from(tbl).where(inArray(fk, c)).orderBy(asc(fk), asc(ord)), 400) : []; };
const clearByEq = async (tbl: any, col: any, id: number) => { const db = await getDb(); if (db) { await db.delete(tbl).where(eq(col, id)); touchTopology(); } };
export const getTunnelHops = (tunnelId: number) => byIdAsc(tunnelHops, tunnelHops.tunnelId, tunnelHops.seq, tunnelId);
export const getTunnelHopsByTunnelIds = (tunnelIds: number[]) => byIdsAsc(tunnelHops, tunnelHops.tunnelId, tunnelHops.seq, tunnelIds);
export const getTunnelExitNodes = (tunnelId: number) => byIdAsc(tunnelExitNodes, tunnelExitNodes.tunnelId, tunnelExitNodes.seq, tunnelId);
export const getTunnelExitNodesByTunnelIds = (tunnelIds: number[]) => byIdsAsc(tunnelExitNodes, tunnelExitNodes.tunnelId, tunnelExitNodes.seq, tunnelIds);
export const getForwardRuleTunnelExits = (ruleId: number) => byIdAsc(forwardRuleTunnelExits, forwardRuleTunnelExits.ruleId, forwardRuleTunnelExits.exitSeq, ruleId);
export const getForwardRuleTunnelExitsByRuleIds = (ruleIds: number[]) => byIdsAsc(forwardRuleTunnelExits, forwardRuleTunnelExits.ruleId, forwardRuleTunnelExits.exitSeq, ruleIds);
export const clearTunnelExitNodes = (tunnelId: number) => clearByEq(tunnelExitNodes, tunnelExitNodes.tunnelId, tunnelId);
export const clearForwardRuleTunnelExits = (ruleId: number) => clearByEq(forwardRuleTunnelExits, forwardRuleTunnelExits.ruleId, ruleId);
export const clearForwardRuleTunnelExitsByTunnel = (tunnelId: number) => clearByEq(forwardRuleTunnelExits, forwardRuleTunnelExits.tunnelId, tunnelId);
export async function replaceTunnelExitNodes(tunnelId: number, nodes: Array<Omit<InsertTunnelExitNode, "id" | "tunnelId" | "createdAt" | "updatedAt">>) {
  return withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) return;
    await db.delete(tunnelExitNodes).where(eq(tunnelExitNodes.tunnelId, tunnelId));
    for (const n of nodes) await db.insert(tunnelExitNodes).values({ tunnelId, seq: Number(n.seq), hostId: Number(n.hostId), listenPort: Number(n.listenPort), mimicPort: Number((n as any).mimicPort || 0), connectHost: n.connectHost ?? null, isEnabled: dbBool(n.isEnabled, true) } as any);
    touchHostsTopology(nodes.map((n) => Number(n.hostId)));
  });
}
export async function createTunnelHops(tunnelId: number, hops: { hostId: number; listenPort: number; mimicPort?: number; connectHost?: string | null }[]) {
  return withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db || !hops.length) return;
    await db.delete(tunnelHops).where(eq(tunnelHops.tunnelId, tunnelId));
    for (const [seq, h] of hops.entries()) await db.insert(tunnelHops).values({ tunnelId, seq, hostId: h.hostId, listenPort: h.listenPort, mimicPort: Number(h.mimicPort || 0), connectHost: h.connectHost ?? null });
    touchHostsTopology(hops.map((h) => Number(h.hostId)));
  });
}
async function getTunnelExitEndpoints(tunnel: any) {
  const extras = await getTunnelExitNodes(posInt(tunnel?.id));
  return [
    { seq: 0, exitNodeId: 0, hostId: posInt(tunnel?.exitHostId), listenPort: posInt(tunnel?.listenPort), mimicPort: posInt(tunnel?.mimicPort), connectHost: String(tunnel?.connectHost || "").trim() || null, primary: true, isEnabled: true },
    ...extras.map((n: any) => ({ seq: Number(n.seq), exitNodeId: Number(n.id), hostId: Number(n.hostId), listenPort: Number(n.listenPort), mimicPort: posInt(n.mimicPort), connectHost: String(n.connectHost || "").trim() || null, primary: false, isEnabled: dbBool(n.isEnabled, true) })),
  ].filter((e) => e.hostId > 0 && e.listenPort > 0 && e.isEnabled);
}
async function replaceForwardRuleTunnelExits(ruleId: number, rows: Array<Omit<InsertForwardRuleTunnelExit, "id" | "ruleId" | "createdAt" | "updatedAt">>) {
  await withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) return;
    await db.delete(forwardRuleTunnelExits).where(eq(forwardRuleTunnelExits.ruleId, ruleId));
    const now = nowSec(), cols = ["ruleId", "tunnelId", "exitNodeId", "exitSeq", "exitHostId", "tunnelExitPort", "createdAt", "updatedAt"], upd = ["tunnelId", "exitSeq", "exitHostId", "tunnelExitPort", "updatedAt"];
    const suffix = getDatabaseKind() === "mysql" ? `ON DUPLICATE KEY UPDATE ${upd.map((c) => `${q(c)} = VALUES(${q(c)})`).join(", ")}` : `ON CONFLICT (${q("ruleId")}, ${q("exitNodeId")}) DO UPDATE SET ${upd.map((c) => `${q(c)} = excluded.${q(c)}`).join(", ")}`;
    const stmt = `INSERT INTO ${q("forward_rule_tunnel_exits")} (${cols.map(q).join(", ")}) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ${suffix}`;
    for (const r of rows) await executeRaw(stmt, [ruleId, Number(r.tunnelId), Number(r.exitNodeId), Number(r.exitSeq), Number(r.exitHostId), Number(r.tunnelExitPort), now, now]);
    touchTopology();
  });
}
async function setRuleExitPort(rule: any, ruleId: number, tunnelExitPort: number | null) {
  const db = await getDb(); if (db) { await db.update(forwardRules).set({ tunnelExitPort, isRunning: false, updatedAt: nowDate() } as any).where(eq(forwardRules.id, ruleId)); touchTopology(); }
  rule.tunnelExitPort = tunnelExitPort; rule.isRunning = false;
}
type ReconcilePreload = { endpoints?: Awaited<ReturnType<typeof getTunnelExitEndpoints>>; tunnelRules?: any[]; existingByRuleId?: Map<number, any[]>; hostsById?: Map<number, any> };
export async function reconcileForwardRuleTunnelExits(rule: any, tunnel: any, preferredPorts: ReadonlyMap<number, number> = new Map(), preload?: ReconcilePreload) {
  const ruleId = posInt(rule?.id), tunnelId = posInt(tunnel?.id || rule?.tunnelId); if (!ruleId || !tunnelId) return [];
  return withKeyedTaskLock(`rule-tunnel-exits:${ruleId}`, async () => {
    const loadEndpoints = () => preload?.endpoints ? Promise.resolve(preload.endpoints) : getTunnelExitEndpoints(tunnel);
    const loadExisting = () => preload?.existingByRuleId ? Promise.resolve(preload.existingByRuleId.get(ruleId) || []) : getForwardRuleTunnelExits(ruleId);
    if (usesSharedGostTunnelListener(tunnel)) {
      const lp = posInt(tunnel.listenPort); if (!lp) throw new Error("隧道缺少有效的出口中继端口");
      if (posInt(rule.tunnelExitPort) !== lp) await setRuleExitPort(rule, ruleId, lp);
      const next = (dbBool(tunnel.loadBalanceEnabled) ? (await loadEndpoints()).filter((e) => !e.primary) : []).map((e) => ({ tunnelId, exitNodeId: Number(e.exitNodeId), exitSeq: Number(e.seq), exitHostId: Number(e.hostId), tunnelExitPort: Number(e.listenPort) }));
      const sig = (rs: any[]) => JSON.stringify(rs.map((r) => [Number(r.exitNodeId), Number(r.exitSeq), Number(r.exitHostId), Number(r.tunnelExitPort)]).sort((a, b) => a[0] - b[0]));
      if (sig(await loadExisting()) !== sig(next)) await replaceForwardRuleTunnelExits(ruleId, next);
      return next;
    }
    if (usesSharedTunnelPrimaryListener(tunnel)) {
      const cands = ((preload?.tunnelRules ?? await getForwardRulesByTunnel(tunnelId)) as any[]).filter((c) => isActiveGost(c));
      if (!cands.some((c) => Number(c.id) === ruleId) && isActiveGost({ ...rule, forwardType: rule?.forwardType || "gost" }, true)) cands.push(rule);
      const prim = cands.filter((c) => posInt(c?.id)).sort((a, b) => Number(a.id) - Number(b.id))[0], lp = posInt(tunnel?.listenPort);
      if (prim && Number(prim.id) === ruleId && lp && posInt(rule?.tunnelExitPort) !== lp) await setRuleExitPort(rule, ruleId, lp);
    }
    if (!tunnelRuleNeedsExitPort(tunnel)) { if (posInt(rule?.tunnelExitPort)) await setRuleExitPort(rule, ruleId, null); await clearForwardRuleTunnelExits(ruleId); return []; }
    const eps = (await loadEndpoints()).filter((e) => !e.primary);
    if (!dbBool(tunnel.loadBalanceEnabled) || !eps.length) { await clearForwardRuleTunnelExits(ruleId); return []; }
    const existing = await loadExisting() as any[], byNode = new Map(existing.map((r) => [Number(r.exitNodeId), r])), byHost = new Map(existing.map((r) => [Number(r.exitHostId), r])), bySeq = new Map(existing.map((r) => [Number(r.exitSeq), r]));
    const reservedByHost = new Map<number, number[]>(), held: HostPortReservation[] = [], next: Array<Omit<InsertForwardRuleTunnelExit, "id" | "ruleId" | "createdAt" | "updatedAt">> = [];
    try {
      for (const ep of eps) {
        const hid = Number(ep.hostId), seqM = bySeq.get(Number(ep.seq)), ex = byNode.get(Number(ep.exitNodeId)) || byHost.get(hid) || (Number(seqM?.exitHostId) === hid ? seqM : undefined);
        const host = preload?.hostsById?.get(hid) ?? await getHostById(hid) as any, hp = reservedByHost.get(hid) || []; reservedByHost.set(hid, hp);
        const res = await reserveTunnelExitPort({ hostId: hid, preferredStart: host?.portRangeStart, preferredEnd: host?.portRangeEnd, currentPort: Number(ex?.tunnelExitPort || preferredPorts.get(hid) || 0), reservedPorts: hp, excludeRuleIds: [ruleId], excludeTunnelId: tunnelId });
        if (!res) throw new Error("出口 Agent 已无可用隧道端口");
        held.push(res); if (!hp.includes(res.port)) hp.push(res.port);
        next.push({ tunnelId, exitNodeId: Number(ep.exitNodeId), exitSeq: Number(ep.seq), exitHostId: hid, tunnelExitPort: res.port } as any);
      }
      await replaceForwardRuleTunnelExits(ruleId, next); return next;
    } finally { releaseHostPortReservations(held); }
  });
}
export async function reconcileTunnelRuleExitMappings(tunnelId: number) {
  const db = await getDb(), tunnel = db ? await getTunnelById(tunnelId) : null; if (!db || !tunnel) return;
  const rules = await db.select().from(forwardRules).where(and(eq(forwardRules.tunnelId, tunnelId), eq(forwardRules.pendingDelete, false))) as any[];
  if (!rules.length) return;
  const ruleIds = uniquePositiveIds(rules.map((r) => r.id)), [endpoints, existingRows] = await Promise.all([getTunnelExitEndpoints(tunnel), getForwardRuleTunnelExitsByRuleIds(ruleIds) as Promise<any[]>]);
  const hostsById = new Map<number, any>(); for (const hid of uniquePositiveIds(endpoints.map((e) => e.hostId))) { const h = await getHostById(hid); if (h) hostsById.set(hid, h); }
  const existingByRuleId = groupByNum(existingRows, (row) => posInt(row?.ruleId));
  await mapWithConcurrency(rules, 12, (rule) => reconcileForwardRuleTunnelExits(rule, tunnel, undefined, { endpoints, tunnelRules: rules, existingByRuleId, hostsById }));
}
export async function syncTunnelExitGroupEndpoints(tunnelInput: any, members: ExitGroupTunnelMember[], strategyInput: unknown) {
  const tunnelId = posInt(tunnelInput?.id); if (!tunnelId) return { tunnel: tunnelInput, changed: false, previousHostIds: [], nextHostIds: [] };
  return withKeyedTaskLock(`tunnel:${tunnelId}`, async () => {
    const cur = await getTunnelById(tunnelId) as any, db = cur ? await getDb() : null;
    if (!cur || !db) return { tunnel: cur || tunnelInput, changed: false, previousHostIds: [], nextHostIds: [] };
    const [existingNodes, existingHops] = await Promise.all([getTunnelExitNodes(tunnelId), getTunnelHops(tunnelId)]);
    const mappedRules = String(cur.mode || "").toLowerCase() === "justforward" ? [] : await db.select().from(forwardRules).where(and(eq(forwardRules.tunnelId, tunnelId), eq(forwardRules.pendingDelete, false)));
    const existingMaps = await getForwardRuleTunnelExitsByRuleIds((mappedRules as any[]).map((r) => posInt(r.id))), rulePortsByHost = new Map<number, Map<number, number>>();
    for (const r of mappedRules as any[]) { const m = new Map<number, number>(); if (posInt(cur.exitHostId) && posInt(r.tunnelExitPort)) m.set(posInt(cur.exitHostId), posInt(r.tunnelExitPort)); rulePortsByHost.set(Number(r.id), m); }
    for (const m of existingMaps as any[]) { const rid = posInt(m.ruleId), hid = posInt(m.exitHostId), p = posInt(m.tunnelExitPort); if (rid && hid && p) { const mp = rulePortsByHost.get(rid) ?? (rulePortsByHost.set(rid, new Map()), rulePortsByHost.get(rid)!); if (!mp.has(hid)) mp.set(hid, p); } }
    const existingEps = [{ hostId: posInt(cur.exitHostId), listenPort: posInt(cur.listenPort), mimicPort: posInt(cur.mimicPort), connectHost: String(cur.connectHost || "").trim() || null }, ...(existingNodes as any[])];
    const planned = planExitGroupTunnelEndpoints(members, existingEps);
    if (!planned.length) throw new Error("Enabled exit group must contain at least one enabled host");
    const held: HostPortReservation[] = [], primaryRuleId = usesSharedTunnelPrimaryListener(cur) ? ((mappedRules as any[]).filter((r) => isActiveGost(r)).map((r) => posInt(r.id)).filter(Boolean).sort((a, b) => a - b)[0] || 0) : 0;
    const shareRuleIds = primaryRuleId ? [primaryRuleId] : [], curPrimaryHost = posInt(cur.exitHostId);
    try {
      for (const [idx, ep] of planned.entries()) {
        const host = await getHostById(ep.hostId) as any; if (!host) throw new Error(`Exit Agent ${ep.hostId} does not exist`);
        const ex = (existingNodes as any[]).find((n) => posInt(n?.hostId) === Number(ep.hostId)), port = posInt(ep.listenPort);
        const pRef = port ? { tunnelId, port, kind: "primary" as const, resourceId: tunnelId } : undefined, eRef = ex && posInt(ex.id) && port ? { tunnelId, port, kind: "extra" as const, resourceId: posInt(ex.id) } : undefined;
        const res = await reserveTunnelExitPort({ hostId: ep.hostId, preferredStart: host.portRangeStart, preferredEnd: host.portRangeEnd, currentPort: ep.listenPort, excludeRuleIds: shareRuleIds, allowSameTunnelListener: idx === 0, sameTunnelResource: idx === 0 ? (eRef ?? pRef) : (ep.hostId === curPrimaryHost ? pRef : eRef), excludeTunnelId: tunnelId, protocol: "both" });
        if (!res) throw new Error(`Exit Agent ${host.name || ep.hostId} has no available tunnel port`);
        held.push(res); ep.listenPort = res.port;
      }
      const primary = planned[0], nextNodes = planned.slice(1).map((e, i) => ({ seq: i + 1, hostId: e.hostId, listenPort: e.listenPort, mimicPort: e.mimicPort, connectHost: e.connectHost, isEnabled: true }));
      const strategy = normalizeExitGroupStrategy(strategyInput), primaryHost = await getHostById(primary.hostId) as any, priv = String(primaryHost?.tunnelEntryIp || "").trim();
      const prevHosts = existingEps.map((e) => posInt(e.hostId)).filter(Boolean), nextHosts = planned.map((e) => e.hostId);
      const epsChanged = JSON.stringify(existingEps.map((e) => ({ hostId: posInt(e.hostId), listenPort: posInt(e.listenPort), mimicPort: posInt(e.mimicPort), connectHost: String(e.connectHost || "").trim() || null }))) !== JSON.stringify(planned);
      const lbChanged = dbBool(cur.loadBalanceEnabled) !== (nextNodes.length > 0), changed = epsChanged || String(cur.loadBalanceStrategy || "") !== strategy || lbChanged;
      const patch = { exitHostId: primary.hostId, listenPort: primary.listenPort, mimicPort: primary.mimicPort, connectHost: primary.connectHost, networkType: primary.connectHost && priv && primary.connectHost === priv ? "private" : "public", loadBalanceEnabled: nextNodes.length > 0, loadBalanceStrategy: strategy, ...(changed ? { isRunning: false } : {}) };
      await updateTunnel(tunnelId, patch as any);
      if (epsChanged && (existingHops as any[]).length >= 2) {
        const nextHops = (existingHops as any[]).map((h) => ({ hostId: Number(h.hostId), listenPort: Number(h.listenPort), mimicPort: posInt(h.mimicPort), connectHost: String(h.connectHost || "").trim() || null }));
        nextHops[nextHops.length - 1] = { hostId: primary.hostId, listenPort: primary.listenPort, mimicPort: primary.mimicPort, connectHost: primary.connectHost };
        await createTunnelHops(tunnelId, nextHops);
      }
      if (epsChanged) await replaceTunnelExitNodes(tunnelId, nextNodes);
      const refreshed = { ...cur, ...patch };
      if (epsChanged && mappedRules.length) {
        releaseHostPortReservations(held); held.length = 0;
        await mapWithConcurrency(mappedRules as any[], 8, async (rule) => {
          const rid = posInt(rule.id);
          if (usesSharedGostTunnelListener(refreshed)) { await reconcileForwardRuleTunnelExits(rule, refreshed); return; }
          const pref = rulePortsByHost.get(rid) || new Map<number, number>(), sharedP = primaryRuleId === rid ? posInt(primary.listenPort) : 0;
          let pRes: HostPortReservation | null = null;
          try {
            pRes = await reserveTunnelExitPort({ hostId: primary.hostId, preferredStart: primaryHost?.portRangeStart, preferredEnd: primaryHost?.portRangeEnd, currentPort: sharedP || Number(pref.get(primary.hostId) || 0), excludeRuleIds: [rid], allowSameTunnelListener: primaryRuleId === rid, excludeTunnelId: tunnelId });
            if (!pRes) throw new Error(`Exit Agent ${primaryHost?.name || primary.hostId} has no available rule port`);
            pref.set(primary.hostId, pRes.port);
            await db.update(forwardRules).set({ tunnelExitPort: pRes.port, isRunning: false, updatedAt: nowDate() } as any).where(eq(forwardRules.id, rid));
            touchHostsTopology([posInt(cur.entryHostId), primary.hostId, ...prevHosts, ...nextHosts]);
            await reconcileForwardRuleTunnelExits({ ...rule, tunnelExitPort: pRes.port, isRunning: false }, refreshed, pref);
          } finally { pRes?.release(); }
        });
      } else if (epsChanged || lbChanged) await reconcileTunnelRuleExitMappings(tunnelId);
      return { tunnel: refreshed, changed, previousHostIds: prevHosts, nextHostIds: nextHosts };
    } finally { releaseHostPortReservations(held); }
  });
}
