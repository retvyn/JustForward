import { and, asc, desc, eq, inArray, isNull, ne, notInArray, or, sql } from "drizzle-orm";
import { forwardGroupMembers, forwardGroups, forwardRules, forwardRuleTunnelExits, hosts, type InsertTunnel, tunnelExitNodes, tunnelHops, tunnelLatencyStats, tunnels, userTunnelPermissions, type ForwardRule } from "../../drizzle/schema";
import { afterDatabaseCommit, afterDatabaseTransactionSettled, executeRaw, getDb, insertAndGetId, nowDate, queryRaw, withDatabaseTransaction } from "../dbRuntime";
import { dashboardSummaries } from "../backgroundSummaryCache";
import { displayQueries } from "../displayQueryCache";
import { boolValue, quoteIdentifier as q, sqlCountAll } from "../dbCompat";
import { combineHostPortPolicyWithRange, combinePortPolicies, isPortAllowedByPolicy, pickAvailablePort, portPolicyFrom } from "../portPolicy";
import { releaseHostPortReservations, reserveAvailableHostPort, reserveSpecificHostPort, type HostPortReservation } from "../portReservations";
import { isReverseTunnel } from "../../shared/tunnelDirection";
import { isForwardRuleProtocolTcpEnabled, isForwardRuleProtocolUdpEnabled, normalizeForwardRuleProtocol } from "../../shared/forwardTypes";
import { getHostExternallyOccupiedPorts, isHostPortExternallyOccupied } from "../hostOccupiedPorts";
import { getHostById } from "./hostRepository";
import { deleteForwardRulesCascade, getForwardRulesByTunnel, getForwardRulesForAgent, updateForwardRule } from "./forwardRuleRepository";
import { chunkedQuery, inChunks, likeExpr, likePattern, nowSec, rowBool as dbBool, rowDate, searchTokens, sqlBool, touchTopology, uniquePositiveIds, validInt32Token } from "./repositoryUtils";
import { withKeyedTaskLock } from "../keyedTaskLock";
import { pageResult, pageWindowForTotal, type PageRequest } from "../../shared/pagination";
import { recordConfigAuditEvent, shouldAuditConfigPatch } from "../configAudit";
import { HOST_ONLINE_TTL_MS } from "../hostHeartbeatPolicy";
import { LINK_PROBE_FRESH_MS, LINK_PROBE_MAX_FUTURE_SKEW_MS } from "../../shared/linkProbePolicy";
import { pushAgentRefresh } from "../agentEvents";
import { clearLinkAccessScopeCache } from "../linkAccessView";
import { getTunnelExitNodes, getTunnelHops } from "./tunnelTopologyRepository";

export type TunnelListenerResourceKind = "primary" | "extra" | "hop";
export type TunnelListenerExemption = { tunnelId: number; port: number; kind?: TunnelListenerResourceKind; resourceId?: number };
type ExemptionInput = TunnelListenerExemption | TunnelListenerExemption[];
export type TunnelListQuery = PageRequest & { ownerUserId?: number; allowedTunnelIds?: number[]; search?: string };
type HostPortExcl = { hostId: number; excludedRuleIds: number[]; excludedTunnelId: number; excludeRuleExitPorts: boolean; listenerExemptions?: TunnelListenerExemption[]; protocol?: unknown };

const TUNNEL_ORDER = [asc(tunnels.sortOrder), desc(tunnels.createdAt), desc(tunnels.id)] as const;
const SHARED_GOST_MODES = ["tls", "wss", "tcp", "mtls", "mwss", "mtcp"];
const addPort = (s: Set<number>, v: unknown) => { const p = Number(v); if (Number.isInteger(p) && p >= 1 && p <= 65535) s.add(p); };
const normExclIds = (v?: number | number[]) => uniquePositiveIds(Array.isArray(v) ? v : [v]);
const notInIds = (col: any, ids: number[]) => (ids.length ? notInArray(col, ids) : undefined);
const activeRuleConds = () => [eq(forwardRules.isForwardGroupTemplate, false), eq(forwardRules.isEnabled, true), eq(forwardRules.pendingDelete, false)];
const activeExitConds = () => [notInArray(tunnels.mode, ["justforward", ...SHARED_GOST_MODES]), ...activeRuleConds()];
const filterGostRules = (rows: any[], incDisabled = false) => rows.filter((r) => r && !dbBool(r.pendingDelete) && !dbBool(r.isForwardGroupTemplate) && (incDisabled || dbBool(r.isEnabled)) && String(r.forwardType || "").trim().toLowerCase() === "gost").sort((a, b) => Number(a.id || 0) - Number(b.id || 0));

export const usesSharedGostTunnelListener = (t: any) => !isReverseTunnel(t) && SHARED_GOST_MODES.includes(String(t?.mode || "").trim().toLowerCase());
export const tunnelRuleNeedsExitPort = (t: any) => !isReverseTunnel(t) && String(t?.mode || "").trim().toLowerCase() !== "justforward";
export const usesSharedTunnelPrimaryListener = (t: any) => usesSharedGostTunnelListener(t) || String(t?.mode || "").trim().toLowerCase() === "nginx_stream";

function normExemption(v: unknown): TunnelListenerExemption | undefined {
  if (!v || typeof v !== "object") return undefined;
  const c = v as any, tid = Number(c.tunnelId || 0), port = Number(c.port || 0), rid = Number(c.resourceId || 0);
  if (!Number.isInteger(tid) || tid <= 0 || !Number.isInteger(port) || port <= 0 || port > 65535) return undefined;
  const rk = String(c.kind || "primary").trim().toLowerCase(), kind: TunnelListenerResourceKind = rk === "extra" || rk === "hop" ? rk : "primary";
  if ((kind === "extra" || kind === "hop") && (!Number.isInteger(rid) || rid <= 0)) return undefined;
  return { tunnelId: tid, port, kind, ...(Number.isInteger(rid) && rid > 0 ? { resourceId: rid } : {}) };
}
const normExemptions = (v: unknown): TunnelListenerExemption[] | undefined => Array.isArray(v) ? v.map(normExemption).filter((x): x is TunnelListenerExemption => !!x) : (normExemption(v) ? [normExemption(v)!] : undefined);
const matchExemption = (exs: TunnelListenerExemption[] | undefined, kind: TunnelListenerResourceKind, tid: unknown, rid: unknown, lp: unknown, cand?: number) =>
  !!exs?.some((e) => e.kind === kind && Number(tid) === Number(e.tunnelId) && (!e.resourceId || Number(rid) === Number(e.resourceId)) && Number(lp) === Number(e.port) && (cand === undefined || Number(lp) === Number(cand)));

export async function resolveTunnelEntryHostIds(tunnel: any, fallbackHostId = 0): Promise<number[]> {
  const p = Math.floor(Number(tunnel?.entryHostId || fallbackHostId || 0)), pid = Number.isInteger(p) && p > 0 ? p : 0, egid = Math.floor(Number(tunnel?.entryGroupId || 0));
  if (Number.isInteger(egid) && egid > 0) {
    const db = await getDb();
    if (db) {
      const [g] = await db.select({ id: forwardGroups.id, isEnabled: forwardGroups.isEnabled }).from(forwardGroups).where(eq(forwardGroups.id, egid)).limit(1);
      if (g && dbBool(g.isEnabled, true)) {
        const ms = await db.select({ memberType: forwardGroupMembers.memberType, hostId: forwardGroupMembers.hostId, isEnabled: forwardGroupMembers.isEnabled }).from(forwardGroupMembers).where(eq(forwardGroupMembers.groupId, egid)).orderBy(asc(forwardGroupMembers.priority), asc(forwardGroupMembers.id));
        const ids = uniquePositiveIds([...(ms as any[]).filter((m) => m.memberType === "host" && dbBool(m.isEnabled, true)).map((m) => Math.floor(Number(m.hostId || 0))), ...(pid > 0 ? [pid] : [])]);
        if (ids.length) return ids;
      }
    }
  }
  return pid > 0 ? [pid] : [];
}

export async function getTunnels(userId?: number) { const db = await getDb(); if (!db) return []; const qry = db.select().from(tunnels); return (userId ? qry.where(eq(tunnels.userId, userId)) : qry).orderBy(...TUNNEL_ORDER); }
function tunnelCond(input: Omit<TunnelListQuery, keyof PageRequest>) {
  const conds: any[] = [];
  if (Number(input.ownerUserId || 0) > 0) {
    conds.push(eq(tunnels.connectionDirection, "forward"));
    const ids = uniquePositiveIds(input.allowedTunnelIds);
    conds.push(ids.length ? or(eq(tunnels.userId, Number(input.ownerUserId)), inArray(tunnels.id, ids)) : eq(tunnels.userId, Number(input.ownerUserId)));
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
  const window = pageWindowForTotal(input, totalItems), list = db.select().from(tunnels);
  return { ...pageResult(await (cond ? list.where(cond) : list).orderBy(...TUNNEL_ORDER).limit(window.pageSize).offset(window.offset), totalItems, window), scopeTotalItems, enabledItems: Number(totals?.enabledItems || 0), availableItems: Number(totals?.availableItems || 0) };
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
  if (ids.length <= 400) return db.select().from(tunnels).where(inArray(tunnels.id, ids)).orderBy(...TUNNEL_ORDER);
  const rows = await chunkedQuery(ids, (c) => db.select().from(tunnels).where(inArray(tunnels.id, c)), 400);
  return rows.sort((a: any, b: any) => Number(a.sortOrder || 0) - Number(b.sortOrder || 0) || (rowDate(b.createdAt).getTime() - rowDate(a.createdAt).getTime()) || Number(b.id || 0) - Number(a.id || 0));
}
export const getTunnelById = async (id: number) => { const db = await getDb(); return db ? (await db.select().from(tunnels).where(eq(tunnels.id, id)).limit(1))[0] : undefined; };
export const getTunnelsByIds = async (tunnelIds: number[]): Promise<Array<typeof tunnels.$inferSelect>> => { const db = await getDb(); return db ? chunkedQuery(uniquePositiveIds(tunnelIds), (c) => db.select().from(tunnels).where(inArray(tunnels.id, c))) : []; };

export async function backfillTunnelExitGroupReferences() {
  const db = await getDb(); if (!db) return 0;
  const gids = uniquePositiveIds((await db.select({ id: forwardGroups.id }).from(forwardGroups).where(eq(forwardGroups.groupMode, "exit")) as any[]).map((g) => g.id));
  if (!gids.length) return 0;
  const members = await chunkedQuery(gids, (c) => db.select({ groupId: forwardGroupMembers.groupId, hostId: forwardGroupMembers.hostId, priority: forwardGroupMembers.priority, isEnabled: forwardGroupMembers.isEnabled }).from(forwardGroupMembers).where(inArray(forwardGroupMembers.groupId, c)), 400);
  const bySig = new Map<string, number[]>();
  for (const gid of gids) {
    const sig = (members as any[]).filter((m) => Number(m.groupId) === gid && dbBool(m.isEnabled, true) && Number(m.hostId || 0) > 0).sort((a, b) => Number(a.priority || 0) - Number(b.priority || 0)).map((m) => Number(m.hostId)).join(",");
    if (sig) { const l = bySig.get(sig); if (l) l.push(gid); else bySig.set(sig, [gid]); }
  }
  let updated = 0;
  for (const t of await db.select({ id: tunnels.id, exitHostId: tunnels.exitHostId }).from(tunnels).where(and(isNull(tunnels.exitGroupId), eq(tunnels.connectionDirection, "forward"))) as any[]) {
    const sig = [Number(t.exitHostId || 0), ...(await getTunnelExitNodes(Number(t.id)) as any[]).filter((n) => dbBool(n.isEnabled, true) && Number(n.hostId || 0) > 0).sort((a, b) => Number(a.seq || 0) - Number(b.seq || 0)).map((n) => Number(n.hostId))].filter((id) => id > 0).join(",");
    const matches = bySig.get(sig) || [];
    if (matches.length === 1) { await db.update(tunnels).set({ exitGroupId: matches[0], updatedAt: nowDate() } as any).where(eq(tunnels.id, Number(t.id))); updated++; }
  }
  if (updated) touchTopology();
  return updated;
}

export async function createTunnel(data: InsertTunnel) {
  if (!await getDb()) throw new Error("Database not available");
  const payload = { ...data } as any;
  if (payload.sortOrder === undefined) {
    const uid = Number(payload.userId || 0), rows = await queryRaw<{ n: number }>(`SELECT COALESCE(MAX(${q("sortOrder")}), -1) + 1 AS ${q("n")} FROM ${q("tunnels")}${uid > 0 ? ` WHERE ${q("userId")} = ?` : ""}`, uid > 0 ? [uid] : []).catch(() => []);
    payload.sortOrder = Math.max(0, Math.floor(Number(rows[0]?.n || 0) || 0));
  }
  const id = await insertAndGetId("tunnels", payload); touchTopology();
  const created = await getTunnelById(id).catch(() => undefined);
  await recordConfigAuditEvent({ resourceType: "tunnel", resourceId: id, hostId: Number((created as any)?.entryHostId || 0), action: "create", after: created });
  return id;
}
export async function updateTunnel(id: number, data: Partial<InsertTunnel>) {
  const db = await getDb(); if (!db) return;
  const audit = shouldAuditConfigPatch(data as any), before = audit ? await getTunnelById(id).catch(() => undefined) : undefined;
  await db.update(tunnels).set({ ...data, updatedAt: nowDate() }).where(eq(tunnels.id, id)); touchTopology();
  if (audit && before) { const after = await getTunnelById(id).catch(() => undefined); await recordConfigAuditEvent({ resourceType: "tunnel", resourceId: id, hostId: Number((after as any)?.entryHostId || (before as any).entryHostId || 0), action: "update", before, after }); }
}
export async function reorderTunnels(ids: number[], startIndex = 0) {
  const db = await getDb(); if (!db) throw new Error("Database not available");
  const ordered = ids.map((id) => Math.floor(Number(id))).filter((id) => Number.isInteger(id) && id > 0);
  if (!ordered.length || new Set(ordered).size !== ordered.length) throw new Error("排序数据无效");
  if ((await chunkedQuery(ordered, (c) => db.select({ id: tunnels.id }).from(tunnels).where(inArray(tunnels.id, c)), 400)).length !== ordered.length) throw new Error("排序中包含不存在的隧道");
  const base = Math.max(0, Math.floor(Number(startIndex) || 0));
  await withDatabaseTransaction(async () => { for (const [i, id] of ordered.entries()) await executeRaw(`UPDATE ${q("tunnels")} SET ${q("sortOrder")} = ? WHERE ${q("id")} = ?`, [base + i, id]); });
}
const nextConnectHost = (stored: unknown, cur: any, prev?: any) => {
  const v = String(stored || "").trim(), pPriv = String(prev?.tunnelEntryIp || "").trim(), pV6 = String(prev?.ipv6 || "").trim(), pPub = String(prev?.entryIp || prev?.ipv4 || prev?.ipv6 || prev?.ip || "").trim();
  return pPriv && v === pPriv ? (String(cur?.tunnelEntryIp || "").trim() || null) : pV6 && v === pV6 ? (String(cur?.ipv6 || "").trim() || null) : pPub && v === pPub ? null : undefined;
};
export async function syncTunnelsForHostAddress(hostId: number, previousHost?: any) {
  const db = await getDb(), id = Number(hostId), cur = db && Number.isFinite(id) && id > 0 ? await getHostById(id) : null;
  if (!db || !cur) return;
  const now = nowDate(), priv = String(cur?.tunnelEntryIp || "").trim(); let changed = false;
  for (const t of await getTunnelsByHost(id) as any[]) {
    if (Number(t.exitHostId || 0) !== id) continue;
    const stored = String(t.connectHost || "").trim(), mig = nextConnectHost(stored, cur, previousHost);
    const next = mig !== undefined ? mig : (String(t.networkType || "public") === "private" && !stored ? (priv || null) : undefined);
    if (next !== undefined && (stored || null) !== next) { await db.update(tunnels).set({ connectHost: next, networkType: next && priv && next === priv ? "private" : "public", isRunning: false, updatedAt: now } as any).where(eq(tunnels.id, Number(t.id))); changed = true; }
  }
  for (const [tbl, hCol, idCol, withUpd] of [[tunnelHops, tunnelHops.hostId, tunnelHops.id, false], [tunnelExitNodes, tunnelExitNodes.hostId, tunnelExitNodes.id, true]] as const) {
    for (const r of await db.select().from(tbl).where(eq(hCol, id)) as any[]) {
      const stored = String(r.connectHost || "").trim(), next = nextConnectHost(stored, cur, previousHost);
      if (next !== undefined && (stored || null) !== next) { await db.update(tbl).set(withUpd ? { connectHost: next, updatedAt: now } : { connectHost: next }).where(eq(idCol, Number(r.id))); changed = true; }
    }
  }
  if (changed) touchTopology();
}
export async function clearTunnelTestSnapshot(id: number, options: { clearHistory?: boolean } = {}) {
  const db = await getDb(); if (!db) return;
  if (options.clearHistory) await db.delete(tunnelLatencyStats).where(eq(tunnelLatencyStats.tunnelId, id));
  await db.update(tunnels).set({ lastLatencyMs: null, lastTestStatus: null, lastTestMessage: null, lastTestAt: null, updatedAt: nowDate() } as any).where(eq(tunnels.id, id));
}
export async function deleteTunnel(id: number) {
  return withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) return { deletedRuleCount: 0, affectedHostIds: [] as number[] };
    const before = await getTunnelById(id).catch(() => undefined);
    const assoc = await db.select({ id: forwardRules.id, userId: forwardRules.userId, hostId: forwardRules.hostId }).from(forwardRules).where(eq(forwardRules.tunnelId, id)) as any[];
    const rSet = new Set(uniquePositiveIds(assoc.map((r) => r.id))), uSet = new Set(uniquePositiveIds(assoc.map((r) => r.userId))), hSet = new Set(uniquePositiveIds(assoc.map((r) => r.hostId)));
    for (const c of inChunks(Array.from(rSet), 400)) for (const ch of await db.select({ id: forwardRules.id, userId: forwardRules.userId, hostId: forwardRules.hostId }).from(forwardRules).where(inArray(forwardRules.forwardGroupRuleId, c)) as any[]) {
      for (const [v, s] of [[ch.id, rSet], [ch.userId, uSet], [ch.hostId, hSet]] as const) { const n = Number(v || 0); if (Number.isInteger(n) && n > 0) s.add(n); }
    }
    const ruleIds = Array.from(rSet), userIds = Array.from(uSet);
    await deleteForwardRulesCascade(db, ruleIds);
    for (const c of inChunks(uniquePositiveIds((await db.select({ id: forwardGroupMembers.id }).from(forwardGroupMembers).where(eq(forwardGroupMembers.tunnelId, id)) as any[]).map((r) => r.id)), 400)) await db.update(forwardGroups).set({ activeMemberId: null, updatedAt: nowDate() } as any).where(inArray(forwardGroups.activeMemberId, c));
    for (const [tbl, col] of [[forwardRuleTunnelExits, forwardRuleTunnelExits.tunnelId], [tunnelExitNodes, tunnelExitNodes.tunnelId], [tunnelHops, tunnelHops.tunnelId], [tunnelLatencyStats, tunnelLatencyStats.tunnelId], [userTunnelPermissions, userTunnelPermissions.tunnelId], [forwardGroupMembers, forwardGroupMembers.tunnelId], [tunnels, tunnels.id]] as const) await db.delete(tbl).where(eq(col, id));
    touchTopology();
    if (before) await recordConfigAuditEvent({ resourceType: "tunnel", resourceId: id, hostId: Number((before as any).entryHostId || 0), action: "delete", before });
    await afterDatabaseCommit(() => { clearLinkAccessScopeCache(); displayQueries.invalidate(); if (userIds.length) dashboardSummaries.clear(userIds); else dashboardSummaries.clear(); });
    return { deletedRuleCount: ruleIds.length, affectedHostIds: Array.from(hSet) };
  });
}
export async function resetForwardRulesByTunnel(tunnelId: number) { const db = await getDb(); if (db) { await db.update(forwardRules).set({ isRunning: false, updatedAt: nowDate() }).where(and(eq(forwardRules.tunnelId, tunnelId), eq(forwardRules.pendingDelete, false))); touchTopology(); } }

const directEntryRules = () => and(inArray(forwardRules.forwardType, ["gost", "realm"]), eq(forwardRules.pendingDelete, false), eq(forwardRules.isForwardGroupTemplate, false), isNull(forwardRules.forwardGroupId), isNull(forwardRules.forwardGroupRuleId), isNull(forwardRules.forwardGroupMemberId), sql`NOT EXISTS (SELECT 1 FROM ${forwardGroupMembers} WHERE ${forwardGroupMembers.ruleId} = ${forwardRules.id})`);
const ruleEntryHostCond = (hostId: number) => sql`(${forwardRules.hostId} = ${hostId} OR ${forwardRules.tunnelId} IN (SELECT ${tunnels.id} FROM ${tunnels} WHERE ${tunnels.entryGroupId} IN (${hostEntryGroupsSql(hostId)})))`;

export async function syncTunnelRuleEntryHosts(tunnelId: number, formerHostId?: number) {
  return withDatabaseTransaction(async () => {
    const db = await getDb(), tunnel = await getTunnelById(tunnelId);
    if (!db || !tunnel) return [];
    const entryHostId = Number(tunnel.entryHostId);
    const rules = await db.select().from(forwardRules).where(and(
      directEntryRules(), eq(forwardRules.tunnelId, tunnelId), ne(forwardRules.hostId, entryHostId),
      formerHostId === undefined ? undefined : eq(forwardRules.hostId, formerHostId),
      sql`NOT EXISTS (SELECT 1 FROM ${forwardGroupMembers} INNER JOIN ${forwardGroups} ON ${forwardGroups.id} = ${forwardGroupMembers.groupId} WHERE ${forwardGroups.id} = ${tunnel.entryGroupId ?? 0} AND ${forwardGroups.groupMode} = 'entry' AND ${forwardGroupMembers.memberType} = 'host' AND ${forwardGroupMembers.hostId} = ${forwardRules.hostId})`,
    )).orderBy(asc(forwardRules.id));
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
  const id = Number(hostId); if (!Number.isFinite(id) || id <= 0 || !await getDb()) return;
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
  const gid = Number(r.forwardGroupId || 0), tid = Number(r.forwardGroupRuleId || 0), mid = Number(r.forwardGroupMemberId || 0);
  if (gid > 0) {
    const g = (await db.select({ isEnabled: forwardGroups.isEnabled, groupMode: forwardGroups.groupMode, entryGroupId: forwardGroups.entryGroupId }).from(forwardGroups).where(eq(forwardGroups.id, gid)).limit(1))[0] as any;
    if (!g || !dbBool(g.isEnabled)) return false;
    if (String(g.groupMode || "") === "chain" && Number(g.entryGroupId || 0) > 0) {
      const eg = (await db.select({ isEnabled: forwardGroups.isEnabled, groupMode: forwardGroups.groupMode }).from(forwardGroups).where(eq(forwardGroups.id, Number(g.entryGroupId))).limit(1))[0] as any;
      if (!dbBool(eg?.isEnabled) || String(eg.groupMode || "") !== "entry") return false;
    }
  }
  if (tid > 0) {
    const t = (await db.select({ isEnabled: forwardRules.isEnabled, pendingDelete: forwardRules.pendingDelete, disabledByGroup: forwardRules.disabledByGroup, disabledByUser: forwardRules.disabledByUser, protocolBlockReason: forwardRules.protocolBlockReason }).from(forwardRules).where(eq(forwardRules.id, tid)).limit(1))[0] as any;
    if (!t || dbBool(t.pendingDelete) || !dbBool(t.isEnabled) || dbBool(t.disabledByGroup) || dbBool(t.disabledByUser) || String(t.protocolBlockReason || "").trim()) return false;
  }
  return !(mid > 0 && !dbBool((await db.select({ isEnabled: forwardGroupMembers.isEnabled }).from(forwardGroupMembers).where(eq(forwardGroupMembers.id, mid)).limit(1))[0]?.isEnabled));
}
export async function restoreForwardRulesByTunnel(tunnelId: number) {
  const db = await getDb(); if (!db) return;
  const rules = await db.select().from(forwardRules).where(and(eq(forwardRules.tunnelId, tunnelId), eq(forwardRules.pendingDelete, false), or(eq(forwardRules.disabledByTunnel, true), and(sql`${forwardRules.forwardGroupRuleId} IS NOT NULL`, eq(forwardRules.isEnabled, false)))));
  for (const r of rules as any[]) await db.update(forwardRules).set({ isEnabled: await canRestoreAfterTunnel(db, r), disabledByTunnel: false, isRunning: false, updatedAt: nowDate() }).where(eq(forwardRules.id, Number(r.id)));
  if (rules.length) touchTopology();
}

export async function findAvailableTunnelExitPort(exitHostId: number, preferredStart?: number | null, preferredEnd?: number | null, reservedPorts: number[] = [], excludeRuleIds: number[] = [], protocol: unknown = "both", sameTunnelResource?: ExemptionInput, excludeTunnelId?: number): Promise<number | null> {
  const db = await getDb(); if (!db) return null;
  const policy = combineHostPortPolicyWithRange((await getHostById(exitHostId)) as any, preferredStart, preferredEnd);
  const used = await queryUsedPorts(db, { hostId: exitHostId, excludedRuleIds: uniquePositiveIds(excludeRuleIds), dbExcludedTunnelId: 0, externalExcludedTunnelId: sameTunnelResource !== undefined ? 0 : Number(excludeTunnelId || 0), excludeRuleExitPorts: true, listenerExemptions: sameTunnelResource === undefined ? undefined : normExemptions(sameTunnelResource), protocol, reservedPorts });
  return pickAvailablePort(policy, used, { start: 20000, end: 65535 }, { sequential: true });
}
export async function reserveLocalTunnelExitPort(hostId: number, current?: any) {
  const policy = portPolicyFrom((await getHostById(hostId)) as any), cp = Number(current?.exitHostId) === hostId ? Number(current.listenPort || 0) : 0;
  if (cp > 0 && isPortAllowedByPolicy(cp, policy)) { const res = await reserveSpecificHostPort({ hostId, port: cp, protocol: "both", isUsed: (p) => isPortUsedOnHost(hostId, p, undefined, "both", Number(current.id)) }); if (res) return res; }
  return reserveAvailableHostPort({ hostId, protocol: "both", findPort: async (pr) => { const used = await getUsedPortsOnHost(hostId, undefined, "both"); for (const p of pr) used.add(p); return pickAvailablePort(policy, used, { start: 20000, end: 65535 }, { sequential: true }); }, isUsed: (p) => isPortUsedOnHost(hostId, p, undefined, "both") });
}
export async function reserveTunnelExitPort(options: { hostId: number; preferredStart?: number | null; preferredEnd?: number | null; currentPort?: unknown; reservedPorts?: number[]; excludeRuleIds?: number | number[]; allowSameTunnelListener?: boolean; sameTunnelResource?: ExemptionInput; excludeTunnelId?: number; protocol?: unknown }): Promise<HostPortReservation | null> {
  const hostId = Number(options.hostId || 0), host = Number.isInteger(hostId) && hostId > 0 ? await getHostById(hostId) as any : null;
  if (!host) return null;
  const { preferredStart: ps, preferredEnd: pe } = options, hasRange = Number.isInteger(Number(ps)) && Number.isInteger(Number(pe)) && Number(ps) >= 1 && Number(pe) <= 65535 && Number(ps) <= Number(pe);
  const policy = combineHostPortPolicyWithRange(host, ps, pe), protocol = options.protocol ?? "both", cp = Number(options.currentPort || 0), reserved = Array.isArray(options.reservedPorts) ? options.reservedPorts : [];
  const same = options.sameTunnelResource !== undefined ? normExemptions(options.sameTunnelResource) : (options.allowSameTunnelListener && Number(options.excludeTunnelId || 0) > 0 && cp > 0 ? [{ tunnelId: Number(options.excludeTunnelId), port: cp, kind: "primary" as const }] : undefined);
  const explicit = new Set(reserved.map(Number).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)), isUsed = (port: number) => isPortUsedOnHost(hostId, port, options.excludeRuleIds, protocol, undefined, true, same);
  if (cp > 0 && !explicit.has(cp) && isPortAllowedByPolicy(cp, policy)) { const p = await reserveSpecificHostPort({ hostId, port: cp, protocol, isUsed }); if (p) return p; }
  return reserveAvailableHostPort({ hostId, protocol, isUsed, findPort: (pr) => findAvailableTunnelExitPort(hostId, hasRange ? Number(ps) : undefined, hasRange ? Number(pe) : undefined, [...reserved, ...pr], normExclIds(options.excludeRuleIds), protocol, same) });
}
export async function reserveTunnelListenerPort(tunnelInput: any, options: { hostId?: number; currentPort?: unknown; reservedPorts?: number[]; excludeRuleIds?: number | number[]; protocol?: unknown } = {}): Promise<HostPortReservation | null> {
  const tid = Number(tunnelInput?.id || 0), hostId = Number(options.hostId || tunnelInput?.exitHostId || 0);
  if (!Number.isInteger(hostId) || hostId <= 0) return null;
  let excl = options.excludeRuleIds;
  if (excl == null && tid > 0) { const db = await getDb(); if (db) { const pid = Number(filterGostRules(await db.select({ id: forwardRules.id, isEnabled: forwardRules.isEnabled, pendingDelete: forwardRules.pendingDelete, isForwardGroupTemplate: forwardRules.isForwardGroupTemplate, forwardType: forwardRules.forwardType }).from(forwardRules).where(eq(forwardRules.tunnelId, tid)) as any[])[0]?.id || 0); excl = pid > 0 ? [pid] : []; } }
  const host = await getHostById(hostId) as any, lp = Number(options.currentPort ?? tunnelInput?.listenPort ?? 0);
  let same: ExemptionInput | undefined;
  if (tid > 0 && lp > 0) {
    const res: TunnelListenerExemption[] = [{ tunnelId: tid, port: lp, kind: "primary", resourceId: tid }];
    const fh = (await getTunnelHops(tid)).filter((h: any) => Number(h?.hostId || 0) === hostId).sort((a: any, b: any) => Number(b?.seq || 0) - Number(a?.seq || 0))[0];
    if (fh && Number(fh.listenPort || 0) === lp && Number(fh.id || 0) > 0) res.push({ tunnelId: tid, port: lp, kind: "hop", resourceId: Number(fh.id) });
    same = res;
  }
  return reserveTunnelExitPort({ hostId, preferredStart: host?.portRangeStart, preferredEnd: host?.portRangeEnd, currentPort: lp, reservedPorts: options.reservedPorts, excludeRuleIds: excl, allowSameTunnelListener: true, sameTunnelResource: same, excludeTunnelId: tid > 0 ? tid : undefined, protocol: options.protocol ?? "both" });
}
export async function ensureTunnelListenerPortPolicy(tunnelInput: any, options: { hostId?: number; currentPort?: unknown; excludeRuleIds?: number | number[]; protocol?: unknown; syncSharedPrimaryRule?: boolean } = {}): Promise<{ tunnel: any; port: number; changed: boolean; reservation: HostPortReservation } | null> {
  const tid = Number(tunnelInput?.id || 0); if (!Number.isInteger(tid) || tid <= 0) return null;
  const cur = await getTunnelById(tid) || tunnelInput, hostId = Number(options.hostId || cur?.exitHostId || 0); if (!Number.isInteger(hostId) || hostId <= 0) return null;
  const cp = Number(options.currentPort ?? cur?.listenPort ?? 0), res = await reserveTunnelListenerPort(cur, { hostId, currentPort: cp, excludeRuleIds: options.excludeRuleIds, protocol: options.protocol ?? "both" });
  if (!res) return null;
  const nextPort = Number(res.port), changed = nextPort !== cp || Number(cur?.exitHostId || 0) !== hostId;
  try {
    if (changed) { await updateTunnel(tid, { listenPort: nextPort, isRunning: false } as any); await syncTunnelListenerPortReferences(tid, nextPort, { syncSharedPrimaryRule: options.syncSharedPrimaryRule ?? usesSharedTunnelPrimaryListener(cur), hostId }); }
    tunnelInput.listenPort = nextPort; if (Number(tunnelInput.exitHostId || 0) === hostId) tunnelInput.exitHostId = hostId;
    return { tunnel: tunnelInput, port: nextPort, changed, reservation: res };
  } catch (e) { res.release(); throw e; }
}
export async function syncTunnelListenerPortReferences(tunnelIdValue: number, listenPortValue: number, options: { syncSharedPrimaryRule?: boolean; hostId?: number } = {}) {
  const tid = Number(tunnelIdValue || 0), lp = Number(listenPortValue || 0), db = Number.isInteger(tid) && tid > 0 && Number.isInteger(lp) && lp > 0 ? await getDb() : null;
  if (!db) return;
  const fh = (await db.select({ id: tunnelHops.id, seq: tunnelHops.seq, hostId: tunnelHops.hostId }).from(tunnelHops).where(eq(tunnelHops.tunnelId, tid)).orderBy(desc(tunnelHops.seq)))[0];
  if (fh && (!options.hostId || Number(fh.hostId) === Number(options.hostId))) { await db.update(tunnelHops).set({ listenPort: lp } as any).where(eq(tunnelHops.id, Number(fh.id))); touchTopology(); }
  if (!options.syncSharedPrimaryRule) return;
  const rules = await db.select({ id: forwardRules.id, isEnabled: forwardRules.isEnabled, pendingDelete: forwardRules.pendingDelete, isForwardGroupTemplate: forwardRules.isForwardGroupTemplate, forwardType: forwardRules.forwardType }).from(forwardRules).where(eq(forwardRules.tunnelId, tid));
  const shared = usesSharedGostTunnelListener(await getTunnelById(tid)), elig = filterGostRules(rules as any[], shared);
  for (const r of shared ? elig : elig.slice(0, 1)) await db.update(forwardRules).set({ tunnelExitPort: lp, isRunning: false, updatedAt: nowDate() } as any).where(eq(forwardRules.id, Number(r.id)));
  if (elig.length) touchTopology();
}

export async function reconcileTunnelRulePrimaryExitPorts(tunnelInput: any, options: { hostId?: number; listenPort?: number; reservations?: readonly HostPortReservation[] } = {}) {
  const tid = Number(tunnelInput?.id || 0); if (!Number.isInteger(tid) || tid <= 0) return { processed: 0, changed: 0 };
  const tunnel = await getTunnelById(tid) || tunnelInput; if (!tunnel || !tunnelRuleNeedsExitPort(tunnel)) return { processed: 0, changed: 0 };
  const hostId = Number(options.hostId || tunnel?.exitHostId || 0), lp = Number(options.listenPort ?? tunnel?.listenPort ?? 0);
  const host = Number.isInteger(hostId) && hostId > 0 ? await getHostById(hostId) as any : null, rules = host ? filterGostRules(await getForwardRulesByTunnel(tid) as any[]) : [], db = rules.length ? await getDb() : null;
  if (!db || !host) return { processed: 0, changed: 0 };
  if (usesSharedGostTunnelListener(tunnel)) {
    if (lp <= 0) throw new Error("隧道缺少有效的出口中继端口");
    let changed = 0;
    for (const r of rules) if (Number(r.tunnelExitPort || 0) !== lp) { await db.update(forwardRules).set({ tunnelExitPort: lp, isRunning: false, updatedAt: nowDate() } as any).where(eq(forwardRules.id, Number(r.id))); changed++; }
    if (changed) touchTopology(); return { processed: rules.length, changed };
  }
  const activeIds = uniquePositiveIds(rules.map((r) => r.id)), sharedPrim = usesSharedTunnelPrimaryListener(tunnel) ? activeIds[0] || 0 : 0;
  const callerRes = Array.isArray(options.reservations) ? options.reservations : [], reserved: number[] = [], held: HostPortReservation[] = [];
  for (const r of callerRes) { const p = Number(r?.port || 0); if (Number(r?.hostId) === hostId && Number.isInteger(p) && p >= 1 && p <= 65535 && !reserved.includes(p)) reserved.push(p); }
  let changed = 0;
  try {
    for (const r of rules) {
      const rid = Number(r.id || 0); if (!Number.isInteger(rid) || rid <= 0) continue;
      const isPrim = sharedPrim > 0 && rid === sharedPrim, prev = Number(r.tunnelExitPort || 0), pref = isPrim ? lp : prev;
      if (isPrim && pref <= 0) throw new Error("隧道缺少有效的出口中继端口");
      const cr = isPrim ? callerRes.find((x) => Number(x?.hostId) === hostId && Number(x?.port) === pref) : undefined;
      const res = cr ?? await reserveTunnelExitPort({ hostId, preferredStart: host.portRangeStart, preferredEnd: host.portRangeEnd, currentPort: pref, reservedPorts: reserved, excludeRuleIds: activeIds, ...(isPrim ? { sameTunnelResource: { tunnelId: tid, port: pref, kind: "primary" as const, resourceId: tid }, allowSameTunnelListener: true } : {}), excludeTunnelId: tid, protocol: "both" });
      if (!res) throw new Error(`出口 Agent ${host.name || hostId} 已无可用隧道端口`);
      if (!cr) held.push(res);
      const next = Number(res.port); if (!reserved.includes(next)) reserved.push(next);
      if (isPrim && next !== pref) throw new Error(`隧道监听端口 ${pref} 无法复用`);
      if (next !== prev) { await db.update(forwardRules).set({ tunnelExitPort: next, isRunning: false, updatedAt: nowDate() } as any).where(eq(forwardRules.id, rid)); changed++; }
    }
    if (changed) touchTopology(); return { processed: rules.length, changed };
  } finally { releaseHostPortReservations(held); }
}

export async function isTunnelListenPortUsed(exitHostId: number, listenPort: number, excludeTunnelId?: number): Promise<boolean> {
  const db = await getDb(); if (!db) return false;
  const [rows, extra, hops, rev] = await Promise.all([
    db.select({ id: tunnels.id }).from(tunnels).where(and(eq(tunnels.exitHostId, exitHostId), sql`(${tunnels.listenPort} = ${listenPort} OR ${tunnels.mimicPort} = ${listenPort})`)),
    db.select({ tunnelId: tunnelExitNodes.tunnelId }).from(tunnelExitNodes).where(and(eq(tunnelExitNodes.hostId, exitHostId), sql`(${tunnelExitNodes.listenPort} = ${listenPort} OR ${tunnelExitNodes.mimicPort} = ${listenPort})`)),
    db.select({ tunnelId: tunnelHops.tunnelId }).from(tunnelHops).where(and(eq(tunnelHops.hostId, exitHostId), sql`(${tunnelHops.listenPort} = ${listenPort} OR ${tunnelHops.mimicPort} = ${listenPort})`)),
    db.select({ id: tunnels.id }).from(tunnels).where(and(eq(tunnels.entryHostId, exitHostId), eq(tunnels.reverseListenPort, listenPort), eq(tunnels.connectionDirection, "reverse"))),
  ]);
  if ([...rows, ...rev].some((r: any) => Number(r.id) !== Number(excludeTunnelId)) || [...extra, ...hops].some((r: any) => r.tunnelId !== excludeTunnelId)) return true;
  return isExternallyBlocked(db, { hostId: exitHostId, port: listenPort, excludedRuleIds: [], excludedTunnelId: Number(excludeTunnelId || 0), excludeRuleExitPorts: true, protocol: "both" });
}

export async function updateTunnelRunningStatus(id: number, isRunning: boolean) { const db = await getDb(); if (db) await db.update(tunnels).set({ isRunning, updatedAt: nowDate() }).where(eq(tunnels.id, id)); }
export async function updateTunnelTestResult(id: number, data: { status: string; latencyMs?: number | null; message?: string | null }) {
  const db = await getDb(); if (!db) return;
  const now = nowDate();
  await db.update(tunnels).set({ lastTestStatus: data.status, lastTestMessage: data.message ?? null, lastTestAt: now, updatedAt: now, ...(data.status !== "pending" && data.status !== "running" ? { lastLatencyMs: data.latencyMs ?? null } : {}) } as any).where(eq(tunnels.id, id));
}

const hasExcl = (o: Pick<HostPortExcl, "excludedRuleIds" | "excludedTunnelId" | "listenerExemptions">) => o.excludedRuleIds.length > 0 || (o.listenerExemptions !== undefined ? o.listenerExemptions.length > 0 : o.excludedTunnelId > 0);

async function collectSelfPorts(db: any, opts: HostPortExcl & { candidatePort?: number }) {
  const tcp = new Set<number>(), udp = new Set<number>(), both = (v: unknown) => { addPort(tcp, v); addPort(udp, v); };
  if (!hasExcl(opts)) return { tcp, udp };
  const { hostId, excludedRuleIds, excludedTunnelId, excludeRuleExitPorts, listenerExemptions: exs, candidatePort: cp } = opts;
  if (excludedRuleIds.length) {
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
  }
  if (exs !== undefined) {
    const tids = uniquePositiveIds(exs.map((i) => i.tunnelId));
    if (tids.length) {
      const [ts, xs, hs] = await Promise.all([
        chunkedQuery(tids, (c) => db.select({ id: tunnels.id, listenPort: tunnels.listenPort }).from(tunnels).where(and(eq(tunnels.exitHostId, hostId), eq(tunnels.isEnabled, true), inArray(tunnels.id, c))), 400),
        chunkedQuery(tids, (c) => db.select({ id: tunnelExitNodes.id, tunnelId: tunnelExitNodes.tunnelId, listenPort: tunnelExitNodes.listenPort }).from(tunnelExitNodes).innerJoin(tunnels, eq(tunnelExitNodes.tunnelId, tunnels.id)).where(and(eq(tunnelExitNodes.hostId, hostId), eq(tunnelExitNodes.isEnabled, true), eq(tunnels.isEnabled, true), inArray(tunnelExitNodes.tunnelId, c))), 400),
        chunkedQuery(tids, (c) => db.select({ id: tunnelHops.id, tunnelId: tunnelHops.tunnelId, listenPort: tunnelHops.listenPort }).from(tunnelHops).innerJoin(tunnels, eq(tunnelHops.tunnelId, tunnels.id)).where(and(eq(tunnelHops.hostId, hostId), eq(tunnels.isEnabled, true), inArray(tunnelHops.tunnelId, c))), 400),
      ]);
      for (const r of ts as any[]) if (matchExemption(exs, "primary", r.id, r.id, r.listenPort)) both(r.listenPort);
      for (const r of xs as any[]) if (matchExemption(exs, "extra", r.tunnelId, r.id, r.listenPort)) both(r.listenPort);
      for (const r of hs as any[]) if (matchExemption(exs, "hop", r.tunnelId, r.id, r.listenPort)) both(r.listenPort);
    }
  } else if (excludedTunnelId > 0) {
    const [ts, xs, hs, rev] = await Promise.all([
      db.select({ listenPort: tunnels.listenPort, mimicPort: tunnels.mimicPort }).from(tunnels).where(and(eq(tunnels.exitHostId, hostId), eq(tunnels.isEnabled, true), eq(tunnels.id, excludedTunnelId))),
      db.select({ listenPort: tunnelExitNodes.listenPort, mimicPort: tunnelExitNodes.mimicPort }).from(tunnelExitNodes).innerJoin(tunnels, eq(tunnelExitNodes.tunnelId, tunnels.id)).where(and(eq(tunnelExitNodes.hostId, hostId), eq(tunnelExitNodes.isEnabled, true), eq(tunnels.isEnabled, true), eq(tunnelExitNodes.tunnelId, excludedTunnelId))),
      db.select({ listenPort: tunnelHops.listenPort, mimicPort: tunnelHops.mimicPort }).from(tunnelHops).innerJoin(tunnels, eq(tunnelHops.tunnelId, tunnels.id)).where(and(eq(tunnelHops.hostId, hostId), eq(tunnels.isEnabled, true), eq(tunnelHops.tunnelId, excludedTunnelId))),
      db.select({ port: tunnels.reverseListenPort }).from(tunnels).where(and(eq(tunnels.entryHostId, hostId), eq(tunnels.isEnabled, true), eq(tunnels.id, excludedTunnelId), eq(tunnels.connectionDirection, "reverse"))),
    ]);
    for (const r of [...ts, ...xs, ...hs] as any[]) { both(r.listenPort); both(r.mimicPort); }
    for (const r of rev as any[]) both(r.port);
  }
  return { tcp, udp };
}

async function isExternallyBlocked(db: any, opts: HostPortExcl & { port: number }): Promise<boolean> {
  if (!isHostPortExternallyOccupied(opts.hostId, opts.port, opts.protocol)) return false;
  if (!hasExcl(opts)) return true;
  const self = await collectSelfPorts(db, { ...opts, candidatePort: opts.port }), proto = normalizeForwardRuleProtocol(opts.protocol, "both");
  return (proto !== "udp" && isHostPortExternallyOccupied(opts.hostId, opts.port, "tcp") && !self.tcp.has(opts.port)) || (proto !== "tcp" && isHostPortExternallyOccupied(opts.hostId, opts.port, "udp") && !self.udp.has(opts.port));
}

async function queryUsedPorts(db: any, opts: { hostId: number; excludedRuleIds: number[]; dbExcludedTunnelId: number; externalExcludedTunnelId: number; excludeRuleExitPorts: boolean; listenerExemptions?: TunnelListenerExemption[]; protocol?: unknown; reservedPorts?: number[] }): Promise<Set<number>> {
  const { hostId, excludedRuleIds, dbExcludedTunnelId, excludeRuleExitPorts } = opts, er = notInIds(forwardRules.id, excludedRuleIds), em = notInIds(forwardRuleTunnelExits.ruleId, excludedRuleIds);
  const [uR, uPE, uME, uT, uX, uH, uRev] = await Promise.all([
    db.select({ port: forwardRules.sourcePort }).from(forwardRules).where(and(ruleEntryHostCond(hostId), ...activeRuleConds(), er)),
    db.select({ port: forwardRules.tunnelExitPort }).from(forwardRules).innerJoin(tunnels, eq(forwardRules.tunnelId, tunnels.id)).where(and(eq(tunnels.exitHostId, hostId), ...activeExitConds(), excludeRuleExitPorts ? er : undefined)),
    db.select({ port: forwardRuleTunnelExits.tunnelExitPort }).from(forwardRuleTunnelExits).innerJoin(forwardRules, eq(forwardRuleTunnelExits.ruleId, forwardRules.id)).innerJoin(tunnels, eq(forwardRules.tunnelId, tunnels.id)).where(and(eq(forwardRuleTunnelExits.exitHostId, hostId), ...activeExitConds(), excludeRuleExitPorts ? em : undefined)),
    db.select({ id: tunnels.id, listenPort: tunnels.listenPort, mimicPort: tunnels.mimicPort }).from(tunnels).where(eq(tunnels.exitHostId, hostId)),
    db.select({ tunnelId: tunnelExitNodes.tunnelId, listenPort: tunnelExitNodes.listenPort, mimicPort: tunnelExitNodes.mimicPort }).from(tunnelExitNodes).where(eq(tunnelExitNodes.hostId, hostId)),
    db.select({ tunnelId: tunnelHops.tunnelId, listenPort: tunnelHops.listenPort, mimicPort: tunnelHops.mimicPort }).from(tunnelHops).where(eq(tunnelHops.hostId, hostId)),
    db.select({ id: tunnels.id, port: tunnels.reverseListenPort }).from(tunnels).where(and(eq(tunnels.entryHostId, hostId), eq(tunnels.connectionDirection, "reverse"))),
  ]);
  const used = new Set<number>();
  for (const p of opts.reservedPorts || []) addPort(used, p);
  for (const r of [...uR, ...uPE, ...uME] as any[]) addPort(used, r.port);
  for (const r of uRev as any[]) if (dbExcludedTunnelId <= 0 || Number(r.id) !== dbExcludedTunnelId) addPort(used, r.port);
  for (const [rows, k] of [[uT, "id"], [uX, "tunnelId"], [uH, "tunnelId"]] as const) for (const r of rows as any[]) if (!(dbExcludedTunnelId > 0 && Number(r[k]) === dbExcludedTunnelId)) { addPort(used, r.listenPort); addPort(used, r.mimicPort); }
  const proto = normalizeForwardRuleProtocol(opts.protocol, "both");
  const extT = proto !== "udp" ? getHostExternallyOccupiedPorts(hostId, "tcp") : new Set<number>(), extU = proto !== "tcp" ? getHostExternallyOccupiedPorts(hostId, "udp") : new Set<number>();
  if (extT.size || extU.size) {
    const excl: HostPortExcl = { hostId, excludedRuleIds, excludedTunnelId: opts.externalExcludedTunnelId, excludeRuleExitPorts, listenerExemptions: opts.listenerExemptions, protocol: opts.protocol };
    const self = hasExcl(excl) ? await collectSelfPorts(db, excl) : null;
    for (const p of extT) if (!self?.tcp.has(p)) used.add(p);
    for (const p of extU) if (!self?.udp.has(p)) used.add(p);
  }
  return used;
}

export async function getUsedPortsOnHost(hostId: number, excludeRuleId?: number | number[], protocol?: unknown, excludeTunnelId?: number, excludeRuleExitPorts = true): Promise<Set<number>> {
  const db = await getDb(); if (!db) return new Set();
  const tid = Number(excludeTunnelId || 0);
  return queryUsedPorts(db, { hostId, excludedRuleIds: normExclIds(excludeRuleId), dbExcludedTunnelId: tid, externalExcludedTunnelId: tid, excludeRuleExitPorts, protocol });
}
export async function isPortUsedOnHost(hostId: number, sourcePort: number, excludeRuleId?: number | number[], protocol?: unknown, excludeTunnelId?: number, excludeRuleExitPorts = true, allowTunnelListener?: ExemptionInput): Promise<boolean> {
  const db = await getDb(); if (!db) return false;
  const exIds = normExclIds(excludeRuleId), exTid = Number(excludeTunnelId || 0), exs = allowTunnelListener === undefined ? undefined : normExemptions(allowTunnelListener);
  const er = notInIds(forwardRules.id, exIds), em = notInIds(forwardRuleTunnelExits.ruleId, exIds);
  const blocks = (k: TunnelListenerResourceKind, row: any, tid: unknown) => exs !== undefined ? !matchExemption(exs, k, tid, row.id, row.listenPort, sourcePort) : !(exTid > 0 && Number(tid) === exTid);
  const [r, rev, pEx, xEx, tR, eR, hR] = await Promise.all([
    db.select({ c: sqlCountAll() }).from(forwardRules).where(and(ruleEntryHostCond(hostId), eq(forwardRules.sourcePort, sourcePort), ...activeRuleConds(), er)),
    db.select({ id: tunnels.id }).from(tunnels).where(and(eq(tunnels.entryHostId, hostId), eq(tunnels.reverseListenPort, sourcePort), eq(tunnels.connectionDirection, "reverse"))),
    db.select({ c: sqlCountAll() }).from(forwardRules).innerJoin(tunnels, eq(forwardRules.tunnelId, tunnels.id)).where(and(eq(tunnels.exitHostId, hostId), eq(forwardRules.tunnelExitPort, sourcePort), ...activeExitConds(), excludeRuleExitPorts ? er : undefined)),
    db.select({ c: sqlCountAll() }).from(forwardRuleTunnelExits).innerJoin(forwardRules, eq(forwardRuleTunnelExits.ruleId, forwardRules.id)).innerJoin(tunnels, eq(forwardRules.tunnelId, tunnels.id)).where(and(eq(forwardRuleTunnelExits.exitHostId, hostId), eq(forwardRuleTunnelExits.tunnelExitPort, sourcePort), ...activeExitConds(), excludeRuleExitPorts ? em : undefined)),
    db.select({ id: tunnels.id, listenPort: tunnels.listenPort, mimicPort: tunnels.mimicPort }).from(tunnels).where(and(eq(tunnels.exitHostId, hostId), sql`(${tunnels.listenPort} = ${sourcePort} OR ${tunnels.mimicPort} = ${sourcePort})`)),
    db.select({ id: tunnelExitNodes.id, tunnelId: tunnelExitNodes.tunnelId, listenPort: tunnelExitNodes.listenPort, mimicPort: tunnelExitNodes.mimicPort }).from(tunnelExitNodes).where(and(eq(tunnelExitNodes.hostId, hostId), sql`(${tunnelExitNodes.listenPort} = ${sourcePort} OR ${tunnelExitNodes.mimicPort} = ${sourcePort})`)),
    db.select({ id: tunnelHops.id, tunnelId: tunnelHops.tunnelId, listenPort: tunnelHops.listenPort, mimicPort: tunnelHops.mimicPort }).from(tunnelHops).where(and(eq(tunnelHops.hostId, hostId), sql`(${tunnelHops.listenPort} = ${sourcePort} OR ${tunnelHops.mimicPort} = ${sourcePort})`)),
  ]);
  if ((Number(r[0]?.c) || 0) > 0 || (Number(pEx[0]?.c) || 0) > 0 || (Number(xEx[0]?.c) || 0) > 0 || (rev as any[]).some((x) => Number(x.id) !== exTid) || (tR as any[]).some((x) => blocks("primary", x, x.id)) || (eR as any[]).some((x) => blocks("extra", x, x.tunnelId)) || (hR as any[]).some((x) => blocks("hop", x, x.tunnelId))) return true;
  return isExternallyBlocked(db, { hostId, port: sourcePort, excludedRuleIds: exIds, excludedTunnelId: exTid, excludeRuleExitPorts, listenerExemptions: exs, protocol });
}
export async function findAvailablePort(hostId: number, rangeStart?: number | null, rangeEnd?: number | null, protocol?: unknown, reservedPorts: number[] = [], excludeRuleIds: number | number[] = [], allowedRanges: Array<{ start: number; end: number }> = [], options?: { sequential?: boolean; excludePorts?: Iterable<number> }): Promise<number | null> {
  const db = await getDb(); if (!db) return null;
  let policy = combineHostPortPolicyWithRange((await getHostById(hostId)) as any, rangeStart, rangeEnd);
  if (allowedRanges.length) policy = combinePortPolicies(policy, portPolicyFrom({ portRanges: allowedRanges }));
  const used = await getUsedPortsOnHost(hostId, excludeRuleIds, protocol, undefined, false), seq = options?.sequential ?? true, prefExcl = new Set<number>();
  for (const p of reservedPorts) addPort(used, p);
  for (const r of await db.select({ port: forwardRules.sourcePort }).from(forwardRules).where(and(ruleEntryHostCond(hostId), eq(forwardRules.isEnabled, false), eq(forwardRules.pendingDelete, false), notInIds(forwardRules.id, normExclIds(excludeRuleIds)))) as any[]) addPort(prefExcl, r.port);
  for (const p of options?.excludePorts || []) addPort(prefExcl, p);
  if (prefExcl.size) { const picked = pickAvailablePort(policy, new Set([...used, ...prefExcl]), { start: 10000, end: 65535 }, { sequential: seq }); if (picked !== null) return picked; }
  return pickAvailablePort(policy, used, { start: 10000, end: 65535 }, { sequential: seq });
}
export { getTunnelHops, getTunnelHopsByTunnelIds, getTunnelExitNodes, getTunnelExitNodesByTunnelIds, replaceTunnelExitNodes, syncTunnelExitGroupEndpoints, clearTunnelExitNodes, getTunnelExitEndpoints, getForwardRuleTunnelExits, getForwardRuleTunnelExitsByRuleIds, clearForwardRuleTunnelExits, clearForwardRuleTunnelExitsByTunnel, replaceForwardRuleTunnelExits, reconcileForwardRuleTunnelExits, reconcileTunnelRuleExitMappings, createTunnelHops, deleteTunnelHops, getTunnelsByHopHost } from "./tunnelTopologyRepository";
