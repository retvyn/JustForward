import { AsyncResource } from "node:async_hooks";
import { and, asc, desc, eq, gt, inArray, isNotNull, isNull, or, sql } from "drizzle-orm";
import { forwardGroupMembers, forwardGroups, forwardRuleTrafficCounters, forwardRuleTunnelExits, forwardRules, forwardTests, type InsertForwardRule, type InsertForwardTest, tcpingStats, tunnelExitNodes, tunnelLatencyStats, tunnels } from "../../drizzle/schema";
import { parseRuleFailoverTargetsStrict, exitGroupUsesMultipleExits, getTunnelEngineByMode, isAdminManagedRule, isLoadBalanceStrategySupported, isReverseTunnel, isTunnelRuleMultiTargetIpHashUnsupported, JUSTFORWARD_MAX_BACKENDS_PER_RULE, ruleLimitReason, type ForwardType, type TunnelEngine } from "../../shared/forwardTypes";
import { afterDatabaseCommit, boolLiteral, boolValue, executeRaw, getDatabaseKind, getDb, inList, insertAndGetId, nowDate, queryRaw, quoteIdentifier as q, rawAffectedRows, withDatabaseTransaction } from "../dbRuntime";
import { describePortPolicy, isPortAllowedByPolicy, portPolicyFrom, portPolicyHasRestriction, type PortPolicySource } from "../portReservations";
import { chunkedQuery, deleteExpiredHistoryRows, groupByNum, inChunks, likePattern, nowSec, parseOrderedIds, posInt, recordConfigAuditEvent, requireDb, rowBool, rowEpochSec, searchTokens, shouldAuditConfigPatch, sqlBool, sqlPlaceholders, touchTopology, uniquePositiveIds, validInt32Token, writeSortOrder } from "./repositoryUtils";
import { pageResult, pageWindowForTotal, type PageRequest } from "../../shared/const";
import { pushAgentRefresh } from "../agentEvents";
import { withKeyedTaskLock } from "../boundedCache";
import { dashboardSummaries } from "../backgroundSummaryCache";
import { agentHeartbeatGate, bumpTopologyEpoch } from "../agentHeartbeatGate";
import { aggregateManualTunnelProbes, buildForwardChainProbeResult, isProbeRowPending, parseJsonObject, probeRowOutcomeMessage, structuredLinkTestMessage } from "../linkLatencyState";
import { getTrafficCounterSummaryByRule, type TrafficStatBatchItem } from "./metricsRepository";
import { getTunnelById, resolveTunnelAffectedHostIds } from "./tunnelRepository";

type ForwardRuleSortCategory = "local" | "tunnel" | "chain" | "group";
type ForwardRuleListQuery = PageRequest & { ownerUserId?: number; searchVisibleHostIds?: number[]; searchVisibleTunnelIds?: number[]; searchVisibleForwardGroupIds?: number[]; entryHostId?: number | null; resourceType?: ForwardRuleSortCategory | null; resourceId?: number | null; category: "all" | ForwardRuleSortCategory; search?: string };
type FilterControls = { includeEntryHost?: boolean; includeResource?: boolean; includeSearch?: boolean; includeCategory?: boolean };
const col = (a: string, c: string) => `${a}.${q(c)}`, normIds = (v: unknown[] | undefined) => uniquePositiveIds((v || []).map((x) => Math.floor(Number(x))));
const PORT_FIELDS = ["sourcePort", "targetPort", "gostRelayPort", "tunnelExitPort", "udpOverTcpPort"] as const, emptyCounts = () => ({ all: 0, local: 0, tunnel: 0, chain: 0, group: 0 });
const modeCat = (mode: string, gid: number, tid: number): ForwardRuleSortCategory => mode === "port" ? "local" : mode === "chain" ? "chain" : gid > 0 ? "group" : tid > 0 ? "tunnel" : "local";
const catSql = (r = "r", g = "g") => `CASE WHEN ${col(g, "groupMode")} = 'port' THEN 'local' WHEN ${col(g, "groupMode")} = 'chain' THEN 'chain' WHEN ${col(r, "forwardGroupId")} IS NOT NULL AND ${col(r, "forwardGroupId")} <> 0 THEN 'group' WHEN ${col(r, "tunnelId")} IS NOT NULL AND ${col(r, "tunnelId")} <> 0 THEN 'tunnel' ELSE 'local' END`;
const listCatSql = () => `CASE WHEN ${col("g", "groupMode")} = 'port' THEN 'local' WHEN ${col("g", "groupMode")} = 'chain' THEN 'chain' WHEN ${col("g", "id")} IS NOT NULL THEN 'group' WHEN COALESCE(${col("r", "tunnelId")}, 0) <> 0 THEN 'tunnel' ELSE 'local' END`;
const entryHostSql = () => `COALESCE(CASE WHEN ${col("g", "id")} IS NOT NULL THEN (SELECT COALESCE(${col("gm_e", "hostId")}, ${col("mt_e", "entryHostId")}) FROM ${q("forward_group_members")} gm_e LEFT JOIN ${q("tunnels")} mt_e ON ${col("mt_e", "id")} = ${col("gm_e", "tunnelId")} WHERE ${col("gm_e", "groupId")} = ${col("g", "id")} AND ${col("gm_e", "isEnabled")} = ${boolLiteral(true)} AND (COALESCE(${col("gm_e", "hostId")}, 0) <> 0 OR COALESCE(${col("gm_e", "tunnelId")}, 0) <> 0) ORDER BY ${col("gm_e", "priority")} ASC, ${col("gm_e", "id")} ASC LIMIT 1) END, ${col("t", "entryHostId")}, ${col("r", "hostId")})`;
const notPendingSql = () => sql`COALESCE(${forwardRules.pendingDelete}, ${sqlBool(false)}) = ${sqlBool(false)}`, ruleOrder = [desc(forwardRules.createdAt), asc(forwardRules.id)] as const;
const activePortGroupParentSql = (childRef: string) => `EXISTS (SELECT 1 FROM ${q("forward_rules")} p JOIN ${q("forward_groups")} g ON ${col("g", "id")} = ${col("p", "forwardGroupId")} WHERE ${col("p", "id")} = ${childRef}.${q("forwardGroupRuleId")} AND ${col("p", "pendingDelete")} = ${boolLiteral(false)} AND ${col("p", "isForwardGroupTemplate")} = ${boolLiteral(true)} AND ${col("g", "id")} = ${childRef}.${q("forwardGroupId")} AND ${col("g", "groupMode")} = 'port')`;
async function invalidateRuleDash(rule: any) {
  if (!rule) return;
  const ids = [posInt(rule.userId)];
  if (rule.forwardGroupRuleId) { const p = await getForwardRuleById(Number(rule.forwardGroupRuleId)); if (p?.isForwardGroupTemplate && p.forwardGroupId === rule.forwardGroupId) ids.push(posInt(p.userId)); }
  await afterDatabaseCommit(() => dashboardSummaries.clear(ids.filter(Boolean)));
}
async function auditRuleChange(id: number, before: any) {
  if (!before) return;
  const after = await getForwardRuleById(id).catch(() => undefined);
  await invalidateRuleDash(before); await invalidateRuleDash(after);
  await recordConfigAuditEvent({ resourceType: "forward_rule", resourceId: id, hostId: posInt((after as any)?.hostId || before.hostId), action: "update", before, after });
}
export async function deleteForwardRulesCascade(db: any, ruleIds: number[]) {
  const now = nowDate();
  for (const c of inChunks(uniquePositiveIds(ruleIds), 400)) {
    await db.delete(forwardRuleTunnelExits).where(inArray(forwardRuleTunnelExits.ruleId, c));
    await executeRaw(`DELETE FROM ${q("resource_traffic_baselines")} WHERE ${q("ruleId")} IN (${sqlPlaceholders(c.length)})`, c);
    await db.update(forwardGroupMembers).set({ ruleId: null, updatedAt: now } as any).where(inArray(forwardGroupMembers.ruleId, c));
    for (const [tbl, colRef] of [[forwardTests, forwardTests.ruleId], [tcpingStats, tcpingStats.ruleId], [forwardRuleTrafficCounters, forwardRuleTrafficCounters.ruleId], [forwardRules, forwardRules.id]] as const) await db.delete(tbl).where(inArray(colRef, c));
  }
}
async function nextSortOrder(userId: number, payload: Partial<InsertForwardRule>) {
  const gid = posInt((payload as any).forwardGroupId), gMode = gid ? String((await queryRaw<{ groupMode: string }>(`SELECT ${q("groupMode")} AS ${q("groupMode")} FROM ${q("forward_groups")} WHERE ${q("id")} = ? LIMIT 1`, [gid]).catch(() => []))[0]?.groupMode || "").toLowerCase() : "";
  const rows = await queryRaw<{ n: number }>(`SELECT COALESCE(MAX(${col("r", "sortOrder")}), -1) + 1 AS ${q("n")} FROM ${q("forward_rules")} r LEFT JOIN ${q("forward_groups")} g ON ${col("g", "id")} = ${col("r", "forwardGroupId")} WHERE ${col("r", "userId")} = ? AND ${col("r", "pendingDelete")} = ? AND ${col("r", "forwardGroupRuleId")} IS NULL AND ${col("r", "id")} NOT IN (SELECT ${q("ruleId")} FROM ${q("forward_group_members")} WHERE ${q("ruleId")} IS NOT NULL) AND ${catSql()} = ?`, [userId, boolValue(false), modeCat(gMode, gid, posInt((payload as any).tunnelId))]).catch(() => []);
  return Math.max(0, Math.floor(Number(rows[0]?.n || 0) || 0));
}
export async function getForwardRules(userId?: number, hostId?: number) {
  const db = await getDb(); if (!db) return [];
  return db.select().from(forwardRules).where(and(notPendingSql(), sql`COALESCE(${forwardRules.forwardGroupRuleId}, 0) = 0`, sql`${forwardRules.id} NOT IN (SELECT ${forwardGroupMembers.ruleId} FROM ${forwardGroupMembers} WHERE ${forwardGroupMembers.ruleId} IS NOT NULL)`, ...(userId ? [eq(forwardRules.userId, userId)] : []), ...(hostId ? [eq(forwardRules.hostId, hostId)] : []))).orderBy(sql`${forwardRules.sortOrder} ASC`, ...ruleOrder);
}
function buildFilter(input: ForwardRuleListQuery, ctrl: FilterControls = {}) {
  const categorySql = listCatSql(), params: any[] = [];
  const conds = [`COALESCE(${col("r", "pendingDelete")}, ${boolLiteral(false)}) = ${boolLiteral(false)}`, `COALESCE(${col("r", "forwardGroupRuleId")}, 0) = 0`, `NOT EXISTS (SELECT 1 FROM ${q("forward_group_members")} lm WHERE ${col("lm", "ruleId")} = ${col("r", "id")})`];
  if (posInt(input.ownerUserId)) { conds.push(`${col("r", "userId")} = ?`); params.push(posInt(input.ownerUserId)); }
  if (ctrl.includeEntryHost !== false && posInt(input.entryHostId)) {
    const eh = posInt(input.entryHostId);
    if (input.searchVisibleHostIds === undefined && input.searchVisibleTunnelIds === undefined && input.searchVisibleForwardGroupIds === undefined) { conds.push(`${entryHostSql()} = ?`); params.push(eh); }
    else {
      const cs: string[] = [], ps: any[] = [];
      for (const [root, vis, entry, base] of [[col("r", "forwardGroupId"), input.searchVisibleForwardGroupIds, entryHostSql(), [`COALESCE(${col("r", "forwardGroupId")}, 0) <> 0`, `${col("g", "id")} IS NOT NULL`]], [col("r", "tunnelId"), input.searchVisibleTunnelIds, col("t", "entryHostId"), [`COALESCE(${col("r", "forwardGroupId")}, 0) = 0`, `COALESCE(${col("r", "tunnelId")}, 0) <> 0`, `${col("t", "id")} IS NOT NULL`]], [col("r", "hostId"), input.searchVisibleHostIds, col("r", "hostId"), [`COALESCE(${col("r", "forwardGroupId")}, 0) = 0`, `COALESCE(${col("r", "tunnelId")}, 0) = 0`]]] as const) {
        const sub: string[] = [...base]; if (vis !== undefined) { const ids = normIds(vis); if (!ids.length) continue; const l = inList(ids); sub.push(`${root} IN ${l.sql}`); ps.push(...l.params); }
        sub.push(`${entry} = ?`); ps.push(eh); cs.push(`(${sub.join(" AND ")})`);
      }
      conds.push(cs.length ? `(${cs.join(" OR ")})` : "1 = 0"); params.push(...ps);
    }
  }
  const resId = posInt(input.resourceId), resType = input.resourceType || null;
  if (ctrl.includeResource !== false && resType) {
    if (!["local", "tunnel", "chain", "group"].includes(resType)) conds.push("1 = 0");
    else if (!resId) { conds.push(`${categorySql} = ?`); params.push(resType); }
    else if (resType === "tunnel") { conds.push(`(${col("r", "tunnelId")} = ? AND COALESCE(${col("r", "forwardGroupId")}, 0) = 0)`); params.push(resId); }
    else { const mode = resType === "local" ? "port" : resType === "chain" ? "chain" : "failover", gm = col("g", "groupMode"); conds.push(`(${col("r", "forwardGroupId")} = ? AND ${mode === "failover" ? `(${gm} = 'failover' OR ${gm} IS NULL OR ${gm} NOT IN ('port', 'chain', 'entry', 'exit'))` : `${gm} = ?`})`); params.push(resId, ...(mode !== "failover" ? [mode] : [])); }
  }
  const likeDisj = (groups: Array<[string, string[]]>, pat: string) => { const cs: string[] = [], ps: any[] = []; for (const [a, cols] of groups) for (const c of cols) { cs.push(`LOWER(COALESCE(${col(a, c)}, '')) LIKE ? ESCAPE '!'`); ps.push(pat); } return { cs, ps }; };
  const pushScoped = (cs: string[], ps: any[], idExpr: string, vis: number[] | undefined, sc: string[], sp: any[]) => {
    if (!sc.length) return;
    if (vis === undefined) { cs.push(`(${sc.join(" OR ")})`); ps.push(...sp); return; }
    const ids = normIds(vis); if (!ids.length) return; const l = inList(ids); cs.push(`(${idExpr} IN ${l.sql} AND (${sc.join(" OR ")}))`); ps.push(...l.params, ...sp);
  };
  for (const token of ctrl.includeSearch !== false ? searchTokens(input.search) : []) {
    const pat = likePattern(token);
    const { cs: tc, ps: tp } = likeDisj([["r", ["name", "forwardType", "protocol", "gostMode", "gostRelayHost", "targetIp", "protocolBlockReason", "failoverStrategy", "failoverTargets"]], ["u", ["username", "name", "email", "displayRemark"]]], pat);
    const grp = likeDisj([["g", ["name", "remark", "groupType", "groupMode", "forwardType", "domain", "recordType", "targetIp", "lastDdnsValue", "lastStatus", "lastMessage"]]], pat);
    const tun = likeDisj([["t", ["name", "mode", "protocolVersion", "networkType", "connectHost", "certDomain"]]], pat);
    const eg = likeDisj([["eg", ["name", "remark", "domain"]]], pat), dh = likeDisj([["dh", ["name", "ip", "ipv4", "ipv6", "entryIp", "tunnelEntryIp"]]], pat);
    const mem = likeDisj([["gm", ["connectHost"]], ["mh", ["name", "ip", "ipv4", "ipv6"]], ["mt", ["name", "mode", "connectHost"]], ["meh", ["name", "ip"]], ["mxh", ["name", "ip"]]], pat);
    pushScoped(tc, tp, col("g", "id"), input.searchVisibleForwardGroupIds, grp.cs, grp.ps);
    pushScoped(tc, tp, col("t", "id"), input.searchVisibleTunnelIds, tun.cs, tun.ps);
    pushScoped(tc, tp, col("g", "id"), input.searchVisibleForwardGroupIds, [`EXISTS (SELECT 1 FROM ${q("forward_groups")} eg WHERE ${col("eg", "id")} = ${col("g", "entryGroupId")} AND (${eg.cs.join(" OR ")}))`], eg.ps);
    const dhC: string[] = [], dhP: any[] = [];
    if (input.searchVisibleHostIds === undefined && input.searchVisibleTunnelIds === undefined) dhC.push(`${col("dh", "id")} IN (${col("r", "hostId")}, ${col("t", "entryHostId")}, ${col("t", "exitHostId")})`);
    else {
      const hIds = normIds(input.searchVisibleHostIds), tIds = normIds(input.searchVisibleTunnelIds);
      if (hIds.length) { const vh = inList(hIds); dhC.push(`(${col("g", "id")} IS NULL AND ${col("t", "id")} IS NULL AND ${col("r", "hostId")} IN ${vh.sql} AND ${col("dh", "id")} = ${col("r", "hostId")})`); dhP.push(...vh.params); }
      if (tIds.length) { const vt = inList(tIds); dhC.push(`(${col("t", "id")} IN ${vt.sql} AND ${col("dh", "id")} IN (${col("t", "entryHostId")}, ${col("t", "exitHostId")}))`); dhP.push(...vt.params); }
    }
    if (dhC.length) { tc.push(`EXISTS (SELECT 1 FROM ${q("hosts")} dh WHERE (${dhC.join(" OR ")}) AND (${dh.cs.join(" OR ")}))`); tp.push(...dhP, ...dh.ps); }
    pushScoped(tc, tp, col("g", "id"), input.searchVisibleForwardGroupIds, [`EXISTS (SELECT 1 FROM ${q("forward_group_members")} gm LEFT JOIN ${q("hosts")} mh ON ${col("mh", "id")} = ${col("gm", "hostId")} LEFT JOIN ${q("tunnels")} mt ON ${col("mt", "id")} = ${col("gm", "tunnelId")} LEFT JOIN ${q("hosts")} meh ON ${col("meh", "id")} = ${col("mt", "entryHostId")} LEFT JOIN ${q("hosts")} mxh ON ${col("mxh", "id")} = ${col("mt", "exitHostId")} WHERE ${col("gm", "groupId")} = ${col("g", "id")} AND (${mem.cs.join(" OR ")}))`], mem.ps);
    const num = validInt32Token(token);
    if (num) {
      const isPort = num <= 65535;
      for (const c of ["id", "hostId", "userId", ...(isPort ? ["sourcePort", "targetPort", "gostRelayPort"] : []), "tunnelId", "forwardGroupId"]) { tc.push(`${col("r", c)} = ?`); tp.push(num); }
      const gNum = ["id", ...(isPort ? ["sourcePort", "targetPort"] : [])].map((c) => `${col("g", c)} = ?`), tNum = ["id", ...(isPort ? ["listenPort", "mimicPort"] : [])].map((c) => `${col("t", c)} = ?`);
      pushScoped(tc, tp, col("g", "id"), input.searchVisibleForwardGroupIds, gNum, gNum.map(() => num));
      pushScoped(tc, tp, col("t", "id"), input.searchVisibleTunnelIds, tNum, tNum.map(() => num));
    }
    for (const [cat, labels] of [["local", "端口转发 本地转发 local port"], ["tunnel", "隧道转发 tunnel"], ["chain", "转发链 端口转发链 chain"], ["group", "转发组 group"]] as const) if (labels.toLowerCase().includes(token)) { tc.push(`${categorySql} = ?`); tp.push(cat); }
    conds.push(`(${tc.join(" OR ")})`); params.push(...tp);
  }
  if (ctrl.includeCategory !== false && input.category !== "all") { conds.push(`${categorySql} = ?`); params.push(input.category); }
  return { fromSql: `FROM ${q("forward_rules")} r LEFT JOIN ${q("forward_groups")} g ON ${col("g", "id")} = ${col("r", "forwardGroupId")} LEFT JOIN ${q("tunnels")} t ON ${col("t", "id")} = ${col("r", "tunnelId")} LEFT JOIN ${q("users")} u ON ${col("u", "id")} = ${col("r", "userId")}`, whereSql: conds.join(" AND "), params, categorySql };
}
export async function getForwardRulesByIds(ruleIds: number[]): Promise<Array<typeof forwardRules.$inferSelect>> { const db = await getDb(); return db ? chunkedQuery(uniquePositiveIds(ruleIds), (c) => db.select().from(forwardRules).where(inArray(forwardRules.id, c))) : []; }
export async function getForwardRuleTrafficContextsByIds(ruleIds: number[]) {
  const db = await getDb(), ids = uniquePositiveIds(ruleIds); if (!db || !ids.length) return [];
  const rows = await chunkedQuery<number, any>(ids, (c) => db.select({ id: forwardRules.id, hostId: forwardRules.hostId, name: forwardRules.name, sourcePort: forwardRules.sourcePort, tunnelId: forwardRules.tunnelId, forwardGroupId: forwardRules.forwardGroupId, forwardGroupRuleId: forwardRules.forwardGroupRuleId, forwardGroupMemberId: forwardRules.forwardGroupMemberId, userId: forwardRules.userId, isEnabled: forwardRules.isEnabled, isRunning: forwardRules.isRunning, pendingDelete: forwardRules.pendingDelete, trafficLimit: forwardRules.trafficLimit, quotaUsedIn: forwardRules.quotaUsedIn, adminManaged: forwardRules.adminManaged, rateLimitMbps: forwardRules.rateLimitMbps, expiresAt: forwardRules.expiresAt, ruleLimitReason: forwardRules.ruleLimitReason, trafficTunnelId: tunnels.id, trafficTunnelName: tunnels.name, trafficTunnelEntryHostId: tunnels.entryHostId, trafficTunnelEntryGroupId: tunnels.entryGroupId, trafficTunnelExitHostId: tunnels.exitHostId, trafficTunnelMode: tunnels.mode, trafficTunnelMultiplier: tunnels.trafficMultiplier, trafficTunnelLoadBalanceEnabled: tunnels.loadBalanceEnabled, trafficTunnelLoadBalanceStrategy: tunnels.loadBalanceStrategy, trafficGroupId: forwardGroups.id, trafficGroupName: forwardGroups.name, trafficGroupMode: forwardGroups.groupMode, trafficGroupMultiplier: forwardGroups.trafficMultiplier }).from(forwardRules).leftJoin(tunnels, eq(tunnels.id, forwardRules.tunnelId)).leftJoin(forwardGroups, eq(forwardGroups.id, forwardRules.forwardGroupId)).where(inArray(forwardRules.id, c)));
  const parentById = new Map((await chunkedQuery<number, any>(uniquePositiveIds(rows.map((r) => r.forwardGroupRuleId)), (c) => db.select({ id: forwardRules.id, userId: forwardRules.userId, name: forwardRules.name, sourcePort: forwardRules.sourcePort, groupId: forwardRules.forwardGroupId, isTemplate: forwardRules.isForwardGroupTemplate }).from(forwardRules).where(inArray(forwardRules.id, c)))).map((p) => [Number(p.id), { userId: Number(p.userId), name: String(p.name || ""), sourcePort: Number(p.sourcePort), groupId: posInt(p.groupId), isTemplate: rowBool(p.isTemplate) }]));
  const membersByGroup = groupByNum(await chunkedQuery<number, any>(uniquePositiveIds(rows.map((r) => r.trafficGroupId)), (c) => db.select({ id: forwardGroupMembers.id, groupId: forwardGroupMembers.groupId, hostId: forwardGroupMembers.hostId, isEnabled: forwardGroupMembers.isEnabled, priority: forwardGroupMembers.priority }).from(forwardGroupMembers).where(and(inArray(forwardGroupMembers.groupId, c), eq(forwardGroupMembers.isEnabled, true)))), (m) => posInt(m.groupId));
  for (const list of membersByGroup.values()) list.sort((a, b) => Number(a.priority) - Number(b.priority));
  return rows.map((r) => {
    const p = parentById.get(posInt(r.forwardGroupRuleId)), matchP = !!p?.isTemplate && p.groupId > 0 && p.groupId === posInt(r.forwardGroupId);
    return {
      logicalRuleName: matchP ? p.name : r.name,
      rule: { id: r.id, name: r.name, sourcePort: r.sourcePort, quotaSourcePort: matchP ? p.sourcePort : r.sourcePort, hostId: r.hostId, tunnelId: r.tunnelId, forwardGroupId: r.forwardGroupId, forwardGroupRuleId: r.forwardGroupRuleId, forwardGroupMemberId: r.forwardGroupMemberId, userId: matchP ? p.userId : Number(r.userId), isEnabled: r.isEnabled, isRunning: r.isRunning, pendingDelete: r.pendingDelete, trafficLimit: r.trafficLimit, quotaUsedIn: r.quotaUsedIn, adminManaged: r.adminManaged, rateLimitMbps: r.rateLimitMbps, expiresAt: r.expiresAt, ruleLimitReason: r.ruleLimitReason },
      tunnel: posInt(r.trafficTunnelId) ? { id: r.trafficTunnelId, name: r.trafficTunnelName || "", entryHostId: r.trafficTunnelEntryHostId, entryGroupId: r.trafficTunnelEntryGroupId, exitHostId: r.trafficTunnelExitHostId, mode: r.trafficTunnelMode, trafficMultiplier: r.trafficTunnelMultiplier, loadBalanceEnabled: r.trafficTunnelLoadBalanceEnabled, loadBalanceStrategy: r.trafficTunnelLoadBalanceStrategy } : null,
      group: posInt(r.trafficGroupId) ? { id: r.trafficGroupId, name: r.trafficGroupName || "", groupMode: r.trafficGroupMode, trafficMultiplier: r.trafficGroupMultiplier, members: membersByGroup.get(Number(r.trafficGroupId)) || [] } : null,
    };
  });
}
async function queryRuleTotals(f: { fromSql: string; whereSql: string; params: any[] }) {
  const [row] = await queryRaw<{ totalItems: number; activeItems: number }>(`SELECT COUNT(*) AS ${q("totalItems")}, COALESCE(SUM(CASE WHEN ${col("r", "isEnabled")} = ${boolLiteral(true)} THEN 1 ELSE 0 END), 0) AS ${q("activeItems")} ${f.fromSql} WHERE ${f.whereSql}`, f.params);
  return { totalItems: Number(row?.totalItems || 0), activeItems: Number(row?.activeItems || 0) };
}
export async function getForwardRulesPage(input: ForwardRuleListQuery) {
  if (!await getDb()) return { ...pageResult([], 0, input), scopeTotalItems: 0, activeItems: 0, categoryCounts: emptyCounts() };
  const scopeF = buildFilter(input, { includeEntryHost: false, includeSearch: false, includeCategory: false }), catF = buildFilter(input, { includeCategory: false, includeResource: false }), filt = buildFilter(input);
  const [scopeRows, totals, catRows] = await Promise.all([queryRaw<{ n: number }>(`SELECT COUNT(*) AS ${q("n")} ${scopeF.fromSql} WHERE ${scopeF.whereSql}`, scopeF.params), queryRuleTotals(filt), queryRaw<{ category: string; count: number }>(`SELECT ${catF.categorySql} AS ${q("category")}, COUNT(*) AS ${q("count")} ${catF.fromSql} WHERE ${catF.whereSql} GROUP BY ${catF.categorySql}`, catF.params)]);
  const win = pageWindowForTotal(input, totals.totalItems);
  const ids = totals.totalItems > 0 ? uniquePositiveIds((await queryRaw<{ id: number }>(`SELECT ${col("r", "id")} AS ${q("id")} ${filt.fromSql} WHERE ${filt.whereSql} ORDER BY ${input.category === "all" ? `${filt.categorySql} ASC, ` : ""}${col("r", "sortOrder")} ASC, ${col("r", "createdAt")} DESC, ${col("r", "id")} DESC LIMIT ? OFFSET ?`, [...filt.params, win.pageSize, win.offset])).map((r) => r.id)) : [];
  const byId = new Map((await getForwardRulesByIds(ids)).map((r: any) => [Number(r.id), r])), categoryCounts = emptyCounts();
  for (const r of catRows) { const c = String(r.category || "") as ForwardRuleSortCategory; if (c in categoryCounts) categoryCounts[c] = Number(r.count || 0); }
  categoryCounts.all = categoryCounts.local + categoryCounts.tunnel + categoryCounts.chain + categoryCounts.group;
  return { ...pageResult(ids.map((id) => byId.get(id)).filter(Boolean), totals.totalItems, win), scopeTotalItems: Number(scopeRows[0]?.n || 0), activeItems: totals.activeItems, categoryCounts };
}
export async function getForwardRuleSummarySelection(input: ForwardRuleListQuery) {
  const filt = buildFilter(input), [totals, idRows] = await Promise.all([queryRuleTotals(filt), queryRaw<{ id: number }>(`SELECT ${col("r", "id")} AS ${q("id")} ${filt.fromSql} WHERE ${filt.whereSql}`, filt.params)]);
  return { ...totals, ruleIds: uniquePositiveIds(idRows.map((r) => r.id)) };
}
export const getForwardRulesForUserSync = async (userId: number) => { const db = await getDb(); return db ? db.select().from(forwardRules).where(and(eq(forwardRules.userId, userId), notPendingSql(), sql`COALESCE(${forwardRules.isForwardGroupTemplate}, ${sqlBool(false)}) = ${sqlBool(false)}`)).orderBy(sql`${forwardRules.sortOrder} ASC`, ...ruleOrder) : []; };
export async function getForwardRulesForAgent(hostId?: number) {
  const db = await getDb(); if (!db) return [];
  const conds: any[] = [sql`COALESCE(${forwardRules.isForwardGroupTemplate}, ${sqlBool(false)}) = ${sqlBool(false)}`, sql`(COALESCE(${forwardRules.pendingDelete}, ${sqlBool(false)}) = ${sqlBool(false)} OR ${forwardRules.isRunning} = ${sqlBool(true)})`];
  if (hostId) conds.push(sql`(${forwardRules.hostId} = ${hostId} OR ${forwardRules.tunnelId} IN (SELECT ${tunnels.id} FROM ${tunnels} WHERE ${tunnels.entryGroupId} IN (SELECT ${forwardGroups.id} FROM ${forwardGroups} INNER JOIN ${forwardGroupMembers} ON ${forwardGroupMembers.groupId} = ${forwardGroups.id} WHERE ${forwardGroups.groupMode} = 'entry' AND ${forwardGroups.isEnabled} = ${sqlBool(true)} AND ${forwardGroupMembers.memberType} = 'host' AND ${forwardGroupMembers.hostId} = ${hostId} AND ${forwardGroupMembers.isEnabled} = ${sqlBool(true)})))`);
  return db.select().from(forwardRules).where(and(...conds)).orderBy(...ruleOrder);
}
export async function repairConflictingProtocolPortRules() {
  const db = await getDb(); if (!db) return [];
  const rows = await db.select().from(forwardRules).where(and(sql`COALESCE(${forwardRules.isForwardGroupTemplate}, ${sqlBool(false)}) = ${sqlBool(false)}`, eq(forwardRules.isEnabled, true), notPendingSql())).orderBy(forwardRules.hostId, forwardRules.sourcePort, forwardRules.id);
  const byPort = new Map<string, any[]>(), repaired: Array<{ keptRuleId: number; disabledRuleId: number; hostId: number; sourcePort: number }> = [];
  for (const r of rows as any[]) { const k = `${Number(r.hostId)}:${Number(r.sourcePort)}`; (byPort.get(k) || (byPort.set(k, []), byPort.get(k)!)).push(r); }
  for (const items of byPort.values()) if (items.length > 1) {
    const [kept, ...dups] = items.sort((a, b) => Number(a.id) - Number(b.id));
    for (const dup of dups) {
      await db.update(forwardRules).set({ isEnabled: false, isRunning: false, protocolBlockReason: `同一主机端口只能由一条规则管理；与规则 #${kept.id} 冲突，请合并为 TCP + UDP 后重新启用`, updatedAt: nowDate() } as any).where(eq(forwardRules.id, Number(dup.id)));
      repaired.push({ keptRuleId: Number(kept.id), disabledRuleId: Number(dup.id), hostId: Number(dup.hostId), sourcePort: Number(dup.sourcePort) });
    }
  }
  if (repaired.length) touchTopology();
  return repaired;
}
export type IncompatibleLegacyForwardConfig = {
  kind: "tunnel" | "rule";
  id: number;
  name: string;
  hostId?: number;
  tunnelId?: number | null;
  engine: TunnelEngine | ForwardType;
  modeOrType: string;
  isEnabled: boolean;
  strategy?: string;
  candidateCount: number;
  reason: string;
};
export async function listIncompatibleLegacyForwardConfigs(): Promise<IncompatibleLegacyForwardConfig[]> {
  const db = await getDb(); if (!db) return [];
  const [allTunnels, allExtraExits, allRules] = await Promise.all([
    db.select().from(tunnels),
    db.select().from(tunnelExitNodes),
    db.select().from(forwardRules).where(notPendingSql()),
  ]);
  const extraByTid = groupByNum((allExtraExits as any[]).filter((n) => rowBool(n?.isEnabled, true) && posInt(n?.hostId) > 0), (n) => posInt(n?.tunnelId));
  const tunnelById = new Map<number, any>((allTunnels as any[]).map((t) => [posInt(t.id), t]));
  const out: IncompatibleLegacyForwardConfig[] = [];
  for (const t of allTunnels as any[]) {
    if (isReverseTunnel(t)) continue;
    const tid = posInt(t.id), engine = getTunnelEngineByMode(t.mode), strat = String(t.loadBalanceStrategy || "round_robin");
    const exitIds = uniquePositiveIds([posInt(t.exitHostId), ...(extraByTid.get(tid) || []).map((n: any) => posInt(n.hostId))]);
    const multiExitActive = rowBool(t.loadBalanceEnabled) && exitGroupUsesMultipleExits(strat) && exitIds.length > 1;
    if (multiExitActive && !isLoadBalanceStrategySupported(engine, strat)) {
      out.push({ kind: "tunnel", id: tid, name: String(t.name || `隧道 #${tid}`), engine, modeOrType: String(t.mode || ""), isEnabled: rowBool(t.isEnabled, true), strategy: strat, candidateCount: exitIds.length, reason: `${engine} engine does not support load-balance strategy "${strat}"` });
    }
    if (engine === "justforward" && multiExitActive && exitIds.length > JUSTFORWARD_MAX_BACKENDS_PER_RULE) {
      out.push({ kind: "tunnel", id: tid, name: String(t.name || `隧道 #${tid}`), engine, modeOrType: String(t.mode || ""), isEnabled: rowBool(t.isEnabled, true), strategy: strat, candidateCount: exitIds.length, reason: `JustForward tunnel exceeds ${JUSTFORWARD_MAX_BACKENDS_PER_RULE} exit hosts (${exitIds.length})` });
    }
  }
  const inspectRuleTargets = (r: any): { count: number; error?: string } => {
    const seen = new Set<string>();
    const add = (ip: unknown, port: unknown) => { const h = String(ip || "").trim().replace(/^\[(.*)\]$/, "$1"), p = Math.floor(Number(port || 0)); if (h && p >= 1 && p <= 65535) seen.add(`${h}:${p}`); };
    add(r.targetIp, r.targetPort);
    if (rowBool(r.failoverEnabled)) {
      const parsed = parseRuleFailoverTargetsStrict(r.failoverTargets);
      if (!parsed.ok) return { count: seen.size, error: parsed.error };
      for (const x of parsed.targets) add(x.targetIp, x.targetPort);
    }
    return { count: seen.size };
  };
  for (const r of allRules as any[]) {
    if (posInt(r.forwardGroupRuleId) > 0) continue;
    const rid = posInt(r.id), tid = posInt(r.tunnelId), tun = tid > 0 ? tunnelById.get(tid) : null;
    const engine: TunnelEngine | null = tun ? getTunnelEngineByMode(tun.mode) : (r.forwardType === "gost" || r.forwardType === "realm" || r.forwardType === "justforward" ? r.forwardType : null);
    const { count, error: targetErr } = inspectRuleTargets(r), strat = String(r.failoverStrategy || "fallback");
    const modeOrType = tun ? String(tun.mode || "") : String(r.forwardType || "");
    if (targetErr) {
      out.push({ kind: "rule", id: rid, name: String(r.name || `规则 #${rid}`), hostId: posInt(r.hostId), tunnelId: tid || null, engine: engine ?? (String(r.forwardType || "iptables") as ForwardType), modeOrType, isEnabled: rowBool(r.isEnabled, true), strategy: strat, candidateCount: count, reason: targetErr });
      continue;
    }
    if (!engine) continue;
    if (rowBool(r.failoverEnabled) && count > 1 && !isLoadBalanceStrategySupported(engine, strat)) {
      out.push({ kind: "rule", id: rid, name: String(r.name || `规则 #${rid}`), hostId: posInt(r.hostId), tunnelId: tid || null, engine, modeOrType, isEnabled: rowBool(r.isEnabled, true), strategy: strat, candidateCount: count, reason: `${engine} engine does not support load-balance strategy "${strat}"` });
    }
    if (tun && rowBool(r.failoverEnabled) && count > 1 && isTunnelRuleMultiTargetIpHashUnsupported({ tunnelMode: tun.mode, protocol: r.protocol, failoverEnabled: true, failoverStrategy: strat })) {
      out.push({ kind: "rule", id: rid, name: String(r.name || `规则 #${rid}`), hostId: posInt(r.hostId), tunnelId: tid || null, engine, modeOrType, isEnabled: rowBool(r.isEnabled, true), strategy: strat, candidateCount: count, reason: `${engine} tunnel UDP cannot preserve original client IP at exit for multi-target ip_hash` });
    }
    if (engine === "justforward" && count > JUSTFORWARD_MAX_BACKENDS_PER_RULE) {
      out.push({ kind: "rule", id: rid, name: String(r.name || `规则 #${rid}`), hostId: posInt(r.hostId), tunnelId: tid || null, engine, modeOrType, isEnabled: rowBool(r.isEnabled, true), strategy: strat, candidateCount: count, reason: `JustForward rule exceeds ${JUSTFORWARD_MAX_BACKENDS_PER_RULE} targets (${count})` });
    }
  }
  return out;
}
export async function reportIncompatibleLegacyForwardConfigs(): Promise<IncompatibleLegacyForwardConfig[]> {
  const items = await listIncompatibleLegacyForwardConfigs();
  if (items.length) {
    console.warn(`[CompatAudit] Found ${items.length} incompatible legacy forwarding config(s) requiring explicit admin update, disable, or delete:`);
    for (const it of items) console.warn(`[CompatAudit]   ${it.kind}#${it.id} (${it.name}) enabled=${it.isEnabled} engine=${it.engine} mode=${it.modeOrType} candidates=${it.candidateCount}: ${it.reason}`);
  }
  return items;
}
const selectRulesWhere = async (where: any) => { const db = await getDb(); return db ? db.select().from(forwardRules).where(where).orderBy(...ruleOrder) : []; };
export const getForwardRuleById = async (id: number) => { const db = await getDb(); return db ? (await db.select().from(forwardRules).where(eq(forwardRules.id, id)).limit(1))[0] : undefined; };
export const getForwardRulesByTunnel = (tunnelId: number) => selectRulesWhere(eq(forwardRules.tunnelId, tunnelId));
export const getForwardRulesByTunnelIds = async (tunnelIds: number[]): Promise<Array<typeof forwardRules.$inferSelect>> => { const ids = uniquePositiveIds(tunnelIds), db = ids.length ? await getDb() : null; return db ? chunkedQuery(ids, (c) => db.select().from(forwardRules).where(inArray(forwardRules.tunnelId, c)).orderBy(...ruleOrder)) : []; };
export const getForwardGroupTemplateRules = (groupId: number) => selectRulesWhere(and(eq(forwardRules.forwardGroupId, groupId), sql`COALESCE(${forwardRules.isForwardGroupTemplate}, ${sqlBool(false)}) = ${sqlBool(true)}`, notPendingSql()));
export const getForwardGroupChildRules = (groupId: number) => selectRulesWhere(and(eq(forwardRules.forwardGroupId, groupId), sql`${forwardRules.forwardGroupRuleId} IS NOT NULL`));
export const getForwardGroupChildRulesForTemplate = (templateRuleId: number) => selectRulesWhere(eq(forwardRules.forwardGroupRuleId, templateRuleId));
export const getForwardGroupChildRulesForMember = (memberId: number) => selectRulesWhere(and(eq(forwardRules.forwardGroupMemberId, memberId), notPendingSql()));
const assertIntegerPorts = (data: Record<string, unknown>) => { for (const f of PORT_FIELDS) { const v = data[f]; if (v != null && (!Number.isInteger(Number(v)) || Number(v) < 0 || Number(v) > 65535)) throw new Error(`端口必须是 0-65535 之间的整数：${f}`); } };
export async function createForwardRule(rule: InsertForwardRule) {
  await requireDb(); const payload = { ...(rule as any) }; assertIntegerPorts(payload);
  if (payload.sortOrder === undefined && !payload.forwardGroupRuleId && !payload.forwardGroupMemberId) payload.sortOrder = await nextSortOrder(posInt(payload.userId), payload);
  const id = await withDatabaseTransaction(() => insertAndGetId("forward_rules", payload)); touchTopology();
  const created = await getForwardRuleById(id).catch(() => undefined); await invalidateRuleDash(created);
  await recordConfigAuditEvent({ resourceType: "forward_rule", resourceId: id, hostId: posInt((created as any)?.hostId), action: "create", after: created });
  return id;
}
export async function reorderForwardRules(category: ForwardRuleSortCategory, ids: number[], userId?: number, startIndex = 0) {
  await requireDb(); const ordered = parseOrderedIds(ids);
  const rows = await chunkedQuery(ordered, (c) => { const l = inList(c); return queryRaw<any>(`SELECT ${col("r", "id")} AS ${q("id")}, ${col("r", "tunnelId")} AS ${q("tunnelId")}, ${col("r", "forwardGroupId")} AS ${q("forwardGroupId")}, ${col("g", "groupMode")} AS ${q("groupMode")} FROM ${q("forward_rules")} r LEFT JOIN ${q("forward_groups")} g ON ${col("g", "id")} = ${col("r", "forwardGroupId")} WHERE ${col("r", "id")} IN ${l.sql} AND ${col("r", "pendingDelete")} = ? AND ${col("r", "forwardGroupRuleId")} IS NULL AND ${col("r", "id")} NOT IN (SELECT ${q("ruleId")} FROM ${q("forward_group_members")} WHERE ${q("ruleId")} IS NOT NULL)${userId ? ` AND ${col("r", "userId")} = ?` : ""}`, [...l.params, boolValue(false), ...(userId ? [userId] : [])]); }, 400);
  if (rows.length !== ordered.length) throw new Error("排序中包含不存在或无权访问的规则");
  if (rows.some((r: any) => modeCat(String(r?.groupMode || "").toLowerCase(), posInt(r?.forwardGroupId), posInt(r?.tunnelId)) !== category)) throw new Error("排序规则类型不一致");
  await writeSortOrder("forward_rules", ordered, startIndex);
}
export async function updateForwardRule(id: number, data: Partial<InsertForwardRule>) {
  const db = await getDb(); if (!db) return;
  assertIntegerPorts(data as Record<string, unknown>);
  const audit = shouldAuditConfigPatch(data as any), before = audit ? await getForwardRuleById(id).catch(() => undefined) : undefined;
  const save = () => db.update(forwardRules).set({ ...data, updatedAt: nowDate() }).where(eq(forwardRules.id, id));
  const stockKeys = ["userId", "hostId", "tunnelId", "forwardGroupId", "forwardGroupRuleId", "forwardGroupMemberId", "pendingDelete"] as const;
  if (stockKeys.some((k) => Object.hasOwn(data, k))) {
    await withDatabaseTransaction(async () => {
      const expected = await getForwardRuleById(id); if (!expected) return;
      const [cur] = await queryRaw<any>(`SELECT * FROM ${q("forward_rules")} WHERE ${q("id")} = ?${getDatabaseKind() === "sqlite" ? "" : " FOR UPDATE"}`, [id]);
      if (!cur || stockKeys.some((k) => Number(cur[k] || 0) !== Number((expected as any)[k] || 0))) throw new Error("规则已变更，请刷新后重试");
      return save();
    });
  } else await save();
  touchTopology(); if (audit) await auditRuleChange(id, before);
}
export async function resetForwardRulesForUserSync(userId: number) { const db = await getDb(); if (db) { await db.update(forwardRules).set({ isRunning: false, updatedAt: nowDate() }).where(and(eq(forwardRules.userId, userId), eq(forwardRules.isEnabled, true), eq(forwardRules.pendingDelete, false), eq(forwardRules.isForwardGroupTemplate, false))); touchTopology(); } }
export async function markForwardRulePendingDelete(id: number, audit = false) {
  await withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) return; const before = await getForwardRuleById(id).catch(() => undefined);
    await db.delete(forwardRuleTunnelExits).where(eq(forwardRuleTunnelExits.ruleId, id));
    await db.update(forwardRules).set({ isEnabled: false, isRunning: audit ? false : sql`CASE WHEN COALESCE(${forwardRules.isForwardGroupTemplate}, ${sqlBool(false)}) = ${sqlBool(true)} THEN ${sqlBool(false)} ELSE ${sqlBool(true)} END`, pendingDelete: true, updatedAt: nowDate() } as any).where(audit ? eq(forwardRules.id, id) : and(eq(forwardRules.id, id), eq(forwardRules.pendingDelete, false)));
    touchTopology(); await invalidateRuleDash(before);
    if (audit && before) await recordConfigAuditEvent({ resourceType: "forward_rule", resourceId: id, hostId: posInt((before as any).hostId), action: "delete", before });
  });
}
export async function settlePendingForwardGroupTemplates(hostId?: number) {
  if (!await getDb()) return;
  if (rawAffectedRows(await executeRaw(`UPDATE ${q("forward_rules")} SET ${q("isRunning")} = ?, ${q("updatedAt")} = ? WHERE ${q("isForwardGroupTemplate")} = ? AND ${q("pendingDelete")} = ? AND ${q("isRunning")} = ?${hostId ? ` AND ${q("hostId")} = ?` : ""}`, [boolValue(false), nowSec(), boolValue(true), boolValue(true), boolValue(true), ...(hostId ? [hostId] : [])])) > 0) touchTopology(hostId);
}
export async function finalizeForwardRuleDelete(id: number) {
  return withDatabaseTransaction(async () => {
    const db = await getDb(), before = db ? await getForwardRuleById(id) : undefined; if (!db || !before?.pendingDelete) return;
    if ((await queryRaw<{ id: number }>(`SELECT ${col("ch", "id")} AS ${q("id")} FROM ${q("forward_rules")} ch WHERE ${col("ch", "id")} = ? AND ${activePortGroupParentSql("ch")} LIMIT 1`, [id])).length) {
      await db.update(forwardRules).set({ isRunning: false, updatedAt: nowDate() }).where(eq(forwardRules.id, id)); touchTopology(); return;
    }
    await db.delete(forwardRuleTunnelExits).where(eq(forwardRuleTunnelExits.ruleId, id));
    await executeRaw(`DELETE FROM ${q("resource_traffic_baselines")} WHERE ${q("ruleId")} = ?`, [id]);
    await db.update(forwardGroupMembers).set({ ruleId: null, updatedAt: nowDate() } as any).where(eq(forwardGroupMembers.ruleId, id));
    await db.delete(forwardRules).where(and(eq(forwardRules.id, id), eq(forwardRules.pendingDelete, true)));
    touchTopology();
  });
}
export async function purgeSettledPendingForwardRuleDeletes() {
  const db = await getDb(); if (!db) return 0;
  await settlePendingForwardGroupTemplates();
  const ids = uniquePositiveIds(((await db.select({ id: forwardRules.id }).from(forwardRules).where(and(eq(forwardRules.pendingDelete, true), eq(forwardRules.isRunning, false), sql.raw(`NOT ${activePortGroupParentSql(q("forward_rules"))}`)))) as any[]).map((r) => r?.id));
  for (const id of ids) await finalizeForwardRuleDelete(id);
  return ids.length;
}
export async function markOrphanedForwardGroupTemplatesPendingDelete(hostId?: number) {
  const db = await getDb(); if (!db) return 0;
  const tpls = await db.select({ id: forwardRules.id }).from(forwardRules).where(and(eq(forwardRules.isForwardGroupTemplate, true), eq(forwardRules.pendingDelete, false), sql`(${forwardRules.forwardGroupId} IS NULL OR NOT EXISTS (SELECT 1 FROM ${forwardGroups} WHERE ${forwardGroups.id} = ${forwardRules.forwardGroupId}))`, ...(hostId ? [eq(forwardRules.hostId, hostId)] : [])));
  let count = 0;
  for (const id of uniquePositiveIds((tpls as any[]).map((t) => t.id))) {
    await withKeyedTaskLock(`rule:${id}`, async () => {
      const cur = (await db.select({ id: forwardRules.id, forwardGroupId: forwardRules.forwardGroupId, isForwardGroupTemplate: forwardRules.isForwardGroupTemplate, pendingDelete: forwardRules.pendingDelete }).from(forwardRules).where(eq(forwardRules.id, id)).limit(1))[0] as any;
      if (!cur || boolValue(cur.pendingDelete) || !boolValue(cur.isForwardGroupTemplate)) return;
      if (posInt(cur.forwardGroupId) && (await db.select({ id: forwardGroups.id }).from(forwardGroups).where(eq(forwardGroups.id, posInt(cur.forwardGroupId))).limit(1)).length) return;
      if ((await db.select({ pendingDelete: forwardRules.pendingDelete }).from(forwardRules).where(eq(forwardRules.forwardGroupRuleId, id)) as any[]).some((c) => !boolValue(c.pendingDelete))) return;
      await markForwardRulePendingDelete(id, true); count++;
    });
  }
  return count;
}
export async function toggleForwardRule(id: number, isEnabled: boolean) {
  const db = await getDb(); if (!db) return; const before = await getForwardRuleById(id).catch(() => undefined);
  await db.update(forwardRules).set({ isEnabled, disabledByTunnel: false, disabledByGroup: false, disabledByUser: false, ...(isEnabled ? { isRunning: false, protocolBlockReason: null } : {}), updatedAt: nowDate() } as any).where(eq(forwardRules.id, id));
  touchTopology(); await auditRuleChange(id, before);
}
export async function updateRuleRunningStatus(id: number, isRunning: boolean, runtimeDiagnostic?: string | null) {
  const db = await getDb(); if (!db) return; const rule = await getForwardRuleById(id);
  if (rule && (rule as any).pendingDelete && !isRunning) { await finalizeForwardRuleDelete(id); return; }
  await db.update(forwardRules).set({ isRunning, ...(runtimeDiagnostic !== undefined ? { runtimeDiagnostic } : {}), updatedAt: nowDate() }).where(eq(forwardRules.id, id));
}
export async function updateRulesRunningStatusBatch(ids: number[], isRunning: boolean) {
  const db = await getDb(), ruleIds = uniquePositiveIds(ids); if (!db || !ruleIds.length) return 0; const updatedAt = nowDate(); let activeIds = ruleIds;
  if (!isRunning) {
    const pendingSet = new Set((await chunkedQuery(ruleIds, (c) => db.select({ id: forwardRules.id }).from(forwardRules).where(and(inArray(forwardRules.id, c), eq(forwardRules.pendingDelete, true))), 400)).map((r: any) => Number(r.id)));
    for (const pid of pendingSet) await finalizeForwardRuleDelete(pid);
    activeIds = ruleIds.filter((id) => !pendingSet.has(id));
  }
  for (const c of inChunks(activeIds, 400)) await db.update(forwardRules).set({ isRunning, updatedAt }).where(inArray(forwardRules.id, c));
  return ruleIds.length;
}
export async function markForwardRulesNotRunning(ids: number[]) {
  const db = await getDb(), ruleIds = uniquePositiveIds(ids); if (!db || !ruleIds.length) return 0;
  for (const c of inChunks(ruleIds, 400)) await db.update(forwardRules).set({ isRunning: false, updatedAt: nowDate() }).where(inArray(forwardRules.id, c));
  touchTopology(); return ruleIds.length;
}
export async function disableForwardRulesOutsideHostPortRange(hostId: number, policySource?: PortPolicySource | null, reason?: string) {
  const id = posInt(hostId), policy = portPolicyFrom(policySource); if (!id || !portPolicyHasRestriction(policy)) return 0;
  const ids = uniquePositiveIds((await getForwardRulesForAgent(id)).filter((r: any) => posInt(r?.sourcePort) > 0 && !isPortAllowedByPolicy(Number(r.sourcePort), policy)).map((r: any) => r.id));
  if (!ids.length) return 0;
  const msg = String(reason || `入口端口不在当前主机允许范围 ${describePortPolicy(policy)} 内，请修改端口后再启用。`).slice(0, 300), now = nowSec();
  for (const c of inChunks(ids, 400)) await executeRaw(`UPDATE ${q("forward_rules")} SET ${q("isEnabled")} = ?, ${q("isRunning")} = ?, ${q("protocolBlockReason")} = ?, ${q("updatedAt")} = ? WHERE ${q("id")} IN ${inList(c).sql}`, [boolValue(false), boolValue(false), msg, now, ...c]);
  touchTopology(id); return ids.length;
}
export const SELF_TEST_TIMEOUT_SECONDS = 8, SELF_TEST_MAX_LIFETIME_SECONDS = 90, FORWARD_TUNNEL_LATENCY_WAIT_MS = 18_000;
const RUNTIME_SELF_TEST_KINDS = new Set(["tunnel", "tunnel-hop", "forward-via-tunnel", "forward-via-tunnel-entry", "forward-chain"]);
export const selfTestTimeoutSeconds = (meta: { kind?: string; runtimeDependent?: boolean } | null | undefined) => meta && RUNTIME_SELF_TEST_KINDS.has(String(meta.kind || "")) && !(meta.kind === "forward-chain" && meta.runtimeDependent === false) ? 45 : SELF_TEST_TIMEOUT_SECONDS;
export class SelfTestSweepActivity {
  private activeUntilMs: number;
  private readonly listeners = new Set<() => void>();
  constructor(private readonly now: () => number = Date.now, startActive = false) { this.activeUntilMs = startActive ? this.now() + 94_000 : 0; }
  markActive() { this.activeUntilMs = Math.max(this.activeUntilMs, this.now() + 94_000); for (const l of this.listeners) l(); }
  shouldSweep() { return this.now() < this.activeUntilMs; }
  onActive(listener: () => void) { this.listeners.add(listener); return () => this.listeners.delete(listener); }
}
export const selfTestSweepActivity = new SelfTestSweepActivity();
export function startSelfTestSweepTimer(runSweep: () => void | Promise<void>, options: { activity?: SelfTestSweepActivity; intervalMs?: number; timers?: { setTimeout: (cb: () => void | Promise<void>, delayMs: number) => any; clearTimeout: (handle: any) => void } } = {}) {
  const activity = options.activity || selfTestSweepActivity, intervalMs = options.intervalMs || 2_000, timers = options.timers || { setTimeout: (cb, ms) => setTimeout(cb, ms), clearTimeout: (h) => clearTimeout(h) };
  let timer: any = null, running = false, stopped = false;
  const tick = AsyncResource.bind(async () => { timer = null; if (stopped || !activity.shouldSweep()) return; running = true; try { await runSweep(); } catch (e) { console.error("[SelfTestSweep] Sweep failed:", e instanceof Error ? e.message : String(e)); } finally { running = false; arm(); } }, "JustForwardSelfTestSweep");
  const arm = () => { if (stopped || timer || running || !activity.shouldSweep()) return; timer = timers.setTimeout(tick, intervalMs); timer?.unref?.(); };
  const unsub = activity.onActive(arm); arm();
  return () => { stopped = true; unsub(); if (timer) timers.clearTimeout(timer); timer = null; };
}
const batchStatus = (pending: boolean, ok: boolean, rows: any[]) => pending ? "running" : ok ? "success" : rows.some((r) => r.status === "timeout") ? "timeout" : "failed";
function buildPortEntrySelfTestResult(rows: any[]) {
  if (!rows.length) return undefined;
  const details = rows.map((r) => { const req = parseJsonObject(r.requestMessage), ok = r.status === "success" && Number(r.latencyMs) > 0; return { ...req, fromHostId: Number(r.hostId), routeLabel: `${req.sourceLabel} -> ${req.targetLabel}`, hopIndex: 0, hopCount: 1, pending: isProbeRowPending(r), success: ok, latencyMs: ok ? Number(r.latencyMs) : null, message: probeRowOutcomeMessage(r) }; });
  const pending = details.some((d) => d.pending), avail = details.filter((d) => d.success), totalLatencyMs = avail.length ? Math.max(...avail.map((d) => Number(d.latencyMs || 0))) : null;
  return { ...rows[rows.length - 1], status: batchStatus(pending, avail.length > 0, rows), latencyMs: totalLatencyMs, listenOk: avail.length > 0, targetReachable: avail.length > 0, forwardOk: avail.length > 0, message: structuredLinkTestMessage({ kind: "port-entry-summary", groupId: details[0].groupId, details, totalLatencyMs, message: pending ? `入口探测中：${details.filter((d) => !d.pending).length}/${details.length}` : `入口探测完成：${avail.length}/${details.length} 个入口可用` }) };
}
export function buildRuleTunnelProbeResult(rows: any[]) {
  if (!rows.length) return undefined;
  const details = rows.map((r) => { const req = parseJsonObject(r.requestMessage), ok = r.status === "success" && Number(r.latencyMs) > 0, rawLatencyMs = ok ? Number(r.latencyMs) : null; return { ...req, ...(Object.prototype.hasOwnProperty.call(req, "fromHostId") ? { fromHostId: req.fromHostId } : {}), pending: isProbeRowPending(r), success: ok, latencyMs: rawLatencyMs, rawLatencyMs, message: probeRowOutcomeMessage(r) }; });
  const byKey = new Map<string, (typeof details)[number]>(), cumByKey = new Map<string, number | null>();
  for (const d of details) if (typeof d.edgeKey === "string" && d.edgeKey && !byKey.has(d.edgeKey)) byKey.set(d.edgeKey, d);
  const getCum = (edgeKey: string, vis: Set<string>): number | null => {
    if (!edgeKey || vis.has(edgeKey)) return null;
    if (cumByKey.has(edgeKey)) return cumByKey.get(edgeKey) ?? null;
    const d = byKey.get(edgeKey), raw = typeof d?.rawLatencyMs === "number" && Number.isFinite(d.rawLatencyMs) ? d.rawLatencyMs : null;
    if (!d?.success || raw === null) { cumByKey.set(edgeKey, null); return null; }
    vis.add(edgeKey);
    if (d.dnatPassthrough === true && Array.isArray(d.nextEdgeKeys) && d.nextEdgeKeys.length) {
      const ds = d.nextEdgeKeys.map((k: unknown) => (typeof k === "string" ? getCum(k, vis) : null)).filter((v: number | null): v is number => typeof v === "number" && Number.isFinite(v));
      if (ds.length) d.latencyMs = Math.max(0, raw - Math.max(...ds));
    }
    vis.delete(edgeKey); cumByKey.set(edgeKey, raw); return raw;
  };
  for (const d of details) { if (typeof d.edgeKey === "string" && d.edgeKey) getCum(d.edgeKey, new Set()); delete (d as any).rawLatencyMs; }
  const pending = details.some((d) => d.pending), summary = aggregateManualTunnelProbes(details);
  return { ...rows[rows.length - 1], status: batchStatus(pending, summary.success, rows), latencyMs: summary.latencyMs, listenOk: summary.success, targetReachable: summary.success, forwardOk: summary.success, message: structuredLinkTestMessage({ kind: "forward-via-tunnel", tunnelId: Number(details[0].tunnelId), totalLatencyMs: summary.latencyMs, details, message: pending ? `链路探测中：${details.filter((d) => !d.pending).length}/${rows.length}` : summary.success ? `隧道整体链路测试成功（${summary.available}/${summary.total} 路可用）` : "隧道整体链路测试失败，请查看分段详情" }) };
}
const dispatchTimeout = (row: any) => { try { return selfTestTimeoutSeconds(JSON.parse(row.requestMessage ?? row.message ?? "null")); } catch { return SELF_TEST_TIMEOUT_SECONDS; } };
export async function createForwardTest(data: InsertForwardTest) {
  await requireDb(); const id = await insertAndGetId("forward_tests", { ...data, requestMessage: data.requestMessage ?? data.message } as any);
  selfTestSweepActivity.markActive();
  const hid = posInt((data as any)?.hostId);
  if (hid && String((data as any)?.status || "pending") !== "failed") { agentHeartbeatGate.clear(hid); bumpTopologyEpoch(hid); }
  return id;
}
export async function hasActiveForwardTests() { return !!(await getDb()) && (await queryRaw<{ id: number }>(`SELECT ${q("id")} FROM ${q("forward_tests")} WHERE ${q("status")} IN ('pending', 'running') LIMIT 1`)).length > 0; }
export async function getPendingForwardTestsByHost(hostId: number, leaseSeconds = 30) {
  const now = nowSec(), cutoff = Math.floor((Date.now() - Math.max(1, leaseSeconds) * 1000) / 1000);
  const rows = await queryRaw<any>(`SELECT * FROM ${q("forward_tests")} WHERE ${q("hostId")} = ? AND ${q("createdAt")} >= ? AND (${q("status")} = 'pending' OR (${q("status")} = 'running' AND ${q("updatedAt")} < ?)) ORDER BY ${q("createdAt")} ASC, ${q("id")} ASC`, [hostId, now - SELF_TEST_MAX_LIFETIME_SECONDS, cutoff]);
  return rows.filter((r) => r.status !== "running" || rowEpochSec(r.firstDispatchedAt ?? r.updatedAt) >= now - dispatchTimeout(r));
}
export async function markForwardTestRunning(id: number, leaseSeconds = 30) {
  if (!await getDb()) return false;
  const now = nowSec(), cutoff = Math.floor((Date.now() - Math.max(1, leaseSeconds) * 1000) / 1000), [row] = await queryRaw<any>(`SELECT * FROM ${q("forward_tests")} WHERE ${q("id")} = ?`, [id]);
  if (!row) return false;
  const d = nowDate(), claimed = rawAffectedRows(await executeRaw(`UPDATE ${q("forward_tests")} SET ${q("firstDispatchedAt")} = COALESCE(${q("firstDispatchedAt")}, CASE WHEN ${q("status")} = 'running' THEN ${q("updatedAt")} ELSE ? END), ${q("status")} = 'running', ${q("updatedAt")} = ? WHERE ${q("id")} = ? AND ${q("createdAt")} >= ? AND (${q("status")} = 'pending' OR (${q("status")} = 'running' AND ${q("updatedAt")} < ? AND COALESCE(${q("firstDispatchedAt")}, ${q("updatedAt")}) >= ?))`, [d, d, id, now - SELF_TEST_MAX_LIFETIME_SECONDS, cutoff, now - dispatchTimeout(row)])) > 0;
  if (claimed) selfTestSweepActivity.markActive();
  return claimed;
}
export async function updateForwardTestResult(id: number, data: { status: "success" | "failed" | "timeout"; listenOk?: boolean; targetReachable?: boolean; forwardOk?: boolean; latencyMs?: number | null; message?: string | null }) { const db = await getDb(); if (db) await db.update(forwardTests).set({ ...data, updatedAt: nowDate() } as any).where(eq(forwardTests.id, id)); }
export async function completeForwardTestIfActive(id: number, data: Parameters<typeof updateForwardTestResult>[1]) { return rawAffectedRows(await executeRaw(`UPDATE ${q("forward_tests")} SET ${q("status")} = ?, ${q("listenOk")} = ?, ${q("targetReachable")} = ?, ${q("forwardOk")} = ?, ${q("latencyMs")} = ?, ${q("message")} = ?, ${q("updatedAt")} = ? WHERE ${q("id")} = ? AND ${q("status")} IN ('pending', 'running')`, [data.status, data.listenOk ?? false, data.targetReachable ?? false, data.forwardOk ?? false, data.latencyMs ?? null, data.message ?? null, nowDate(), id])) > 0; }
export async function getLatestTunnelLatency(tunnelId: number) { const db = await getDb(); return db ? (await db.select().from(tunnelLatencyStats).where(and(eq(tunnelLatencyStats.tunnelId, tunnelId), or(isNull(tunnelLatencyStats.seriesKey), eq(tunnelLatencyStats.seriesKey, ""), eq(tunnelLatencyStats.seriesKey, "total")))).orderBy(desc(tunnelLatencyStats.id)).limit(1))[0] : undefined; }
export async function getLatestForwardTest(ruleId: number, options: { includeActive?: boolean } = {}) {
  if (!await getDb()) return undefined;
  const tbl = q("forward_tests"), rCol = q("ruleId"), sCol = q("status"), idCol = q("id"), uCol = q("updatedAt"), cCol = q("createdAt"), mCol = q("message");
  const [newest] = await queryRaw<any>(`SELECT ${q("batchId")} FROM ${tbl} WHERE ${rCol} = ? ORDER BY ${cCol} DESC, ${idCol} DESC LIMIT 1`, [ruleId]), batchId = String(newest?.batchId || "");
  if (/^(rt|pe|fc)-/.test(batchId)) { const rows = await queryRaw<any>(`SELECT * FROM ${tbl} WHERE ${q("batchId")} = ? ORDER BY ${idCol}`, [batchId]); return batchId.startsWith("pe-") ? buildPortEntrySelfTestResult(rows) : batchId.startsWith("fc-") ? buildForwardChainProbeResult(rows) : buildRuleTunnelProbeResult(rows); }
  if (options.includeActive !== false) { const p = (await queryRaw<any>(`SELECT * FROM ${tbl} WHERE ${rCol} = ? AND ${sCol} IN ('pending', 'running') ORDER BY ${uCol} DESC, ${cCol} DESC, ${idCol} DESC LIMIT 1`, [ruleId]))[0]; if (p) return p; }
  return (await queryRaw<any>(`SELECT * FROM ${tbl} WHERE ${rCol} = ? AND ${sCol} IN ('success', 'failed', 'timeout') ORDER BY ${uCol} DESC, CASE WHEN ${mCol} LIKE '%forward-chain-hop-summary%' OR ${mCol} LIKE '%"kind":"forward-via-tunnel"%' THEN 0 ELSE 1 END, ${cCol} DESC, ${idCol} DESC LIMIT 1`, [ruleId]))[0];
}
export async function getActiveForwardTestByRule(ruleId: number, maxAgeSeconds = 30) {
  if (!await getDb() || !Number.isInteger(ruleId) || ruleId <= 0) return null;
  const [first] = await queryRaw<{ id: number; batchId: string | null }>(`SELECT ${q("id")} AS ${q("id")}, ${q("batchId")} AS ${q("batchId")} FROM ${q("forward_tests")} WHERE ${q("ruleId")} = ? AND ${q("status")} IN ('pending', 'running') AND ${q("createdAt")} >= ? ORDER BY ${q("createdAt")} DESC, ${q("id")} ASC LIMIT 1`, [ruleId, nowSec() - Math.max(1, Math.floor(maxAgeSeconds))]);
  if (!first) return null;
  const batchId = String(first.batchId || ""); if (!batchId) return { id: Number(first.id), queued: 1 };
  const [cnt] = await queryRaw<{ c: number }>(`SELECT COUNT(*) AS ${q("c")} FROM ${q("forward_tests")} WHERE ${q("batchId")} = ?`, [batchId]);
  return { id: Number(first.id), queued: Math.max(1, Number(cnt?.c || 1)) };
}
export const getForwardTestById = async (id: number) => { const db = await getDb(); return db ? (await db.select().from(forwardTests).where(eq(forwardTests.id, id)).limit(1))[0] : undefined; };
export const cleanOldForwardTests = (retainHours = 72) => deleteExpiredHistoryRows("forward_tests", "updatedAt", Math.floor((Date.now() - retainHours * 3_600_000) / 1000));
const rootRuleId = (r: any) => Number(r.forwardGroupRuleId || r.id);
async function loadRuleTotals(ruleIds: number[]) {
  const totals = new Map<number, { bytesIn: number; bytesOut: number }>();
  if (!ruleIds.length) return totals;
  for (const r of await getTrafficCounterSummaryByRule({ ruleIds, includeLatency: false })) { const t = totals.get(r.ruleId) || { bytesIn: 0, bytesOut: 0 }; t.bytesIn += Number(r.bytesIn) || 0; t.bytesOut += Number(r.bytesOut) || 0; totals.set(r.ruleId, t); }
  return totals;
}
export async function getRuleLimitPolicies(ids?: number[]): Promise<any[]> {
  const conn = await getDb(); if (!conn || (ids && !ids.length)) return [];
  const base = and(eq(forwardRules.pendingDelete, false), or(isNull(forwardRules.forwardGroupRuleId), eq(forwardRules.forwardGroupRuleId, 0)));
  if (!ids) return conn.select().from(forwardRules).where(and(base, or(gt(forwardRules.trafficLimit, 0), isNotNull(forwardRules.expiresAt), isNotNull(forwardRules.ruleLimitReason))));
  const rows: any[] = [];
  for (const c of inChunks(uniquePositiveIds(ids), 400)) rows.push(...await conn.select().from(forwardRules).where(and(base, inArray(forwardRules.id, c))));
  return rows;
}
async function reasonsForPolicies(policies: any[]) {
  const qIds = policies.filter((r) => isAdminManagedRule(r) && r.quotaUsedIn == null).map((r) => Number(r.id)), totals = await loadRuleTotals(qIds);
  if (qIds.length) {
    const conn = await getDb();
    if (conn) for (const id of qIds) { const t = totals.get(id) || { bytesIn: 0, bytesOut: 0 }; await conn.update(forwardRules).set({ quotaUsedIn: t.bytesIn, quotaUsedOut: t.bytesOut }).where(and(eq(forwardRules.id, id), isNull(forwardRules.quotaUsedIn))); }
    for (const p of await getRuleLimitPolicies(qIds)) totals.set(Number(p.id), { bytesIn: Number(p.quotaUsedIn) || 0, bytesOut: Number(p.quotaUsedOut) || 0 });
  }
  return new Map(policies.map((r) => [Number(r.id), ruleLimitReason(r, totals.get(Number(r.id)) || { bytesIn: Number(r.quotaUsedIn) || 0, bytesOut: Number(r.quotaUsedOut) || 0 })]));
}
export async function recordRuleQuotaTraffic(items: TrafficStatBatchItem[], contexts: Map<number, any>) {
  const deltas = new Map<number, { bytesIn: number; bytesOut: number }>();
  for (const item of items) {
    const r = contexts.get(Number(item.stat.ruleId))?.rule;
    if (!r || (!Number(r.forwardGroupRuleId) && !isAdminManagedRule(r) && r.quotaUsedIn == null)) continue;
    const id = rootRuleId(r), d = deltas.get(id) || { bytesIn: 0, bytesOut: 0 };
    d.bytesIn += Math.max(0, Number(item.stat.bytesIn) || 0); d.bytesOut += Math.max(0, Number(item.stat.bytesOut) || 0); deltas.set(id, d);
  }
  if (!deltas.size) return;
  const policies = (await getRuleLimitPolicies([...deltas.keys()])).filter((r) => isAdminManagedRule(r) || r.quotaUsedIn != null);
  const totals = await loadRuleTotals(policies.filter((r) => r.quotaUsedIn == null).map((r) => Number(r.id)));
  for (const p of policies) {
    const id = Number(p.id), d = deltas.get(id)!, t = totals.get(id) || d;
    await executeRaw(`UPDATE ${q("forward_rules")} SET ${q("quotaUsedIn")} = COALESCE(${q("quotaUsedIn")}, ?) + ?, ${q("quotaUsedOut")} = COALESCE(${q("quotaUsedOut")}, ?) + ? WHERE ${q("id")} = ?`, [Math.max(0, t.bytesIn - d.bytesIn), d.bytesIn, Math.max(0, t.bytesOut - d.bytesOut), d.bytesOut, id]);
  }
}
export async function resetRuleQuotaCounters(ids: number[]) {
  const conn = await getDb(); if (!conn || !ids.length) return;
  for (const c of inChunks(uniquePositiveIds(ids), 400)) await conn.update(forwardRules).set({ quotaUsedIn: 0, quotaUsedOut: 0 }).where(and(inArray(forwardRules.id, c), or(isNotNull(forwardRules.quotaUsedIn), gt(forwardRules.trafficLimit, 0))));
}
export async function applyRuleLimitsForRuntime<T extends Record<string, any>>(rules: T[]): Promise<T[]> {
  if (!rules.length) return rules;
  const policies = [...rules.filter((r) => !Number(r.forwardGroupRuleId)), ...await getRuleLimitPolicies([...new Set(rules.filter((r) => Number(r.forwardGroupRuleId) > 0).map(rootRuleId))])];
  const byId = new Map<number, any>(policies.map((r) => [Number(r.id), r])), reasons = await reasonsForPolicies(policies);
  return rules.map((r) => {
    const p = byId.get(rootRuleId(r)); if (!p) return r; const reason = reasons.get(Number(p.id));
    return !reason && !Number(r.forwardGroupRuleId) && !r.ruleLimitReason ? r : { ...r, rateLimitMbps: p.rateLimitMbps, expiresAt: p.expiresAt, trafficLimit: p.trafficLimit, trafficMode: p.trafficMode, ruleLimitReason: reason, ...(reason ? { isEnabled: false, resourceAccessDenied: true } : {}) };
  });
}
async function refreshRuleLimitAgents(policy: any) {
  const rows = [policy, ...await getForwardGroupChildRulesForTemplate(Number(policy.id))], hosts = new Set<number>(uniquePositiveIds(rows.map((r) => r.hostId)));
  for (const tid of uniquePositiveIds(rows.map((r) => r.tunnelId))) { const t = await getTunnelById(tid); if (t) for (const hid of await resolveTunnelAffectedHostIds(t)) hosts.add(hid); }
  for (const id of hosts) pushAgentRefresh(id, "rule-limits-changed", { urgent: true });
}
export async function reconcileRuleLimitsWithStrictIds(ids?: number[], forceRefresh = false): Promise<Set<number>> {
  if (ids?.length === 0) return new Set();
  return withKeyedTaskLock("rule-limits-reconcile", async () => {
    const candidates = await getRuleLimitPolicies(ids);
    if (!forceRefresh && !candidates.some((r) => Number(r.trafficLimit) > 0 || r.expiresAt || r.ruleLimitReason)) return new Set();
    const changed = await withDatabaseTransaction(async () => {
      const policies = await getRuleLimitPolicies(ids), reasons = await reasonsForPolicies(policies), conn = await getDb(), refresh: any[] = [], transitions: Array<{ id: number; reason: string | null }> = [];
      if (!conn) return { policies, refresh, transitions };
      for (const p of policies) {
        const reason = reasons.get(Number(p.id)) || null, diff = (p.ruleLimitReason || null) !== reason;
        if (diff) { await conn.update(forwardRules).set({ ruleLimitReason: reason }).where(eq(forwardRules.id, p.id)); transitions.push({ id: Number(p.id), reason }); }
        if (diff || forceRefresh) refresh.push(p);
      }
      return { policies, refresh, transitions };
    });
    for (const t of changed.transitions) console.info(`[RuleLimits] rule=${t.id} state=${t.reason || "available"}`);
    for (const p of changed.refresh) await refreshRuleLimitAgents(p);
    return new Set(changed.policies.filter((p) => Number(p.trafficLimit) > 0).map((p) => Number(p.id)));
  });
}
export const reconcileRuleLimits = async (ids?: number[], forceRefresh = false) => (await reconcileRuleLimitsWithStrictIds(ids, forceRefresh)).size > 0;
