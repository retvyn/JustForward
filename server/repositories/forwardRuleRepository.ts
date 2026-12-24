import { and, asc, desc, eq, inArray, sql } from "drizzle-orm";
import { forwardGroupMembers, forwardGroups, forwardRuleTrafficCounters, forwardRuleTunnelExits, forwardRules, forwardTests, type InsertForwardRule, tcpingStats, tunnels } from "../../drizzle/schema";
import { afterDatabaseCommit, executeRaw, getDatabaseKind, getDb, insertAndGetId, nowDate, queryRaw, rawAffectedRows, withDatabaseTransaction } from "../dbRuntime";
import { boolLiteral, boolValue, inList, quoteIdentifier as q } from "../dbCompat";
import { describePortPolicy, isPortAllowedByPolicy, portPolicyFrom, portPolicyHasRestriction, type PortPolicySource } from "../portPolicy";
import { chunkedQuery, groupByNum, inChunks, likePattern, nowSec, posInt, rowBool, searchTokens, sqlBool, sqlPlaceholders, touchTopology, uniquePositiveIds, validInt32Token } from "./repositoryUtils";
import { pageResult, pageWindowForTotal, type PageRequest } from "../../shared/pagination";
import { recordConfigAuditEvent, shouldAuditConfigPatch } from "../configAudit";
import { withKeyedTaskLock } from "../keyedTaskLock";
import { dashboardSummaries } from "../backgroundSummaryCache";

export type ForwardRuleSortCategory = "local" | "tunnel" | "chain" | "group";
export type ForwardRuleListCategory = "all" | ForwardRuleSortCategory;
export type ForwardRuleResourceType = ForwardRuleSortCategory;
export type ForwardRuleListQuery = PageRequest & {
  ownerUserId?: number; searchVisibleHostIds?: number[]; searchVisibleTunnelIds?: number[]; searchVisibleForwardGroupIds?: number[];
  entryHostId?: number | null; resourceType?: ForwardRuleResourceType | null; resourceId?: number | null; category: ForwardRuleListCategory; search?: string;
};
type FilterControls = { includeEntryHost?: boolean; includeResource?: boolean; includeSearch?: boolean; includeCategory?: boolean };

const col = (a: string, c: string) => `${a}.${q(c)}`;
const normIds = (v: unknown[] | undefined) => uniquePositiveIds((v || []).map((x) => Math.floor(Number(x))));
const PORT_FIELDS = ["sourcePort", "targetPort", "gostRelayPort", "tunnelExitPort", "udpOverTcpPort"] as const;
const emptyCounts = () => ({ all: 0, local: 0, tunnel: 0, chain: 0, group: 0 });
const modeCat = (mode: string, gid: number, tid: number): ForwardRuleSortCategory => mode === "port" ? "local" : mode === "chain" ? "chain" : gid > 0 ? "group" : tid > 0 ? "tunnel" : "local";
const catSql = (r = "r", g = "g") => `CASE WHEN ${col(g, "groupMode")} = 'port' THEN 'local' WHEN ${col(g, "groupMode")} = 'chain' THEN 'chain' WHEN ${col(r, "forwardGroupId")} IS NOT NULL AND ${col(r, "forwardGroupId")} <> 0 THEN 'group' WHEN ${col(r, "tunnelId")} IS NOT NULL AND ${col(r, "tunnelId")} <> 0 THEN 'tunnel' ELSE 'local' END`;
const listCatSql = () => `CASE WHEN ${col("g", "groupMode")} = 'port' THEN 'local' WHEN ${col("g", "groupMode")} = 'chain' THEN 'chain' WHEN ${col("g", "id")} IS NOT NULL THEN 'group' WHEN COALESCE(${col("r", "tunnelId")}, 0) <> 0 THEN 'tunnel' ELSE 'local' END`;
const entryHostSql = () => `COALESCE(CASE WHEN ${col("g", "id")} IS NOT NULL THEN (SELECT COALESCE(${col("gm_e", "hostId")}, ${col("mt_e", "entryHostId")}) FROM ${q("forward_group_members")} gm_e LEFT JOIN ${q("tunnels")} mt_e ON ${col("mt_e", "id")} = ${col("gm_e", "tunnelId")} WHERE ${col("gm_e", "groupId")} = ${col("g", "id")} AND ${col("gm_e", "isEnabled")} = ${boolLiteral(true)} AND (COALESCE(${col("gm_e", "hostId")}, 0) <> 0 OR COALESCE(${col("gm_e", "tunnelId")}, 0) <> 0) ORDER BY ${col("gm_e", "priority")} ASC, ${col("gm_e", "id")} ASC LIMIT 1) END, ${col("t", "entryHostId")}, ${col("r", "hostId")})`;
const notPendingSql = () => sql`COALESCE(${forwardRules.pendingDelete}, ${sqlBool(false)}) = ${sqlBool(false)}`;

async function invalidateRuleDash(rule: any) {
  if (!rule) return;
  const ids = [Number(rule.userId || 0)];
  if (rule.forwardGroupRuleId) { const p = await getForwardRuleById(Number(rule.forwardGroupRuleId)); if (p?.isForwardGroupTemplate && p.forwardGroupId === rule.forwardGroupId) ids.push(Number(p.userId)); }
  await afterDatabaseCommit(() => dashboardSummaries.clear(ids.filter((id) => id > 0)));
}
async function auditRuleChange(id: number, before: any) {
  if (!before) return;
  const after = await getForwardRuleById(id).catch(() => undefined);
  await invalidateRuleDash(before); await invalidateRuleDash(after);
  await recordConfigAuditEvent({ resourceType: "forward_rule", resourceId: id, hostId: Number((after as any)?.hostId || (before as any)?.hostId || 0), action: "update", before, after });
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
  const gid = Number((payload as any).forwardGroupId || 0);
  const gMode = gid > 0 ? String((await queryRaw<{ groupMode: string }>(`SELECT ${q("groupMode")} AS ${q("groupMode")} FROM ${q("forward_groups")} WHERE ${q("id")} = ? LIMIT 1`, [gid]).catch(() => []))[0]?.groupMode || "").toLowerCase() : "";
  const category = modeCat(gMode, gid, Number((payload as any).tunnelId || 0));
  const rows = await queryRaw<{ n: number }>(
    `SELECT COALESCE(MAX(${col("r", "sortOrder")}), -1) + 1 AS ${q("n")} FROM ${q("forward_rules")} r LEFT JOIN ${q("forward_groups")} g ON ${col("g", "id")} = ${col("r", "forwardGroupId")}
     WHERE ${col("r", "userId")} = ? AND ${col("r", "pendingDelete")} = ? AND ${col("r", "forwardGroupRuleId")} IS NULL
       AND ${col("r", "id")} NOT IN (SELECT ${q("ruleId")} FROM ${q("forward_group_members")} WHERE ${q("ruleId")} IS NOT NULL) AND ${catSql()} = ?`,
    [userId, boolValue(false), category],
  ).catch(() => []);
  const v = Number(rows[0]?.n || 0);
  return Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0;
}

export async function getForwardRules(userId?: number, hostId?: number) {
  const db = await getDb();
  if (!db) return [];
  return db.select().from(forwardRules).where(and(
    notPendingSql(), sql`COALESCE(${forwardRules.forwardGroupRuleId}, 0) = 0`,
    sql`${forwardRules.id} NOT IN (SELECT ${forwardGroupMembers.ruleId} FROM ${forwardGroupMembers} WHERE ${forwardGroupMembers.ruleId} IS NOT NULL)`,
    ...(userId ? [eq(forwardRules.userId, userId)] : []), ...(hostId ? [eq(forwardRules.hostId, hostId)] : []),
  )).orderBy(sql`${forwardRules.sortOrder} ASC`, desc(forwardRules.createdAt), desc(forwardRules.id));
}

function buildFilter(input: ForwardRuleListQuery, ctrl: FilterControls = {}) {
  const categorySql = listCatSql(), params: any[] = [];
  const conds = [
    `COALESCE(${col("r", "pendingDelete")}, ${boolLiteral(false)}) = ${boolLiteral(false)}`,
    `COALESCE(${col("r", "forwardGroupRuleId")}, 0) = 0`,
    `NOT EXISTS (SELECT 1 FROM ${q("forward_group_members")} lm WHERE ${col("lm", "ruleId")} = ${col("r", "id")})`,
  ];
  const ownerId = posInt(input.ownerUserId);
  if (ownerId > 0) { conds.push(`${col("r", "userId")} = ?`); params.push(ownerId); }
  if (ctrl.includeEntryHost !== false && Number(input.entryHostId || 0) > 0) {
    const eh = Number(input.entryHostId);
    if (input.searchVisibleHostIds === undefined && input.searchVisibleTunnelIds === undefined && input.searchVisibleForwardGroupIds === undefined) {
      conds.push(`${entryHostSql()} = ?`); params.push(eh);
    } else {
      const cs: string[] = [], ps: any[] = [];
      for (const [root, vis, entry, base] of [
        [col("r", "forwardGroupId"), input.searchVisibleForwardGroupIds, entryHostSql(), [`COALESCE(${col("r", "forwardGroupId")}, 0) <> 0`, `${col("g", "id")} IS NOT NULL`]],
        [col("r", "tunnelId"), input.searchVisibleTunnelIds, col("t", "entryHostId"), [`COALESCE(${col("r", "forwardGroupId")}, 0) = 0`, `COALESCE(${col("r", "tunnelId")}, 0) <> 0`, `${col("t", "id")} IS NOT NULL`]],
        [col("r", "hostId"), input.searchVisibleHostIds, col("r", "hostId"), [`COALESCE(${col("r", "forwardGroupId")}, 0) = 0`, `COALESCE(${col("r", "tunnelId")}, 0) = 0`]],
      ] as const) {
        const sub: string[] = [...base];
        if (vis !== undefined) { const ids = normIds(vis); if (!ids.length) continue; const l = inList(ids); sub.push(`${root} IN ${l.sql}`); ps.push(...l.params); }
        sub.push(`${entry} = ?`); ps.push(eh); cs.push(`(${sub.join(" AND ")})`);
      }
      conds.push(cs.length ? `(${cs.join(" OR ")})` : "1 = 0"); params.push(...ps);
    }
  }
  const resId = posInt(input.resourceId), resType = input.resourceType || null;
  if (ctrl.includeResource !== false && resType) {
    if (!["local", "tunnel", "chain", "group"].includes(resType)) conds.push("1 = 0");
    else if (resId <= 0) { conds.push(`${categorySql} = ?`); params.push(resType); }
    else if (resType === "tunnel") { conds.push(`(${col("r", "tunnelId")} = ? AND COALESCE(${col("r", "forwardGroupId")}, 0) = 0)`); params.push(resId); }
    else {
      const mode = resType === "local" ? "port" : resType === "chain" ? "chain" : "failover", gm = col("g", "groupMode");
      conds.push(`(${col("r", "forwardGroupId")} = ? AND ${mode === "failover" ? `(${gm} = 'failover' OR ${gm} IS NULL OR ${gm} NOT IN ('port', 'chain', 'entry', 'exit'))` : `${gm} = ?`})`);
      params.push(resId, ...(mode !== "failover" ? [mode] : []));
    }
  }
  const likeDisj = (groups: Array<[string, string[]]>, pat: string) => {
    const cs: string[] = [], ps: any[] = [];
    for (const [a, cols] of groups) for (const c of cols) { cs.push(`LOWER(COALESCE(${col(a, c)}, '')) LIKE ? ESCAPE '!'`); ps.push(pat); }
    return { cs, ps };
  };
  const pushScoped = (cs: string[], ps: any[], idExpr: string, vis: number[] | undefined, sc: string[], sp: any[]) => {
    if (!sc.length) return;
    if (vis === undefined) { cs.push(`(${sc.join(" OR ")})`); ps.push(...sp); return; }
    const ids = normIds(vis);
    if (!ids.length) return;
    const l = inList(ids); cs.push(`(${idExpr} IN ${l.sql} AND (${sc.join(" OR ")}))`); ps.push(...l.params, ...sp);
  };
  for (const token of ctrl.includeSearch !== false ? searchTokens(input.search) : []) {
    const pat = likePattern(token);
    const { cs: tc, ps: tp } = likeDisj([["r", ["name", "forwardType", "protocol", "gostMode", "gostRelayHost", "targetIp", "protocolBlockReason", "failoverStrategy", "failoverTargets"]], ["u", ["username", "name", "email", "displayRemark"]]], pat);
    const grp = likeDisj([["g", ["name", "remark", "groupType", "groupMode", "forwardType", "domain", "recordType", "targetIp", "lastDdnsValue", "lastStatus", "lastMessage"]]], pat);
    const tun = likeDisj([["t", ["name", "mode", "protocolVersion", "networkType", "connectHost", "certDomain"]]], pat);
    const eg = likeDisj([["eg", ["name", "remark", "domain"]]], pat);
    const dh = likeDisj([["dh", ["name", "ip", "ipv4", "ipv6", "entryIp", "tunnelEntryIp"]]], pat);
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
      const gNum = ["id", ...(isPort ? ["sourcePort", "targetPort"] : [])].map((c) => `${col("g", c)} = ?`);
      const tNum = ["id", ...(isPort ? ["listenPort", "mimicPort"] : [])].map((c) => `${col("t", c)} = ?`);
      pushScoped(tc, tp, col("g", "id"), input.searchVisibleForwardGroupIds, gNum, gNum.map(() => num));
      pushScoped(tc, tp, col("t", "id"), input.searchVisibleTunnelIds, tNum, tNum.map(() => num));
    }
    for (const [cat, labels] of [["local", "端口转发 本地转发 local port"], ["tunnel", "隧道转发 tunnel"], ["chain", "转发链 端口转发链 chain"], ["group", "转发组 group"]] as const) {
      if (labels.toLowerCase().includes(token)) { tc.push(`${categorySql} = ?`); tp.push(cat); }
    }
    conds.push(`(${tc.join(" OR ")})`); params.push(...tp);
  }
  if (ctrl.includeCategory !== false && input.category !== "all") { conds.push(`${categorySql} = ?`); params.push(input.category); }
  return { fromSql: `FROM ${q("forward_rules")} r LEFT JOIN ${q("forward_groups")} g ON ${col("g", "id")} = ${col("r", "forwardGroupId")} LEFT JOIN ${q("tunnels")} t ON ${col("t", "id")} = ${col("r", "tunnelId")} LEFT JOIN ${q("users")} u ON ${col("u", "id")} = ${col("r", "userId")}`, whereSql: conds.join(" AND "), params, categorySql };
}

export async function getForwardRulesByIds(ruleIds: number[]): Promise<Array<typeof forwardRules.$inferSelect>> {
  const db = await getDb();
  return db ? chunkedQuery(uniquePositiveIds(ruleIds), (c) => db.select().from(forwardRules).where(inArray(forwardRules.id, c))) : [];
}

export async function getForwardRuleTrafficContextsByIds(ruleIds: number[]) {
  const db = await getDb(), ids = uniquePositiveIds(ruleIds);
  if (!db || !ids.length) return [];
  const rows = await chunkedQuery<number, any>(ids, (c) => db.select({
    id: forwardRules.id, hostId: forwardRules.hostId, name: forwardRules.name, sourcePort: forwardRules.sourcePort, tunnelId: forwardRules.tunnelId,
    forwardGroupId: forwardRules.forwardGroupId, forwardGroupRuleId: forwardRules.forwardGroupRuleId, forwardGroupMemberId: forwardRules.forwardGroupMemberId,
    userId: forwardRules.userId, isEnabled: forwardRules.isEnabled, isRunning: forwardRules.isRunning, pendingDelete: forwardRules.pendingDelete,
    trafficLimit: forwardRules.trafficLimit, quotaUsedIn: forwardRules.quotaUsedIn, adminManaged: forwardRules.adminManaged, rateLimitMbps: forwardRules.rateLimitMbps,
    expiresAt: forwardRules.expiresAt, ruleLimitReason: forwardRules.ruleLimitReason, trafficTunnelId: tunnels.id, trafficTunnelName: tunnels.name, trafficTunnelEntryHostId: tunnels.entryHostId,
    trafficTunnelEntryGroupId: tunnels.entryGroupId, trafficTunnelExitHostId: tunnels.exitHostId, trafficTunnelMode: tunnels.mode,
    trafficTunnelMultiplier: tunnels.trafficMultiplier, trafficTunnelLoadBalanceEnabled: tunnels.loadBalanceEnabled, trafficTunnelLoadBalanceStrategy: tunnels.loadBalanceStrategy,
    trafficGroupId: forwardGroups.id, trafficGroupName: forwardGroups.name, trafficGroupMode: forwardGroups.groupMode, trafficGroupMultiplier: forwardGroups.trafficMultiplier,
  }).from(forwardRules).leftJoin(tunnels, eq(tunnels.id, forwardRules.tunnelId)).leftJoin(forwardGroups, eq(forwardGroups.id, forwardRules.forwardGroupId)).where(inArray(forwardRules.id, c)));
  const parentRows = await chunkedQuery<number, any>(uniquePositiveIds(rows.map((r) => r.forwardGroupRuleId)), (c) =>
    db.select({ id: forwardRules.id, userId: forwardRules.userId, name: forwardRules.name, sourcePort: forwardRules.sourcePort, groupId: forwardRules.forwardGroupId, isTemplate: forwardRules.isForwardGroupTemplate }).from(forwardRules).where(inArray(forwardRules.id, c)));
  const parentById = new Map(parentRows.map((p) => [Number(p.id), { userId: Number(p.userId), name: String(p.name || ""), sourcePort: Number(p.sourcePort), groupId: Number(p.groupId || 0), isTemplate: rowBool(p.isTemplate) }]));
  const membersByGroup = groupByNum(await chunkedQuery<number, any>(uniquePositiveIds(rows.map((r) => r.trafficGroupId)), (c) =>
    db.select({ id: forwardGroupMembers.id, groupId: forwardGroupMembers.groupId, hostId: forwardGroupMembers.hostId, isEnabled: forwardGroupMembers.isEnabled, priority: forwardGroupMembers.priority })
      .from(forwardGroupMembers).where(and(inArray(forwardGroupMembers.groupId, c), eq(forwardGroupMembers.isEnabled, true)))), (m) => Number(m.groupId || 0));
  for (const list of membersByGroup.values()) list.sort((a, b) => Number(a.priority) - Number(b.priority));
  return rows.map((r) => {
    const p = parentById.get(Number(r.forwardGroupRuleId || 0)), matchP = !!p?.isTemplate && p.groupId > 0 && p.groupId === Number(r.forwardGroupId || 0);
    return {
      logicalRuleName: matchP ? p.name : r.name,
      rule: { id: r.id, name: r.name, sourcePort: r.sourcePort, quotaSourcePort: matchP ? p.sourcePort : r.sourcePort, hostId: r.hostId, tunnelId: r.tunnelId, forwardGroupId: r.forwardGroupId, forwardGroupRuleId: r.forwardGroupRuleId, forwardGroupMemberId: r.forwardGroupMemberId, userId: matchP ? p.userId : Number(r.userId), isEnabled: r.isEnabled, isRunning: r.isRunning, pendingDelete: r.pendingDelete, trafficLimit: r.trafficLimit, quotaUsedIn: r.quotaUsedIn, adminManaged: r.adminManaged, rateLimitMbps: r.rateLimitMbps, expiresAt: r.expiresAt, ruleLimitReason: r.ruleLimitReason },
      tunnel: Number(r.trafficTunnelId || 0) > 0 ? { id: r.trafficTunnelId, name: r.trafficTunnelName || "", entryHostId: r.trafficTunnelEntryHostId, entryGroupId: r.trafficTunnelEntryGroupId, exitHostId: r.trafficTunnelExitHostId, mode: r.trafficTunnelMode, trafficMultiplier: r.trafficTunnelMultiplier, loadBalanceEnabled: r.trafficTunnelLoadBalanceEnabled, loadBalanceStrategy: r.trafficTunnelLoadBalanceStrategy } : null,
      group: Number(r.trafficGroupId || 0) > 0 ? { id: r.trafficGroupId, name: r.trafficGroupName || "", groupMode: r.trafficGroupMode, trafficMultiplier: r.trafficGroupMultiplier, members: membersByGroup.get(Number(r.trafficGroupId)) || [] } : null,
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
  const [scopeRows, totals, catRows] = await Promise.all([
    queryRaw<{ n: number }>(`SELECT COUNT(*) AS ${q("n")} ${scopeF.fromSql} WHERE ${scopeF.whereSql}`, scopeF.params),
    queryRuleTotals(filt),
    queryRaw<{ category: string; count: number }>(`SELECT ${catF.categorySql} AS ${q("category")}, COUNT(*) AS ${q("count")} ${catF.fromSql} WHERE ${catF.whereSql} GROUP BY ${catF.categorySql}`, catF.params),
  ]);
  const window = pageWindowForTotal(input, totals.totalItems);
  const ids = totals.totalItems > 0 ? uniquePositiveIds((await queryRaw<{ id: number }>(`SELECT ${col("r", "id")} AS ${q("id")} ${filt.fromSql} WHERE ${filt.whereSql} ORDER BY ${input.category === "all" ? `${filt.categorySql} ASC, ` : ""}${col("r", "sortOrder")} ASC, ${col("r", "createdAt")} DESC, ${col("r", "id")} DESC LIMIT ? OFFSET ?`, [...filt.params, window.pageSize, window.offset])).map((r) => r.id)) : [];
  const byId = new Map((await getForwardRulesByIds(ids)).map((r: any) => [Number(r.id), r]));
  const categoryCounts = emptyCounts();
  for (const r of catRows) { const c = String(r.category || "") as ForwardRuleSortCategory; if (c in categoryCounts) categoryCounts[c] = Number(r.count || 0); }
  categoryCounts.all = categoryCounts.local + categoryCounts.tunnel + categoryCounts.chain + categoryCounts.group;
  return { ...pageResult(ids.map((id) => byId.get(id)).filter(Boolean), totals.totalItems, window), scopeTotalItems: Number(scopeRows[0]?.n || 0), activeItems: totals.activeItems, categoryCounts };
}

export async function getForwardRuleSummarySelection(input: ForwardRuleListQuery) {
  const filt = buildFilter(input);
  const [totals, idRows] = await Promise.all([queryRuleTotals(filt), queryRaw<{ id: number }>(`SELECT ${col("r", "id")} AS ${q("id")} ${filt.fromSql} WHERE ${filt.whereSql}`, filt.params)]);
  return { ...totals, ruleIds: uniquePositiveIds(idRows.map((r) => r.id)) };
}

export const getForwardRulesForUserSync = async (userId: number) => {
  const db = await getDb();
  return db ? db.select().from(forwardRules).where(and(eq(forwardRules.userId, userId), notPendingSql(), sql`COALESCE(${forwardRules.isForwardGroupTemplate}, ${sqlBool(false)}) = ${sqlBool(false)}`)).orderBy(sql`${forwardRules.sortOrder} ASC`, desc(forwardRules.createdAt), desc(forwardRules.id)) : [];
};

export async function getForwardRulesForAgent(hostId?: number) {
  const db = await getDb();
  if (!db) return [];
  const conds: any[] = [sql`COALESCE(${forwardRules.isForwardGroupTemplate}, ${sqlBool(false)}) = ${sqlBool(false)}`, sql`(COALESCE(${forwardRules.pendingDelete}, ${sqlBool(false)}) = ${sqlBool(false)} OR ${forwardRules.isRunning} = ${sqlBool(true)})`];
  if (hostId) conds.push(sql`(${forwardRules.hostId} = ${hostId} OR ${forwardRules.tunnelId} IN (SELECT ${tunnels.id} FROM ${tunnels} WHERE ${tunnels.entryGroupId} IN (SELECT ${forwardGroups.id} FROM ${forwardGroups} INNER JOIN ${forwardGroupMembers} ON ${forwardGroupMembers.groupId} = ${forwardGroups.id} WHERE ${forwardGroups.groupMode} = 'entry' AND ${forwardGroups.isEnabled} = ${sqlBool(true)} AND ${forwardGroupMembers.memberType} = 'host' AND ${forwardGroupMembers.hostId} = ${hostId} AND ${forwardGroupMembers.isEnabled} = ${sqlBool(true)})))`);
  return db.select().from(forwardRules).where(and(...conds)).orderBy(desc(forwardRules.createdAt), asc(forwardRules.id));
}

export async function repairConflictingProtocolPortRules() {
  const db = await getDb();
  if (!db) return [];
  const rows = await db.select().from(forwardRules).where(and(sql`COALESCE(${forwardRules.isForwardGroupTemplate}, ${sqlBool(false)}) = ${sqlBool(false)}`, eq(forwardRules.isEnabled, true), notPendingSql())).orderBy(forwardRules.hostId, forwardRules.sourcePort, forwardRules.id);
  const byPort = new Map<string, any[]>();
  for (const r of rows as any[]) { const k = `${Number(r.hostId)}:${Number(r.sourcePort)}`; const l = byPort.get(k); if (l) l.push(r); else byPort.set(k, [r]); }
  const repaired: Array<{ keptRuleId: number; disabledRuleId: number; hostId: number; sourcePort: number }> = [];
  for (const items of byPort.values()) {
    if (items.length <= 1) continue;
    const [kept, ...dups] = items.sort((a, b) => Number(a.id) - Number(b.id));
    for (const dup of dups) {
      await db.update(forwardRules).set({ isEnabled: false, isRunning: false, protocolBlockReason: `同一主机端口只能由一条规则管理；与规则 #${kept.id} 冲突，请合并为 TCP + UDP 后重新启用`, updatedAt: nowDate() } as any).where(eq(forwardRules.id, Number(dup.id)));
      repaired.push({ keptRuleId: Number(kept.id), disabledRuleId: Number(dup.id), hostId: Number(dup.hostId), sourcePort: Number(dup.sourcePort) });
    }
  }
  if (repaired.length) touchTopology();
  return repaired;
}

export const getForwardRuleById = async (id: number) => { const db = await getDb(); return db ? (await db.select().from(forwardRules).where(eq(forwardRules.id, id)).limit(1))[0] : undefined; };
export const getForwardRulesByTunnel = async (tunnelId: number) => { const db = await getDb(); return db ? db.select().from(forwardRules).where(eq(forwardRules.tunnelId, tunnelId)).orderBy(desc(forwardRules.createdAt), asc(forwardRules.id)) : []; };
export const getForwardRulesByTunnelIds = async (tunnelIds: number[]): Promise<Array<typeof forwardRules.$inferSelect>> => {
  const ids = uniquePositiveIds(tunnelIds), db = ids.length ? await getDb() : null;
  if (!db) return [];
  return chunkedQuery(ids, (c) => db.select().from(forwardRules).where(inArray(forwardRules.tunnelId, c)).orderBy(desc(forwardRules.createdAt), asc(forwardRules.id)));
};
export const getForwardGroupTemplateRules = async (groupId: number) => { const db = await getDb(); return db ? db.select().from(forwardRules).where(and(eq(forwardRules.forwardGroupId, groupId), sql`COALESCE(${forwardRules.isForwardGroupTemplate}, ${sqlBool(false)}) = ${sqlBool(true)}`, notPendingSql())).orderBy(desc(forwardRules.createdAt), asc(forwardRules.id)) : []; };
export const getForwardGroupChildRules = async (groupId: number) => { const db = await getDb(); return db ? db.select().from(forwardRules).where(and(eq(forwardRules.forwardGroupId, groupId), sql`${forwardRules.forwardGroupRuleId} IS NOT NULL`)).orderBy(desc(forwardRules.createdAt), asc(forwardRules.id)) : []; };
export const getForwardGroupChildRulesForTemplate = async (templateRuleId: number) => { const db = await getDb(); return db ? db.select().from(forwardRules).where(eq(forwardRules.forwardGroupRuleId, templateRuleId)).orderBy(desc(forwardRules.createdAt), asc(forwardRules.id)) : []; };
export const getForwardGroupChildRulesForMember = async (memberId: number) => { const db = await getDb(); return db ? db.select().from(forwardRules).where(and(eq(forwardRules.forwardGroupMemberId, memberId), notPendingSql())).orderBy(desc(forwardRules.createdAt), asc(forwardRules.id)) : []; };

export function assertIntegerForwardRulePorts(data: Record<string, unknown>) {
  for (const f of PORT_FIELDS) {
    const v = data[f];
    if (v != null && (!Number.isInteger(Number(v)) || Number(v) < 0 || Number(v) > 65535)) throw new Error(`端口必须是 0-65535 之间的整数：${f}`);
  }
}

export async function createForwardRule(rule: InsertForwardRule) {
  if (!await getDb()) throw new Error("Database not available");
  const payload = { ...(rule as any) };
  assertIntegerForwardRulePorts(payload);
  if (payload.sortOrder === undefined && !payload.forwardGroupRuleId && !payload.forwardGroupMemberId) payload.sortOrder = await nextSortOrder(Number(payload.userId || 0), payload);
  const id = await withDatabaseTransaction(() => insertAndGetId("forward_rules", payload));
  touchTopology();
  const created = await getForwardRuleById(id).catch(() => undefined);
  await invalidateRuleDash(created);
  await recordConfigAuditEvent({ resourceType: "forward_rule", resourceId: id, hostId: Number((created as any)?.hostId || 0), action: "create", after: created });
  return id;
}

export async function reorderForwardRules(category: ForwardRuleSortCategory, ids: number[], userId?: number, startIndex = 0) {
  if (!await getDb()) throw new Error("Database not available");
  const ordered = ids.map((id) => Math.floor(Number(id))).filter((id) => Number.isInteger(id) && id > 0);
  if (!ordered.length || new Set(ordered).size !== ordered.length) throw new Error("排序数据无效");
  const rows = await chunkedQuery(ordered, (c) => {
    const l = inList(c);
    return queryRaw<any>(`SELECT ${col("r", "id")} AS ${q("id")}, ${col("r", "tunnelId")} AS ${q("tunnelId")}, ${col("r", "forwardGroupId")} AS ${q("forwardGroupId")}, ${col("g", "groupMode")} AS ${q("groupMode")} FROM ${q("forward_rules")} r LEFT JOIN ${q("forward_groups")} g ON ${col("g", "id")} = ${col("r", "forwardGroupId")} WHERE ${col("r", "id")} IN ${l.sql} AND ${col("r", "pendingDelete")} = ? AND ${col("r", "forwardGroupRuleId")} IS NULL AND ${col("r", "id")} NOT IN (SELECT ${q("ruleId")} FROM ${q("forward_group_members")} WHERE ${q("ruleId")} IS NOT NULL)${userId ? ` AND ${col("r", "userId")} = ?` : ""}`, [...l.params, boolValue(false), ...(userId ? [userId] : [])]);
  }, 400);
  if (rows.length !== ordered.length) throw new Error("排序中包含不存在或无权访问的规则");
  if (rows.some((r: any) => modeCat(String(r?.groupMode || "").toLowerCase(), Number(r?.forwardGroupId || 0), Number(r?.tunnelId || 0)) !== category)) throw new Error("排序规则类型不一致");
  const base = Math.max(0, Math.floor(Number(startIndex) || 0));
  await withDatabaseTransaction(async () => { for (const [i, id] of ordered.entries()) await executeRaw(`UPDATE ${q("forward_rules")} SET ${q("sortOrder")} = ? WHERE ${q("id")} = ?`, [base + i, id]); });
}

export async function updateForwardRule(id: number, data: Partial<InsertForwardRule>) {
  if (!await getDb()) return;
  assertIntegerForwardRulePorts(data as Record<string, unknown>);
  const audit = shouldAuditConfigPatch(data as any), before = audit ? await getForwardRuleById(id).catch(() => undefined) : undefined;
  const save = async () => (await getDb())!.update(forwardRules).set({ ...data, updatedAt: nowDate() }).where(eq(forwardRules.id, id));
  const stockKeys = ["userId", "hostId", "tunnelId", "forwardGroupId", "forwardGroupRuleId", "forwardGroupMemberId", "pendingDelete"] as const;
  if (stockKeys.some((k) => Object.hasOwn(data, k))) {
    await withDatabaseTransaction(async () => {
      const expected = await getForwardRuleById(id);
      if (!expected) return;
      const [cur] = await queryRaw<any>(`SELECT * FROM ${q("forward_rules")} WHERE ${q("id")} = ?${getDatabaseKind() === "sqlite" ? "" : " FOR UPDATE"}`, [id]);
      if (!cur || stockKeys.some((k) => Number(cur[k] || 0) !== Number((expected as any)[k] || 0))) throw new Error("规则已变更，请刷新后重试");
      return save();
    });
  } else await save();
  touchTopology();
  if (audit) await auditRuleChange(id, before);
}

export async function resetForwardRulesForUserSync(userId: number) {
  const db = await getDb(); if (!db) return;
  await db.update(forwardRules).set({ isRunning: false, updatedAt: nowDate() }).where(and(eq(forwardRules.userId, userId), eq(forwardRules.isEnabled, true), eq(forwardRules.pendingDelete, false), eq(forwardRules.isForwardGroupTemplate, false)));
  touchTopology();
}
export async function deleteForwardRule(id: number) {
  await withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) return;
    const before = await getForwardRuleById(id).catch(() => undefined);
    await db.delete(forwardRuleTunnelExits).where(eq(forwardRuleTunnelExits.ruleId, id));
    await db.update(forwardRules).set({ isEnabled: false, isRunning: false, pendingDelete: true, updatedAt: nowDate() }).where(eq(forwardRules.id, id));
    touchTopology(); await invalidateRuleDash(before);
    if (before) await recordConfigAuditEvent({ resourceType: "forward_rule", resourceId: id, hostId: Number((before as any).hostId || 0), action: "delete", before });
  });
}
export async function markForwardRulePendingDelete(id: number) {
  await withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) return;
    const before = await getForwardRuleById(id).catch(() => undefined);
    await db.delete(forwardRuleTunnelExits).where(eq(forwardRuleTunnelExits.ruleId, id));
    await db.update(forwardRules).set({ isEnabled: false, isRunning: sql`CASE WHEN COALESCE(${forwardRules.isForwardGroupTemplate}, ${sqlBool(false)}) = ${sqlBool(true)} THEN ${sqlBool(false)} ELSE ${sqlBool(true)} END`, pendingDelete: true, updatedAt: nowDate() }).where(and(eq(forwardRules.id, id), eq(forwardRules.pendingDelete, false)));
    touchTopology(); await invalidateRuleDash(before);
  });
}
export async function settlePendingForwardGroupTemplates(hostId?: number) {
  if (!await getDb()) return;
  const res = await executeRaw(`UPDATE ${q("forward_rules")} SET ${q("isRunning")} = ?, ${q("updatedAt")} = ? WHERE ${q("isForwardGroupTemplate")} = ? AND ${q("pendingDelete")} = ? AND ${q("isRunning")} = ?${hostId ? ` AND ${q("hostId")} = ?` : ""}`, [boolValue(false), nowSec(), boolValue(true), boolValue(true), boolValue(true), ...(hostId ? [hostId] : [])]);
  if (rawAffectedRows(res) > 0) touchTopology(hostId);
}
export async function finalizeForwardRuleDelete(id: number) {
  return withDatabaseTransaction(async () => {
    const db = await getDb(), before = db ? await getForwardRuleById(id) : undefined;
    if (!db || !before?.pendingDelete) return;
    const retained = await queryRaw<{ id: number }>(`SELECT ${col("ch", "id")} AS ${q("id")} FROM ${q("forward_rules")} ch JOIN ${q("forward_rules")} p ON ${col("p", "id")} = ${col("ch", "forwardGroupRuleId")} JOIN ${q("forward_groups")} g ON ${col("g", "id")} = ${col("ch", "forwardGroupId")} WHERE ${col("ch", "id")} = ? AND ${col("p", "pendingDelete")} = ${boolLiteral(false)} AND ${col("p", "isForwardGroupTemplate")} = ${boolLiteral(true)} AND ${col("p", "forwardGroupId")} = ${col("g", "id")} AND ${col("g", "groupMode")} = 'port' LIMIT 1`, [id]);
    if (retained.length) { await db.update(forwardRules).set({ isRunning: false, updatedAt: nowDate() }).where(eq(forwardRules.id, id)); touchTopology(); return; }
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
  const rows = await db.select({ id: forwardRules.id }).from(forwardRules).where(and(eq(forwardRules.pendingDelete, true), eq(forwardRules.isRunning, false), sql.raw(`NOT EXISTS (SELECT 1 FROM ${q("forward_rules")} p JOIN ${q("forward_groups")} g ON ${col("g", "id")} = ${col("p", "forwardGroupId")} WHERE ${col("p", "id")} = ${q("forward_rules")}.${q("forwardGroupRuleId")} AND ${col("p", "pendingDelete")} = ${boolLiteral(false)} AND ${col("p", "isForwardGroupTemplate")} = ${boolLiteral(true)} AND ${col("g", "id")} = ${q("forward_rules")}.${q("forwardGroupId")} AND ${col("g", "groupMode")} = 'port')`)));
  const ids = uniquePositiveIds((rows as any[]).map((r) => r?.id));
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
      const gid = Number(cur.forwardGroupId || 0);
      if (gid > 0 && (await db.select({ id: forwardGroups.id }).from(forwardGroups).where(eq(forwardGroups.id, gid)).limit(1)).length) return;
      if ((await db.select({ pendingDelete: forwardRules.pendingDelete }).from(forwardRules).where(eq(forwardRules.forwardGroupRuleId, id)) as any[]).some((c) => !boolValue(c.pendingDelete))) return;
      await deleteForwardRule(id); count++;
    });
  }
  return count;
}
export async function toggleForwardRule(id: number, isEnabled: boolean) {
  const db = await getDb(); if (!db) return;
  const before = await getForwardRuleById(id).catch(() => undefined);
  await db.update(forwardRules).set({ isEnabled, disabledByTunnel: false, disabledByGroup: false, disabledByUser: false, ...(isEnabled ? { isRunning: false, protocolBlockReason: null } : {}), updatedAt: nowDate() } as any).where(eq(forwardRules.id, id));
  touchTopology(); await auditRuleChange(id, before);
}
export async function updateRuleRunningStatus(id: number, isRunning: boolean, runtimeDiagnostic?: string | null) {
  const db = await getDb(); if (!db) return;
  const rule = await getForwardRuleById(id);
  if (rule && (rule as any).pendingDelete && !isRunning) { await finalizeForwardRuleDelete(id); return; }
  await db.update(forwardRules).set({ isRunning, ...(runtimeDiagnostic !== undefined ? { runtimeDiagnostic } : {}), updatedAt: nowDate() }).where(eq(forwardRules.id, id));
}
export async function markForwardRulesNotRunning(ids: number[]) {
  const db = await getDb(), ruleIds = uniquePositiveIds(ids); if (!db || !ruleIds.length) return 0;
  const updatedAt = nowDate();
  for (const c of inChunks(ruleIds, 400)) await db.update(forwardRules).set({ isRunning: false, updatedAt }).where(inArray(forwardRules.id, c));
  touchTopology(); return ruleIds.length;
}
export async function disableForwardRulesOutsideHostPortRange(hostId: number, policySource?: PortPolicySource | null, reason?: string) {
  const id = Number(hostId), policy = portPolicyFrom(policySource);
  if (!Number.isFinite(id) || id <= 0 || !portPolicyHasRestriction(policy)) return 0;
  const affected = (await getForwardRulesForAgent(id)).filter((r: any) => Number(r?.sourcePort || 0) > 0 && !isPortAllowedByPolicy(Number(r.sourcePort), policy));
  const ids = uniquePositiveIds(affected.map((r: any) => r.id));
  if (!ids.length) return 0;
  const msg = String(reason || `入口端口不在当前主机允许范围 ${describePortPolicy(policy)} 内，请修改端口后再启用。`).slice(0, 300), now = nowSec();
  for (const c of inChunks(ids, 400)) await executeRaw(`UPDATE ${q("forward_rules")} SET ${q("isEnabled")} = ?, ${q("isRunning")} = ?, ${q("protocolBlockReason")} = ?, ${q("updatedAt")} = ? WHERE ${q("id")} IN ${inList(c).sql}`, [boolValue(false), boolValue(false), msg, now, ...c]);
  touchTopology(id); return affected.length;
}
