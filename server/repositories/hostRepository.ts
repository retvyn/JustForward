import { and, asc, desc, eq, inArray, notInArray, or, sql, type SQLWrapper } from "drizzle-orm";
import { agentInstallations, agentTrafficReports, forwardRuleTrafficCounters, forwardRuleTunnelExits, forwardRules, forwardTests, hostMetrics, hosts, hostTrafficCounters, type InsertHost, operationsSourceStatus, probeCounterSnapshots, tcpingStats, trafficStatBuckets, trafficStats, userHostPermissions, users } from "../../drizzle/schema";
import { afterDatabaseCommit, boolLiteral, boolValue, executeRaw, getDb, insertAndGetId, nowDate, queryRaw, quoteIdentifier as q, rawAffectedRows, refreshDatabasePoolSettings, sqlCountAll, withDatabaseTransaction } from "../dbRuntime";
import { mapWithConcurrency } from "../boundedCache";
import { pageResult, pageWindowForTotal, type PageRequest } from "../../shared/const";
import { HOST_ONLINE_TTL_MS } from "../../shared/hostMeta";
import { AGENT_UPGRADE_REQUEST_TTL_MS } from "../agentUpgradeRollout";
import { getSetting, invalidateAgentAuthTokenCandidates, setSetting } from "./settingsRepository";
import { clearHostOccupiedPorts, getConfirmedOfflineHostIds, isPresenceCapableHostConfirmedOffline, removePresenceCapableHost } from "../agentRuntimeState";
import { dashboardSummaries } from "../backgroundSummaryCache";
import { clearLinkAccessScopeCache } from "../linkAccessView";
import { deleteForwardRulesCascade } from "./forwardRuleRepository";
import { chunkedQuery, likeExpr, likePattern, nowSec, parseOrderedIds, posInt, recordConfigAuditEvent, requireDb, searchTokens, shouldAuditConfigPatch, sortByOrderAndCreatedAt, sqlBool, touchTopology, uniquePositiveIds, validInt32Token } from "./repositoryUtils";
import { billingCalendarParts, billingMonthStart } from "../../shared/billingTime";

export { HOST_ONLINE_TTL_MS };
type HostListQuery = PageRequest & { ownerUserId?: number; allowedHostIds?: number[]; sortUserId?: number; search?: string; category?: "online" | "offline"; preferredHostIds?: number[] };
const HOST_ORDER = [asc(hosts.sortOrder), desc(hosts.createdAt), desc(hosts.id)] as const;
const STATUS_SEL = { id: hosts.id, isOnline: hosts.isOnline, lastHeartbeat: hosts.lastHeartbeat, agentVersion: hosts.agentVersion, agentUpgradeRequested: hosts.agentUpgradeRequested, agentUpgradeTargetVersion: hosts.agentUpgradeTargetVersion, agentUpgradeRequestedAt: hosts.agentUpgradeRequestedAt, trafficLimit: hosts.trafficLimit, trafficMeasureMode: hosts.trafficMeasureMode, trafficFailoverEnabled: hosts.trafficFailoverEnabled, trafficFailoverExcluded: hosts.trafficFailoverExcluded, trafficAutoReset: hosts.trafficAutoReset, trafficResetDay: hosts.trafficResetDay };
const OPTION_SEL = { id: hosts.id, userId: hosts.userId, name: hosts.name, ip: hosts.ip, ipv4: hosts.ipv4, ipv6: hosts.ipv6, entryIp: hosts.entryIp, tunnelEntryIp: hosts.tunnelEntryIp, hostType: hosts.hostType, isOnline: hosts.isOnline, lastHeartbeat: hosts.lastHeartbeat, agentVersion: hosts.agentVersion, portRangeStart: hosts.portRangeStart, portRangeEnd: hosts.portRangeEnd, portAllowlist: hosts.portAllowlist, blockHttp: hosts.blockHttp, blockSocks: hosts.blockSocks, blockTls: hosts.blockTls, trafficLimit: hosts.trafficLimit, trafficMeasureMode: hosts.trafficMeasureMode, trafficFailoverEnabled: hosts.trafficFailoverEnabled, trafficFailoverThresholdPercent: hosts.trafficFailoverThresholdPercent, trafficFailoverExcluded: hosts.trafficFailoverExcluded, trafficAutoReset: hosts.trafficAutoReset, trafficResetDay: hosts.trafficResetDay, lastTrafficReset: hosts.lastTrafficReset, geoCountryCodeOverride: hosts.geoCountryCodeOverride, geoCountryCode: hosts.geoCountryCode, geoCountryName: hosts.geoCountryName, geoRegion: hosts.geoRegion, geoEmoji: hosts.geoEmoji, geoLatitudeMicro: hosts.geoLatitudeMicro, geoLongitudeMicro: hosts.geoLongitudeMicro, geoUpdatedAt: hosts.geoUpdatedAt };
const orderKey = (uid: number) => `ui.hostOrder.user.${posInt(uid)}.v1`;
const getUserOrder = async (uid?: number) => { const id = posInt(uid), raw = id ? await getSetting(orderKey(id)) : null; if (!raw?.trim()) return [] as number[]; try { const p = JSON.parse(raw); return Array.isArray(p) ? uniquePositiveIds(p) : []; } catch { return []; } };
const orderHostsForUser = <T extends { id?: unknown; sortOrder?: unknown; createdAt?: unknown }>(rows: T[], preferred: number[]) => {
  const rank = new Map(uniquePositiveIds(preferred).map((id, i) => [id, i]));
  return sortByOrderAndCreatedAt([...rows]).sort((a, b) => { const rA = rank.get(Number(a?.id)), rB = rank.get(Number(b?.id)); return rA !== undefined || rB !== undefined ? (rA === undefined ? 1 : rB === undefined ? -1 : rA - rB) : 0; });
};
const reorderWindow = (cur: number[], ordered: number[], startIndex: number) => { const req = new Set(ordered), rem = cur.filter((id) => !req.has(id)), idx = Math.min(rem.length, Math.max(0, Math.floor(Number(startIndex) || 0))); return [...rem.slice(0, idx), ...ordered, ...rem.slice(idx)]; };
export const getHostManagementCounts = async () => ({ hosts: Math.max(0, Number((await queryRaw<Record<string, unknown>>(`SELECT COUNT(*) AS ${q("hosts")} FROM ${q("hosts")}`))[0]?.hosts) || 0) });
export const isFreshHostHeartbeat = (v: unknown) => { if (!v) return false; const t = new Date(v as any).getTime(); return Number.isFinite(t) && Date.now() - t <= HOST_ONLINE_TTL_MS; };
const withOnline = <T extends { id?: unknown; isOnline?: boolean; lastHeartbeat?: unknown }>(h: T): T => ({ ...h, isOnline: !!h.isOnline && isFreshHostHeartbeat(h.lastHeartbeat) && !isPresenceCapableHostConfirmedOffline(h.id) });
function hostOnlineExpr() {
  const cutoff = Math.ceil((Date.now() - HOST_ONLINE_TTL_MS) / 1000), offline = getConfirmedOfflineHostIds();
  return sql<number>`CASE WHEN ${hosts.isOnline} = ${sqlBool(true)} AND ${hosts.lastHeartbeat} >= ${cutoff} ${offline.length ? sql`AND ${notInArray(hosts.id, offline)}` : sql.empty()} THEN 1 ELSE 0 END`;
}
function hostCond(input: Omit<HostListQuery, keyof PageRequest>, onlineExpr?: SQLWrapper) {
  const conds: any[] = [];
  if (posInt(input.ownerUserId)) { const uid = posInt(input.ownerUserId), ids = uniquePositiveIds(input.allowedHostIds); conds.push(ids.length ? or(eq(hosts.userId, uid), inArray(hosts.id, ids)) : eq(hosts.userId, uid)); }
  if (input.category === "online" || input.category === "offline") conds.push(sql`${onlineExpr ?? hostOnlineExpr()} = ${input.category === "online" ? 1 : 0}`);
  for (const token of searchTokens(input.search)) { const pat = likePattern(token), num = validInt32Token(token); conds.push(or(...[hosts.name, hosts.ip, hosts.ipv4, hosts.ipv6, hosts.entryIp, hosts.tunnelEntryIp, hosts.osInfo, hosts.cpuInfo, hosts.agentVersion, hosts.hostType].map((c) => likeExpr(c, pat)), ...(num ? [eq(hosts.id, num)] : []))); }
  return conds.length ? and(...conds) : undefined;
}
const hostOrder = (preferred?: number[]) => { const ids = uniquePositiveIds(preferred); return ids.length ? [asc(sql<number>`CASE ${hosts.id} ${sql.join(ids.map((id, i) => sql`WHEN ${id} THEN ${i}`), sql` `)} ELSE ${ids.length} END`), ...HOST_ORDER] : [...HOST_ORDER]; };
export async function getHosts(userId?: number, allowedHostIds: number[] = []) {
  const db = await getDb(); if (!db) return []; const ids = uniquePositiveIds(allowedHostIds), base = db.select().from(hosts);
  return (await (userId ? base.where(or(eq(hosts.userId, userId), ...(ids.length ? [inArray(hosts.id, ids)] : []))) : base).orderBy(...HOST_ORDER)).map(withOnline);
}
export async function getHostsPage(input: HostListQuery) {
  const db = await getDb(); if (!db) return { ...pageResult([], 0, input), scopeTotalItems: 0, onlineItems: 0, versionCounts: [], categoryCounts: { online: 0, offline: 0 } };
  const preferred = await getUserOrder(input.sortUserId), onlineExpr = hostOnlineExpr(), cond = hostCond(input, onlineExpr), scopeCond = hostCond({ ownerUserId: input.ownerUserId, allowedHostIds: input.allowedHostIds });
  const cntSel = { totalItems: sql<number>`COUNT(*)`, onlineItems: sql<number>`COALESCE(SUM(${onlineExpr}), 0)` };
  const [scopeTot] = await (scopeCond ? db.select(cntSel).from(hosts).where(scopeCond) : db.select(cntSel).from(hosts));
  const totals = (input.search?.trim() || input.category) ? (await db.select(cntSel).from(hosts).where(cond))[0] : scopeTot;
  const totalItems = Number(totals?.totalItems || 0), scopeTotalItems = Number(scopeTot?.totalItems || 0), win = pageWindowForTotal(input, totalItems);
  const verSel = { agentVersion: hosts.agentVersion, count: sql<number>`COUNT(*)`, onlineCount: sql<number>`COALESCE(SUM(${onlineExpr}), 0)` };
  const [pageRows, verRows] = await Promise.all([(cond ? db.select().from(hosts).where(cond) : db.select().from(hosts)).orderBy(...hostOrder(preferred)).limit(win.pageSize).offset(win.offset), (cond ? db.select(verSel).from(hosts).where(cond) : db.select(verSel).from(hosts)).groupBy(hosts.agentVersion)]);
  const versionCounts = verRows.flatMap((r: any) => { const c = Math.max(0, Number(r.count || 0)), on = Math.min(c, Math.max(0, Number(r.onlineCount || 0))), off = c - on; return [...(on > 0 ? [{ agentVersion: r.agentVersion || null, online: true, count: on }] : []), ...(off > 0 ? [{ agentVersion: r.agentVersion || null, online: false, count: off }] : [])]; });
  return { ...pageResult(pageRows.map(withOnline), totalItems, win), scopeTotalItems, categoryCounts: { online: Number(scopeTot?.onlineItems || 0), offline: Math.max(0, scopeTotalItems - Number(scopeTot?.onlineItems || 0)) }, onlineItems: Number(totals?.onlineItems || 0), versionCounts };
}
export async function getHostSummaryScope(input: Omit<HostListQuery, keyof PageRequest>) {
  const db = await getDb(); if (!db) return { hostIds: [] as number[], onlineHostIds: [] as number[], totalHosts: 0, onlineHosts: 0 };
  const onlineExpr = hostOnlineExpr(), cond = hostCond(input, onlineExpr);
  const agg = db.select({ totalHosts: sql<number>`COUNT(*)`, onlineHosts: sql<number>`COALESCE(SUM(${onlineExpr}), 0)` }).from(hosts), idsQ = db.select({ id: hosts.id, isOnline: hosts.isOnline, lastHeartbeat: hosts.lastHeartbeat }).from(hosts);
  const [totals, idRows] = await Promise.all([cond ? agg.where(cond) : agg, cond ? idsQ.where(cond) : idsQ]);
  return { hostIds: uniquePositiveIds((idRows as any[]).map((r) => r.id)), onlineHostIds: (idRows as any[]).filter((r) => withOnline(r).isOnline).map((r) => Number(r.id)), totalHosts: Number(totals[0]?.totalHosts || 0), onlineHosts: Number(totals[0]?.onlineHosts || 0) };
}
export async function getHostStatusRows(input: Omit<HostListQuery, keyof PageRequest> & { hostIds: number[] }) {
  const db = await getDb(), ids = uniquePositiveIds(input.hostIds); if (!db || !ids.length) return []; const sc = hostCond(input);
  return (await chunkedQuery<number, any>(ids, (c) => db.select({ ...STATUS_SEL, updatedAt: hosts.updatedAt }).from(hosts).where(sc ? and(sc, inArray(hosts.id, c)) : inArray(hosts.id, c)))).map(withOnline);
}
export async function getHostUpgradeCandidates(input: Omit<HostListQuery, keyof PageRequest>) { const db = await getDb(); if (!db) return []; const cond = hostCond(input), qry = db.select(STATUS_SEL).from(hosts); return (await (cond ? qry.where(cond) : qry)).map(withOnline); }
export async function getHostOptions(ownerUserId?: number, allowedHostIds?: number[], sortUserId?: number) { const db = await getDb(); if (!db) return []; const cond = hostCond({ ownerUserId, allowedHostIds }), qry = db.select(OPTION_SEL).from(hosts); return (await (cond ? qry.where(cond) : qry).orderBy(...hostOrder(await getUserOrder(sortUserId)))).map(withOnline); }
export const orderVisibleHostsForUser = async <T extends { id?: unknown; sortOrder?: unknown; createdAt?: unknown }>(rows: T[], userId: number) => orderHostsForUser(rows, await getUserOrder(userId));
export async function getHostById(id: number) { const db = await getDb(); const r = db ? (await db.select().from(hosts).where(eq(hosts.id, id)).limit(1))[0] : undefined; return r ? withOnline(r) : undefined; }
export async function getHostsByIds(hostIds: number[]): Promise<Array<typeof hosts.$inferSelect>> { const db = await getDb(); return db ? (await chunkedQuery<number, typeof hosts.$inferSelect>(uniquePositiveIds(hostIds), (c) => db.select().from(hosts).where(inArray(hosts.id, c)))).map(withOnline) : []; }
export async function createHost(host: InsertHost) {
  await requireDb(); const id = await insertAndGetId("hosts", host as any);
  invalidateAgentAuthTokenCandidates(); touchTopology();
  await recordConfigAuditEvent({ resourceType: "host", resourceId: id, hostId: id, action: "create", after: await getHostById(id).catch(() => undefined) });
  await afterDatabaseCommit(() => dashboardSummaries.clear());
  await refreshDatabasePoolSettings().catch(() => undefined);
  return id;
}
export async function updateHost(id: number, data: Partial<InsertHost>) {
  const db = await getDb(); if (!db) return; const audit = shouldAuditConfigPatch(data as any), before = audit ? await getHostById(id).catch(() => undefined) : undefined;
  await db.update(hosts).set({ ...data, updatedAt: nowDate() }).where(eq(hosts.id, id));
  if (Object.hasOwn(data, "agentToken") || Object.hasOwn(data, "name") || Object.hasOwn(data, "agentInstallationId")) invalidateAgentAuthTokenCandidates();
  touchTopology();
  if (audit && before) await recordConfigAuditEvent({ resourceType: "host", resourceId: id, hostId: id, action: "update", before, after: await getHostById(id).catch(() => undefined) });
}
export async function reorderHosts(ids: number[], userId?: number, startIndex = 0) {
  const ordered = parseOrderedIds(ids), rows = await queryRaw<{ id: number; sortOrder: number }>(`SELECT ${q("id")}, ${q("sortOrder")} FROM ${q("hosts")}${userId ? ` WHERE ${q("userId")} = ?` : ""} ORDER BY ${q("sortOrder")} ASC, ${q("createdAt")} DESC, ${q("id")} DESC`, userId ? [userId] : []);
  const vis = rows.map((r) => Number(r.id)), visSet = new Set(vis); if (ordered.some((id) => !visSet.has(id))) throw new Error("排序中包含无权操作或不存在的主机");
  const next = reorderWindow(vis, ordered, startIndex), prev = new Map(rows.map((r) => [Number(r.id), Number(r.sortOrder)])), now = nowSec();
  await withDatabaseTransaction(async () => { for (const [i, id] of next.entries()) if (prev.get(id) !== i) await executeRaw(`UPDATE ${q("hosts")} SET ${q("sortOrder")} = ?, ${q("updatedAt")} = ? WHERE ${q("id")} = ?`, [i, now, id]); });
}
export async function reorderVisibleHostsForUser(ids: number[], userId: number, allowedHostIds: number[] = [], startIndex = 0) {
  const db = await requireDb(), uid = posInt(userId), ordered = parseOrderedIds(ids), allowed = uniquePositiveIds(allowedHostIds);
  if (!uid || ordered.length !== ids.length) throw new Error("排序数据无效");
  const sel = { id: hosts.id, sortOrder: hosts.sortOrder, createdAt: hosts.createdAt };
  const rows = allowed.length <= 400 ? await db.select(sel).from(hosts).where(allowed.length ? or(eq(hosts.userId, uid), inArray(hosts.id, allowed)) : eq(hosts.userId, uid)) : Array.from(new Map([...(await db.select(sel).from(hosts).where(eq(hosts.userId, uid))), ...(await chunkedQuery(allowed, (c) => db.select(sel).from(hosts).where(inArray(hosts.id, c))))].map((r) => [Number(r.id), r])).values());
  const cur = orderHostsForUser(rows, await getUserOrder(uid)).map((h) => Number(h.id)), vis = new Set(cur);
  if (ordered.some((id) => !vis.has(id))) throw new Error("排序中包含无权操作或不存在的主机");
  await setSetting(orderKey(uid), JSON.stringify(reorderWindow(cur, ordered, startIndex)));
}
export async function deleteHost(id: number) {
  await withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) return; const before = await getHostById(id); await repairPortForwardRuleHostReferences();
    await deleteForwardRulesCascade(db, (await db.select({ id: forwardRules.id }).from(forwardRules).where(and(eq(forwardRules.hostId, id), or(eq(forwardRules.isForwardGroupTemplate, false), eq(forwardRules.pendingDelete, true)))) as any[]).map((r) => r.id));
    await executeRaw(`DELETE FROM ${q("resource_traffic_baselines")} WHERE ${q("hostId")} = ?`, [id]);
    for (const [tbl, col] of [[forwardTests, forwardTests.hostId], [tcpingStats, tcpingStats.hostId], [forwardRuleTunnelExits, forwardRuleTunnelExits.exitHostId], [forwardRuleTrafficCounters, forwardRuleTrafficCounters.hostId], [agentTrafficReports, agentTrafficReports.hostId], [probeCounterSnapshots, probeCounterSnapshots.hostId], [operationsSourceStatus, operationsSourceStatus.hostId], [userHostPermissions, userHostPermissions.hostId], [hostMetrics, hostMetrics.hostId], [hostTrafficCounters, hostTrafficCounters.hostId], [trafficStats, trafficStats.hostId], [trafficStatBuckets, trafficStatBuckets.hostId], [agentInstallations, agentInstallations.hostId], [hosts, hosts.id]] as const) await db.delete(tbl).where(eq(col, id));
    touchTopology();
    if (before) await recordConfigAuditEvent({ resourceType: "host", resourceId: id, hostId: id, action: "delete", before });
    await afterDatabaseCommit(async () => { removePresenceCapableHost(id); clearHostOccupiedPorts(id); invalidateAgentAuthTokenCandidates(); clearLinkAccessScopeCache(); dashboardSummaries.clear(); await refreshDatabasePoolSettings().catch(() => undefined); });
  });
}
export async function updateHostHeartbeat(id: number, metrics?: Partial<InsertHost>) { const db = await getDb(); if (db) { const now = nowDate(); await db.update(hosts).set({ isOnline: true, lastHeartbeat: now, updatedAt: now, ...(metrics ?? {}) }).where(eq(hosts.id, id)); } }
export const touchHostHeartbeat = (id: number) => updateHostHeartbeat(id);
export async function markStaleHostsOffline(): Promise<number[]> {
  const db = await getDb(); if (!db) return [];
  const rows = await db.select({ id: hosts.id, isOnline: hosts.isOnline, lastHeartbeat: hosts.lastHeartbeat }).from(hosts).where(eq(hosts.isOnline, true));
  const staleIds = rows.filter((r) => !isFreshHostHeartbeat(r.lastHeartbeat) || isPresenceCapableHostConfirmedOffline(r.id)).map((r) => Number(r.id)).filter((id) => id > 0);
  if (!staleIds.length) return [];
  await db.update(hosts).set({ isOnline: false, updatedAt: nowDate() }).where(inArray(hosts.id, staleIds));
  return staleIds;
}
const setHostUpgradePatch = async (hostId: number, patch: Record<string, unknown>) => { const db = await getDb(); if (db) { await db.update(hosts).set({ ...patch, updatedAt: nowDate() } as any).where(eq(hosts.id, hostId)); touchTopology(hostId); } };
export const requestHostAgentUpgrade = (hostId: number, targetVersion: string | null, releaseVersion?: string | null, requestedAt?: Date | null) => setHostUpgradePatch(hostId, { agentUpgradeRequested: true, agentUpgradeTargetVersion: targetVersion, agentUpgradeReleaseVersion: releaseVersion || null, agentUpgradeRequestedAt: requestedAt || nowDate() });
export const clearHostAgentUpgradeRequest = (hostId: number) => setHostUpgradePatch(hostId, { agentUpgradeRequested: false, agentUpgradeTargetVersion: null, agentUpgradeReleaseVersion: null });
export async function clearStaleHostAgentUpgradeRequests(timeoutMs = AGENT_UPGRADE_REQUEST_TTL_MS) {
  if (!await getDb()) return 0;
  const cleared = rawAffectedRows(await executeRaw(`UPDATE ${q("hosts")} SET ${q("agentUpgradeRequested")} = ?, ${q("agentUpgradeTargetVersion")} = NULL, ${q("agentUpgradeReleaseVersion")} = NULL, ${q("updatedAt")} = ? WHERE ${q("agentUpgradeRequested")} = ? AND ${q("agentUpgradeRequestedAt")} IS NOT NULL AND ${q("agentUpgradeRequestedAt")} <= ?`, [boolValue(false), nowSec(), boolValue(true), Math.floor((Date.now() - timeoutMs) / 1000)]));
  if (cleared > 0) touchTopology();
  return cleared;
}
export async function getHostsForTrafficAutoReset(reference = nowDate()) {
  const db = await getDb(); if (!db) return [];
  const { day } = billingCalendarParts(reference), monthStartSec = Math.floor(billingMonthStart(reference).getTime() / 1000);
  return db.select().from(hosts).where(and(eq(hosts.trafficAutoReset, true), sql`${hosts.trafficResetDay} <= ${day}`, sql`(${hosts.lastTrafficReset} IS NULL OR ${hosts.lastTrafficReset} < ${monthStartSec})`));
}
const findByToken = async <T>(run: (withInst: boolean) => Promise<T[]>, installationId?: string) => (await run(Boolean(installationId)))[0] ?? (installationId ? (await run(false))[0] : undefined);
export async function getHostByAgentToken(token: string, installationId?: string) {
  const db = await getDb(); if (!db) return undefined;
  return (await findByToken((w) => db.select({ host: hosts }).from(hosts).innerJoin(users, eq(hosts.userId, users.id)).where(and(eq(hosts.agentToken, token), ...(w ? [eq(hosts.agentInstallationId, installationId!)] : []), eq(users.role, "admin"), eq(users.accountEnabled, true))).orderBy(desc(hosts.id)).limit(1), installationId))?.host;
}
export async function getHostAgentIdentityByToken(token: string, installationId?: string) {
  const db = await getDb(); if (!db) return undefined;
  return findByToken((w) => db.select({ id: hosts.id, name: hosts.name }).from(hosts).where(w ? and(eq(hosts.agentToken, token), eq(hosts.agentInstallationId, installationId!)) : eq(hosts.agentToken, token)).orderBy(desc(hosts.id)).limit(1), installationId);
}
export async function getHostAgentPresenceById(id: number) { const db = await getDb(); return db ? (await db.select({ id: hosts.id, name: hosts.name, ip: hosts.ip, ipv4: hosts.ipv4, ipv6: hosts.ipv6, isOnline: hosts.isOnline, lastHeartbeat: hosts.lastHeartbeat }).from(hosts).where(eq(hosts.id, id)).limit(1))[0] : undefined; }
export async function releaseHostPendingRuleCleanup(hostId: number) {
  const db = await getDb(); if (!db) return 0;
  const where = sql`${forwardRules.hostId} = ${hostId} AND ${forwardRules.pendingDelete} = ${sqlBool(true)} AND ${forwardRules.isRunning} = ${sqlBool(true)}`;
  const count = Number((await db.select({ c: sqlCountAll() }).from(forwardRules).where(where))[0]?.c) || 0;
  if (count <= 0) return 0;
  await db.update(forwardRules).set({ isEnabled: false, isRunning: false, updatedAt: nowDate() }).where(where);
  touchTopology(hostId); return count;
}
export async function repairPortForwardRuleHostReferences(groupIdValue?: unknown) {
  const gid = posInt(groupIdValue), rows = await queryRaw<any>(`SELECT r.${q("id")} AS ${q("ruleId")}, r.${q("hostId")} AS ${q("storedHostId")}, g.${q("id")} AS ${q("groupId")}, m.${q("hostId")} AS ${q("memberHostId")} FROM ${q("forward_rules")} r INNER JOIN ${q("forward_groups")} g ON g.${q("id")} = r.${q("forwardGroupId")} INNER JOIN ${q("forward_group_members")} m ON m.${q("groupId")} = g.${q("id")} WHERE g.${q("groupMode")} = 'port' AND m.${q("memberType")} = 'host' AND m.${q("hostId")} IS NOT NULL AND r.${q("isForwardGroupTemplate")} = ${boolLiteral(true)} AND r.${q("pendingDelete")} = ${boolLiteral(false)}${gid ? ` AND g.${q("id")} = ?` : ""} ORDER BY r.${q("id")} ASC, m.${q("priority")} ASC, m.${q("id")} ASC`, gid ? [gid] : []);
  const repairs: Array<{ ruleId: number; groupId: number; fromHostId: number; toHostId: number }> = [], seen = new Set<number>();
  for (const r of rows) { const ruleId = posInt(r.ruleId), fromHostId = posInt(r.storedHostId), toHostId = posInt(r.memberHostId); if (!ruleId || !toHostId || seen.has(ruleId)) continue; seen.add(ruleId); if (fromHostId !== toHostId) repairs.push({ ruleId, groupId: posInt(r.groupId), fromHostId, toHostId }); }
  const updatedAt = nowSec();
  await mapWithConcurrency(repairs, 12, (r) => executeRaw(`UPDATE ${q("forward_rules")} SET ${q("hostId")} = ?, ${q("isRunning")} = ${boolLiteral(false)}, ${q("updatedAt")} = ? WHERE ${q("id")} = ?`, [r.toHostId, updatedAt, r.ruleId]));
  return repairs;
}
