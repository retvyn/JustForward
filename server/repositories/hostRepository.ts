import { and, asc, desc, eq, inArray, notInArray, or, sql, type SQLWrapper } from "drizzle-orm";
import {
  agentInstallations, agentTrafficReports, forwardGroupMembers, forwardRuleTrafficCounters, forwardRuleTunnelExits,
  forwardRules, forwardTests, hostMetrics, hosts, hostTrafficCounters, type InsertHost, operationsSourceStatus,
  probeCounterSnapshots, tcpingStats, trafficStatBuckets, trafficStats, tunnelExitNodes, tunnelHops, tunnels, userHostPermissions, users,
} from "../../drizzle/schema";
import { afterDatabaseCommit, executeRaw, getDb, insertAndGetId, nowDate, queryRaw, rawAffectedRows, refreshDatabasePoolSettings, withDatabaseTransaction } from "../dbRuntime";
import { boolValue, inList, quoteIdentifier as q, sqlCountAll } from "../dbCompat";
import { repairPortForwardRuleHostReferences } from "../portForwardRuleHosts";
import { repairForwardGroupRuleIntegrity } from "../forwardGroupRuleIntegrity";
import { pageResult, pageWindowForTotal, type PageRequest } from "../../shared/pagination";
import { recordConfigAuditEvent, shouldAuditConfigPatch } from "../configAudit";
import { HOST_ONLINE_TTL_MS } from "../hostHeartbeatPolicy";
import { AGENT_UPGRADE_REQUEST_TTL_MS } from "../agentUpgradeRollout";
import { invalidateAgentAuthTokenCandidates } from "./tokenRepository";
import { getSetting, setSetting } from "./settingsRepository";
import { getConfirmedOfflineHostIds, isPresenceCapableHostConfirmedOffline, removePresenceCapableHost } from "../agentFastLiveness";
import { clearHostOccupiedPorts } from "../hostOccupiedPorts";
import { dashboardSummaries } from "../backgroundSummaryCache";
import { clearLinkAccessScopeCache } from "../linkAccessView";
import { deleteForwardRulesCascade } from "./forwardRuleRepository";
import { chunkedQuery, inChunks, likeExpr, likePattern, nowSec, posInt, searchTokens, sqlBool, sqlPlaceholders, touchTopology, uniquePositiveIds, validInt32Token } from "./repositoryUtils";
import { billingCalendarParts, billingMonthStart } from "../../shared/billingTime";

export { HOST_ONLINE_TTL_MS };
export type HostListQuery = PageRequest & { ownerUserId?: number; allowedHostIds?: number[]; sortUserId?: number; search?: string; category?: "offline"; preferredHostIds?: number[] };

const HOST_ORDER = [asc(hosts.sortOrder), desc(hosts.createdAt), desc(hosts.id)] as const;
const STATUS_SEL = {
  id: hosts.id, isOnline: hosts.isOnline, lastHeartbeat: hosts.lastHeartbeat, agentVersion: hosts.agentVersion,
  agentUpgradeRequested: hosts.agentUpgradeRequested, agentUpgradeTargetVersion: hosts.agentUpgradeTargetVersion, agentUpgradeRequestedAt: hosts.agentUpgradeRequestedAt,
  trafficLimit: hosts.trafficLimit, trafficMeasureMode: hosts.trafficMeasureMode, trafficFailoverEnabled: hosts.trafficFailoverEnabled,
  trafficFailoverExcluded: hosts.trafficFailoverExcluded, trafficAutoReset: hosts.trafficAutoReset, trafficResetDay: hosts.trafficResetDay,
};
const OPTION_SEL = {
  id: hosts.id, userId: hosts.userId, name: hosts.name, ip: hosts.ip, ipv4: hosts.ipv4, ipv6: hosts.ipv6, entryIp: hosts.entryIp,
  tunnelEntryIp: hosts.tunnelEntryIp, hostType: hosts.hostType, isOnline: hosts.isOnline, lastHeartbeat: hosts.lastHeartbeat, agentVersion: hosts.agentVersion,
  portRangeStart: hosts.portRangeStart, portRangeEnd: hosts.portRangeEnd, portAllowlist: hosts.portAllowlist, blockHttp: hosts.blockHttp,
  blockSocks: hosts.blockSocks, blockTls: hosts.blockTls, trafficLimit: hosts.trafficLimit, trafficMeasureMode: hosts.trafficMeasureMode,
  trafficFailoverEnabled: hosts.trafficFailoverEnabled, trafficFailoverThresholdPercent: hosts.trafficFailoverThresholdPercent, trafficFailoverExcluded: hosts.trafficFailoverExcluded,
  trafficAutoReset: hosts.trafficAutoReset, trafficResetDay: hosts.trafficResetDay, lastTrafficReset: hosts.lastTrafficReset,
  geoCountryCodeOverride: hosts.geoCountryCodeOverride, geoCountryCode: hosts.geoCountryCode,
  geoCountryName: hosts.geoCountryName, geoRegion: hosts.geoRegion, geoEmoji: hosts.geoEmoji, geoLatitudeMicro: hosts.geoLatitudeMicro, geoLongitudeMicro: hosts.geoLongitudeMicro, geoUpdatedAt: hosts.geoUpdatedAt,
};
const OPTION_KEYS = Object.keys(OPTION_SEL) as Array<keyof typeof OPTION_SEL>;
const orderKey = (uid: number) => `ui.hostOrder.user.${posInt(uid)}.v1`;
const compactOption = (h: any) => Object.fromEntries(OPTION_KEYS.map((k) => [k, h?.[k]]));
const normRawDate = (v: unknown) => {
  if (v == null || v === "" || v instanceof Date) return v ?? null;
  const n = Number(v);
  if (Number.isFinite(n) && n > 0) return new Date(n < 100_000_000_000 ? n * 1000 : n);
  const d = new Date(String(v));
  return Number.isFinite(d.getTime()) ? d : v;
};

export const getHostManagementCounts = async () => ({ hosts: Math.max(0, Number((await queryRaw<Record<string, unknown>>(`SELECT (SELECT COUNT(*) FROM ${q("hosts")}) AS ${q("hosts")}`))[0]?.hosts) || 0) });
export const isFreshHostHeartbeat = (v: unknown) => { if (!v) return false; const t = new Date(v as any).getTime(); return Number.isFinite(t) && Date.now() - t <= HOST_ONLINE_TTL_MS; };
const withOnline = <T extends { id?: unknown; isOnline?: boolean; lastHeartbeat?: unknown }>(h: T): T => ({ ...h, isOnline: !!h.isOnline && isFreshHostHeartbeat(h.lastHeartbeat) && !isPresenceCapableHostConfirmedOffline(h.id) });

export async function getHosts(userId?: number, allowedHostIds: number[] = []) {
  const db = await getDb(); if (!db) return [];
  const ids = uniquePositiveIds(allowedHostIds), base = db.select().from(hosts);
  return (await (userId ? base.where(or(eq(hosts.userId, userId), ...(ids.length ? [inArray(hosts.id, ids)] : []))) : base).orderBy(...HOST_ORDER)).map(withOnline);
}
export function parseUserHostDisplayOrder(value: unknown) {
  if (typeof value !== "string" || !value.trim()) return [] as number[];
  try { const p = JSON.parse(value); return Array.isArray(p) ? uniquePositiveIds(p) : []; } catch { return [] as number[]; }
}
const getUserOrder = async (uid?: number) => (posInt(uid) ? parseUserHostDisplayOrder(await getSetting(orderKey(posInt(uid)))) : []);
export function orderHostsForUser<T extends { id?: unknown; sortOrder?: unknown; createdAt?: unknown }>(rows: T[], preferred: number[]) {
  const rank = new Map(uniquePositiveIds(preferred).map((id, i) => [id, i]));
  return [...rows].sort((a, b) => {
    const rA = rank.get(Number(a?.id)), rB = rank.get(Number(b?.id));
    if (rA !== undefined || rB !== undefined) return rA === undefined ? 1 : rB === undefined ? -1 : rA - rB;
    const sDiff = posInt(a?.sortOrder) - posInt(b?.sortOrder); if (sDiff) return sDiff;
    const cA = new Date(a?.createdAt as any || 0).getTime(), cB = new Date(b?.createdAt as any || 0).getTime();
    return Number.isFinite(cA) && Number.isFinite(cB) && cA !== cB ? cB - cA : Number(b?.id || 0) - Number(a?.id || 0);
  });
}
const reorderWindow = (cur: number[], ordered: number[], startIndex: number) => {
  const req = new Set(ordered), rem = cur.filter((id) => !req.has(id)), idx = Math.min(rem.length, Math.max(0, Math.floor(Number(startIndex) || 0)));
  return [...rem.slice(0, idx), ...ordered, ...rem.slice(idx)];
};

function hostOnlineExpr() {
  const cutoff = Math.ceil((Date.now() - HOST_ONLINE_TTL_MS) / 1000), offline = getConfirmedOfflineHostIds();
  return sql<number>`CASE WHEN ${hosts.isOnline} = ${sqlBool(true)} AND ${hosts.lastHeartbeat} >= ${cutoff} ${offline.length ? sql`AND ${notInArray(hosts.id, offline)}` : sql.empty()} THEN 1 ELSE 0 END`;
}

function hostCond(input: Omit<HostListQuery, keyof PageRequest>, onlineExpr?: SQLWrapper) {
  const conds: any[] = [];
  if (Number(input.ownerUserId || 0) > 0) {
    const ids = uniquePositiveIds(input.allowedHostIds);
    conds.push(ids.length ? or(eq(hosts.userId, Number(input.ownerUserId)), inArray(hosts.id, ids)) : eq(hosts.userId, Number(input.ownerUserId)));
  }
  if (input.category === "offline") conds.push(sql`${onlineExpr ?? hostOnlineExpr()} = 0`);
  for (const token of searchTokens(input.search)) {
    const pat = likePattern(token), num = validInt32Token(token);
    conds.push(or(...[hosts.name, hosts.ip, hosts.ipv4, hosts.ipv6, hosts.entryIp, hosts.tunnelEntryIp, hosts.osInfo, hosts.cpuInfo, hosts.agentVersion, hosts.hostType].map((c) => likeExpr(c, pat)), ...(num ? [eq(hosts.id, num)] : [])));
  }
  return conds.length ? and(...conds) : undefined;
}

const hostOrder = (preferred?: number[]) => {
  const ids = uniquePositiveIds(preferred);
  return ids.length ? [asc(sql<number>`CASE ${hosts.id} ${sql.join(ids.map((id, i) => sql`WHEN ${id} THEN ${i}`), sql` `)} ELSE ${ids.length} END`), ...HOST_ORDER] : [...HOST_ORDER];
};

export async function getHostsPage(input: HostListQuery) {
  const db = await getDb();
  if (!db) return { ...pageResult([], 0, input), scopeTotalItems: 0, onlineItems: 0, versionCounts: [], categoryCounts: { offline: 0 } };
  const preferred = await getUserOrder(input.sortUserId), onlineExpr = hostOnlineExpr();
  const cond = hostCond(input, onlineExpr), scopeCond = hostCond({ ownerUserId: input.ownerUserId, allowedHostIds: input.allowedHostIds });
  const cntSel = { totalItems: sql<number>`COUNT(*)`, onlineItems: sql<number>`COALESCE(SUM(${onlineExpr}), 0)` };
  const [scopeTot] = await (scopeCond ? db.select(cntSel).from(hosts).where(scopeCond) : db.select(cntSel).from(hosts));
  const totals = (input.search?.trim() || input.category) ? (await db.select(cntSel).from(hosts).where(cond))[0] : scopeTot;
  const totalItems = Number(totals?.totalItems || 0), scopeTotalItems = Number(scopeTot?.totalItems || 0), window = pageWindowForTotal(input, totalItems);
  const verSel = { agentVersion: hosts.agentVersion, count: sql<number>`COUNT(*)`, onlineCount: sql<number>`COALESCE(SUM(${onlineExpr}), 0)` };
  const [pageRows, verRows] = await Promise.all([
    (cond ? db.select().from(hosts).where(cond) : db.select().from(hosts)).orderBy(...hostOrder(preferred)).limit(window.pageSize).offset(window.offset),
    (cond ? db.select(verSel).from(hosts).where(cond) : db.select(verSel).from(hosts)).groupBy(hosts.agentVersion),
  ]);
  const versionCounts = verRows.flatMap((r: any) => {
    const c = Math.max(0, Number(r.count || 0)), on = Math.min(c, Math.max(0, Number(r.onlineCount || 0))), off = c - on;
    return [...(on > 0 ? [{ agentVersion: r.agentVersion || null, online: true, count: on }] : []), ...(off > 0 ? [{ agentVersion: r.agentVersion || null, online: false, count: off }] : [])];
  });
  return { ...pageResult(pageRows.map(withOnline), totalItems, window), scopeTotalItems, categoryCounts: { offline: Math.max(0, scopeTotalItems - Number(scopeTot?.onlineItems || 0)) }, onlineItems: Number(totals?.onlineItems || 0), versionCounts };
}

export async function getHostSummaryScope(input: Omit<HostListQuery, keyof PageRequest>) {
  const db = await getDb();
  if (!db) return { hostIds: [] as number[], onlineHostIds: [] as number[], totalHosts: 0, onlineHosts: 0 };
  const onlineExpr = hostOnlineExpr(), cond = hostCond(input, onlineExpr);
  const agg = db.select({ totalHosts: sql<number>`COUNT(*)`, onlineHosts: sql<number>`COALESCE(SUM(${onlineExpr}), 0)` }).from(hosts);
  const idsQ = db.select({ id: hosts.id, isOnline: hosts.isOnline, lastHeartbeat: hosts.lastHeartbeat }).from(hosts);
  const [totals, idRows] = await Promise.all([cond ? agg.where(cond) : agg, cond ? idsQ.where(cond) : idsQ]);
  return { hostIds: uniquePositiveIds((idRows as any[]).map((r) => r.id)), onlineHostIds: (idRows as any[]).filter((r) => withOnline(r).isOnline).map((r) => Number(r.id)), totalHosts: Number(totals[0]?.totalHosts || 0), onlineHosts: Number(totals[0]?.onlineHosts || 0) };
}

export async function getHostStatusRows(input: Omit<HostListQuery, keyof PageRequest> & { hostIds: number[] }) {
  const db = await getDb(), ids = uniquePositiveIds(input.hostIds); if (!db || !ids.length) return [];
  const sc = hostCond(input);
  return (await chunkedQuery<number, any>(ids, (c) => { const ic = inArray(hosts.id, c); return db.select({ ...STATUS_SEL, updatedAt: hosts.updatedAt }).from(hosts).where(sc ? and(sc, ic) : ic); })).map(withOnline);
}
export async function getHostUpgradeCandidates(input: Omit<HostListQuery, keyof PageRequest>) {
  const db = await getDb(); if (!db) return [];
  const cond = hostCond(input), qry = db.select(STATUS_SEL).from(hosts);
  return (await (cond ? qry.where(cond) : qry)).map(withOnline);
}
export async function getHostOptions(ownerUserId?: number, allowedHostIds?: number[], sortUserId?: number) {
  const db = await getDb(); if (!db) return [];
  const cond = hostCond({ ownerUserId, allowedHostIds });
  try {
    const qry = db.select(OPTION_SEL).from(hosts);
    return (await (cond ? qry.where(cond) : qry).orderBy(...hostOrder(await getUserOrder(sortUserId)))).map(withOnline).map(compactOption);
  } catch (e) {
    console.warn(`[Hosts] compact options query failed; using compatibility fallback owner=${Number(ownerUserId || 0) || "all"}`, e instanceof Error ? e.message : String(e));
    const ids = uniquePositiveIds(allowedHostIds), scoped = Number(ownerUserId || 0) > 0, allowed = new Set(ids);
    const raw = !scoped
      ? await queryRaw<Record<string, any>>(`SELECT * FROM ${q("hosts")}`, [])
      : ids.length <= 400
        ? await queryRaw<Record<string, any>>(`SELECT * FROM ${q("hosts")} WHERE (${q("userId")} = ?${ids.length ? ` OR ${q("id")} IN (${sqlPlaceholders(ids.length)})` : ""})`, [Number(ownerUserId), ...ids])
        : Array.from(new Map([
          ...(await queryRaw<Record<string, any>>(`SELECT * FROM ${q("hosts")} WHERE ${q("userId")} = ?`, [Number(ownerUserId)])),
          ...(await chunkedQuery(ids, (c) => queryRaw<Record<string, any>>(`SELECT * FROM ${q("hosts")} WHERE ${q("id")} IN (${sqlPlaceholders(c.length)})`, c), 400)),
        ].map((r) => [Number(r.id), r])).values());
    const visible = raw.map((r): Record<string, any> => ({ ...r, lastHeartbeat: normRawDate(r.lastHeartbeat), createdAt: normRawDate(r.createdAt), updatedAt: normRawDate(r.updatedAt), geoUpdatedAt: normRawDate(r.geoUpdatedAt) })).filter((r) => !scoped || Number(r.userId) === Number(ownerUserId) || allowed.has(Number(r.id))).map(withOnline);
    return orderHostsForUser(visible, await getUserOrder(sortUserId).catch(() => [] as number[])).map(compactOption);
  }
}
export const orderVisibleHostsForUser = async <T extends { id?: unknown; sortOrder?: unknown; createdAt?: unknown }>(rows: T[], userId: number) => orderHostsForUser(rows, await getUserOrder(userId));
export async function getHostById(id: number) { const db = await getDb(); const r = db ? (await db.select().from(hosts).where(eq(hosts.id, id)).limit(1))[0] : undefined; return r ? withOnline(r) : undefined; }
export async function getHostsByIds(hostIds: number[]): Promise<Array<typeof hosts.$inferSelect>> {
  const db = await getDb();
  return db ? (await chunkedQuery<number, typeof hosts.$inferSelect>(uniquePositiveIds(hostIds), (c) => db.select().from(hosts).where(inArray(hosts.id, c)))).map(withOnline) : [];
}
export async function createHost(host: InsertHost) {
  if (!await getDb()) throw new Error("Database not available");
  const id = await insertAndGetId("hosts", host as any);
  invalidateAgentAuthTokenCandidates(); touchTopology();
  await recordConfigAuditEvent({ resourceType: "host", resourceId: id, hostId: id, action: "create", after: await getHostById(id).catch(() => undefined) });
  await afterDatabaseCommit(() => dashboardSummaries.clear());
  await refreshDatabasePoolSettings().catch(() => undefined);
  return id;
}
export async function updateHost(id: number, data: Partial<InsertHost>) {
  const db = await getDb(); if (!db) return;
  const audit = shouldAuditConfigPatch(data as any), before = audit ? await getHostById(id).catch(() => undefined) : undefined;
  await db.update(hosts).set({ ...data, updatedAt: nowDate() }).where(eq(hosts.id, id));
  if (Object.hasOwn(data, "agentToken") || Object.hasOwn(data, "name") || Object.hasOwn(data, "agentInstallationId")) invalidateAgentAuthTokenCandidates();
  touchTopology();
  if (audit && before) await recordConfigAuditEvent({ resourceType: "host", resourceId: id, hostId: id, action: "update", before, after: await getHostById(id).catch(() => undefined) });
}

export async function reorderHosts(ids: number[], userId?: number, startIndex = 0) {
  const ordered = ids.map((id) => Math.floor(Number(id))).filter((id) => Number.isInteger(id) && id > 0);
  if (!ordered.length || new Set(ordered).size !== ordered.length) throw new Error("排序数据无效");
  const rows = await queryRaw<{ id: number; sortOrder: number }>(`SELECT ${q("id")}, ${q("sortOrder")} FROM ${q("hosts")}${userId ? ` WHERE ${q("userId")} = ?` : ""} ORDER BY ${q("sortOrder")} ASC, ${q("createdAt")} DESC, ${q("id")} DESC`, userId ? [userId] : []);
  const vis = rows.map((r) => Number(r.id)), visSet = new Set(vis);
  if (ordered.some((id) => !visSet.has(id))) throw new Error("排序中包含无权操作或不存在的主机");
  const next = reorderWindow(vis, ordered, startIndex), prev = new Map(rows.map((r) => [Number(r.id), Number(r.sortOrder)])), now = nowSec();
  await withDatabaseTransaction(async () => { for (const [i, id] of next.entries()) if (prev.get(id) !== i) await executeRaw(`UPDATE ${q("hosts")} SET ${q("sortOrder")} = ?, ${q("updatedAt")} = ? WHERE ${q("id")} = ?`, [i, now, id]); });
}

export async function reorderVisibleHostsForUser(ids: number[], userId: number, allowedHostIds: number[] = [], startIndex = 0) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");
  const uid = posInt(userId), ordered = uniquePositiveIds(ids), allowed = uniquePositiveIds(allowedHostIds);
  if (!uid || !ordered.length || ordered.length !== ids.length) throw new Error("排序数据无效");
  const sel = { id: hosts.id, sortOrder: hosts.sortOrder, createdAt: hosts.createdAt };
  const rows = allowed.length <= 400
    ? await db.select(sel).from(hosts).where(allowed.length ? or(eq(hosts.userId, uid), inArray(hosts.id, allowed)) : eq(hosts.userId, uid))
    : Array.from(new Map([
      ...(await db.select(sel).from(hosts).where(eq(hosts.userId, uid))),
      ...(await chunkedQuery(allowed, (c) => db.select(sel).from(hosts).where(inArray(hosts.id, c)))),
    ].map((r) => [Number(r.id), r])).values());
  const cur = orderHostsForUser(rows, await getUserOrder(uid)).map((h) => Number(h.id)), vis = new Set(cur);
  if (ordered.some((id) => !vis.has(id))) throw new Error("排序中包含无权操作或不存在的主机");
  await setSetting(orderKey(uid), JSON.stringify(reorderWindow(cur, ordered, startIndex)));
}

export async function deleteHost(id: number) {
  await withDatabaseTransaction(async () => {
    const db = await getDb();
    if (!db) return;
    const before = await getHostById(id);
    await repairPortForwardRuleHostReferences();
    const doomed = await db.select({ id: forwardRules.id }).from(forwardRules).where(and(eq(forwardRules.hostId, id), or(eq(forwardRules.isForwardGroupTemplate, false), eq(forwardRules.pendingDelete, true))));
    await deleteForwardRulesCascade(db, (doomed as any[]).map((r) => r.id));
    await executeRaw(`DELETE FROM ${q("resource_traffic_baselines")} WHERE ${q("hostId")} = ?`, [id]);
    for (const [tbl, col] of [[forwardTests, forwardTests.hostId], [tcpingStats, tcpingStats.hostId], [forwardRuleTunnelExits, forwardRuleTunnelExits.exitHostId], [forwardRuleTrafficCounters, forwardRuleTrafficCounters.hostId], [agentTrafficReports, agentTrafficReports.hostId], [probeCounterSnapshots, probeCounterSnapshots.hostId], [operationsSourceStatus, operationsSourceStatus.hostId], [userHostPermissions, userHostPermissions.hostId], [hostMetrics, hostMetrics.hostId], [hostTrafficCounters, hostTrafficCounters.hostId], [trafficStats, trafficStats.hostId], [trafficStatBuckets, trafficStatBuckets.hostId], [agentInstallations, agentInstallations.hostId], [hosts, hosts.id]] as const) await db.delete(tbl).where(eq(col, id));
    touchTopology();
    if (before) await recordConfigAuditEvent({ resourceType: "host", resourceId: id, hostId: id, action: "delete", before });
    await afterDatabaseCommit(async () => { removePresenceCapableHost(id); clearHostOccupiedPorts(id); invalidateAgentAuthTokenCandidates(); clearLinkAccessScopeCache(); dashboardSummaries.clear(); await refreshDatabasePoolSettings().catch(() => undefined); });
  });
}

export async function deleteHostIfUnreferenced(hostId: number) {
  const id = Number(hostId || 0), db = Number.isInteger(id) && id > 0 ? await getDb() : null;
  if (!db) return false;
  const [b, fg, tun, hop, ex] = await Promise.all([
    getHostRuleDeleteBlockers(id),
    db.select({ c: sqlCountAll() }).from(forwardGroupMembers).where(and(eq(forwardGroupMembers.memberType, "host"), eq(forwardGroupMembers.hostId, id))),
    db.select({ c: sqlCountAll() }).from(tunnels).where(sql`${tunnels.entryHostId} = ${id} OR ${tunnels.exitHostId} = ${id}`),
    db.select({ c: sqlCountAll() }).from(tunnelHops).where(eq(tunnelHops.hostId, id)),
    db.select({ c: sqlCountAll() }).from(tunnelExitNodes).where(eq(tunnelExitNodes.hostId, id)),
  ]);
  if (b.ruleCount > 0 || b.managedRuleCount > 0 || [fg, tun, hop, ex].some((r) => Number(r[0]?.c) > 0)) return false;
  await deleteHost(id);
  return true;
}

export async function purgeOrphanedAgentHosts() {
  const db = await getDb();
  if (!db) return 0;
  let removed = 0;
  for (const r of await db.select({ id: hosts.id }).from(hosts).where(sql`(${hosts.agentToken} IS NULL OR ${hosts.agentToken} = '') AND ${hosts.agentVersion} IS NOT NULL`) as any[]) if (await deleteHostIfUnreferenced(Number(r.id || 0))) removed++;
  return removed;
}

export async function updateHostHeartbeat(id: number, metrics?: Partial<InsertHost>) {
  const db = await getDb(); if (!db) return;
  const now = nowDate();
  await db.update(hosts).set({ isOnline: true, lastHeartbeat: now, updatedAt: now, ...(metrics ?? {}) }).where(eq(hosts.id, id));
}
export const touchHostHeartbeat = (id: number) => updateHostHeartbeat(id);
export async function markHostsOffline(hostIds: number[]) {
  const ids = uniquePositiveIds(hostIds); if (!ids.length) return 0;
  const now = nowSec();
  for (const chunk of inChunks(ids, 400)) {
    const l = inList(chunk);
    await executeRaw(`UPDATE ${q("hosts")} SET ${q("isOnline")} = ?, ${q("updatedAt")} = ? WHERE ${q("id")} IN ${l.sql}`, [boolValue(false), now, ...l.params]);
  }
  touchTopology(); return ids.length;
}
export async function requestHostAgentUpgrade(hostId: number, targetVersion: string | null, releaseVersion?: string | null, requestedAt?: Date | null) {
  const db = await getDb(); if (!db) return;
  await db.update(hosts).set({ agentUpgradeRequested: true, agentUpgradeTargetVersion: targetVersion, agentUpgradeReleaseVersion: releaseVersion || null, agentUpgradeRequestedAt: requestedAt || nowDate(), updatedAt: nowDate() }).where(eq(hosts.id, hostId));
  touchTopology(hostId);
}
export async function clearHostAgentUpgradeRequest(hostId: number) {
  const db = await getDb(); if (!db) return;
  await db.update(hosts).set({ agentUpgradeRequested: false, agentUpgradeTargetVersion: null, agentUpgradeReleaseVersion: null, updatedAt: nowDate() }).where(eq(hosts.id, hostId));
  touchTopology(hostId);
}
export async function clearStaleHostAgentUpgradeRequests(timeoutMs = AGENT_UPGRADE_REQUEST_TTL_MS) {
  if (!await getDb()) return 0;
  const res = await executeRaw(`UPDATE ${q("hosts")} SET ${q("agentUpgradeRequested")} = ?, ${q("agentUpgradeTargetVersion")} = NULL, ${q("agentUpgradeReleaseVersion")} = NULL, ${q("updatedAt")} = ? WHERE ${q("agentUpgradeRequested")} = ? AND ${q("agentUpgradeRequestedAt")} IS NOT NULL AND ${q("agentUpgradeRequestedAt")} <= ?`, [boolValue(false), nowSec(), boolValue(true), Math.floor((Date.now() - timeoutMs) / 1000)]);
  const cleared = rawAffectedRows(res);
  if (cleared > 0) touchTopology();
  return cleared;
}
export async function getHostsForTrafficAutoReset(reference = nowDate()) {
  const db = await getDb(); if (!db) return [];
  const { day } = billingCalendarParts(reference), monthStartSec = Math.floor(billingMonthStart(reference).getTime() / 1000);
  return db.select().from(hosts).where(and(eq(hosts.trafficAutoReset, true), sql`${hosts.trafficResetDay} <= ${day}`, sql`(${hosts.lastTrafficReset} IS NULL OR ${hosts.lastTrafficReset} < ${monthStartSec})`));
}
export async function getHostByAgentToken(token: string, installationId?: string) {
  const db = await getDb(); if (!db) return undefined;
  const trusted = and(eq(users.role, "admin"), eq(users.accountEnabled, true));
  const run = (w: boolean) => db.select({ host: hosts }).from(hosts).innerJoin(users, eq(hosts.userId, users.id)).where(and(eq(hosts.agentToken, token), ...(w ? [eq(hosts.agentInstallationId, installationId!)] : []), trusted)).orderBy(desc(hosts.id)).limit(1);
  return (await run(Boolean(installationId)))[0]?.host ?? (installationId ? (await run(false))[0]?.host : undefined);
}
export async function getHostAgentIdentityByToken(token: string, installationId?: string) {
  const db = await getDb(); if (!db) return undefined;
  const run = (w: boolean) => db.select({ id: hosts.id, name: hosts.name }).from(hosts).where(w ? and(eq(hosts.agentToken, token), eq(hosts.agentInstallationId, installationId!)) : eq(hosts.agentToken, token)).orderBy(desc(hosts.id)).limit(1);
  return (await run(Boolean(installationId)))[0] ?? (installationId ? (await run(false))[0] : undefined);
}
export async function getHostAgentPresenceById(id: number) {
  const db = await getDb();
  return db ? (await db.select({ id: hosts.id, name: hosts.name, ip: hosts.ip, ipv4: hosts.ipv4, ipv6: hosts.ipv6, isOnline: hosts.isOnline, lastHeartbeat: hosts.lastHeartbeat }).from(hosts).where(eq(hosts.id, id)).limit(1))[0] : undefined;
}
export async function getHostRuleDeleteBlockers(hostId: number) {
  const db = await getDb(); if (!db) return { ruleCount: 0, ruleOwners: [], managedRuleCount: 0, managedRuleOwners: [], pendingCleanupCount: 0 };
  await repairPortForwardRuleHostReferences(); await repairForwardGroupRuleIntegrity(hostId);
  const mgd = sql`${forwardRules.forwardGroupId} IS NOT NULL OR ${forwardRules.forwardGroupRuleId} IS NOT NULL OR ${forwardRules.forwardGroupMemberId} IS NOT NULL OR ${forwardRules.isForwardGroupTemplate} = ${sqlBool(true)} OR ${forwardRules.id} IN (SELECT ${forwardGroupMembers.ruleId} FROM ${forwardGroupMembers} WHERE ${forwardGroupMembers.ruleId} IS NOT NULL)`;
  const qO = (m: boolean) => db.select({ userId: forwardRules.userId, username: users.username, name: users.name, count: sqlCountAll() }).from(forwardRules).leftJoin(users, eq(users.id, forwardRules.userId)).where(sql`${forwardRules.hostId} = ${hostId} AND ${forwardRules.pendingDelete} = ${sqlBool(false)} AND ${m ? sql`(${mgd})` : sql`NOT (${mgd})`}`).groupBy(forwardRules.userId, users.username, users.name);
  const [ro, mo, pend] = await Promise.all([qO(false), qO(true), db.select({ c: sqlCountAll() }).from(forwardRules).where(sql`${forwardRules.hostId} = ${hostId} AND ${forwardRules.pendingDelete} = ${sqlBool(true)} AND ${forwardRules.isRunning} = ${sqlBool(true)} AND ${forwardRules.isForwardGroupTemplate} = ${sqlBool(false)}`)]);
  const norm = (rows: any[]) => rows.map((r) => ({ userId: Number(r.userId) || 0, username: String(r.username || "").trim() || null, name: String(r.name || "").trim() || null, ruleCount: Number(r.count) || 0 })).filter((o) => o.ruleCount > 0).sort((a, b) => b.ruleCount - a.ruleCount || a.userId - b.userId);
  const ruleOwners = norm(ro as any[]), managedRuleOwners = norm(mo as any[]);
  return { ruleCount: ruleOwners.reduce((t, o) => t + o.ruleCount, 0), ruleOwners, managedRuleCount: managedRuleOwners.reduce((t, o) => t + o.ruleCount, 0), managedRuleOwners, pendingCleanupCount: Number(pend[0]?.c) || 0 };
}
export async function releaseHostPendingRuleCleanup(hostId: number) {
  const db = await getDb(); if (!db) return 0;
  const where = sql`${forwardRules.hostId} = ${hostId} AND ${forwardRules.pendingDelete} = ${sqlBool(true)} AND ${forwardRules.isRunning} = ${sqlBool(true)}`;
  const count = Number((await db.select({ c: sqlCountAll() }).from(forwardRules).where(where))[0]?.c) || 0;
  if (count <= 0) return 0;
  await db.update(forwardRules).set({ isEnabled: false, isRunning: false, updatedAt: nowDate() }).where(where);
  touchTopology(hostId); return count;
}
