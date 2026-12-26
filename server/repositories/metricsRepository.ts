import { createHash } from "node:crypto";
import { and, asc, desc, eq, inArray, isNull, notInArray, or, sql } from "drizzle-orm";
import { forwardGroupLatencyStats, forwardGroupMembers, forwardGroups, forwardRules, hostMetrics, hosts, type InsertForwardGroupLatencyStat, type InsertHostMetric, type InsertTcpingStat, type InsertTrafficStat, type InsertTunnelLatencyStat, tcpingStats, tunnelLatencyStats, tunnels } from "../../drizzle/schema";
import { afterDatabaseCommit, boolLiteral, bucketExpression, executeRaw, getDatabaseKind, getDb, limitOffset, nowDate, queryRaw, quoteIdentifier as q, rawAffectedRows, registerDatabaseCloseHook, sqlCountAll, withDatabaseTransaction } from "../dbRuntime";
import { bulkInsertRows, chunkedQuery, clampPositiveInt, deleteExpiredHistoryRows, epochSeconds, groupByNum, inChunks, nowSec, optDate, posInt, probeCountSql, rowBool, rowDate, rowEpochSec, sqlBool, sqlPlaceholders, touchTopology, uniquePositiveIds, upsertCounterRows } from "./repositoryUtils";
import { getSetting, setSetting } from "./settingsRepository";
import { hasAgentProbeCounter, normalizeAgentProbeCounts, type AgentProbeCounter } from "../../shared/agentDtos";
import { LATENCY_HISTORY_HOURS, type ProbeStatistics } from "../../shared/diagnostics";
import { getForwardGroupChildRules, SELF_TEST_MAX_LIFETIME_SECONDS } from "./forwardRuleRepository";
import { getForwardGroups, scheduleForwardGroupFailover } from "./forwardGroupRepository";
import { getTunnelExitNodesByTunnelIds, getTunnelHopsByTunnelIds, getTunnels } from "./tunnelRepository";
import { HOST_ONLINE_TTL_MS, hostNetworkSpeed, hostTrafficExcluded } from "../../shared/hostMeta";
import { billingStartOfCalendarDay, operationsDay } from "../../shared/billingTime";
import { hostNetworkLive } from "../agentRuntimeState";
import { setBoundedMapValue } from "../boundedCache";
import { appendPanelLog } from "../_core/panelLogger";
import { dashboardSummaries } from "../backgroundSummaryCache";
import { pushAgentRefresh } from "../agentEvents";
import { invalidateAgentDesiredStateCache } from "../agentHeartbeatRoute";
import { clearTunnelRuntimeStatus } from "../linkLatencyState";
import { displayQueries } from "../displayQueryCache";

export type TrafficStatBatchItem = { stat: InsertTrafficStat; userId: number };
export type TimedOutForwardTest = { id: number; ruleId: number; hostId: number; message: string | null; requestMessage?: string | null; batchId?: string | null; timeoutSeconds?: number };
export type ProbeCounterKind = "rule" | "tunnel" | "forwardGroup";
export type ProbeCounterSnapshot = { kind: ProbeCounterKind; refId: number; hostId: number; probeKey: string; epoch: string; totalCount: number; totalSuccesses: number; batchCount: number; batchSuccesses: number };
export type HostTrafficMeasureMode = "outbound" | "both" | "max";
export type HostTrafficSampleInput = { hostId: number; bytesIn?: number; bytesOut?: number; agentBootId?: string | null; reportedAt?: Date };
type AggRow = { ruleId: number; hostId: number; userId: number; bytesIn: number; bytesOut: number; connections: number; recordedAt: Date };
type SummaryRow = { ruleId: number; hostId: number; bytesIn: number; bytesOut: number; connections: number };
type LatencyChild = { id: number; groupId: number; memberId: number };
type LatencyOpts = { since?: Date; until?: Date; limit?: number; bucketSeconds?: number; dayBoundaries?: Date[]; includeTrend?: boolean };
type ResourceBaseline = { groupId: number; ruleId: number; hostId: number; bytesIn: number; bytesOut: number; dailyIn: number; dailyOut: number; resetDay: number };
type CachedTcpingRow = { ruleId: number; hostId: number; latencyMs: number | null; isTimeout: boolean; probeCount: number; probeSuccesses: number; healthStatus: string | null; healthPending: boolean; recordedAt: Date };
type HostMetricSnapshot = { id: number; hostId: number; networkIn: number | null; networkOut: number | null; uptime?: number | null; recordedAt: Date; rn: number };
type CachedHostMetricRow = { id: number; hostId: number; cpuUsage: number | null; load1: number | null; load5: number | null; load15: number | null; memoryUsage: number | null; memoryUsed: number | null; swapUsage: number | null; swapUsed: number | null; swapTotal: number | null; networkIn: number | null; networkOut: number | null; diskUsage: number | null; diskUsed: number | null; diskTotal: number | null; uptime: number | null; recordedAt: Date };
type LatencyTable = "tcping_stats" | "tunnel_latency_stats" | "forward_group_latency_stats";
type LatencyIdColumn = "ruleId" | "tunnelId" | "groupId";
const BUCKET_MIN = 30, BUCKET_SEC = BUCKET_MIN * 60, BUCKET_RETENTION_H = 72, LEGACY_REPORT_H = 168;
const BUCKET_MARKER = "v3", BUCKET_SETTING = "trafficStatBucketsBackfilled", COUNTER_SETTING = "user-traffic-counters-v2", COUNTER_MARKER = "v2";
const warnedKeys = new Set<string>(), latestTcpingCache = new Map<number, CachedTcpingRow>(), hostBaselineCache = new Map<number, { bytesIn: number; bytesOut: number; bootId: string }>(), latestHostMetricCache = new Map<number, [CachedHostMetricRow, CachedHostMetricRow?]>();
let bucketsReadyState: boolean | null = null, syntheticHostMetricId = 0;
registerDatabaseCloseHook(() => { bucketsReadyState = null; latestTcpingCache.clear(); hostBaselineCache.clear(); latestHostMetricCache.clear(); syntheticHostMetricId = 0; });
const num = (v: unknown) => Number(v) || 0, optNum = (v: unknown) => (v == null ? null : Number(v) || 0);
const nonNeg = (v: unknown) => { const n = Number(v); return !Number.isFinite(n) || n <= 0 ? 0 : Math.min(Math.floor(n), Number.MAX_SAFE_INTEGER); };
const bucketOf = (sec: number, w = BUCKET_SEC) => Math.floor(sec / w) * w;
const retentionCutoff = (h: number) => Math.floor((Date.now() - Math.max(1, Math.floor(Number(h) || 0)) * 3_600_000) / 1000);
const canUseBuckets = (since?: Date) => !!since && epochSeconds(since) >= retentionCutoff(BUCKET_RETENTION_H);
const withProbeCounts = <T extends { isTimeout?: unknown; probeCount?: unknown; probeSuccesses?: unknown }>(s: T) => { const c = normalizeAgentProbeCounts(s, { legacyZeroAsSuccess: false }); return { ...s, ...c, isTimeout: c.probeSuccesses <= 0 }; };
const parentJoin = (c: string, p = "parent") => `LEFT JOIN ${q("forward_rules")} ${p} ON ${p}.${q("id")} = ${c}.${q("forwardGroupRuleId")} AND ${p}.${q("forwardGroupId")} = ${c}.${q("forwardGroupId")} AND ${p}.${q("isForwardGroupTemplate")} = ${boolLiteral(true)}`;
const tableCount = async (t: string) => Number((await queryRaw<any>(`SELECT COUNT(*) AS ${q("count")} FROM ${q(t)}`).catch(() => []))[0]?.count || 0);
const warnOnce = (key: string, label: string, err: unknown, ctx?: { ruleId?: number; hostId?: number; userId?: number }) => { if (warnedKeys.has(key)) return; warnedKeys.add(key); const d = [ctx?.ruleId && `rule=${ctx.ruleId}`, ctx?.hostId && `host=${ctx.hostId}`, ctx?.userId && `user=${ctx.userId}`].filter(Boolean).join(" "); console.warn(`${label} failed${d ? ` ${d}` : ""}; report will retry:`, err instanceof Error ? err.message : String(err)); };
const toTcpingRow = (r: any, fb?: Date): CachedTcpingRow => ({ ruleId: Number(r.ruleId || 0), hostId: Number(r.hostId || 0), latencyMs: r.latencyMs == null ? null : Number(r.latencyMs), isTimeout: rowBool(r.isTimeout), probeCount: Number(r.probeCount || 1), probeSuccesses: Number(r.probeSuccesses || 0), healthStatus: r.healthStatus ?? null, healthPending: rowBool(r.healthPending), recordedAt: r.recordedAt instanceof Date ? r.recordedAt : fb ?? rowDate(r.recordedAt) });
const HOST_METRIC_COLS = ["id", "hostId", "cpuUsage", "load1", "load5", "load15", "memoryUsage", "memoryUsed", "swapUsage", "swapUsed", "swapTotal", "networkIn", "networkOut", "diskUsage", "diskUsed", "diskTotal", "uptime", "recordedAt"] as const;
const HOST_TRAFFIC_COLS = ["id", "hostId", "bytesIn", "bytesOut", "lastSystemIn", "lastSystemOut", "lastDeltaIn", "lastDeltaOut", "lastAgentBootId", "lastReportedAt", "resetAt", "createdAt", "updatedAt"] as const;
const toHostMetricRow = (r: any, idOverride?: number): CachedHostMetricRow => ({ id: idOverride ?? Number(r.id || 0), hostId: Number(r.hostId || 0), cpuUsage: optNum(r.cpuUsage), load1: optNum(r.load1), load5: optNum(r.load5), load15: optNum(r.load15), memoryUsage: optNum(r.memoryUsage), memoryUsed: optNum(r.memoryUsed), swapUsage: optNum(r.swapUsage), swapUsed: optNum(r.swapUsed), swapTotal: optNum(r.swapTotal), networkIn: optNum(r.networkIn), networkOut: optNum(r.networkOut), diskUsage: optNum(r.diskUsage), diskUsed: optNum(r.diskUsed), diskTotal: optNum(r.diskTotal), uptime: optNum(r.uptime), recordedAt: r.recordedAt instanceof Date ? r.recordedAt : rowDate(r.recordedAt) });
async function upsertTrafficAggregates(rows: AggRow[]) {
  if (!rows.length) return;
  const now = epochSeconds(nowDate()), byUser = new Map<number, { userId: number; bytesIn: number; bytesOut: number; connections: number }>(), byBucket = new Map<string, AggRow & { bucketStart: number }>();
  for (const r of rows) {
    const u = byUser.get(r.userId) || { userId: r.userId, bytesIn: 0, bytesOut: 0, connections: 0 }; u.bytesIn += r.bytesIn; u.bytesOut += r.bytesOut; u.connections += r.connections; byUser.set(r.userId, u);
    const bs = bucketOf(epochSeconds(r.recordedAt)), bk = `${bs}:${r.ruleId}:${r.hostId}`, b = byBucket.get(bk);
    if (b) { b.userId = r.userId; b.bytesIn += r.bytesIn; b.bytesOut += r.bytesOut; b.connections += r.connections; } else byBucket.set(bk, { ...r, bucketStart: bs });
  }
  try {
    await upsertCounterRows({ table: "user_traffic_counters", columns: ["userId", "bytesIn", "bytesOut", "connections", "createdAt", "updatedAt"], keys: ["userId"], add: ["bytesIn", "bytesOut", "connections"], replace: ["updatedAt"], rows: Array.from(byUser.values()).sort((a, b) => a.userId - b.userId).map((r) => [r.userId, r.bytesIn, r.bytesOut, r.connections, now, now]) });
    await upsertCounterRows({ table: "forward_rule_traffic_counters", columns: ["ruleId", "hostId", "userId", "bytesIn", "bytesOut", "connections", "createdAt", "updatedAt"], keys: ["ruleId", "hostId"], add: ["bytesIn", "bytesOut", "connections"], replace: ["userId", "updatedAt"], rows: rows.map((r) => [r.ruleId, r.hostId, r.userId, r.bytesIn, r.bytesOut, r.connections, now, now]) });
  } catch (e) { warnOnce("user-counter", "[TrafficCounter] User counter update", e, rows[0]); throw e; }
  try { await upsertCounterRows({ table: "traffic_stat_buckets", columns: ["bucketStart", "bucketMinutes", "userId", "ruleId", "hostId", "bytesIn", "bytesOut", "connections", "updatedAt"], keys: ["bucketStart", "bucketMinutes", "ruleId", "hostId"], add: ["bytesIn", "bytesOut", "connections"], replace: ["userId", "updatedAt"], rows: Array.from(byBucket.values()).map((r) => [r.bucketStart, BUCKET_MIN, r.userId, r.ruleId, r.hostId, r.bytesIn, r.bytesOut, r.connections, now]) }); }
  catch (e) { warnOnce("traffic-bucket", "[TrafficSummary] Bucket update", e, rows[0]); throw e; }
}
export async function insertTrafficStatsBatch(items: TrafficStatBatchItem[]) {
  if (!items.length || !await getDb()) return { samples: 0, counters: 0, users: 0 };
  const raw: AggRow[] = [], byRH = new Map<string, AggRow>(), now = nowDate();
  for (const it of items) {
    const ruleId = posInt(it.stat.ruleId), hostId = posInt(it.stat.hostId); if (!ruleId || !hostId) continue;
    const row: AggRow = { ruleId, hostId, userId: posInt(it.userId), bytesIn: nonNeg(it.stat.bytesIn), bytesOut: nonNeg(it.stat.bytesOut), connections: Math.max(0, Math.floor(num(it.stat.connections))), recordedAt: it.stat.recordedAt instanceof Date ? it.stat.recordedAt : now };
    raw.push(row); if (!row.userId || (!row.bytesIn && !row.bytesOut && !row.connections)) continue;
    const k = `${ruleId}:${hostId}`, agg = byRH.get(k);
    if (agg) { agg.userId = row.userId; agg.bytesIn += row.bytesIn; agg.bytesOut += row.bytesOut; agg.connections += row.connections; if (row.recordedAt > agg.recordedAt) agg.recordedAt = row.recordedAt; } else byRH.set(k, { ...row });
  }
  if (!raw.length) return { samples: 0, counters: 0, users: 0 };
  const counterRows = Array.from(byRH.values());
  await bulkInsertRows("traffic_stats", ["ruleId", "hostId", "bytesIn", "bytesOut", "connections", "recordedAt"], raw.map((r) => [r.ruleId, r.hostId, r.bytesIn, r.bytesOut, r.connections, epochSeconds(r.recordedAt)]));
  await upsertTrafficAggregates(counterRows);
  return { samples: raw.length, counters: counterRows.length, users: new Set(counterRows.map((r) => r.userId)).size };
}
export async function claimAgentTrafficReport(hostId: number, reportId: string, producerId = ""): Promise<boolean> {
  const id = posInt(hostId), key = String(reportId || "").trim().slice(0, 128), producer = String(producerId || "").trim().slice(0, 128) || null;
  if (!id || !key) return false;
  const cols = `(${q("hostId")}, ${q("producerId")}, ${q("reportId")}, ${q("receivedAt")})`, isMy = getDatabaseKind() === "mysql";
  return rawAffectedRows(await executeRaw(isMy ? `INSERT IGNORE INTO ${q("agent_traffic_reports")} ${cols} VALUES (?, ?, ?, ?)` : `INSERT INTO ${q("agent_traffic_reports")} ${cols} VALUES (?, ?, ?, ?) ON CONFLICT (${q("hostId")}, ${q("reportId")}) DO NOTHING`, [id, producer, key, epochSeconds(nowDate())])) > 0;
}
export async function claimAgentTrafficReportsBatch(items: Array<{ hostId: number; reportId: string; producerId?: string }>): Promise<boolean[]> {
  if (!items.length) return [];
  const out = new Array<boolean>(items.length).fill(false), now = epochSeconds(nowDate()), seen = new Set<string>(), valid: Array<{ idx: number; hostId: number; reportId: string; producerId: string | null }> = [];
  for (let i = 0; i < items.length; i++) {
    const id = posInt(items[i].hostId), key = String(items[i].reportId || "").trim().slice(0, 128), dk = `${id}:${key}`;
    if (!id || !key || seen.has(dk)) continue; seen.add(dk);
    valid.push({ idx: i, hostId: id, reportId: key, producerId: String(items[i].producerId || "").trim().slice(0, 128) || null });
  }
  if (!valid.length) return out;
  if (getDatabaseKind() === "mysql") { for (const v of valid) out[v.idx] = await claimAgentTrafficReport(v.hostId, v.reportId, v.producerId || ""); return out; }
  const claimed = new Set<string>();
  for (const c of inChunks(valid, 100)) for (const r of await queryRaw<{ hostId: number; reportId: string }>(`INSERT INTO ${q("agent_traffic_reports")} (${q("hostId")}, ${q("producerId")}, ${q("reportId")}, ${q("receivedAt")}) VALUES ${c.map(() => "(?, ?, ?, ?)").join(", ")} ON CONFLICT (${q("hostId")}, ${q("reportId")}) DO NOTHING RETURNING ${q("hostId")} AS ${q("hostId")}, ${q("reportId")} AS ${q("reportId")}`, c.flatMap((v) => [v.hostId, v.producerId, v.reportId, now]))) claimed.add(`${Number(r.hostId)}:${String(r.reportId)}`);
  for (const v of valid) if (claimed.has(`${v.hostId}:${v.reportId}`)) out[v.idx] = true;
  return out;
}
export async function cleanOldTrafficStats(retainHours = 72) {
  if (!await getDb()) return;
  await deleteExpiredHistoryRows("agent_traffic_reports", "receivedAt", retentionCutoff(Math.max(retainHours, LEGACY_REPORT_H))).catch(() => undefined);
  await deleteExpiredHistoryRows("traffic_stats", "recordedAt", retentionCutoff(retainHours));
}
async function rebuildUserTrafficCountersFromRuleCounters(userIds?: number[]) {
  const ids = uniquePositiveIds(userIds); if (userIds !== undefined && !ids.length) return 0;
  const now = epochSeconds(nowDate()), head = `INSERT INTO ${q("user_traffic_counters")} (${q("userId")}, ${q("bytesIn")}, ${q("bytesOut")}, ${q("connections")}, ${q("createdAt")}, ${q("updatedAt")}) SELECT ${q("userId")}, COALESCE(SUM(${q("bytesIn")}), 0), COALESCE(SUM(${q("bytesOut")}), 0), COALESCE(SUM(${q("connections")}), 0), ?, ? FROM ${q("forward_rule_traffic_counters")}`;
  if (!ids.length) { await executeRaw(`DELETE FROM ${q("user_traffic_counters")}`); return rawAffectedRows(await executeRaw(`${head} GROUP BY ${q("userId")}`, [now, now])); }
  let n = 0;
  for (const b of inChunks(ids, 400)) { const w = ` WHERE ${q("userId")} IN (${sqlPlaceholders(b.length)})`; await executeRaw(`DELETE FROM ${q("user_traffic_counters")}${w}`, b); n += rawAffectedRows(await executeRaw(`${head}${w} GROUP BY ${q("userId")}`, [now, now, ...b])); }
  return n;
}
async function repairCounterOwnership() {
  const db = await getDb(); if (!db) return { counterRows: 0, bucketRows: 0 };
  const rules = await db.select({ id: forwardRules.id, userId: forwardRules.userId, groupId: forwardRules.forwardGroupId, parentRuleId: forwardRules.forwardGroupRuleId, isTemplate: forwardRules.isForwardGroupTemplate }).from(forwardRules) as any[];
  const byId = new Map(rules.filter((r) => posInt(r.id) && posInt(r.userId)).map((r) => [Number(r.id), { userId: Number(r.userId), groupId: Number(r.groupId || 0), isTemplate: rowBool(r.isTemplate) }])), byOwner = new Map<number, number[]>();
  for (const r of rules) { const rid = posInt(r.id), p = byId.get(posInt(r.parentRuleId)), owner = p?.isTemplate && p.groupId > 0 && p.groupId === posInt(r.groupId) ? p.userId : posInt(r.userId); if (rid && owner) (byOwner.get(owner) || (byOwner.set(owner, []), byOwner.get(owner)!)).push(rid); }
  let counterRows = 0, bucketRows = 0;
  for (const [owner, rids] of byOwner) for (const b of inChunks(rids, 500)) { const ph = sqlPlaceholders(b.length), ps = [owner, ...b, owner]; counterRows += rawAffectedRows(await executeRaw(`UPDATE ${q("forward_rule_traffic_counters")} SET ${q("userId")} = ? WHERE ${q("ruleId")} IN (${ph}) AND ${q("userId")} <> ?`, ps)); bucketRows += rawAffectedRows(await executeRaw(`UPDATE ${q("traffic_stat_buckets")} SET ${q("userId")} = ? WHERE ${q("ruleId")} IN (${ph}) AND ${q("userId")} <> ?`, ps)); }
  return { counterRows, bucketRows };
}
const getRuleCreatedAt = async (ruleId: number) => { const db = await getDb(), r = db ? (await db.select({ id: forwardRules.id, createdAt: forwardRules.createdAt }).from(forwardRules).where(eq(forwardRules.id, ruleId)).limit(1))[0] as any : null; return r ? { id: Number(r.id), createdAt: r.createdAt as Date } : null; };
export async function getTrafficStats(ruleId: number, limit = 60) {
  if (!await getDb()) return [];
  const rule = await getRuleCreatedAt(ruleId), { queryRuleIds, parentByChildRuleId } = await expandRuleIds([ruleId]), rids = queryRuleIds.length ? queryRuleIds : [ruleId], maxRows = clampPositiveInt(limit, 60, 500), lim = limitOffset(maxRows);
  const runChunk = (ids: number[]) => queryRaw<any>(`SELECT ${["id", "ruleId", "hostId", "bytesIn", "bytesOut", "connections", "recordedAt"].map(q).join(", ")} FROM ${q("traffic_stats")} WHERE ${q("ruleId")} IN (${sqlPlaceholders(ids.length)})${rule?.createdAt ? ` AND ${q("recordedAt")} >= ?` : ""} ORDER BY ${q("recordedAt")} DESC ${lim.sql}`, [...ids, ...(rule?.createdAt ? [epochSeconds(rule.createdAt)] : []), ...lim.params]);
  const rows = rids.length <= 400 ? await runChunk(rids) : (await chunkedQuery(rids, runChunk, 400)).sort((a: any, b: any) => rowDate(b.recordedAt).getTime() - rowDate(a.recordedAt).getTime()).slice(0, maxRows);
  return rows.map((r: any) => ({ ...r, ruleId: parentByChildRuleId.get(Number(r.ruleId)) || Number(r.ruleId), recordedAt: rowDate(r.recordedAt) }));
}
export async function resetRuleTrafficStats(ruleIds: number[]) {
  const req = uniquePositiveIds(ruleIds), out = { requestedRuleIds: req, clearedRuleIds: [] as number[], deletedStats: 0, deletedBuckets: 0, deletedCounters: 0, deletedTcping: 0, deletedForwardTests: 0, deletedGroupLatency: 0 };
  if (!await getDb() || !req.length) return out;
  const { queryRuleIds } = await expandRuleIds(req); out.clearedRuleIds = queryRuleIds.length ? queryRuleIds : req; const uids = new Set<number>(), gids = new Set<number>();
  for (const b of inChunks(out.clearedRuleIds, 500)) {
    const ph = sqlPlaceholders(b.length), del = (t: string) => executeRaw(`DELETE FROM ${q(t)} WHERE ${q("ruleId")} IN (${ph})`, b).then(rawAffectedRows);
    for (const r of await queryRaw<any>(`SELECT DISTINCT ${q("userId")} FROM ${q("forward_rule_traffic_counters")} WHERE ${q("ruleId")} IN (${ph})`, b).catch(() => [])) if (Number(r.userId) > 0) uids.add(Number(r.userId));
    for (const r of await queryRaw<any>(`SELECT DISTINCT ${q("forwardGroupId")} AS ${q("gid")} FROM ${q("forward_rules")} WHERE ${q("id")} IN (${ph}) AND ${q("forwardGroupId")} IS NOT NULL`, b)) if (Number(r.gid) > 0) gids.add(Number(r.gid));
    out.deletedStats += await del("traffic_stats"); out.deletedBuckets += await del("traffic_stat_buckets"); out.deletedCounters += await del("forward_rule_traffic_counters");
    await del("resource_traffic_baselines"); out.deletedTcping += await del("tcping_stats"); out.deletedForwardTests += await del("forward_tests");
  }
  const userIds = Array.from(uids);
  if (userIds.length) await rebuildUserTrafficCountersFromRuleCounters(userIds).catch((e) => console.warn("[TrafficCounter] User counter rebuild after rule reset skipped:", e instanceof Error ? e.message : String(e)));
  for (const b of inChunks(Array.from(gids), 500)) out.deletedGroupLatency += rawAffectedRows(await executeRaw(`DELETE FROM ${q("forward_group_latency_stats")} WHERE ${q("groupId")} IN (${sqlPlaceholders(b.length)})`, b));
  await afterDatabaseCommit(() => { dashboardSummaries.clear(userIds); for (const id of out.clearedRuleIds) latestTcpingCache.delete(id); });
  return out;
}
const bucketsReady = async () => (bucketsReadyState ??= (await getSetting(BUCKET_SETTING).catch(() => null)) === BUCKET_MARKER);
export async function cleanOldTrafficStatBuckets(retainHours = 72) { if (await getDb()) await deleteExpiredHistoryRows("traffic_stat_buckets", "bucketStart", Math.max(0, retentionCutoff(retainHours) - BUCKET_SEC), { whereSql: `${q("bucketMinutes")} = ?`, whereParams: [BUCKET_MIN] }); }
export async function ensureTrafficStatBucketsBackfilled(options: { force?: boolean; preserveExisting?: boolean; logger?: Pick<typeof console, "info" | "warn"> } = {}) {
  const logger = options.logger ?? console; if (!await getDb()) return { skipped: true, rows: 0 };
  if (options.preserveExisting) { const ex = await tableCount("traffic_stat_buckets"); if (ex > 0) { await setSetting(BUCKET_SETTING, BUCKET_MARKER); await setSetting("trafficStatBucketsBackfilledAt", String(nowSec())); bucketsReadyState = true; logger.info?.(`[TrafficSummary] Imported buckets preserved rows=${ex}`); return { skipped: true, rows: ex }; } }
  if (!options.force && (await getSetting(BUCKET_SETTING).catch(() => null)) === BUCKET_MARKER) { bucketsReadyState = true; logger.info?.(`[TrafficSummary] Bucket backfill already completed marker=${BUCKET_MARKER}; skipping`); return { skipped: true, rows: 0 }; }
  const t0 = Date.now(), bSql = bucketExpression("ts", "recordedAt", BUCKET_SEC);
  const rows = await withDatabaseTransaction(async () => {
    await executeRaw(`DELETE FROM ${q("traffic_stat_buckets")}`);
    const res = await executeRaw(`INSERT INTO ${q("traffic_stat_buckets")} (${["bucketStart", "bucketMinutes", "userId", "ruleId", "hostId", "bytesIn", "bytesOut", "connections", "updatedAt"].map(q).join(", ")}) SELECT ${bSql}, ?, COALESCE(parent.${q("userId")}, fr.${q("userId")}), ts.${q("ruleId")}, ts.${q("hostId")}, COALESCE(SUM(ts.${q("bytesIn")}), 0), COALESCE(SUM(ts.${q("bytesOut")}), 0), COALESCE(SUM(ts.${q("connections")}), 0), ? FROM ${q("traffic_stats")} ts INNER JOIN ${q("forward_rules")} fr ON fr.${q("id")} = ts.${q("ruleId")} ${parentJoin("fr")} GROUP BY ${bSql}, COALESCE(parent.${q("userId")}, fr.${q("userId")}), ts.${q("ruleId")}, ts.${q("hostId")}`, [BUCKET_MIN, nowSec()]);
    await setSetting(BUCKET_SETTING, BUCKET_MARKER); await setSetting("trafficStatBucketsBackfilledAt", String(nowSec())); return rawAffectedRows(res);
  });
  bucketsReadyState = true; logger.info?.(`[TrafficSummary] Bucket backfill complete marker=${BUCKET_MARKER} rows=${rows} elapsedMs=${Date.now() - t0}`);
  return { skipped: false, rows };
}
export async function ensureUserTrafficCountersBackfilled(options: { force?: boolean; preserveExisting?: boolean; logger?: Pick<typeof console, "info" | "warn"> } = {}) {
  const logger = options.logger ?? console; if (!await getDb()) return { skipped: true, rows: 0 };
  const preserve = async (rr: number, ur: number) => { const rep = await withDatabaseTransaction(async () => ({ ...await repairCounterOwnership(), rebuiltUserRows: rr > 0 ? await rebuildUserTrafficCountersFromRuleCounters() : ur })); await setSetting(COUNTER_SETTING, COUNTER_MARKER); return rep; };
  if (options.preserveExisting) { const [rr, ur] = await Promise.all([tableCount("forward_rule_traffic_counters"), tableCount("user_traffic_counters")]); if (rr > 0 || ur > 0) { const rep = await preserve(rr, ur); logger.info?.(`[TrafficCounter] Imported cumulative counters preserved ruleRows=${rr} userRows=${ur} repairedRules=${rep.counterRows} repairedBuckets=${rep.bucketRows}`); return { skipped: true, rows: rr + rep.rebuiltUserRows }; } }
  if (!options.force && (await getSetting(COUNTER_SETTING).catch(() => null)) === COUNTER_MARKER) { logger.info?.("[TrafficCounter] User/rule counter backfill already completed; skipping"); return { skipped: true, rows: 0 }; }
  const existing = await tableCount("forward_rule_traffic_counters");
  if (!options.force && existing > 0) { const rep = await preserve(existing, 0); logger.info?.(`[TrafficCounter] Existing cumulative counters detected rows=${existing}; preserving repairedRules=${rep.counterRows} repairedBuckets=${rep.bucketRows}`); return { skipped: true, rows: existing + rep.rebuiltUserRows }; }
  const t0 = Date.now(), cols = `(${["ruleId", "hostId", "userId", "bytesIn", "bytesOut", "connections", "createdAt", "updatedAt"].map(q).join(", ")})`;
  const rebuilt = await withDatabaseTransaction(async () => {
    const now = nowSec(); await executeRaw(`DELETE FROM ${q("forward_rule_traffic_counters")}`); await executeRaw(`DELETE FROM ${q("user_traffic_counters")}`);
    let ruleRows = 0;
    if (await tableCount("traffic_stats") > 0) ruleRows = rawAffectedRows(await executeRaw(`INSERT INTO ${q("forward_rule_traffic_counters")} ${cols} SELECT ts.${q("ruleId")}, ts.${q("hostId")}, COALESCE(parent.${q("userId")}, fr.${q("userId")}), COALESCE(SUM(ts.${q("bytesIn")}), 0), COALESCE(SUM(ts.${q("bytesOut")}), 0), COALESCE(SUM(ts.${q("connections")}), 0), ?, ? FROM ${q("traffic_stats")} ts INNER JOIN ${q("forward_rules")} fr ON fr.${q("id")} = ts.${q("ruleId")} ${parentJoin("fr")} GROUP BY ts.${q("ruleId")}, ts.${q("hostId")}, COALESCE(parent.${q("userId")}, fr.${q("userId")})`, [now, now]));
    else if (await tableCount("traffic_stat_buckets") > 0) ruleRows = rawAffectedRows(await executeRaw(`INSERT INTO ${q("forward_rule_traffic_counters")} ${cols} SELECT b.${q("ruleId")}, b.${q("hostId")}, COALESCE(parent.${q("userId")}, fr.${q("userId")}, b.${q("userId")}), COALESCE(SUM(b.${q("bytesIn")}), 0), COALESCE(SUM(b.${q("bytesOut")}), 0), COALESCE(SUM(b.${q("connections")}), 0), ?, ? FROM ${q("traffic_stat_buckets")} b LEFT JOIN ${q("forward_rules")} fr ON fr.${q("id")} = b.${q("ruleId")} ${parentJoin("fr")} WHERE b.${q("bucketMinutes")} = ? GROUP BY b.${q("ruleId")}, b.${q("hostId")}, COALESCE(parent.${q("userId")}, fr.${q("userId")}, b.${q("userId")})`, [now, now, BUCKET_MIN]));
    return { ...await repairCounterOwnership(), ruleRows, userRows: await rebuildUserTrafficCountersFromRuleCounters() };
  });
  await setSetting(COUNTER_SETTING, COUNTER_MARKER); await setSetting("userTrafficCountersBackfilledAt", String(nowSec()));
  logger.info?.(`[TrafficCounter] User/rule counter backfill complete ruleRows=${rebuilt.ruleRows} userRows=${rebuilt.userRows} repairedRules=${rebuilt.counterRows} repairedBuckets=${rebuilt.bucketRows} elapsedMs=${Date.now() - t0}`);
  return { skipped: false, rows: rebuilt.ruleRows + rebuilt.userRows };
}
function scopedTrafficSource(table: string, alias: string, userId?: number, storedOwner = false) {
  if (!userId) return { sql: `${q(table)} ${alias}`, params: [] as number[] };
  const ownedSql = `SELECT own.${q("id")} FROM ${q("forward_rules")} own LEFT JOIN ${q("forward_rules")} op ON op.${q("id")} = own.${q("forwardGroupRuleId")} AND op.${q("forwardGroupId")} = own.${q("forwardGroupId")} AND op.${q("isForwardGroupTemplate")} = ${boolLiteral(true)} WHERE own.${q("userId")} = ? AND (op.${q("id")} IS NULL OR op.${q("userId")} = ?) UNION SELECT ch.${q("id")} FROM ${q("forward_rules")} rt CROSS JOIN ${q("forward_rules")} ch WHERE rt.${q("userId")} = ? AND ch.${q("forwardGroupRuleId")} = rt.${q("id")} AND ch.${q("forwardGroupId")} = rt.${q("forwardGroupId")} AND ch.${q("forwardGroupRuleId")} IS NOT NULL AND rt.${q("isForwardGroupTemplate")} = ${boolLiteral(true)}`;
  const hist = storedOwner ? ` UNION ALL SELECT h.* FROM ${q(table)} h WHERE h.${q("userId")} = ? AND NOT EXISTS (SELECT 1 FROM ${q("forward_rules")} cr WHERE cr.${q("id")} = h.${q("ruleId")})` : "";
  return { sql: `(SELECT sc.* FROM ${q(table)} sc WHERE sc.${q("ruleId")} IN (${ownedSql})${hist}) ${alias}`, params: [userId, userId, userId, ...(storedOwner ? [userId] : [])] };
}
async function querySummary(spec: { table: "traffic_stat_buckets" | "traffic_stats" | "forward_rule_traffic_counters"; alias: string; hasOwnUser: boolean; innerRules?: boolean; extra?: string[]; extraP?: any[]; sinceCol?: string; sinceVal?: number; opts: { userId?: number; hostId?: number; ruleIds?: number[] }; swallow?: boolean }) {
  const { alias: a, opts } = spec, src = scopedTrafficSource(spec.table, a, opts.userId, spec.hasOwnUser), baseConds = [...(spec.extra || [])], baseParams: any[] = [...(spec.extraP || [])];
  if (opts.hostId) { baseConds.push(`${a}.${q("hostId")} = ?`); baseParams.push(opts.hostId); }
  if (spec.sinceCol && spec.sinceVal !== undefined) { baseConds.push(`${a}.${q(spec.sinceCol)} >= ?`); baseParams.push(spec.sinceVal); }
  if (opts.userId) { baseConds.push(`COALESCE(parent.${q("userId")}, fr.${q("userId")}${spec.hasOwnUser ? `, ${a}.${q("userId")}` : ""}) = ?`); baseParams.push(opts.userId); }
  const join = spec.innerRules ? `INNER JOIN ${q("forward_rules")} fr ON fr.${q("id")} = ${a}.${q("ruleId")} ${parentJoin("fr")}` : opts.userId ? `LEFT JOIN ${q("forward_rules")} fr ON fr.${q("id")} = ${a}.${q("ruleId")} ${parentJoin("fr")}` : "";
  const runOnce = (cids?: number[]) => { const cs = cids?.length ? [...baseConds, `${a}.${q("ruleId")} IN (${sqlPlaceholders(cids.length)})`] : baseConds, ps = cids?.length ? [...baseParams, ...cids] : baseParams; return queryRaw<SummaryRow>(`SELECT ${a}.${q("ruleId")} AS ${q("ruleId")}, ${a}.${q("hostId")} AS ${q("hostId")}, COALESCE(SUM(${a}.${q("bytesIn")}), 0) AS ${q("bytesIn")}, COALESCE(SUM(${a}.${q("bytesOut")}), 0) AS ${q("bytesOut")}, COALESCE(SUM(${a}.${q("connections")}), 0) AS ${q("connections")} FROM ${src.sql} ${join}${cs.length ? ` WHERE ${cs.join(" AND ")}` : ""} GROUP BY ${a}.${q("ruleId")}, ${a}.${q("hostId")}`, [...src.params, ...ps]); };
  const uniq = opts.ruleIds?.length ? uniquePositiveIds(opts.ruleIds) : null, p = uniq && uniq.length > 400 ? chunkedQuery(uniq, runOnce, 400) : runOnce(uniq ?? undefined);
  const rows = spec.swallow ? await p.catch(() => null) : await p;
  return rows ? (rows as any[]).map((r) => ({ ruleId: Number(r.ruleId), hostId: Number(r.hostId), bytesIn: num(r.bytesIn), bytesOut: num(r.bytesOut), connections: num(r.connections) })).filter((r) => r.ruleId > 0 && r.hostId > 0) : null;
}
const summaryFromStats = async (opts: { userId?: number; hostId?: number; since?: Date; untilSec?: number; ruleIds?: number[] }) => (await querySummary({ table: "traffic_stats", alias: "ts", hasOwnUser: false, innerRules: true, sinceCol: "recordedAt", sinceVal: opts.since ? epochSeconds(opts.since) : undefined, ...(opts.untilSec !== undefined ? { extra: [`ts.${q("recordedAt")} < ?`], extraP: [opts.untilSec] } : {}), opts })) || [];
const summaryFromCounters = async (opts: { userId?: number; hostId?: number; ruleIds?: number[] }) => (await querySummary({ table: "forward_rule_traffic_counters", alias: "c", hasOwnUser: true, opts, swallow: true })) || [];
// 100x winner: read rolled-up 30m traffic_stat_buckets directly; combine leading raw slice only when mid-bucket.
export async function summaryForPeriod(opts: { userId?: number; hostId?: number; since: Date; ruleIds?: number[] }) {
  if (await bucketsReady() && canUseBuckets(opts.since)) {
    const sinceSec = epochSeconds(opts.since), aligned = bucketOf(sinceSec);
    if (sinceSec === aligned) { const bRows = await querySummary({ table: "traffic_stat_buckets", alias: "b", hasOwnUser: true, extra: [`b.${q("bucketMinutes")} = ?`], extraP: [BUCKET_MIN], sinceCol: "bucketStart", sinceVal: aligned, opts, swallow: true }); if (bRows !== null) return bRows; }
    else {
      const nextBucket = aligned + BUCKET_SEC;
      const [bRows, edgeRaw] = await Promise.all([querySummary({ table: "traffic_stat_buckets", alias: "b", hasOwnUser: true, extra: [`b.${q("bucketMinutes")} = ?`], extraP: [BUCKET_MIN], sinceCol: "bucketStart", sinceVal: nextBucket, opts, swallow: true }), summaryFromStats({ ...opts, untilSec: nextBucket }).catch(() => null)]);
      if (bRows !== null && edgeRaw !== null) return edgeRaw.length ? mergeSummary([...bRows, ...edgeRaw]) : bRows;
    }
  }
  return summaryFromStats(opts);
}
function mergeSummary(rows: SummaryRow[]) { const m = new Map<string, SummaryRow>(); for (const r of rows) { const k = `${r.ruleId}:${r.hostId}`, p = m.get(k); if (p) { p.bytesIn += r.bytesIn; p.bytesOut += r.bytesOut; p.connections += r.connections; } else m.set(k, { ...r }); } return Array.from(m.values()); }
const groupModeMap = async (gids: number[]) => { const db = await getDb(), ids = uniquePositiveIds(gids); return !db || !ids.length ? new Map<number, string>() : new Map(((await chunkedQuery(ids, (c) => db.select({ id: forwardGroups.id, groupMode: forwardGroups.groupMode }).from(forwardGroups).where(inArray(forwardGroups.id, c)))) as any[]).map((r) => [Number(r.id), String(r.groupMode || "failover")])); };
const chainGroupForTemplate = async (ruleId: number) => { const db = await getDb(), id = posInt(ruleId); return !db || !id ? null : posInt(((await db.select({ gid: forwardRules.forwardGroupId }).from(forwardRules).innerJoin(forwardGroups, eq(forwardGroups.id, forwardRules.forwardGroupId)).where(and(eq(forwardRules.id, id), eq(forwardRules.pendingDelete, false), eq(forwardGroups.groupMode, "chain"))).limit(1)) as any[])[0]?.gid) || null; };
async function firstEnabledByGroup(groupIds: number[]) {
  const db = await getDb(), ids = uniquePositiveIds(groupIds), map = new Map<number, { id: number; hostId: number; priority: number }>(); if (!db || !ids.length) return map;
  for (const r of await chunkedQuery(ids, (c) => db.select({ id: forwardGroupMembers.id, groupId: forwardGroupMembers.groupId, hostId: forwardGroupMembers.hostId, priority: forwardGroupMembers.priority }).from(forwardGroupMembers).where(and(inArray(forwardGroupMembers.groupId, c), eq(forwardGroupMembers.isEnabled, true)))) as any[]) {
    const gid = posInt(r.groupId), id = posInt(r.id), pri = Number(r.priority || 0), prev = map.get(gid);
    if (gid && id && (!prev || pri < prev.priority || (pri === prev.priority && id < prev.id))) map.set(gid, { id, hostId: posInt(r.hostId), priority: pri });
  }
  return map;
}
async function activeMemberByGroup(groupIds: number[]) {
  const db = await getDb(), ids = uniquePositiveIds(groupIds), map = new Map<number, number>(); if (!db || !ids.length) return map;
  for (const r of await chunkedQuery(ids, (c) => db.select({ id: forwardGroups.id, activeMemberId: forwardGroups.activeMemberId }).from(forwardGroups).where(inArray(forwardGroups.id, c))) as any[]) if (posInt(r.id) && posInt(r.activeMemberId)) map.set(Number(r.id), Number(r.activeMemberId));
  return map;
}
const pickLatencyChild = (rows: LatencyChild[], pref: number[], fb?: (r: LatencyChild) => boolean) => { for (const mid of uniquePositiveIds(pref)) { const m = rows.find((r) => Number(r.memberId) === mid); if (m) return m; } return (fb && rows.find(fb)) || rows[0]; };
async function filterChainChildren<T extends { groupId: number; memberId: number; hostId: number }>(rows: T[]) {
  const modes = await groupModeMap(rows.map((r) => r.groupId)), first = await firstEnabledByGroup(rows.filter((r) => modes.get(r.groupId) === "chain").map((r) => r.groupId));
  return rows.filter((r) => { if (modes.get(r.groupId) !== "chain") return true; const f = first.get(r.groupId); return Number(f?.id || 0) === r.memberId && (!Number(f?.hostId || 0) || Number(f?.hostId || 0) === r.hostId); });
}
async function expandRuleIds(ruleIds: number[]) {
  const req = uniquePositiveIds(ruleIds), db = req.length ? await getDb() : null; if (!db) return { queryRuleIds: [] as number[], parentByChildRuleId: new Map<number, number>() };
  const rows = await chunkedQuery(req, (c) => db.select({ id: forwardRules.id, parentId: forwardRules.forwardGroupRuleId, groupId: forwardRules.forwardGroupId, memberId: forwardRules.forwardGroupMemberId, hostId: forwardRules.hostId }).from(forwardRules).where(and(inArray(forwardRules.forwardGroupRuleId, c), sql`(${forwardRules.pendingDelete} = ${sqlBool(false)} OR EXISTS (SELECT 1 FROM ${forwardGroups} WHERE ${forwardGroups.id} = ${forwardRules.forwardGroupId} AND ${forwardGroups.groupMode} = 'port'))`)));
  const kids = await filterChainChildren((rows as any[]).map((r) => ({ id: posInt(r.id), parentId: posInt(r.parentId), groupId: posInt(r.groupId), memberId: posInt(r.memberId), hostId: posInt(r.hostId) })).filter((r) => r.id && r.parentId));
  return { queryRuleIds: uniquePositiveIds([...req, ...kids.map((r) => r.id)]), parentByChildRuleId: new Map(kids.map((r) => [r.id, r.parentId])) };
}
async function normalizeSummaryRows(rows: SummaryRow[], opts: { userId?: number; hostId?: number }, reqIds: number[]) {
  const db = await getDb(); if (!db) return rows;
  let res = rows; const cids = uniquePositiveIds(res.map((r) => r.ruleId));
  if (cids.length) {
    const kids = await filterChainChildren(((await chunkedQuery(cids, (c) => db.select({ id: forwardRules.id, parentId: forwardRules.forwardGroupRuleId, groupId: forwardRules.forwardGroupId, memberId: forwardRules.forwardGroupMemberId, hostId: forwardRules.hostId }).from(forwardRules).where(and(inArray(forwardRules.id, c), sql`${forwardRules.forwardGroupRuleId} IS NOT NULL`)))) as any[]).map((r) => ({ id: posInt(r.id), parentId: posInt(r.parentId), groupId: posInt(r.groupId), memberId: posInt(r.memberId), hostId: posInt(r.hostId) })));
    const pMap = new Map(kids.map((r) => [r.id, { parentId: r.parentId, hostId: r.hostId }]));
    if (pMap.size) res = mergeSummary(res.map((it) => { const p = pMap.get(it.ruleId); return p ? { ...it, ruleId: p.parentId, hostId: p.hostId } : it; }));
  }
  if (opts.userId) { const ok = new Set((await db.select({ id: forwardRules.id }).from(forwardRules).where(eq(forwardRules.userId, opts.userId))).map((r: any) => Number(r.id))); res = res.filter((r) => ok.has(r.ruleId)); }
  if (reqIds.length) {
    const selId = (ids: number[], extra: any[] = []) => chunkedQuery<number, any>(ids, (c) => db.select({ id: forwardRules.id, hostId: forwardRules.hostId, sourcePort: forwardRules.sourcePort, userId: forwardRules.userId }).from(forwardRules).where(and(inArray(forwardRules.id, c), ...extra)));
    const idKey = (r: any) => (r ? `${posInt(r.userId)}:${posInt(r.hostId)}:${posInt(r.sourcePort)}` : "");
    const visRows = await selId(reqIds, [eq(forwardRules.pendingDelete, false), ...(opts.userId ? [eq(forwardRules.userId, opts.userId)] : []), ...(opts.hostId ? [eq(forwardRules.hostId, opts.hostId)] : [])]);
    const visSet = new Set(visRows.map((r) => Number(r.id))), byKey = new Map(visRows.map((r) => [idKey(r), r] as const).filter(([k]) => !!k));
    const byId = new Map((await selId(uniquePositiveIds(res.map((r) => r.ruleId)))).map((r) => [Number(r.id), r]));
    res = mergeSummary(res.map((it) => { if (visSet.has(it.ruleId)) return it; const cur = byKey.get(idKey(byId.get(it.ruleId))); return cur ? { ...it, ruleId: Number(cur.id), hostId: Number(cur.hostId) } : it; })).filter((it) => visSet.has(it.ruleId));
    const existing = new Set(res.map((i) => `${i.ruleId}:${i.hostId}`));
    for (const r of visRows) { const k = `${Number(r.id)}:${Number(r.hostId)}`; if (!existing.has(k)) { res.push({ ruleId: Number(r.id), hostId: Number(r.hostId), bytesIn: 0, bytesOut: 0, connections: 0 }); existing.add(k); } }
  }
  return res;
}
const emptyLat = (rows: SummaryRow[]) => rows.map((r) => ({ ...r, latestLatencyMs: null as number | null, latestLatencyIsTimeout: false, latestLatencyAt: null as Date | null }));
const preferLat = (cur: { recordedAt?: Date | string | null } | null | undefined, cand: { recordedAt?: Date | string | null }) => { const c = cur?.recordedAt ? new Date(cur.recordedAt).getTime() : 0, n = cand.recordedAt ? new Date(cand.recordedAt).getTime() : 0; return !Number.isFinite(n) || n <= 0 ? c <= 0 : !Number.isFinite(c) || n >= c; };
export async function getTotalTraffic(userId?: number) { if (!await getDb()) return { totalIn: 0, totalOut: 0 }; const rows = await queryRaw<any>(`SELECT COALESCE(SUM(${q("bytesIn")}), 0) AS ${q("totalIn")}, COALESCE(SUM(${q("bytesOut")}), 0) AS ${q("totalOut")} FROM ${q("user_traffic_counters")}${userId ? ` WHERE ${q("userId")} = ?` : ""}`, userId ? [userId] : []).catch(() => []); return { totalIn: num(rows[0]?.totalIn), totalOut: num(rows[0]?.totalOut) }; }
export const getForwardGroupTrafficSummaries = (groupIds: number[], userId?: number) => getResourceTrafficSummaries("group", groupIds, userId);
export const getTunnelTrafficSummaries = (tunnelIds: number[], userId?: number) => getResourceTrafficSummaries("tunnel", tunnelIds, userId);
export async function resetPortForwardResourceTraffic(groupId: number) {
  return withDatabaseTransaction(async () => {
    const [grp] = await queryRaw<{ groupMode: string }>(`SELECT ${q("groupMode")} FROM ${q("forward_groups")} WHERE ${q("id")} = ?`, [groupId]);
    if (!grp) throw new Error("转发资源不存在"); if (grp.groupMode !== "port") throw new Error("仅端口转发资源支持重置统计流量");
    const snap = new Map<string, ResourceBaseline>(); await getResourceTrafficSummaries("group", [groupId], undefined, snap);
    await executeRaw(`DELETE FROM ${q("resource_traffic_baselines")} WHERE ${q("groupId")} = ?`, [groupId]);
    const resetAt = nowSec(), cols = ["groupId", "ruleId", "hostId", "bytesIn", "bytesOut", "dailyIn", "dailyOut", "resetDay", "resetAt"] as const, rows = Array.from(snap.values());
    await bulkInsertRows("resource_traffic_baselines", cols, rows.map((r) => cols.map((c) => (c === "resetAt" ? resetAt : r[c]))));
    return { success: true, ruleCount: new Set(rows.map((r) => r.ruleId)).size };
  });
}
async function getResourceTrafficSummaries(kind: "group" | "tunnel", resourceIds: number[], userId?: number, snapshot?: Map<string, ResourceBaseline>) {
  const ids = uniquePositiveIds(resourceIds), totals = new Map(ids.map((id) => [id, { bytesIn: 0, bytesOut: 0, totalBytes: 0, ruleCount: 0, daily: { bytesIn: 0, bytesOut: 0, totalBytes: 0 } }]));
  if (!await getDb() || !ids.length) return totals;
  const bKey = (g: number, r: number, h: number) => `${g}:${r}:${h}`;
  const baselines = new Map((kind === "group" && !snapshot ? await chunkedQuery(ids, (c) => queryRaw<ResourceBaseline>(`SELECT * FROM ${q("resource_traffic_baselines")} WHERE ${q("groupId")} IN (${sqlPlaceholders(c.length)})`, c), 400) : []).map((r) => [bKey(Number(r.groupId), Number(r.ruleId), Number(r.hostId)), r]));
  const rules = await chunkedQuery(ids, (c) => {
    const ph = sqlPlaceholders(c.length);
    return queryRaw<any>(`SELECT r.${q("id")}, COALESCE(p.${q("id")}, r.${q("id")}) AS ${q("logicalRuleId")}, r.${q("forwardGroupId")} AS ${q("groupId")}, r.${q("tunnelId")} AS ${q("tunnelId")}, g.${q("entryGroupId")} AS ${q("groupEntryId")}, t.${q("entryGroupId")} AS ${q("tunnelEntryId")}, t.${q("exitGroupId")} AS ${q("tunnelExitId")} FROM ${q("forward_rules")} r LEFT JOIN ${q("forward_rules")} p ON p.${q("id")} = r.${q("forwardGroupRuleId")} AND p.${q("forwardGroupId")} = r.${q("forwardGroupId")} AND p.${q("isForwardGroupTemplate")} = ${boolLiteral(true)} AND p.${q("pendingDelete")} = ${boolLiteral(false)} LEFT JOIN ${q("forward_groups")} g ON g.${q("id")} = r.${q("forwardGroupId")} LEFT JOIN ${q("forward_group_members")} m ON m.${q("id")} = r.${q("forwardGroupMemberId")} AND m.${q("groupId")} = r.${q("forwardGroupId")} AND m.${q("memberType")} = 'tunnel' AND m.${q("tunnelId")} = r.${q("tunnelId")} LEFT JOIN ${q("tunnels")} t ON t.${q("id")} = r.${q("tunnelId")} WHERE r.${q("pendingDelete")} = ${boolLiteral(false)} AND (r.${q("forwardGroupRuleId")} IS NULL OR (p.${q("id")} IS NOT NULL AND m.${q("id")} IS NOT NULL))${userId !== undefined ? ` AND COALESCE(p.${q("userId")}, r.${q("userId")}) = ?` : ""} AND ${kind === "tunnel" ? `r.${q("tunnelId")} IN (${ph})` : `((r.${q("forwardGroupRuleId")} IS NULL AND (r.${q("forwardGroupId")} IN (${ph}) OR g.${q("entryGroupId")} IN (${ph}))) OR t.${q("entryGroupId")} IN (${ph}) OR t.${q("exitGroupId")} IN (${ph}))`}`, [...(userId !== undefined ? [userId] : []), ...c, ...(kind === "group" ? [...c, ...c, ...c] : [])]);
  }, 200);
  const resByRule = new Map<number, { logicalRuleId: number; resourceIds: number[] }>(), logicalByRes = new Map(ids.map((id) => [id, new Set<number>()]));
  for (const r of rules) {
    const rids = uniquePositiveIds(kind === "tunnel" ? [r.tunnelId] : [...(Number(r.id) === Number(r.logicalRuleId) ? [r.groupId, r.groupEntryId] : []), r.tunnelEntryId, r.tunnelExitId]).filter((id) => totals.has(id));
    resByRule.set(Number(r.id), { logicalRuleId: Number(r.logicalRuleId), resourceIds: rids });
    for (const id of rids) logicalByRes.get(id)?.add(Number(r.logicalRuleId));
  }
  const refs = await chunkedQuery(ids, (c) => {
    const ph = sqlPlaceholders(c.length);
    return queryRaw<any>(`SELECT DISTINCT COALESCE(p.${q("id")}, r.${q("id")}) AS ${q("logicalRuleId")}, m.${q("tunnelId")} AS ${q("tunnelId")}, t.${q("entryGroupId")} AS ${q("tunnelEntryId")}, t.${q("exitGroupId")} AS ${q("tunnelExitId")} FROM ${q("forward_group_members")} m INNER JOIN ${q("tunnels")} t ON t.${q("id")} = m.${q("tunnelId")} INNER JOIN ${q("forward_rules")} r ON r.${q("forwardGroupId")} = m.${q("groupId")} AND r.${q("isForwardGroupTemplate")} = ${boolLiteral(true)} AND r.${q("pendingDelete")} = ${boolLiteral(false)} LEFT JOIN ${q("forward_rules")} p ON p.${q("id")} = r.${q("forwardGroupRuleId")} WHERE m.${q("memberType")} = 'tunnel'${userId !== undefined ? ` AND r.${q("userId")} = ?` : ""} AND ${kind === "tunnel" ? `m.${q("tunnelId")} IN (${ph})` : `(t.${q("entryGroupId")} IN (${ph}) OR t.${q("exitGroupId")} IN (${ph}))`}`, [...(userId !== undefined ? [userId] : []), ...c, ...(kind === "group" ? c : [])]);
  }, 200);
  for (const l of refs) for (const id of (kind === "tunnel" ? [l.tunnelId] : [l.tunnelEntryId, l.tunnelExitId]).map(Number)) logicalByRes.get(id)?.add(Number(l.logicalRuleId));
  for (const [id, set] of logicalByRes) totals.get(id)!.ruleCount = set.size;
  const since = billingStartOfCalendarDay(nowDate()), resetDay = epochSeconds(since);
  const capture = (gid: number, rid: number, hid: number) => { if (!snapshot) return undefined; const k = bKey(gid, rid, hid); let r = snapshot.get(k); if (!r) snapshot.set(k, (r = { groupId: gid, ruleId: rid, hostId: hid, bytesIn: 0, bytesOut: 0, dailyIn: 0, dailyOut: 0, resetDay })); return r; };
  for (const mgd of [false, true]) {
    const rids = Array.from(resByRule).filter(([id, l]) => (id !== l.logicalRuleId) === mgd && l.resourceIds.length > 0).map(([id]) => id);
    for (const b of inChunks(rids, 200)) {
      const opts = { ruleIds: b, userId };
      const [rows, dRows] = await Promise.all([mgd ? summaryFromCounters(opts) : getTrafficCounterSummaryByRule(opts), mgd ? summaryForPeriod({ ...opts, since }) : getTrafficSummaryByRule({ ...opts, since, includeLatency: false })]);
      const applyRows = (list: SummaryRow[], daily: boolean) => {
        for (const r of list) for (const id of resByRule.get(r.ruleId)?.resourceIds || []) {
          const tgt = daily ? totals.get(id)!.daily : totals.get(id)!, cap = capture(id, r.ruleId, r.hostId), bl = baselines.get(bKey(id, r.ruleId, r.hostId)), same = !daily || Number(bl?.resetDay) === resetDay;
          if (cap) { if (daily) { cap.dailyIn += r.bytesIn; cap.dailyOut += r.bytesOut; } else { cap.bytesIn += r.bytesIn; cap.bytesOut += r.bytesOut; } }
          const bi = Math.max(0, r.bytesIn - (same ? Number(daily ? bl?.dailyIn : bl?.bytesIn) || 0 : 0)), bo = Math.max(0, r.bytesOut - (same ? Number(daily ? bl?.dailyOut : bl?.bytesOut) || 0 : 0));
          tgt.bytesIn += bi; tgt.bytesOut += bo; tgt.totalBytes += bi + bo;
        }
      };
      applyRows(rows, false); applyRows(dRows, true);
    }
  }
  return totals;
}
export async function getTrafficCounterSummaryByRule(opts: { userId?: number; hostId?: number; ruleIds?: number[]; includeLatency?: boolean } = {}) {
  if (!await getDb()) return emptyLat([]);
  const req = uniquePositiveIds(opts.ruleIds), exp = req.length ? (await expandRuleIds(req)).queryRuleIds : req, out = emptyLat(await normalizeSummaryRows(await summaryFromCounters({ ...opts, ruleIds: exp }), opts, req));
  if (!opts.includeLatency || !out.length) return out;
  const latIds = req.length ? req : uniquePositiveIds(out.map((r) => r.ruleId)); if (!latIds.length) return out; const latest = new Map<number, any>();
  for (const r of await getTrafficSummaryByRule({ userId: opts.userId, hostId: opts.hostId, ruleIds: latIds, includeLatency: true }).catch(() => [] as any[]) as any[]) {
    const rid = posInt(r.ruleId); if (!rid) continue; const prev = latest.get(rid);
    if (!prev || rowDate(r.latestLatencyAt).getTime() >= rowDate(prev.latestLatencyAt).getTime()) latest.set(rid, { latestLatencyMs: r.latestLatencyMs == null ? null : Number(r.latestLatencyMs), latestLatencyIsTimeout: !!r.latestLatencyIsTimeout, latestLatencyAt: r.latestLatencyAt || null });
  }
  return out.map((r) => ({ ...r, ...(latest.get(r.ruleId) || {}) }));
}
export async function getTrafficSummaryByRule(opts: { userId?: number; hostId?: number; since?: Date; ruleIds?: number[]; includeLatency?: boolean } = {}) {
  const db = await getDb(); if (!db) return emptyLat([]);
  const req = uniquePositiveIds(opts.ruleIds), exp = req.length ? (await expandRuleIds(req)).queryRuleIds : req, since = opts.since ?? new Date(Date.now() - BUCKET_RETENTION_H * 3_600_000);
  const res = await normalizeSummaryRows(await summaryForPeriod({ ...opts, since, ruleIds: exp }), opts, req);
  if (!res.length || opts.includeLatency === false) return emptyLat(res);
  const rids = uniquePositiveIds(res.map((r) => r.ruleId));
  const [ruleLat, childLat] = rids.length ? await Promise.all([
    chunkedQuery(rids, (c) => db.select({ id: forwardRules.id, tunnelId: forwardRules.tunnelId }).from(forwardRules).where(and(inArray(forwardRules.id, c), eq(forwardRules.pendingDelete, false)))),
    chunkedQuery(rids, (c) => db.select({ id: forwardRules.id, groupId: forwardRules.forwardGroupId, parentId: forwardRules.forwardGroupRuleId, memberId: forwardRules.forwardGroupMemberId }).from(forwardRules).where(and(inArray(forwardRules.forwardGroupRuleId, c), eq(forwardRules.pendingDelete, false)))),
  ]) : [[], []];
  const tunIds = new Set((ruleLat as any[]).filter((r) => posInt(r.tunnelId)).map((r) => Number(r.id))), modes = await groupModeMap((childLat as any[]).map((r) => posInt(r.groupId)));
  const pChain = new Map<number, number[]>(), pFail = new Map<number, LatencyChild[]>(), pByChild = new Map<number, number>(), chainParents = new Set<number>();
  for (const r of childLat as any[]) {
    const cid = posInt(r.id), pid = posInt(r.parentId), gid = posInt(r.groupId), mid = posInt(r.memberId); if (!cid || !pid) continue;
    if (modes.get(gid) === "chain") { chainParents.add(pid); (pChain.get(pid) || (pChain.set(pid, []), pChain.get(pid)!)).push(cid); }
    else { pByChild.set(cid, pid); (pFail.get(pid) || (pFail.set(pid, []), pFail.get(pid)!)).push({ id: cid, groupId: gid, memberId: mid }); }
  }
  const latRows = await getLatestTcpingByRuleIds(uniquePositiveIds([...rids, ...pByChild.keys(), ...Array.from(pChain.values()).flat()])), byRule = new Map<number, any>(), byRaw = new Map<number, any>();
  for (const r of latRows) { const rid = Number(r.ruleId); if (!byRaw.has(rid)) byRaw.set(rid, r); const pid = pByChild.get(rid) || 0; if ((!pid && pFail.has(rid)) || (pid && pFail.has(pid))) continue; if (!byRule.has(pid || rid)) byRule.set(pid || rid, r); }
  const failGids = uniquePositiveIds(Array.from(pFail.values()).flat().map((r) => r.groupId)), [actByG, firstByG] = await Promise.all([activeMemberByGroup(failGids), firstEnabledByGroup(failGids)]);
  for (const [pid, kids] of pFail) {
    const gid = posInt(kids.find((r) => r.groupId > 0)?.groupId), sel = pickLatencyChild(kids, [actByG.get(gid) || 0, firstByG.get(gid)?.id || 0], (r) => byRaw.has(r.id)), lat = sel ? byRaw.get(sel.id) : null;
    if (lat) byRule.set(pid, { ruleId: pid, latencyMs: lat.isTimeout || lat.latencyMs == null ? null : Number(lat.latencyMs), isTimeout: !!lat.isTimeout, recordedAt: lat.recordedAt }); else byRule.delete(pid);
  }
  for (const [pid, cids] of pChain) {
    let sum = 0, at: Date | null = null, to = !cids.length, has = false;
    for (const cid of cids) { const lat = byRaw.get(cid); if (!lat) { to = true; continue; } if (!at || rowDate(lat.recordedAt).getTime() > at.getTime()) at = lat.recordedAt; if (lat.isTimeout || lat.latencyMs == null) { to = true; continue; } sum += Number(lat.latencyMs) || 0; has = true; }
    byRule.set(pid, { ruleId: pid, latencyMs: !to && has ? sum : null, isTimeout: to, recordedAt: at });
  }
  const mergeTests = async (set: Set<number>, msgFilter: string, orderBy: string) => {
    const tids = Array.from(set); if (!tids.length) return;
    for (const r of await chunkedQuery(tids, (c) => queryRaw<any>(`SELECT ft.${q("ruleId")} AS ${q("ruleId")}, ft.${q("latencyMs")} AS ${q("latencyMs")}, ft.${q("status")} AS ${q("status")}, ft.${q("updatedAt")} AS ${q("updatedAt")}, ft.${q("createdAt")} AS ${q("createdAt")} FROM ${q("forward_tests")} ft INNER JOIN (SELECT ${q("ruleId")}, MAX(${q("updatedAt")}) AS ${q("updatedAt")} FROM ${q("forward_tests")} WHERE ${q("ruleId")} IN (${sqlPlaceholders(c.length)}) AND ${q("status")} IN ('success', 'failed', 'timeout')${msgFilter} GROUP BY ${q("ruleId")}) l ON l.${q("ruleId")} = ft.${q("ruleId")} AND l.${q("updatedAt")} = ft.${q("updatedAt")} WHERE ft.${q("status")} IN ('success', 'failed', 'timeout')${msgFilter.replaceAll(q("message"), `ft.${q("message")}`)} ORDER BY ${orderBy}`, c), 400) as any[]) {
      const rid = Number(r.ruleId); if (!set.has(rid) || byRule.get(rid)?.source === "forward_test") continue;
      const st = String(r.status || "").toLowerCase(), cand = { ruleId: rid, latencyMs: st === "success" && r.latencyMs != null ? Number(r.latencyMs) : null, isTimeout: st !== "success", recordedAt: rowDate(r.updatedAt || r.createdAt), source: "forward_test" };
      if (preferLat(byRule.get(rid), cand)) byRule.set(rid, cand);
    }
  };
  await mergeTests(chainParents, "", `ft.${q("updatedAt")} DESC, CASE WHEN ft.${q("message")} LIKE '%forward-chain-hop-summary%' THEN 0 ELSE 1 END, ft.${q("createdAt")} DESC, ft.${q("id")} DESC`);
  await mergeTests(tunIds, ` AND ${q("message")} LIKE '%"kind":"forward-via-tunnel"%'`, `ft.${q("updatedAt")} DESC, ft.${q("createdAt")} DESC`);
  return res.map((it) => { const l = byRule.get(it.ruleId); return { ...it, latestLatencyMs: l && !l.isTimeout ? (l.latencyMs ?? null) : null, latestLatencyIsTimeout: !!l?.isTimeout, latestLatencyAt: l?.recordedAt ?? null }; });
}
export async function getTrafficSeriesByRule(ruleId: number, opts: { bucketMinutes?: number; since?: Date } = {}) {
  if (!await getDb()) return [] as Array<{ bucket: Date; bytesIn: number; bytesOut: number; connections: number }>;
  const bucket = clampPositiveInt(opts.bucketMinutes, 1, 60), since = opts.since ?? new Date(Date.now() - 3_600_000), rule = await getRuleCreatedAt(ruleId);
  const sinceSec = epochSeconds(rule?.createdAt && rule.createdAt > since ? rule.createdAt : since), bSec = bucket * 60, startB = bucketOf(sinceSec, bSec), rids = (await expandRuleIds([ruleId])).queryRuleIds, eff = rids.length ? rids : [ruleId];
  const mergeB = (list: any[]) => { if (eff.length <= 400) return list; const byB = new Map<number, { bucket: number; bytesIn: number; bytesOut: number; connections: number }>(); for (const r of list) { const bk = Number(r.bucket), p = byB.get(bk); if (p) { p.bytesIn += num(r.bytesIn); p.bytesOut += num(r.bytesOut); p.connections += num(r.connections); } else byB.set(bk, { bucket: bk, bytesIn: num(r.bytesIn), bytesOut: num(r.bytesOut), connections: num(r.connections) }); } return Array.from(byB.values()).sort((a, b) => a.bucket - b.bucket); };
  const bRows = bucket === BUCKET_MIN && await bucketsReady() && canUseBuckets(since) ? await chunkedQuery(eff, (c) => queryRaw<any>(`SELECT b.${q("bucketStart")} AS ${q("bucket")}, COALESCE(SUM(b.${q("bytesIn")}), 0) AS ${q("bytesIn")}, COALESCE(SUM(b.${q("bytesOut")}), 0) AS ${q("bytesOut")}, COALESCE(SUM(b.${q("connections")}), 0) AS ${q("connections")} FROM ${q("traffic_stat_buckets")} b WHERE b.${q("bucketMinutes")} = ? AND b.${q("ruleId")} IN (${sqlPlaceholders(c.length)}) AND b.${q("bucketStart")} >= ? GROUP BY b.${q("bucketStart")} ORDER BY b.${q("bucketStart")} ASC`, [BUCKET_MIN, ...c, bucketOf(sinceSec)]), 400).then(mergeB).catch(() => null) : null;
  const bEx = bucketExpression("ts", "recordedAt", bSec);
  const rows = bRows?.length ? bRows : mergeB(await chunkedQuery(eff, (c) => queryRaw<any>(`SELECT ${bEx} AS ${q("bucket")}, COALESCE(SUM(ts.${q("bytesIn")}), 0) AS ${q("bytesIn")}, COALESCE(SUM(ts.${q("bytesOut")}), 0) AS ${q("bytesOut")}, COALESCE(SUM(ts.${q("connections")}), 0) AS ${q("connections")} FROM ${q("traffic_stats")} ts WHERE ts.${q("ruleId")} IN (${sqlPlaceholders(c.length)}) AND ts.${q("recordedAt")} >= ? GROUP BY ${bEx} ORDER BY ${q("bucket")} ASC`, [...c, sinceSec]), 400));
  return rows.map((r: any) => ({ bucket: new Date(Number(r.bucket) * 1000), bytesIn: num(r.bytesIn), bytesOut: num(r.bytesOut), connections: num(r.connections) })).filter((r) => r.bucket.getTime() / 1000 >= startB);
}
export async function getGlobalTrafficSeries(opts: { bucketMinutes?: number; since?: Date; userId?: number } = {}) {
  if (!await getDb()) return [] as Array<{ bucket: Date; bytesIn: number; bytesOut: number }>;
  const bucket = clampPositiveInt(opts.bucketMinutes, 5, 60), since = opts.since ?? new Date(Date.now() - 86_400_000), bSec = bucket * 60, sinceSec = epochSeconds(since), startB = bucketOf(sinceSec, bSec), endB = bucketOf(nowSec(), bSec);
  const rawSrc = scopedTrafficSource("traffic_stats", "ts", opts.userId), bktSrc = scopedTrafficSource("traffic_stat_buckets", "b", opts.userId, true);
  const bRows = bucket === BUCKET_MIN && await bucketsReady() && canUseBuckets(since) ? await queryRaw<any>(`SELECT b.${q("bucketStart")} AS ${q("bucket")}, COALESCE(SUM(b.${q("bytesIn")}), 0) AS ${q("bytesIn")}, COALESCE(SUM(b.${q("bytesOut")}), 0) AS ${q("bytesOut")} FROM ${bktSrc.sql}${opts.userId ? ` LEFT JOIN ${q("forward_rules")} fr ON fr.${q("id")} = b.${q("ruleId")} ${parentJoin("fr")}` : ""} WHERE b.${q("bucketMinutes")} = ? AND b.${q("bucketStart")} >= ?${opts.userId ? ` AND COALESCE(parent.${q("userId")}, fr.${q("userId")}, b.${q("userId")}) = ?` : ""} GROUP BY b.${q("bucketStart")} ORDER BY b.${q("bucketStart")} ASC`, [...bktSrc.params, BUCKET_MIN, startB, ...(opts.userId ? [opts.userId] : [])]).catch(() => null) : null;
  const bEx = bucketExpression("ts", "recordedAt", bSec);
  const rows = bRows?.length ? bRows : await queryRaw<any>(`SELECT ${bEx} AS ${q("bucket")}, COALESCE(SUM(ts.${q("bytesIn")}), 0) AS ${q("bytesIn")}, COALESCE(SUM(ts.${q("bytesOut")}), 0) AS ${q("bytesOut")} FROM ${opts.userId ? rawSrc.sql : `${q("traffic_stats")} ts`}${opts.userId ? ` INNER JOIN ${q("forward_rules")} fr ON fr.${q("id")} = ts.${q("ruleId")} ${parentJoin("fr")}` : ""} WHERE ts.${q("recordedAt")} >= ?${opts.userId ? ` AND COALESCE(parent.${q("userId")}, fr.${q("userId")}) = ?` : ""} GROUP BY ${bEx} ORDER BY ${q("bucket")} ASC`, opts.userId ? [...rawSrc.params, sinceSec, opts.userId] : [sinceSec]);
  if (!rows.length) return [];
  const byB = new Map((rows as any[]).filter((r) => Number.isFinite(Number(r.bucket))).map((r) => [Number(r.bucket), { bytesIn: num(r.bytesIn), bytesOut: num(r.bytesOut) }])), out: Array<{ bucket: Date; bytesIn: number; bytesOut: number }> = [];
  for (let b = startB; b <= endB; b += bSec) { const p = byB.get(b); out.push({ bucket: new Date(b * 1000), bytesIn: p?.bytesIn ?? 0, bytesOut: p?.bytesOut ?? 0 }); }
  return out;
}
export const insertTcpingStat = (stat: InsertTcpingStat) => insertTcpingStats([stat]);
export async function insertTcpingStats(stats: InsertTcpingStat[]) {
  const db = await getDb(); if (!db || !stats.length) return; const norm = stats.map(withProbeCounts) as InsertTcpingStat[]; await db.insert(tcpingStats).values(norm);
  const now = nowDate(); for (const s of norm) { const rid = posInt((s as any).ruleId); if (rid) setBoundedMapValue(latestTcpingCache, rid, toTcpingRow(s, now), 32_768); }
}
export async function getLatestTcpingByRuleIds(ruleIds: number[]): Promise<CachedTcpingRow[]> {
  const ids = uniquePositiveIds(ruleIds); if (!ids.length) return []; const missing = ids.filter((id) => !latestTcpingCache.has(id));
  if (missing.length) for (const r of await queryLatestHistoryRows("tcping_stats", "ruleId", missing, { orderByTime: true }) as any[]) { const rid = posInt(r?.ruleId); if (rid) setBoundedMapValue(latestTcpingCache, rid, toTcpingRow(r), 32_768); }
  return ids.map((id) => latestTcpingCache.get(id)).filter((x): x is CachedTcpingRow => !!x).sort((a, b) => b.recordedAt.getTime() - a.recordedAt.getTime());
}
export async function updateTunnelAutoProbeMessage(tunnelId: number, message: string) { const db = await getDb(); if (db) await db.update(tunnels).set({ lastTestMessage: message }).where(and(eq(tunnels.id, tunnelId), or(isNull(tunnels.lastTestStatus), notInArray(tunnels.lastTestStatus, ["pending", "running"])))); }
const tunLatVersions = new Map<number, number>(), tunLatWaiters = new Map<number, Set<(v: number) => void>>();
function notifyTunnelLat(tidVal: unknown) { const id = posInt(tidVal); if (!id) return; const v = (tunLatVersions.get(id) || 0) + 1; setBoundedMapValue(tunLatVersions, id, v, 20_000); const ws = tunLatWaiters.get(id); if (ws) { tunLatWaiters.delete(id); for (const w of ws) w(v); } }
export async function waitForTunnelLatencyRefresh<T>(input: { tunnelId: number; baselineId: number; loadLatest: (tunnelId: number) => Promise<T>; waitMs?: number; crossProcessPollMs?: number }) {
  const id = posInt(input.tunnelId), deadline = Date.now() + Math.max(0, Number(input.waitMs ?? 4500)), pollMs = Math.max(1, Number(input.crossProcessPollMs ?? 1000) || 1000);
  const isNew = (row: any) => { const rid = posInt(row?.id); return rid > 0 && (input.baselineId <= 0 || rid > input.baselineId); };
  let obs = tunLatVersions.get(id) || 0, latest = await input.loadLatest(input.tunnelId); if (isNew(latest)) return latest;
  while (Date.now() < deadline) {
    const rem = deadline - Date.now(), dur = Math.min(pollMs, rem);
    const next = await new Promise<number | null>((resolve) => {
      const cur = tunLatVersions.get(id) || 0; if (cur !== obs) { resolve(cur); return; }
      let done = false;
      const fin = (v: number | null) => { if (done) return; done = true; clearTimeout(t); const s = tunLatWaiters.get(id); s?.delete(fin); if (s?.size === 0) tunLatWaiters.delete(id); resolve(v); };
      (tunLatWaiters.get(id) || (tunLatWaiters.set(id, new Set()), tunLatWaiters.get(id)!)).add(fin);
      const t = setTimeout(() => fin(null), dur); t.unref?.();
    });
    if (next !== null) obs = next;
    latest = await input.loadLatest(input.tunnelId); if (isNew(latest) || (next === null && dur >= rem)) return latest;
  }
  return latest;
}
export async function insertTunnelLatencyStat(stat: InsertTunnelLatencyStat, options: { message?: string | null; preserveMessage?: boolean; updateTunnel?: boolean } = {}) {
  const db = await getDb(); if (!db) return; const norm = withProbeCounts(stat) as InsertTunnelLatencyStat; await db.insert(tunnelLatencyStats).values(norm);
  const sk = String((stat as any).seriesKey || "").trim().toLowerCase(); if (!sk || sk === "total") notifyTunnelLat(stat.tunnelId);
  if (options.updateTunnel === false) return;
  const now = nowDate();
  await db.update(tunnels).set({ lastLatencyMs: norm.isTimeout ? null : (norm.latencyMs ?? null), lastTestStatus: norm.isTimeout ? "failed" : "success", lastTestAt: now, updatedAt: now, ...(options.message !== undefined ? { lastTestMessage: options.message } : !options.preserveMessage ? { lastTestMessage: null } : {}) } as any).where(and(eq(tunnels.id, stat.tunnelId), ...(options.preserveMessage ? [or(isNull(tunnels.lastTestStatus), notInArray(tunnels.lastTestStatus, ["pending", "running"]))] : [])));
}
const mapLatSample = (r: any) => ({ latencyMs: r.latencyMs == null ? null : Number(r.latencyMs), isTimeout: rowBool(r.isTimeout), ...normalizeAgentProbeCounts({ ...r, isTimeout: rowBool(r.isTimeout) }), recordedAt: rowDate(r.recordedAt) });
const normSeriesKey = (v: unknown) => String(v || "").trim().toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "") || "total";
const totalPred = (a: string) => { const c = `${a ? `${a}.` : ""}${q("seriesKey")}`; return `(${c} IS NULL OR ${c} = '' OR ${c} = 'total')`; };
const seriesRank = (k: string) => (k === "total" ? [0, 0] : k === "primary" ? [1, 0] : k.match(/^exit-(\d+)$/) ? [2, Number(k.slice(5)) || 0] : [3, 0]);
const LAT_SEL = (a: string, extra: string[] = []) => [...extra, "latencyMs", "isTimeout", "probeCount", "probeSuccesses", "recordedAt"].map((c) => `${a}.${q(c)} AS ${q(c)}`).join(", ");
export async function getLatestTunnelLatencies(tunnelIds: number[]) {
  const ids = uniquePositiveIds(tunnelIds), latest = new Map<number, ReturnType<typeof mapLatSample>>(); if (!await getDb() || !ids.length) return latest;
  for (const r of await chunkedQuery(ids, (c) => queryRaw<any>(`SELECT ${LAT_SEL("s", ["tunnelId"])} FROM ${q("tunnel_latency_stats")} s INNER JOIN (SELECT ${q("tunnelId")}, MAX(CASE WHEN ${totalPred("")} THEN ${q("id")} ELSE NULL END) AS ${q("id")} FROM ${q("tunnel_latency_stats")} WHERE ${q("tunnelId")} IN (${sqlPlaceholders(c.length)}) GROUP BY ${q("tunnelId")}) l ON l.${q("tunnelId")} = s.${q("tunnelId")} AND l.${q("id")} = s.${q("id")}`, c), 400)) latest.set(Number(r.tunnelId), mapLatSample(r));
  return latest;
}
export async function getLatestTunnelLatencySeries(tunnelIds: number[]) {
  const ids = uniquePositiveIds(tunnelIds), grouped = new Map<number, Array<{ seriesKey: string; seriesLabel: string | null } & ReturnType<typeof mapLatSample>>>(); if (!await getDb() || !ids.length) return grouped;
  for (const r of await chunkedQuery(ids, (c) => queryRaw<any>(`SELECT COALESCE(NULLIF(s.${q("seriesKey")}, ''), 'total') AS ${q("seriesKey")}, ${LAT_SEL("s", ["tunnelId", "seriesLabel"])} FROM ${q("tunnel_latency_stats")} s INNER JOIN (SELECT ${q("tunnelId")}, COALESCE(NULLIF(${q("seriesKey")}, ''), 'total') AS ${q("seriesKey")}, MAX(${q("id")}) AS ${q("id")} FROM ${q("tunnel_latency_stats")} WHERE ${q("tunnelId")} IN (${sqlPlaceholders(c.length)}) GROUP BY ${q("tunnelId")}, COALESCE(NULLIF(${q("seriesKey")}, ''), 'total')) l ON l.${q("tunnelId")} = s.${q("tunnelId")} AND l.${q("id")} = s.${q("id")}`, c), 400)) {
    const tid = posInt(r.tunnelId); if (!tid) continue;
    (grouped.get(tid) || (grouped.set(tid, []), grouped.get(tid)!)).push({ seriesKey: normSeriesKey(r.seriesKey), seriesLabel: r.seriesLabel ? String(r.seriesLabel) : null, ...mapLatSample(r) });
  }
  for (const s of grouped.values()) s.sort((a, b) => { const [ra, ta] = seriesRank(a.seriesKey), [rb, tb] = seriesRank(b.seriesKey); return (ra - rb) || (ta - tb) || a.seriesKey.localeCompare(b.seriesKey, "en"); });
  return grouped;
}
export async function getTunnelLatencyBranchSeriesForTotal(tunnelId: number, totalId: number) {
  const tid = posInt(tunnelId), totId = posInt(totalId); if (!await getDb() || !tid || !totId) return [];
  return (await queryRaw<any>(`SELECT ${LAT_SEL("s", ["seriesKey", "seriesLabel"])} FROM ${q("tunnel_latency_stats")} s WHERE s.${q("tunnelId")} = ? AND s.${q("id")} > COALESCE((SELECT MAX(p.${q("id")}) FROM ${q("tunnel_latency_stats")} p WHERE p.${q("tunnelId")} = ? AND p.${q("id")} < ? AND ${totalPred("p")}), 0) AND s.${q("id")} < ? AND NOT ${totalPred("s")} AND EXISTS (SELECT 1 FROM ${q("tunnel_latency_stats")} ct WHERE ct.${q("id")} = ? AND ct.${q("tunnelId")} = ? AND ${totalPred("ct")}) ORDER BY s.${q("id")} ASC`, [tid, tid, totId, totId, totId, tid])).map((r) => ({ ...mapLatSample(r), seriesKey: normSeriesKey(r.seriesKey), seriesLabel: r.seriesLabel ? String(r.seriesLabel) : null }));
}
async function queryLatencySeries(table: LatencyTable, idCol: LatencyIdColumn, id: number, opts: LatencyOpts, defLim: number, maxLim: number, extra: string[] = []) {
  if (!await getDb()) return [];
  const since = opts.since ?? new Date(Date.now() - 86_400_000);
  if (opts.bucketSeconds) return (await queryLatencyChartBuckets(table, idCol, [id], since, opts.bucketSeconds, opts.until, opts.dayBoundaries, opts.includeTrend)).reverse().map((r) => extra.length ? { ...mapLatencyChartBucket(r), seriesKey: String(r.seriesKey || "total"), seriesLabel: r.seriesLabel ? String(r.seriesLabel) : null } : mapLatencyChartBucket(r));
  const page = limitOffset(clampPositiveInt(opts.limit, defLim, maxLim));
  return (await queryRaw<any>(`SELECT ${["latencyMs", "isTimeout", "probeCount", "probeSuccesses", "recordedAt", ...extra].map(q).join(", ")} FROM ${q(table)} WHERE ${q(idCol)} = ? AND ${q("recordedAt")} >= ? ORDER BY ${q("recordedAt")} DESC, ${q("id")} DESC ${page.sql}`, [id, epochSeconds(since), ...page.params])).reverse().map((r) => extra.length ? { ...mapLatSample(r), seriesKey: String(r.seriesKey || "").trim() || "total", seriesLabel: r.seriesLabel ? String(r.seriesLabel) : null } : mapLatSample(r));
}
export const getTunnelLatencySeries = (tunnelId: number, opts: LatencyOpts = {}) => queryLatencySeries("tunnel_latency_stats", "tunnelId", tunnelId, opts, 20_000, 50_000, ["seriesKey", "seriesLabel"]);
export const insertForwardGroupLatencyStat = async (stat: InsertForwardGroupLatencyStat) => { const db = await getDb(); if (db) await db.insert(forwardGroupLatencyStats).values(withProbeCounts(stat) as InsertForwardGroupLatencyStat); };
export const getForwardGroupLatencySeries = (groupId: number, opts: LatencyOpts = {}) => queryLatencySeries("forward_group_latency_stats", "groupId", groupId, opts, 2880, 10_000);
async function selectNonChainChildId(kids: LatencyChild[]) { if (!kids.length) return null; const gid = posInt(kids[0].groupId), [act, first] = await Promise.all([activeMemberByGroup([gid]), firstEnabledByGroup([gid])]); return pickLatencyChild(kids.filter((r) => r.groupId === gid), [act.get(gid) || 0, first.get(gid)?.id || 0])?.id ?? null; }
async function resolveRuleLatencyTarget(db: any, ruleId: number) {
  const cg = await chainGroupForTemplate(ruleId); if (cg) return { kind: "chainGroup" as const, groupId: cg };
  const kids = await db.select({ id: forwardRules.id, groupId: forwardRules.forwardGroupId, memberId: forwardRules.forwardGroupMemberId }).from(forwardRules).where(and(eq(forwardRules.forwardGroupRuleId, ruleId), eq(forwardRules.pendingDelete, false))).orderBy(asc(forwardRules.id)) as any[];
  if (!kids.length) return { kind: "rule" as const, ruleId };
  const modes = await groupModeMap(kids.map((r) => posInt(r.groupId))), chainKids = kids.filter((r) => modes.get(posInt(r.groupId)) === "chain");
  if (chainKids.length) return { kind: "chainKids" as const, groupId: Number(chainKids[0].groupId), childIds: uniquePositiveIds(chainKids.map((r) => r.id)) };
  return { kind: "rule" as const, ruleId: (await selectNonChainChildId(kids.map((r) => ({ id: posInt(r.id), groupId: posInt(r.groupId), memberId: posInt(r.memberId) })).filter((r) => r.id && modes.get(r.groupId) !== "chain"))) || ruleId };
}
export async function getTcpingSeriesByRule(ruleId: number, opts: LatencyOpts = {}) {
  const db = await getDb(); if (!db) return [];
  const since = opts.since ?? new Date(Date.now() - 86_400_000), limit = clampPositiveInt(opts.limit, 2880, 10_000), target = await resolveRuleLatencyTarget(db, ruleId);
  if (target.kind === "chainGroup") { const gs = await getForwardGroupLatencySeries(target.groupId, { ...opts, since, limit }); if (gs.length) return gs; return queryLatencySeries("tcping_stats", "ruleId", ruleId, { ...opts, since, limit }, 2880, 10_000); }
  if (target.kind === "chainKids") {
    const cids = target.childIds, page = limitOffset(Math.max(limit * cids.length, limit));
    const raw = opts.bucketSeconds ? (await queryLatencyChartBuckets("tcping_stats", "ruleId", cids, since, opts.bucketSeconds, opts.until, opts.dayBoundaries, opts.includeTrend)).map((r) => ({ ...r, isTimeout: Number(r.probeSuccesses) <= 0 })) : await chunkedQuery(cids, (c) => queryRaw<any>(`SELECT ${["ruleId", "latencyMs", "isTimeout", "probeCount", "probeSuccesses", "recordedAt"].map(q).join(", ")} FROM ${q("tcping_stats")} WHERE ${q("ruleId")} IN (${sqlPlaceholders(c.length)}) AND ${q("recordedAt")} >= ? ORDER BY ${q("recordedAt")} DESC, ${q("id")} DESC ${page.sql}`, [...c, epochSeconds(since), ...page.params]), 400);
    const bMs = opts.bucketSeconds ? opts.bucketSeconds * 1000 : 30_000, byB = new Map<number, any>(), ordered = !opts.bucketSeconds && cids.length > 400 ? [...(raw as any[])].sort((a, b) => rowDate(a.recordedAt).getTime() - rowDate(b.recordedAt).getTime()) : (raw as any[]).reverse();
    for (const r of ordered) {
      const at = rowDate(r.recordedAt), k = opts.bucketSeconds ? Number(r.bucketStart) * 1000 : Math.floor(at.getTime() / bMs) * bMs;
      const p = byB.get(k) || { latencyMs: 0, count: 0, probeCount: 0, probeSuccesses: 0, recordedAt: at, minLatencyMs: null, maxLatencyMs: null, dayStart: r.dayStart == null ? undefined : Number(r.dayStart) * 1000 };
      const rpc = Number(r.probeCount), pc = Number.isSafeInteger(rpc) && rpc >= 1 && rpc <= (opts.bucketSeconds ? 1e9 : 1024) ? rpc : 1, rs = Number(r.probeSuccesses);
      let ps = Number.isInteger(rs) ? Math.max(0, Math.min(pc, rs)) : (rowBool(r.isTimeout) ? 0 : pc); if (!rowBool(r.isTimeout) && ps === 0) ps = pc;
      p.probeCount += pc; p.probeSuccesses += ps; p.count++;
      if (ps > 0 && r.latencyMs != null) { p.latencyMs += Number(r.latencyMs) || 0; p.minLatencyMs = (p.minLatencyMs ?? 0) + Number(r.minLatencyMs ?? r.latencyMs); p.maxLatencyMs = (p.maxLatencyMs ?? 0) + Number(r.maxLatencyMs ?? r.latencyMs); }
      if (at.getTime() > new Date(p.recordedAt).getTime()) p.recordedAt = at;
      byB.set(k, p);
    }
    return Array.from(byB.entries()).sort((a, b) => a[0] - b[0]).slice(-limit).map(([k, b]) => { const pc = Math.max(1, b.probeCount + Math.max(0, cids.length - b.count)), ps = Math.max(0, Math.min(pc, b.probeSuccesses)), to = ps <= 0; return { latencyMs: to ? null : b.latencyMs, isTimeout: to, probeCount: pc, probeSuccesses: ps, recordedAt: b.recordedAt, dayStart: opts.dayBoundaries ? b.dayStart ?? Number(k) : undefined, minLatencyMs: b.minLatencyMs, maxLatencyMs: b.maxLatencyMs }; });
  }
  return queryLatencySeries("tcping_stats", "ruleId", target.ruleId, { ...opts, since, limit }, 2880, 10_000);
}
export async function getGlobalTcpingSeries(opts: { bucketMinutes?: number; since?: Date; userId?: number } = {}) {
  if (!await getDb()) return [];
  const bSec = clampPositiveInt(opts.bucketMinutes, 1, 60) * 60, since = opts.since ?? new Date(Date.now() - 86_400_000), bExpr = bucketExpression("s", "recordedAt", bSec), { cnt, succ } = probeCountSql("s"), ok = `CASE WHEN (${succ}) > 0 AND s.${q("latencyMs")} IS NOT NULL THEN s.${q("latencyMs")} END`;
  return (await queryRaw<any>(`SELECT ${bExpr} AS ${q("bucket")}, COALESCE(AVG(${ok}), 0) AS ${q("avgLatency")}, COALESCE(MAX(${ok}), 0) AS ${q("maxLatency")}, COALESCE(MIN(${ok}), 0) AS ${q("minLatency")}, SUM((${cnt}) - (${succ})) AS ${q("timeoutCount")}, SUM(${cnt}) AS ${q("totalCount")} FROM ${q("tcping_stats")} s${opts.userId ? ` INNER JOIN ${q("forward_rules")} fr ON fr.${q("id")} = s.${q("ruleId")}` : ""} WHERE s.${q("recordedAt")} >= ?${opts.userId ? ` AND fr.${q("userId")} = ?` : ""} GROUP BY ${bExpr} ORDER BY ${q("bucket")} ASC`, opts.userId ? [epochSeconds(since), opts.userId] : [epochSeconds(since)])).map((r: any) => ({ bucket: new Date(Number(r.bucket) * 1000), avgLatency: Math.round(num(r.avgLatency)), maxLatency: num(r.maxLatency), minLatency: num(r.minLatency), timeoutCount: num(r.timeoutCount), totalCount: num(r.totalCount) }));
}
export async function getTcpingProbeStatisticsByRule(ruleId: number, since: Date, until?: Date) {
  const db = await getDb(); if (!db) return getProbeCounterStatistics("rule", [], since, until); const t = await resolveRuleLatencyTarget(db, ruleId);
  return t.kind === "rule" ? getProbeCounterStatistics("rule", t.ruleId, since, until) : getProbeCounterStatistics("forwardGroup", t.groupId, since, until);
}
export async function cleanOldTcpingStats(retainHours = LATENCY_HISTORY_HOURS) { if (!await getDb()) return; const c = retentionCutoff(retainHours); for (const t of ["tcping_stats", "forward_group_latency_stats", "probe_counter_snapshots"] as const) await deleteExpiredHistoryRows(t, "recordedAt", c); latestTcpingCache.clear(); }
export async function cleanOldTunnelLatencyStats(retainHours = LATENCY_HISTORY_HOURS) { if (await getDb()) await deleteExpiredHistoryRows("tunnel_latency_stats", "recordedAt", retentionCutoff(retainHours)); }
export async function timeoutStaleForwardTests(ttlSeconds = 60, timeoutForTest?: (test: TimedOutForwardTest) => number): Promise<TimedOutForwardTest[]> {
  if (!await getDb()) return [];
  const baseTtl = Math.max(1, Math.floor(Number(ttlSeconds) || 60)), nowMs = Date.now(), now = Math.floor(nowMs / 1000), baseCut = Math.floor((nowMs - baseTtl * 1000) / 1000), maxLife = now - SELF_TEST_MAX_LIFETIME_SECONDS;
  const stale = `((${q("status")} = 'pending' AND ${q("createdAt")} < ?) OR (${q("status")} = 'running' AND COALESCE(${q("firstDispatchedAt")}, ${q("updatedAt")}) < ?) OR (${q("status")} IN ('pending', 'running') AND ${q("createdAt")} < ?))`, toById = new Map<number, number>();
  for (const c of await queryRaw<any>(`SELECT ${["id", "ruleId", "hostId", "message", "requestMessage", "batchId", "firstDispatchedAt", "status", "createdAt", "updatedAt"].map(q).join(", ")} FROM ${q("forward_tests")} WHERE ${stale}`, [baseCut, baseCut, maxLife])) {
    const id = posInt(c.id); if (!id) continue;
    const req = Number(timeoutForTest?.(c)), eff = Number.isFinite(req) && req > 0 ? Math.max(baseTtl, Math.floor(req)) : baseTtl, ref = String(c.status) === "running" ? rowEpochSec(c.firstDispatchedAt ?? c.updatedAt) : rowEpochSec(c.createdAt);
    if (rowEpochSec(c.createdAt) < maxLife || (Number.isFinite(ref) && ref < Math.floor((nowMs - eff * 1000) / 1000))) toById.set(id, eff);
  }
  if (!toById.size) return [];
  const msgExpr = getDatabaseKind() === "mysql" ? "CONCAT('自测超时：Agent 未在', ?, '秒内上报结果，请检查 Agent 是否在线或已升级到最新版本')" : "('自测超时：Agent 未在' || ? || '秒内上报结果，请检查 Agent 是否在线或已升级到最新版本')", changed: number[] = [];
  for (const [id, eff] of toById) { const cut = Math.floor((nowMs - eff * 1000) / 1000); if (rawAffectedRows(await executeRaw(`UPDATE ${q("forward_tests")} SET ${q("status")} = 'timeout', ${q("message")} = COALESCE(NULLIF(${q("message")}, ''), ${msgExpr}), ${q("updatedAt")} = ? WHERE ${q("id")} = ? AND ${stale}`, [eff, now, id, cut, cut, maxLife])) > 0) changed.push(id); }
  if (!changed.length) return [];
  return (await chunkedQuery(changed, (c) => queryRaw<TimedOutForwardTest>(`SELECT ${["id", "ruleId", "hostId", "message", "requestMessage", "batchId"].map(q).join(", ")} FROM ${q("forward_tests")} WHERE ${q("id")} IN (${sqlPlaceholders(c.length)}) AND ${q("status")} = 'timeout' AND ${q("updatedAt")} = ?`, [...c, now]), 400)).map((t) => ({ ...t, timeoutSeconds: toById.get(Number(t.id)) || baseTtl }));
}
export async function queryLatestHistoryRows(table: LatencyTable | "host_probe_service_stats", idColumn: LatencyIdColumn | "serviceId", ids: number[], options: { hostId?: number; orderByTime?: boolean } = {}) {
  const rows: any[] = [], host = options.hostId ? ` AND ${q("hostId")} = ?` : "", order = options.orderByTime ? `${q("recordedAt")} DESC, ${q("id")} DESC` : `${q("id")} DESC`;
  for (const b of inChunks(ids, 80)) rows.push(...await queryRaw<any>(b.map(() => `SELECT s.* FROM ${q(table)} s WHERE s.${q("id")} = (SELECT ${q("id")} FROM ${q(table)} WHERE ${q(idColumn)} = ?${host} ORDER BY ${order} LIMIT 1)`).join(" UNION ALL "), b.flatMap((id) => options.hostId ? [id, options.hostId] : [id])));
  return rows;
}
export async function queryLatencyChartBuckets(table: LatencyTable, idColumn: LatencyIdColumn, ids: number[], since: Date, bucketSeconds: number, until = new Date(Date.now() + 1000), dayBoundaries?: Date[], includeTrend = false) {
  if (!ids.length) return [];
  const start = epochSeconds(since), end = Math.min(epochSeconds(until), nowSec() + 1), series = table === "tunnel_latency_stats" ? `COALESCE(NULLIF(TRIM(s.${q("seriesKey")}), ''), 'total')` : null;
  let seriesCount = ids.length;
  if (series && (!dayBoundaries || includeTrend)) { const counts = await chunkedQuery(ids, (c) => queryRaw<any>(`SELECT COUNT(*) AS ${q("count")} FROM (SELECT s.${q(idColumn)}, ${series} FROM ${q(table)} s WHERE s.${q(idColumn)} IN (${sqlPlaceholders(c.length)}) AND s.${q("recordedAt")} >= ? AND s.${q("recordedAt")} < ? GROUP BY s.${q(idColumn)}, ${series}) hs`, [...c, start, end]), 400); seriesCount = Math.max(1, counts.reduce((s, r) => s + num(r?.count), 0) || 1); }
  const width = Math.max(includeTrend ? 1800 : 60, includeTrend ? 1800 : Math.floor(bucketSeconds), Math.ceil((end - start) / (Math.max(2, Math.floor(20_000 / seriesCount)) - 1) / 60) * 60);
  const dayBucket = dayBoundaries ? `CASE ${dayBoundaries.slice(0, -1).map((d, i) => `WHEN s.${q("recordedAt")} < ${epochSeconds(dayBoundaries[i + 1])} THEN ${epochSeconds(d)}`).join(" ")} ELSE -1 END` : null;
  const bucket = dayBucket && !includeTrend ? dayBucket : bucketExpression("s", "recordedAt", width), { cnt, succ } = probeCountSql("s"), valid = `CASE WHEN s.${q("latencyMs")} IS NOT NULL THEN (${succ}) ELSE 0 END`;
  const rows = await chunkedQuery(ids, (c) => queryRaw<any>(`SELECT s.${q(idColumn)}, MAX(s.${q("recordedAt")}) AS ${q("recordedAt")}, ${bucket} AS ${q("bucketStart")}, ${includeTrend && dayBucket ? `${dayBucket} AS ${q("dayStart")},` : ""}${series ? `${series} AS ${q("seriesKey")}, MAX(s.${q("seriesLabel")}) AS ${q("seriesLabel")},` : ""} SUM(s.${q("latencyMs")} * (${valid})) * 1.0 / NULLIF(SUM(${valid}), 0) AS ${q("latencyMs")}, MIN(CASE WHEN (${valid}) > 0 THEN s.${q("latencyMs")} END) AS ${q("minLatencyMs")}, MAX(CASE WHEN (${valid}) > 0 THEN s.${q("latencyMs")} END) AS ${q("maxLatencyMs")}, SUM(${cnt}) AS ${q("probeCount")}, SUM(${succ}) AS ${q("probeSuccesses")} FROM ${q(table)} s WHERE s.${q(idColumn)} IN (${sqlPlaceholders(c.length)}) AND s.${q("recordedAt")} >= ? AND s.${q("recordedAt")} < ? GROUP BY s.${q(idColumn)}, ${bucket}${includeTrend && dayBucket ? `, ${dayBucket}` : ""}${series ? `, ${series}` : ""} ORDER BY ${q("bucketStart")} DESC`, [...c, start, end]), 400);
  return ids.length > 400 ? rows.sort((a: any, b: any) => Number(b.bucketStart || 0) - Number(a.bucketStart || 0)) : rows;
}
const mapLatencyChartBucket = (r: any) => ({ latencyMs: r.latencyMs == null ? null : Math.round(Number(r.latencyMs)), isTimeout: Number(r.probeSuccesses) <= 0, probeCount: Number(r.probeCount), probeSuccesses: Number(r.probeSuccesses), recordedAt: rowDate(r.recordedAt), dayStart: Number(r.dayStart ?? r.bucketStart) * 1000, minLatencyMs: r.minLatencyMs == null ? null : Number(r.minLatencyMs), maxLatencyMs: r.maxLatencyMs == null ? null : Number(r.maxLatencyMs) });
export function probeCounterSnapshot(kind: ProbeCounterKind, refId: number, hostId: number, report: AgentProbeCounter & { probeCount?: number; probeSuccesses?: number; isTimeout?: boolean } & Record<string, any>): ProbeCounterSnapshot | null {
  if (!hasAgentProbeCounter(report) || report.method === "self") return null;
  const c = normalizeAgentProbeCounts(report, { legacyZeroAsSuccess: false }), tot = Number(report.probeTotalCount), suc = Number(report.probeTotalSuccesses);
  if (tot < c.probeCount || suc < c.probeSuccesses || tot - suc < c.probeCount - c.probeSuccesses) return null;
  const id = [kind, refId, hostId, report.topologyKey || "", report.probeKey || "", String(report.targetIp || "").toLowerCase(), report.targetPort || 0, report.sourcePort || 0, report.method || "", report.hopIndex ?? -1, report.hopCount || 0, report.seriesKey || "", report.memberId || 0, report.probeType || ""];
  return { kind, refId, hostId, probeKey: createHash("sha256").update(JSON.stringify(id)).digest("hex"), epoch: report.probeCounterEpoch!, totalCount: report.probeTotalCount!, totalSuccesses: report.probeTotalSuccesses!, batchCount: c.probeCount, batchSuccesses: c.probeSuccesses };
}
export async function insertProbeCounterSnapshots(rows: ProbeCounterSnapshot[], recordedAt = new Date()) {
  const at = epochSeconds(recordedAt), suffix = getDatabaseKind() === "mysql" ? ` ON DUPLICATE KEY UPDATE ${q("totalCount")} = ${q("totalCount")}` : ` ON CONFLICT (${["hostId", "kind", "refId", "probeKey", "epoch", "totalCount"].map(q).join(", ")}) DO NOTHING`;
  await bulkInsertRows("probe_counter_snapshots", ["kind", "refId", "hostId", "probeKey", "epoch", "totalCount", "totalSuccesses", "batchCount", "batchSuccesses", "recordedAt"], rows.map((r) => [r.kind, r.refId, r.hostId, r.probeKey, r.epoch, r.totalCount, r.totalSuccesses, r.batchCount, r.batchSuccesses, at]), suffix, 80);
}
export async function getProbeCounterStatistics(kind: ProbeCounterKind, refIds: number | number[], since: Date, until = new Date(Date.now() + 1000)): Promise<ProbeStatistics> {
  const ids = uniquePositiveIds(Array.isArray(refIds) ? refIds : [refIds]), out: ProbeStatistics = { total: 0, successes: 0, available: false, observedSince: null, latestAt: null }; if (!ids.length) return out;
  const start = epochSeconds(since), now = nowSec(), untilSec = Math.min(epochSeconds(until), now + 1), cutoff = now - LATENCY_HISTORY_HOURS * 3600;
  for (const r of await chunkedQuery(ids, (c) => queryRaw<any>(`SELECT ${q("hostId")}, ${q("refId")}, ${q("probeKey")}, ${q("epoch")}, MAX(CASE WHEN ${q("recordedAt")} < ? THEN ${q("totalCount")} END) AS ${q("baseCount")}, MAX(CASE WHEN ${q("recordedAt")} < ? THEN ${q("totalSuccesses")} END) AS ${q("baseSuccesses")}, MIN(CASE WHEN ${q("recordedAt")} >= ? THEN ${q("totalCount")} - ${q("batchCount")} END) AS ${q("initialCount")}, MIN(CASE WHEN ${q("recordedAt")} >= ? THEN ${q("totalSuccesses")} - ${q("batchSuccesses")} END) AS ${q("initialSuccesses")}, MAX(CASE WHEN ${q("recordedAt")} >= ? THEN ${q("totalCount")} END) AS ${q("endCount")}, MAX(CASE WHEN ${q("recordedAt")} >= ? THEN ${q("totalSuccesses")} END) AS ${q("endSuccesses")}, MIN(CASE WHEN ${q("recordedAt")} >= ? THEN ${q("recordedAt")} END) AS ${q("firstAt")}, MAX(CASE WHEN ${q("recordedAt")} >= ? THEN ${q("recordedAt")} END) AS ${q("lastAt")} FROM ${q("probe_counter_snapshots")} WHERE ${q("kind")} = ? AND ${q("refId")} IN (${sqlPlaceholders(c.length)}) AND ${q("recordedAt")} >= ? AND ${q("recordedAt")} < ? GROUP BY ${q("hostId")}, ${q("refId")}, ${q("probeKey")}, ${q("epoch")}`, [start, start, start, start, start, start, start, start, kind, ...c, cutoff, untilSec]), 400)) {
    if (r.endCount == null) continue;
    const count = Math.max(0, Number(r.endCount) - Number(r.baseCount ?? r.initialCount));
    out.total += count; out.successes += Math.max(0, Math.min(count, Number(r.endSuccesses) - Number(r.baseSuccesses ?? r.initialSuccesses))); out.available = true;
    const first = rowDate(r.firstAt), last = rowDate(r.lastAt); if (!out.observedSince || first < out.observedSince) out.observedSince = first; if (!out.latestAt || last > out.latestAt) out.latestAt = last;
  }
  return out;
}
export const getHostTrafficBaselineCacheSize = () => hostBaselineCache.size;
async function queryLatestHostMetricRowsRaw(hostIds: number[], cols: readonly string[]) {
  const inner = cols.map(q).join(", "), outer = cols.map((c) => `recent.${q(c)}`).join(", "), rows: any[] = [];
  for (const batch of inChunks([...hostIds].sort((a, b) => a - b), 100)) rows.push(...await queryRaw<any>(`SELECT combined.* FROM (${batch.map(() => `SELECT ${outer} FROM (SELECT ${inner} FROM ${q("host_metrics")} WHERE ${q("hostId")} = ? ORDER BY ${q("recordedAt")} DESC, ${q("id")} DESC LIMIT 2) recent`).join(" UNION ALL ")}) combined ORDER BY combined.${q("hostId")} ASC, combined.${q("recordedAt")} DESC, combined.${q("id")} DESC`, batch));
  let prev = 0, rank = 0; return rows.map((r) => { const hid = posInt(r?.hostId); if (hid !== prev) { prev = hid; rank = 0; } return { ...r, rn: ++rank }; });
}
async function hydrateHostMetricCache(ids: number[]) {
  const missing = ids.filter((id) => !latestHostMetricCache.has(id)); if (!missing.length) return;
  for (const [hid, b] of groupByNum(((await queryLatestHostMetricRowsRaw(missing, HOST_METRIC_COLS).catch(() => [])) as any[]).filter((r) => posInt(r?.hostId)).map((r) => ({ ...toHostMetricRow(r), rn: Math.max(1, Math.floor(Number(r.rn || 0))) })), (r) => r.hostId)) {
    const s = b.sort((a, x) => a.rn - x.rn); if (s[0]) setBoundedMapValue(latestHostMetricCache, hid, s[1] ? [s[0], s[1]] : [s[0]], 8_192);
  }
}
export async function insertHostMetric(metric: InsertHostMetric) {
  const db = await getDb(); if (!db) return;
  await db.insert(hostMetrics).values(metric);
  const hid = posInt((metric as any)?.hostId);
  if (hid) { const row = toHostMetricRow(metric, ++syntheticHostMetricId), prev = latestHostMetricCache.get(hid); setBoundedMapValue(latestHostMetricCache, hid, prev ? [row, prev[0]] : [row], 8_192); }
}
export async function cleanOldHostMetrics(retainHours = 72) { if (await getDb()) { await deleteExpiredHistoryRows("host_metrics", "recordedAt", retentionCutoff(retainHours)); latestHostMetricCache.clear(); } }
export async function getLatestHostMetrics(hostId: number, limit = 60) { const db = await getDb(); return db ? db.select().from(hostMetrics).where(eq(hostMetrics.hostId, hostId)).orderBy(desc(hostMetrics.recordedAt), desc(hostMetrics.id)).limit(limit) : []; }
export async function getLatestHostMetricRows(hostIds?: number[]) {
  const ids = await getDb() ? uniquePositiveIds(hostIds) : []; if (!ids.length) return [];
  await hydrateHostMetricCache(ids);
  return ids.flatMap((hid) => { const c = latestHostMetricCache.get(hid); if (!c?.[0]) return []; const sp = hostNetworkSpeed(c[0], c[1]); return [hostNetworkLive.merge({ ...c[0], rn: 1, networkSpeedIn: sp.in, networkSpeedOut: sp.out })]; });
}
export async function getLatestHostMetricSnapshots(hostIds?: number[]) {
  const ids = await getDb() ? uniquePositiveIds(hostIds) : []; if (!ids.length) return [] as HostMetricSnapshot[];
  await hydrateHostMetricCache(ids.filter((hid) => !hostNetworkLive.snapshots(hid)));
  return ids.flatMap((hid) => hostNetworkLive.snapshots(hid) ?? (latestHostMetricCache.get(hid)?.filter((x): x is CachedHostMetricRow => !!x).map((r, i) => ({ id: r.id, hostId: r.hostId, networkIn: r.networkIn, networkOut: r.networkOut, uptime: r.uptime, recordedAt: r.recordedAt, rn: i + 1 })) ?? [])).sort((a, b) => a.hostId - b.hostId || a.rn - b.rn);
}
export function summarizeHostInstantTraffic(rows: HostMetricSnapshot[]) {
  let cIn = 0, cOut = 0, mHosts = 0, mIn = 0, mOut = 0;
  for (const b of groupByNum(rows, (r) => r.hostId).values()) {
    if (b.length < 2) continue;
    const [latest, prev] = b.sort((a, x) => x.recordedAt.getTime() - a.recordedAt.getTime() || x.id - a.id), sp = hostNetworkSpeed(latest, prev);
    cIn += sp.in ?? 0; cOut += sp.out ?? 0; if (sp.in !== null) mIn++; if (sp.out !== null) mOut++; if (sp.in !== null || sp.out !== null) mHosts++;
  }
  return { currentTrafficIn: mIn ? cIn : null, currentTrafficOut: mOut ? cOut : null, currentTrafficTotal: mHosts ? cIn + cOut : null, measuredHosts: mHosts };
}
const zeroHostTraffic = (hostId: number) => ({ id: 0, hostId, bytesIn: 0, bytesOut: 0, lastSystemIn: null as number | null, lastSystemOut: null as number | null, lastDeltaIn: 0, lastDeltaOut: 0, lastAgentBootId: null as string | null, lastReportedAt: null as Date | null, resetAt: null as Date | null, createdAt: null as Date | null, updatedAt: null as Date | null });
const mapHostTrafficRow = (r: any, fb = 0) => ({ id: Number(r?.id || 0), hostId: Number(r?.hostId || fb || 0), bytesIn: nonNeg(r?.bytesIn), bytesOut: nonNeg(r?.bytesOut), lastSystemIn: r?.lastSystemIn == null ? null : nonNeg(r.lastSystemIn), lastSystemOut: r?.lastSystemOut == null ? null : nonNeg(r.lastSystemOut), lastDeltaIn: nonNeg(r?.lastDeltaIn), lastDeltaOut: nonNeg(r?.lastDeltaOut), lastAgentBootId: r?.lastAgentBootId ? String(r.lastAgentBootId) : null, lastReportedAt: optDate(r?.lastReportedAt), resetAt: optDate(r?.resetAt), createdAt: optDate(r?.createdAt), updatedAt: optDate(r?.updatedAt) });
async function upsertHostCounterRows(cols: string[], rowVals: unknown[][], build: (ctx: { cur: (c: string) => string; inc: (c: string) => string }) => string[]) {
  if (!rowVals.length) return;
  const kind = getDatabaseKind(), isMy = kind === "mysql", ex = kind === "postgresql" ? "EXCLUDED" : "excluded";
  const cur = (c: string) => (kind === "postgresql" ? `${q("host_traffic_counters")}.${q(c)}` : q(c)), inc = (c: string) => (isMy ? `VALUES(${q(c)})` : `${ex}.${q(c)}`);
  await bulkInsertRows("host_traffic_counters", cols, rowVals, ` ${isMy ? "ON DUPLICATE KEY UPDATE" : `ON CONFLICT (${q("hostId")}) DO UPDATE SET`} ${build({ cur, inc }).join(", ")}`, 64);
}
export async function recordHostTrafficSamplesBatch(samples: HostTrafficSampleInput[]) {
  if (!samples.length || !await getDb()) return;
  const byHost = new Map<number, { hostId: number; sysIn: number; sysOut: number; bootId: string | null; now: number }>();
  for (const s of samples) {
    const id = posInt(s.hostId); if (!id) continue;
    const sysIn = nonNeg(s.bytesIn), sysOut = nonNeg(s.bytesOut), bootId = String(s.agentBootId ?? "").trim().slice(0, 128) || null, now = epochSeconds(s.reportedAt || nowDate()), prev = hostBaselineCache.get(id), sameBoot = !prev || !bootId || !prev.bootId || bootId === prev.bootId;
    if (prev && (!sameBoot || sysIn < prev.bytesIn || sysOut < prev.bytesOut)) appendPanelLog("warn", `[HostTraffic] counter baseline event host=${id} prevIn=${prev.bytesIn} nextIn=${sysIn} prevOut=${prev.bytesOut} nextOut=${sysOut}${!sameBoot ? " bootChanged=true" : ""}`);
    setBoundedMapValue(hostBaselineCache, id, { bytesIn: sameBoot && prev ? Math.max(prev.bytesIn, sysIn) : sysIn, bytesOut: sameBoot && prev ? Math.max(prev.bytesOut, sysOut) : sysOut, bootId: bootId ?? prev?.bootId ?? "" }, 20_000);
    byHost.set(id, { hostId: id, sysIn, sysOut, bootId, now });
  }
  const rows = Array.from(byHost.values()).sort((a, b) => a.hostId - b.hostId); if (!rows.length) return;
  await upsertHostCounterRows(["hostId", "bytesIn", "bytesOut", "lastSystemIn", "lastSystemOut", "lastDeltaIn", "lastDeltaOut", "lastAgentBootId", "lastReportedAt", "createdAt", "updatedAt"], rows.map((r) => [r.hostId, 0, 0, r.sysIn, r.sysOut, 0, 0, r.bootId, r.now, r.now, r.now]), ({ cur, inc }) => {
    const bootChanged = `(${cur("lastAgentBootId")} IS NOT NULL AND ${inc("lastAgentBootId")} IS NOT NULL AND ${cur("lastAgentBootId")} <> ${inc("lastAgentBootId")})`;
    const d = (k: "In" | "Out") => `CASE WHEN ${bootChanged} THEN 0 WHEN ${cur(`lastSystem${k}`)} IS NOT NULL AND ${inc(`lastSystem${k}`)} >= ${cur(`lastSystem${k}`)} THEN ${inc(`lastSystem${k}`)} - ${cur(`lastSystem${k}`)} ELSE 0 END`;
    const hw = (k: "In" | "Out") => `CASE WHEN ${bootChanged} THEN ${inc(`lastSystem${k}`)} WHEN ${cur(`lastSystem${k}`)} IS NULL OR ${inc(`lastSystem${k}`)} >= ${cur(`lastSystem${k}`)} THEN ${inc(`lastSystem${k}`)} ELSE ${cur(`lastSystem${k}`)} END`;
    return [`${q("bytesIn")} = ${cur("bytesIn")} + ${d("In")}`, `${q("bytesOut")} = ${cur("bytesOut")} + ${d("Out")}`, `${q("lastDeltaIn")} = ${d("In")}`, `${q("lastDeltaOut")} = ${d("Out")}`, `${q("lastSystemIn")} = ${hw("In")}`, `${q("lastSystemOut")} = ${hw("Out")}`, `${q("lastAgentBootId")} = COALESCE(${inc("lastAgentBootId")}, ${cur("lastAgentBootId")})`, `${q("lastReportedAt")} = ${inc("lastReportedAt")}`, `${q("updatedAt")} = ${inc("updatedAt")}`];
  });
  for (const r of rows) await reconcileHostTrafficPolicy(r.hostId);
}
export const recordHostTrafficSample = async (hostId: number, sample: { bytesIn?: number; bytesOut?: number; agentBootId?: string | null; reportedAt?: Date }) => { await recordHostTrafficSamplesBatch([{ hostId, ...sample }]); return null; };
export async function getHostTraffic(hostId: number) { const id = posInt(hostId); if (!await getDb() || !id) return zeroHostTraffic(id); const r = (await queryRaw<any>(`SELECT ${HOST_TRAFFIC_COLS.map(q).join(", ")} FROM ${q("host_traffic_counters")} WHERE ${q("hostId")} = ? LIMIT 1`, [id]).catch(() => []))[0]; return r ? mapHostTrafficRow(r, id) : zeroHostTraffic(id); }
export async function getHostTrafficSummary(hostIds?: number[]) {
  if (!await getDb()) return [];
  const filtered = Array.isArray(hostIds), ids = uniquePositiveIds(hostIds); if (filtered && !ids.length) return [];
  const rows = filtered ? await chunkedQuery(ids, (c) => queryRaw<any>(`SELECT ${HOST_TRAFFIC_COLS.map(q).join(", ")} FROM ${q("host_traffic_counters")} WHERE ${q("hostId")} IN (${sqlPlaceholders(c.length)}) ORDER BY ${q("hostId")} ASC`, c).catch(() => []), 400) : await queryRaw<any>(`SELECT ${HOST_TRAFFIC_COLS.map(q).join(", ")} FROM ${q("host_traffic_counters")} ORDER BY ${q("hostId")} ASC`, []).catch(() => []);
  const mapped = (rows as any[]).map((r) => mapHostTrafficRow(r)); if (!filtered) return mapped;
  const byHost = new Map(mapped.map((r) => [r.hostId, r])); return ids.map((id) => byHost.get(id) || zeroHostTraffic(id));
}
async function resetHostTrafficCore(id: number, rSec: number, boundarySec?: number) {
  return withDatabaseTransaction(async () => {
    const cond = boundarySec !== undefined ? ` AND (${q("lastTrafficReset")} IS NULL OR ${q("lastTrafficReset")} < ?)` : "";
    const n = rawAffectedRows(await executeRaw(`UPDATE ${q("hosts")} SET ${q("trafficShutdownTriggered")} = ${boolLiteral(false)}, ${q("lastTrafficReset")} = ?, ${q("updatedAt")} = ? WHERE ${q("id")} = ?${cond}`, boundarySec !== undefined ? [rSec, rSec, id, boundarySec] : [rSec, rSec, id]));
    if (boundarySec !== undefined && n <= 0) return false;
    touchTopology(id);
    await upsertHostCounterRows(["hostId", "bytesIn", "bytesOut", "lastDeltaIn", "lastDeltaOut", "resetAt", "createdAt", "updatedAt"], [[id, 0, 0, 0, 0, rSec, rSec, rSec]], ({ inc }) => [`${q("bytesIn")} = 0`, `${q("bytesOut")} = 0`, `${q("lastDeltaIn")} = 0`, `${q("lastDeltaOut")} = 0`, `${q("resetAt")} = ${inc("resetAt")}`, `${q("updatedAt")} = ${inc("updatedAt")}`]);
    await reconcileHostTrafficPolicy(id);
    return true;
  });
}
export async function resetHostTraffic(hostId: number) { const id = posInt(hostId); if (!await getDb() || !id) return zeroHostTraffic(id); await resetHostTrafficCore(id, epochSeconds(nowDate())); return getHostTraffic(id); }
export async function resetHostTrafficForCycle(hostId: number, boundary: Date, resetAt = nowDate()) { const id = posInt(hostId), bSec = Math.floor(boundary.getTime() / 1000), rSec = Math.floor(resetAt.getTime() / 1000); return !await getDb() || !id || !Number.isFinite(bSec) || !Number.isFinite(rSec) ? false : resetHostTrafficCore(id, rSec, bSec); }
export async function getTrafficExcludedHostIds() { const rows = await queryRaw<any>(`SELECT ${q("id")}, ${q("trafficLimit")}, ${q("trafficFailoverEnabled")}, ${q("trafficFailoverExcluded")} FROM ${q("hosts")} WHERE ${q("trafficFailoverExcluded")} = ${boolLiteral(true)}`); return new Set(rows.filter(hostTrafficExcluded).map((h) => Number(h.id))); }
export async function reconcileHostTrafficPolicy(hostId: number) {
  if (!(await queryRaw<any>(`SELECT h.${q("id")} FROM ${q("hosts")} h WHERE h.${q("id")} = ? AND (h.${q("trafficFailoverEnabled")} = ${boolLiteral(true)} OR h.${q("trafficFailoverExcluded")} = ${boolLiteral(true)})`, [hostId]))[0]) return false;
  const h = (n: string) => `${q("hosts")}.${q(n)}`, ti = `t.${q("bytesIn")}`, to = `t.${q("bytesOut")}`;
  const usage = `COALESCE((SELECT CASE WHEN ${h("trafficMeasureMode")} = 'outbound' THEN ${to} WHEN ${h("trafficMeasureMode")} = 'max' THEN CASE WHEN ${ti} > ${to} THEN ${ti} ELSE ${to} END ELSE ${ti} + ${to} END FROM ${q("host_traffic_counters")} t WHERE t.${q("hostId")} = ${h("id")}), 0)`;
  const reached = `CASE WHEN ${h("trafficFailoverThresholdPercent")} >= 100 THEN (${usage} >= ${h("trafficLimit")}) ELSE (${usage} >= ${h("trafficLimit")} * 1.0 * ${h("trafficFailoverThresholdPercent")} / 100) END`;
  const decision = `CASE WHEN ${h("trafficFailoverEnabled")} = ${boolLiteral(true)} AND ${h("trafficLimit")} > 0 AND ${reached} THEN ${boolLiteral(true)} ELSE ${boolLiteral(false)} END`;
  if (!rawAffectedRows(await executeRaw(`UPDATE ${q("hosts")} SET ${q("trafficFailoverExcluded")} = ${decision} WHERE ${q("id")} = ? AND ${q("trafficFailoverExcluded")} <> (${decision})`, [hostId]))) return false;
  touchTopology(hostId);
  await afterDatabaseCommit(async () => {
    try {
      const [cur] = await queryRaw<any>(`SELECT * FROM ${q("hosts")} WHERE ${q("id")} = ?`, [hostId]);
      appendPanelLog("info", `[HostTrafficPolicy] host=${hostId} tunnelParticipation=${hostTrafficExcluded(cur) ? "excluded" : "restored"} threshold=${cur?.trafficFailoverThresholdPercent ?? 100}%`);
      const [groups, allTunnels] = await Promise.all([getForwardGroups(), getTunnels()]), affH = new Set<number>([hostId]), affT = new Set<number>(), affG = new Set<number>(), tids = (allTunnels as any[]).map((t) => Number(t.id));
      const [hops, exits] = await Promise.all([getTunnelHopsByTunnelIds(tids), getTunnelExitNodesByTunnelIds(tids)]), hopsByT = groupByNum(hops as any[], (r) => Number(r.tunnelId)), exitsByT = groupByNum(exits as any[], (r) => Number(r.tunnelId));
      const topo = (allTunnels as any[]).map((t) => ({ tunnel: t, hostIds: [t.entryHostId, t.exitHostId, ...(hopsByT.get(Number(t.id)) || []).map((x: any) => x.hostId), ...(exitsByT.get(Number(t.id)) || []).map((e: any) => e.hostId)].map(Number) }));
      for (const { tunnel, hostIds } of topo) if (hostIds.includes(hostId)) affT.add(Number(tunnel.id));
      for (const g of groups as any[]) if (String(g?.groupMode || "") !== "port" && (g.members || []).some((m: any) => Number(m.hostId) === hostId || affT.has(Number(m.tunnelId)))) affG.add(Number(g.id));
      for (const g of groups as any[]) if (String(g?.groupMode || "") !== "port" && affG.has(Number(g.entryGroupId))) affG.add(Number(g.id));
      for (const { tunnel, hostIds } of topo) if (affT.has(Number(tunnel.id)) || affG.has(Number(tunnel.entryGroupId)) || affG.has(Number(tunnel.exitGroupId))) { affT.add(Number(tunnel.id)); hostIds.forEach((id) => affH.add(id)); }
      for (const g of groups as any[]) { if (!affG.has(Number(g.id))) continue; for (const m of g.members || []) affH.add(Number(m.hostId)); for (const r of await getForwardGroupChildRules(Number(g.id))) affH.add(Number(r.hostId)); }
      for (const tid of affT) if (tid > 0) clearTunnelRuntimeStatus(tid);
      displayQueries.invalidate(); scheduleForwardGroupFailover([...affG]);
      for (const id of affH) if (id > 0) { invalidateAgentDesiredStateCache(id); pushAgentRefresh(id, "host-traffic-policy-changed", { urgent: true }); }
    } catch (err) { appendPanelLog("warn", `[HostTrafficPolicy] runtime refresh failed host=${hostId}: ${err instanceof Error ? err.message : String(err)}`); }
  });
  return true;
}
type BreakdownItem = { id: number; name: string; bytesIn: number; bytesOut: number; totalBytes: number };
type BreakdownBucket = "tunnelRules" | "portRules" | "forwardGroupRules";
const hostOnlineCountSel = () => ({ totalHosts: sqlCountAll(), onlineHosts: sql<number>`COALESCE(SUM(CASE WHEN ${hosts.isOnline} = ${sqlBool(true)} AND ${hosts.lastHeartbeat} >= ${epochSeconds(new Date(Date.now() - HOST_ONLINE_TTL_MS))} THEN 1 ELSE 0 END), 0)` });
export async function getDashboardStats(userId?: number, opts: { includeTraffic?: boolean } = {}) {
  const db = await getDb(); if (!db) return { totalHosts: 0, onlineHosts: 0, totalRules: 0, activeRules: 0, totalTrafficIn: 0, totalTrafficOut: 0 };
  const [h, r, traffic] = await Promise.all([
    db.select(hostOnlineCountSel()).from(hosts).where((userId ? eq(hosts.userId, userId) : undefined) as any),
    db.select({ totalRules: sqlCountAll(), activeRules: sql<number>`SUM(CASE WHEN ${forwardRules.isEnabled} = ${sqlBool(true)} THEN 1 ELSE 0 END)` }).from(forwardRules).where(and(eq(forwardRules.pendingDelete, false), sql`${forwardRules.forwardGroupRuleId} IS NULL`, ...(userId ? [eq(forwardRules.userId, userId)] : []))),
    opts.includeTraffic === false ? Promise.resolve({ totalIn: 0, totalOut: 0 }) : getTotalTraffic(userId),
  ]);
  return { totalHosts: num(h[0]?.totalHosts), onlineHosts: num(h[0]?.onlineHosts), totalRules: num(r[0]?.totalRules), activeRules: num(r[0]?.activeRules), totalTrafficIn: traffic.totalIn, totalTrafficOut: traffic.totalOut };
}
export async function getAdminQuickStartStats() {
  const db = await getDb(); if (!db) return { totalHosts: 0, onlineHosts: 0, totalTunnels: 0, totalForwardGroups: 0, totalRules: 0 };
  const [h, t, g, r] = await Promise.all([db.select(hostOnlineCountSel()).from(hosts), db.select({ n: sqlCountAll() }).from(tunnels), db.select({ n: sqlCountAll() }).from(forwardGroups), db.select({ n: sqlCountAll() }).from(forwardRules).where(and(eq(forwardRules.pendingDelete, false), sql`${forwardRules.forwardGroupRuleId} IS NULL`))]);
  return { totalHosts: num(h[0]?.totalHosts), onlineHosts: num(h[0]?.onlineHosts), totalTunnels: num(t[0]?.n), totalForwardGroups: num(g[0]?.n), totalRules: num(r[0]?.n) };
}
export async function getDashboardTrafficBreakdown(opts: { userId?: number; since?: Date; limit?: number } = {}) {
  const empty = () => ({ tunnelRules: [] as BreakdownItem[], portRules: [] as BreakdownItem[], forwardGroupRules: [] as BreakdownItem[] }), db = await getDb(); if (!db) return empty();
  const limit = clampPositiveInt(opts.limit, 30, 100), summaries = await getTrafficSummaryByRule({ userId: opts.userId, since: opts.since ?? new Date(Date.now() - 86_400_000), includeLatency: false }) as Array<{ ruleId: number; hostId: number; bytesIn: number; bytesOut: number }>;
  if (!summaries.length) return empty();
  const ruleRows = await chunkedQuery(uniquePositiveIds(summaries.map((s) => s.ruleId)), (c) => db.select({ id: forwardRules.id, name: forwardRules.name, tunnelId: forwardRules.tunnelId, forwardGroupId: forwardRules.forwardGroupId, forwardGroupRuleId: forwardRules.forwardGroupRuleId, forwardGroupMemberId: forwardRules.forwardGroupMemberId, forwardGroupMode: forwardGroups.groupMode, isForwardGroupTemplate: forwardRules.isForwardGroupTemplate }).from(forwardRules).leftJoin(forwardGroups, eq(forwardGroups.id, forwardRules.forwardGroupId)).where(inArray(forwardRules.id, c)));
  const tplNames = new Map<number, string>((await chunkedQuery(uniquePositiveIds(ruleRows.map((r: any) => r.forwardGroupRuleId)), (c) => db.select({ id: forwardRules.id, name: forwardRules.name }).from(forwardRules).where(inArray(forwardRules.id, c)))).map((r: any) => [Number(r.id), String(r.name || "").trim()]));
  const meta = new Map<number, { trafficId: number; name: string; bucket: BreakdownBucket }>();
  for (const r of ruleRows as any[]) { const tid = posInt(r.forwardGroupRuleId), id = tid || posInt(r.id), isGrp = !!r.isForwardGroupTemplate || !!r.forwardGroupId || !!r.forwardGroupRuleId || !!r.forwardGroupMemberId; meta.set(Number(r.id), { trafficId: id, name: (tid ? tplNames.get(tid) : String(r.name || "").trim()) || `规则 #${id}`, bucket: isGrp ? (String(r.forwardGroupMode || "") === "port" ? "portRules" : "forwardGroupRules") : (r.tunnelId ? "tunnelRules" : "portRules") }); }
  const buckets: Record<BreakdownBucket, Map<number, BreakdownItem>> = { tunnelRules: new Map(), portRules: new Map(), forwardGroupRules: new Map() };
  for (const s of summaries) { const rid = Number(s.ruleId), m = meta.get(rid), bIn = num(s.bytesIn), bOut = num(s.bytesOut), tot = bIn + bOut, id = m?.trafficId || rid; if (!id || tot <= 0) continue; const map = buckets[m?.bucket || "portRules"], p = map.get(id); if (p) { p.bytesIn += bIn; p.bytesOut += bOut; p.totalBytes += tot; } else map.set(id, { id, name: m?.name || `规则 #${rid}`, bytesIn: bIn, bytesOut: bOut, totalBytes: tot }); }
  const top = (m: Map<number, BreakdownItem>) => Array.from(m.values()).sort((a, b) => b.totalBytes - a.totalBytes).slice(0, limit);
  return { tunnelRules: top(buckets.tunnelRules), portRules: top(buckets.portRules), forwardGroupRules: top(buckets.forwardGroupRules) };
}
export async function recordOperationsTrafficMultiHost(entries: Array<{ stat: any; userId: number; host: any }>, contexts: Map<number, any>) {
  if (!entries.length) return;
  const dayStart = operationsDay(Date.now() / 1000), merged = new Map<string, any[]>();
  for (const { stat, userId, host } of entries) {
    const ctx = contexts.get(Number(stat.ruleId)), rule = ctx?.rule, rk = rule?.forwardGroupId ? `group:${rule.forwardGroupId}` : rule?.tunnelId ? `tunnel:${rule.tunnelId}` : `host:${host.id}`;
    const row = [dayStart, Number(stat.ruleId), Number(host.id), userId, Number(rule?.forwardGroupRuleId || stat.ruleId), rk, String(ctx?.logicalRuleName || rule?.name || "").trim().slice(0, 255), String(host.name || host.id).slice(0, 255), String(ctx?.group?.name || ctx?.tunnel?.name || host.name || rk).slice(0, 255), num(stat.bytesIn), num(stat.bytesOut), num(stat.connections)];
    const k = `${row[1]}:${row[2]}:${row[3]}:${row[5]}`, prev = merged.get(k); if (prev) { prev[9] += row[9]; prev[10] += row[10]; prev[11] += row[11]; } else merged.set(k, row);
  }
  const cols = ["dayStart", "ruleId", "hostId", "userId", "logicalRuleId", "resourceKey", "ruleName", "hostName", "resourceName", "bytesIn", "bytesOut", "connections"], keys = ["dayStart", "ruleId", "hostId", "userId", "resourceKey"], add = ["bytesIn", "bytesOut", "connections"];
  await upsertCounterRows({ table: "operations_traffic_daily", columns: cols, rows: [...merged.values()], keys, add, replace: cols.filter((c) => !keys.includes(c) && !add.includes(c)), batchSize: 50 });
}
export async function getOperationsOverview(start: number, end: number, userId?: number) {
  const scoped = userId !== undefined, uWhere = scoped ? ` AND ${q("userId")} = ?` : "", where = `${q("dayStart")} >= ? AND ${q("dayStart")} < ?${uWhere}`, params = scoped ? [start, end, userId] : [start, end];
  const hostScopeSql = scoped ? `SELECT ${q("hostId")} FROM ${q("forward_rules")} WHERE ${q("userId")} = ? UNION SELECT ${q("hostId")} FROM ${q("operations_traffic_daily")} WHERE ${q("userId")} = ? AND ${q("dayStart")} >= ? AND ${q("dayStart")} < ?` : "";
  const isMy = getDatabaseKind() === "mysql", gKey = isMy ? `CONCAT('group:', e.${q("groupId")})` : `('group:' || CAST(e.${q("groupId")} AS TEXT))`;
  const evScope = scoped ? ` AND (EXISTS (SELECT 1 FROM ${q("forward_rules")} r WHERE r.${q("forwardGroupId")} = e.${q("groupId")} AND r.${q("userId")} = ?) OR EXISTS (SELECT 1 FROM ${q("operations_traffic_daily")} d WHERE d.${q("resourceKey")} = ${gKey} AND d.${q("userId")} = ? AND d.${q("dayStart")} >= ? AND d.${q("dayStart")} < ?))` : "";
  const sums = `SUM(${q("bytesIn")}) AS ${q("bytesIn")}, SUM(${q("bytesOut")}) AS ${q("bytesOut")}, SUM(${q("connections")}) AS ${q("connections")}`;
  const ranks = (id: string, name: string) => queryRaw<any>(`SELECT ${q(id)} AS ${q("id")}, MAX(${q(name)}) AS ${q("name")}, ${sums} FROM ${q("operations_traffic_daily")} WHERE ${where} GROUP BY ${q(id)} ORDER BY SUM(${q("bytesIn")} + ${q("bytesOut")}) DESC LIMIT 20`, params);
  const [trend, rules, hostRanks, resources, userRanks, current, coverage, events] = await Promise.all([
    queryRaw<any>(`SELECT ${q("dayStart")}, ${sums} FROM ${q("operations_traffic_daily")} WHERE ${where} GROUP BY ${q("dayStart")} ORDER BY ${q("dayStart")}`, params),
    queryRaw<any>(`SELECT ${q("logicalRuleId")} AS ${q("id")}, MAX(CASE WHEN TRIM(${q("ruleName")}) = CAST(${q("ruleId")} AS ${isMy ? "CHAR" : "TEXT"}) THEN '' ELSE ${q("ruleName")} END) AS ${q("name")}, ${sums} FROM ${q("operations_traffic_daily")} WHERE ${where} GROUP BY ${q("logicalRuleId")} ORDER BY SUM(${q("bytesIn")} + ${q("bytesOut")}) DESC LIMIT 20`, params),
    ranks("hostId", "hostName"), ranks("resourceKey", "resourceName"),
    queryRaw<any>(`SELECT d.${q("userId")} AS ${q("id")}, MAX(u.${q("username")}) AS ${q("name")}, SUM(d.${q("bytesIn")}) AS ${q("bytesIn")}, SUM(d.${q("bytesOut")}) AS ${q("bytesOut")} FROM ${q("operations_traffic_daily")} d LEFT JOIN ${q("users")} u ON u.${q("id")} = d.${q("userId")} WHERE d.${q("dayStart")} >= ? AND d.${q("dayStart")} < ?${scoped ? ` AND d.${q("userId")} = ?` : ""} GROUP BY d.${q("userId")} ORDER BY SUM(d.${q("bytesIn")} + d.${q("bytesOut")}) DESC LIMIT 20`, params),
    queryRaw<any>(`SELECT ${q("isOnline")}, COUNT(*) AS ${q("count")} FROM ${q("hosts")}${scoped ? ` WHERE ${q("id")} IN (${hostScopeSql})` : ""} GROUP BY ${q("isOnline")}`, scoped ? [userId, userId, start, end] : []),
    queryRaw<any>(`SELECT MIN(${q("dayStart")}) AS ${q("since")} FROM ${q("operations_traffic_daily")}${scoped ? ` WHERE ${q("userId")} = ?` : ""}`, scoped ? [userId] : []),
    queryRaw<any>(`SELECT e.${q("id")}, e.${q("groupId")}, e.${q("type")}, e.${q("message")}, e.${q("createdAt")} FROM ${q("forward_group_events")} e WHERE e.${q("createdAt")} >= ? AND e.${q("createdAt")} < ?${evScope} ORDER BY e.${q("createdAt")} DESC LIMIT 50`, scoped ? [start, end, userId, userId, start, end] : [start, end]),
  ]);
  if (rules.length) { const byId = new Map((await queryRaw<any>(`SELECT ${q("id")}, ${q("name")} FROM ${q("forward_rules")} WHERE ${q("id")} IN (${sqlPlaceholders(rules.length)})${uWhere}`, [...rules.map((r) => r.id), ...(scoped ? [userId] : [])])).map((r) => [Number(r.id), String(r.name || "").trim()])); for (const r of rules) r.name = byId.get(Number(r.id)) || r.name || ""; }
  if (resources.length) {
    const gIds = resources.map((r) => /^group:(\d+)$/.exec(String(r.id || ""))?.[1]).filter(Boolean).map(Number), tIds = resources.map((r) => /^tunnel:(\d+)$/.exec(String(r.id || ""))?.[1]).filter(Boolean).map(Number);
    const [gRows, tRows] = await Promise.all([gIds.length ? queryRaw<any>(`SELECT ${q("id")}, ${q("name")} FROM ${q("forward_groups")} WHERE ${q("id")} IN (${sqlPlaceholders(gIds.length)})`, gIds) : [], tIds.length ? queryRaw<any>(`SELECT ${q("id")}, ${q("name")} FROM ${q("tunnels")} WHERE ${q("id")} IN (${sqlPlaceholders(tIds.length)})`, tIds) : []]);
    const names = new Map<string, string>([...gRows.map((g): [string, string] => [`group:${Number(g.id)}`, String(g.name || "").trim()]), ...tRows.map((t): [string, string] => [`tunnel:${Number(t.id)}`, String(t.name || "").trim()])]);
    for (const r of resources) r.name = names.get(String(r.id || "")) || r.name || "";
  }
  return { trend, rules, hosts: hostRanks, resources, users: userRanks, current, since: coverage[0]?.since ?? null, events, availability: [] as any[] };
}
export const cleanOperationsHistory = async () => { await deleteExpiredHistoryRows("operations_traffic_daily", "dayStart", operationsDay(Date.now() / 1000) - 29 * 86400); };
