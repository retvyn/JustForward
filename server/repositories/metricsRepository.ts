import { and, asc, eq, inArray, isNull, notInArray, or, sql } from "drizzle-orm";
import { forwardGroupLatencyStats, forwardGroupMembers, forwardGroups, forwardRules, type InsertForwardGroupLatencyStat, type InsertTcpingStat, type InsertTrafficStat, type InsertTunnelLatencyStat, tcpingStats, tunnelLatencyStats, tunnels } from "../../drizzle/schema";
import { afterDatabaseCommit, executeRaw, getDatabaseKind, getDb, nowDate, queryRaw, rawAffectedRows, registerDatabaseCloseHook, withDatabaseTransaction } from "../dbRuntime";
import { boolLiteral, bucketExpression, limitOffset, quoteIdentifier as q } from "../dbCompat";
import { bulkInsertRows, chunkedQuery, clampPositiveInt, epochSeconds, inChunks, nowSec, rowBool, rowDate, rowEpochSec, sqlBool, sqlPlaceholders, uniquePositiveIds, upsertCounterRows } from "./repositoryUtils";
import { getSetting, setSetting } from "./settingsRepository";
import { notifyTunnelLatencyRefresh } from "../tunnelLatencyRefresh";
import { normalizeAgentProbeCounts } from "../../shared/agentDtos";
import { getProbeCounterStatistics } from "./probeCounterRepository";
import { SELF_TEST_MAX_LIFETIME_SECONDS } from "../selfTestTiming";
import { LATENCY_HISTORY_HOURS } from "../../shared/latencyHistory";
import { deleteExpiredHistoryRows } from "./historyRetention";
import { mapLatencyChartBucket, queryLatencyChartBuckets, queryLatestHistoryRows } from "./latencyHistoryRepository";
import { scopedTrafficSource } from "./trafficQueryScope";
import { dashboardSummaries } from "../backgroundSummaryCache";
import { billingStartOfCalendarDay } from "../../shared/billingTime";
import { nonNegativeCounter } from "./hostMetricsRepository";

export { insertHostMetric, cleanOldHostMetrics, getLatestHostMetrics, getLatestHostMetricRows, getLatestHostMetricSnapshots, summarizeHostInstantTraffic, type HostTrafficMeasureMode, allocateHostTrafficCorrection, recordHostTrafficSample, getHostTraffic, getHostTrafficSummary, resetHostTraffic, resetHostTrafficForCycle, correctHostTraffic } from "./hostMetricsRepository";
export type TrafficStatBatchItem = { stat: InsertTrafficStat; userId: number };
export type TimedOutForwardTest = { id: number; ruleId: number; hostId: number; message: string | null; requestMessage?: string | null; batchId?: string | null; timeoutSeconds?: number };

type AggRow = { ruleId: number; hostId: number; userId: number; bytesIn: number; bytesOut: number; connections: number; recordedAt: Date };
type SummaryRow = { ruleId: number; hostId: number; bytesIn: number; bytesOut: number; connections: number };
type LatencyChild = { id: number; groupId: number; memberId: number };
type LatencyOpts = { since?: Date; until?: Date; limit?: number; bucketSeconds?: number; dayBoundaries?: Date[]; includeTrend?: boolean };
type ResourceBaseline = { groupId: number; ruleId: number; hostId: number; bytesIn: number; bytesOut: number; dailyIn: number; dailyOut: number; resetDay: number };

const BUCKET_MIN = 30, BUCKET_SEC = BUCKET_MIN * 60, BUCKET_RETENTION_H = 72, LEGACY_REPORT_H = 168;
const BUCKET_MARKER = "v3", BUCKET_SETTING = "trafficStatBucketsBackfilled", COUNTER_SETTING = "user-traffic-counters-v2", COUNTER_MARKER = "v2";
const warnedKeys = new Set<string>(), knownProducers = new Set<string>();
let bucketsReadyState: boolean | null = null;
registerDatabaseCloseHook(() => { bucketsReadyState = null; knownProducers.clear(); });

const num = (v: unknown) => Number(v) || 0;
const bucketOf = (sec: number, w = BUCKET_SEC) => Math.floor(sec / w) * w;
const bucketExpr = (alias: string, w: number) => bucketExpression(alias, "recordedAt", w);
const retentionCutoff = (h: number) => Math.floor((Date.now() - Math.max(1, Math.floor(Number(h) || 0)) * 3_600_000) / 1000);
const canUseBuckets = (since?: Date) => !!since && epochSeconds(since) >= retentionCutoff(BUCKET_RETENTION_H);
const withProbeCounts = <T extends { isTimeout?: unknown; probeCount?: unknown; probeSuccesses?: unknown }>(s: T) => { const c = normalizeAgentProbeCounts(s, { legacyZeroAsSuccess: false }); return { ...s, ...c, isTimeout: c.probeSuccesses <= 0 }; };
const parentJoin = (c: string, p = "parent") => `LEFT JOIN ${q("forward_rules")} ${p} ON ${p}.${q("id")} = ${c}.${q("forwardGroupRuleId")} AND ${p}.${q("forwardGroupId")} = ${c}.${q("forwardGroupId")} AND ${p}.${q("isForwardGroupTemplate")} = ${boolLiteral(true)}`;
const tableCount = async (t: string) => Number((await queryRaw<any>(`SELECT COUNT(*) AS ${q("count")} FROM ${q(t)}`).catch(() => []))[0]?.count || 0);
const trackProducer = (key: string) => { if (knownProducers.size >= 10_000 && !knownProducers.has(key)) knownProducers.clear(); knownProducers.add(key); };
const warnOnce = (key: string, label: string, err: unknown, ctx?: { ruleId?: number; hostId?: number; userId?: number }) => {
  if (warnedKeys.has(key)) return;
  warnedKeys.add(key);
  const d = [ctx?.ruleId && `rule=${ctx.ruleId}`, ctx?.hostId && `host=${ctx.hostId}`, ctx?.userId && `user=${ctx.userId}`].filter(Boolean).join(" ");
  console.warn(`${label} failed${d ? ` ${d}` : ""}; report will retry:`, err instanceof Error ? err.message : String(err));
};

async function upsertTrafficAggregates(rows: AggRow[]) {
  if (!rows.length) return;
  const now = epochSeconds(nowDate()), byUser = new Map<number, { userId: number; bytesIn: number; bytesOut: number; connections: number }>(), byBucket = new Map<string, AggRow & { bucketStart: number }>();
  for (const r of rows) {
    const u = byUser.get(r.userId) || { userId: r.userId, bytesIn: 0, bytesOut: 0, connections: 0 };
    u.bytesIn += r.bytesIn; u.bytesOut += r.bytesOut; u.connections += r.connections; byUser.set(r.userId, u);
    const bs = bucketOf(epochSeconds(r.recordedAt)), bk = `${bs}:${r.ruleId}:${r.hostId}`, b = byBucket.get(bk);
    if (b) { b.userId = r.userId; b.bytesIn += r.bytesIn; b.bytesOut += r.bytesOut; b.connections += r.connections; }
    else byBucket.set(bk, { ...r, bucketStart: bs });
  }
  const first = rows[0];
  try {
    await upsertCounterRows({ table: "user_traffic_counters", columns: ["userId", "bytesIn", "bytesOut", "connections", "createdAt", "updatedAt"], keys: ["userId"], add: ["bytesIn", "bytesOut", "connections"], replace: ["updatedAt"], rows: Array.from(byUser.values()).sort((a, b) => a.userId - b.userId).map((r) => [r.userId, r.bytesIn, r.bytesOut, r.connections, now, now]) });
    await upsertCounterRows({ table: "forward_rule_traffic_counters", columns: ["ruleId", "hostId", "userId", "bytesIn", "bytesOut", "connections", "createdAt", "updatedAt"], keys: ["ruleId", "hostId"], add: ["bytesIn", "bytesOut", "connections"], replace: ["userId", "updatedAt"], rows: rows.map((r) => [r.ruleId, r.hostId, r.userId, r.bytesIn, r.bytesOut, r.connections, now, now]) });
  } catch (e) { warnOnce("user-counter", "[TrafficCounter] User counter update", e, first); throw e; }
  try {
    await upsertCounterRows({ table: "traffic_stat_buckets", columns: ["bucketStart", "bucketMinutes", "userId", "ruleId", "hostId", "bytesIn", "bytesOut", "connections", "updatedAt"], keys: ["bucketStart", "bucketMinutes", "ruleId", "hostId"], add: ["bytesIn", "bytesOut", "connections"], replace: ["userId", "updatedAt"], rows: Array.from(byBucket.values()).map((r) => [r.bucketStart, BUCKET_MIN, r.userId, r.ruleId, r.hostId, r.bytesIn, r.bytesOut, r.connections, now]) });
  } catch (e) { warnOnce("traffic-bucket", "[TrafficSummary] Bucket update", e, first); throw e; }
}

export async function insertTrafficStatsBatch(items: TrafficStatBatchItem[]) {
  if (!items.length || !await getDb()) return { samples: 0, counters: 0, users: 0 };
  const raw: AggRow[] = [], byRH = new Map<string, AggRow>(), now = nowDate();
  for (const it of items) {
    const ruleId = Math.floor(Number(it.stat.ruleId || 0)), hostId = Math.floor(Number(it.stat.hostId || 0));
    if (ruleId <= 0 || hostId <= 0) continue;
    const row: AggRow = { ruleId, hostId, userId: Math.max(0, Math.floor(Number(it.userId || 0))), bytesIn: nonNegativeCounter(it.stat.bytesIn), bytesOut: nonNegativeCounter(it.stat.bytesOut), connections: Math.max(0, Math.floor(num(it.stat.connections))), recordedAt: it.stat.recordedAt instanceof Date ? it.stat.recordedAt : now };
    raw.push(row);
    if (row.userId <= 0 || (!row.bytesIn && !row.bytesOut && !row.connections)) continue;
    const k = `${ruleId}:${hostId}`, agg = byRH.get(k);
    if (agg) { agg.userId = row.userId; agg.bytesIn += row.bytesIn; agg.bytesOut += row.bytesOut; agg.connections += row.connections; if (row.recordedAt > agg.recordedAt) agg.recordedAt = row.recordedAt; }
    else byRH.set(k, { ...row });
  }
  if (!raw.length) return { samples: 0, counters: 0, users: 0 };
  const counterRows = Array.from(byRH.values());
  await bulkInsertRows("traffic_stats", ["ruleId", "hostId", "bytesIn", "bytesOut", "connections", "recordedAt"], raw.map((r) => [r.ruleId, r.hostId, r.bytesIn, r.bytesOut, r.connections, epochSeconds(r.recordedAt)]));
  await upsertTrafficAggregates(counterRows);
  return { samples: raw.length, counters: counterRows.length, users: new Set(counterRows.map((r) => r.userId)).size };
}

export async function claimAgentTrafficReport(hostId: number, reportId: string, producerId = "") {
  const id = Math.floor(Number(hostId) || 0), key = String(reportId || "").trim().slice(0, 128), producer = String(producerId || "").trim().slice(0, 128);
  if (id <= 0 || !key) return true;
  const now = epochSeconds(nowDate()), kind = getDatabaseKind(), isMy = kind === "mysql";
  if (!producer) {
    const sqlText = isMy ? `INSERT IGNORE INTO ${q("agent_traffic_reports")} (${q("hostId")}, ${q("reportId")}, ${q("receivedAt")}) VALUES (?, ?, ?)` : `INSERT INTO ${q("agent_traffic_reports")} (${q("hostId")}, ${q("reportId")}, ${q("receivedAt")}) VALUES (?, ?, ?) ON CONFLICT (${q("hostId")}, ${q("reportId")}) DO NOTHING`;
    if (rawAffectedRows(await executeRaw(sqlText, [id, key, now])) > 0) return true;
    await executeRaw(`UPDATE ${q("agent_traffic_reports")} SET ${q("receivedAt")} = ? WHERE ${q("hostId")} = ? AND ${q("reportId")} = ?`, [now, id, key]);
    return false;
  }
  const pKey = `${id}:${producer}`, isPg = kind === "postgresql";
  const updSql = `UPDATE ${kind === "sqlite" ? "OR IGNORE " : isMy ? "IGNORE " : ""}${q("agent_traffic_reports")} SET ${q("reportId")} = ?, ${q("receivedAt")} = ? WHERE ${q("hostId")} = ? AND ${q("producerId")} = ? AND ${q("reportId")} <> ?${isPg ? ` AND NOT EXISTS (SELECT 1 FROM ${q("agent_traffic_reports")} dup WHERE dup.${q("hostId")} = ? AND dup.${q("reportId")} = ?)` : ""}`;
  const updArgs = isPg ? [key, now, id, producer, key, id, key] : [key, now, id, producer, key];
  const insSql = isMy ? `INSERT IGNORE INTO ${q("agent_traffic_reports")} (${q("hostId")}, ${q("producerId")}, ${q("reportId")}, ${q("receivedAt")}) VALUES (?, ?, ?, ?)` : `INSERT INTO ${q("agent_traffic_reports")} (${q("hostId")}, ${q("producerId")}, ${q("reportId")}, ${q("receivedAt")}) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING`;
  if (kind === "sqlite" && knownProducers.has(pKey)) {
    if (rawAffectedRows(await executeRaw(updSql, updArgs)) > 0) return true;
    return rawAffectedRows(await executeRaw(insSql, [id, producer, key, now])) > 0;
  }
  if (rawAffectedRows(await executeRaw(insSql, [id, producer, key, now])) > 0) { void afterDatabaseCommit(() => trackProducer(pKey)); return true; }
  if (rawAffectedRows(await executeRaw(updSql, updArgs)) > 0) { void afterDatabaseCommit(() => trackProducer(pKey)); return true; }
  return false;
}

export async function cleanOldTrafficStats(retainHours = 72) {
  if (!await getDb()) return;
  await deleteExpiredHistoryRows("agent_traffic_reports", "receivedAt", retentionCutoff(Math.max(retainHours, LEGACY_REPORT_H)), { whereSql: `${q("producerId")} IS NULL` }).catch(() => undefined);
  await deleteExpiredHistoryRows("traffic_stats", "recordedAt", retentionCutoff(retainHours));
}

export async function rebuildUserTrafficCountersFromRuleCounters(userIds?: number[]) {
  const ids = uniquePositiveIds(userIds); if (userIds !== undefined && !ids.length) return 0;
  const now = epochSeconds(nowDate()), insertHead = `INSERT INTO ${q("user_traffic_counters")} (${q("userId")}, ${q("bytesIn")}, ${q("bytesOut")}, ${q("connections")}, ${q("createdAt")}, ${q("updatedAt")}) SELECT ${q("userId")}, COALESCE(SUM(${q("bytesIn")}), 0), COALESCE(SUM(${q("bytesOut")}), 0), COALESCE(SUM(${q("connections")}), 0), ?, ? FROM ${q("forward_rule_traffic_counters")}`;
  if (!ids.length) { await executeRaw(`DELETE FROM ${q("user_traffic_counters")}`); return rawAffectedRows(await executeRaw(`${insertHead} GROUP BY ${q("userId")}`, [now, now])); }
  let n = 0;
  for (const b of inChunks(ids, 400)) { const w = ` WHERE ${q("userId")} IN (${sqlPlaceholders(b.length)})`; await executeRaw(`DELETE FROM ${q("user_traffic_counters")}${w}`, b); n += rawAffectedRows(await executeRaw(`${insertHead}${w} GROUP BY ${q("userId")}`, [now, now, ...b])); }
  return n;
}
async function repairCounterOwnership() {
  const db = await getDb(); if (!db) return { counterRows: 0, bucketRows: 0 };
  const rules = await db.select({ id: forwardRules.id, userId: forwardRules.userId, groupId: forwardRules.forwardGroupId, parentRuleId: forwardRules.forwardGroupRuleId, isTemplate: forwardRules.isForwardGroupTemplate }).from(forwardRules) as any[];
  const byId = new Map(rules.filter((r) => Number(r.id) > 0 && Number(r.userId) > 0).map((r) => [Number(r.id), { userId: Number(r.userId), groupId: Number(r.groupId || 0), isTemplate: rowBool(r.isTemplate) }])), byOwner = new Map<number, number[]>();
  for (const r of rules) {
    const rid = Number(r.id || 0), gid = Number(r.groupId || 0), p = byId.get(Number(r.parentRuleId || 0)), owner = p?.isTemplate && p.groupId > 0 && p.groupId === gid ? p.userId : Number(r.userId || 0);
    if (rid > 0 && owner > 0) { const l = byOwner.get(owner); if (l) l.push(rid); else byOwner.set(owner, [rid]); }
  }
  let counterRows = 0, bucketRows = 0;
  for (const [owner, rids] of byOwner) for (const b of inChunks(rids, 500)) { const ph = sqlPlaceholders(b.length), ps = [owner, ...b, owner]; counterRows += rawAffectedRows(await executeRaw(`UPDATE ${q("forward_rule_traffic_counters")} SET ${q("userId")} = ? WHERE ${q("ruleId")} IN (${ph}) AND ${q("userId")} <> ?`, ps)); bucketRows += rawAffectedRows(await executeRaw(`UPDATE ${q("traffic_stat_buckets")} SET ${q("userId")} = ? WHERE ${q("ruleId")} IN (${ph}) AND ${q("userId")} <> ?`, ps)); }
  return { counterRows, bucketRows };
}
const getRuleCreatedAt = async (ruleId: number) => {
  const db = await getDb(); if (!db) return null;
  const r = (await db.select({ id: forwardRules.id, createdAt: forwardRules.createdAt }).from(forwardRules).where(eq(forwardRules.id, ruleId)).limit(1))[0] as any;
  return r ? { id: Number(r.id), createdAt: r.createdAt as Date } : null;
};
export async function getTrafficStats(ruleId: number, limit = 60) {
  if (!await getDb()) return [];
  const rule = await getRuleCreatedAt(ruleId), { queryRuleIds, parentByChildRuleId } = await expandRuleIds([ruleId]), rids = queryRuleIds.length ? queryRuleIds : [ruleId];
  const maxRows = clampPositiveInt(limit, 60, 500), lim = limitOffset(maxRows);
  const runChunk = (ids: number[]) => {
    const conds = [`${q("ruleId")} IN (${sqlPlaceholders(ids.length)})`], params: any[] = [...ids];
    if (rule?.createdAt) { conds.push(`${q("recordedAt")} >= ?`); params.push(epochSeconds(rule.createdAt)); }
    return queryRaw<any>(`SELECT ${["id", "ruleId", "hostId", "bytesIn", "bytesOut", "connections", "recordedAt"].map(q).join(", ")} FROM ${q("traffic_stats")} WHERE ${conds.join(" AND ")} ORDER BY ${q("recordedAt")} DESC ${lim.sql}`, [...params, ...lim.params]);
  };
  const rows = rids.length <= 400
    ? await runChunk(rids)
    : (await chunkedQuery(rids, runChunk, 400)).sort((a: any, b: any) => rowDate(b.recordedAt).getTime() - rowDate(a.recordedAt).getTime()).slice(0, maxRows);
  return rows.map((r: any) => ({ ...r, ruleId: parentByChildRuleId.get(Number(r.ruleId)) || Number(r.ruleId), recordedAt: rowDate(r.recordedAt) }));
}
export async function resetRuleTrafficStats(ruleIds: number[]) {
  const req = uniquePositiveIds(ruleIds), out = { requestedRuleIds: req, clearedRuleIds: [] as number[], deletedStats: 0, deletedBuckets: 0, deletedCounters: 0, deletedTcping: 0, deletedForwardTests: 0, deletedGroupLatency: 0 };
  if (!await getDb() || !req.length) return out;
  const { queryRuleIds } = await expandRuleIds(req); out.clearedRuleIds = queryRuleIds.length ? queryRuleIds : req;
  const uids = new Set<number>(), gids = new Set<number>();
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
  await afterDatabaseCommit(() => dashboardSummaries.clear(userIds));
  return out;
}

const bucketsReady = async () => (bucketsReadyState ??= (await getSetting(BUCKET_SETTING).catch(() => null)) === BUCKET_MARKER);
export async function cleanOldTrafficStatBuckets(retainHours = 72) {
  if (await getDb()) await deleteExpiredHistoryRows("traffic_stat_buckets", "bucketStart", Math.max(0, retentionCutoff(retainHours) - BUCKET_SEC), { whereSql: `${q("bucketMinutes")} = ?`, whereParams: [BUCKET_MIN] });
}

export async function ensureTrafficStatBucketsBackfilled(options: { force?: boolean; preserveExisting?: boolean; logger?: Pick<typeof console, "info" | "warn"> } = {}) {
  const logger = options.logger ?? console;
  if (!await getDb()) return { skipped: true, rows: 0 };
  if (options.preserveExisting) {
    const existing = await tableCount("traffic_stat_buckets");
    if (existing > 0) { await setSetting(BUCKET_SETTING, BUCKET_MARKER); await setSetting("trafficStatBucketsBackfilledAt", String(nowSec())); bucketsReadyState = true; logger.info?.(`[TrafficSummary] Imported buckets preserved rows=${existing}`); return { skipped: true, rows: existing }; }
  }
  if (!options.force && (await getSetting(BUCKET_SETTING).catch(() => null)) === BUCKET_MARKER) { bucketsReadyState = true; logger.info?.(`[TrafficSummary] Bucket backfill already completed marker=${BUCKET_MARKER}; skipping`); return { skipped: true, rows: 0 }; }
  const t0 = Date.now(), bSql = bucketExpr("ts", BUCKET_SEC);
  const rows = await withDatabaseTransaction(async () => {
    await executeRaw(`DELETE FROM ${q("traffic_stat_buckets")}`);
    const res = await executeRaw(`INSERT INTO ${q("traffic_stat_buckets")} (${["bucketStart", "bucketMinutes", "userId", "ruleId", "hostId", "bytesIn", "bytesOut", "connections", "updatedAt"].map(q).join(", ")}) SELECT ${bSql}, ?, COALESCE(parent.${q("userId")}, fr.${q("userId")}), ts.${q("ruleId")}, ts.${q("hostId")}, COALESCE(SUM(ts.${q("bytesIn")}), 0), COALESCE(SUM(ts.${q("bytesOut")}), 0), COALESCE(SUM(ts.${q("connections")}), 0), ? FROM ${q("traffic_stats")} ts INNER JOIN ${q("forward_rules")} fr ON fr.${q("id")} = ts.${q("ruleId")} ${parentJoin("fr")} GROUP BY ${bSql}, COALESCE(parent.${q("userId")}, fr.${q("userId")}), ts.${q("ruleId")}, ts.${q("hostId")}`, [BUCKET_MIN, nowSec()]);
    await setSetting(BUCKET_SETTING, BUCKET_MARKER); await setSetting("trafficStatBucketsBackfilledAt", String(nowSec()));
    return rawAffectedRows(res);
  });
  bucketsReadyState = true; logger.info?.(`[TrafficSummary] Bucket backfill complete marker=${BUCKET_MARKER} rows=${rows} elapsedMs=${Date.now() - t0}`);
  return { skipped: false, rows };
}

export async function ensureUserTrafficCountersBackfilled(options: { force?: boolean; preserveExisting?: boolean; logger?: Pick<typeof console, "info" | "warn"> } = {}) {
  const logger = options.logger ?? console;
  if (!await getDb()) return { skipped: true, rows: 0 };
  const preserve = async (rr: number, ur: number) => {
    const rep = await withDatabaseTransaction(async () => ({ ...await repairCounterOwnership(), rebuiltUserRows: rr > 0 ? await rebuildUserTrafficCountersFromRuleCounters() : ur }));
    await setSetting(COUNTER_SETTING, COUNTER_MARKER); return rep;
  };
  if (options.preserveExisting) {
    const [rr, ur] = await Promise.all([tableCount("forward_rule_traffic_counters"), tableCount("user_traffic_counters")]);
    if (rr > 0 || ur > 0) { const rep = await preserve(rr, ur); logger.info?.(`[TrafficCounter] Imported cumulative counters preserved ruleRows=${rr} userRows=${ur} repairedRules=${rep.counterRows} repairedBuckets=${rep.bucketRows}`); return { skipped: true, rows: rr + rep.rebuiltUserRows }; }
  }
  if (!options.force && (await getSetting(COUNTER_SETTING).catch(() => null)) === COUNTER_MARKER) { logger.info?.("[TrafficCounter] User/rule counter backfill already completed; skipping"); return { skipped: true, rows: 0 }; }
  const existing = await tableCount("forward_rule_traffic_counters");
  if (!options.force && existing > 0) { const rep = await preserve(existing, 0); logger.info?.(`[TrafficCounter] Existing cumulative counters detected rows=${existing}; preserving repairedRules=${rep.counterRows} repairedBuckets=${rep.bucketRows}`); return { skipped: true, rows: existing + rep.rebuiltUserRows }; }
  const t0 = Date.now(), cols = `(${["ruleId", "hostId", "userId", "bytesIn", "bytesOut", "connections", "createdAt", "updatedAt"].map(q).join(", ")})`;
  const rebuilt = await withDatabaseTransaction(async () => {
    const now = nowSec();
    await executeRaw(`DELETE FROM ${q("forward_rule_traffic_counters")}`); await executeRaw(`DELETE FROM ${q("user_traffic_counters")}`);
    let ruleRows = 0;
    if (await tableCount("traffic_stats") > 0) {
      ruleRows = rawAffectedRows(await executeRaw(`INSERT INTO ${q("forward_rule_traffic_counters")} ${cols} SELECT ts.${q("ruleId")}, ts.${q("hostId")}, COALESCE(parent.${q("userId")}, fr.${q("userId")}), COALESCE(SUM(ts.${q("bytesIn")}), 0), COALESCE(SUM(ts.${q("bytesOut")}), 0), COALESCE(SUM(ts.${q("connections")}), 0), ?, ? FROM ${q("traffic_stats")} ts INNER JOIN ${q("forward_rules")} fr ON fr.${q("id")} = ts.${q("ruleId")} ${parentJoin("fr")} GROUP BY ts.${q("ruleId")}, ts.${q("hostId")}, COALESCE(parent.${q("userId")}, fr.${q("userId")})`, [now, now]));
    } else if (await tableCount("traffic_stat_buckets") > 0) {
      ruleRows = rawAffectedRows(await executeRaw(`INSERT INTO ${q("forward_rule_traffic_counters")} ${cols} SELECT b.${q("ruleId")}, b.${q("hostId")}, COALESCE(parent.${q("userId")}, fr.${q("userId")}, b.${q("userId")}), COALESCE(SUM(b.${q("bytesIn")}), 0), COALESCE(SUM(b.${q("bytesOut")}), 0), COALESCE(SUM(b.${q("connections")}), 0), ?, ? FROM ${q("traffic_stat_buckets")} b LEFT JOIN ${q("forward_rules")} fr ON fr.${q("id")} = b.${q("ruleId")} ${parentJoin("fr")} WHERE b.${q("bucketMinutes")} = ? GROUP BY b.${q("ruleId")}, b.${q("hostId")}, COALESCE(parent.${q("userId")}, fr.${q("userId")}, b.${q("userId")})`, [now, now, BUCKET_MIN]));
    }
    return { ...await repairCounterOwnership(), ruleRows, userRows: await rebuildUserTrafficCountersFromRuleCounters() };
  });
  await setSetting(COUNTER_SETTING, COUNTER_MARKER); await setSetting("userTrafficCountersBackfilledAt", String(nowSec()));
  logger.info?.(`[TrafficCounter] User/rule counter backfill complete ruleRows=${rebuilt.ruleRows} userRows=${rebuilt.userRows} repairedRules=${rebuilt.counterRows} repairedBuckets=${rebuilt.bucketRows} elapsedMs=${Date.now() - t0}`);
  return { skipped: false, rows: rebuilt.ruleRows + rebuilt.userRows };
}

async function querySummary(spec: { table: "traffic_stat_buckets" | "traffic_stats" | "forward_rule_traffic_counters"; alias: string; hasOwnUser: boolean; innerRules?: boolean; extra?: string[]; extraP?: any[]; sinceCol?: string; sinceVal?: number; opts: { userId?: number; hostId?: number; ruleIds?: number[] }; swallow?: boolean }) {
  const { alias: a, opts } = spec, src = scopedTrafficSource(spec.table, a, opts.userId, spec.hasOwnUser);
  const baseConds = [...(spec.extra || [])], baseParams: any[] = [...(spec.extraP || [])];
  if (opts.hostId) { baseConds.push(`${a}.${q("hostId")} = ?`); baseParams.push(opts.hostId); }
  if (spec.sinceCol && spec.sinceVal !== undefined) { baseConds.push(`${a}.${q(spec.sinceCol)} >= ?`); baseParams.push(spec.sinceVal); }
  if (opts.userId) { baseConds.push(`COALESCE(parent.${q("userId")}, fr.${q("userId")}${spec.hasOwnUser ? `, ${a}.${q("userId")}` : ""}) = ?`); baseParams.push(opts.userId); }
  const join = spec.innerRules ? `INNER JOIN ${q("forward_rules")} fr ON fr.${q("id")} = ${a}.${q("ruleId")} ${parentJoin("fr")}` : opts.userId ? `LEFT JOIN ${q("forward_rules")} fr ON fr.${q("id")} = ${a}.${q("ruleId")} ${parentJoin("fr")}` : "";
  const runOnce = (chunkRuleIds?: number[]) => {
    const conds = [...baseConds], params = [...baseParams];
    if (chunkRuleIds?.length) { conds.push(`${a}.${q("ruleId")} IN (${sqlPlaceholders(chunkRuleIds.length)})`); params.push(...chunkRuleIds); }
    return queryRaw<SummaryRow>(`SELECT ${a}.${q("ruleId")} AS ${q("ruleId")}, ${a}.${q("hostId")} AS ${q("hostId")}, COALESCE(SUM(${a}.${q("bytesIn")}), 0) AS ${q("bytesIn")}, COALESCE(SUM(${a}.${q("bytesOut")}), 0) AS ${q("bytesOut")}, COALESCE(SUM(${a}.${q("connections")}), 0) AS ${q("connections")} FROM ${src.sql} ${join}${conds.length ? ` WHERE ${conds.join(" AND ")}` : ""} GROUP BY ${a}.${q("ruleId")}, ${a}.${q("hostId")}`, [...src.params, ...params]);
  };
  const uniqRuleIds = opts.ruleIds?.length ? uniquePositiveIds(opts.ruleIds) : null;
  const p = uniqRuleIds && uniqRuleIds.length > 400
    ? chunkedQuery(uniqRuleIds, (c) => runOnce(c), 400)
    : runOnce(uniqRuleIds ?? undefined);
  const rows = spec.swallow ? await p.catch(() => null) : await p;
  return rows ? (rows as any[]).map((r) => ({ ruleId: Number(r.ruleId), hostId: Number(r.hostId), bytesIn: num(r.bytesIn), bytesOut: num(r.bytesOut), connections: num(r.connections) })).filter((r) => r.ruleId > 0 && r.hostId > 0) : null;
}

const summaryFromStats = async (opts: { userId?: number; hostId?: number; since?: Date; ruleIds?: number[] }) => (await querySummary({ table: "traffic_stats", alias: "ts", hasOwnUser: false, innerRules: true, sinceCol: "recordedAt", sinceVal: opts.since ? epochSeconds(opts.since) : undefined, opts })) || [];
const summaryFromCounters = async (opts: { userId?: number; hostId?: number; ruleIds?: number[] }) => (await querySummary({ table: "forward_rule_traffic_counters", alias: "c", hasOwnUser: true, opts, swallow: true })) || [];
async function summaryForPeriod(opts: { userId?: number; hostId?: number; since: Date; ruleIds?: number[] }) {
  const bRows = await bucketsReady() && canUseBuckets(opts.since) ? await querySummary({ table: "traffic_stat_buckets", alias: "b", hasOwnUser: true, extra: [`b.${q("bucketMinutes")} = ?`], extraP: [BUCKET_MIN], sinceCol: "bucketStart", sinceVal: bucketOf(epochSeconds(opts.since)), opts, swallow: true }) : null;
  if (!bRows?.length) return summaryFromStats(opts);
  const raw = await summaryFromStats(opts).catch(() => null);
  if (!raw) return bRows;
  const keys = new Set(raw.map((r) => `${r.ruleId}:${r.hostId}`));
  return [...raw, ...bRows.filter((r) => !keys.has(`${r.ruleId}:${r.hostId}`))];
}

function mergeSummary(rows: SummaryRow[]) { const m = new Map<string, SummaryRow>(); for (const r of rows) { const k = `${r.ruleId}:${r.hostId}`, p = m.get(k); if (p) { p.bytesIn += r.bytesIn; p.bytesOut += r.bytesOut; p.connections += r.connections; } else m.set(k, { ...r }); } return Array.from(m.values()); }
async function groupModeMap(groupIds: number[]) { const db = await getDb(), ids = uniquePositiveIds(groupIds); return !db || !ids.length ? new Map<number, string>() : new Map(((await chunkedQuery(ids, (c) => db.select({ id: forwardGroups.id, groupMode: forwardGroups.groupMode }).from(forwardGroups).where(inArray(forwardGroups.id, c)))) as any[]).map((r) => [Number(r.id), String(r.groupMode || "failover")])); }
async function chainGroupForTemplate(ruleId: number) {
  const db = await getDb(), id = Number(ruleId || 0); if (!db || !Number.isInteger(id) || id <= 0) return null;
  const gid = Number(((await db.select({ forwardGroupId: forwardRules.forwardGroupId }).from(forwardRules).innerJoin(forwardGroups, eq(forwardGroups.id, forwardRules.forwardGroupId)).where(and(eq(forwardRules.id, id), eq(forwardRules.pendingDelete, false), eq(forwardGroups.groupMode, "chain"))).limit(1)) as any[])[0]?.forwardGroupId || 0);
  return gid > 0 ? gid : null;
}
async function firstEnabledByGroup(groupIds: number[]) {
  const db = await getDb(), ids = uniquePositiveIds(groupIds), map = new Map<number, { id: number; hostId: number; priority: number }>(); if (!db || !ids.length) return map;
  for (const r of await chunkedQuery(ids, (c) => db.select({ id: forwardGroupMembers.id, groupId: forwardGroupMembers.groupId, hostId: forwardGroupMembers.hostId, priority: forwardGroupMembers.priority }).from(forwardGroupMembers).where(and(inArray(forwardGroupMembers.groupId, c), eq(forwardGroupMembers.isEnabled, true)))) as any[]) {
    const gid = Number(r.groupId || 0), id = Number(r.id || 0), pri = Number(r.priority || 0), prev = map.get(gid);
    if (gid > 0 && id > 0 && (!prev || pri < prev.priority || (pri === prev.priority && id < prev.id))) map.set(gid, { id, hostId: Number(r.hostId || 0), priority: pri });
  }
  return map;
}
async function activeMemberByGroup(groupIds: number[]) {
  const db = await getDb(), ids = uniquePositiveIds(groupIds), map = new Map<number, number>(); if (!db || !ids.length) return map;
  for (const r of await chunkedQuery(ids, (c) => db.select({ id: forwardGroups.id, activeMemberId: forwardGroups.activeMemberId }).from(forwardGroups).where(inArray(forwardGroups.id, c))) as any[]) if (Number(r.id) > 0 && Number(r.activeMemberId) > 0) map.set(Number(r.id), Number(r.activeMemberId));
  return map;
}
const pickLatencyChild = (rows: LatencyChild[], prefMemberIds: number[], fallback?: (r: LatencyChild) => boolean) => { for (const mid of uniquePositiveIds(prefMemberIds)) { const m = rows.find((r) => Number(r.memberId) === mid); if (m) return m; } return (fallback && rows.find(fallback)) || rows[0]; };
async function filterChainChildren<T extends { groupId: number; memberId: number; hostId: number }>(rows: T[]) {
  const modes = await groupModeMap(rows.map((r) => r.groupId)), firstByGroup = await firstEnabledByGroup(rows.filter((r) => modes.get(r.groupId) === "chain").map((r) => r.groupId));
  return rows.filter((r) => { if (modes.get(r.groupId) !== "chain") return true; const f = firstByGroup.get(r.groupId); return Number(f?.id || 0) === r.memberId && (!Number(f?.hostId || 0) || Number(f?.hostId || 0) === r.hostId); });
}
async function expandRuleIds(ruleIds: number[]) {
  const req = uniquePositiveIds(ruleIds), db = req.length ? await getDb() : null; if (!db) return { queryRuleIds: [] as number[], parentByChildRuleId: new Map<number, number>() };
  const rows = await chunkedQuery(req, (c) => db.select({ id: forwardRules.id, parentId: forwardRules.forwardGroupRuleId, groupId: forwardRules.forwardGroupId, memberId: forwardRules.forwardGroupMemberId, hostId: forwardRules.hostId }).from(forwardRules).where(and(inArray(forwardRules.forwardGroupRuleId, c), sql`(${forwardRules.pendingDelete} = ${sqlBool(false)} OR EXISTS (SELECT 1 FROM ${forwardGroups} WHERE ${forwardGroups.id} = ${forwardRules.forwardGroupId} AND ${forwardGroups.groupMode} = 'port'))`)));
  const kids = await filterChainChildren((rows as any[]).map((r) => ({ id: Number(r.id || 0), parentId: Number(r.parentId || 0), groupId: Number(r.groupId || 0), memberId: Number(r.memberId || 0), hostId: Number(r.hostId || 0) })).filter((r) => r.id > 0 && r.parentId > 0));
  return { queryRuleIds: uniquePositiveIds([...req, ...kids.map((r) => r.id)]), parentByChildRuleId: new Map(kids.map((r) => [r.id, r.parentId])) };
}

async function normalizeSummaryRows(rows: SummaryRow[], opts: { userId?: number; hostId?: number }, reqIds: number[]) {
  const db = await getDb(); if (!db) return rows;
  let res = rows;
  const childIds = uniquePositiveIds(res.map((r) => r.ruleId));
  if (childIds.length) {
    const kids = await filterChainChildren(((await chunkedQuery(childIds, (c) => db.select({ id: forwardRules.id, parentId: forwardRules.forwardGroupRuleId, groupId: forwardRules.forwardGroupId, memberId: forwardRules.forwardGroupMemberId, hostId: forwardRules.hostId }).from(forwardRules).where(and(inArray(forwardRules.id, c), sql`${forwardRules.forwardGroupRuleId} IS NOT NULL`)))) as any[]).map((r) => ({ id: Number(r.id), parentId: Number(r.parentId), groupId: Number(r.groupId || 0), memberId: Number(r.memberId || 0), hostId: Number(r.hostId || 0) })));
    const pMap = new Map(kids.map((r) => [r.id, { parentId: r.parentId, hostId: r.hostId }]));
    if (pMap.size) res = mergeSummary(res.map((it) => { const p = pMap.get(it.ruleId); return p ? { ...it, ruleId: p.parentId, hostId: p.hostId } : it; }));
  }
  if (opts.userId) {
    const ok = new Set((await db.select({ id: forwardRules.id }).from(forwardRules).where(eq(forwardRules.userId, opts.userId))).map((r: any) => Number(r.id)));
    res = res.filter((r) => ok.has(r.ruleId));
  }
  if (reqIds.length) {
    const selId = (ids: number[], extra: any[] = []) => chunkedQuery<number, any>(ids, (c) => db.select({ id: forwardRules.id, hostId: forwardRules.hostId, sourcePort: forwardRules.sourcePort, userId: forwardRules.userId }).from(forwardRules).where(and(inArray(forwardRules.id, c), ...extra)));
    const idKey = (r: any) => r ? `${Number(r.userId) || 0}:${Number(r.hostId) || 0}:${Number(r.sourcePort) || 0}` : "";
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
export function shouldUseLatencyCandidate(cur: { recordedAt?: Date | string | null } | null | undefined, cand: { recordedAt?: Date | string | null }) {
  const cAt = cur?.recordedAt ? new Date(cur.recordedAt).getTime() : 0, nAt = cand.recordedAt ? new Date(cand.recordedAt).getTime() : 0;
  return !Number.isFinite(nAt) || nAt <= 0 ? cAt <= 0 : !Number.isFinite(cAt) || nAt >= cAt;
}

export async function getTotalTraffic(userId?: number) {
  if (!await getDb()) return { totalIn: 0, totalOut: 0 };
  const rows = await queryRaw<any>(`SELECT COALESCE(SUM(${q("bytesIn")}), 0) AS ${q("totalIn")}, COALESCE(SUM(${q("bytesOut")}), 0) AS ${q("totalOut")} FROM ${q("user_traffic_counters")}${userId ? ` WHERE ${q("userId")} = ?` : ""}`, userId ? [userId] : []).catch(() => []);
  return { totalIn: num(rows[0]?.totalIn), totalOut: num(rows[0]?.totalOut) };
}

export const getForwardGroupTrafficSummaries = (groupIds: number[], userId?: number) => getResourceTrafficSummaries("group", groupIds, userId);
export const getTunnelTrafficSummaries = (tunnelIds: number[], userId?: number) => getResourceTrafficSummaries("tunnel", tunnelIds, userId);

export async function resetPortForwardResourceTraffic(groupId: number) {
  return withDatabaseTransaction(async () => {
    const [grp] = await queryRaw<{ groupMode: string }>(`SELECT ${q("groupMode")} FROM ${q("forward_groups")} WHERE ${q("id")} = ?`, [groupId]);
    if (!grp) throw new Error("转发资源不存在");
    if (grp.groupMode !== "port") throw new Error("仅端口转发资源支持重置统计流量");
    const snap = new Map<string, ResourceBaseline>();
    await getResourceTrafficSummaries("group", [groupId], undefined, snap);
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
    return queryRaw<any>(
      `SELECT r.${q("id")}, COALESCE(p.${q("id")}, r.${q("id")}) AS ${q("logicalRuleId")}, r.${q("forwardGroupId")} AS ${q("groupId")}, r.${q("tunnelId")} AS ${q("tunnelId")}, g.${q("entryGroupId")} AS ${q("groupEntryId")}, t.${q("entryGroupId")} AS ${q("tunnelEntryId")}, t.${q("exitGroupId")} AS ${q("tunnelExitId")}
       FROM ${q("forward_rules")} r LEFT JOIN ${q("forward_rules")} p ON p.${q("id")} = r.${q("forwardGroupRuleId")} AND p.${q("forwardGroupId")} = r.${q("forwardGroupId")} AND p.${q("isForwardGroupTemplate")} = ${boolLiteral(true)} AND p.${q("pendingDelete")} = ${boolLiteral(false)}
       LEFT JOIN ${q("forward_groups")} g ON g.${q("id")} = r.${q("forwardGroupId")} LEFT JOIN ${q("forward_group_members")} m ON m.${q("id")} = r.${q("forwardGroupMemberId")} AND m.${q("groupId")} = r.${q("forwardGroupId")} AND m.${q("memberType")} = 'tunnel' AND m.${q("tunnelId")} = r.${q("tunnelId")}
       LEFT JOIN ${q("tunnels")} t ON t.${q("id")} = r.${q("tunnelId")}
       WHERE r.${q("pendingDelete")} = ${boolLiteral(false)} AND (r.${q("forwardGroupRuleId")} IS NULL OR (p.${q("id")} IS NOT NULL AND m.${q("id")} IS NOT NULL))${userId !== undefined ? ` AND COALESCE(p.${q("userId")}, r.${q("userId")}) = ?` : ""} AND ${kind === "tunnel" ? `r.${q("tunnelId")} IN (${ph})` : `((r.${q("forwardGroupRuleId")} IS NULL AND (r.${q("forwardGroupId")} IN (${ph}) OR g.${q("entryGroupId")} IN (${ph}))) OR t.${q("entryGroupId")} IN (${ph}) OR t.${q("exitGroupId")} IN (${ph}))`}`,
      [...(userId !== undefined ? [userId] : []), ...c, ...(kind === "group" ? [...c, ...c, ...c] : [])],
    );
  }, 200);
  const resByRule = new Map<number, { logicalRuleId: number; resourceIds: number[] }>();
  for (const r of rules) resByRule.set(Number(r.id), { logicalRuleId: Number(r.logicalRuleId), resourceIds: uniquePositiveIds(kind === "tunnel" ? [r.tunnelId] : [...(Number(r.id) === Number(r.logicalRuleId) ? [r.groupId, r.groupEntryId] : []), r.tunnelEntryId, r.tunnelExitId]).filter((id) => totals.has(id)) });
  const logicalByRes = new Map(ids.map((id) => [id, new Set<number>()]));
  for (const [rid, link] of resByRule) {
    if (rid !== link.logicalRuleId) { const root = resByRule.get(link.logicalRuleId)?.resourceIds || []; link.resourceIds = link.resourceIds.filter((id) => !root.includes(id)); }
    for (const id of link.resourceIds) logicalByRes.get(id)!.add(link.logicalRuleId);
  }
  const refs = await chunkedQuery(ids, (c) => {
    const ph = sqlPlaceholders(c.length);
    return queryRaw<any>(`SELECT DISTINCT r.${q("id")} AS ${q("logicalRuleId")}, t.${q("id")} AS ${q("tunnelId")}, t.${q("entryGroupId")} AS ${q("tunnelEntryId")}, t.${q("exitGroupId")} AS ${q("tunnelExitId")} FROM ${q("forward_rules")} r JOIN ${q("forward_group_members")} m ON m.${q("groupId")} = r.${q("forwardGroupId")} AND m.${q("memberType")} = 'tunnel' JOIN ${q("tunnels")} t ON t.${q("id")} = m.${q("tunnelId")} WHERE r.${q("pendingDelete")} = ${boolLiteral(false)} AND r.${q("forwardGroupRuleId")} IS NULL AND r.${q("isForwardGroupTemplate")} = ${boolLiteral(true)}${userId !== undefined ? ` AND r.${q("userId")} = ?` : ""} AND ${kind === "tunnel" ? `t.${q("id")} IN (${ph})` : `(t.${q("entryGroupId")} IN (${ph}) OR t.${q("exitGroupId")} IN (${ph}))`}`, [...(userId !== undefined ? [userId] : []), ...c, ...(kind === "group" ? c : [])]);
  }, 200);
  for (const l of refs) for (const id of (kind === "tunnel" ? [l.tunnelId] : [l.tunnelEntryId, l.tunnelExitId]).map(Number)) logicalByRes.get(id)?.add(Number(l.logicalRuleId));
  for (const [id, set] of logicalByRes) totals.get(id)!.ruleCount = set.size;

  const since = billingStartOfCalendarDay(nowDate()), resetDay = epochSeconds(since);
  const capture = (gid: number, rid: number, hid: number) => {
    if (!snapshot) return undefined;
    const k = bKey(gid, rid, hid); let r = snapshot.get(k);
    if (!r) snapshot.set(k, (r = { groupId: gid, ruleId: rid, hostId: hid, bytesIn: 0, bytesOut: 0, dailyIn: 0, dailyOut: 0, resetDay }));
    return r;
  };
  for (const mgd of [false, true]) {
    const rids = Array.from(resByRule).filter(([id, l]) => (id !== l.logicalRuleId) === mgd && l.resourceIds.length > 0).map(([id]) => id);
    for (const b of inChunks(rids, 200)) {
      const opts = { ruleIds: b, userId };
      const [rows, dRows] = await Promise.all([mgd ? summaryFromCounters(opts) : getTrafficCounterSummaryByRule(opts), mgd ? summaryForPeriod({ ...opts, since }) : getTrafficSummaryByRule({ ...opts, since, includeLatency: false })]);
      for (const r of rows) for (const id of resByRule.get(r.ruleId)?.resourceIds || []) {
        const tot = totals.get(id)!, cap = capture(id, r.ruleId, r.hostId), bl = baselines.get(bKey(id, r.ruleId, r.hostId));
        if (cap) { cap.bytesIn += r.bytesIn; cap.bytesOut += r.bytesOut; }
        const bi = Math.max(0, r.bytesIn - Number(bl?.bytesIn || 0)), bo = Math.max(0, r.bytesOut - Number(bl?.bytesOut || 0));
        tot.bytesIn += bi; tot.bytesOut += bo; tot.totalBytes += bi + bo;
      }
      for (const r of dRows) for (const id of resByRule.get(r.ruleId)?.resourceIds || []) {
        const d = totals.get(id)!.daily, cap = capture(id, r.ruleId, r.hostId), bl = baselines.get(bKey(id, r.ruleId, r.hostId)), same = Number(bl?.resetDay) === resetDay;
        if (cap) { cap.dailyIn += r.bytesIn; cap.dailyOut += r.bytesOut; }
        const bi = Math.max(0, r.bytesIn - (same ? Number(bl?.dailyIn || 0) : 0)), bo = Math.max(0, r.bytesOut - (same ? Number(bl?.dailyOut || 0) : 0));
        d.bytesIn += bi; d.bytesOut += bo; d.totalBytes += bi + bo;
      }
    }
  }
  return totals;
}

export async function getTrafficCounterSummaryByRule(opts: { userId?: number; hostId?: number; ruleIds?: number[]; includeLatency?: boolean } = {}) {
  if (!await getDb()) return emptyLat([]);
  const req = uniquePositiveIds(opts.ruleIds), exp = req.length ? (await expandRuleIds(req)).queryRuleIds : req;
  const out = emptyLat(await normalizeSummaryRows(await summaryFromCounters({ ...opts, ruleIds: exp }), opts, req));
  if (!opts.includeLatency || !out.length) return out;
  const latIds = req.length ? req : uniquePositiveIds(out.map((r) => r.ruleId));
  if (!latIds.length) return out;
  const latRows = await getTrafficSummaryByRule({ userId: opts.userId, hostId: opts.hostId, ruleIds: latIds, includeLatency: true }).catch(() => [] as any[]);
  const latest = new Map<number, any>();
  for (const r of latRows as any[]) {
    const rid = Number(r.ruleId || 0); if (rid <= 0) continue;
    const prev = latest.get(rid);
    if (!prev || (r.latestLatencyAt ? new Date(r.latestLatencyAt).getTime() : 0) >= (prev.latestLatencyAt ? new Date(prev.latestLatencyAt).getTime() : 0)) {
      latest.set(rid, { latestLatencyMs: r.latestLatencyMs == null ? null : Number(r.latestLatencyMs), latestLatencyIsTimeout: !!r.latestLatencyIsTimeout, latestLatencyAt: r.latestLatencyAt || null });
    }
  }
  return out.map((r) => ({ ...r, ...(latest.get(r.ruleId) || {}) }));
}

export async function getTrafficSummaryByRule(opts: { userId?: number; hostId?: number; since?: Date; ruleIds?: number[]; includeLatency?: boolean } = {}) {
  const db = await getDb(); if (!db) return emptyLat([]);
  const req = uniquePositiveIds(opts.ruleIds), exp = req.length ? (await expandRuleIds(req)).queryRuleIds : req;
  const since = opts.since ?? new Date(Date.now() - BUCKET_RETENTION_H * 3_600_000);
  const res = await normalizeSummaryRows(await summaryForPeriod({ ...opts, since, ruleIds: exp }), opts, req);
  if (!res.length || opts.includeLatency === false) return emptyLat(res);

  const rids = uniquePositiveIds(res.map((r) => r.ruleId));
  const [ruleLat, childLat] = rids.length ? await Promise.all([
    chunkedQuery(rids, (c) => db.select({ id: forwardRules.id, tunnelId: forwardRules.tunnelId }).from(forwardRules).where(and(inArray(forwardRules.id, c), eq(forwardRules.pendingDelete, false)))),
    chunkedQuery(rids, (c) => db.select({ id: forwardRules.id, groupId: forwardRules.forwardGroupId, parentId: forwardRules.forwardGroupRuleId, memberId: forwardRules.forwardGroupMemberId }).from(forwardRules).where(and(inArray(forwardRules.forwardGroupRuleId, c), eq(forwardRules.pendingDelete, false)))),
  ]) : [[], []];
  const tunIds = new Set((ruleLat as any[]).filter((r) => Number(r.tunnelId || 0) > 0).map((r) => Number(r.id)));
  const modes = await groupModeMap((childLat as any[]).map((r) => Number(r.groupId || 0)));
  const pChain = new Map<number, number[]>(), pFail = new Map<number, LatencyChild[]>(), pByChild = new Map<number, number>(), chainParents = new Set<number>();
  for (const r of childLat as any[]) {
    const cid = Number(r.id), pid = Number(r.parentId), gid = Number(r.groupId || 0), mid = Number(r.memberId || 0);
    if (cid <= 0 || pid <= 0) continue;
    if (modes.get(gid) === "chain") { chainParents.add(pid); const l = pChain.get(pid); if (l) l.push(cid); else pChain.set(pid, [cid]); }
    else { pByChild.set(cid, pid); const l = pFail.get(pid); if (l) l.push({ id: cid, groupId: gid, memberId: mid }); else pFail.set(pid, [{ id: cid, groupId: gid, memberId: mid }]); }
  }
  const latRows = (await queryLatestHistoryRows("tcping_stats", "ruleId", uniquePositiveIds([...rids, ...pByChild.keys(), ...Array.from(pChain.values()).flat()]), { orderByTime: true })).sort((a, b) => rowDate(b.recordedAt).getTime() - rowDate(a.recordedAt).getTime());
  const byRule = new Map<number, any>(), byRaw = new Map<number, any>();
  for (const r of latRows as any[]) {
    r.isTimeout = rowBool(r.isTimeout); r.recordedAt = rowDate(r.recordedAt);
    const rid = Number(r.ruleId); if (!byRaw.has(rid)) byRaw.set(rid, r);
    const pid = pByChild.get(rid) || 0;
    if ((!pid && pFail.has(rid)) || (pid && pFail.has(pid))) continue;
    if (!byRule.has(pid || rid)) byRule.set(pid || rid, r);
  }
  const failGids = uniquePositiveIds(Array.from(pFail.values()).flat().map((r) => r.groupId));
  const [actByG, firstByG] = await Promise.all([activeMemberByGroup(failGids), firstEnabledByGroup(failGids)]);
  for (const [pid, kids] of pFail) {
    const gid = Number(kids.find((r) => r.groupId > 0)?.groupId || 0), sel = pickLatencyChild(kids, [Number(actByG.get(gid) || 0), Number(firstByG.get(gid)?.id || 0)], (r) => byRaw.has(r.id)), lat = sel ? byRaw.get(sel.id) : null;
    if (lat) byRule.set(pid, { ruleId: pid, latencyMs: lat.isTimeout || lat.latencyMs == null ? null : Number(lat.latencyMs), isTimeout: !!lat.isTimeout, recordedAt: lat.recordedAt });
    else byRule.delete(pid);
  }
  for (const [pid, cids] of pChain) {
    let sum = 0, at: Date | null = null, to = !cids.length, has = false;
    for (const cid of cids) {
      const lat = byRaw.get(cid);
      if (!lat) { to = true; continue; }
      if (!at || new Date(lat.recordedAt).getTime() > new Date(at).getTime()) at = lat.recordedAt;
      if (lat.isTimeout || lat.latencyMs == null) { to = true; continue; }
      sum += Number(lat.latencyMs) || 0; has = true;
    }
    byRule.set(pid, { ruleId: pid, latencyMs: !to && has ? sum : null, isTimeout: to, recordedAt: at });
  }
  const mergeTests = async (set: Set<number>, msgFilter: string, orderBy: string) => {
    const tids = Array.from(set); if (!tids.length) return;
    const rows = await chunkedQuery(tids, (c) => queryRaw<any>(`SELECT ft.${q("ruleId")} AS ${q("ruleId")}, ft.${q("latencyMs")} AS ${q("latencyMs")}, ft.${q("status")} AS ${q("status")}, ft.${q("updatedAt")} AS ${q("updatedAt")}, ft.${q("createdAt")} AS ${q("createdAt")} FROM ${q("forward_tests")} ft INNER JOIN (SELECT ${q("ruleId")}, MAX(${q("updatedAt")}) AS ${q("updatedAt")} FROM ${q("forward_tests")} WHERE ${q("ruleId")} IN (${sqlPlaceholders(c.length)}) AND ${q("status")} IN ('success', 'failed', 'timeout')${msgFilter} GROUP BY ${q("ruleId")}) l ON l.${q("ruleId")} = ft.${q("ruleId")} AND l.${q("updatedAt")} = ft.${q("updatedAt")} WHERE ft.${q("status")} IN ('success', 'failed', 'timeout')${msgFilter.replaceAll(q("message"), `ft.${q("message")}`)} ORDER BY ${orderBy}`, c), 400);
    for (const r of rows as any[]) {
      const rid = Number(r.ruleId); if (!set.has(rid) || byRule.get(rid)?.source === "forward_test") continue;
      const st = String(r.status || "").toLowerCase(), cand = { ruleId: rid, latencyMs: st === "success" && r.latencyMs != null ? Number(r.latencyMs) : null, isTimeout: st !== "success", recordedAt: rowDate(r.updatedAt || r.createdAt), source: "forward_test" };
      if (shouldUseLatencyCandidate(byRule.get(rid), cand)) byRule.set(rid, cand);
    }
  };
  await mergeTests(chainParents, "", `ft.${q("updatedAt")} DESC, CASE WHEN ft.${q("message")} LIKE '%forward-chain-hop-summary%' THEN 0 ELSE 1 END, ft.${q("createdAt")} DESC, ft.${q("id")} DESC`);
  await mergeTests(tunIds, ` AND ${q("message")} LIKE '%"kind":"forward-via-tunnel"%'`, `ft.${q("updatedAt")} DESC, ft.${q("createdAt")} DESC`);
  return res.map((it) => { const l = byRule.get(it.ruleId); return { ...it, latestLatencyMs: l && !l.isTimeout ? (l.latencyMs ?? null) : null, latestLatencyIsTimeout: !!l?.isTimeout, latestLatencyAt: l?.recordedAt ?? null }; });
}

export async function getTrafficSeriesByRule(ruleId: number, opts: { bucketMinutes?: number; since?: Date } = {}) {
  if (!await getDb()) return [] as Array<{ bucket: Date; bytesIn: number; bytesOut: number; connections: number }>;
  const bucket = clampPositiveInt(opts.bucketMinutes, 1, 60), since = opts.since ?? new Date(Date.now() - 3_600_000), rule = await getRuleCreatedAt(ruleId);
  const sinceSec = epochSeconds(rule?.createdAt && rule.createdAt > since ? rule.createdAt : since), bSec = bucket * 60, startB = bucketOf(sinceSec, bSec);
  const rids = (await expandRuleIds([ruleId])).queryRuleIds; const eff = rids.length ? rids : [ruleId];
  const mergeBuckets = (list: any[]) => {
    if (eff.length <= 400) return list;
    const byB = new Map<number, { bucket: number; bytesIn: number; bytesOut: number; connections: number }>();
    for (const r of list) {
      const bk = Number(r.bucket), prev = byB.get(bk);
      if (prev) { prev.bytesIn += num(r.bytesIn); prev.bytesOut += num(r.bytesOut); prev.connections += num(r.connections); }
      else byB.set(bk, { bucket: bk, bytesIn: num(r.bytesIn), bytesOut: num(r.bytesOut), connections: num(r.connections) });
    }
    return Array.from(byB.values()).sort((a, b) => a.bucket - b.bucket);
  };
  const bRows = bucket === BUCKET_MIN && await bucketsReady() && canUseBuckets(since)
    ? await chunkedQuery(eff, (c) => queryRaw<any>(`SELECT b.${q("bucketStart")} AS ${q("bucket")}, COALESCE(SUM(b.${q("bytesIn")}), 0) AS ${q("bytesIn")}, COALESCE(SUM(b.${q("bytesOut")}), 0) AS ${q("bytesOut")}, COALESCE(SUM(b.${q("connections")}), 0) AS ${q("connections")} FROM ${q("traffic_stat_buckets")} b WHERE b.${q("bucketMinutes")} = ? AND b.${q("ruleId")} IN (${sqlPlaceholders(c.length)}) AND b.${q("bucketStart")} >= ? GROUP BY b.${q("bucketStart")} ORDER BY b.${q("bucketStart")} ASC`, [BUCKET_MIN, ...c, bucketOf(sinceSec)]), 400).then(mergeBuckets).catch(() => null)
    : null;
  const rows = bRows?.length ? bRows : mergeBuckets(await chunkedQuery(eff, (c) => queryRaw<any>(`SELECT ${bucketExpr("ts", bSec)} AS ${q("bucket")}, COALESCE(SUM(ts.${q("bytesIn")}), 0) AS ${q("bytesIn")}, COALESCE(SUM(ts.${q("bytesOut")}), 0) AS ${q("bytesOut")}, COALESCE(SUM(ts.${q("connections")}), 0) AS ${q("connections")} FROM ${q("traffic_stats")} ts WHERE ts.${q("ruleId")} IN (${sqlPlaceholders(c.length)}) AND ts.${q("recordedAt")} >= ? GROUP BY ${bucketExpr("ts", bSec)} ORDER BY ${q("bucket")} ASC`, [...c, sinceSec]), 400));
  return rows.map((r: any) => ({ bucket: new Date(Number(r.bucket) * 1000), bytesIn: num(r.bytesIn), bytesOut: num(r.bytesOut), connections: num(r.connections) })).filter((r) => r.bucket.getTime() / 1000 >= startB);
}

export async function getGlobalTrafficSeries(opts: { bucketMinutes?: number; since?: Date; userId?: number } = {}) {
  if (!await getDb()) return [] as Array<{ bucket: Date; bytesIn: number; bytesOut: number }>;
  const bucket = clampPositiveInt(opts.bucketMinutes, 5, 60), since = opts.since ?? new Date(Date.now() - 86_400_000), bSec = bucket * 60;
  const sinceSec = epochSeconds(since), startB = bucketOf(sinceSec, bSec), endB = bucketOf(nowSec(), bSec);
  const rawSrc = scopedTrafficSource("traffic_stats", "ts", opts.userId), bktSrc = scopedTrafficSource("traffic_stat_buckets", "b", opts.userId, true);
  const bRows = bucket === BUCKET_MIN && await bucketsReady() && canUseBuckets(since)
    ? await queryRaw<any>(`SELECT b.${q("bucketStart")} AS ${q("bucket")}, COALESCE(SUM(b.${q("bytesIn")}), 0) AS ${q("bytesIn")}, COALESCE(SUM(b.${q("bytesOut")}), 0) AS ${q("bytesOut")} FROM ${bktSrc.sql}${opts.userId ? ` LEFT JOIN ${q("forward_rules")} fr ON fr.${q("id")} = b.${q("ruleId")} ${parentJoin("fr")}` : ""} WHERE b.${q("bucketMinutes")} = ? AND b.${q("bucketStart")} >= ?${opts.userId ? ` AND COALESCE(parent.${q("userId")}, fr.${q("userId")}, b.${q("userId")}) = ?` : ""} GROUP BY b.${q("bucketStart")} ORDER BY b.${q("bucketStart")} ASC`, [...bktSrc.params, BUCKET_MIN, startB, ...(opts.userId ? [opts.userId] : [])]).catch(() => null)
    : null;
  const rows = bRows?.length ? bRows : await queryRaw<any>(`SELECT ${bucketExpr("ts", bSec)} AS ${q("bucket")}, COALESCE(SUM(ts.${q("bytesIn")}), 0) AS ${q("bytesIn")}, COALESCE(SUM(ts.${q("bytesOut")}), 0) AS ${q("bytesOut")} FROM ${opts.userId ? rawSrc.sql : `${q("traffic_stats")} ts`}${opts.userId ? ` INNER JOIN ${q("forward_rules")} fr ON fr.${q("id")} = ts.${q("ruleId")} ${parentJoin("fr")}` : ""} WHERE ts.${q("recordedAt")} >= ?${opts.userId ? ` AND COALESCE(parent.${q("userId")}, fr.${q("userId")}) = ?` : ""} GROUP BY ${bucketExpr("ts", bSec)} ORDER BY ${q("bucket")} ASC`, opts.userId ? [...rawSrc.params, sinceSec, opts.userId] : [sinceSec]);
  if (!rows.length) return [];
  const byB = new Map((rows as any[]).filter((r) => Number.isFinite(Number(r.bucket))).map((r) => [Number(r.bucket), { bytesIn: num(r.bytesIn), bytesOut: num(r.bytesOut) }]));
  const out: Array<{ bucket: Date; bytesIn: number; bytesOut: number }> = [];
  for (let b = startB; b <= endB; b += bSec) { const p = byB.get(b); out.push({ bucket: new Date(b * 1000), bytesIn: p?.bytesIn ?? 0, bytesOut: p?.bytesOut ?? 0 }); }
  return out;
}

export const insertTcpingStat = (stat: InsertTcpingStat) => insertTcpingStats([stat]);
export async function insertTcpingStats(stats: InsertTcpingStat[]) { const db = await getDb(); if (db && stats.length) await db.insert(tcpingStats).values(stats.map(withProbeCounts) as InsertTcpingStat[]); }
export async function updateTunnelAutoProbeMessage(tunnelId: number, message: string) {
  const db = await getDb();
  if (db) await db.update(tunnels).set({ lastTestMessage: message }).where(and(eq(tunnels.id, tunnelId), or(isNull(tunnels.lastTestStatus), notInArray(tunnels.lastTestStatus, ["pending", "running"]))));
}
export async function insertTunnelLatencyStat(stat: InsertTunnelLatencyStat, options: { message?: string | null; preserveMessage?: boolean; updateTunnel?: boolean } = {}) {
  const db = await getDb(); if (!db) return;
  const norm = withProbeCounts(stat) as InsertTunnelLatencyStat;
  await db.insert(tunnelLatencyStats).values(norm);
  const sk = String((stat as any).seriesKey || "").trim().toLowerCase();
  if (!sk || sk === "total") notifyTunnelLatencyRefresh(stat.tunnelId);
  if (options.updateTunnel === false) return;
  const now = nowDate();
  await db.update(tunnels).set({ lastLatencyMs: norm.isTimeout ? null : (norm.latencyMs ?? null), lastTestStatus: norm.isTimeout ? "failed" : "success", lastTestAt: now, updatedAt: now, ...(options.message !== undefined ? { lastTestMessage: options.message } : !options.preserveMessage ? { lastTestMessage: null } : {}) } as any)
    .where(and(eq(tunnels.id, stat.tunnelId), ...(options.preserveMessage ? [or(isNull(tunnels.lastTestStatus), notInArray(tunnels.lastTestStatus, ["pending", "running"]))] : [])));
}

const mapLatSample = (r: any) => ({ latencyMs: r.latencyMs == null ? null : Number(r.latencyMs), isTimeout: rowBool(r.isTimeout), ...normalizeAgentProbeCounts({ ...r, isTimeout: rowBool(r.isTimeout) }), recordedAt: rowDate(r.recordedAt) });
const normSeriesKey = (v: unknown) => String(v || "").trim().toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "") || "total";
const totalPred = (a: string) => { const c = `${a ? `${a}.` : ""}${q("seriesKey")}`; return `(${c} IS NULL OR ${c} = '' OR ${c} = 'total')`; };
const seriesRank = (k: string) => k === "total" ? [0, 0] : k === "primary" ? [1, 0] : k.match(/^exit-(\d+)$/) ? [2, Number(k.slice(5)) || 0] : [3, 0];

export async function getLatestTunnelLatencies(tunnelIds: number[]) {
  const ids = uniquePositiveIds(tunnelIds), latest = new Map<number, ReturnType<typeof mapLatSample>>(); if (!await getDb() || !ids.length) return latest;
  for (const r of await chunkedQuery(ids, (c) => queryRaw<any>(`SELECT s.${q("tunnelId")} AS ${q("tunnelId")}, s.${q("latencyMs")} AS ${q("latencyMs")}, s.${q("isTimeout")} AS ${q("isTimeout")}, s.${q("probeCount")} AS ${q("probeCount")}, s.${q("probeSuccesses")} AS ${q("probeSuccesses")}, s.${q("recordedAt")} AS ${q("recordedAt")} FROM ${q("tunnel_latency_stats")} s INNER JOIN (SELECT ${q("tunnelId")}, MAX(CASE WHEN ${totalPred("")} THEN ${q("id")} ELSE NULL END) AS ${q("id")} FROM ${q("tunnel_latency_stats")} WHERE ${q("tunnelId")} IN (${sqlPlaceholders(c.length)}) GROUP BY ${q("tunnelId")}) l ON l.${q("tunnelId")} = s.${q("tunnelId")} AND l.${q("id")} = s.${q("id")}`, c), 400)) latest.set(Number(r.tunnelId), mapLatSample(r));
  return latest;
}
export async function getLatestTunnelLatencySeries(tunnelIds: number[]) {
  const ids = uniquePositiveIds(tunnelIds), grouped = new Map<number, Array<{ seriesKey: string; seriesLabel: string | null } & ReturnType<typeof mapLatSample>>>(); if (!await getDb() || !ids.length) return grouped;
  for (const r of await chunkedQuery(ids, (c) => queryRaw<any>(`SELECT s.${q("tunnelId")} AS ${q("tunnelId")}, COALESCE(NULLIF(s.${q("seriesKey")}, ''), 'total') AS ${q("seriesKey")}, s.${q("seriesLabel")} AS ${q("seriesLabel")}, s.${q("latencyMs")} AS ${q("latencyMs")}, s.${q("isTimeout")} AS ${q("isTimeout")}, s.${q("probeCount")} AS ${q("probeCount")}, s.${q("probeSuccesses")} AS ${q("probeSuccesses")}, s.${q("recordedAt")} AS ${q("recordedAt")} FROM ${q("tunnel_latency_stats")} s INNER JOIN (SELECT ${q("tunnelId")}, COALESCE(NULLIF(${q("seriesKey")}, ''), 'total') AS ${q("seriesKey")}, MAX(${q("id")}) AS ${q("id")} FROM ${q("tunnel_latency_stats")} WHERE ${q("tunnelId")} IN (${sqlPlaceholders(c.length)}) GROUP BY ${q("tunnelId")}, COALESCE(NULLIF(${q("seriesKey")}, ''), 'total')) l ON l.${q("tunnelId")} = s.${q("tunnelId")} AND l.${q("id")} = s.${q("id")}`, c), 400)) {
    const tid = Number(r.tunnelId); if (!Number.isFinite(tid) || tid <= 0) continue;
    const item = { seriesKey: normSeriesKey(r.seriesKey), seriesLabel: r.seriesLabel ? String(r.seriesLabel) : null, ...mapLatSample(r) }, list = grouped.get(tid);
    if (list) list.push(item); else grouped.set(tid, [item]);
  }
  for (const s of grouped.values()) s.sort((a, b) => { const [ra, ta] = seriesRank(a.seriesKey), [rb, tb] = seriesRank(b.seriesKey); return (ra - rb) || (ta - tb) || a.seriesKey.localeCompare(b.seriesKey, "en"); });
  return grouped;
}
export async function getTunnelLatencyBranchSeriesForTotal(tunnelId: number, totalId: number) {
  const tid = Number(tunnelId), totId = Number(totalId); if (!await getDb() || !Number.isInteger(tid) || tid <= 0 || !Number.isInteger(totId) || totId <= 0) return [];
  return (await queryRaw<any>(`SELECT ${["seriesKey", "seriesLabel", "latencyMs", "isTimeout", "probeCount", "probeSuccesses", "recordedAt"].map((c) => `s.${q(c)} AS ${q(c)}`).join(", ")} FROM ${q("tunnel_latency_stats")} s WHERE s.${q("tunnelId")} = ? AND s.${q("id")} > COALESCE((SELECT MAX(p.${q("id")}) FROM ${q("tunnel_latency_stats")} p WHERE p.${q("tunnelId")} = ? AND p.${q("id")} < ? AND ${totalPred("p")}), 0) AND s.${q("id")} < ? AND NOT ${totalPred("s")} AND EXISTS (SELECT 1 FROM ${q("tunnel_latency_stats")} ct WHERE ct.${q("id")} = ? AND ct.${q("tunnelId")} = ? AND ${totalPred("ct")}) ORDER BY s.${q("id")} ASC`, [tid, tid, totId, totId, totId, tid])).map((r) => ({ ...mapLatSample(r), seriesKey: normSeriesKey(r.seriesKey), seriesLabel: r.seriesLabel ? String(r.seriesLabel) : null }));
}
async function queryRawLat(table: string, idCol: string, id: number, since: Date, limit: number, extra: string[] = [], slowLabel?: string) {
  const t0 = Date.now(), page = limitOffset(limit), rows = await queryRaw<any>(`SELECT ${["latencyMs", "isTimeout", "probeCount", "probeSuccesses", "recordedAt", ...extra].map(q).join(", ")} FROM ${q(table)} WHERE ${q(idCol)} = ? AND ${q("recordedAt")} >= ? ORDER BY ${q("recordedAt")} DESC, ${q("id")} DESC ${page.sql}`, [id, epochSeconds(since), ...page.params]);
  if (slowLabel && Date.now() - t0 > 800) console.warn(`${slowLabel}=${id} rows=${rows.length} elapsedMs=${Date.now() - t0}`);
  return rows.reverse();
}
export async function getTunnelLatencySeries(tunnelId: number, opts: LatencyOpts = {}) {
  if (!await getDb()) return [];
  const since = opts.since ?? new Date(Date.now() - 86_400_000);
  if (opts.bucketSeconds) return (await queryLatencyChartBuckets("tunnel_latency_stats", "tunnelId", [tunnelId], since, opts.bucketSeconds, opts.until, opts.dayBoundaries, opts.includeTrend)).reverse().map((r) => ({ ...mapLatencyChartBucket(r), seriesKey: String(r.seriesKey || "total"), seriesLabel: r.seriesLabel ? String(r.seriesLabel) : null }));
  return (await queryRawLat("tunnel_latency_stats", "tunnelId", tunnelId, since, clampPositiveInt(opts.limit, 20_000, 50_000), ["seriesKey", "seriesLabel"], "[TunnelLatency] slow tunnel")).map((r) => ({ ...mapLatSample(r), seriesKey: String(r.seriesKey || "").trim() || "total", seriesLabel: r.seriesLabel ? String(r.seriesLabel) : null }));
}
export async function insertForwardGroupLatencyStat(stat: InsertForwardGroupLatencyStat) { const db = await getDb(); if (db) await db.insert(forwardGroupLatencyStats).values(withProbeCounts(stat) as InsertForwardGroupLatencyStat); }
export async function getForwardGroupLatencySeries(groupId: number, opts: LatencyOpts = {}) {
  if (!await getDb()) return [];
  const since = opts.since ?? new Date(Date.now() - 86_400_000);
  if (opts.bucketSeconds) return (await queryLatencyChartBuckets("forward_group_latency_stats", "groupId", [groupId], since, opts.bucketSeconds, opts.until, opts.dayBoundaries, opts.includeTrend)).reverse().map(mapLatencyChartBucket);
  return (await queryRawLat("forward_group_latency_stats", "groupId", groupId, since, clampPositiveInt(opts.limit, 2880, 10_000), [], "[ForwardGroupLatency] slow group")).map(mapLatSample);
}
async function selectNonChainChildId(kids: LatencyChild[]) {
  if (!kids.length) return null;
  const gid = Number(kids[0].groupId || 0), [act, first] = await Promise.all([activeMemberByGroup([gid]), firstEnabledByGroup([gid])]);
  return pickLatencyChild(kids.filter((r) => r.groupId === gid), [Number(act.get(gid) || 0), Number(first.get(gid)?.id || 0)])?.id ?? null;
}

export async function getTcpingSeriesByRule(ruleId: number, opts: LatencyOpts = {}) {
  const db = await getDb(); if (!db) return [];
  const since = opts.since ?? new Date(Date.now() - 86_400_000), limit = clampPositiveInt(opts.limit, 2880, 10_000);
  const chainGid = await chainGroupForTemplate(ruleId);
  if (chainGid) { const gs = await getForwardGroupLatencySeries(chainGid, { ...opts, since, limit }); if (gs.length) return gs; }
  let targetRuleId = ruleId;
  const children = await db.select({ id: forwardRules.id, groupId: forwardRules.forwardGroupId, memberId: forwardRules.forwardGroupMemberId }).from(forwardRules).where(and(eq(forwardRules.forwardGroupRuleId, ruleId), eq(forwardRules.pendingDelete, false))).orderBy(asc(forwardRules.id)) as any[];
  if (children.length) {
    const modes = await groupModeMap(children.map((r) => Number(r.groupId || 0)));
    const chainKids = children.filter((r) => modes.get(Number(r.groupId || 0)) === "chain");
    if (chainKids.length) {
      const cids = uniquePositiveIds(chainKids.map((r) => r.id)), page = limitOffset(Math.max(limit * cids.length, limit));
      const raw = opts.bucketSeconds
        ? (await queryLatencyChartBuckets("tcping_stats", "ruleId", cids, since, opts.bucketSeconds, opts.until, opts.dayBoundaries, opts.includeTrend)).map((r) => ({ ...r, isTimeout: Number(r.probeSuccesses) <= 0 }))
        : await chunkedQuery(cids, (c) => queryRaw<any>(`SELECT ${["ruleId", "latencyMs", "isTimeout", "probeCount", "probeSuccesses", "recordedAt"].map(q).join(", ")} FROM ${q("tcping_stats")} WHERE ${q("ruleId")} IN (${sqlPlaceholders(c.length)}) AND ${q("recordedAt")} >= ? ORDER BY ${q("recordedAt")} DESC, ${q("id")} DESC ${page.sql}`, [...c, epochSeconds(since), ...page.params]), 400);
      const bMs = opts.bucketSeconds ? opts.bucketSeconds * 1000 : 30_000, byB = new Map<number, any>();
      const orderedRaw = !opts.bucketSeconds && cids.length > 400
        ? [...(raw as any[])].sort((a, b) => rowDate(a.recordedAt).getTime() - rowDate(b.recordedAt).getTime())
        : (raw as any[]).reverse();
      for (const r of orderedRaw) {
        const at = rowDate(r.recordedAt), k = opts.bucketSeconds ? Number(r.bucketStart) * 1000 : Math.floor(at.getTime() / bMs) * bMs;
        const p = byB.get(k) || { latencyMs: 0, count: 0, probeCount: 0, probeSuccesses: 0, recordedAt: at, minLatencyMs: null, maxLatencyMs: null, dayStart: r.dayStart == null ? undefined : Number(r.dayStart) * 1000 };
        const rpc = Number(r.probeCount), pc = Number.isSafeInteger(rpc) && rpc >= 1 && rpc <= (opts.bucketSeconds ? 1e9 : 1024) ? rpc : 1, rs = Number(r.probeSuccesses);
        let ps = Number.isInteger(rs) ? Math.max(0, Math.min(pc, rs)) : (rowBool(r.isTimeout) ? 0 : pc);
        if (!rowBool(r.isTimeout) && ps === 0) ps = pc;
        p.probeCount += pc; p.probeSuccesses += ps; p.count++;
        if (ps > 0 && r.latencyMs != null) { p.latencyMs += Number(r.latencyMs) || 0; p.minLatencyMs = (p.minLatencyMs ?? 0) + Number(r.minLatencyMs ?? r.latencyMs); p.maxLatencyMs = (p.maxLatencyMs ?? 0) + Number(r.maxLatencyMs ?? r.latencyMs); }
        if (at.getTime() > new Date(p.recordedAt).getTime()) p.recordedAt = at;
        byB.set(k, p);
      }
      return Array.from(byB.entries()).sort((a, b) => a[0] - b[0]).slice(-limit).map(([k, b]) => {
        const pc = Math.max(1, b.probeCount + Math.max(0, cids.length - b.count)), ps = Math.max(0, Math.min(pc, b.probeSuccesses)), to = ps <= 0;
        return { latencyMs: to ? null : b.latencyMs, isTimeout: to, probeCount: pc, probeSuccesses: ps, recordedAt: b.recordedAt, dayStart: opts.dayBoundaries ? b.dayStart ?? Number(k) : undefined, minLatencyMs: b.minLatencyMs, maxLatencyMs: b.maxLatencyMs };
      });
    }
    const sel = await selectNonChainChildId(children.map((r) => ({ id: Number(r.id || 0), groupId: Number(r.groupId || 0), memberId: Number(r.memberId || 0) })).filter((r) => r.id > 0 && modes.get(r.groupId) !== "chain"));
    if (sel) targetRuleId = sel;
  }
  if (opts.bucketSeconds) return (await queryLatencyChartBuckets("tcping_stats", "ruleId", [targetRuleId], since, opts.bucketSeconds, opts.until, opts.dayBoundaries, opts.includeTrend)).reverse().map(mapLatencyChartBucket);
  return (await queryRawLat("tcping_stats", "ruleId", targetRuleId, since, limit)).map(mapLatSample);
}

export async function getGlobalTcpingSeries(opts: { bucketMinutes?: number; since?: Date; userId?: number } = {}) {
  if (!await getDb()) return [];
  const bSec = clampPositiveInt(opts.bucketMinutes, 1, 60) * 60, since = opts.since ?? new Date(Date.now() - 86_400_000);
  const bExpr = bucketExpr("s", bSec), cnt = `CASE WHEN s.${q("probeCount")} BETWEEN 1 AND 1024 THEN s.${q("probeCount")} ELSE 1 END`;
  const succ = `CASE WHEN s.${q("isTimeout")} = ${boolLiteral(true)} AND (s.${q("probeSuccesses")} IS NULL OR s.${q("probeSuccesses")} <= 0) THEN 0 WHEN s.${q("probeSuccesses")} > 0 THEN CASE WHEN s.${q("probeSuccesses")} > (${cnt}) THEN (${cnt}) ELSE s.${q("probeSuccesses")} END WHEN s.${q("isTimeout")} = ${boolLiteral(true)} THEN 0 ELSE (${cnt}) END`;
  const ok = `CASE WHEN (${succ}) > 0 AND s.${q("latencyMs")} IS NOT NULL THEN s.${q("latencyMs")} END`;
  const rows = await queryRaw<any>(`SELECT ${bExpr} AS ${q("bucket")}, COALESCE(AVG(${ok}), 0) AS ${q("avgLatency")}, COALESCE(MAX(${ok}), 0) AS ${q("maxLatency")}, COALESCE(MIN(${ok}), 0) AS ${q("minLatency")}, SUM((${cnt}) - (${succ})) AS ${q("timeoutCount")}, SUM(${cnt}) AS ${q("totalCount")} FROM ${q("tcping_stats")} s${opts.userId ? ` INNER JOIN ${q("forward_rules")} fr ON fr.${q("id")} = s.${q("ruleId")}` : ""} WHERE s.${q("recordedAt")} >= ?${opts.userId ? ` AND fr.${q("userId")} = ?` : ""} GROUP BY ${bExpr} ORDER BY ${q("bucket")} ASC`, opts.userId ? [epochSeconds(since), opts.userId] : [epochSeconds(since)]);
  return rows.map((r: any) => ({ bucket: new Date(Number(r.bucket) * 1000), avgLatency: Math.round(num(r.avgLatency)), maxLatency: num(r.maxLatency), minLatency: num(r.minLatency), timeoutCount: num(r.timeoutCount), totalCount: num(r.totalCount) }));
}

export async function getTcpingProbeStatisticsByRule(ruleId: number, since: Date, until?: Date) {
  const db = await getDb(); if (!db) return getProbeCounterStatistics("rule", [], since, until);
  const cg = await chainGroupForTemplate(ruleId); if (cg) return getProbeCounterStatistics("forwardGroup", cg, since, until);
  const kids = await db.select({ id: forwardRules.id, groupId: forwardRules.forwardGroupId, memberId: forwardRules.forwardGroupMemberId }).from(forwardRules).where(and(eq(forwardRules.forwardGroupRuleId, ruleId), eq(forwardRules.pendingDelete, false))).orderBy(asc(forwardRules.id)) as any[];
  if (!kids.length) return getProbeCounterStatistics("rule", ruleId, since, until);
  const modes = await groupModeMap(kids.map((r) => Number(r.groupId || 0))), chain = kids.filter((r) => modes.get(Number(r.groupId)) === "chain");
  if (chain.length) return getProbeCounterStatistics("forwardGroup", Number(chain[0].groupId), since, until);
  return getProbeCounterStatistics("rule", (await selectNonChainChildId(kids.map((r) => ({ id: Number(r.id), groupId: Number(r.groupId), memberId: Number(r.memberId) })))) || ruleId, since, until);
}

export async function cleanOldTcpingStats(retainHours = LATENCY_HISTORY_HOURS) {
  if (!await getDb()) return;
  const c = retentionCutoff(retainHours);
  for (const t of ["tcping_stats", "forward_group_latency_stats", "probe_counter_snapshots"] as const) await deleteExpiredHistoryRows(t, "recordedAt", c);
}
export async function cleanOldTunnelLatencyStats(retainHours = LATENCY_HISTORY_HOURS) { if (await getDb()) await deleteExpiredHistoryRows("tunnel_latency_stats", "recordedAt", retentionCutoff(retainHours)); }

export async function timeoutStaleForwardTests(ttlSeconds = 60, timeoutForTest?: (test: TimedOutForwardTest) => number): Promise<TimedOutForwardTest[]> {
  if (!await getDb()) return [];
  const baseTtl = Math.max(1, Math.floor(Number(ttlSeconds) || 60)), nowMs = Date.now(), now = Math.floor(nowMs / 1000), baseCut = Math.floor((nowMs - baseTtl * 1000) / 1000), maxLife = now - SELF_TEST_MAX_LIFETIME_SECONDS;
  const stale = `((${q("status")} = 'pending' AND ${q("createdAt")} < ?) OR (${q("status")} = 'running' AND COALESCE(${q("firstDispatchedAt")}, ${q("updatedAt")}) < ?) OR (${q("status")} IN ('pending', 'running') AND ${q("createdAt")} < ?))`;
  const toById = new Map<number, number>();
  for (const c of await queryRaw<any>(`SELECT ${["id", "ruleId", "hostId", "message", "requestMessage", "batchId", "firstDispatchedAt", "status", "createdAt", "updatedAt"].map(q).join(", ")} FROM ${q("forward_tests")} WHERE ${stale}`, [baseCut, baseCut, maxLife])) {
    const id = Number(c.id); if (!Number.isFinite(id) || id <= 0) continue;
    const req = Number(timeoutForTest?.(c)), eff = Number.isFinite(req) && req > 0 ? Math.max(baseTtl, Math.floor(req)) : baseTtl, ref = String(c.status) === "running" ? rowEpochSec(c.firstDispatchedAt ?? c.updatedAt) : rowEpochSec(c.createdAt);
    if (rowEpochSec(c.createdAt) < maxLife || (Number.isFinite(ref) && ref < Math.floor((nowMs - eff * 1000) / 1000))) toById.set(id, eff);
  }
  if (!toById.size) return [];
  const msgExpr = getDatabaseKind() === "mysql" ? "CONCAT('自测超时：Agent 未在', ?, '秒内上报结果，请检查 Agent 是否在线或已升级到最新版本')" : "('自测超时：Agent 未在' || ? || '秒内上报结果，请检查 Agent 是否在线或已升级到最新版本')", changed: number[] = [];
  for (const [id, eff] of toById) { const cut = Math.floor((nowMs - eff * 1000) / 1000); if (rawAffectedRows(await executeRaw(`UPDATE ${q("forward_tests")} SET ${q("status")} = 'timeout', ${q("message")} = COALESCE(NULLIF(${q("message")}, ''), ${msgExpr}), ${q("updatedAt")} = ? WHERE ${q("id")} = ? AND ${stale}`, [eff, now, id, cut, cut, maxLife])) > 0) changed.push(id); }
  if (!changed.length) return [];
  return (await chunkedQuery(changed, (c) => queryRaw<TimedOutForwardTest>(`SELECT ${["id", "ruleId", "hostId", "message", "requestMessage", "batchId"].map(q).join(", ")} FROM ${q("forward_tests")} WHERE ${q("id")} IN (${sqlPlaceholders(c.length)}) AND ${q("status")} = 'timeout' AND ${q("updatedAt")} = ?`, [...c, now]), 400)).map((t) => ({ ...t, timeoutSeconds: toById.get(Number(t.id)) || baseTtl }));
}
