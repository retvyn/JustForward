import { desc, eq } from "drizzle-orm";
import { hostMetrics, type InsertHostMetric } from "../../drizzle/schema";
import { executeRaw, getDatabaseKind, getDb, nowDate, queryRaw, rawAffectedRows, registerDatabaseCloseHook, withDatabaseTransaction } from "../dbRuntime";
import { boolLiteral, quoteIdentifier as q } from "../dbCompat";
import { chunkedQuery, epochSeconds, groupByNum, inChunks, rowDate, sqlPlaceholders, touchTopology, uniquePositiveIds } from "./repositoryUtils";
import { setBoundedMapValue } from "../boundedCache";
import { appendPanelLog } from "../_core/panelLogger";
import { reconcileHostTrafficPolicy } from "../hostTrafficPolicy";
import { deleteExpiredHistoryRows } from "./historyRetention";
import { hostNetworkSpeed } from "../../shared/hostNetworkSpeed";
import { hostNetworkLive } from "../hostNetworkLive";

export type HostTrafficMeasureMode = "outbound" | "both" | "max";
type Snapshot = { id: number; hostId: number; networkIn: number | null; networkOut: number | null; uptime?: number | null; recordedAt: Date; rn: number };

const TRAFFIC_COLS = ["id", "hostId", "bytesIn", "bytesOut", "lastSystemIn", "lastSystemOut", "lastDeltaIn", "lastDeltaOut", "lastReportedAt", "resetAt", "createdAt", "updatedAt"] as const;
const METRIC_COLS = ["id", "hostId", "cpuUsage", "load1", "load5", "load15", "memoryUsage", "memoryUsed", "swapUsage", "swapUsed", "swapTotal", "networkIn", "networkOut", "diskUsage", "diskUsed", "diskTotal", "uptime", "recordedAt"] as const;
const BASELINE_CACHE_MAX = 20_000;
const baselineCache = new Map<number, { bytesIn: number; bytesOut: number }>();
registerDatabaseCloseHook(() => baselineCache.clear());
export const getHostTrafficBaselineCacheSize = () => baselineCache.size;

const optNum = (v: unknown) => (v == null ? null : Number(v) || 0);
const nullableDate = (v: unknown) => {
  if (v == null || v === "") return null;
  const n = Number(v);
  return !Number.isFinite(n) || n <= 0 ? null : v instanceof Date ? v : new Date(n * 1000);
};
export const nonNegativeCounter = (v: unknown) => { const n = Number(v); return !Number.isFinite(n) || n <= 0 ? 0 : Math.min(Math.floor(n), Number.MAX_SAFE_INTEGER); };

async function queryLatestMetricRows(hostIds: number[], cols: readonly string[]) {
  const inner = cols.map(q).join(", "), outer = cols.map((c) => `recent.${q(c)}`).join(", "), rows: any[] = [];
  for (const batch of inChunks([...hostIds].sort((a, b) => a - b), 100)) {
    const unions = batch.map(() => `SELECT ${outer} FROM (SELECT ${inner} FROM ${q("host_metrics")} WHERE ${q("hostId")} = ? ORDER BY ${q("recordedAt")} DESC, ${q("id")} DESC LIMIT 2) recent`).join(" UNION ALL ");
    rows.push(...await queryRaw<any>(`SELECT combined.* FROM (${unions}) combined ORDER BY combined.${q("hostId")} ASC, combined.${q("recordedAt")} DESC, combined.${q("id")} DESC`, batch));
  }
  let prev = 0, rank = 0;
  return rows.map((r) => { const hid = Number(r?.hostId || 0); if (hid !== prev) { prev = hid; rank = 0; } return { ...r, rn: ++rank }; });
}

export async function insertHostMetric(metric: InsertHostMetric) { const db = await getDb(); if (db) await db.insert(hostMetrics).values(metric); }
export async function cleanOldHostMetrics(retainHours = 72) { if (await getDb()) await deleteExpiredHistoryRows("host_metrics", "recordedAt", Math.floor((Date.now() - Math.max(1, Math.floor(Number(retainHours) || 0)) * 3_600_000) / 1000)); }
export async function getLatestHostMetrics(hostId: number, limit = 60) {
  const db = await getDb();
  return db ? db.select().from(hostMetrics).where(eq(hostMetrics.hostId, hostId)).orderBy(desc(hostMetrics.recordedAt), desc(hostMetrics.id)).limit(limit) : [];
}

export async function getLatestHostMetricRows(hostIds?: number[]) {
  const ids = await getDb() ? uniquePositiveIds(hostIds) : [];
  if (!ids.length) return [];
  const rows = await queryLatestMetricRows(ids, METRIC_COLS).catch(() => []);
  const byHost = groupByNum((rows as any[]).filter((r) => Number(r?.hostId || 0) > 0).map((r) => ({
    id: Number(r.id || 0), hostId: Number(r.hostId), cpuUsage: optNum(r.cpuUsage), load1: optNum(r.load1), load5: optNum(r.load5), load15: optNum(r.load15),
    memoryUsage: optNum(r.memoryUsage), memoryUsed: optNum(r.memoryUsed), swapUsage: optNum(r.swapUsage), swapUsed: optNum(r.swapUsed), swapTotal: optNum(r.swapTotal),
    networkIn: optNum(r.networkIn), networkOut: optNum(r.networkOut), diskUsage: optNum(r.diskUsage), diskUsed: optNum(r.diskUsed), diskTotal: optNum(r.diskTotal),
    uptime: optNum(r.uptime), recordedAt: rowDate(r.recordedAt), rn: Math.max(1, Math.floor(Number(r.rn || 0))),
  })), (r) => r.hostId);
  return Array.from(byHost.values()).map((b) => {
    const [latest, prev] = b.sort((a, x) => a.rn - x.rn);
    if (!latest) return null;
    const sp = hostNetworkSpeed(latest, prev);
    return hostNetworkLive.merge({ ...latest, networkSpeedIn: sp.in, networkSpeedOut: sp.out });
  }).filter(Boolean);
}

export async function getLatestHostMetricSnapshots(hostIds?: number[]) {
  const ids = await getDb() ? uniquePositiveIds(hostIds) : [];
  if (!ids.length) return [] as Snapshot[];
  const rows = await queryLatestMetricRows(ids, ["id", "hostId", "networkIn", "networkOut", "uptime", "recordedAt"]).catch(() => []);
  const mapped: Snapshot[] = (rows as any[]).map((r) => ({
    id: Number(r?.id || 0), hostId: Number(r?.hostId || 0), networkIn: optNum(r?.networkIn), networkOut: optNum(r?.networkOut),
    uptime: optNum(r?.uptime), recordedAt: rowDate(r?.recordedAt), rn: Math.max(1, Math.floor(Number(r?.rn || 0))),
  })).filter((r) => r.hostId > 0);
  return ids.flatMap((hid) => hostNetworkLive.snapshots(hid) || mapped.filter((r) => r.hostId === hid)).sort((a, b) => a.hostId - b.hostId || a.rn - b.rn);
}

export function summarizeHostInstantTraffic(rows: Snapshot[]) {
  let cIn = 0, cOut = 0, mHosts = 0, mIn = 0, mOut = 0;
  for (const b of groupByNum(rows, (r) => r.hostId).values()) {
    if (b.length < 2) continue;
    const [latest, prev] = b.sort((a, x) => x.recordedAt.getTime() - a.recordedAt.getTime() || x.id - a.id);
    const sp = hostNetworkSpeed(latest, prev);
    cIn += sp.in ?? 0; cOut += sp.out ?? 0;
    if (sp.in !== null) mIn++; if (sp.out !== null) mOut++; if (sp.in !== null || sp.out !== null) mHosts++;
  }
  return { currentTrafficIn: mIn ? cIn : null, currentTrafficOut: mOut ? cOut : null, currentTrafficTotal: mHosts ? cIn + cOut : null, measuredHosts: mHosts };
}

export function allocateHostTrafficCorrection(cur: { bytesIn?: unknown; bytesOut?: unknown }, usedBytes: unknown, mode: HostTrafficMeasureMode) {
  const bIn = nonNegativeCounter(cur?.bytesIn), bOut = nonNegativeCounter(cur?.bytesOut), t = nonNegativeCounter(usedBytes);
  if (mode === "outbound") return { bytesIn: bIn, bytesOut: t };
  if (mode === "max") {
    if (Math.max(bIn, bOut) === 0) return { bytesIn: 0, bytesOut: t };
    return bIn >= bOut ? { bytesIn: t, bytesOut: Math.min(t, Math.floor(t * (bOut / bIn))) } : { bytesIn: Math.min(t, Math.floor(t * (bIn / bOut))), bytesOut: t };
  }
  const tot = bIn + bOut;
  if (!tot) return { bytesIn: 0, bytesOut: t };
  const cIn = Math.min(t, Math.floor(t * (bIn / tot)));
  return { bytesIn: cIn, bytesOut: t - cIn };
}

const zeroTraffic = (hostId: number) => ({ id: 0, hostId, bytesIn: 0, bytesOut: 0, lastSystemIn: null as number | null, lastSystemOut: null as number | null, lastDeltaIn: 0, lastDeltaOut: 0, lastReportedAt: null as Date | null, resetAt: null as Date | null, createdAt: null as Date | null, updatedAt: null as Date | null });
const mapTrafficRow = (r: any, fb = 0) => ({
  id: Number(r?.id || 0), hostId: Number(r?.hostId || fb || 0), bytesIn: nonNegativeCounter(r?.bytesIn), bytesOut: nonNegativeCounter(r?.bytesOut),
  lastSystemIn: r?.lastSystemIn == null ? null : nonNegativeCounter(r.lastSystemIn), lastSystemOut: r?.lastSystemOut == null ? null : nonNegativeCounter(r.lastSystemOut),
  lastDeltaIn: nonNegativeCounter(r?.lastDeltaIn), lastDeltaOut: nonNegativeCounter(r?.lastDeltaOut),
  lastReportedAt: nullableDate(r?.lastReportedAt), resetAt: nullableDate(r?.resetAt), createdAt: nullableDate(r?.createdAt), updatedAt: nullableDate(r?.updatedAt),
});
const getTrafficRow = async (hostId: number) => (await queryRaw<any>(`SELECT ${TRAFFIC_COLS.map(q).join(", ")} FROM ${q("host_traffic_counters")} WHERE ${q("hostId")} = ? LIMIT 1`, [hostId]).catch(() => []))[0] || null;

async function upsertCounter(cols: string[], vals: unknown[], build: (ctx: { cur: (c: string) => string; inc: (c: string) => string }) => string[]) {
  const kind = getDatabaseKind(), isMy = kind === "mysql", ex = kind === "postgresql" ? "EXCLUDED" : "excluded";
  const cur = (c: string) => (kind === "postgresql" ? `${q("host_traffic_counters")}.${q(c)}` : q(c));
  const inc = (c: string) => (isMy ? `VALUES(${q(c)})` : `${ex}.${q(c)}`);
  await executeRaw(`INSERT INTO ${q("host_traffic_counters")} (${cols.map(q).join(", ")}) VALUES (${sqlPlaceholders(cols.length)}) ${isMy ? "ON DUPLICATE KEY UPDATE" : `ON CONFLICT (${q("hostId")}) DO UPDATE SET`} ${build({ cur, inc }).join(", ")}`, vals);
}

export async function recordHostTrafficSample(hostId: number, sample: { bytesIn?: number; bytesOut?: number; reportedAt?: Date }) {
  const id = Number(hostId); if (!await getDb() || !Number.isFinite(id) || id <= 0) return null;
  const sysIn = nonNegativeCounter(sample.bytesIn), sysOut = nonNegativeCounter(sample.bytesOut), now = epochSeconds(sample.reportedAt || nowDate());
  const prev = baselineCache.get(id);
  if (prev && (sysIn < prev.bytesIn || sysOut < prev.bytesOut)) appendPanelLog("warn", `[HostTraffic] counter baseline reset host=${id} prevIn=${prev.bytesIn} nextIn=${sysIn} prevOut=${prev.bytesOut} nextOut=${sysOut}`);
  setBoundedMapValue(baselineCache, id, { bytesIn: sysIn, bytesOut: sysOut }, BASELINE_CACHE_MAX);
  await upsertCounter(["hostId", "bytesIn", "bytesOut", "lastSystemIn", "lastSystemOut", "lastDeltaIn", "lastDeltaOut", "lastReportedAt", "createdAt", "updatedAt"], [id, 0, 0, sysIn, sysOut, 0, 0, now, now, now], ({ cur, inc }) => {
    const d = (k: "In" | "Out") => `CASE WHEN ${cur(`lastSystem${k}`)} IS NOT NULL AND ${inc(`lastSystem${k}`)} >= ${cur(`lastSystem${k}`)} THEN ${inc(`lastSystem${k}`)} - ${cur(`lastSystem${k}`)} ELSE 0 END`;
    return [`${q("bytesIn")} = ${cur("bytesIn")} + ${d("In")}`, `${q("bytesOut")} = ${cur("bytesOut")} + ${d("Out")}`, `${q("lastDeltaIn")} = ${d("In")}`, `${q("lastDeltaOut")} = ${d("Out")}`, `${q("lastSystemIn")} = ${inc("lastSystemIn")}`, `${q("lastSystemOut")} = ${inc("lastSystemOut")}`, `${q("lastReportedAt")} = ${inc("lastReportedAt")}`, `${q("updatedAt")} = ${inc("updatedAt")}`];
  });
  await reconcileHostTrafficPolicy(id);
  return null;
}

export async function getHostTraffic(hostId: number) {
  const id = Number(hostId);
  if (!await getDb() || !Number.isFinite(id) || id <= 0) return zeroTraffic(Number.isFinite(id) && id > 0 ? id : 0);
  const row = await getTrafficRow(id);
  return row ? mapTrafficRow(row, id) : zeroTraffic(id);
}

export async function getHostTrafficSummary(hostIds?: number[]) {
  if (!await getDb()) return [];
  const filtered = Array.isArray(hostIds), ids = uniquePositiveIds(hostIds);
  if (filtered && !ids.length) return [];
  const rows = filtered
    ? await chunkedQuery(ids, (c) => queryRaw<any>(`SELECT ${TRAFFIC_COLS.map(q).join(", ")} FROM ${q("host_traffic_counters")} WHERE ${q("hostId")} IN (${sqlPlaceholders(c.length)}) ORDER BY ${q("hostId")} ASC`, c).catch(() => []), 400)
    : await queryRaw<any>(`SELECT ${TRAFFIC_COLS.map(q).join(", ")} FROM ${q("host_traffic_counters")} ORDER BY ${q("hostId")} ASC`, []).catch(() => []);
  const mapped = (rows as any[]).map((r) => mapTrafficRow(r));
  if (!filtered) return mapped;
  const byHost = new Map(mapped.map((r) => [r.hostId, r]));
  return ids.map((id) => byHost.get(id) || zeroTraffic(id));
}

export async function resetHostTraffic(hostId: number) {
  if (!await getDb()) return zeroTraffic(Number(hostId) || 0);
  return withDatabaseTransaction(async () => {
    const id = Number(hostId); if (!Number.isFinite(id) || id <= 0) return zeroTraffic(0);
    const now = epochSeconds(nowDate());
    await executeRaw(`UPDATE ${q("hosts")} SET ${q("trafficShutdownTriggered")} = ${boolLiteral(false)}, ${q("lastTrafficReset")} = ?, ${q("updatedAt")} = ? WHERE ${q("id")} = ?`, [now, now, id]);
    touchTopology(id);
    await upsertCounter(["hostId", "bytesIn", "bytesOut", "lastDeltaIn", "lastDeltaOut", "resetAt", "createdAt", "updatedAt"], [id, 0, 0, 0, 0, now, now, now], ({ inc }) => [`${q("bytesIn")} = 0`, `${q("bytesOut")} = 0`, `${q("lastDeltaIn")} = 0`, `${q("lastDeltaOut")} = 0`, `${q("resetAt")} = ${inc("resetAt")}`, `${q("updatedAt")} = ${inc("updatedAt")}`]);
    await reconcileHostTrafficPolicy(id);
    return getHostTraffic(id);
  });
}

export async function resetHostTrafficForCycle(hostId: number, boundary: Date, resetAt = nowDate()) {
  const id = Number(hostId);
  const bSec = Math.floor(boundary.getTime() / 1000), rSec = Math.floor(resetAt.getTime() / 1000);
  if (!await getDb() || !Number.isFinite(id) || id <= 0 || !Number.isFinite(bSec) || !Number.isFinite(rSec)) return false;
  return withDatabaseTransaction(async () => {
    const changed = rawAffectedRows(await executeRaw(
      `UPDATE ${q("hosts")} SET ${q("trafficShutdownTriggered")} = ${boolLiteral(false)}, ${q("lastTrafficReset")} = ?, ${q("updatedAt")} = ? WHERE ${q("id")} = ? AND (${q("lastTrafficReset")} IS NULL OR ${q("lastTrafficReset")} < ?)`,
      [rSec, rSec, id, bSec],
    )) > 0;
    if (!changed) return false;
    touchTopology(id);
    await upsertCounter(["hostId", "bytesIn", "bytesOut", "lastDeltaIn", "lastDeltaOut", "resetAt", "createdAt", "updatedAt"], [id, 0, 0, 0, 0, rSec, rSec, rSec], ({ inc }) => [`${q("bytesIn")} = 0`, `${q("bytesOut")} = 0`, `${q("lastDeltaIn")} = 0`, `${q("lastDeltaOut")} = 0`, `${q("resetAt")} = ${inc("resetAt")}`, `${q("updatedAt")} = ${inc("updatedAt")}`]);
    await reconcileHostTrafficPolicy(id);
    return true;
  });
}

export async function correctHostTraffic(hostId: number, usedBytes: number, measureMode: HostTrafficMeasureMode) {
  const id = Number(hostId); if (!await getDb() || !Number.isFinite(id) || id <= 0) return zeroTraffic(Number.isFinite(id) && id > 0 ? id : 0);
  const c = allocateHostTrafficCorrection((await getTrafficRow(id)) || {}, usedBytes, measureMode), now = epochSeconds(nowDate());
  await upsertCounter(["hostId", "bytesIn", "bytesOut", "lastDeltaIn", "lastDeltaOut", "createdAt", "updatedAt"], [id, c.bytesIn, c.bytesOut, 0, 0, now, now], ({ inc }) => [`${q("bytesIn")} = ${inc("bytesIn")}`, `${q("bytesOut")} = ${inc("bytesOut")}`, `${q("lastDeltaIn")} = 0`, `${q("lastDeltaOut")} = 0`, `${q("updatedAt")} = ${inc("updatedAt")}`]);
  await reconcileHostTrafficPolicy(id);
  return getHostTraffic(id);
}
