import { boolLiteral, bucketExpression, quoteIdentifier as q } from "../dbCompat";
import { queryRaw } from "../dbRuntime";
import { chunkedQuery, epochSeconds, inChunks, nowSec, rowDate, sqlPlaceholders } from "./repositoryUtils";

type LatencyTable = "tcping_stats" | "tunnel_latency_stats" | "forward_group_latency_stats";
type LatencyIdColumn = "ruleId" | "tunnelId" | "groupId";

export async function queryLatestHistoryRows(
  table: LatencyTable | "host_probe_service_stats",
  idColumn: LatencyIdColumn | "serviceId",
  ids: number[],
  options: { hostId?: number; orderByTime?: boolean } = {},
) {
  const rows: any[] = [];
  const host = options.hostId ? ` AND ${q("hostId")} = ?` : "";
  const order = options.orderByTime ? `${q("recordedAt")} DESC, ${q("id")} DESC` : `${q("id")} DESC`;
  for (const batch of inChunks(ids, 80)) {
    const sqlText = batch.map(() => `SELECT s.* FROM ${q(table)} s WHERE s.${q("id")} = (SELECT ${q("id")} FROM ${q(table)} WHERE ${q(idColumn)} = ?${host} ORDER BY ${order} LIMIT 1)`).join(" UNION ALL ");
    rows.push(...await queryRaw<any>(sqlText, batch.flatMap((id) => options.hostId ? [id, options.hostId] : [id])));
  }
  return rows;
}

export const latencyDayBucketExpression = (days: Date[], colSql: string) =>
  `CASE ${days.slice(0, -1).map((d, i) => `WHEN ${colSql} < ${epochSeconds(days[i + 1])} THEN ${epochSeconds(d)}`).join(" ")} ELSE -1 END`;

export async function queryLatencyChartBuckets(
  table: LatencyTable,
  idColumn: LatencyIdColumn,
  ids: number[],
  since: Date,
  bucketSeconds: number,
  until = new Date(Date.now() + 1000),
  dayBoundaries?: Date[],
  includeTrend = false,
) {
  if (!ids.length) return [];
  const start = epochSeconds(since), end = Math.min(epochSeconds(until), nowSec() + 1);
  const series = table === "tunnel_latency_stats" ? `COALESCE(NULLIF(TRIM(s.${q("seriesKey")}), ''), 'total')` : null;
  let seriesCount = ids.length;
  if (series && (!dayBoundaries || includeTrend)) {
    const counts = await chunkedQuery(ids, (c) => queryRaw<any>(`SELECT COUNT(*) AS ${q("count")} FROM (SELECT s.${q(idColumn)}, ${series} FROM ${q(table)} s WHERE s.${q(idColumn)} IN (${sqlPlaceholders(c.length)}) AND s.${q("recordedAt")} >= ? AND s.${q("recordedAt")} < ? GROUP BY s.${q(idColumn)}, ${series}) hs`, [...c, start, end]), 400);
    seriesCount = Math.max(1, counts.reduce((sum, r) => sum + (Number(r?.count) || 0), 0) || 1);
  }
  const perBudget = Math.max(2, Math.floor(20_000 / seriesCount));
  const width = Math.max(includeTrend ? 1800 : 60, includeTrend ? 1800 : Math.floor(bucketSeconds), Math.ceil((end - start) / (perBudget - 1) / 60) * 60);
  const dayBucket = dayBoundaries ? latencyDayBucketExpression(dayBoundaries, `s.${q("recordedAt")}`) : null;
  const bucket = dayBucket && !includeTrend ? dayBucket : bucketExpression("s", "recordedAt", width);
  const cnt = `CASE WHEN s.${q("probeCount")} BETWEEN 1 AND 1024 THEN s.${q("probeCount")} ELSE 1 END`;
  const succ = `CASE WHEN s.${q("isTimeout")} = ${boolLiteral(true)} AND COALESCE(s.${q("probeSuccesses")}, 0) <= 0 THEN 0 WHEN s.${q("probeSuccesses")} > 0 THEN CASE WHEN s.${q("probeSuccesses")} > (${cnt}) THEN (${cnt}) ELSE s.${q("probeSuccesses")} END WHEN s.${q("isTimeout")} = ${boolLiteral(true)} THEN 0 ELSE (${cnt}) END`;
  const valid = `CASE WHEN s.${q("latencyMs")} IS NOT NULL THEN (${succ}) ELSE 0 END`;
  const rows = await chunkedQuery(ids, (c) => queryRaw<any>(
    `SELECT s.${q(idColumn)}, MAX(s.${q("recordedAt")}) AS ${q("recordedAt")}, ${bucket} AS ${q("bucketStart")},
      ${includeTrend && dayBucket ? `${dayBucket} AS ${q("dayStart")},` : ""}${series ? `${series} AS ${q("seriesKey")}, MAX(s.${q("seriesLabel")}) AS ${q("seriesLabel")},` : ""}
      SUM(s.${q("latencyMs")} * (${valid})) * 1.0 / NULLIF(SUM(${valid}), 0) AS ${q("latencyMs")},
      MIN(CASE WHEN (${valid}) > 0 THEN s.${q("latencyMs")} END) AS ${q("minLatencyMs")},
      MAX(CASE WHEN (${valid}) > 0 THEN s.${q("latencyMs")} END) AS ${q("maxLatencyMs")},
      SUM(${cnt}) AS ${q("probeCount")}, SUM(${succ}) AS ${q("probeSuccesses")}
     FROM ${q(table)} s WHERE s.${q(idColumn)} IN (${sqlPlaceholders(c.length)}) AND s.${q("recordedAt")} >= ? AND s.${q("recordedAt")} < ?
     GROUP BY s.${q(idColumn)}, ${bucket}${includeTrend && dayBucket ? `, ${dayBucket}` : ""}${series ? `, ${series}` : ""}
     ORDER BY ${q("bucketStart")} DESC`,
    [...c, start, end],
  ), 400);
  return ids.length > 400 ? rows.sort((a: any, b: any) => Number(b.bucketStart || 0) - Number(a.bucketStart || 0)) : rows;
}

export function mapLatencyChartBucket(row: any) {
  const probeCount = Number(row.probeCount), probeSuccesses = Number(row.probeSuccesses);
  return {
    latencyMs: row.latencyMs == null ? null : Math.round(Number(row.latencyMs)),
    isTimeout: probeSuccesses <= 0, probeCount, probeSuccesses,
    recordedAt: rowDate(row.recordedAt),
    dayStart: Number(row.dayStart ?? row.bucketStart) * 1000,
    minLatencyMs: row.minLatencyMs == null ? null : Number(row.minLatencyMs),
    maxLatencyMs: row.maxLatencyMs == null ? null : Number(row.maxLatencyMs),
  };
}
