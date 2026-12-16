import { createHash } from "node:crypto";
import { hasAgentProbeCounter, normalizeAgentProbeCounts, type AgentProbeCounter } from "../../shared/agentDtos";
import type { ProbeStatistics } from "../../shared/probeStatistics";
import { LATENCY_HISTORY_HOURS } from "../../shared/latencyHistory";
import { executeRaw, getDatabaseKind, queryRaw } from "../dbRuntime";
import { quoteIdentifier as q } from "../dbCompat";
import { chunkedQuery, epochSeconds, inChunks, nowSec, rowDate, sqlPlaceholders, uniquePositiveIds } from "./repositoryUtils";

export type ProbeCounterKind = "rule" | "tunnel" | "forwardGroup";
export type ProbeCounterSnapshot = {
  kind: ProbeCounterKind; refId: number; hostId: number; probeKey: string; epoch: string;
  totalCount: number; totalSuccesses: number; batchCount: number; batchSuccesses: number;
};

const COLS = ["kind", "refId", "hostId", "probeKey", "epoch", "totalCount", "totalSuccesses", "batchCount", "batchSuccesses", "recordedAt"];
const UNIQUE = ["hostId", "kind", "refId", "probeKey", "epoch", "totalCount"];

export function probeCounterSnapshot(kind: ProbeCounterKind, refId: number, hostId: number,
  report: AgentProbeCounter & { probeCount?: number; probeSuccesses?: number; isTimeout?: boolean } & Record<string, any>): ProbeCounterSnapshot | null {
  if (!hasAgentProbeCounter(report) || report.method === "self") return null;
  const c = normalizeAgentProbeCounts(report, { legacyZeroAsSuccess: false });
  const tot = Number(report.probeTotalCount), suc = Number(report.probeTotalSuccesses);
  if (tot < c.probeCount || suc < c.probeSuccesses || tot - suc < c.probeCount - c.probeSuccesses) return null;
  const id = [kind, refId, hostId, report.topologyKey || "", report.probeKey || "", String(report.targetIp || "").toLowerCase(),
    report.targetPort || 0, report.sourcePort || 0, report.method || "", report.hopIndex ?? -1, report.hopCount || 0,
    report.seriesKey || "", report.memberId || 0, report.probeType || ""];
  return {
    kind, refId, hostId, probeKey: createHash("sha256").update(JSON.stringify(id)).digest("hex"),
    epoch: report.probeCounterEpoch!, totalCount: report.probeTotalCount!, totalSuccesses: report.probeTotalSuccesses!,
    batchCount: c.probeCount, batchSuccesses: c.probeSuccesses,
  };
}

export function probeCounterInsertSql(rowCount: number, kind = getDatabaseKind()) {
  const vals = Array.from({ length: rowCount }, () => "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").join(", ");
  return `INSERT INTO ${q("probe_counter_snapshots")} (${COLS.map(q).join(", ")}) VALUES ${vals}`
    + (kind === "mysql" ? ` ON DUPLICATE KEY UPDATE ${q("totalCount")} = ${q("totalCount")}` : ` ON CONFLICT (${UNIQUE.map(q).join(", ")}) DO NOTHING`);
}

export async function insertProbeCounterSnapshots(rows: ProbeCounterSnapshot[], recordedAt = new Date()) {
  const at = epochSeconds(recordedAt);
  for (const batch of inChunks(rows, 80)) {
    await executeRaw(probeCounterInsertSql(batch.length), batch.flatMap((r) => [
      r.kind, r.refId, r.hostId, r.probeKey, r.epoch, r.totalCount, r.totalSuccesses, r.batchCount, r.batchSuccesses, at,
    ]));
  }
}

export async function getProbeCounterStatistics(kind: ProbeCounterKind, refIds: number | number[], since: Date, until = new Date(Date.now() + 1000)): Promise<ProbeStatistics> {
  const ids = uniquePositiveIds(Array.isArray(refIds) ? refIds : [refIds]);
  const out: ProbeStatistics = { total: 0, successes: 0, available: false, observedSince: null, latestAt: null };
  if (!ids.length) return out;
  const start = epochSeconds(since), now = nowSec(), untilSec = Math.min(epochSeconds(until), now + 1), cutoff = now - LATENCY_HISTORY_HOURS * 3600;
  const rows = await chunkedQuery(ids, (c) => queryRaw<any>(
    `SELECT ${q("hostId")}, ${q("refId")}, ${q("probeKey")}, ${q("epoch")},
       MAX(CASE WHEN ${q("recordedAt")} < ? THEN ${q("totalCount")} END) AS ${q("baseCount")},
       MAX(CASE WHEN ${q("recordedAt")} < ? THEN ${q("totalSuccesses")} END) AS ${q("baseSuccesses")},
       MIN(CASE WHEN ${q("recordedAt")} >= ? THEN ${q("totalCount")} - ${q("batchCount")} END) AS ${q("initialCount")},
       MIN(CASE WHEN ${q("recordedAt")} >= ? THEN ${q("totalSuccesses")} - ${q("batchSuccesses")} END) AS ${q("initialSuccesses")},
       MAX(CASE WHEN ${q("recordedAt")} >= ? THEN ${q("totalCount")} END) AS ${q("endCount")},
       MAX(CASE WHEN ${q("recordedAt")} >= ? THEN ${q("totalSuccesses")} END) AS ${q("endSuccesses")},
       MIN(CASE WHEN ${q("recordedAt")} >= ? THEN ${q("recordedAt")} END) AS ${q("firstAt")},
       MAX(CASE WHEN ${q("recordedAt")} >= ? THEN ${q("recordedAt")} END) AS ${q("lastAt")}
     FROM ${q("probe_counter_snapshots")}
     WHERE ${q("kind")} = ? AND ${q("refId")} IN (${sqlPlaceholders(c.length)}) AND ${q("recordedAt")} >= ? AND ${q("recordedAt")} < ?
     GROUP BY ${q("hostId")}, ${q("refId")}, ${q("probeKey")}, ${q("epoch")}`,
    [start, start, start, start, start, start, start, start, kind, ...c, cutoff, untilSec],
  ), 400);
  for (const r of rows) {
    if (r.endCount == null) continue;
    const count = Math.max(0, Number(r.endCount) - Number(r.baseCount ?? r.initialCount));
    out.total += count;
    out.successes += Math.max(0, Math.min(count, Number(r.endSuccesses) - Number(r.baseSuccesses ?? r.initialSuccesses)));
    out.available = true;
    const first = rowDate(r.firstAt), last = rowDate(r.lastAt);
    if (!out.observedSince || first < out.observedSince) out.observedSince = first;
    if (!out.latestAt || last > out.latestAt) out.latestAt = last;
  }
  return out;
}
