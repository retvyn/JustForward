import { and, desc, eq, isNull, or } from "drizzle-orm";
import { forwardTests, type InsertForwardTest, tunnelLatencyStats } from "../../drizzle/schema";
import { executeRaw, getDb, insertAndGetId, nowDate, queryRaw, rawAffectedRows } from "../dbRuntime";
import { quoteIdentifier as q } from "../dbCompat";
import { selfTestSweepActivity, SELF_TEST_MAX_LIFETIME_SECONDS, selfTestTimeoutSeconds } from "../selfTestTiming";
import { deleteExpiredHistoryRows } from "./historyRetention";
import { buildRuleTunnelProbeResult } from "../ruleTunnelProbeResult";
import { buildPortEntrySelfTestResult } from "../portEntrySelfTest";
import { buildForwardChainProbeResult } from "../forwardChainManualProbe";
import { nowSec, rowEpochSec } from "./repositoryUtils";
import { bumpTopologyEpoch } from "../topologyEpoch";
import { agentHeartbeatGate } from "../agentHeartbeatGate";

const FORWARD_TEST_LEASE_SECONDS = 8;

const dispatchTimeout = (row: any) => {
  try { return selfTestTimeoutSeconds(JSON.parse(row.requestMessage ?? row.message ?? "null")); }
  catch { return selfTestTimeoutSeconds(null); }
};

export async function createForwardTest(data: InsertForwardTest) {
  if (!await getDb()) throw new Error("DB not available");
  const id = await insertAndGetId("forward_tests", { ...data, requestMessage: data.requestMessage ?? data.message } as any);
  selfTestSweepActivity.markActive();
  const hid = Number((data as any)?.hostId || 0);
  if (hid > 0 && String((data as any)?.status || "pending") !== "failed") {
    agentHeartbeatGate.clear(hid);
    bumpTopologyEpoch(hid);
  }
  return id;
}

export async function hasActiveForwardTests() {
  if (!await getDb()) return false;
  return (await queryRaw<{ id: number }>(`SELECT ${q("id")} FROM ${q("forward_tests")} WHERE ${q("status")} IN ('pending', 'running') LIMIT 1`)).length > 0;
}

export async function getPendingForwardTestsByHost(hostId: number, leaseSeconds = FORWARD_TEST_LEASE_SECONDS) {
  const now = nowSec(), cutoff = Math.floor((Date.now() - Math.max(1, leaseSeconds) * 1000) / 1000);
  const rows = await queryRaw<any>(
    `SELECT * FROM ${q("forward_tests")} WHERE ${q("hostId")} = ? AND ${q("createdAt")} >= ?
       AND (${q("status")} = 'pending' OR (${q("status")} = 'running' AND ${q("updatedAt")} < ?))
     ORDER BY ${q("createdAt")} ASC, ${q("id")} ASC`,
    [hostId, now - SELF_TEST_MAX_LIFETIME_SECONDS, cutoff],
  );
  return rows.filter((r) => r.status !== "running" || rowEpochSec(r.firstDispatchedAt ?? r.updatedAt) >= now - dispatchTimeout(r));
}

export async function markForwardTestRunning(id: number, leaseSeconds = FORWARD_TEST_LEASE_SECONDS) {
  if (!await getDb()) return false;
  const now = nowSec(), cutoff = Math.floor((Date.now() - Math.max(1, leaseSeconds) * 1000) / 1000);
  const [row] = await queryRaw<any>(`SELECT * FROM ${q("forward_tests")} WHERE ${q("id")} = ?`, [id]);
  if (!row) return false;
  const d = nowDate();
  const claimed = rawAffectedRows(await executeRaw(
    `UPDATE ${q("forward_tests")}
        SET ${q("firstDispatchedAt")} = COALESCE(${q("firstDispatchedAt")}, CASE WHEN ${q("status")} = 'running' THEN ${q("updatedAt")} ELSE ? END),
            ${q("status")} = 'running', ${q("updatedAt")} = ?
      WHERE ${q("id")} = ? AND ${q("createdAt")} >= ?
        AND (${q("status")} = 'pending' OR (${q("status")} = 'running' AND ${q("updatedAt")} < ? AND COALESCE(${q("firstDispatchedAt")}, ${q("updatedAt")}) >= ?))`,
    [d, d, id, now - SELF_TEST_MAX_LIFETIME_SECONDS, cutoff, now - dispatchTimeout(row)],
  )) > 0;
  if (claimed) selfTestSweepActivity.markActive();
  return claimed;
}

export async function updateForwardTestResult(
  id: number,
  data: { status: "success" | "failed" | "timeout"; listenOk?: boolean; targetReachable?: boolean; forwardOk?: boolean; latencyMs?: number | null; message?: string | null },
) {
  const db = await getDb();
  if (db) await db.update(forwardTests).set({ ...data, updatedAt: nowDate() } as any).where(eq(forwardTests.id, id));
}

export async function completeForwardTestIfActive(id: number, data: Parameters<typeof updateForwardTestResult>[1]) {
  return rawAffectedRows(await executeRaw(
    `UPDATE ${q("forward_tests")} SET ${q("status")} = ?, ${q("listenOk")} = ?, ${q("targetReachable")} = ?, ${q("forwardOk")} = ?, ${q("latencyMs")} = ?, ${q("message")} = ?, ${q("updatedAt")} = ?
      WHERE ${q("id")} = ? AND ${q("status")} IN ('pending', 'running')`,
    [data.status, data.listenOk ?? false, data.targetReachable ?? false, data.forwardOk ?? false, data.latencyMs ?? null, data.message ?? null, nowDate(), id],
  )) > 0;
}

export async function getLatestTunnelLatency(tunnelId: number) {
  const db = await getDb();
  if (!db) return undefined;
  return (await db.select().from(tunnelLatencyStats).where(and(
    eq(tunnelLatencyStats.tunnelId, tunnelId),
    or(isNull(tunnelLatencyStats.seriesKey), eq(tunnelLatencyStats.seriesKey, ""), eq(tunnelLatencyStats.seriesKey, "total")),
  )).orderBy(desc(tunnelLatencyStats.id)).limit(1))[0];
}

export async function getLatestForwardTest(ruleId: number, options: { includeActive?: boolean } = {}) {
  if (!await getDb()) return undefined;
  const tbl = q("forward_tests"), rCol = q("ruleId"), sCol = q("status"), idCol = q("id"), uCol = q("updatedAt"), cCol = q("createdAt"), mCol = q("message");
  const [newest] = await queryRaw<any>(`SELECT ${q("batchId")} FROM ${tbl} WHERE ${rCol} = ? ORDER BY ${cCol} DESC, ${idCol} DESC LIMIT 1`, [ruleId]);
  const batchId = String(newest?.batchId || "");
  if (/^(rt|pe|fc)-/.test(batchId)) {
    const rows = await queryRaw<any>(`SELECT * FROM ${tbl} WHERE ${q("batchId")} = ? ORDER BY ${idCol}`, [batchId]);
    return batchId.startsWith("pe-") ? buildPortEntrySelfTestResult(rows) : batchId.startsWith("fc-") ? buildForwardChainProbeResult(rows) : buildRuleTunnelProbeResult(rows);
  }
  if (options.includeActive !== false) {
    const pending = await queryRaw<any>(`SELECT * FROM ${tbl} WHERE ${rCol} = ? AND ${sCol} IN ('pending', 'running') ORDER BY ${uCol} DESC, ${cCol} DESC, ${idCol} DESC LIMIT 1`, [ruleId]);
    if (pending[0]) return pending[0];
  }
  return (await queryRaw<any>(
    `SELECT * FROM ${tbl} WHERE ${rCol} = ? AND ${sCol} IN ('success', 'failed', 'timeout')
     ORDER BY ${uCol} DESC, CASE WHEN ${mCol} LIKE '%forward-chain-hop-summary%' OR ${mCol} LIKE '%"kind":"forward-via-tunnel"%' THEN 0 ELSE 1 END, ${cCol} DESC, ${idCol} DESC LIMIT 1`,
    [ruleId],
  ))[0];
}

export async function getForwardTestById(id: number) {
  const db = await getDb();
  return db ? (await db.select().from(forwardTests).where(eq(forwardTests.id, id)).limit(1))[0] : undefined;
}

export async function cleanOldForwardTests(retainHours = 72) {
  await deleteExpiredHistoryRows("forward_tests", "updatedAt", Math.floor((Date.now() - retainHours * 3_600_000) / 1000));
}
