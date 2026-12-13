import { executeRaw, getDatabaseKind, nowDate, queryRaw, rawAffectedRows, withDatabaseTransaction } from "./dbRuntime";
import { boolLiteral, quoteIdentifier as q } from "./dbCompat";
import { parseSelfTestMeta } from "./agentRouteUtils";
import { aggregateHopTestResults, type HopTestLatencyMode, type HopTestResult } from "./hopTestState";
import { isProbeRowPending, isProbeRowSettled, probeRowOutcomeMessage, structuredLinkTestMessage } from "./linkTestMessages";
import { normalizeLinkProbeMethod } from "../shared/latencyProbe";
import { insertForwardGroupLatencyStat } from "./repositories/metricsRepository";
import { clearRuleLatencyQueryCaches } from "./ruleLatencyQueryCache";
import { recoverUnsettledProbeBatches } from "./tunnelManualProbe";
import { appendPanelLog } from "./_core/panelLogger";

export type ForwardChainBatchDetail = HopTestResult & { pending?: boolean };

export function buildForwardChainProbeResult(rows: any[]) {
  if (!rows.length) return undefined;
  const settled = rows.find((r) => {
    if (typeof r?.message !== "string" || !r.message.includes("forward-chain-hop-summary")) return false;
    try { const p = JSON.parse(r.message); return p && typeof p === "object" && p.kind === "forward-chain-hop-summary"; } catch { return false; }
  });
  if (settled) return settled;
  let groupId = 0, latencyMode: HopTestLatencyMode = "sum";
  const details: ForwardChainBatchDetail[] = rows.map((row, i) => {
    const req = parseSelfTestMeta(row?.requestMessage ?? row?.message) as any;
    if (!groupId && Number(req?.groupId || 0) > 0) groupId = Number(req.groupId);
    if (req?.latencyMode === "multi-source-remaining-path") latencyMode = "multi-source-remaining-path";
    else if (req?.latencyMode === "remaining-path" && latencyMode === "sum") latencyMode = "remaining-path";
    const ok = row.status === "success" && Number(row.latencyMs) > 0;
    return { success: ok, pending: isProbeRowPending(row), latencyMs: ok ? Number(row.latencyMs) : null, message: probeRowOutcomeMessage(row), hopLabel: String(req?.hopLabel || `hop-${i + 1}`), routeLabel: typeof req?.routeLabel === "string" ? req.routeLabel : null, method: normalizeLinkProbeMethod(req?.method) };
  });
  const last = rows[rows.length - 1];
  if (details.some((d) => d.pending)) {
    return { ...last, status: "running" as const, listenOk: false, targetReachable: false, forwardOk: false, latencyMs: null, message: structuredLinkTestMessage({ kind: "forward-chain-hop-summary", groupId, message: `转发链逐跳探测中：${details.filter((d) => !d.pending).length}/${rows.length}`, details, totalLatencyMs: null }) };
  }
  const agg = aggregateHopTestResults(groupId, details.map(({ pending: _p, ...d }) => d), { successPrefix: "转发链逐跳测试成功", failurePrefix: "转发链逐跳测试失败", latencyMode });
  const status = agg.success ? "success" as const : rows.some((r) => r.status === "timeout") ? "timeout" as const : "failed" as const;
  return { ...last, status, listenOk: agg.success, targetReachable: agg.success, forwardOk: agg.success, latencyMs: agg.success ? agg.latencyMs : null, message: structuredLinkTestMessage({ kind: "forward-chain-hop-summary", groupId, message: agg.message, details: agg.details, totalLatencyMs: agg.latencyMs }) };
}

export async function settleForwardChainProbeBatch(batchId: string) {
  if (!batchId?.startsWith("fc-")) return false;
  return withDatabaseTransaction(async () => {
    const rows = await queryRaw<any>(`SELECT * FROM ${q("forward_tests")} WHERE ${q("batchId")} = ? ORDER BY ${q("id")}${getDatabaseKind() === "sqlite" ? "" : " FOR UPDATE"}`, [batchId]);
    if (!rows.length || rows.every(isProbeRowSettled) || rows.some(isProbeRowPending)) return false;
    const res = buildForwardChainProbeResult(rows); if (!res || res.status === "running") return false;
    if (!rawAffectedRows(await executeRaw(`UPDATE ${q("forward_tests")} SET ${q("batchSettled")} = ${boolLiteral(true)} WHERE ${q("batchId")} = ? AND ${q("batchSettled")} = ${boolLiteral(false)}`, [batchId]))) return false;
    const summaryRowId = Number(res.id || rows[rows.length - 1]?.id || 0);
    if (summaryRowId > 0) await executeRaw(`UPDATE ${q("forward_tests")} SET ${q("status")} = ?, ${q("listenOk")} = ?, ${q("targetReachable")} = ?, ${q("forwardOk")} = ?, ${q("latencyMs")} = ?, ${q("message")} = ?, ${q("updatedAt")} = ? WHERE ${q("id")} = ?`, [res.status, !!res.listenOk, !!res.targetReachable, !!res.forwardOk, res.latencyMs ?? null, res.message ?? null, nowDate(), summaryRowId]);
    const groupId = Number((parseSelfTestMeta(rows[0]?.requestMessage ?? rows[0]?.message) as any)?.groupId || 0), ruleId = Number(res.ruleId || 0), ok = res.status === "success";
    if (groupId > 0) await insertForwardGroupLatencyStat({ groupId, latencyMs: ok ? (res.latencyMs ?? null) : null, isTimeout: !ok });
    if (ruleId > 0) clearRuleLatencyQueryCaches();
    const missing = [...new Set(rows.filter((r) => r.status === "timeout").map((r) => r.hostId))];
    appendPanelLog(ok && !missing.length ? "info" : "warn", `[SelfTest] forward-chain group=${groupId || "-"} rule=${ruleId || "-"} batch=${batchId} completed segments=${rows.length} status=${res.status} latency=${res.latencyMs ?? "-"}ms unreportedHosts=${missing.join(",") || "-"}`);
    return true;
  });
}

export const recoverForwardChainProbeBatches = () => recoverUnsettledProbeBatches("fc-", settleForwardChainProbeBatch);
