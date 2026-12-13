import { randomUUID } from "node:crypto";
import { executeRaw, queryRaw, rawAffectedRows, withDatabaseTransaction, getDatabaseKind } from "./dbRuntime";
import { quoteIdentifier as q, boolLiteral } from "./dbCompat";
import { createForwardTest } from "./repositories/forwardTestRepository";
import { insertTcpingStat } from "./repositories/metricsRepository";
import { buildRuleTunnelProbeResult } from "./ruleTunnelProbeResult";
import { recoverUnsettledProbeBatches, type ManualTunnelProbe } from "./tunnelManualProbe";
import { isProbeRowSettled, tunnelProbeMethod } from "./linkTestMessages";
import { linkProbeMethodForRule } from "../shared/latencyProbe";
import { clearRuleLatencyQueryCaches } from "./ruleLatencyQueryCache";
import { appendPanelLog } from "./_core/panelLogger";
import type { ResolvedRuleChainedPlan } from "./ruleChainedTopology";

export async function queueRuleTunnelProbeBatch(rule: any, tunnel: any, probes: ManualTunnelProbe[], hosts: Map<number, any>) {
  if (!probes.length) throw new Error("隧道没有可测试的有效链路");
  const batchId = `rt-${randomUUID()}`, hopMethod = tunnelProbeMethod(tunnel), requests: any[] = probes.map((p) => ({ ...p, kind: "tunnel-hop", method: hopMethod })), targets = new Map<number, Set<string>>();
  for (const p of probes.filter((p) => p.hopIndex === p.hopCount - 1)) { const keys = targets.get(p.toHostId) || new Set<string>(); p.pathKeys.forEach((k) => keys.add(k)); targets.set(p.toHostId, keys); }
  for (const [fromHostId, keys] of targets) requests.push({ kind: "forward-via-tunnel", fromHostId, toHostId: null, targetIp: rule.targetIp, targetPort: rule.targetPort, method: linkProbeMethodForRule(rule), pathKeys: [...keys], hopLabel: `出口 -> 目标 ${rule.targetIp}:${rule.targetPort}`, routeLabel: `${hosts.get(fromHostId)?.name || `主机${fromHostId}`} -> 目标 ${rule.targetIp}:${rule.targetPort}` });
  return withDatabaseTransaction(async () => {
    let id = 0;
    for (const req of requests) id = Number(await createForwardTest({ ruleId: Number(rule.id), userId: Number(rule.userId), hostId: req.fromHostId, batchId, message: JSON.stringify({ ...req, tunnelId: Number(tunnel.id), entryHostId: Number(tunnel.entryHostId), exitHostId: Number(tunnel.exitHostId), batchId }) }));
    appendPanelLog("info", `[SelfTest] rule=${rule.id} tunnel=${tunnel.id} batch=${batchId} queued segments=${requests.length}`);
    return { id, queued: requests.length, hostIds: [...new Set(requests.map((r) => Number(r.fromHostId)))] };
  });
}

export async function queueChainedRuleTunnelProbeBatch(rule: any, rootTunnel: any, plan: ResolvedRuleChainedPlan) {
  if (!plan.probes.length) throw new Error("隧道没有可测试的有效链路");
  const batchId = `rt-${randomUUID()}`, activeHostIds = new Set<number>();
  const queued = await withDatabaseTransaction(async () => {
    let id = 0;
    for (const p of plan.probes) {
      const payload = JSON.stringify({
        edgeKey: p.edgeKey, kind: p.kind, fromHostId: p.fromHostId, toHostId: p.toHostId, dispatchHostId: p.dispatchHostId, targetIp: p.targetIp, targetPort: p.targetPort, method: p.method,
        hopIndex: p.hopIndex, hopCount: p.hopCount, hopLabel: p.hopLabel, routeLabel: p.routeLabel, pathKeys: p.pathKeys,
        ...(p.dnatPassthrough ? { dnatPassthrough: true, nextEdgeKeys: p.nextEdgeKeys || [] } : {}), ...(p.downstreamRuleId ? { downstreamRuleId: p.downstreamRuleId } : {}),
        tunnelId: Number(p.probeTunnelId || rootTunnel.id), entryHostId: Number(rootTunnel.entryHostId), exitHostId: Number(rootTunnel.exitHostId), batchId,
      });
      const preFailed = typeof p.preFailedError === "string" && p.preFailedError.trim().length > 0;
      id = Number(await createForwardTest({ ruleId: Number(rule.id), userId: Number(rule.userId), hostId: p.dispatchHostId, batchId, requestMessage: payload, message: preFailed ? p.preFailedError!.trim() : payload, status: preFailed ? "failed" : "pending", listenOk: false, targetReachable: false, forwardOk: false }));
      if (!preFailed) activeHostIds.add(p.dispatchHostId);
    }
    appendPanelLog("info", `[SelfTest] rule=${rule.id} chained-tunnel=${rootTunnel.id} batch=${batchId} chainRules=${plan.chainItems.map((i) => i.ruleId).join("->")} queued segments=${plan.probes.length} activeHosts=${activeHostIds.size}`);
    return { id, queued: plan.probes.length, hostIds: Array.from(activeHostIds) };
  });
  if (!queued.hostIds.length) await settleRuleTunnelProbeBatch(batchId);
  return queued;
}

export async function settleRuleTunnelProbeBatch(batchId: string) {
  if (!batchId?.startsWith("rt-")) return false;
  return withDatabaseTransaction(async () => {
    const rows = await queryRaw<any>(`SELECT * FROM ${q("forward_tests")} WHERE ${q("batchId")} = ? ORDER BY ${q("id")}${getDatabaseKind() === "sqlite" ? "" : " FOR UPDATE"}`, [batchId]);
    if (!rows.length || rows.every(isProbeRowSettled)) return false;
    const result = buildRuleTunnelProbeResult(rows)!;
    if (result.status === "running") return false;
    if (!rawAffectedRows(await executeRaw(`UPDATE ${q("forward_tests")} SET ${q("batchSettled")} = ${boolLiteral(true)} WHERE ${q("batchId")} = ? AND ${q("batchSettled")} = ${boolLiteral(false)}`, [batchId]))) return false;
    await insertTcpingStat({ ruleId: Number(result.ruleId), hostId: Number(result.hostId), latencyMs: result.latencyMs, isTimeout: result.status !== "success" });
    clearRuleLatencyQueryCaches();
    const missing = [...new Set(rows.filter((r) => r.status === "timeout").map((r) => r.hostId))];
    appendPanelLog(result.status === "success" && !missing.length ? "info" : "warn", `[SelfTest] rule=${result.ruleId} batch=${batchId} completed segments=${rows.length} status=${result.status} latency=${result.latencyMs ?? "-"}ms unreportedHosts=${missing.join(",") || "-"}`);
    return true;
  });
}

export const recoverRuleTunnelProbeBatches = () => recoverUnsettledProbeBatches("rt-", settleRuleTunnelProbeBatch);
