import { isProbeRowPending, parseJsonObject, probeRowOutcomeMessage, structuredLinkTestMessage } from "./linkTestMessages";

export function buildPortEntrySelfTestResult(rows: any[]) {
  if (!rows.length) return undefined;
  const details = rows.map((row) => {
    const req = parseJsonObject(row.requestMessage), success = row.status === "success" && Number(row.latencyMs) > 0;
    return {
      ...req, fromHostId: Number(row.hostId), routeLabel: `${req.sourceLabel} -> ${req.targetLabel}`, hopIndex: 0, hopCount: 1,
      pending: isProbeRowPending(row), success, latencyMs: success ? Number(row.latencyMs) : null, message: probeRowOutcomeMessage(row),
    };
  });
  const pending = details.some((d) => d.pending), available = details.filter((d) => d.success);
  const totalLatencyMs = available.length ? Math.max(...available.map((d) => Number(d.latencyMs || 0))) : null;
  return {
    ...rows[rows.length - 1], status: pending ? "running" : available.length ? "success" : rows.some((r) => r.status === "timeout") ? "timeout" : "failed",
    latencyMs: totalLatencyMs, listenOk: available.length > 0, targetReachable: available.length > 0, forwardOk: available.length > 0,
    message: structuredLinkTestMessage({
      kind: "port-entry-summary", groupId: details[0].groupId, details, totalLatencyMs,
      message: pending ? `入口探测中：${details.filter((d) => !d.pending).length}/${details.length}` : `入口探测完成：${available.length}/${details.length} 个入口可用`,
    }),
  };
}
