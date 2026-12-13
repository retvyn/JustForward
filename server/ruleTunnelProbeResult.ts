import { aggregateManualTunnelProbes, isProbeRowPending, parseJsonObject, probeRowOutcomeMessage, structuredLinkTestMessage } from "./linkTestMessages";

export function buildRuleTunnelProbeResult(rows: any[]) {
  if (!rows.length) return undefined;
  const details = rows.map((row) => {
    const req = parseJsonObject(row.requestMessage), success = row.status === "success" && Number(row.latencyMs) > 0;
    const rawLatencyMs = success ? Number(row.latencyMs) : null;
    return { ...req, ...(Object.prototype.hasOwnProperty.call(req, "fromHostId") ? { fromHostId: req.fromHostId } : {}), pending: isProbeRowPending(row), success, latencyMs: rawLatencyMs, rawLatencyMs, message: probeRowOutcomeMessage(row) };
  });
  const byKey = new Map<string, (typeof details)[number]>();
  for (const d of details) { const k = typeof d.edgeKey === "string" ? d.edgeKey : ""; if (k && !byKey.has(k)) byKey.set(k, d); }
  const cumByKey = new Map<string, number | null>();
  const getCum = (edgeKey: string, visiting: Set<string>): number | null => {
    if (!edgeKey || visiting.has(edgeKey)) return null;
    if (cumByKey.has(edgeKey)) return cumByKey.get(edgeKey) ?? null;
    const d = byKey.get(edgeKey); if (!d) return null;
    const raw = typeof d.rawLatencyMs === "number" && Number.isFinite(d.rawLatencyMs) ? d.rawLatencyMs : null;
    if (!d.success || raw === null) { cumByKey.set(edgeKey, null); return null; }
    visiting.add(edgeKey);
    if (d.dnatPassthrough === true && Array.isArray(d.nextEdgeKeys) && d.nextEdgeKeys.length) {
      const ds = d.nextEdgeKeys.map((k: unknown) => (typeof k === "string" ? getCum(k, visiting) : null)).filter((v: number | null): v is number => typeof v === "number" && Number.isFinite(v));
      if (ds.length) d.latencyMs = Math.max(0, raw - Math.max(...ds));
    }
    visiting.delete(edgeKey);
    cumByKey.set(edgeKey, raw);
    return raw;
  };
  for (const d of details) { if (typeof d.edgeKey === "string" && d.edgeKey) getCum(d.edgeKey, new Set()); delete (d as any).rawLatencyMs; }

  const pending = details.some((d) => d.pending), summary = aggregateManualTunnelProbes(details), completed = details.filter((d) => !d.pending).length;
  const status = pending ? "running" : summary.success ? "success" : rows.some((r) => r.status === "timeout") ? "timeout" : "failed";
  return {
    ...rows[rows.length - 1], status, latencyMs: summary.latencyMs, listenOk: summary.success, targetReachable: summary.success, forwardOk: summary.success,
    message: structuredLinkTestMessage({
      kind: "forward-via-tunnel", tunnelId: Number(details[0].tunnelId), totalLatencyMs: summary.latencyMs, details,
      message: pending ? `链路探测中：${completed}/${rows.length}` : summary.success ? `隧道整体链路测试成功（${summary.available}/${summary.total} 路可用）` : "隧道整体链路测试失败，请查看分段详情",
    }),
  };
}
