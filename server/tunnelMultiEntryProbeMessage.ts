import { normalizeLinkProbeMethod, type LinkProbeMethod } from "../shared/latencyProbe";
import { structuredLinkTestMessage } from "./linkTestMessages";
import { getTunnelMultiEntryHopDetails, tunnelMultiEntryProbeWarmingUp } from "./tunnelMultiEntryLatencyState";

export function tunnelMultiEntryProbeMessage(input: { tunnelId: number; expectedEntryHostIds: number[]; hopCount: number; generation: string; pathKey?: string; totalLatencyMs: number | null; method?: LinkProbeMethod }) {
  const samples = getTunnelMultiEntryHopDetails(input);
  if (!samples?.length) return null;
  const method = normalizeLinkProbeMethod(input.method || "tcp"), reported = new Set(samples.filter((s) => s.hopIndex === 0).map((s) => s.fromHostId));
  const missingEntryHostIds = [...new Set(input.expectedEntryHostIds)].filter((id) => !reported.has(id)), warmingUp = tunnelMultiEntryProbeWarmingUp(input);
  const firstTarget = samples.find((s) => s.hopIndex === 0)?.toHostId || samples.find((s) => s.hopIndex === 1)?.fromHostId;
  const details = samples.map((s) => ({ ...s, success: !s.isTimeout && Number(s.latencyMs) > 0, pending: false, message: s.isTimeout ? "隧道跳探测超时" : null, hopLabel: `${s.hopIndex + 1}/${s.hopCount} ${s.fromHostId}->${s.toHostId}`, method }));
  for (const hostId of missingEntryHostIds) details.push({
    fromHostId: hostId, toHostId: firstTarget || null, hopIndex: 0, hopCount: input.hopCount, latencyMs: null, isTimeout: false, recordedAt: 0,
    success: false, pending: warmingUp, message: warmingUp ? "等待探测结果" : "未收到探测结果", hopLabel: `1/${input.hopCount} ${hostId}->${firstTarget}`, method,
  });
  details.sort((a, b) => a.hopIndex - b.hopIndex || Number(a.fromHostId) - Number(b.fromHostId));
  return {
    missingEntryHostIds, warmingUp, sampleAgeMs: Date.now() - Math.min(...samples.map((s) => s.recordedAt)),
    message: structuredLinkTestMessage({ kind: "tunnel-entry-group-summary", tunnelId: input.tunnelId, details, totalLatencyMs: input.totalLatencyMs, message: missingEntryHostIds.length ? "部分入口尚未回报探测结果" : "多入口隧道探测结果" }),
  };
}
