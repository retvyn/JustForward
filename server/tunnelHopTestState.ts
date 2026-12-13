import { createHopTestBatch, recordHopTestResult, registerHopTest, type HopTestAggregate, type HopTestResult } from "./hopTestState";

export type TunnelHopResult = HopTestResult;
export const createTunnelHopBatch = (tunnelId: number) => createHopTestBatch("tb", tunnelId);
export const registerTunnelHopTest = (batchId: string, testId: number) => { registerHopTest(batchId, testId); };

export function recordTunnelHopTestResult(
  testId: number, result: TunnelHopResult,
  options?: { successPrefix?: string; failurePrefix?: string; totalLabel?: string; latencyMode?: "sum" | "max" | "multi-source" },
): null | (Omit<HopTestAggregate, "ownerId"> & { tunnelId: number }) {
  const agg = recordHopTestResult(testId, result, {
    successPrefix: options?.successPrefix || "多级隧道逐跳测试成功",
    failurePrefix: options?.failurePrefix || "多级隧道逐跳测试失败",
    totalLabel: options?.totalLabel, latencyMode: options?.latencyMode,
    successMode: options?.latencyMode === "max" ? "any" : options?.latencyMode === "multi-source" ? "multi-source" : "all",
  });
  return agg ? { tunnelId: agg.ownerId, success: agg.success, latencyMs: agg.latencyMs, message: agg.message, details: agg.details } : null;
}
