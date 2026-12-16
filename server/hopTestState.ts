import { performance } from "node:perf_hooks";
import { registerDatabaseCloseHook } from "./dbRuntime";

export type HopTestResult = { success: boolean; latencyMs: number | null; message: string | null; hopLabel: string; routeLabel?: string | null; method?: "tcp" | "ping" | string | null; groupKey?: string | null; groupLabel?: string | null };
export type HopTestAggregate = { ownerId: number; success: boolean; latencyMs: number | null; message: string; details: HopTestResult[] };
export type HopTestLatencyMode = "sum" | "max" | "multi-source" | "remaining-path" | "multi-source-remaining-path";
type HopTestBatch = { ownerId: number; expected: number; createdMono: number; byTestId: Map<number, HopTestResult | null> };
type HopTestOptions = { successPrefix: string; failurePrefix: string; totalLabel?: string; latencyMode?: HopTestLatencyMode; successMode?: "all" | "any" | "multi-source" };

const batches = new Map<string, HopTestBatch>(), testToBatch = new Map<number, string>();
const BATCH_TTL_MS = 600_000, MAX_BATCHES = 4096, MAX_TESTS_PER_BATCH = 512;
let sweepTimer: ReturnType<typeof setInterval> | null = null;
const stopSweepTimer = () => { if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; } };
const ensureSweepTimer = () => {
  if (sweepTimer) return;
  sweepTimer = setInterval(() => cleanupBatches(), 60_000);
  sweepTimer.unref?.();
};
function deleteBatch(id: string) {
  const b = batches.get(id); if (!b) return;
  for (const tid of b.byTestId.keys()) if (testToBatch.get(tid) === id) testToBatch.delete(tid);
  batches.delete(id);
  if (batches.size === 0 && testToBatch.size === 0) stopSweepTimer();
}
function cleanupBatches(nowMono = performance.now()) {
  for (const [id, b] of batches) if (nowMono - b.createdMono > BATCH_TTL_MS) deleteBatch(id);
  while (batches.size >= MAX_BATCHES) { const o = batches.keys().next().value; if (o === undefined) break; deleteBatch(o); }
  if (batches.size === 0 && testToBatch.size === 0) stopSweepTimer();
}
export function clearHopTestState() { batches.clear(); testToBatch.clear(); stopSweepTimer(); }
export const getHopTestStateStats = () => ({ batches: batches.size, tests: testToBatch.size, sweepTimerActive: sweepTimer !== null });
registerDatabaseCloseHook(clearHopTestState);
export function createHopTestBatch(prefix: string, ownerId: number) {
  const nowMono = performance.now();
  cleanupBatches(nowMono);
  const safe = String(prefix || "hb").replace(/[^a-z0-9_-]/gi, "").slice(0, 16) || "hb";
  const batchId = `${safe}-${ownerId}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  batches.set(batchId, { ownerId, expected: 0, createdMono: nowMono, byTestId: new Map() });
  ensureSweepTimer();
  return batchId;
}
export function registerHopTest(batchId: string, testId: number) {
  const b = batches.get(batchId); if (!b || b.byTestId.size >= MAX_TESTS_PER_BATCH) return;
  const prevBatchId = testToBatch.get(testId);
  if (prevBatchId && prevBatchId !== batchId) batches.get(prevBatchId)?.byTestId.delete(testId);
  if (!b.byTestId.has(testId)) b.expected += 1;
  b.byTestId.set(testId, null); testToBatch.set(testId, batchId);
}
const cleanLabel = (v: unknown) => String(v || "").replace(/^第\s*\d+\s*跳\s*/, "").replace(/\s+/g, " ").trim();
function parseEndpoints(d: HopTestResult, i: number) {
  const parts = String(d.routeLabel || "").replace(/\s+/g, " ").trim().split(/\s*(?:->|→)\s*/).filter(Boolean);
  if (parts.length >= 2) return { from: cleanLabel(parts[0]), to: cleanLabel(parts.slice(1).join(" -> ")) };
  const m = String(d.hopLabel || "").replace(/\s+/g, " ").trim().match(/(?:(?:入口|出口)\s*)?(?:\d+\s*\/\s*\d+\s*)?(.+?)\s*->\s*(.+)$/);
  return m ? { from: cleanLabel(m[1]), to: cleanLabel(m[2]) } : { from: i === 0 ? "入口" : `节点 ${i + 1}`, to: `节点 ${i + 2}` };
}
function multiSourceInit(details: HopTestResult[]) {
  if (details.length < 2) return null;
  const firstTo = parseEndpoints(details[0], 0).to; if (!firstTo) return null;
  const idx: number[] = []; for (let i = 0; i < details.length; i += 1) { if (details[i].groupKey || parseEndpoints(details[i], i).to !== firstTo) break; idx.push(i); }
  return idx.length >= 2 && new Set(idx.map((i) => parseEndpoints(details[i], i).from).filter(Boolean)).size >= 2 ? idx : null;
}
function remainingPathDetails(details: HopTestResult[], multi: boolean) {
  const init = multi ? multiSourceInit(details) : null;
  if (details.length < 2 || (multi && !init)) return details;
  const sharedStart = init?.length || 0, ok = (d: HopTestResult) => d.success && Number.isFinite(Number(d.latencyMs));
  if (!(multi ? init!.some((i) => ok(details[i])) && details.slice(sharedStart).every(ok) : details.every(ok))) return details;
  const cum = details.map((d) => Math.max(0, Number(d.latencyMs) || 0)), firstShared = sharedStart < cum.length ? cum[sharedStart] : 0;
  return details.map((d, i) => ({ ...d, latencyMs: !d.success ? null : init?.includes(i) ? Math.max(0, cum[i] - firstShared) : i === details.length - 1 ? cum[i] : Math.max(0, cum[i] - cum[i + 1]) }));
}
export function recordHopTestResult(testId: number, result: HopTestResult, options: HopTestOptions): HopTestAggregate | null {
  const batchId = testToBatch.get(testId); if (!batchId) return null;
  const batch = batches.get(batchId); if (!batch) { testToBatch.delete(testId); return null; }
  if (!batch.byTestId.has(testId)) return null;
  batch.byTestId.set(testId, result); testToBatch.delete(testId);
  const values = Array.from(batch.byTestId.values()); if (!values.every((v) => v !== null)) return null;
  deleteBatch(batchId); if (batches.size > MAX_BATCHES / 2) cleanupBatches();
  return aggregateHopTestResults(batch.ownerId, values as HopTestResult[], options);
}
export function aggregateHopTestResults(ownerId: number, rawDetails: HopTestResult[], options: HopTestOptions): HopTestAggregate {
  const multiRem = options.latencyMode === "multi-source-remaining-path", mode = multiRem ? "multi-source" : options.successMode;
  const isOk = (list: HopTestResult[]) => {
    if (mode === "any") return list.some((v) => v.success);
    if (mode !== "multi-source") return list.every((v) => v.success);
    const init = multiSourceInit(list); return !init ? list.every((d) => d.success) : init.some((i) => list[i].success) && list.slice(init.length).every((d) => d.success);
  };
  const details = isOk(rawDetails) && (options.latencyMode === "remaining-path" || multiRem) ? remainingPathDetails(rawDetails, multiRem) : rawDetails;
  const okDetails = details.filter((v) => v.success), verified = isOk(details), latDetails = mode === "any" ? okDetails : details;
  const lats = latDetails.map((v) => Number(v.latencyMs) || 0), sum = lats.reduce((s, v) => s + v, 0);
  const initLat = options.latencyMode === "multi-source" ? multiSourceInit(latDetails) : null;
  const initRaw = multiRem ? multiSourceInit(rawDetails) : null;
  const totalLatency = !verified ? null
    : options.latencyMode === "max" ? lats.reduce((m, v) => Math.max(m, v), 0)
    : options.latencyMode === "multi-source" ? (initLat ? Math.max(...initLat.map((i) => lats[i] || 0)) + lats.slice(initLat.length).reduce((s, v) => s + v, 0) : sum)
    : options.latencyMode === "remaining-path" || multiRem ? (initRaw ? initRaw.map((i) => rawDetails[i]).filter((d) => d?.success) : rawDetails.slice(0, 1)).reduce((m, d) => Math.max(m, Number(d?.latencyMs) || 0), 0) : sum;
  const lines = details.map((v) => `${String(v.routeLabel || v.hopLabel || "未知链路").trim()} ${v.success ? "成功" : "失败"}${v.success && v.latencyMs !== null ? ` ${v.latencyMs}ms` : ""}${!v.success && v.message ? `：${v.message}` : ""}`);
  const msEntries = mode === "multi-source" ? multiSourceInit(details) : null;
  const avail = msEntries ? `${msEntries.filter((i) => details[i].success).length}/${msEntries.length} 个入口可用` : okDetails.length === details.length ? `${details.length} 跳` : `${okDetails.length}/${details.length} 路可用`;
  return { ownerId, success: verified, latencyMs: totalLatency, message: verified ? `${options.successPrefix}，${options.totalLabel || "总延迟"} ${totalLatency}ms（${avail}）` : `${options.failurePrefix}：${lines.join("；")}`, details };
}
