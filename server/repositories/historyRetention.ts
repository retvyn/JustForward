import { performance } from "node:perf_hooks";
import { executeRaw, getDatabaseKind, rawAffectedRows, registerDatabaseCloseHook } from "../dbRuntime";
import { quoteIdentifier as q } from "../dbCompat";
import { setBoundedMapValue } from "../boundedCache";

const BATCH_SIZE = 2_000, MAX_BATCHES = 25, BUDGET_MS = 2_000, MAX_WARNING_KEYS = 256;
const lastBudgetWarning = new Map<string, number>();
registerDatabaseCloseHook(() => lastBudgetWarning.clear());

export async function deleteExpiredHistoryRows(
  tableName: string,
  timeColumn: string,
  cutoff: number,
  options: { whereSql?: string; whereParams?: unknown[]; maxBatches?: number; maxDurationMs?: number; batchPauseMs?: number } = {},
) {
  if (!Number.isFinite(cutoff)) return 0;
  const pos = (v: number | undefined, fb: number) => Number.isFinite(v) && Number(v) >= 1 ? Math.floor(Number(v)) : fb;
  const maxBatches = pos(options.maxBatches, MAX_BATCHES), maxDurationMs = pos(options.maxDurationMs, BUDGET_MS);
  const pauseMs = options.batchPauseMs !== undefined && Number.isFinite(options.batchPauseMs) ? Math.min(1_000, Math.max(0, options.batchPauseMs)) : 25;
  const startedMono = performance.now(), prefix = options.whereSql ? `${options.whereSql} AND ` : "";
  const params = [...(options.whereParams || []), cutoff];
  const sel = `SELECT ${q("id")} FROM ${q(tableName)} WHERE ${prefix}${q(timeColumn)} < ? ORDER BY ${q(timeColumn)} ASC, ${q("id")} ASC LIMIT ${BATCH_SIZE}`;
  const idsSql = getDatabaseKind() === "mysql" ? `SELECT ${q("id")} FROM (${sel}) expired_history` : sel;
  for (let deleted = 0, batches = 0; ;) {
    const affected = rawAffectedRows(await executeRaw(`DELETE FROM ${q(tableName)} WHERE ${q("id")} IN (${idsSql})`, params));
    deleted += affected;
    if (affected < BATCH_SIZE) return deleted;
    const elapsedMs = performance.now() - startedMono;
    if (++batches >= maxBatches || elapsedMs >= maxDurationMs) {
      const key = `${tableName}.${timeColumn}`, monoNow = performance.now();
      const prevWarn = lastBudgetWarning.get(key) ?? -Infinity;
      if (monoNow - prevWarn >= 3_600_000) {
        setBoundedMapValue(lastBudgetWarning, key, monoNow, MAX_WARNING_KEYS);
        console.warn(`[HistoryCleanup] budget reached table=${tableName} deleted=${deleted} batches=${batches} durationMs=${Math.round(elapsedMs)}; remaining expired rows deferred to a later pass`);
      }
      return deleted;
    }
    if (pauseMs > 0) await new Promise<void>((r) => setTimeout(r, pauseMs));
  }
}
