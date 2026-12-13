import { executeRaw, getDatabaseKind, rawAffectedRows } from "../dbRuntime";
import { quoteIdentifier as q } from "../dbCompat";

const BATCH_SIZE = 2_000, MAX_BATCHES = 25, BUDGET_MS = 2_000;
const lastBudgetWarning = new Map<string, number>();

export async function deleteExpiredHistoryRows(
  tableName: string,
  timeColumn: string,
  cutoff: number,
  options: { whereSql?: string; whereParams?: unknown[]; maxBatches?: number; maxDurationMs?: number; batchPauseMs?: number } = {},
) {
  const pos = (v: number | undefined, fb: number) => Number.isFinite(v) && Number(v) >= 1 ? Math.floor(Number(v)) : fb;
  const maxBatches = pos(options.maxBatches, MAX_BATCHES), maxDurationMs = pos(options.maxDurationMs, BUDGET_MS);
  const pauseMs = options.batchPauseMs !== undefined && Number.isFinite(options.batchPauseMs) ? Math.min(1_000, Math.max(0, options.batchPauseMs)) : 25;
  const startedAt = Date.now(), prefix = options.whereSql ? `${options.whereSql} AND ` : "";
  const params = [...(options.whereParams || []), cutoff];
  const sel = `SELECT ${q("id")} FROM ${q(tableName)} WHERE ${prefix}${q(timeColumn)} < ? ORDER BY ${q(timeColumn)} ASC, ${q("id")} ASC LIMIT ${BATCH_SIZE}`;
  const idsSql = getDatabaseKind() === "mysql" ? `SELECT ${q("id")} FROM (${sel}) expired_history` : sel;
  for (let deleted = 0, batches = 0; ;) {
    const affected = rawAffectedRows(await executeRaw(`DELETE FROM ${q(tableName)} WHERE ${q("id")} IN (${idsSql})`, params));
    deleted += affected;
    if (affected < BATCH_SIZE) return deleted;
    if (++batches >= maxBatches || Date.now() - startedAt >= maxDurationMs) {
      const key = `${tableName}.${timeColumn}`, now = Date.now();
      if (now - (lastBudgetWarning.get(key) ?? -Infinity) >= 3_600_000) {
        lastBudgetWarning.set(key, now);
        console.warn(`[HistoryCleanup] budget reached table=${tableName} deleted=${deleted} batches=${batches} durationMs=${now - startedAt}; remaining expired rows deferred to a later pass`);
      }
      return deleted;
    }
    await new Promise<void>((r) => setTimeout(r, pauseMs));
  }
}
