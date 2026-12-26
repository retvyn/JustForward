import { AsyncLocalStorage } from "node:async_hooks";
import { createHash, randomUUID } from "node:crypto";
import { performance } from "node:perf_hooks";
import { sql } from "drizzle-orm";
import { afterDatabaseCommit, boolLiteral, epochSeconds, executeRaw, getDatabaseKind, getDb, insertAndGetId, isDatabaseTransactionActive, queryRaw, quoteIdentifier as q, rawAffectedRows, registerDatabaseCloseHook, sqlBool, withDatabaseTransaction } from "../dbRuntime";
import { setBoundedMapValue } from "../boundedCache";
import { bumpTopologyEpoch, bumpTopologyEpochs, invalidateAgentStableHeartbeatPlan } from "../agentHeartbeatGate";

export { epochSeconds, sqlBool };
export const nowSec = () => Math.floor(Date.now() / 1000);
export const posInt = (v: unknown) => { const n = Math.floor(Number(v) || 0); return Number.isFinite(n) && n > 0 ? n : 0; };
export const clampPositiveInt = (v: unknown, fb: number, max: number) => { const n = Math.floor(Number(v)); return !Number.isFinite(n) || n < 1 ? fb : Math.min(n, max); };
export async function requireDb() { const db = await getDb(); if (!db) throw new Error("Database not available"); return db; }
export function touchTopology(hostId?: number) { bumpTopologyEpoch(hostId); if (isDatabaseTransactionActive()) void afterDatabaseCommit(() => { bumpTopologyEpoch(hostId); }); }
export function touchHostsTopology(hostIds: Iterable<number>) { const ids = uniquePositiveIds(hostIds); if (!ids.length) { touchTopology(); return; } bumpTopologyEpochs(ids); if (isDatabaseTransactionActive()) void afterDatabaseCommit(() => { bumpTopologyEpochs(ids); }); }
export function uniquePositiveIds(values: Iterable<unknown> | null | undefined): number[] { const s = new Set<number>(); if (values) for (const v of values) { const id = Number(v); if (Number.isInteger(id) && id > 0) s.add(id); } return Array.from(s); }
export function parseOrderedIds(ids: readonly unknown[]): number[] { const o = ids.map((id) => Math.floor(Number(id))).filter((id) => Number.isInteger(id) && id > 0); if (!o.length || new Set(o).size !== o.length) throw new Error("排序数据无效"); return o; }
export async function writeSortOrder(table: string, orderedIds: readonly number[], startIndex = 0, opts?: { touch?: boolean; updatedAt?: boolean }) {
  const base = Math.max(0, Math.floor(Number(startIndex) || 0)), now = nowSec();
  await withDatabaseTransaction(async () => {
    const sqlText = opts?.updatedAt ? `UPDATE ${q(table)} SET ${q("sortOrder")} = ?, ${q("updatedAt")} = ? WHERE ${q("id")} = ?` : `UPDATE ${q(table)} SET ${q("sortOrder")} = ? WHERE ${q("id")} = ?`;
    for (const [i, id] of orderedIds.entries()) await executeRaw(sqlText, opts?.updatedAt ? [base + i, now, id] : [base + i, id]);
    if (opts?.touch) touchTopology();
  });
}
export const sortByOrderAndCreatedAt = <T extends { sortOrder?: unknown; createdAt?: unknown; id?: unknown }>(rows: T[]) => rows.sort((a, b) => (Number(a.sortOrder || 0) - Number(b.sortOrder || 0)) || (rowDate(b.createdAt).getTime() - rowDate(a.createdAt).getTime()) || (Number(b.id || 0) - Number(a.id || 0)));
export function inChunks<T>(items: readonly T[], size = 500): T[][] { const safe = Math.max(1, Math.floor(Number(size)) || 1), out: T[][] = []; for (let i = 0; i < items.length; i += safe) out.push(items.slice(i, i + safe)); return out; }
export const sqlPlaceholders = (count: number) => Array.from({ length: count }, () => "?").join(",");
export function rowBool(v: unknown, fb = false) { if (v === undefined || v === null || v === "") return fb; if (typeof v === "boolean") return v; if (typeof v === "number") return v === 1; const s = String(v).trim().toLowerCase(); return s === "1" || s === "true"; }
export function rowDate(v: unknown): Date {
  if (v instanceof Date) return Number.isFinite(v.getTime()) ? v : new Date(0);
  if (v === undefined || v === null || v === "") return new Date(0);
  if (typeof v === "number") return Number.isFinite(v) ? new Date(Math.abs(v) >= 1e12 ? v : v * 1000) : new Date(0);
  const s = String(v).trim(); if (!s) return new Date(0); const n = Number(s); if (Number.isFinite(n)) return new Date(Math.abs(n) >= 1e12 ? n : n * 1000);
  const ms = Date.parse(s); return Number.isFinite(ms) ? new Date(ms) : new Date(0);
}
export const optDate = (v: unknown) => { const d = rowDate(v); return d.getTime() > 0 ? d : null; };
export const rowEpochSec = (v: unknown) => Math.floor(rowDate(v).getTime() / 1000);
export const likePattern = (t: string) => `%${t.replace(/!/g, "!!").replace(/%/g, "!%").replace(/_/g, "!_")}%`;
export const searchTokens = (raw: unknown) => String(raw || "").trim().toLowerCase().split(/\s+/).filter(Boolean);
export const validInt32Token = (t: string) => { const n = /^\d+$/.test(t) ? Number(t) : 0; return Number.isSafeInteger(n) && n > 0 && n <= 2_147_483_647 ? n : 0; };
export const likeExpr = (col: any, pattern: string) => sql`LOWER(COALESCE(${col}, '')) LIKE ${pattern} ESCAPE '!'`;
export function probeCountSql(alias: string) {
  const cnt = `CASE WHEN ${alias}.${q("probeCount")} BETWEEN 1 AND 1024 THEN ${alias}.${q("probeCount")} ELSE 1 END`;
  return { cnt, succ: `CASE WHEN ${alias}.${q("isTimeout")} = ${boolLiteral(true)} AND COALESCE(${alias}.${q("probeSuccesses")}, 0) <= 0 THEN 0 WHEN ${alias}.${q("probeSuccesses")} > 0 THEN CASE WHEN ${alias}.${q("probeSuccesses")} > (${cnt}) THEN (${cnt}) ELSE ${alias}.${q("probeSuccesses")} END WHEN ${alias}.${q("isTimeout")} = ${boolLiteral(true)} THEN 0 ELSE (${cnt}) END` };
}
export function groupByNum<T>(rows: readonly T[], keyOf: (row: T) => number) { const m = new Map<number, T[]>(); for (const r of rows) { const k = keyOf(r); if (k > 0) { const l = m.get(k); if (l) l.push(r); else m.set(k, [r]); } } return m; }
export async function chunkedQuery<T, R>(items: readonly T[], run: (chunk: T[]) => Promise<R[]>, size = 400): Promise<R[]> { const out: R[] = []; for (const ch of inChunks(items, size)) out.push(...await run(ch)); return out; }
export async function bulkInsertRows(table: string, columns: readonly string[], rows: any[][], suffix = "", batchSize = 64) {
  if (!rows.length) return;
  const ph = `(${sqlPlaceholders(columns.length)})`, head = `INSERT INTO ${q(table)} (${columns.map(q).join(", ")}) VALUES `;
  for (const batch of inChunks(rows, batchSize)) await executeRaw(`${head}${batch.map(() => ph).join(", ")}${suffix}`, batch.flat());
}
export async function upsertCounterRows(spec: { table: string; columns: string[]; keys: string[]; add: string[]; replace: string[]; rows: any[][]; batchSize?: number }) {
  if (!spec.rows.length) return;
  const kind = getDatabaseKind();
  if (kind === "mysql") { await writeMysqlTrafficCounters(spec, { query: queryRaw, execute: executeRaw }); return; }
  const ex = kind === "postgresql" ? "EXCLUDED" : "excluded", cur = (c: string) => (kind === "postgresql" ? `${q(spec.table)}.${q(c)}` : q(c));
  const sets = [...spec.replace.map((c) => `${q(c)} = ${ex}.${q(c)}`), ...spec.add.map((c) => `${q(c)} = ${cur(c)} + ${ex}.${q(c)}`)];
  await bulkInsertRows(spec.table, spec.columns, spec.rows, ` ON CONFLICT (${spec.keys.map(q).join(", ")}) DO UPDATE SET ${sets.join(", ")}`, spec.batchSize ?? 64);
}
type CounterCell = number | string;
export async function writeMysqlTrafficCounters(batch: { table: string; columns: string[]; keys: string[]; rows: CounterCell[][]; add: string[]; replace: string[] }, database: { query: (sql: string, params: CounterCell[]) => Promise<Array<Record<string, CounterCell>>>; execute: (sql: string, params: CounterCell[]) => Promise<unknown> }) {
  const mq = (n: string) => `\`${n}\``, idx = (n: string) => batch.columns.indexOf(n), keyIdx = batch.keys.map(idx), keyOf = (r: CounterCell[]) => JSON.stringify(keyIdx.map((i) => String(r[i])));
  const sorted = [...batch.rows].sort((a, b) => { for (const i of keyIdx) if (a[i] !== b[i]) return typeof a[i] === "number" && typeof b[i] === "number" ? Number(a[i]) - Number(b[i]) : String(a[i]) < String(b[i]) ? -1 : 1; return 0; });
  for (const rows of inChunks(sorted, 64)) {
    const existing = await database.query(`SELECT ${["id", ...batch.keys].map(mq).join(",")} FROM ${mq(batch.table)} WHERE (${batch.keys.map(mq).join(",")}) IN (${rows.map(() => `(${batch.keys.map(() => "?").join(",")})`).join(",")})`, rows.flatMap((r) => keyIdx.map((i) => r[i])));
    const ids = new Map(existing.map((r) => [JSON.stringify(batch.keys.map((k) => String(r[k]))), Number(r.id)]));
    const updates = rows.filter((r) => ids.has(keyOf(r))).sort((a, b) => ids.get(keyOf(a))! - ids.get(keyOf(b))!);
    if (updates.length) {
      const params: CounterCell[] = [];
      const sets = [...batch.add, ...batch.replace].map((col) => { const cases = updates.map((r) => { params.push(ids.get(keyOf(r))!, r[idx(col)]); return "WHEN ? THEN ?"; }).join(" "); return `${mq(col)} = ${batch.add.includes(col) ? `${mq(col)} + ` : ""}CASE ${mq("id")} ${cases} ELSE ${batch.add.includes(col) ? "0" : mq(col)} END`; });
      params.push(...updates.map((r) => ids.get(keyOf(r))!));
      await database.execute(`UPDATE ${mq(batch.table)} SET ${sets.join(",")} WHERE ${mq("id")} IN (${updates.map(() => "?").join(",")})`, params);
    }
    const inserts = rows.filter((r) => !ids.has(keyOf(r)));
    if (inserts.length) await database.execute(`INSERT INTO ${mq(batch.table)} (${batch.columns.map(mq).join(",")}) VALUES ${inserts.map(() => `(${batch.columns.map(() => "?").join(",")})`).join(",")} ON DUPLICATE KEY UPDATE ${[...batch.add, ...batch.replace].map((c) => `${mq(c)} = ${batch.add.includes(c) ? `${mq(c)} + ` : ""}VALUES(${mq(c)})`).join(",")}`, inserts.flat());
  }
}
const RETENTION_BATCH = 2_000, lastBudgetWarn = new Map<string, number>();
registerDatabaseCloseHook(() => lastBudgetWarn.clear());
export async function deleteExpiredHistoryRows(tableName: string, timeColumn: string, cutoff: number, options: { whereSql?: string; whereParams?: unknown[]; maxBatches?: number; maxDurationMs?: number; batchPauseMs?: number } = {}) {
  if (!Number.isFinite(cutoff)) return 0;
  const pos = (v: number | undefined, fb: number) => Number.isFinite(v) && Number(v) >= 1 ? Math.floor(Number(v)) : fb;
  const maxB = pos(options.maxBatches, 25), maxD = pos(options.maxDurationMs, 2_000), pause = options.batchPauseMs !== undefined && Number.isFinite(options.batchPauseMs) ? Math.min(1_000, Math.max(0, options.batchPauseMs)) : 25;
  const t0 = performance.now(), params = [...(options.whereParams || []), cutoff];
  const sel = `SELECT ${q("id")} FROM ${q(tableName)} WHERE ${options.whereSql ? `${options.whereSql} AND ` : ""}${q(timeColumn)} < ? ORDER BY ${q(timeColumn)} ASC, ${q("id")} ASC LIMIT ${RETENTION_BATCH}`;
  const idsSql = getDatabaseKind() === "mysql" ? `SELECT ${q("id")} FROM (${sel}) expired_history` : sel;
  for (let deleted = 0, batches = 0; ;) {
    const affected = rawAffectedRows(await executeRaw(`DELETE FROM ${q(tableName)} WHERE ${q("id")} IN (${idsSql})`, params));
    deleted += affected; if (affected < RETENTION_BATCH) return deleted;
    const elapsedMs = performance.now() - t0;
    if (++batches >= maxB || elapsedMs >= maxD) {
      const k = `${tableName}.${timeColumn}`, mono = performance.now();
      if (mono - (lastBudgetWarn.get(k) ?? -Infinity) >= 3_600_000) { setBoundedMapValue(lastBudgetWarn, k, mono, 256); console.warn(`[HistoryCleanup] budget reached table=${tableName} deleted=${deleted} batches=${batches} durationMs=${Math.round(elapsedMs)}; remaining expired rows deferred to a later pass`); }
      return deleted;
    }
    if (pause > 0) await new Promise<void>((r) => setTimeout(r, pause));
  }
}
export type ConfigAuditContext = { actorUserId?: number | null; actorName?: string | null; source: string; requestId?: string | null; requestPath?: string | null };
const auditCtx = new AsyncLocalStorage<ConfigAuditContext>(), SECRET_KEY = /(password|passwd|secret|token|private.?key|certificate|authorization|cookie|credential)/i;
const VOLATILE_KEYS = new Set(["createdAt", "updatedAt", "lastHeartbeat", "isOnline", "isRunning", "lastLatencyMs", "lastTestAt", "lastTestStatus", "lastTestMessage", "lastError", "trafficUsed", "lastDdnsValue", "lastDdnsAt", "lastDdnsError", "geoUpdatedAt", "mimicCheckedAt", "mimicMessage", "mimicStatus", "mimicRuntimeStatus", "mimicRuntimeMessage", "mimicRuntimeCheckedAt", "agentRecoveryStartedAt", "agentRecoveryCompletedAt", "agentRecoveryExpected", "agentRecoveryReady", "agentLastReceivedRevision", "agentLastAppliedRevision", "agentLastReceivedHash", "agentLastAppliedHash"]);
function normAudit(value: any, omitVolatile = false, mode: "redact" | "hash" | "plain" = "redact"): any {
  if (value === null || value === undefined) return null;
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "bigint") return value.toString();
  if (Array.isArray(value)) return value.map((i) => normAudit(i, omitVolatile, mode));
  if (typeof value !== "object") return value;
  const out: Record<string, any> = {};
  for (const k of Object.keys(value).sort()) {
    if (omitVolatile && VOLATILE_KEYS.has(k)) continue;
    out[k] = SECRET_KEY.test(k) && mode !== "plain" ? (mode === "redact" ? "[REDACTED]" : `sha256:${createHash("sha256").update(JSON.stringify(normAudit(value[k], false, "plain")) ?? "null").digest("hex")}`) : normAudit(value[k], omitVolatile, mode);
  }
  return out;
}
export const shouldAuditConfigPatch = (v: Record<string, any> | null | undefined) => !!v && Object.keys(v).some((k) => !VOLATILE_KEYS.has(k));
export const runWithConfigAuditContext = <T>(ctx: Partial<ConfigAuditContext>, cb: () => T): T => auditCtx.run({ source: ctx.source || "system", actorUserId: ctx.actorUserId || null, actorName: ctx.actorName || null, requestId: ctx.requestId || randomUUID(), requestPath: ctx.requestPath || null }, cb);
export async function recordConfigAuditEvent(input: { resourceType: "host" | "tunnel" | "forward_rule" | "runtime"; resourceId: number; hostId?: number | null; action: "create" | "update" | "delete" | "dispatch"; before?: any; after?: any; source?: string }) {
  const resourceId = Math.floor(Number(input.resourceId || 0)); if (resourceId <= 0) return 0;
  const l = normAudit(input.before || {}, true, "plain") as Record<string, any>, r = normAudit(input.after || {}, true, "plain") as Record<string, any>, diff: Record<string, { before: any; after: any }> = {};
  for (const k of Array.from(new Set([...Object.keys(l), ...Object.keys(r)])).sort()) {
    if (JSON.stringify(normAudit({ [k]: l[k] }, false, "hash")) !== JSON.stringify(normAudit({ [k]: r[k] }, false, "hash"))) diff[k] = { before: normAudit({ [k]: l[k] }, false, "redact")[k] ?? null, after: normAudit({ [k]: r[k] }, false, "redact")[k] ?? null };
  }
  if (input.action === "update" && !Object.keys(diff).length) return 0;
  const ctx = auditCtx.getStore(), useSp = getDatabaseKind() === "postgresql" && isDatabaseTransactionActive(), sp = useSp ? `jf_audit_${randomUUID().replace(/-/g, "")}` : "";
  try {
    if (useSp) await executeRaw(`SAVEPOINT ${sp}`);
    const rev = await insertAndGetId("config_audit_events", {
      resourceType: input.resourceType, resourceId, hostId: Number(input.hostId || 0) > 0 ? Number(input.hostId) : null, action: input.action,
      source: input.source || ctx?.source || "system", actorUserId: ctx?.actorUserId || null, actorName: ctx?.actorName || null, requestId: ctx?.requestId || null, requestPath: ctx?.requestPath || null,
      beforeJson: input.before === undefined ? null : JSON.stringify(normAudit(input.before, true, "redact")), afterJson: input.after === undefined ? null : JSON.stringify(normAudit(input.after, true, "redact")),
      diffJson: JSON.stringify(normAudit(diff)), configHash: createHash("sha256").update(JSON.stringify(normAudit(input.after, true, "hash"))).digest("hex"),
    });
    if (useSp) await executeRaw(`RELEASE SAVEPOINT ${sp}`);
    if (input.action !== "dispatch") { const hid = Number(input.hostId || 0); await afterDatabaseCommit(() => invalidateAgentStableHeartbeatPlan(hid > 0 ? hid : undefined)); }
    return rev;
  } catch (e) {
    if (useSp) { await executeRaw(`ROLLBACK TO SAVEPOINT ${sp}`).catch(() => undefined); await executeRaw(`RELEASE SAVEPOINT ${sp}`).catch(() => undefined); }
    console.warn(`[ConfigAudit] write failed resource=${input.resourceType}:${resourceId}: ${e instanceof Error ? e.message : String(e)}`);
    return 0;
  }
}
