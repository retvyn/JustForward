import { sql } from "drizzle-orm";
import { epochSeconds, quoteIdentifier as q, sqlBool } from "../dbCompat";
import { afterDatabaseCommit, executeRaw, getDatabaseKind, isDatabaseTransactionActive, queryRaw } from "../dbRuntime";
import { writeMysqlTrafficCounters } from "../mysqlTrafficCounters";
import { bumpTopologyEpoch } from "../topologyEpoch";

export { epochSeconds, sqlBool };

export const nowSec = () => Math.floor(Date.now() / 1000);
export const posInt = (v: unknown) => { const n = Math.floor(Number(v) || 0); return Number.isFinite(n) && n > 0 ? n : 0; };
export const clampPositiveInt = (v: unknown, fallback: number, max: number) => {
  const n = Math.floor(Number(v));
  return !Number.isFinite(n) || n < 1 ? fallback : Math.min(n, max);
};

export function touchTopology(hostId?: number) {
  bumpTopologyEpoch(hostId);
  if (isDatabaseTransactionActive()) void afterDatabaseCommit(() => { bumpTopologyEpoch(hostId); });
}

export function addMonthsClamped(date: Date, months: number): Date {
  const next = new Date(date.getTime()), day = next.getDate();
  next.setDate(1);
  next.setMonth(next.getMonth() + months);
  next.setDate(Math.min(day, new Date(next.getFullYear(), next.getMonth() + 1, 0).getDate()));
  return next;
}

export function uniquePositiveIds(values: Iterable<unknown> | null | undefined): number[] {
  const seen = new Set<number>();
  if (!values) return [];
  for (const v of values) { const id = Number(v); if (Number.isInteger(id) && id > 0) seen.add(id); }
  return Array.from(seen);
}

export function inChunks<T>(items: readonly T[], size = 500): T[][] {
  const safe = Math.max(1, Math.floor(Number(size)) || 1);
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += safe) out.push(items.slice(i, i + safe));
  return out;
}

export const sqlPlaceholders = (count: number) => Array.from({ length: count }, () => "?").join(",");

export function rowBool(value: unknown, fallback = false) {
  if (value === undefined || value === null || value === "") return fallback;
  if (typeof value === "boolean") return value;
  if (typeof value === "number") return value === 1;
  const s = String(value).trim().toLowerCase();
  return s === "1" || s === "true";
}

export function rowDate(value: unknown): Date {
  if (value instanceof Date) return Number.isFinite(value.getTime()) ? value : new Date(0);
  if (value === undefined || value === null || value === "") return new Date(0);
  if (typeof value === "number") return Number.isFinite(value) ? new Date(Math.abs(value) >= 1e12 ? value : value * 1000) : new Date(0);
  const s = String(value).trim();
  if (!s) return new Date(0);
  const n = Number(s);
  if (Number.isFinite(n)) return new Date(Math.abs(n) >= 1e12 ? n : n * 1000);
  const ms = Date.parse(s);
  return Number.isFinite(ms) ? new Date(ms) : new Date(0);
}
export const rowEpochSec = (value: unknown) => Math.floor(rowDate(value).getTime() / 1000);
export const escapeLike = (s: string) => s.replace(/!/g, "!!").replace(/%/g, "!%").replace(/_/g, "!_");
export const likePattern = (token: string) => `%${escapeLike(token)}%`;
export const searchTokens = (raw: unknown) => String(raw || "").trim().toLowerCase().split(/\s+/).filter(Boolean);
export const validInt32Token = (token: string) => {
  const n = /^\d+$/.test(token) ? Number(token) : 0;
  return Number.isSafeInteger(n) && n > 0 && n <= 2_147_483_647 ? n : 0;
};
export const likeExpr = (col: any, pattern: string) => sql`LOWER(COALESCE(${col}, '')) LIKE ${pattern} ESCAPE '!'`;

export function groupByNum<T>(rows: readonly T[], keyOf: (row: T) => number) {
  const map = new Map<number, T[]>();
  for (const row of rows) {
    const k = keyOf(row), list = map.get(k);
    if (list) list.push(row); else map.set(k, [row]);
  }
  return map;
}

export async function chunkedQuery<T, R>(items: readonly T[], run: (chunk: T[]) => Promise<R[]>, size = 400): Promise<R[]> {
  const out: R[] = [];
  for (const chunk of inChunks(items, size)) out.push(...await run(chunk));
  return out;
}

export async function bulkInsertRows(table: string, columns: readonly string[], rows: any[][], suffix = "", batchSize = 64) {
  if (!rows.length) return;
  const ph = `(${sqlPlaceholders(columns.length)})`;
  const head = `INSERT INTO ${q(table)} (${columns.map(q).join(", ")}) VALUES `;
  for (const batch of inChunks(rows, batchSize)) {
    await executeRaw(`${head}${batch.map(() => ph).join(", ")}${suffix}`, batch.flat());
  }
}

export async function upsertCounterRows(spec: {
  table: string; columns: string[]; keys: string[]; add: string[]; replace: string[]; rows: any[][]; batchSize?: number;
}) {
  if (!spec.rows.length) return;
  const kind = getDatabaseKind();
  if (kind === "mysql") {
    await writeMysqlTrafficCounters(spec, { query: queryRaw, execute: executeRaw });
    return;
  }
  const ex = kind === "postgresql" ? "EXCLUDED" : "excluded";
  const cur = (c: string) => (kind === "postgresql" ? `${q(spec.table)}.${q(c)}` : q(c));
  const sets = [
    ...spec.replace.map((c) => `${q(c)} = ${ex}.${q(c)}`),
    ...spec.add.map((c) => `${q(c)} = ${cur(c)} + ${ex}.${q(c)}`),
  ];
  await bulkInsertRows(spec.table, spec.columns, spec.rows, ` ON CONFLICT (${spec.keys.map(q).join(", ")}) DO UPDATE SET ${sets.join(", ")}`, spec.batchSize ?? 64);
}
