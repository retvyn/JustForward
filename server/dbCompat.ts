import { sql, type SQL } from "drizzle-orm";
import { getDatabaseKind, quoteDbIdentifier } from "./dbRuntime";

export type RawSqlFragment = { sql: string; params: any[] };
export const quoteIdentifier = (id: string) => quoteDbIdentifier(id);
export const placeholders = (count: number) => Array.from({ length: Math.max(0, Math.floor(Number(count) || 0)) }, () => "?").join(", ");
export const inList = (values: unknown[]): RawSqlFragment => (values.length ? { sql: `(${placeholders(values.length)})`, params: [...values] } : { sql: "(NULL)", params: [] });
export const countAll = (alias = "count") => `COUNT(*) AS ${quoteIdentifier(alias)}`;
export const sqlCountAll = <T = number>() => sql<T>`COUNT(*)`;
export const sqlCountDistinct = <T = number>(column: SQL | any) => sql<T>`COUNT(DISTINCT ${column})`;
export const boolValue = (value: boolean) => (getDatabaseKind() === "postgresql" ? value : value ? 1 : 0);
export const boolLiteral = (value: boolean) => (getDatabaseKind() === "postgresql" ? (value ? "TRUE" : "FALSE") : (value ? "1" : "0"));
export const sqlBool = (value: boolean) => sql.raw(boolLiteral(value));
export const epochSeconds = (value: Date) => Math.floor(value.getTime() / 1000);
export const timeParam = (value: Date | number) => (value instanceof Date ? epochSeconds(value) : value);
export function limitOffset(limit?: number, offset?: number): RawSqlFragment {
  const params: any[] = [];
  let text = "";
  if (Number.isFinite(limit)) { text += " LIMIT ?"; params.push(Math.max(0, Math.floor(Number(limit)))); }
  if (Number.isFinite(offset)) { text += " OFFSET ?"; params.push(Math.max(0, Math.floor(Number(offset)))); }
  return { sql: text, params };
}
export const castInteger = (expr: string, kind = getDatabaseKind()) => (kind === "mysql" ? `CAST(${expr} AS SIGNED)` : kind === "postgresql" ? `CAST(${expr} AS BIGINT)` : `CAST(${expr} AS INTEGER)`);
export function bucketExpression(alias: string, column: string, bucketSeconds: number) {
  const col = `${alias}.${quoteIdentifier(column)}`;
  return `${castInteger(getDatabaseKind() === "sqlite" ? `(${col} / ${bucketSeconds})` : `FLOOR(${col} / ${bucketSeconds})`)} * ${bucketSeconds}`;
}
