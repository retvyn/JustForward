import { z } from "zod";

export type TableColumn<Id extends string = string> = {
  id: Id; label: string; width: number; min: number; max: number;
  autoMax?: number; required?: boolean; adminOnly?: boolean;
};

export type TableLayout<Id extends string = string> = {
  order: Id[]; hidden: Id[]; widths: Partial<Record<Id, number>>;
};

export function createTableLayoutSchema<Id extends string>(ids: readonly [Id, ...Id[]]) {
  const columnId = z.enum(ids);
  return z.object({
    order: z.array(columnId).max(ids.length),
    hidden: z.array(columnId).max(ids.length),
    widths: z.partialRecord(columnId, z.number().int().min(48).max(1200)),
  }).strict();
}

export function normalizeTableLayout<Id extends string>(
  input: unknown,
  columns: readonly TableColumn<Id>[],
  schema: z.ZodType<TableLayout<Id>>,
  fallback: () => TableLayout<Id>,
  preprocess?: (raw: unknown) => unknown,
): TableLayout<Id> {
  if (typeof input === "string") {
    try { input = input.length <= 16_384 ? JSON.parse(input) : null; } catch { input = null; }
  }
  const parsed = schema.safeParse(preprocess ? preprocess(input) : input);
  if (!parsed.success) return fallback();
  const order = [...new Set([...parsed.data.order, ...columns.map((c) => c.id)])];
  const required = new Set<Id>(columns.filter((c) => c.required).map((c) => c.id));
  const widths: Partial<Record<Id, number>> = {};
  for (const col of columns) {
    const w = parsed.data.widths[col.id];
    if (w !== undefined) widths[col.id] = Math.max(col.min, Math.min(col.max, w));
  }
  return { order, hidden: [...new Set(parsed.data.hidden)].filter((id) => !required.has(id)), widths };
}

export function selectTableColumns<Id extends string>(
  columns: readonly TableColumn<Id>[],
  layout: TableLayout<Id>,
  isAdmin: boolean,
  includeHidden = false,
): TableColumn<Id>[] {
  const byId = new Map(columns.map((c) => [c.id, c]));
  const hidden = includeHidden ? null : new Set(layout.hidden);
  return layout.order.flatMap((id) => {
    const col = byId.get(id);
    return !col || (col.adminOnly && !isAdmin) || hidden?.has(id) ? [] : [{ ...col, width: layout.widths[id] ?? col.width }];
  });
}
