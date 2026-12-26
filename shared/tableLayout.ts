import { z } from "zod";

export type TableColumn<Id extends string = string> = {
  id: Id; label: string; width: number; min: number; max: number;
  autoMax?: number; required?: boolean; adminOnly?: boolean;
};
export type TableLayout<Id extends string = string> = { order: Id[]; hidden: Id[]; widths: Partial<Record<Id, number>> };

function createTableLayoutSchema<Id extends string>(ids: readonly [Id, ...Id[]]) {
  const columnId = z.enum(ids);
  return z.object({ order: z.array(columnId).max(ids.length), hidden: z.array(columnId).max(ids.length), widths: z.partialRecord(columnId, z.number().int().min(48).max(1200)) }).strict();
}
function normalizeTableLayout<Id extends string>(
  input: unknown, columns: readonly TableColumn<Id>[], schema: z.ZodType<TableLayout<Id>>, fallback: () => TableLayout<Id>, preprocess?: (raw: unknown) => unknown,
): TableLayout<Id> {
  if (typeof input === "string") { try { input = input.length <= 16_384 ? JSON.parse(input) : null; } catch { input = null; } }
  const parsed = schema.safeParse(preprocess ? preprocess(input) : input);
  if (!parsed.success) return fallback();
  const required = new Set<Id>(columns.filter((c) => c.required).map((c) => c.id)), widths: Partial<Record<Id, number>> = {};
  for (const c of columns) { const w = parsed.data.widths[c.id]; if (w !== undefined) widths[c.id] = Math.max(c.min, Math.min(c.max, w)); }
  return { order: [...new Set([...parsed.data.order, ...columns.map((c) => c.id)])], hidden: [...new Set(parsed.data.hidden)].filter((id) => !required.has(id)), widths };
}
function selectTableColumns<Id extends string>(columns: readonly TableColumn<Id>[], layout: TableLayout<Id>, isAdmin: boolean, includeHidden = false): TableColumn<Id>[] {
  const byId = new Map(columns.map((c) => [c.id, c])), hidden = includeHidden ? null : new Set(layout.hidden);
  return layout.order.flatMap((id) => { const c = byId.get(id); return !c || (c.adminOnly && !isAdmin) || hidden?.has(id) ? [] : [{ ...c, width: layout.widths[id] ?? c.width }]; });
}

export const HOST_TABLE_COLUMNS = [
  { id: "name", label: "设备名称", width: 216, min: 96, max: 1200, autoMax: 280, required: true },
  { id: "status", label: "状态", width: 84, min: 72, max: 300, autoMax: 120 },
  { id: "address", label: "主地址", width: 176, min: 96, max: 1200, autoMax: 260 },
  { id: "version", label: "Agent 版本", width: 132, min: 88, max: 1200, autoMax: 200 },
  { id: "uptime", label: "运行时间", width: 120, min: 84, max: 1200, autoMax: 180 },
  { id: "cpu", label: "CPU", width: 116, min: 84, max: 400, autoMax: 160 },
  { id: "memory", label: "内存", width: 116, min: 84, max: 400, autoMax: 160 },
  { id: "total", label: "累计流量", width: 132, min: 96, max: 1200, autoMax: 200 },
  { id: "network", label: "实时网络", width: 132, min: 96, max: 1200, autoMax: 200 },
  { id: "actions", label: "操作", width: 124, min: 100, max: 600, autoMax: 200, required: true },
] as const;
export type HostTableColumnId = (typeof HOST_TABLE_COLUMNS)[number]["id"];
export type HostTableColumn = TableColumn<HostTableColumnId>;
export const hostTableLayoutSchema = createTableLayoutSchema(HOST_TABLE_COLUMNS.map((c) => c.id) as [HostTableColumnId, ...HostTableColumnId[]]);
export type HostTableLayout = z.infer<typeof hostTableLayoutSchema>;
export const defaultHostTableLayout = (): HostTableLayout => ({ order: HOST_TABLE_COLUMNS.map((c) => c.id), hidden: ["uptime"], widths: {} });
export const normalizeHostTableLayout = (input: unknown): HostTableLayout => normalizeTableLayout(input, HOST_TABLE_COLUMNS, hostTableLayoutSchema, defaultHostTableLayout);
export const hostTableColumns = (layout: HostTableLayout, includeHidden = false): HostTableColumn[] => selectTableColumns(HOST_TABLE_COLUMNS, layout, true, includeHidden);

export const RULE_TABLE_COLUMNS = [
  { id: "status", label: "状态", width: 92, min: 76, max: 120 },
  { id: "name", label: "规则", width: 180, min: 80, max: 1200, autoMax: 280, required: true },
  { id: "owner", label: "用户", width: 120, min: 72, max: 1200, autoMax: 180, adminOnly: true },
  { id: "resource", label: "所属资源", width: 160, min: 80, max: 1200, autoMax: 240 },
  { id: "entry", label: "转发入口", width: 340, min: 140, max: 1200, autoMax: 400 },
  { id: "exit", label: "转发出口", width: 240, min: 96, max: 1200, autoMax: 320 },
  { id: "route", label: "链路", width: 220, min: 96, max: 1200, autoMax: 320 },
  { id: "protocol", label: "协议", width: 96, min: 64, max: 300, autoMax: 140 },
  { id: "total", label: "累计", width: 150, min: 80, max: 1200, autoMax: 200 },
  { id: "quota", label: "规则额度", width: 200, min: 96, max: 1200, autoMax: 260 },
  { id: "daily", label: "24H", width: 130, min: 80, max: 1200, autoMax: 180 },
  { id: "latency", label: "链路延迟", width: 120, min: 84, max: 1200, autoMax: 160 },
  { id: "enabled", label: "开关", width: 70, min: 64, max: 160, autoMax: 100 },
  { id: "actions", label: "操作", width: 210, min: 180, max: 1200, autoMax: 240, required: true },
] as const;
export type RuleTableColumnId = (typeof RULE_TABLE_COLUMNS)[number]["id"];
export type RuleTableColumn = TableColumn<RuleTableColumnId>;
export const ruleTableLayoutSchema = createTableLayoutSchema(RULE_TABLE_COLUMNS.map((c) => c.id) as [RuleTableColumnId, ...RuleTableColumnId[]]);
export type RuleTableLayout = z.infer<typeof ruleTableLayoutSchema>;
export const defaultRuleTableLayout = (): RuleTableLayout => ({ order: RULE_TABLE_COLUMNS.map((c) => c.id), hidden: [], widths: {} });

const RETIRED_RULE_COLS = new Set(["groups"]);
function stripRetiredRuleCols(input: unknown): unknown {
  if (!input || typeof input !== "object" || Array.isArray(input)) return input;
  const r = input as Record<string, unknown>;
  if (Object.keys(r).some((k) => k !== "order" && k !== "hidden" && k !== "widths")) return input;
  const clean = (v: unknown) => (Array.isArray(v) ? v.filter((id) => !(typeof id === "string" && RETIRED_RULE_COLS.has(id))) : v);
  const widths = r.widths && typeof r.widths === "object" && !Array.isArray(r.widths) ? Object.fromEntries(Object.entries(r.widths as Record<string, unknown>).filter(([k]) => !RETIRED_RULE_COLS.has(k))) : r.widths;
  return { ...r, order: clean(r.order), hidden: clean(r.hidden), widths };
}
export const normalizeRuleTableLayout = (input: unknown): RuleTableLayout => normalizeTableLayout(input, RULE_TABLE_COLUMNS, ruleTableLayoutSchema, defaultRuleTableLayout, stripRetiredRuleCols);
export const ruleTableColumns = (layout: RuleTableLayout, isAdmin: boolean, includeHidden = false): RuleTableColumn[] => selectTableColumns(RULE_TABLE_COLUMNS, layout, isAdmin, includeHidden);
