import { z } from "zod";
import { createTableLayoutSchema, normalizeTableLayout, selectTableColumns, type TableColumn } from "./tableLayout";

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

export type RuleTableColumnId = typeof RULE_TABLE_COLUMNS[number]["id"];
export type RuleTableColumn = TableColumn<RuleTableColumnId>;
export const ruleTableLayoutSchema = createTableLayoutSchema(RULE_TABLE_COLUMNS.map((c) => c.id) as [RuleTableColumnId, ...RuleTableColumnId[]]);
export type RuleTableLayout = z.infer<typeof ruleTableLayoutSchema>;

export const defaultRuleTableLayout = (): RuleTableLayout => ({ order: RULE_TABLE_COLUMNS.map((c) => c.id), hidden: [], widths: {} });

const RETIRED = new Set(["groups"]);
function stripRetired(input: unknown): unknown {
  if (!input || typeof input !== "object" || Array.isArray(input)) return input;
  const r = input as Record<string, unknown>;
  if (Object.keys(r).some((k) => k !== "order" && k !== "hidden" && k !== "widths")) return input;
  const next: Record<string, unknown> = { ...r };
  if (Array.isArray(r.order)) next.order = r.order.filter((id) => !(typeof id === "string" && RETIRED.has(id)));
  if (Array.isArray(r.hidden)) next.hidden = r.hidden.filter((id) => !(typeof id === "string" && RETIRED.has(id)));
  if (r.widths && typeof r.widths === "object" && !Array.isArray(r.widths)) {
    next.widths = Object.fromEntries(Object.entries(r.widths as Record<string, unknown>).filter(([k]) => !RETIRED.has(k)));
  }
  return next;
}

export const normalizeRuleTableLayout = (input: unknown): RuleTableLayout =>
  normalizeTableLayout(input, RULE_TABLE_COLUMNS, ruleTableLayoutSchema, defaultRuleTableLayout, stripRetired);

export const ruleTableColumns = (layout: RuleTableLayout, isAdmin: boolean, includeHidden = false): RuleTableColumn[] =>
  selectTableColumns(RULE_TABLE_COLUMNS, layout, isAdmin, includeHidden);
