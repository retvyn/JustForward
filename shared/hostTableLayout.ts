import { z } from "zod";
import { createTableLayoutSchema, normalizeTableLayout, selectTableColumns, type TableColumn } from "./tableLayout";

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

export type HostTableColumnId = typeof HOST_TABLE_COLUMNS[number]["id"];
export type HostTableColumn = TableColumn<HostTableColumnId>;
export const hostTableLayoutSchema = createTableLayoutSchema(HOST_TABLE_COLUMNS.map((c) => c.id) as [HostTableColumnId, ...HostTableColumnId[]]);
export type HostTableLayout = z.infer<typeof hostTableLayoutSchema>;

export const defaultHostTableLayout = (): HostTableLayout => ({ order: HOST_TABLE_COLUMNS.map((c) => c.id), hidden: ["uptime"], widths: {} });

export const normalizeHostTableLayout = (input: unknown): HostTableLayout =>
  normalizeTableLayout(input, HOST_TABLE_COLUMNS, hostTableLayoutSchema, defaultHostTableLayout);

export const hostTableColumns = (layout: HostTableLayout, includeHidden = false): HostTableColumn[] =>
  selectTableColumns(HOST_TABLE_COLUMNS, layout, true, includeHidden);
