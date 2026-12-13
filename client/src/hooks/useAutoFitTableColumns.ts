import { useEffect, useLayoutEffect, useMemo, useState, type DependencyList, type RefObject } from "react";
import { useLanguage } from "@/i18n";
import type { TableColumn } from "@shared/tableLayout";

const useIsoLayoutEffect = typeof window !== "undefined" ? useLayoutEffect : useEffect;
export const AUTO_FIT_BREATHING_PX = 16;
export const AUTO_FIT_CHANGE_THRESHOLD_PX = 2;
const autoMax = (c: Pick<TableColumn, "max" | "autoMax">) => (c.autoMax !== undefined ? Math.min(c.max, c.autoMax) : c.max);

export function clampAutoFitWidth(measuredWidth: number, column: Pick<TableColumn, "width" | "max" | "autoMax">, breathingPx = AUTO_FIT_BREATHING_PX): number {
  return !Number.isFinite(measuredWidth) || measuredWidth <= 0 ? column.width : Math.min(autoMax(column), Math.max(column.width, Math.ceil(measuredWidth + breathingPx)));
}
export function resolveEffectiveColumns<T extends TableColumn<string>>(columns: readonly T[], userWidths: Partial<Record<string, number>>, autoWidths: Partial<Record<string, number>>): T[] {
  return columns.map((c) => {
    const u = userWidths[c.id], a = autoWidths[c.id];
    const w = u !== undefined ? Math.min(c.max, Math.max(c.min, Math.round(u))) : a !== undefined ? Math.min(autoMax(c), Math.max(c.width, Math.round(a))) : c.width;
    return w === c.width ? c : { ...c, width: w };
  });
}
export function mergeAutoFitWidths(previous: Record<string, number>, measured: Record<string, number>, columns: readonly Pick<TableColumn, "id" | "width">[], thresholdPx = AUTO_FIT_CHANGE_THRESHOLD_PX): Record<string, number> {
  const def = new Map(columns.map((c) => [c.id, c.width]));
  const changed = Object.entries(measured).some(([id, next]) => Math.abs(next - (previous[id] ?? def.get(id) ?? next)) > thresholdPx) || Object.keys(previous).some((id) => !(id in measured));
  return changed ? measured : previous;
}
export function measureTableAutoFitWidths<T extends TableColumn<string>>(table: HTMLTableElement, columns: readonly T[], userWidths: Partial<Record<string, number>>): Record<string, number> | null {
  const toMeasure = columns.filter((c) => userWidths[c.id] === undefined);
  if (!toMeasure.length) return {};
  const prevLayout = table.style.tableLayout, prevWidth = table.style.width, prevAttr = table.dataset.autofitMeasure;
  const cols = Array.from(table.querySelectorAll<HTMLTableColElement>("col[data-autofit-col]"));
  const prevColWidths = cols.map((el) => ({ el, width: el.style.width }));
  const measured: Record<string, number> = {};
  let anyPos = false;
  try {
    table.dataset.autofitMeasure = "1"; table.style.tableLayout = "auto"; table.style.width = "max-content";
    for (const el of cols) { const id = el.dataset.autofitCol; if (id) el.style.width = userWidths[id] !== undefined ? `${userWidths[id]}px` : "auto"; }
    for (const c of toMeasure) {
      const esc = typeof CSS !== "undefined" && typeof CSS.escape === "function" ? CSS.escape(c.id) : c.id.replace(/["\\]/g, "\\$&");
      const w = table.querySelector<HTMLTableCellElement>(`th[data-col-id="${esc}"]`)?.getBoundingClientRect().width ?? 0;
      if (w > 0) { anyPos = true; measured[c.id] = clampAutoFitWidth(w, c); }
    }
  } finally {
    for (const { el, width } of prevColWidths) el.style.width = width;
    table.style.tableLayout = prevLayout || "fixed"; table.style.width = prevWidth;
    if (prevAttr === undefined) delete table.dataset.autofitMeasure; else table.dataset.autofitMeasure = prevAttr;
  }
  return anyPos ? measured : null;
}

export type UseAutoFitTableColumnsOptions<T extends TableColumn<string>> = { tableRef: RefObject<HTMLTableElement | null>; columns: readonly T[]; userWidths: Partial<Record<T["id"], number>>; deps?: DependencyList };
export function useAutoFitTableColumns<T extends TableColumn<string>>({ tableRef, columns, userWidths, deps = [] }: UseAutoFitTableColumnsOptions<T>): T[] {
  const language = useLanguage(), [autoWidths, setAutoWidths] = useState<Record<string, number>>({});
  const colKey = useMemo(() => columns.map((c) => `${c.id}:${c.width}:${c.min}:${c.max}:${c.autoMax ?? ""}`).join("|"), [columns]);
  const usrKey = useMemo(() => Object.entries(userWidths).filter(([, v]) => v !== undefined).sort(([a], [b]) => a.localeCompare(b)).map(([id, v]) => `${id}:${v}`).join("|"), [userWidths]);
  useIsoLayoutEffect(() => {
    const table = tableRef.current; if (!table || !columns.length) return;
    const measure = () => { const m = measureTableAutoFitWidths(table, columns, userWidths); if (m === null) return false; setAutoWidths((p) => mergeAutoFitWidths(p, m, columns)); return true; };
    if (measure() || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => { if (measure()) ro.disconnect(); });
    ro.observe(table); return () => ro.disconnect();
  }, [tableRef, colKey, usrKey, language, ...deps]);
  return useMemo(() => resolveEffectiveColumns(columns, userWidths, autoWidths), [columns, userWidths, autoWidths]);
}
