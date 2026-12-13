import { ColumnsIcon, LockKeyIcon, ArrowCounterClockwiseIcon } from "@phosphor-icons/react";
import { t } from "@/i18n";
import { Button } from "./ui/button";
import { Checkbox } from "./ui/checkbox";
import { Popover, PopoverContent, PopoverTrigger } from "./ui/popover";
import { SortableDragHandle, SortableItem, SortableReorderContext, useSortableReorder } from "./SortableDragHandle";
import type { TableColumn, TableLayout } from "@shared/tableLayout";

type ListSettingsProps<Id extends string> = { columns: TableColumn<Id>[]; layout: TableLayout<Id>; onChange: (layout: TableLayout<Id>) => void; onReset: () => void; variant?: "gutter" | "toolbar" };

export function ListSettingsContent<Id extends string>({ columns, layout, onChange, onReset }: ListSettingsProps<Id>) {
  const sortable = useSortableReorder({ items: columns, getId: (c) => c.id, onReorder: (next) => { const reordered = [...next]; onChange({ ...layout, order: layout.order.map((id) => (columns.some((c) => c.id === id) ? reordered.shift()!.id : id)) }); } });
  return <>
    <div className="shrink-0 px-1 pb-2"><h3 className="text-sm font-semibold">{t("列表设置")}</h3></div>
    <SortableReorderContext sortable={sortable} strategy="vertical" restrictToList>
      <div data-list-settings-options="" className="min-h-0 flex-1 space-y-1 overflow-y-auto overscroll-contain">
        {columns.map((column) => <SortableItem key={column.id} id={column.id}>{({ itemProps, handleProps }) => <div {...itemProps} className="group/sortable flex min-w-0 items-center gap-1 rounded-md px-1 py-1 hover:bg-kumo-tint">
          <SortableDragHandle dragHandleProps={handleProps} visible className="h-7 w-6" />
          <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-2 text-sm">
            <Checkbox aria-label={t(column.label)} checked={!layout.hidden.includes(column.id)} disabled={column.required} onCheckedChange={(checked) => onChange({ ...layout, hidden: checked ? layout.hidden.filter((id) => id !== column.id) : [...layout.hidden, column.id] })} />
            <span className="truncate">{t(column.label)}</span>
            {column.required && <LockKeyIcon className="h-3 w-3 shrink-0 text-kumo-subtle" aria-label={t("此列必须保留")} />}
          </label>
        </div>}</SortableItem>)}
      </div>
    </SortableReorderContext>
    <div className="mt-2 shrink-0 border-t pt-2"><Button type="button" variant="ghost" size="sm" className="w-full gap-2" onClick={onReset}><ArrowCounterClockwiseIcon className="h-3.5 w-3.5" />{t("恢复默认")}</Button></div>
  </>;
}

export default function ListSettings<Id extends string>({ variant = "gutter", ...props }: ListSettingsProps<Id>) {
  return <Popover>
    <PopoverTrigger asChild><button type="button" aria-label={t("列表设置")} title={t("列表设置")} className={variant === "toolbar" ? "inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-kumo-hairline bg-kumo-base text-kumo-subtle transition-colors hover:border-kumo-line hover:bg-kumo-tint hover:text-kumo-strong focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring data-[popup-open]:border-kumo-line data-[popup-open]:bg-kumo-tint data-[popup-open]:text-kumo-strong" : "inline-flex h-7 w-7 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-muted/60 hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring data-[popup-open]:bg-primary/10 data-[popup-open]:text-primary"}><ColumnsIcon className="h-4 w-4" aria-hidden="true" /></button></PopoverTrigger>
    <PopoverContent align={variant === "toolbar" ? "end" : "start"} sideOffset={8} collisionPadding={12} aria-label={t("列表设置")} className="action-menu-content z-50 flex max-h-[min(36rem,var(--available-height,calc(100dvh-1.5rem)))] w-56 max-w-[calc(100vw-1.5rem)] flex-col overflow-hidden rounded-xl border border-kumo-line bg-kumo-base p-3 text-popover-foreground shadow-xl"><ListSettingsContent {...props} /></PopoverContent>
  </Popover>;
}
