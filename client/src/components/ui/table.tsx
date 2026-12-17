import * as React from "react"
import { cn } from "@/lib/utils"
import FloatingTableScrollbar from "@/components/FloatingTableScrollbar"
import { slot } from "./overlay-root"

export function Table({ className, floatingScrollbar = false, ...props }: React.ComponentProps<"table"> & { floatingScrollbar?: boolean }) {
  const scroller = React.useRef<HTMLDivElement>(null), scrollerId = React.useId()
  return (
    <>
      <div ref={scroller} id={scrollerId} className="pearl-table-scroll relative w-full overflow-auto">
        <table data-theme-part="table" data-slot="table" className={cn("pearl-table w-full caption-bottom text-sm", className)} {...props} />
      </div>
      {floatingScrollbar && <FloatingTableScrollbar target={scroller} enabled={floatingScrollbar} />}
    </>
  )
}

export const TableHeader = slot("thead", "[&_tr]:border-b [&_tr]:border-border")
export const TableBody = slot("tbody", "[&_tr:last-child]:border-0")
export const TableFooter = slot("tfoot", "border-t border-border bg-background/60 font-medium [&>tr]:last:border-b-0")
export const TableRow = slot("tr", "border-b border-border transition-[background-color] duration-150 hover:bg-card data-[state=selected]:bg-muted/70")
export const TableHead = slot("th", "h-9 px-3 text-center align-middle font-mono text-[11px] font-normal tracking-[0.071em] uppercase text-muted-foreground [&:has([role=checkbox])]:pr-0")
export const TableCell = slot("td", "px-3 py-2 text-center align-middle tabular-nums text-foreground [&:has([role=checkbox])]:pr-0")
export const TableCaption = slot("caption", "mt-3 font-mono text-[11px] text-muted-foreground")
