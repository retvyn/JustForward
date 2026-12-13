import * as React from "react"
import { cn } from "@/lib/utils"
import FloatingTableScrollbar from "@/components/FloatingTableScrollbar"
import { slot } from "./overlay-root"

export function Table({ className, floatingScrollbar = false, ...props }: React.ComponentProps<"table"> & { floatingScrollbar?: boolean }) {
  const scroller = React.useRef<HTMLDivElement>(null), scrollerId = React.useId()
  return (
    <>
      <div ref={scroller} id={scrollerId} className="pearl-table-scroll relative w-full overflow-auto">
        <table data-theme-part="table" className={cn("pearl-table w-full caption-bottom text-sm", className)} {...props} />
      </div>
      {floatingScrollbar && <FloatingTableScrollbar target={scroller} enabled={floatingScrollbar} />}
    </>
  )
}

export const TableHeader = slot("thead", "[&_tr]:border-b")
export const TableBody = slot("tbody", "[&_tr:last-child]:border-0")
export const TableFooter = slot("tfoot", "border-t bg-muted/50 font-medium [&>tr]:last:border-b-0")
export const TableRow = slot("tr", "border-b border-kumo-hairline transition-colors hover:bg-kumo-tint/60 data-[state=selected]:bg-kumo-tint")
export const TableHead = slot("th", "h-10 px-3.5 text-center align-middle text-xs font-medium text-kumo-subtle [&:has([role=checkbox])]:pr-0")
export const TableCell = slot("td", "px-3.5 py-3 text-center align-middle [&:has([role=checkbox])]:pr-0")
export const TableCaption = slot("caption", "mt-4 text-sm text-muted-foreground")
