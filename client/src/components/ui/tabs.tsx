import type * as React from "react"
import { Tabs as TabsPrimitive } from "@cloudflare/kumo/primitives/tabs"
import { cn } from "@/lib/utils"
import { slot } from "./overlay-root"

export const Tabs = ({ className, onValueChange, ...props }: Omit<React.ComponentProps<typeof TabsPrimitive.Root>, "onValueChange"> & { onValueChange?: (value: string) => void }) => (
  <TabsPrimitive.Root className={cn("min-w-0", className)} onValueChange={onValueChange ? (val) => onValueChange(String(val)) : undefined} {...props} />
)
export const TabsList = slot(TabsPrimitive.List, "pearl-tabs-list inline-flex min-h-10 shrink-0 flex-wrap items-center justify-center gap-1 rounded-[8px] bg-secondary p-1 text-muted-foreground")
export const TabsTrigger = slot(TabsPrimitive.Tab, "relative inline-flex min-h-8 min-w-0 items-center justify-center gap-2 whitespace-normal text-center [overflow-wrap:anywhere] [&_svg]:shrink-0 rounded-[4px] border-0 px-3 py-1 text-[13px] font-[450] text-muted-foreground transition-[transform,background-color,color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30 active:scale-[0.98] [@media(pointer:coarse)]:min-h-11 motion-reduce:transition-none disabled:pointer-events-none disabled:opacity-50 aria-selected:bg-card aria-selected:text-foreground aria-selected:shadow-[0_1px_2px_rgba(0,0,0,0.06)] dark:aria-selected:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)] data-[active]:bg-card data-[active]:text-foreground data-[active]:shadow-[0_1px_2px_rgba(0,0,0,0.06)] dark:data-[active]:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]")
export const TabsContent = slot(TabsPrimitive.Panel, "tab-content-enter mt-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30")
