import type * as React from "react"
import { Tabs as TabsPrimitive } from "@cloudflare/kumo/primitives/tabs"
import { cn } from "@/lib/utils"
import { slot } from "./overlay-root"

export const Tabs = ({ className, onValueChange, ...props }: Omit<React.ComponentProps<typeof TabsPrimitive.Root>, "onValueChange"> & { onValueChange?: (value: string) => void }) => (
  <TabsPrimitive.Root className={cn("min-w-0", className)} onValueChange={onValueChange ? (val) => onValueChange(String(val)) : undefined} {...props} />
)
export const TabsList = slot(TabsPrimitive.List, "pearl-tabs-list inline-flex min-h-8 shrink-0 flex-wrap items-center justify-center gap-0.5 rounded-[7px] bg-secondary bg-clip-padding p-[3px] text-muted-foreground [box-shadow:var(--geist-shadow-subtle-2)]")
export const TabsTrigger = slot(TabsPrimitive.Tab, "relative inline-flex min-w-0 items-center justify-center gap-1.5 whitespace-normal text-center [overflow-wrap:anywhere] [&_svg]:shrink-0 rounded-[4px] border border-transparent px-3 py-1 text-[13px] font-[450] text-muted-foreground transition-[background-color,color,box-shadow] duration-150 hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30 disabled:pointer-events-none disabled:opacity-50 aria-selected:bg-card aria-selected:text-foreground aria-selected:[box-shadow:var(--geist-shadow-subtle-2)] data-[active]:bg-card data-[active]:text-foreground data-[active]:[box-shadow:var(--geist-shadow-subtle-2)]")
export const TabsContent = slot(TabsPrimitive.Panel, "tab-content-enter mt-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30")
