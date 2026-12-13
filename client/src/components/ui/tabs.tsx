import type * as React from "react"
import { Tabs as TabsPrimitive } from "@cloudflare/kumo/primitives/tabs"
import { cn } from "@/lib/utils"
import { slot } from "./overlay-root"

export const Tabs = ({ className, onValueChange, ...props }: Omit<React.ComponentProps<typeof TabsPrimitive.Root>, "onValueChange"> & { onValueChange?: (value: string) => void }) => (
  <TabsPrimitive.Root className={cn("min-w-0", className)} onValueChange={onValueChange ? (val) => onValueChange(String(val)) : undefined} {...props} />
)
export const TabsList = slot(TabsPrimitive.List, "pearl-tabs-list inline-flex min-h-10 shrink-0 flex-wrap items-center justify-center gap-1 rounded-lg bg-kumo-recessed p-1 text-kumo-subtle")
export const TabsTrigger = slot(TabsPrimitive.Tab, "relative inline-flex min-w-0 items-center justify-center gap-1.5 whitespace-normal text-center [overflow-wrap:anywhere] [&_svg]:shrink-0 rounded-md border border-transparent px-3 py-1.5 text-sm font-medium text-kumo-subtle transition-colors hover:text-kumo-default focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand focus-visible:ring-offset-2 disabled:pointer-events-none disabled:opacity-50 aria-selected:bg-kumo-base aria-selected:font-semibold aria-selected:text-kumo-strong aria-selected:ring-1 aria-selected:ring-kumo-line data-[active]:bg-kumo-base data-[active]:font-semibold data-[active]:text-kumo-strong data-[active]:ring-1 data-[active]:ring-kumo-line")
export const TabsContent = slot(TabsPrimitive.Panel, "tab-content-enter mt-2 ring-offset-background focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand focus-visible:ring-offset-2")
