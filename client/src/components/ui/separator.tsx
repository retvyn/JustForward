import type * as React from "react"
import { Separator as SeparatorPrimitive } from "@cloudflare/kumo/primitives/separator"
import { cn } from "@/lib/utils"

export const Separator = ({ className, orientation = "horizontal", decorative = true, ...props }: React.ComponentProps<typeof SeparatorPrimitive> & { decorative?: boolean }) => (
  <SeparatorPrimitive orientation={orientation} role={decorative ? "none" : "separator"} aria-hidden={decorative ? true : undefined} className={cn("shrink-0 bg-kumo-hairline", orientation === "horizontal" ? "h-[1px] w-full" : "h-full w-[1px]", className)} {...props} />
)
