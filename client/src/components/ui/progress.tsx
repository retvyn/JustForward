import type * as React from "react"
import { Progress as ProgressPrimitive } from "@cloudflare/kumo/primitives/progress"
import { cn } from "@/lib/utils"

type ProgressProps = Omit<React.ComponentProps<typeof ProgressPrimitive.Root>, "value" | "max"> & {
  value?: number | null; max?: number; trackClassName?: string; indicatorClassName?: string
}

export function Progress({ className, trackClassName, indicatorClassName, value, max = 100, ...props }: ProgressProps) {
  const safeMax = Number.isFinite(max) && max > 0 ? max : 100
  const normalized = Math.min(100, Math.max(0, ((value ?? 0) / safeMax) * 100))
  return (
    <ProgressPrimitive.Root data-kumo-component="Progress" value={value ?? null} max={safeMax} className={cn("pearl-progress relative h-2 w-full overflow-hidden rounded-full bg-kumo-control ring-1 ring-inset ring-kumo-line", className)} {...props}>
      <ProgressPrimitive.Track className={cn("h-full w-full overflow-hidden rounded-full", trackClassName)}>
        <ProgressPrimitive.Indicator className={cn("h-full w-full flex-1 rounded-full bg-kumo-brand transition-transform duration-300 ease-[cubic-bezier(0.22,1,0.36,1)] motion-reduce:transition-none", indicatorClassName)} style={{ width: "100%", transform: `translateX(-${100 - normalized}%)` }} />
      </ProgressPrimitive.Track>
    </ProgressPrimitive.Root>
  )
}
