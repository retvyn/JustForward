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
    <ProgressPrimitive.Root
      data-kumo-component="Progress"
      value={value ?? null}
      max={safeMax}
      className={cn("pearl-progress relative h-1.5 w-full overflow-hidden rounded-full bg-secondary", className)}
      {...props}
    >
      <ProgressPrimitive.Track className={cn("h-full w-full overflow-hidden rounded-full", trackClassName)}>
        <ProgressPrimitive.Indicator
          className={cn("h-full w-full flex-1 rounded-full bg-primary transition-transform duration-200 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none", indicatorClassName)}
          style={{ width: "100%", transform: `translateX(-${100 - normalized}%)` }}
        />
      </ProgressPrimitive.Track>
    </ProgressPrimitive.Root>
  )
}
