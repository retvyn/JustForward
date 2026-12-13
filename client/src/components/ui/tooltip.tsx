import type * as React from "react"
import { Tooltip as TooltipPrimitive } from "@cloudflare/kumo/primitives/tooltip"
import { cn } from "@/lib/utils"
import { asChildSlot, portalSlot } from "./overlay-root"

export const TooltipProvider = ({ delay, delayDuration, ...props }: Omit<React.ComponentProps<typeof TooltipPrimitive.Provider>, "delay"> & { delay?: number; delayDuration?: number }) => (
  <TooltipPrimitive.Provider delay={delay ?? delayDuration ?? 200} {...props} />
)
export const Tooltip = TooltipPrimitive.Root
export const TooltipTrigger = asChildSlot(TooltipPrimitive.Trigger)
export const TooltipPortal = portalSlot(TooltipPrimitive.Portal)

type TooltipContentProps = React.ComponentProps<typeof TooltipPrimitive.Popup> & {
  side?: "top" | "bottom" | "left" | "right"; align?: "start" | "center" | "end"; sideOffset?: number; collisionPadding?: number; hidden?: boolean
}

export const TooltipContent = ({ className, side = "top", align = "center", sideOffset = 4, collisionPadding = 12, hidden, ...props }: TooltipContentProps) => hidden ? null : (
  <TooltipPortal>
    <TooltipPrimitive.Positioner side={side} align={align} sideOffset={sideOffset} collisionPadding={collisionPadding} className="z-50">
      <TooltipPrimitive.Popup className={cn("pearl-tooltip z-50 overflow-hidden rounded-md border border-kumo-line bg-kumo-base px-3 py-1.5 text-sm text-kumo-default shadow-md", className)} {...props} />
    </TooltipPrimitive.Positioner>
  </TooltipPortal>
)
