import * as React from "react"
import { Tooltip as TooltipPrimitive } from "@cloudflare/kumo/primitives/tooltip"
import { cn } from "@/lib/utils"
import { asChildSlot, portalSlot } from "./overlay-root"

const TOUCH_ONLY_QUERY = "(hover: none), (pointer: coarse)"
const isTouchTooltipDisabled = () =>
  typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia(TOUCH_ONLY_QUERY).matches

function useTouchTooltipDisabled() {
  const [disabled, setDisabled] = React.useState(isTouchTooltipDisabled)
  React.useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return
    const mq = window.matchMedia(TOUCH_ONLY_QUERY)
    const sync = () => setDisabled(mq.matches)
    sync()
    mq.addEventListener?.("change", sync)
    return () => mq.removeEventListener?.("change", sync)
  }, [])
  return disabled
}

export const TooltipProvider = ({ delay, delayDuration, closeDelay, timeout, ...props }: Omit<React.ComponentProps<typeof TooltipPrimitive.Provider>, "delay"> & { delay?: number; delayDuration?: number }) => (
  <TooltipPrimitive.Provider delay={delay ?? delayDuration ?? 300} closeDelay={closeDelay ?? 0} timeout={timeout ?? 450} {...props} />
)

export function Tooltip({ disabled, onOpenChange, ...props }: React.ComponentProps<typeof TooltipPrimitive.Root>) {
  const touchDisabled = useTouchTooltipDisabled()
  const handleOpenChange: React.ComponentProps<typeof TooltipPrimitive.Root>["onOpenChange"] = (nextOpen, details) => {
    const rawEvent = (details as { event?: { pointerType?: string } } | undefined)?.event
    if (nextOpen && (touchDisabled || rawEvent?.pointerType === "touch")) {
      ;(details as { cancel?: () => void } | undefined)?.cancel?.()
      return
    }
    onOpenChange?.(nextOpen, details)
  }
  return <TooltipPrimitive.Root disabled={Boolean(disabled || touchDisabled)} onOpenChange={handleOpenChange} {...props} />
}

export const TooltipTrigger = asChildSlot(TooltipPrimitive.Trigger)
export const TooltipPortal = portalSlot(TooltipPrimitive.Portal)

type TooltipContentProps = React.ComponentProps<typeof TooltipPrimitive.Popup> & {
  side?: "top" | "bottom" | "left" | "right"; align?: "start" | "center" | "end"; sideOffset?: number; collisionPadding?: number; hidden?: boolean
}

export const TooltipContent = ({ className, side = "top", align = "center", sideOffset = 8, collisionPadding = 12, hidden, ...props }: TooltipContentProps) => hidden ? null : (
  <TooltipPortal>
    <TooltipPrimitive.Positioner side={side} align={align} sideOffset={sideOffset} collisionPadding={collisionPadding} className="z-50">
      <TooltipPrimitive.Popup
        className={cn("pearl-tooltip z-50 rounded-[8px] border-0 bg-popover bg-clip-padding px-2 py-1 text-xs text-popover-foreground [box-shadow:var(--geist-shadow-elevated)]", className)}
        {...props}
      />
    </TooltipPrimitive.Positioner>
  </TooltipPortal>
)
