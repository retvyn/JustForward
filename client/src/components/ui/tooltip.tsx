import * as React from "react"
import { Tooltip as TooltipPrimitive } from "@cloudflare/kumo/primitives/tooltip"
import { cn } from "@/lib/utils"
import { asChildSlot, portalSlot } from "./overlay-root"

const TOUCH_Q = "(hover: none), (pointer: coarse)"
const getTouchDisabled = () => typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia(TOUCH_Q).matches
const listeners = new Set<() => void>()
let touchMq: MediaQueryList | null = null
const onTouchChange = () => { for (const l of listeners) l() }
function subscribeTouch(listener: () => void) {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return () => {}
  listeners.add(listener)
  if (!touchMq) { touchMq = window.matchMedia(TOUCH_Q); touchMq.addEventListener?.("change", onTouchChange) }
  return () => { listeners.delete(listener); if (!listeners.size && touchMq) { touchMq.removeEventListener?.("change", onTouchChange); touchMq = null } }
}

export const TooltipProvider = ({ delay = 300, closeDelay = 0, timeout = 450, ...props }: React.ComponentProps<typeof TooltipPrimitive.Provider>) => (
  <TooltipPrimitive.Provider delay={delay} closeDelay={closeDelay} timeout={timeout} {...props} />
)

export function Tooltip({ disabled, onOpenChange, ...props }: React.ComponentProps<typeof TooltipPrimitive.Root>) {
  const touchDisabled = React.useSyncExternalStore(subscribeTouch, getTouchDisabled, () => false)
  return <TooltipPrimitive.Root disabled={Boolean(disabled || touchDisabled)} onOpenChange={(next, details) => { if (next && (touchDisabled || (details as any)?.event?.pointerType === "touch")) { (details as any)?.cancel?.(); return } onOpenChange?.(next, details) }} {...props} />
}

export const TooltipTrigger = asChildSlot(TooltipPrimitive.Trigger)
const TooltipPortal = portalSlot(TooltipPrimitive.Portal)

export const TooltipContent = ({ className, side = "top", align = "center", sideOffset = 8, collisionPadding = 12, hidden, ...props }: React.ComponentProps<typeof TooltipPrimitive.Popup> & { side?: "top" | "bottom" | "left" | "right"; align?: "start" | "center" | "end"; sideOffset?: number; collisionPadding?: number; hidden?: boolean }) => hidden ? null : (
  <TooltipPortal>
    <TooltipPrimitive.Positioner side={side} align={align} sideOffset={sideOffset} collisionPadding={collisionPadding} className="z-50">
      <TooltipPrimitive.Popup className={cn("pearl-tooltip z-50 rounded-[8px] border-0 bg-popover bg-clip-padding px-2 py-1 text-xs text-popover-foreground [box-shadow:var(--geist-shadow-elevated)]", className)} {...props} />
    </TooltipPrimitive.Positioner>
  </TooltipPortal>
)
