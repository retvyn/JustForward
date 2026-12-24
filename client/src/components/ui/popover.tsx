import type * as React from "react"
import { Popover as KumoPopover } from "@cloudflare/kumo/components/popover"
import { cn } from "@/lib/utils"
import { asChildSlot, useOverlayContainer } from "./overlay-root"

export const Popover = KumoPopover.Root
export const PopoverTrigger = asChildSlot(KumoPopover.Trigger)
export const PopoverClose = asChildSlot(KumoPopover.Close)

type PopoverContentProps = Omit<React.ComponentProps<typeof KumoPopover.Popup>, "className"> & {
  className?: string; side?: "top" | "bottom" | "left" | "right"; align?: "start" | "center" | "end"
  sideOffset?: number; alignOffset?: number; collisionPadding?: number
  container?: React.ComponentProps<typeof KumoPopover.Portal>["container"]; onOpenAutoFocus?: (event: Event) => void
}

export function PopoverContent({ className, side = "bottom", align = "center", sideOffset = 8, alignOffset = 0, collisionPadding = 12, container, onOpenAutoFocus: _, children, ...props }: PopoverContentProps) {
  const overlayContainer = useOverlayContainer()
  return (
    <KumoPopover.Portal container={container ?? overlayContainer}>
      <KumoPopover.Positioner side={side} align={align} sideOffset={sideOffset} alignOffset={alignOffset} collisionPadding={collisionPadding} className="z-50">
        <KumoPopover.Popup
          className={cn(
            "pearl-popover-content z-50 rounded-[12px] border-0 ring-0 bg-popover bg-clip-padding p-4 text-popover-foreground [box-shadow:var(--geist-shadow-elevated)] outline-none data-starting-style:scale-[0.97] data-ending-style:scale-[0.97]",
            className,
          )}
          {...props}
        >
          {children}
        </KumoPopover.Popup>
      </KumoPopover.Positioner>
    </KumoPopover.Portal>
  )
}
