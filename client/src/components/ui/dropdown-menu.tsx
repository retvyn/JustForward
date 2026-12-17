import type * as React from "react"
import { DropdownMenu as KumoDropdownMenu } from "@cloudflare/kumo/components/dropdown"
import { cn } from "@/lib/utils"
import { asChildSlot, portalSlot, slot, useOverlayContainer } from "./overlay-root"

export const DropdownMenu = KumoDropdownMenu
export const DropdownMenuGroup = KumoDropdownMenu.Group
export const DropdownMenuSub = KumoDropdownMenu.Sub
export const DropdownMenuSubTrigger = KumoDropdownMenu.SubTrigger
export const DropdownMenuSubContent = KumoDropdownMenu.SubContent
export const DropdownMenuTrigger = asChildSlot(KumoDropdownMenu.Trigger)
export const DropdownMenuPortal = portalSlot(KumoDropdownMenu.Portal)
export const DropdownMenuRadioItem = slot(KumoDropdownMenu.RadioItem, "action-menu-item relative rounded-[4px]", { closeOnClick: true })
export const DropdownMenuCheckboxItem = slot(KumoDropdownMenu.CheckboxItem, "action-menu-item relative rounded-[4px]")
export const DropdownMenuSeparator = slot(KumoDropdownMenu.Separator, "-mx-1 my-1 h-px bg-border")

export const DropdownMenuRadioGroup = ({ className, onValueChange, ...props }: Omit<React.ComponentProps<typeof KumoDropdownMenu.RadioGroup>, "onValueChange"> & { onValueChange?: (value: string) => void }) => (
  <KumoDropdownMenu.RadioGroup data-hit-gap-col="xs" className={cn("flex flex-col gap-0.5", className)} onValueChange={onValueChange ? (val) => onValueChange(String(val)) : undefined} {...props} />
)

export function DropdownMenuContent({ className, sideOffset = 6, container, ...props }: React.ComponentProps<typeof KumoDropdownMenu.Content>) {
  const overlayContainer = useOverlayContainer()
  return (
    <KumoDropdownMenu.Content
      sideOffset={sideOffset}
      container={container ?? overlayContainer}
      data-hit-gap-col="xs"
      className={cn(
        "action-menu-content z-50 flex min-w-44 flex-col gap-0.5 rounded-[8px] border-0 ring-0 bg-popover bg-clip-padding p-1 text-popover-foreground [box-shadow:var(--geist-shadow-elevated)]",
        className,
      )}
      {...props}
    />
  )
}

export function DropdownMenuItem({ className, inset, variant = "default", onSelect, onClick, ...props }: Omit<React.ComponentProps<typeof KumoDropdownMenu.Item>, "variant"> & { inset?: boolean; variant?: "default" | "destructive" | "danger"; onSelect?: (event: Event) => void }) {
  const kumoVariant = variant === "destructive" || variant === "danger" ? "danger" : "default"
  return (
    <KumoDropdownMenu.Item
      inset={inset}
      variant={kumoVariant}
      onClick={(e) => { onSelect?.(e.nativeEvent); onClick?.(e) }}
      className={cn(
        "action-menu-item relative flex min-h-8 cursor-pointer select-none items-center gap-2 rounded-[4px] px-2 py-1 text-sm font-normal leading-5 outline-none [&_svg]:shrink-0 data-[disabled]:pointer-events-none data-[disabled]:opacity-40",
        kumoVariant === "danger" && "action-menu-item-destructive",
        inset && "pl-7",
        className,
      )}
      {...props}
    />
  )
}

export const DropdownMenuLabel = ({ className, inset, ...props }: React.ComponentProps<typeof KumoDropdownMenu.Label>) => (
  <KumoDropdownMenu.Label inset={inset} className={cn("geist-eyebrow px-2 py-1 text-muted-foreground", inset && "pl-7", className)} {...props} />
)
