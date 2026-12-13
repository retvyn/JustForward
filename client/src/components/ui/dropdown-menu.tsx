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
export const DropdownMenuRadioItem = slot(KumoDropdownMenu.RadioItem, "action-menu-item relative", { closeOnClick: true })
export const DropdownMenuCheckboxItem = slot(KumoDropdownMenu.CheckboxItem, "action-menu-item relative")
export const DropdownMenuSeparator = slot(KumoDropdownMenu.Separator, "-mx-1.5 my-1.5 h-px bg-kumo-hairline")

export const DropdownMenuRadioGroup = ({ className, onValueChange, ...props }: Omit<React.ComponentProps<typeof KumoDropdownMenu.RadioGroup>, "onValueChange"> & { onValueChange?: (value: string) => void }) => (
  <KumoDropdownMenu.RadioGroup data-hit-gap-col="xs" className={cn("flex flex-col gap-0.5", className)} onValueChange={onValueChange ? (val) => onValueChange(String(val)) : undefined} {...props} />
)

export function DropdownMenuContent({ className, sideOffset = 6, container, ...props }: React.ComponentProps<typeof KumoDropdownMenu.Content>) {
  const overlayContainer = useOverlayContainer()
  return <KumoDropdownMenu.Content sideOffset={sideOffset} container={container ?? overlayContainer} data-hit-gap-col="xs" className={cn("action-menu-content z-50 flex min-w-48 flex-col gap-0.5 rounded-lg border border-kumo-line bg-kumo-base p-1.5 text-kumo-default shadow-lg", className)} {...props} />
}

export function DropdownMenuItem({ className, inset, variant = "default", onSelect, onClick, ...props }: Omit<React.ComponentProps<typeof KumoDropdownMenu.Item>, "variant"> & { inset?: boolean; variant?: "default" | "destructive" | "danger"; onSelect?: (event: Event) => void }) {
  const kumoVariant = variant === "destructive" || variant === "danger" ? "danger" : "default"
  return <KumoDropdownMenu.Item inset={inset} variant={kumoVariant} onClick={(e) => { onSelect?.(e.nativeEvent); onClick?.(e) }} className={cn("action-menu-item relative flex min-h-9 cursor-pointer select-none items-center gap-2 rounded-md px-2.5 py-2 text-sm font-medium leading-5 outline-none [&_svg]:shrink-0 data-[disabled]:pointer-events-none data-[disabled]:opacity-40", kumoVariant === "danger" && "action-menu-item-destructive", inset && "pl-8", className)} {...props} />
}

export const DropdownMenuLabel = ({ className, inset, ...props }: React.ComponentProps<typeof KumoDropdownMenu.Label>) => (
  <KumoDropdownMenu.Label inset={inset} className={cn("px-2.5 py-1.5 text-xs font-semibold text-kumo-subtle", inset && "pl-8", className)} {...props} />
)
