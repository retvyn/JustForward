import * as React from "react"
import { Select as SelectPrimitive } from "@cloudflare/kumo/primitives/select"
import { CaretUpDownIcon, CheckIcon } from "@phosphor-icons/react"
import { cn } from "@/lib/utils"
import { portalSlot } from "./overlay-root"

type SelectProps = Omit<React.ComponentProps<typeof SelectPrimitive.Root>, "onValueChange" | "value" | "defaultValue"> & { value?: string; defaultValue?: string; onValueChange?: (value: string) => void }
type ExtractedSelectItem = { value: string; label: React.ReactNode }

function extractSelectItems(children: React.ReactNode, acc: ExtractedSelectItem[] = []): ExtractedSelectItem[] {
  React.Children.forEach(children, (child) => {
    if (!React.isValidElement(child)) return
    const t = child.type as { displayName?: string } | string | undefined, p = child.props as Record<string, unknown> | undefined
    if (t === SelectItem || (t && typeof t !== "string" && t.displayName === "SelectItem")) {
      if (p?.value != null) acc.push({ value: String(p.value), label: (p.label ?? p.textValue ?? p.children) as React.ReactNode })
    } else if (p?.children !== undefined) extractSelectItems(p.children as React.ReactNode, acc)
  })
  return acc
}

export function Select({ onValueChange, value, defaultValue, items, children, ...props }: SelectProps) {
  const resolvedItems = React.useMemo(() => {
    if (items !== undefined) return items
    const extracted = extractSelectItems(children)
    return extracted.length > 0 ? extracted : undefined
  }, [items, children])
  return <SelectPrimitive.Root value={value} defaultValue={defaultValue} items={resolvedItems} onValueChange={(val) => { if (val !== null) onValueChange?.(String(val)) }} {...props}>{children}</SelectPrimitive.Root>
}

export const SelectGroup = SelectPrimitive.Group
export const SelectValue = SelectPrimitive.Value
export const SelectPortal = portalSlot(SelectPrimitive.Portal)

export const SelectTrigger = ({ className, children, ...props }: React.ComponentProps<typeof SelectPrimitive.Trigger>) => (
  <SelectPrimitive.Trigger data-kumo-component="Select" className={cn("pearl-select-trigger flex h-9 min-w-0 w-full items-center justify-between gap-2 rounded-lg bg-kumo-control px-3 py-1.5 text-sm text-kumo-default ring-1 ring-kumo-line transition-shadow duration-150 placeholder:text-kumo-placeholder hover:ring-kumo-interact focus:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand/45 data-[popup-open]:ring-2 data-[popup-open]:ring-kumo-brand/45 disabled:cursor-not-allowed disabled:opacity-50 [&>span:not([data-select-caret])]:min-w-0 [&>span:not([data-select-caret])]:truncate [&_svg]:shrink-0", className)} {...props}>
    {children}
    <SelectPrimitive.Icon data-select-caret="" className="inline-flex shrink-0 items-center justify-center text-kumo-subtle"><CaretUpDownIcon className="h-4 w-4 opacity-70" /></SelectPrimitive.Icon>
  </SelectPrimitive.Trigger>
)

type SelectContentProps = React.ComponentProps<typeof SelectPrimitive.Popup> & { position?: "popper" | "item-aligned"; side?: "top" | "bottom" | "left" | "right"; align?: "start" | "center" | "end"; sideOffset?: number; collisionPadding?: number }

export const SelectContent = ({ className, children, position: _p, side = "bottom", align = "start", sideOffset = 4, collisionPadding = 12, ...props }: SelectContentProps) => (
  <SelectPortal>
    <SelectPrimitive.Positioner alignItemWithTrigger={false} side={side} align={align} sideOffset={sideOffset} collisionPadding={collisionPadding} className="z-50">
      <SelectPrimitive.Popup className={cn("pearl-select-content relative z-50 max-h-[min(24rem,var(--available-height))] min-w-[max(8rem,var(--anchor-width))] overflow-y-auto overflow-x-hidden rounded-lg border border-kumo-line bg-kumo-base p-1 text-kumo-default shadow-lg outline-none", className)} {...props}>
        <SelectPrimitive.List className="pearl-select-list flex flex-col gap-0.5">{children}</SelectPrimitive.List>
      </SelectPrimitive.Popup>
    </SelectPrimitive.Positioner>
  </SelectPortal>
)

export function SelectItem({ className, children, showIndicator = true, textValue, label, ...props }: React.ComponentProps<typeof SelectPrimitive.Item> & { showIndicator?: boolean; textValue?: string }) {
  return (
    <SelectPrimitive.Item label={label ?? textValue} className={cn("pearl-select-item relative flex min-h-8 w-full cursor-pointer select-none items-center rounded-md py-1.5 text-sm text-kumo-default outline-none transition-colors data-[selected]:bg-kumo-tint data-[selected]:font-medium data-[selected]:text-kumo-strong data-[highlighted]:bg-kumo-tint data-[disabled]:pointer-events-none data-[disabled]:opacity-50", showIndicator ? "pl-8 pr-2.5" : "px-2.5", className)} {...props}>
      {showIndicator && <span className="absolute left-2 flex h-3.5 w-3.5 items-center justify-center"><SelectPrimitive.ItemIndicator><CheckIcon className="h-4 w-4" /></SelectPrimitive.ItemIndicator></span>}
      <SelectPrimitive.ItemText>{children}</SelectPrimitive.ItemText>
    </SelectPrimitive.Item>
  )
}
SelectItem.displayName = "SelectItem"
