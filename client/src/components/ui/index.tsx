import * as React from "react"
import { Checkbox as KumoCheckbox } from "@cloudflare/kumo/components/checkbox"
import { DropdownMenu as KumoDropdownMenu } from "@cloudflare/kumo/components/dropdown"
import { Popover as KumoPopover } from "@cloudflare/kumo/components/popover"
import { Progress as ProgressPrimitive } from "@cloudflare/kumo/primitives/progress"
import { Select as SelectPrimitive } from "@cloudflare/kumo/primitives/select"
import { Switch as SwitchPrimitive } from "@cloudflare/kumo/primitives/switch"
import { Tabs as TabsPrimitive } from "@cloudflare/kumo/primitives/tabs"
import { CaretUpDownIcon, CheckIcon } from "@phosphor-icons/react"
import { cn } from "@/lib/utils"
import { asChildSlot, portalSlot, slot, useOverlayContainer } from "./overlay-root"

export { Button, IconMorph, IconSwitch, useOverlayContainer, type ButtonProps } from "./overlay-root"
export { Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "./dialog"
export { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "./tooltip"
export { ConfirmDialogProvider, useConfirmDialog } from "./confirm-dialog"
export { Sidebar, SidebarContent, SidebarFooter, SidebarGroup, SidebarGroupLabel, SidebarHeader, SidebarInset, SidebarMenu, SidebarMenuButton, SidebarMenuItem, SidebarProvider, SidebarTrigger, useSidebar } from "./sidebar"

const ALERT_CLS = { default: "bg-card text-foreground [box-shadow:var(--geist-shadow-subtle-2)]", destructive: "bg-card text-destructive [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_35%,transparent)] [&>svg]:text-destructive" } as const
export const Alert = ({ className, variant = "default", ...props }: React.ComponentProps<"div"> & { variant?: "default" | "destructive" | null }) => (
  <div role="alert" data-variant={variant ?? "default"} className={cn("pearl-alert relative w-full rounded-[8px] border-0 bg-clip-padding px-4 py-3 text-[13px] [&>svg]:absolute [&>svg]:left-4 [&>svg]:top-3.5 [&>svg]:text-current [&>svg~*]:pl-6", ALERT_CLS[variant ?? "default"], className)} {...props} />
)
export const AlertTitle = slot("h5", "mb-1 font-medium text-[13px] leading-5 tracking-[-0.015em]", { "data-slot": "alert-title" })
export const AlertDescription = slot("div", "text-[12px] leading-[1.54] text-muted-foreground [&_p]:leading-relaxed", { "data-slot": "alert-description" })

export type BadgeVariant = "default" | "secondary" | "destructive" | "outline" | "success" | "error" | "info"
const BADGE_BASE = "group/badge inline-flex min-h-5 w-fit shrink-0 items-center justify-center gap-1 rounded-[4px] border border-transparent bg-clip-padding px-2 py-0 font-mono text-[11px] leading-[1.2] font-normal tracking-[0.04em] tabular-nums whitespace-nowrap transition-[background-color,color,border-color,box-shadow] duration-150 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg]:size-3"
const BADGE_DESTR = "border-destructive/25 bg-destructive/10 text-destructive"
const BADGE_CLS: Record<BadgeVariant, string> = { default: "bg-primary text-primary-foreground", secondary: "border-border bg-secondary text-foreground", destructive: BADGE_DESTR, error: BADGE_DESTR, outline: "border-border bg-transparent text-foreground", success: "border-border bg-card text-[var(--ink-terminal)]", info: "border-border bg-secondary text-[var(--ink-secondary)]" }
export const Badge = ({ className, variant = "default", ...props }: React.HTMLAttributes<HTMLSpanElement> & { variant?: BadgeVariant | null }) => { const key = variant ?? "default"; return <span data-slot="badge" data-variant={key} data-kumo-component="Badge" className={cn(BADGE_BASE, BADGE_CLS[key], className)} {...props} /> }

export const Card = ({ className, disableEnterAnimation, variant = "default", interactive = false, hoverable = false, ...props }: React.ComponentProps<"div"> & { disableEnterAnimation?: boolean; variant?: "default" | "featured"; interactive?: boolean; hoverable?: boolean }) => (
  <div data-theme-part="card" data-slot="card" {...props} className={cn("pearl-card rounded-[12px] bg-card bg-clip-padding text-card-foreground border-0 overflow-visible transition-[box-shadow,background-color,opacity] duration-150", variant === "featured" ? "pearl-card-featured [box-shadow:var(--geist-shadow-elevated)]" : "[box-shadow:var(--geist-shadow-subtle)]", interactive && "pearl-card-interactive", hoverable && "pearl-hover-card", !disableEnterAnimation && "stagger-card", className)} />
)
export const CardHeader = slot("div", "pearl-card-header flex min-w-0 flex-col space-y-1", { "data-slot": "card-header" })
export const CardTitle = slot("div", "min-w-0 break-words [&>svg]:shrink-0 font-heading text-[15px] font-[450] leading-snug tracking-[-0.02em] text-foreground", { "data-slot": "card-title" })
export const CardContent = slot("div", "pearl-card-content min-w-0", { "data-slot": "card-content" })
export const Checkbox = slot(KumoCheckbox, "shrink-0")
export const Label = slot("label", "block text-[13px] font-normal leading-5 text-[var(--ink-secondary)] peer-disabled:cursor-not-allowed peer-disabled:opacity-60", { "data-kumo-component": "Label", "data-slot": "label" })
export const Skeleton = slot("div", "pearl-skeleton animate-pulse rounded-md bg-kumo-tint motion-reduce:animate-none")

export const DropdownMenu = KumoDropdownMenu
export const DropdownMenuTrigger = asChildSlot(KumoDropdownMenu.Trigger)
export const DropdownMenuRadioItem = slot(KumoDropdownMenu.RadioItem, "action-menu-item relative rounded-[4px]", { closeOnClick: true })
export const DropdownMenuSeparator = slot(KumoDropdownMenu.Separator, "-mx-1 my-1 h-px bg-border")
export const DropdownMenuRadioGroup = ({ className, onValueChange, ...props }: Omit<React.ComponentProps<typeof KumoDropdownMenu.RadioGroup>, "onValueChange"> & { onValueChange?: (value: string) => void }) => (
  <KumoDropdownMenu.RadioGroup data-hit-gap-col="sm" className={cn("flex flex-col gap-1", className)} onValueChange={onValueChange ? (val) => onValueChange(String(val)) : undefined} {...props} />
)
export function DropdownMenuContent({ className, sideOffset = 8, container, ...props }: React.ComponentProps<typeof KumoDropdownMenu.Content>) {
  const overlayContainer = useOverlayContainer()
  return <KumoDropdownMenu.Content sideOffset={sideOffset} container={container ?? overlayContainer} data-hit-gap-col="sm" className={cn("action-menu-content z-50 flex min-w-44 flex-col gap-1 rounded-[8px] border-0 ring-0 bg-popover bg-clip-padding p-1 text-popover-foreground [box-shadow:var(--geist-shadow-elevated)]", className)} {...props} />
}
export function DropdownMenuItem({ className, variant = "default", onSelect, onClick, ...props }: Omit<React.ComponentProps<typeof KumoDropdownMenu.Item>, "variant"> & { variant?: "default" | "destructive"; onSelect?: (event: Event) => void }) {
  const danger = variant === "destructive"
  return <KumoDropdownMenu.Item variant={danger ? "danger" : "default"} onClick={(e) => { onSelect?.(e.nativeEvent); onClick?.(e) }} className={cn("action-menu-item relative flex min-h-8 cursor-pointer select-none items-center gap-2 rounded-[4px] px-2 py-1 text-sm font-normal leading-5 outline-none [&_svg]:shrink-0 data-[disabled]:pointer-events-none data-[disabled]:opacity-40", danger && "action-menu-item-destructive", className)} {...props} />
}

const fieldCls = (extra: string, ai: React.AriaAttributes["aria-invalid"], className?: string) => cn(
  "pearl-field flex min-w-0 w-full rounded-[8px] border border-input bg-card bg-clip-padding px-3 text-sm text-foreground shadow-none transition-[border-color,background-color,color,box-shadow] duration-150 outline-none placeholder:text-[var(--ink-subtle)] hover:border-foreground/20 focus-visible:border-foreground focus-visible:ring-2 focus-visible:ring-ring/20 disabled:pointer-events-none disabled:cursor-not-allowed disabled:bg-muted/60 disabled:opacity-50",
  extra, (ai === true || ai === "true") && "border-destructive focus-visible:border-destructive focus-visible:ring-destructive/20", className,
)
export const Input = ({ className, "aria-invalid": ai, ...props }: React.ComponentProps<"input">) => <input data-slot="input" data-theme-part="input" data-kumo-component="Input" aria-invalid={ai} className={fieldCls("h-8 py-1 file:inline-flex file:h-6 file:border-0 file:bg-transparent file:text-sm file:font-normal file:text-foreground", ai, className)} {...props} />
export const Textarea = ({ className, "aria-invalid": ai, ...props }: React.ComponentProps<"textarea">) => <textarea data-slot="textarea" data-theme-part="textarea" aria-invalid={ai} className={fieldCls("min-h-16 py-2 resize-y", ai, className)} {...props} />

export const Popover = KumoPopover.Root
export const PopoverTrigger = asChildSlot(KumoPopover.Trigger)
export function PopoverContent({ className, side = "bottom", align = "center", sideOffset = 8, collisionPadding = 12, children, ...props }: Omit<React.ComponentProps<typeof KumoPopover.Popup>, "className"> & { className?: string; side?: "top" | "bottom" | "left" | "right"; align?: "start" | "center" | "end"; sideOffset?: number; collisionPadding?: number }) {
  const overlayContainer = useOverlayContainer()
  return <KumoPopover.Portal container={overlayContainer}><KumoPopover.Positioner side={side} align={align} sideOffset={sideOffset} collisionPadding={collisionPadding} className="z-50"><KumoPopover.Popup className={cn("pearl-popover-content z-50 rounded-[12px] border-0 ring-0 bg-popover bg-clip-padding p-4 text-popover-foreground [box-shadow:var(--geist-shadow-elevated)] outline-none data-starting-style:scale-[0.97] data-ending-style:scale-[0.97]", className)} {...props}>{children}</KumoPopover.Popup></KumoPopover.Positioner></KumoPopover.Portal>
}

export function Progress({ className, indicatorClassName, value, max = 100, ...props }: Omit<React.ComponentProps<typeof ProgressPrimitive.Root>, "value" | "max"> & { value?: number | null; max?: number; indicatorClassName?: string }) {
  const safeMax = Number.isFinite(max) && max > 0 ? max : 100, normalized = Math.min(100, Math.max(0, ((value ?? 0) / safeMax) * 100))
  return <ProgressPrimitive.Root data-kumo-component="Progress" value={value ?? null} max={safeMax} className={cn("pearl-progress relative h-1 w-full overflow-hidden rounded-full bg-secondary", className)} {...props}><ProgressPrimitive.Track className="h-full w-full overflow-hidden rounded-full"><ProgressPrimitive.Indicator className={cn("h-full w-full flex-1 rounded-full bg-primary transition-transform duration-200 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none", indicatorClassName)} style={{ width: "100%", transform: `translateX(-${100 - normalized}%)` }} /></ProgressPrimitive.Track></ProgressPrimitive.Root>
}

type SelectProps = Omit<React.ComponentProps<typeof SelectPrimitive.Root>, "onValueChange" | "value" | "defaultValue"> & { value?: string; defaultValue?: string; onValueChange?: (value: string) => void }
function extractSelectItems(children: React.ReactNode, acc: Array<{ value: string; label: React.ReactNode }> = []) {
  React.Children.forEach(children, (child) => {
    if (!React.isValidElement(child)) return
    const t = child.type as { displayName?: string } | string | undefined, p = child.props as Record<string, unknown> | undefined
    if (t === SelectItem || (t && typeof t !== "string" && t.displayName === "SelectItem")) { if (p?.value != null) acc.push({ value: String(p.value), label: (p.label ?? p.textValue ?? p.children) as React.ReactNode }) }
    else if (p?.children !== undefined) extractSelectItems(p.children as React.ReactNode, acc)
  })
  return acc
}
export function Select({ onValueChange, value, defaultValue, items, children, ...props }: SelectProps) {
  const resolvedItems = React.useMemo(() => { if (items !== undefined) return items; const ex = extractSelectItems(children); return ex.length > 0 ? ex : undefined }, [items, children])
  return <SelectPrimitive.Root value={value} defaultValue={defaultValue} items={resolvedItems} onValueChange={(val) => { if (val !== null) onValueChange?.(String(val)) }} {...props}>{children}</SelectPrimitive.Root>
}
export const SelectValue = SelectPrimitive.Value
const SelectPortal = portalSlot(SelectPrimitive.Portal)
export const SelectTrigger = ({ className, children, ...props }: React.ComponentProps<typeof SelectPrimitive.Trigger>) => (
  <SelectPrimitive.Trigger data-kumo-component="Select" data-slot="select-trigger" className={cn("pearl-select-trigger flex h-8 min-w-0 w-full items-center justify-between gap-2 rounded-[8px] border border-input bg-card bg-clip-padding px-3 py-1 text-sm font-normal text-foreground shadow-none transition-[border-color,background-color,color,box-shadow] duration-150 outline-none select-none placeholder:text-[var(--ink-subtle)] hover:border-foreground/20 focus-visible:border-foreground focus-visible:ring-2 focus-visible:ring-ring/20 data-[popup-open]:border-foreground data-[popup-open]:ring-2 data-[popup-open]:ring-ring/20 disabled:cursor-not-allowed disabled:opacity-50 [&>span:not([data-select-caret])]:min-w-0 [&>span:not([data-select-caret])]:truncate [&_svg]:shrink-0", className)} {...props}>
    {children}<SelectPrimitive.Icon data-select-caret="" className="inline-flex shrink-0 items-center justify-center text-muted-foreground"><CaretUpDownIcon className="h-3.5 w-3.5 opacity-75" /></SelectPrimitive.Icon>
  </SelectPrimitive.Trigger>
)
export const SelectContent = ({ className, children, side = "bottom", align = "start", sideOffset = 4, collisionPadding = 12, ...props }: React.ComponentProps<typeof SelectPrimitive.Popup> & { side?: "top" | "bottom" | "left" | "right"; align?: "start" | "center" | "end"; sideOffset?: number; collisionPadding?: number }) => (
  <SelectPortal><SelectPrimitive.Positioner alignItemWithTrigger={false} side={side} align={align} sideOffset={sideOffset} collisionPadding={collisionPadding} className="z-50"><SelectPrimitive.Popup data-slot="select-content" className={cn("pearl-select-content relative z-50 max-h-[min(22rem,var(--available-height))] min-w-[max(8rem,var(--anchor-width))] overflow-y-auto overflow-x-hidden rounded-[8px] border-0 bg-popover bg-clip-padding p-1 text-popover-foreground [box-shadow:var(--geist-shadow-elevated)] outline-none", className)} {...props}><SelectPrimitive.List className="pearl-select-list flex flex-col gap-1">{children}</SelectPrimitive.List></SelectPrimitive.Popup></SelectPrimitive.Positioner></SelectPortal>
)
export function SelectItem({ className, children, showIndicator = true, textValue, label, ...props }: React.ComponentProps<typeof SelectPrimitive.Item> & { showIndicator?: boolean; textValue?: string }) {
  return <SelectPrimitive.Item label={label ?? textValue} data-slot="select-item" className={cn("pearl-select-item relative flex min-h-8 w-full cursor-pointer select-none items-center rounded-[4px] py-1 text-sm font-normal text-foreground outline-none transition-colors duration-150 data-[selected]:bg-accent data-[highlighted]:bg-accent data-[disabled]:pointer-events-none data-[disabled]:opacity-50", showIndicator ? "pl-8 pr-2" : "px-2", className)} {...props}>{showIndicator && <span className="absolute left-2 flex h-3.5 w-3.5 items-center justify-center text-foreground"><SelectPrimitive.ItemIndicator><CheckIcon className="h-3.5 w-3.5" /></SelectPrimitive.ItemIndicator></span>}<SelectPrimitive.ItemText>{children}</SelectPrimitive.ItemText></SelectPrimitive.Item>
}
SelectItem.displayName = "SelectItem"

type SwitchProps = Omit<React.ComponentProps<typeof SwitchPrimitive.Root>, "onCheckedChange"> & { onCheckedChange?: (checked: boolean) => void }
type OptimisticSwitchProps = Omit<SwitchProps, "checked" | "defaultChecked" | "onCheckedChange"> & { checked: boolean; onCheckedChangeAsync: (checked: boolean) => Promise<unknown>; onToggleSuccess?: (checked: boolean) => void; onToggleError?: (error: unknown, checked: boolean) => void }
export const Switch = ({ className, onCheckedChange, ref, ...props }: SwitchProps) => (
  <SwitchPrimitive.Root nativeButton render={<button type="button" />} data-kumo-component="Switch" data-slot="switch" onCheckedChange={onCheckedChange ? (c) => onCheckedChange(c) : undefined} {...props} ref={ref as any} className={cn("pearl-switch peer relative inline-flex h-[18px] w-[32px] shrink-0 cursor-pointer items-center rounded-full border border-transparent p-0 outline-none transition-colors duration-150 ease-[cubic-bezier(0.2,0,0,1)] after:content-[''] after:absolute after:-inset-y-[8px] after:-inset-x-[1px] focus-visible:ring-2 focus-visible:ring-ring/30 disabled:cursor-not-allowed disabled:opacity-50 data-[checked]:bg-primary data-[unchecked]:bg-[var(--ink-faint)] motion-reduce:transition-none", className)}>
    <SwitchPrimitive.Thumb data-slot="switch-thumb" className="pointer-events-none block size-3.5 rounded-full bg-card ring-0 transition-transform duration-150 ease-[cubic-bezier(0.2,0,0,1)] data-[checked]:translate-x-[15px] data-[unchecked]:translate-x-[1px] dark:data-[checked]:bg-primary-foreground motion-reduce:transition-none" />
  </SwitchPrimitive.Root>
)
export function OptimisticSwitch({ checked, disabled, onCheckedChangeAsync, onToggleSuccess, onToggleError, ...props }: OptimisticSwitchProps) {
  const [visualChecked, setVisualChecked] = React.useState(checked), [isPending, setIsPending] = React.useState(false)
  const sRef = React.useRef({ confirmed: checked, desired: checked, running: false, mounted: true, external: checked }), cbRef = React.useRef({ onCheckedChangeAsync, onToggleSuccess, onToggleError })
  sRef.current.external = checked; cbRef.current = { onCheckedChangeAsync, onToggleSuccess, onToggleError }
  React.useEffect(() => { sRef.current.mounted = true; return () => { sRef.current.mounted = false } }, [])
  React.useEffect(() => { if (!sRef.current.running) { sRef.current.confirmed = sRef.current.desired = checked; setVisualChecked(checked) } }, [checked])
  const runQueue = React.useCallback(async () => {
    const s = sRef.current; if (s.running) return; s.running = true; if (s.mounted) setIsPending(true)
    try {
      while (s.desired !== s.confirmed) {
        const next = s.desired
        try { await cbRef.current.onCheckedChangeAsync(next) }
        catch (err) { if (s.desired === next) { s.desired = s.confirmed; if (s.mounted) setVisualChecked(s.confirmed) } cbRef.current.onToggleError?.(err, next); continue }
        s.confirmed = next; if (s.desired === next) cbRef.current.onToggleSuccess?.(next)
      }
    } finally { s.running = false; if (s.mounted) { setIsPending(false); if (s.external === s.confirmed) setVisualChecked(s.external) } }
  }, [])
  return <Switch {...props} checked={visualChecked} disabled={disabled} aria-busy={isPending || undefined} data-pending={isPending ? "true" : "false"} onCheckedChange={(next) => { sRef.current.desired = next; setVisualChecked(next); void runQueue() }} />
}

export const Table = ({ className, ...props }: React.ComponentProps<"table">) => <div className="pearl-table-scroll relative w-full overflow-auto"><table data-theme-part="table" data-slot="table" className={cn("pearl-table w-full caption-bottom text-sm", className)} {...props} /></div>
export const TableHeader = slot("thead", "[&_tr]:border-b [&_tr]:border-border")
export const TableBody = slot("tbody", "[&_tr:last-child]:border-0")
export const TableRow = slot("tr", "border-b border-border transition-[background-color] duration-150 hover:bg-card data-[state=selected]:bg-muted/70")
export const TableHead = slot("th", "h-9 px-3 text-center align-middle font-mono text-[11px] font-normal tracking-[0.071em] uppercase text-muted-foreground [&:has([role=checkbox])]:pr-0")
export const TableCell = slot("td", "px-3 py-2 text-center align-middle tabular-nums text-foreground [&:has([role=checkbox])]:pr-0")

export const Tabs = ({ className, onValueChange, ...props }: Omit<React.ComponentProps<typeof TabsPrimitive.Root>, "onValueChange"> & { onValueChange?: (value: string) => void }) => (
  <TabsPrimitive.Root className={cn("min-w-0", className)} onValueChange={onValueChange ? (val) => onValueChange(String(val)) : undefined} {...props} />
)
export const TabsList = slot(TabsPrimitive.List, "pearl-tabs-list inline-flex min-h-10 shrink-0 flex-wrap items-center justify-center gap-1 rounded-[8px] bg-secondary p-1 text-muted-foreground")
export const TabsTrigger = slot(TabsPrimitive.Tab, "relative inline-flex min-h-8 min-w-0 items-center justify-center gap-2 whitespace-normal text-center [overflow-wrap:anywhere] [&_svg]:shrink-0 rounded-[4px] border-0 px-3 py-1 text-[13px] font-[450] text-muted-foreground transition-[transform,background-color,color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30 active:scale-[0.98] [@media(pointer:coarse)]:min-h-11 motion-reduce:transition-none disabled:pointer-events-none disabled:opacity-50 aria-selected:bg-card aria-selected:text-foreground aria-selected:shadow-[0_1px_2px_rgba(0,0,0,0.06)] dark:aria-selected:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)] data-[active]:bg-card data-[active]:text-foreground data-[active]:shadow-[0_1px_2px_rgba(0,0,0,0.06)] dark:data-[active]:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]")
export const TabsContent = slot(TabsPrimitive.Panel, "tab-content-enter mt-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30")

export type SlidingTabItem<T extends string = string> = { value: T; label: string; icon?: React.ComponentType<{ className?: string }>; badge?: React.ReactNode; disabled?: boolean }
const SLIDING_TRIGGER_CLS = "group relative z-10 h-8 min-h-8 min-w-max whitespace-nowrap justify-center gap-2 rounded-[4px] border-0 bg-transparent px-3 text-[13px] font-[450] text-muted-foreground shadow-none ring-0 transition-[transform,color] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:bg-transparent hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/30 active:scale-[0.98] [@media(pointer:coarse)]:h-11 motion-reduce:transition-none aria-selected:border-transparent aria-selected:bg-transparent aria-selected:text-foreground aria-selected:shadow-none aria-selected:ring-0 data-[active]:border-transparent data-[active]:bg-transparent data-[active]:text-foreground data-[active]:shadow-none data-[active]:ring-0 [&_svg]:shrink-0"
export function SlidingTabsList<T extends string>({ items, ariaLabel, className, listClassName, triggerClassName, iconClassName, badgeClassName, minItemWidthRem = 5.5, fullWidth = false }: {
  items: readonly SlidingTabItem<T>[]; activeValue?: T; onValueChange?: (value: T) => void; ariaLabel?: string; className?: string; listClassName?: string; triggerClassName?: string; iconClassName?: string; badgeClassName?: string; minItemWidthRem?: number; fullWidth?: boolean
}) {
  const listStyle: React.CSSProperties = { gridTemplateColumns: `repeat(${Math.max(1, items.length)}, ${fullWidth ? "minmax(0, 1fr)" : "minmax(max-content, auto)"})`, width: fullWidth ? "100%" : "max-content" }
  return (
    <div className={cn("min-w-0 w-full max-w-full overflow-x-auto overscroll-x-contain pb-1", className)}>
      <TabsList data-sliding-tabs="true" aria-label={ariaLabel} className={cn("relative grid h-auto gap-1 overflow-hidden rounded-[8px] border-0 bg-secondary p-1 text-muted-foreground", listClassName)} style={listStyle}>
        <TabsPrimitive.Indicator aria-hidden="true" className="pearl-tab-indicator pointer-events-none absolute top-1 bottom-1 left-[var(--active-tab-left)] w-[var(--active-tab-width)] rounded-[4px] bg-card shadow-[0_1px_2px_rgba(0,0,0,0.06)] transition-[left,width] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]" />
        {items.map(({ value, label, icon: Icon, badge, disabled }) => (
          <TabsTrigger key={value} value={value} disabled={disabled} style={{ minWidth: `${minItemWidthRem}rem` }} className={cn(SLIDING_TRIGGER_CLS, triggerClassName)}>
            {Icon && <Icon className={cn("h-3.5 w-3.5 text-current", iconClassName)} />}<span className="whitespace-nowrap">{label}</span>
            {badge != null && <span className={cn("ml-1 inline-flex h-4 min-w-4 shrink-0 items-center justify-center rounded-[4px] bg-muted px-1 font-mono text-[10px] font-normal leading-none tabular-nums text-muted-foreground transition-colors group-aria-selected:bg-primary group-aria-selected:text-primary-foreground", badgeClassName)}>{badge}</span>}
          </TabsTrigger>
        ))}
      </TabsList>
    </div>
  )
}
