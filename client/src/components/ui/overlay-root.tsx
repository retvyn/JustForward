import * as React from "react"
import { cn } from "@/lib/utils"

const OVERLAY_ROOT_ID = "justforward-overlay-root"
const getOverlayRoot = () => (typeof document === "undefined" ? null : document.getElementById(OVERLAY_ROOT_ID) as HTMLElement | null)
function ensureOverlayRoot() {
  if (typeof document === "undefined") return null
  const existing = getOverlayRoot()
  if (existing) return existing
  const root = document.createElement("div")
  root.id = OVERLAY_ROOT_ID
  root.setAttribute("data-justforward-overlay-root", "")
  return document.body.appendChild(root)
}
export function useOverlayContainer() {
  const [container, setContainer] = React.useState<HTMLElement | null>(getOverlayRoot)
  React.useLayoutEffect(() => { setContainer(ensureOverlayRoot()) }, [])
  return container ?? undefined
}
export function cloneAsChild(children: React.ReactNode, className: string, ref: React.Ref<any> | undefined, props: Record<string, unknown>, attrs: Record<string, unknown>) {
  const child = children as React.ReactElement<any>, cRef = (child as any).ref
  return React.cloneElement(child, { ...props, ...child.props, ...attrs, ref: (n: any) => { for (const r of [ref, cRef]) if (typeof r === "function") r(n); else if (r) (r as React.MutableRefObject<any>).current = n }, className: cn(className, child.props?.className) })
}
export const slot = <E extends React.ElementType, P = React.ComponentProps<E>>(Comp: E, base: string, extra?: Record<string, unknown>): React.FC<P> =>
  ({ className, ...props }: any) => React.createElement(Comp, { ...extra, ...props, className: typeof className === "function" ? (s: unknown) => cn(base, className(s)) : cn(base, className) })
export const asChildSlot = <E extends React.ElementType>(Comp: E, base?: string, extra?: Record<string, unknown>): React.FC<React.ComponentProps<E> & { asChild?: boolean }> =>
  ({ asChild, children, render, className, ...props }: any) => {
    const p = base ? { ...extra, ...props, className: cn(base, className) } : { ...extra, ...props, ...(className !== undefined && { className }) }
    return asChild && React.isValidElement(children) ? React.createElement(Comp, { ...p, render: children }) : React.createElement(Comp, { ...p, render }, children)
  }
export const portalSlot = <E extends React.ElementType>(Comp: E): React.FC<React.ComponentProps<E>> =>
  ({ container, ...props }: any) => { const fallback = useOverlayContainer(); return React.createElement(Comp, { ...props, container: container ?? fallback }) }

type ButtonVariant = "default" | "destructive" | "outline" | "secondary" | "ghost"
type ButtonSize = "default" | "sm" | "lg" | "icon"
export interface ButtonProps extends React.ComponentProps<"button"> { variant?: ButtonVariant | null; size?: ButtonSize | null }
const BTN_BASE = "pearl-button group/button inline-flex shrink-0 items-center justify-center rounded-[8px] border border-transparent bg-clip-padding text-sm font-normal whitespace-nowrap outline-none select-none focus-visible:ring-2 focus-visible:ring-ring/30 disabled:pointer-events-none disabled:opacity-45 [&_svg]:pointer-events-none [&_svg]:shrink-0"
const BTN_VARIANTS: Record<ButtonVariant, string> = {
  default: "bg-primary text-primary-foreground hover:bg-primary/90",
  outline: "bg-card text-foreground [box-shadow:var(--geist-shadow-subtle-2)] hover:bg-secondary/70 hover:text-foreground aria-expanded:bg-secondary aria-expanded:text-foreground",
  secondary: "bg-secondary text-secondary-foreground [box-shadow:var(--geist-shadow-subtle-2)] hover:bg-accent aria-expanded:bg-accent aria-expanded:text-foreground",
  ghost: "bg-transparent text-[var(--ink-secondary)] hover:bg-secondary hover:text-foreground aria-expanded:bg-secondary aria-expanded:text-foreground",
  destructive: "bg-destructive/10 text-destructive [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_25%,transparent)] hover:bg-destructive/15 focus-visible:ring-destructive/25",
}
const BTN_SIZES: Record<ButtonSize, string> = { sm: "h-8 min-w-8 gap-2 px-3 text-[13px]", default: "h-8 min-w-8 gap-2 px-3 text-sm", lg: "h-10 min-w-10 gap-2 px-4 text-sm", icon: "h-8 w-8 p-0" }
export function Button({ className, variant = "default", size = "default", type, ref, ...props }: ButtonProps) {
  const v = variant ?? "default", s = size ?? "default", iconLabel = s === "icon" && !props["aria-label"] && !props["aria-labelledby"] && typeof props.title === "string" && props.title.trim() ? props.title : undefined
  return <button ref={ref} type={type ?? "button"} data-slot="button" data-variant={v} data-size={s} data-theme-part="button" data-icon-button={s === "icon" ? "true" : undefined} className={cn(BTN_BASE, BTN_VARIANTS[v], BTN_SIZES[s], className)} {...props} {...(iconLabel ? { "aria-label": iconLabel } : {})} />
}
export const IconMorph = ({ activeKey, items, className }: { activeKey: string; items: ReadonlyArray<{ key: string; icon: React.ReactNode }>; className?: string }) => (
  <span className={cn("pearl-icon-switch", className)} aria-hidden="true">{items.map((item) => <span key={item.key} className="pearl-icon-switch-slot" data-active={item.key === activeKey ? "true" : "false"}>{item.icon}</span>)}</span>
)
export const IconSwitch = ({ active, activeIcon, inactiveIcon, className }: { active: boolean; activeIcon: React.ReactNode; inactiveIcon: React.ReactNode; className?: string }) => (
  <IconMorph activeKey={active ? "1" : "0"} className={className} items={[{ key: "0", icon: inactiveIcon }, { key: "1", icon: activeIcon }]} />
)
