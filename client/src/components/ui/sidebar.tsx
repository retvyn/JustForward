import * as React from "react"
import { SidebarSimpleIcon } from "@phosphor-icons/react"
import { cn } from "@/lib/utils"
import { useIsMobile } from "@/hooks/useMobile"
import { Button, IconSwitch, cloneAsChild, slot } from "./overlay-root"
import { Tooltip, TooltipContent, TooltipTrigger } from "./tooltip"

const COOKIE = "sidebar:state", W = "var(--theme-sidebar-width, 15rem)", W_ICON = "var(--theme-sidebar-icon-width, 3rem)", W_MOB = "var(--justforward-mobile-sidebar-width, min(16.5rem, calc(100vw - 3.5rem)))"
const IGNORE_SWIPE = 'input, textarea, select, [contenteditable]:not([contenteditable="false"]), [role="slider"], canvas, video, .recharts-wrapper, [data-sidebar-swipe-ignore]'
type SidebarContext = { state: "expanded" | "collapsed"; open: boolean; setOpen: (open: boolean) => void; openMobile: boolean; setOpenMobile: (open: boolean) => void; isMobile: boolean; toggleSidebar: () => void }
const SidebarContext = React.createContext<SidebarContext | null>(null)

function bindSidebarSwipe(doc: Document, getOpen: () => boolean, onOpenChange: (open: boolean) => void) {
  let start: { x: number; y: number; open: boolean } | null = null, claimed = false, touchId: number | null = null
  const cancel = () => { start = null; claimed = false; touchId = null }
  const blocked = () => Boolean(doc.body.dataset.dialogScrollLock || doc.querySelector('[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"], [role="menu"][data-state="open"], [role="listbox"][data-state="open"]'))
  const canStart = (target: EventTarget | null) => {
    if (!(target instanceof Element) || !target.closest("[data-sidebar-wrapper]") || target.closest(IGNORE_SWIPE)) return false
    for (let n: Element | null = target; n && n !== doc.body; n = n.parentElement) if (n.scrollWidth > n.clientWidth + 2 && /^(auto|scroll)$/.test(getComputedStyle(n).overflowX)) return false
    return true
  }
  const track = (x: number, y: number) => {
    if (!start) return false
    const dx = x - start.x, dy = y - start.y, ax = Math.abs(dx), ay = Math.abs(dy), dir = start.open ? -1 : 1
    if (!claimed) { if (Math.max(ax, ay) < 10) return false; if (ay > ax || dx * dir < 0 || (Math.max(ax, ay) > 24 && ax < ay * 1.35)) { cancel(); return false } if (ax >= ay * 1.35) claimed = true }
    return claimed
  }
  const onStart = (ev: TouchEvent) => { cancel(); if (ev.touches.length !== 1 || blocked() || !canStart(ev.target)) return; const t = ev.touches[0], open = getOpen(); if (open || (t.clientX >= 0 && t.clientX <= Math.min(72, doc.documentElement.clientWidth * 0.2))) { start = { x: t.clientX, y: t.clientY, open }; touchId = t.identifier } }
  const onMove = (ev: TouchEvent) => { if (touchId === null) return; if (ev.touches.length !== 1 || blocked() || !ev.cancelable) return cancel(); const t = Array.from(ev.touches).find((i) => i.identifier === touchId); if (t && track(t.clientX, t.clientY)) ev.preventDefault() }
  const onEnd = (ev: TouchEvent) => {
    if (touchId === null) return
    const t = Array.from(ev.changedTouches).find((i) => i.identifier === touchId)
    if (!t || blocked() || ev.touches.length) return cancel()
    track(t.clientX, t.clientY)
    const a = start, wasClaimed = claimed, next = a && wasClaimed && Math.abs(t.clientX - a.x) >= 56 && Math.abs(t.clientX - a.x) >= Math.abs(t.clientY - a.y) * 1.35 && (t.clientX - a.x) * (a.open ? -1 : 1) > 0 ? !a.open : null
    cancel(); if (wasClaimed && ev.cancelable) ev.preventDefault(); if (next !== null) onOpenChange(next)
  }
  const opts = [["touchstart", onStart, true], ["touchmove", onMove, false], ["touchend", onEnd, false], ["touchcancel", cancel, true]] as const
  opts.forEach(([e, fn, passive]) => doc.addEventListener(e, fn as EventListener, { capture: true, passive }))
  return () => { cancel(); opts.forEach(([e, fn]) => doc.removeEventListener(e, fn as EventListener, true)) }
}

export function useSidebar() { const ctx = React.useContext(SidebarContext); if (!ctx) throw new Error("useSidebar must be used within a SidebarProvider."); return ctx }

export function SidebarProvider({ defaultOpen = true, className, style, children, ...props }: React.ComponentProps<"div"> & { defaultOpen?: boolean }) {
  const isMobile = useIsMobile(), [openMobile, setOpenMobile] = React.useState(false)
  const [open, _setOpen] = React.useState(() => {
    if (typeof document === "undefined") return defaultOpen
    const v = document.cookie.split("; ").find((r) => r.startsWith(`${COOKIE}=`))?.slice(COOKIE.length + 1)
    return v === "true" ? true : v === "false" ? false : defaultOpen
  })
  const setOpen = React.useCallback((val: boolean | ((v: boolean) => boolean)) => _setOpen((prev) => { const next = typeof val === "function" ? val(prev) : val; document.cookie = `${COOKIE}=${next}; path=/; max-age=604800`; return next }), [])
  const toggleSidebar = React.useCallback(() => (isMobile ? setOpenMobile((v) => !v) : setOpen((v) => !v)), [isMobile, setOpen])
  React.useEffect(() => { const onKey = (e: KeyboardEvent) => { if (e.key === "b" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); toggleSidebar() } }; window.addEventListener("keydown", onKey); return () => window.removeEventListener("keydown", onKey) }, [toggleSidebar])
  const state = isMobile || open ? "expanded" : "collapsed"
  const ctx = React.useMemo<SidebarContext>(() => ({ state, open, setOpen, isMobile, openMobile, setOpenMobile, toggleSidebar }), [state, open, setOpen, isMobile, openMobile, toggleSidebar])
  return <SidebarContext.Provider value={ctx}><div data-sidebar-wrapper="" className={cn("group/sidebar-wrapper flex min-h-svh w-full", className)} style={style} {...props}>{children}</div></SidebarContext.Provider>
}

export function Sidebar({ side = "left", collapsible = "icon", className, children, ref, ...props }: React.ComponentProps<"div"> & { side?: "left" | "right"; collapsible?: "offcanvas" | "icon" | "none" }) {
  const { isMobile, state, openMobile, setOpenMobile } = useSidebar()
  React.useEffect(() => (!isMobile ? undefined : bindSidebarSwipe(document, () => openMobile, setOpenMobile)), [isMobile, openMobile, setOpenMobile])
  if (isMobile) return <>{openMobile && <div className="fixed inset-0 z-50 bg-black/55" onClick={() => setOpenMobile(false)} />}<div data-mobile-sidebar="true" data-state={openMobile ? "open" : "closed"} style={{ width: W_MOB }} ref={ref} {...props} className={cn("fixed inset-y-0 left-0 z-50 flex h-dvh max-h-dvh flex-col overflow-hidden bg-sidebar text-sidebar-foreground transition-transform duration-200 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none", openMobile ? "translate-x-0" : "-translate-x-full", className)}>{children}</div></>
  const isCollapsed = state === "collapsed", width = isCollapsed ? W_ICON : W
  return <div ref={ref} className="group peer hidden md:block text-sidebar-foreground" data-state={state} data-collapsible={isCollapsed ? collapsible : ""} data-variant="sidebar" data-side={side}><div data-sidebar="spacer" className="relative h-svh bg-transparent" style={{ width }} /><div {...props} data-sidebar="container" className={cn("fixed inset-y-0 left-0 z-10 hidden h-svh border-r border-border md:flex", className)} style={{ width }}><div data-sidebar="sidebar" className="flex h-full w-full flex-col bg-sidebar">{children}</div></div></div>
}

export function SidebarTrigger({ className, onClick, ...props }: React.ComponentProps<typeof Button>) {
  const { isMobile, open, openMobile, toggleSidebar } = useSidebar()
  return <Button data-sidebar="trigger" variant="ghost" size="icon" aria-label="Toggle Sidebar" className={cn("h-8 w-8", className)} onClick={(e) => { onClick?.(e); toggleSidebar() }} {...props}><IconSwitch active={isMobile ? openMobile : open} activeIcon={<SidebarSimpleIcon weight="fill" className="h-4 w-4" />} inactiveIcon={<SidebarSimpleIcon className="h-4 w-4" />} /><span className="sr-only">Toggle Sidebar</span></Button>
}

export const SidebarInset = slot("div", "relative flex min-h-svh flex-1 flex-col bg-transparent")
export const SidebarHeader = slot("div", "flex shrink-0 flex-col gap-2 p-2", { "data-sidebar": "header" })
export const SidebarFooter = slot("div", "flex shrink-0 flex-col gap-2 p-2", { "data-sidebar": "footer" })
export const SidebarContent = slot("div", "flex min-h-0 flex-1 flex-col gap-2 overflow-y-auto overflow-x-hidden", { "data-sidebar": "content" })
export const SidebarGroup = slot("div", "relative flex w-full min-w-0 shrink-0 flex-col p-2", { "data-sidebar": "group" })
export const SidebarGroupLabel = slot("div", "duration-150 mb-1 flex h-6 shrink-0 items-center rounded-[8px] px-2 text-xs font-normal text-sidebar-foreground/70 outline-none ring-sidebar-ring transition-opacity ease-[cubic-bezier(0.2,0,0,1)] focus-visible:ring-2 [&>svg]:size-4 [&>svg]:shrink-0 group-data-[collapsible=icon]:-mt-6 group-data-[collapsible=icon]:mb-0 group-data-[collapsible=icon]:opacity-0", { "data-sidebar": "group-label" })
export const SidebarMenu = slot("ul", "flex w-full min-w-0 flex-col gap-1", { "data-sidebar": "menu" })
export const SidebarMenuItem = slot("li", "group/menu-item relative", { "data-sidebar": "menu-item" })

const MENU_BTN_CLS = "peer/menu-button relative flex h-9 w-full items-center gap-2 rounded-[8px] px-2 py-0 text-left text-[13px] outline-none ring-sidebar-ring transition-[transform,background-color,color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:bg-muted/70 hover:text-foreground focus-visible:ring-2 active:scale-[0.98] active:bg-muted active:text-foreground disabled:pointer-events-none disabled:opacity-50 aria-disabled:pointer-events-none aria-disabled:opacity-50 data-[active=true]:bg-card data-[active=true]:text-foreground data-[state=open]:hover:bg-muted/70 data-[state=open]:hover:text-foreground group-data-[collapsible=icon]:!size-8 group-data-[collapsible=icon]:!justify-center group-data-[collapsible=icon]:!p-0 [&>span:last-child]:min-w-0 [&>span:last-child]:truncate [&>svg]:size-4 [&>svg]:shrink-0 motion-reduce:transition-none"
export function SidebarMenuButton({ asChild = false, isActive = false, tooltip, className, children, ref, ...props }: React.ComponentProps<"button"> & { asChild?: boolean; isActive?: boolean; tooltip?: string | React.ComponentProps<typeof TooltipContent> }) {
  const { isMobile, state } = useSidebar(), cls = cn(MENU_BTN_CLS, className)
  const btn = asChild && React.isValidElement(children) ? cloneAsChild(children, cls, ref, props, { "data-sidebar": "menu-button", "data-active": isActive }) : <button ref={ref} type="button" data-sidebar="menu-button" data-active={isActive} className={cls} {...props}>{children}</button>
  return !tooltip ? btn : <Tooltip><TooltipTrigger asChild>{btn}</TooltipTrigger><TooltipContent side="right" align="center" hidden={state !== "collapsed" || isMobile} {...(typeof tooltip === "string" ? { children: tooltip } : tooltip)} /></Tooltip>
}
