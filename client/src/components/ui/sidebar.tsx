import * as React from "react"
import { SidebarSimpleIcon } from "@phosphor-icons/react"
import { cn } from "@/lib/utils"
import { Button } from "./button"
import { IconSwitch } from "./icon-switch"
import { Tooltip, TooltipContent, TooltipTrigger } from "./tooltip"
import { useIsMobile } from "@/hooks/useMobile"
import { bindSidebarSwipe } from "@/lib/sidebarSwipe"
import { cloneAsChild, slot } from "./overlay-root"

const SIDEBAR_COOKIE_NAME = "sidebar:state", SIDEBAR_COOKIE_MAX_AGE = 60 * 60 * 24 * 7
const SIDEBAR_WIDTH = "var(--theme-sidebar-width, 15rem)", SIDEBAR_WIDTH_ICON = "var(--theme-sidebar-icon-width, 3rem)"
const SIDEBAR_WIDTH_MOBILE = "var(--justforward-mobile-sidebar-width, min(16.5rem, calc(100vw - 3.5rem)))"
type SidebarContext = { state: "expanded" | "collapsed"; open: boolean; setOpen: (open: boolean) => void; openMobile: boolean; setOpenMobile: (open: boolean) => void; isMobile: boolean; toggleSidebar: () => void }
const SidebarContext = React.createContext<SidebarContext | null>(null)

function getInitialSidebarOpen(defaultOpen: boolean) {
  if (typeof document === "undefined") return defaultOpen
  const v = document.cookie.split("; ").find((r) => r.startsWith(`${SIDEBAR_COOKIE_NAME}=`))?.slice(SIDEBAR_COOKIE_NAME.length + 1)
  return v === "true" ? true : v === "false" ? false : defaultOpen
}
export function useSidebar() {
  const ctx = React.useContext(SidebarContext)
  if (!ctx) throw new Error("useSidebar must be used within a SidebarProvider.")
  return ctx
}

export function SidebarProvider({ defaultOpen = true, open: openProp, onOpenChange: setOpenProp, className, style, children, ...props }: React.ComponentProps<"div"> & { defaultOpen?: boolean; open?: boolean; onOpenChange?: (open: boolean) => void }) {
  const isMobile = useIsMobile(), [openMobile, setOpenMobile] = React.useState(false), [_open, _setOpen] = React.useState(() => getInitialSidebarOpen(defaultOpen))
  const open = openProp ?? _open
  const setOpen = React.useCallback((value: boolean | ((value: boolean) => boolean)) => {
    const next = typeof value === "function" ? value(open) : value
    if (setOpenProp) setOpenProp(next); else _setOpen(next)
    document.cookie = `${SIDEBAR_COOKIE_NAME}=${next}; path=/; max-age=${SIDEBAR_COOKIE_MAX_AGE}`
  }, [setOpenProp, open])
  const toggleSidebar = React.useCallback(() => (isMobile ? setOpenMobile((v) => !v) : setOpen((v) => !v)), [isMobile, setOpen])
  React.useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => { if (e.key === "b" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); toggleSidebar() } }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [toggleSidebar])
  const state = isMobile || open ? "expanded" : "collapsed"
  const contextValue = React.useMemo<SidebarContext>(() => ({ state, open, setOpen, isMobile, openMobile, setOpenMobile, toggleSidebar }), [state, open, setOpen, isMobile, openMobile, setOpenMobile, toggleSidebar])
  return (
    <SidebarContext.Provider value={contextValue}>
      <div data-sidebar-wrapper="" className={cn("group/sidebar-wrapper flex min-h-svh w-full", className)} style={style} {...props}>{children}</div>
    </SidebarContext.Provider>
  )
}

export function Sidebar({ side = "left", variant = "sidebar", collapsible = "offcanvas", className, children, ref, ...props }: React.ComponentProps<"div"> & { side?: "left" | "right"; variant?: "sidebar" | "floating" | "inset"; collapsible?: "offcanvas" | "icon" | "none" }) {
  const { isMobile, state, openMobile, setOpenMobile } = useSidebar()
  React.useEffect(() => {
    if (!isMobile || collapsible === "none") return
    return bindSidebarSwipe(document, { side, getOpen: () => openMobile, onOpenChange: setOpenMobile })
  }, [isMobile, collapsible, side, openMobile, setOpenMobile])
  if (collapsible === "none") return <div className={cn("flex h-full flex-col bg-sidebar text-sidebar-foreground", className)} style={{ width: SIDEBAR_WIDTH }} ref={ref} {...props}>{children}</div>
  if (isMobile) {
    return (
      <>
        {openMobile && <div className="fixed inset-0 z-50 bg-black/55" onClick={() => setOpenMobile(false)} />}
        <div data-mobile-sidebar="true" data-state={openMobile ? "open" : "closed"} style={{ width: SIDEBAR_WIDTH_MOBILE }} ref={ref} {...props} className={cn("fixed inset-y-0 z-50 flex h-dvh max-h-dvh flex-col overflow-hidden bg-sidebar text-sidebar-foreground transition-transform duration-200 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none", side === "left" ? "left-0" : "right-0", openMobile ? "translate-x-0" : side === "left" ? "-translate-x-full" : "translate-x-full", className)}>{children}</div>
      </>
    )
  }
  const isCollapsed = state === "collapsed", isIcon = isCollapsed && collapsible === "icon", isOffcanvas = isCollapsed && collapsible === "offcanvas", isBoxed = variant === "floating" || variant === "inset"
  const spacerWidth = isOffcanvas ? "0px" : isIcon ? (isBoxed ? `calc(${SIDEBAR_WIDTH_ICON} + 1rem)` : SIDEBAR_WIDTH_ICON) : SIDEBAR_WIDTH
  const fixedWidth = isIcon ? (isBoxed ? `calc(${SIDEBAR_WIDTH_ICON} + 1rem + 2px)` : SIDEBAR_WIDTH_ICON) : SIDEBAR_WIDTH
  return (
    <div ref={ref} className="group peer hidden md:block text-sidebar-foreground" data-state={state} data-collapsible={isCollapsed ? collapsible : ""} data-variant={variant} data-side={side}>
      <div data-sidebar="spacer" className={cn("relative h-svh bg-transparent", side === "right" && "rotate-180")} style={{ width: spacerWidth }} />
      <div {...props} data-sidebar="container" className={cn("fixed inset-y-0 z-10 hidden h-svh md:flex", collapsible === "offcanvas" && "transition-transform duration-200 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none", side === "left" ? "left-0" : "right-0", isBoxed ? "p-2" : "border-r border-border", className)} style={{ width: fixedWidth, transform: isOffcanvas ? (side === "left" ? "translate3d(-100%, 0, 0)" : "translate3d(100%, 0, 0)") : "translate3d(0, 0, 0)" }}>
        <div data-sidebar="sidebar" className={cn("flex h-full w-full flex-col bg-sidebar", isBoxed && "rounded-[8px] bg-clip-padding [box-shadow:var(--geist-shadow-subtle)]")}>{children}</div>
      </div>
    </div>
  )
}

export function SidebarTrigger({ className, onClick, ...props }: React.ComponentProps<typeof Button>) {
  const { isMobile, open, openMobile, toggleSidebar } = useSidebar()
  const active = isMobile ? openMobile : open
  return (
    <Button data-sidebar="trigger" variant="ghost" size="icon" aria-label="Toggle Sidebar" className={cn("h-8 w-8", className)} onClick={(e) => { onClick?.(e); toggleSidebar() }} {...props}>
      <IconSwitch
        active={active}
        activeIcon={<SidebarSimpleIcon weight="fill" className="h-4 w-4" />}
        inactiveIcon={<SidebarSimpleIcon className="h-4 w-4" />}
      />
      <span className="sr-only">Toggle Sidebar</span>
    </Button>
  )
}

export const SidebarInset = slot("div", "relative flex min-h-svh flex-1 flex-col bg-transparent")
export const SidebarHeader = slot("div", "flex shrink-0 flex-col gap-2 p-2", { "data-sidebar": "header" })
export const SidebarFooter = slot("div", "flex shrink-0 flex-col gap-2 p-2", { "data-sidebar": "footer" })
export const SidebarContent = slot("div", "flex min-h-0 flex-1 flex-col gap-2 overflow-y-auto overflow-x-hidden", { "data-sidebar": "content" })
export const SidebarGroup = slot("div", "relative flex w-full min-w-0 shrink-0 flex-col p-2", { "data-sidebar": "group" })
export const SidebarMenu = slot("ul", "flex w-full min-w-0 flex-col gap-1", { "data-sidebar": "menu" })
export const SidebarMenuItem = slot("li", "group/menu-item relative", { "data-sidebar": "menu-item" })

export function SidebarGroupLabel({ className, asChild = false, children, ref, ...props }: React.ComponentProps<"div"> & { asChild?: boolean }) {
  const cls = cn("duration-150 mb-1 flex h-6 shrink-0 items-center rounded-[8px] px-2 text-xs font-normal text-sidebar-foreground/70 outline-none ring-sidebar-ring transition-opacity ease-[cubic-bezier(0.2,0,0,1)] focus-visible:ring-2 [&>svg]:size-4 [&>svg]:shrink-0 group-data-[collapsible=icon]:-mt-6 group-data-[collapsible=icon]:mb-0 group-data-[collapsible=icon]:opacity-0", className)
  return asChild && React.isValidElement(children) ? cloneAsChild(children, cls, ref, props, { "data-sidebar": "group-label" }) : <div ref={ref} data-sidebar="group-label" className={cls} {...props}>{children}</div>
}

const sidebarMenuButtonVariants = (variant: "default" | "outline" = "default", size: "default" | "sm" | "lg" = "default") => cn(
  "peer/menu-button relative flex h-9 w-full items-center gap-2 rounded-[8px] px-2 py-0 text-left text-[13px] outline-none ring-sidebar-ring transition-[transform,background-color,color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:bg-muted/70 hover:text-foreground focus-visible:ring-2 active:scale-[0.98] active:bg-muted active:text-foreground disabled:pointer-events-none disabled:opacity-50 group-has-[[data-sidebar=menu-action]]/menu-item:pr-8 aria-disabled:pointer-events-none aria-disabled:opacity-50 data-[active=true]:bg-card data-[active=true]:text-foreground data-[state=open]:hover:bg-muted/70 data-[state=open]:hover:text-foreground group-data-[collapsible=icon]:!size-8 group-data-[collapsible=icon]:!justify-center group-data-[collapsible=icon]:!p-0 [&>span:last-child]:min-w-0 [&>span:last-child]:truncate [&>svg]:size-4 [&>svg]:shrink-0 motion-reduce:transition-none",
  variant === "outline" && "bg-background [box-shadow:var(--geist-shadow-subtle-2)] hover:bg-muted hover:text-foreground",
  size === "sm" && "text-xs", size === "lg" && "text-sm group-data-[collapsible=icon]:!p-0",
)

const SidebarMenuButton = ({ asChild = false, isActive = false, variant = "default", size = "default", tooltip, className, children, ref, ...props }: React.ComponentProps<"button"> & { asChild?: boolean; isActive?: boolean; tooltip?: string | React.ComponentProps<typeof TooltipContent>; variant?: "default" | "outline"; size?: "default" | "sm" | "lg" }) => {
  const { isMobile, state } = useSidebar(), cls = cn(sidebarMenuButtonVariants(variant, size), className)
  const button = asChild && React.isValidElement(children)
    ? cloneAsChild(children, cls, ref, props, { "data-sidebar": "menu-button", "data-size": size, "data-active": isActive })
    : <button ref={ref} type="button" data-sidebar="menu-button" data-size={size} data-active={isActive} className={cls} {...props}>{children}</button>
  return !tooltip ? button : <Tooltip><TooltipTrigger asChild>{button}</TooltipTrigger><TooltipContent side="right" align="center" hidden={state !== "collapsed" || isMobile} {...(typeof tooltip === "string" ? { children: tooltip } : tooltip)} /></Tooltip>
}
export { SidebarMenuButton }
