import { t } from "@/i18n";
import { JustForwardLogo } from "./JustForwardLogo";
import { ArrowsLeftRightIcon, GearSixIcon, GlobeHemisphereWestIcon, HardDrivesIcon, PathIcon, SidebarSimpleIcon, SquaresFourIcon, UsersIcon } from "@phosphor-icons/react";
import { readSiteBranding, type SiteBranding } from "@/lib/siteBranding";
import { readSidebarPresentation, type SidebarPresentationGroup } from "@/lib/sidebarPresentation";
import { resolveClientRoute } from "@shared/clientRoutes";
import { Sidebar, SidebarContent, SidebarGroup, SidebarGroupLabel, SidebarHeader, SidebarInset, SidebarMenu, SidebarMenuButton, SidebarMenuItem, SidebarProvider, SidebarTrigger, useSidebar } from "./ui/sidebar";
import { cn } from "@/lib/utils";

const PAGES = { Home: ["仪表盘", SquaresFourIcon], Hosts: ["主机监控", HardDrivesIcon], Tunnels: ["隧道管理", PathIcon], Rules: ["转发规则", ArrowsLeftRightIcon], Operations: ["运维看板", SquaresFourIcon], Users: ["用户管理", UsersIcon], LookingGlass: ["网络测试", GlobeHemisphereWestIcon], Settings: ["系统设置", GearSixIcon] } as const;

export function pendingPageTitle(path: string, groups: SidebarPresentationGroup[] = []) {
  const cached = groups.flatMap((g) => g.items).find((i) => i.path === path.split(/[?#]/)[0]);
  if (cached) return cached.label;
  const page = resolveClientRoute(path)?.page;
  return t(page && page in PAGES ? PAGES[page as keyof typeof PAGES][0] : "加载中");
}

export function SidebarPresentation({ groups, path }: { groups: SidebarPresentationGroup[]; path: string }) {
  const { state, isMobile } = useSidebar(), collapsed = !isMobile && state === "collapsed";
  return <>{groups.map((g, idx) => (
    <SidebarGroup key={idx} className={cn(idx === 0 ? "px-2 pt-3 pb-2 mobile-sidebar-group" : "mt-1 shrink-0 border-t border-border px-2 pt-3 pb-2 mobile-sidebar-group mobile-sidebar-admin-group")}>
      <SidebarGroupLabel className="geist-eyebrow px-2 text-[var(--ink-subtle)]">{g.label}</SidebarGroupLabel>
      <SidebarMenu className={cn("px-0 py-0 mobile-sidebar-menu", collapsed && "items-center")}>
        {g.items.map((item) => {
          const page = resolveClientRoute(item.path)?.page, Icon = page && page in PAGES ? PAGES[page as keyof typeof PAGES][1] : GlobeHemisphereWestIcon;
          return <SidebarMenuItem key={item.path}><SidebarMenuButton asChild isActive={item.path === path} tooltip={item.label} className={cn("h-9 font-normal mobile-sidebar-menu-button", collapsed && "justify-center")}><span aria-disabled="true" aria-current={item.path === path ? "page" : undefined}><Icon className={cn("sidebar-nav-icon h-4 w-4", collapsed && "h-[17px] w-[17px]")} /><span className={cn(collapsed && "sr-only")}>{item.label}</span></span></SidebarMenuButton></SidebarMenuItem>;
        })}
      </SidebarMenu>
    </SidebarGroup>
  ))}</>;
}

export default function PanelStartView({ branding = readSiteBranding() }: { branding?: SiteBranding } = {}) {
  return <SidebarProvider className="pearl-shell"><PendingWorkspace branding={branding} /></SidebarProvider>;
}

function PendingWorkspace({ branding }: { branding: SiteBranding }) {
  const { state, isMobile, toggleSidebar } = useSidebar(), collapsed = !isMobile && state === "collapsed";
  const logo = <JustForwardLogo size={20} alt={branding.siteTitle} src={branding.siteLogoDataUrl} />;
  const groups = readSidebarPresentation(), path = typeof window === "undefined" ? "/" : window.location.pathname, pageTitle = pendingPageTitle(path, groups);
  return <>
    <Sidebar collapsible="icon" className="pearl-sidebar border-r border-border">
      <SidebarHeader className="h-14 justify-center mobile-sidebar-header">
        <div className={cn("flex w-full items-center gap-2", collapsed ? "justify-center px-0" : "px-2")}>
          {collapsed ? <button type="button" data-icon-button="true" onClick={toggleSidebar} className="pearl-button collapsed-sidebar-logo-button flex h-8 w-8 items-center justify-center rounded-[8px] hover:bg-muted/70 focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30" aria-label={t("展开侧边栏")}>{logo}</button>
            : <div className="flex min-w-0 flex-1 items-center justify-between"><a href="/" className="flex min-w-0 items-center gap-2">{logo}<span className="truncate text-[14px] font-medium tracking-[-0.02em] text-foreground">{branding.siteTitle}</span></a><button type="button" data-icon-button="true" onClick={toggleSidebar} className="pearl-button flex h-8 w-8 shrink-0 items-center justify-center rounded-[8px] text-muted-foreground hover:bg-muted/70 hover:text-foreground focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30" aria-label={t("收起侧边栏")}><SidebarSimpleIcon className="h-4 w-4" /></button></div>}
        </div>
      </SidebarHeader>
      <SidebarContent className="pearl-nav-content gap-1 pb-2 mobile-sidebar-content"><SidebarPresentation groups={groups} path={path} /></SidebarContent>
    </Sidebar>
    <SidebarInset className="pearl-workspace">
      {!isMobile ? <header className="pearl-topbar"><div className="pearl-topbar-crumb"><span className="text-muted-foreground">{branding.siteTitle}</span><span className="text-muted-foreground/50" aria-hidden="true">/</span><span className="font-medium text-foreground">{pageTitle}</span></div></header>
        : <header data-mobile-header="true" className="fixed inset-x-0 top-0 z-40 flex min-h-14 items-center gap-2 border-b border-border bg-background/90 px-3 text-foreground backdrop-blur-[20px]"><SidebarTrigger className="h-8 w-8 rounded-[8px]" /><span className="text-[14px] font-medium tracking-[-0.02em]">{branding.siteTitle}</span></header>}
      <main data-mobile-main="true" className="min-w-0 flex-1 space-y-6 px-4 pb-6 pt-5 sm:px-6 lg:px-8" aria-busy="true"><div className="mx-auto w-full max-w-[1360px]"><h1 className="font-heading text-[22px] font-[450] tracking-[-0.03em] sm:text-[24px]">{pageTitle}</h1></div><span className="sr-only" role="status">{t("正在验证登录，数据将自动更新")}</span></main>
    </SidebarInset>
  </>;
}
