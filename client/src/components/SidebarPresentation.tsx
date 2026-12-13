import { t } from "@/i18n";
import { cn } from "@/lib/utils";
import type { SidebarPresentationGroup } from "@/lib/sidebarPresentation";
import { resolveClientRoute } from "@shared/clientRoutes";
import { ArrowsLeftRightIcon, GearSixIcon, GlobeHemisphereWestIcon, HardDrivesIcon, PathIcon, SquaresFourIcon, UsersIcon } from "@phosphor-icons/react";
import { SidebarGroup, SidebarGroupLabel, SidebarMenu, SidebarMenuButton, SidebarMenuItem, useSidebar } from "./ui/sidebar";

const pages = { Home: ["仪表盘", SquaresFourIcon], Hosts: ["主机监控", HardDrivesIcon], Tunnels: ["隧道管理", PathIcon], Rules: ["转发规则", ArrowsLeftRightIcon], Operations: ["运维看板", SquaresFourIcon], Users: ["用户管理", UsersIcon], LookingGlass: ["网络测试", GlobeHemisphereWestIcon], Settings: ["系统设置", GearSixIcon] } as const;

export function pendingPageTitle(path: string, groups: SidebarPresentationGroup[] = []) {
  const cached = groups.flatMap((g) => g.items).find((i) => i.path === path.split(/[?#]/)[0]);
  if (cached) return cached.label;
  const page = resolveClientRoute(path)?.page;
  return t(page && page in pages ? pages[page as keyof typeof pages][0] : "加载中");
}

export function SidebarPresentation({ groups, path }: { groups: SidebarPresentationGroup[]; path: string }) {
  const { state, isMobile } = useSidebar(), collapsed = !isMobile && state === "collapsed";
  return <>{groups.map((group, index) => <SidebarGroup key={index} className={cn(index === 0 ? "pb-2 mobile-sidebar-group" : "mt-1 shrink-0 border-t border-kumo-hairline pt-2 mobile-sidebar-group mobile-sidebar-admin-group")}>
    <SidebarGroupLabel className="px-2 text-[11px] font-medium text-kumo-subtle">{group.label}</SidebarGroupLabel>
    <SidebarMenu className={cn("py-1 mobile-sidebar-menu", collapsed ? "items-center px-0" : "px-2")}>
      {group.items.map((item) => {
        const page = resolveClientRoute(item.path)?.page, Icon = page && page in pages ? pages[page as keyof typeof pages][1] : GlobeHemisphereWestIcon;
        return <SidebarMenuItem key={item.path}><SidebarMenuButton asChild isActive={item.path === path} tooltip={item.label} className={cn("h-10 font-normal mobile-sidebar-menu-button", collapsed && "justify-center")}><span aria-disabled="true" aria-current={item.path === path ? "page" : undefined}><Icon className={cn("sidebar-nav-icon h-4 w-4", collapsed && "h-[18px] w-[18px]")} /><span className={cn(collapsed && "sr-only")}>{item.label}</span></span></SidebarMenuButton></SidebarMenuItem>;
      })}
    </SidebarMenu>
  </SidebarGroup>)}</>;
}
