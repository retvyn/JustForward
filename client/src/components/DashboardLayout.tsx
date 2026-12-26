import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useLocation } from "wouter";
import { ArrowsClockwiseIcon, ArrowsLeftRightIcon, BellSlashIcon, CaretUpDownIcon, CheckCircleIcon, GearSixIcon, GlobeHemisphereWestIcon, HardDrivesIcon, KeyIcon, LightningIcon, PathIcon, RocketLaunchIcon, SidebarSimpleIcon, SignOutIcon, SpinnerGapIcon, SquaresFourIcon, UserCircleIcon, UsersIcon, WarningIcon, type Icon } from "@phosphor-icons/react";
import { t } from "@/i18n";
import { useAuth } from "@/_core/hooks/useAuth";
import { AvatarPicker } from "@/components/AvatarPicker";
import { compareVersions } from "@/components/hosts/hostDisplay";
import { JustForwardLogo } from "@/components/JustForwardLogo";
import ThemeSwitcher, { LanguageSelector } from "@/components/ThemeSwitcher";
import { UserAvatar } from "@/components/UserAvatar";
import { Alert, AlertDescription, AlertTitle, Button, Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle, DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger, IconMorph, Input, Label, Progress, Sidebar, SidebarContent, SidebarFooter, SidebarGroup, SidebarGroupLabel, SidebarHeader, SidebarInset, SidebarMenu, SidebarMenuButton, SidebarMenuItem, SidebarProvider, SidebarTrigger, Tooltip, TooltipContent, TooltipTrigger, useSidebar } from "@/components/ui";
import { usePageVisible } from "@/hooks/usePageVisible";
import { migrateLegacyAvatarValue } from "@/lib/avatar";
import { toast } from "@/lib/localizedToast";
import { DialogActions, lsGet, lsSet, SpinButton } from "@/lib/pagePrimitives";
import { getPanelUpgradeProgress, isPanelUpgradeStartPending, isTerminalFailedPanelUpgradeStatus, PANEL_UPGRADE_REFRESH_DELAY_MS, PANEL_UPGRADE_REFRESH_KEY, pickLatestUpdateInfo, readPanelUpgradeRefresh, startPanelUpgradeRefresh, useManualUpdateCheckPending, type PanelUpgradeRefresh } from "@/lib/panelUpgrade";
import { isAuthenticationFailure } from "@/lib/queryPolicy";
import { prefetchRoute } from "@/lib/routeModules";
import { readSidebarPresentation, saveSidebarPresentation } from "@/lib/sidebarPresentation";
import { readSiteBranding } from "@/lib/siteBranding";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";
import { ADMIN_VISIT_CHECK_INTERVAL_MS } from "@shared/const";
import { formatVersionLabel } from "@shared/versions";
import PanelStartView, { pendingPageTitle, SidebarPresentation } from "./PanelStartView";

type SidebarNavItem = { icon: Icon; label: string; path: string };
type PanelUpgradeSession = { targetVersion: string; startedAt: number };
const DISPLAY_NAME_MAX_LENGTH = 24, UPGRADE_SESSION_KEY = "justforward.panel.upgrade", DISMISSED_KEY = "justforward.panel.upgrade.dismissedVersion", UPGRADE_TTL_MS = 2 * 60 * 60 * 1000;
const ACTIVE_UPGRADE_STATES = new Set(["running", "success", "waiting_assets", "error"]), BOX_CLS = "rounded-[4px] border border-border bg-background bg-clip-padding p-3";
const normVer = (v: string | null | undefined) => String(v || "").trim().replace(/^v/i, "");
const ssGet = (k: string) => { try { return typeof window === "undefined" ? null : window.sessionStorage.getItem(k); } catch { return null; } };
const ssSet = (k: string, v: string | null) => { try { if (typeof window !== "undefined") v === null ? window.sessionStorage.removeItem(k) : window.sessionStorage.setItem(k, v); } catch {} };
const readUpgradeSession = (): PanelUpgradeSession | null => {
  try {
    const raw = ssGet(UPGRADE_SESSION_KEY); if (!raw) return null;
    const v = JSON.parse(raw), startedAt = Number(v?.startedAt);
    if (!v?.targetVersion || !Number.isFinite(startedAt) || Date.now() - startedAt > UPGRADE_TTL_MS) { ssSet(UPGRADE_SESSION_KEY, null); return null; }
    return { targetVersion: String(v.targetVersion), startedAt };
  } catch { ssSet(UPGRADE_SESSION_KEY, null); return null; }
};
const bindPageResume = (fn: () => void) => { window.addEventListener("focus", fn); window.addEventListener("pageshow", fn); document.addEventListener("visibilitychange", fn); return () => { window.removeEventListener("focus", fn); window.removeEventListener("pageshow", fn); document.removeEventListener("visibilitychange", fn); }; };

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  const { loading, user } = useAuth();
  if (loading) return <PanelStartView />;
  if (!user) { if (typeof window !== "undefined" && window.location.pathname !== "/login") window.location.href = "/login"; return null; }
  return <SidebarProvider data-theme-part="shell" className="pearl-shell"><DashboardLayoutContent>{children}</DashboardLayoutContent></SidebarProvider>;
}

function DashboardLayoutContent({ children }: { children: React.ReactNode }) {
  const { user, logout } = useAuth(), [location, setLocation] = useLocation(), { state, toggleSidebar, isMobile, setOpenMobile } = useSidebar();
  const mobileHeaderRef = useRef<HTMLDivElement | null>(null), routePrefetchTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const isDesktopCollapsed = !isMobile && state === "collapsed", isAdmin = user?.role === "admin";
  const cancelPrefetch = () => clearTimeout(routePrefetchTimer.current);
  useEffect(() => () => clearTimeout(routePrefetchTimer.current), []);
  const warmRoute = (p: string, delayed = false) => { cancelPrefetch(); if (delayed) routePrefetchTimer.current = setTimeout(() => prefetchRoute(p, user?.role), 120); else prefetchRoute(p, user?.role); };
  const utils = trpc.useUtils(), pageVisible = usePageVisible(), [deferBg, setDeferBg] = useState(true);
  useEffect(() => { const id = window.setTimeout(() => setDeferBg(false), 1200); return () => window.clearTimeout(id); }, []);
  const { data: publicInfo, isFetched: publicInfoFetched } = trpc.system.publicInfo.useQuery(undefined, { enabled: !!user, refetchOnWindowFocus: false, retry: false });
  const { data: systemSettings, isFetched: systemSettingsFetched } = trpc.system.getSettings.useQuery(undefined, { enabled: !!user, refetchOnWindowFocus: false, retry: false });
  const canAutoCheck = isAdmin && pageVisible && !deferBg && !!systemSettings && (systemSettings as any)?.updateAutoCheckEnabled !== false && (systemSettings as any)?.updateAutoCheckEnabled !== "false";
  const { data: updateInfo } = trpc.system.checkUpdate.useQuery(undefined, { enabled: canAutoCheck, refetchInterval: false, refetchOnWindowFocus: true, refetchOnReconnect: false, retry: false, staleTime: ADMIN_VISIT_CHECK_INTERVAL_MS });
  useEffect(() => { if (canAutoCheck) void utils.system.checkUpdate.fetch(undefined, { staleTime: ADMIN_VISIT_CHECK_INTERVAL_MS, retry: false }).catch(() => {}); }, [location, user?.id, canAutoCheck, utils]);
  const [cachedBranding] = useState(() => readSiteBranding());
  const siteTitle = publicInfo ? String((publicInfo as any)?.siteName || (publicInfo as any)?.siteTitle || "").trim() || "JustForward" : cachedBranding.siteTitle;
  const logoSrc = publicInfo ? String(publicInfo.siteLogoDataUrl || "").trim() : cachedBranding.siteLogoDataUrl;
  const [displayLogoSrc, setDisplayLogoSrc] = useState(logoSrc), [logoLoadFailed, setLogoLoadFailed] = useState(false);
  const logoMark = logoLoadFailed ? <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded-[4px] bg-primary text-primary-foreground"><LightningIcon className="h-3.5 w-3.5" /></div> : displayLogoSrc ? <img src={displayLogoSrc} alt={siteTitle} className="h-6 w-6 shrink-0 rounded-[4px] object-contain" onError={() => setLogoLoadFailed(true)} /> : <JustForwardLogo size={22} alt={siteTitle} />;
  const [showUpgradeDialog, setShowUpgradeDialog] = useState(false), [upgradeCountdown, setUpgradeCountdown] = useState<number | null>(null);
  const [upgradeRefresh, setUpgradeRefresh] = useState<PanelUpgradeRefresh | null>(() => { try { const s = readPanelUpgradeRefresh(window.sessionStorage); return s?.completed ? null : s; } catch { return null; } });
  const [bgUpgrade, setBgUpgrade] = useState<PanelUpgradeSession | null>(() => readUpgradeSession()), [dismissedVer, setDismissedVer] = useState(() => normVer(lsGet(DISMISSED_KEY)));
  const upgradeRefreshScheduled = upgradeRefresh !== null;
  const { data: upgradeStatus, refetch: refetchUpgradeStatus } = trpc.system.upgradeStatus.useQuery(undefined, { enabled: isAdmin, refetchInterval: (q) => (isAuthenticationFailure(q.state.error) ? false : ((q.state.data as any)?.job?.status === "running" || bgUpgrade ? 2000 : false)), refetchOnWindowFocus: false, refetchIntervalInBackground: true, refetchOnReconnect: true, retry: false });
  const { data: panelUrlRollout } = trpc.system.panelUrlRolloutStatus.useQuery(undefined, { enabled: isAdmin, refetchInterval: (q) => (isAuthenticationFailure(q.state.error) ? false : q.state.data?.status === "running" ? 2000 : (q.state.data?.hasAlert && !q.state.data?.dismissed ? 30_000 : false)), refetchIntervalInBackground: false, refetchOnWindowFocus: true, retry: false });
  const dismissRolloutAlert = trpc.system.dismissPanelUrlRolloutAlert.useMutation({ onSuccess: () => { void utils.system.panelUrlRolloutStatus.invalidate(); }, onError: (e) => toast.error(e.message || t("操作失败")) });
  const startUpgradeMut = trpc.system.startUpgrade.useMutation({
    onSuccess: (data) => {
      if (isPanelUpgradeStartPending(data)) { ssSet(UPGRADE_SESSION_KEY, null); setBgUpgrade(null); toast.info(data?.pendingReason || t("发布资产仍在构建中，请稍后重试")); void refetchUpgradeStatus(); return; }
      const targetVersion = data?.targetVersion || upgradeTargetVersion || "";
      if (targetVersion) {
        const next: PanelUpgradeSession = { targetVersion, startedAt: Date.now() };
        utils.system.upgradeStatus.setData(undefined, (prev) => prev ? { ...prev, job: { ...prev.job, status: "running", startedAt: new Date(next.startedAt).toISOString(), finishedAt: null, targetVersion, error: null, logs: ["[JustForward] Starting upgrade in background"] } } : prev);
        setBgUpgrade(next); ssSet(UPGRADE_SESSION_KEY, JSON.stringify(next));
      }
      setShowUpgradeDialog(false); toast.success(t("升级任务已在后台执行")); void refetchUpgradeStatus();
    },
    onError: (e) => toast.error(e.message || t("启动升级失败")),
  });
  const scheduleUpgradeRefresh = useCallback((jobKey: string) => {
    ssSet(UPGRADE_SESSION_KEY, null); if (upgradeRefresh) return;
    const next = { jobKey, deadline: Date.now() + PANEL_UPGRADE_REFRESH_DELAY_MS };
    try { const s = readPanelUpgradeRefresh(window.sessionStorage); if (s?.jobKey === jobKey && s.completed) return; ssSet(PANEL_UPGRADE_REFRESH_KEY, JSON.stringify(next)); } catch {}
    setUpgradeRefresh(next);
  }, [upgradeRefresh]);
  useEffect(() => {
    if (!isAdmin || !upgradeRefresh) return;
    const refresh = startPanelUpgradeRefresh(upgradeRefresh.deadline, { now: Date.now, timers: window, onCountdown: setUpgradeCountdown, onRefresh: () => { ssSet(PANEL_UPGRADE_REFRESH_KEY, JSON.stringify({ ...upgradeRefresh, completed: true })); window.location.reload(); } });
    const unbind = bindPageResume(refresh.check);
    return () => { refresh.dispose(); unbind(); };
  }, [isAdmin, upgradeRefresh]);
  useEffect(() => (!isAdmin || !bgUpgrade || upgradeRefreshScheduled) ? undefined : bindPageResume(() => { void refetchUpgradeStatus(); }), [isAdmin, bgUpgrade, upgradeRefreshScheduled, refetchUpgradeStatus]);
  useEffect(() => {
    setLogoLoadFailed(false); if (!logoSrc) { setDisplayLogoSrc(""); return; } if (logoSrc === displayLogoSrc) return;
    let disposed = false; const img = new window.Image();
    img.onload = () => { if (!disposed) setDisplayLogoSrc(logoSrc); };
    img.onerror = () => { if (!disposed && !displayLogoSrc) setLogoLoadFailed(true); };
    img.src = logoSrc; return () => { disposed = true; };
  }, [displayLogoSrc, logoSrc]);
  useEffect(() => { if (typeof document !== "undefined") document.title = siteTitle; }, [siteTitle]);
  useEffect(() => {
    if (upgradeStatus?.job?.status !== "running" || bgUpgrade || !upgradeStatus.job.targetVersion) return;
    const next: PanelUpgradeSession = { targetVersion: upgradeStatus.job.targetVersion, startedAt: upgradeStatus.job.startedAt ? new Date(upgradeStatus.job.startedAt).getTime() : Date.now() };
    setBgUpgrade(next); ssSet(UPGRADE_SESSION_KEY, JSON.stringify(next));
  }, [bgUpgrade, upgradeStatus?.job?.startedAt, upgradeStatus?.job?.status, upgradeStatus?.job?.targetVersion]);
  useEffect(() => { if (upgradeStatus?.job?.status === "success") scheduleUpgradeRefresh(JSON.stringify(["upgrade", upgradeStatus.job.targetVersion, upgradeStatus.job.startedAt])); }, [scheduleUpgradeRefresh, upgradeStatus?.job]);
  useEffect(() => {
    if (!bgUpgrade?.targetVersion || upgradeStatus?.job?.status === "running") return;
    if (isTerminalFailedPanelUpgradeStatus(upgradeStatus?.job?.status) || Date.now() - bgUpgrade.startedAt > UPGRADE_TTL_MS) { ssSet(UPGRADE_SESSION_KEY, null); setBgUpgrade(null); return; }
    if (!upgradeStatus?.currentVersion || compareVersions(upgradeStatus.currentVersion, bgUpgrade.targetVersion) < 0) return;
    ssSet(UPGRADE_SESSION_KEY, null); setBgUpgrade(null);
    scheduleUpgradeRefresh(JSON.stringify(upgradeStatus.job?.startedAt ? ["upgrade", upgradeStatus.job.targetVersion, upgradeStatus.job.startedAt] : ["upgrade", bgUpgrade.targetVersion, bgUpgrade.startedAt]));
  }, [bgUpgrade?.startedAt, bgUpgrade?.targetVersion, scheduleUpgradeRefresh, upgradeStatus?.currentVersion, upgradeStatus?.job?.status]);
  const [showAccountDialog, setShowAccountDialog] = useState(false), [showChangePassword, setShowChangePassword] = useState(false), [userMenuOpen, setUserMenuOpen] = useState(false);
  const [avatarDraft, setAvatarDraft] = useState(""), [displayNameDraft, setDisplayNameDraft] = useState(""), [passwordForm, setPasswordForm] = useState({ old: "", next: "", confirm: "" });
  const { data: avatarQuota } = trpc.users.avatarQuota.useQuery(undefined, { enabled: !!user && showAccountDialog, refetchOnWindowFocus: false, retry: false });
  const invAvatar = () => { utils.auth.me.invalidate(); utils.users.list.invalidate(); utils.users.avatarQuota.invalidate(); };
  const updateProfileMut = trpc.auth.updateProfile.useMutation({ onSuccess: () => { utils.auth.me.invalidate(); utils.users.list.invalidate(); toast.success(t("显示名称已更新")); }, onError: (e) => toast.error(e.message || t("显示名称更新失败")) });
  const changePasswordMut = trpc.auth.changePassword.useMutation({ onSuccess: () => { toast.success(t("密码修改成功")); setShowChangePassword(false); setPasswordForm({ old: "", next: "", confirm: "" }); }, onError: (e) => toast.error(e.message || t("密码修改失败")) });
  const updateAvatarMut = trpc.users.updateAvatar.useMutation({ onSuccess: (d) => { invAvatar(); toast.success(d.quota?.unlimited ? t("头像已更新") : t("头像已更新，今日剩余 {0} 次", [d.quota?.remaining ?? 0])); }, onError: (e) => toast.error(e.message || t("头像更新失败")) });
  const randomAvatarMut = trpc.users.randomAvatar.useMutation({ onSuccess: (d) => { setAvatarDraft(d.avatar); invAvatar(); toast.success(d.quota?.unlimited ? t("头像已随机更新") : t("头像已随机更新，今日剩余 {0} 次", [d.quota?.remaining ?? 0])); }, onError: (e) => toast.error(e.message || t("随机头像失败")) });
  const avatarQuotaRemaining = avatarQuota?.remaining ?? 3, avatarQuotaUnlimited = !!avatarQuota?.unlimited || isAdmin, avatarQuotaExhausted = !avatarQuotaUnlimited && avatarQuotaRemaining <= 0, avatarBusy = updateAvatarMut.isPending || randomAvatarMut.isPending;
  const closeMobileNav = () => { if (isMobile) setOpenMobile(false); };
  const openAccountDialog = () => { closeMobileNav(); if (user) { setAvatarDraft(migrateLegacyAvatarValue((user as any).avatar, `user-${user.id}`)); setDisplayNameDraft(String(user.name || user.username || "")); } setShowAccountDialog(true); };
  const handleSaveDisplayName = () => { const n = displayNameDraft.trim(); if (!n) return void toast.error(t("显示名称不能为空")); if (n.length > DISPLAY_NAME_MAX_LENGTH) return void toast.error(t("显示名称最多 {0} 个字符", [DISPLAY_NAME_MAX_LENGTH])); if (n === String(user?.name || user?.username || "")) return void toast.info(t("显示名称没有变化")); updateProfileMut.mutate({ name: n }); };
  const handleSaveAvatar = () => { if (!avatarDraft) return void toast.error(t("请选择头像")); if (avatarQuotaExhausted) return void toast.error(t("今日头像修改次数已用完")); updateAvatarMut.mutate({ avatar: avatarDraft }); };
  const handleChangePassword = () => { if (!passwordForm.old) return void toast.error(t("请输入当前密码")); if (passwordForm.next.length < 8) return void toast.error(t("新密码至少8个字符")); if (passwordForm.next !== passwordForm.confirm) return void toast.error(t("两次输入的新密码不一致")); changePasswordMut.mutate({ oldPassword: passwordForm.old, newPassword: passwordForm.next }); };
  const accountDisplayName = String(user?.name || "").trim() || String(user?.username || "").trim() || t("账号");
  const mainMenu: SidebarNavItem[] = [{ icon: SquaresFourIcon, label: t("仪表盘"), path: "/" }, ...(isAdmin ? [{ icon: HardDrivesIcon, label: t("主机监控"), path: "/hosts" }] : []), { icon: PathIcon, label: t("隧道管理"), path: "/tunnels" }, { icon: ArrowsLeftRightIcon, label: t("转发规则"), path: "/rules" }];
  const adminMenu: SidebarNavItem[] = isAdmin ? [{ icon: SquaresFourIcon, label: t("运维看板"), path: "/operations" }, { icon: UsersIcon, label: t("用户管理"), path: "/users" }, { icon: GlobeHemisphereWestIcon, label: t("网络测试"), path: "/looking-glass" }, { icon: GearSixIcon, label: t("系统设置"), path: "/settings" }] : [];
  const [cachedSidebar] = useState(() => readSidebarPresentation(`${user?.id}:${user?.role}`)), sidebarReady = publicInfoFetched && systemSettingsFetched, pendingSidebar = !sidebarReady && cachedSidebar.length > 0 ? cachedSidebar : null;
  const sidebarGroups = [{ label: t("主菜单"), items: mainMenu, cls: "px-2 pt-3 pb-2 mobile-sidebar-group" }, { label: t("管理"), items: adminMenu, cls: "mt-1 shrink-0 border-t border-border px-2 pt-3 pb-2 mobile-sidebar-group mobile-sidebar-admin-group" }];
  const sidebarPresJson = JSON.stringify(sidebarGroups.map((g) => ({ label: g.label, items: g.items.map((i) => ({ path: i.path, label: i.label })) })));
  useEffect(() => { if (sidebarReady && publicInfo && user) saveSidebarPresentation(`${user.id}:${user.role}`, JSON.parse(sidebarPresJson)); }, [sidebarReady, !!publicInfo, user?.id, user?.role, sidebarPresJson]);
  const currentPath = location.split("?")[0] || "/", activeMenuItem = [...mainMenu, ...adminMenu].find((i) => i.path === currentPath);
  const showRolloutAlert = isAdmin && Boolean(panelUrlRollout?.hasAlert) && !panelUrlRollout?.dismissed;
  const failedRolloutHosts = useMemo(() => (panelUrlRollout?.hosts || []).filter((h) => h.status === "failed" || h.status === "timeout"), [panelUrlRollout?.hosts]);
  const failedRolloutNames = failedRolloutHosts.slice(0, 3).map((h) => h.hostName || `#${h.hostId}`).join("、");
  const upgradeJob = upgradeStatus?.job;
  const displayUpgradeJob = useMemo(() => {
    if (upgradeRefreshScheduled) return { status: "success", startedAt: upgradeJob?.startedAt || (bgUpgrade?.startedAt ? new Date(bgUpgrade.startedAt).toISOString() : null), finishedAt: upgradeJob?.finishedAt || new Date().toISOString(), targetVersion: upgradeJob?.targetVersion || bgUpgrade?.targetVersion || upgradeStatus?.currentVersion || "", logs: upgradeJob?.logs || ["[JustForward] Upgrade completed; browser refresh scheduled"], error: null, mode: "upgrade" as const };
    if (upgradeJob?.status && upgradeJob.status !== "idle") return upgradeJob;
    return bgUpgrade ? { status: "running", startedAt: new Date(bgUpgrade.startedAt).toISOString(), finishedAt: null, targetVersion: bgUpgrade.targetVersion, logs: ["[JustForward] Starting upgrade in background"], error: null, mode: "upgrade" as const } : upgradeJob;
  }, [bgUpgrade, upgradeJob, upgradeRefreshScheduled, upgradeStatus?.currentVersion]);
  const manualCheckPending = useManualUpdateCheckPending(), effectiveUpdateInfo = pickLatestUpdateInfo(updateInfo, upgradeStatus?.update);
  const upgradeProgress = getPanelUpgradeProgress(displayUpgradeJob, t, { success: t("升级完成，正在等待面板恢复"), runningFallback: t("正在升级"), idle: t("等待确认升级") });
  const isTaskVisible = !!displayUpgradeJob?.status && displayUpgradeJob.status !== "idle", upgradeTargetVersion = isTaskVisible ? (displayUpgradeJob?.targetVersion || "") : (effectiveUpdateInfo?.latestVersion || "");
  const normTarget = normVer(upgradeTargetVersion), upgradeEnabled = !!upgradeStatus?.upgradeEnabled, upgradeJobStatus = String(displayUpgradeJob?.status || "");
  const upgradeRefreshText = upgradeCountdown !== null ? (upgradeCountdown > 0 ? t("{0} 秒后自动刷新", [upgradeCountdown]) : t("正在刷新页面")) : t("系统恢复后将自动刷新");
  const hasPanelUpdate = isAdmin && !manualCheckPending && Boolean(effectiveUpdateInfo?.hasUpdate && upgradeTargetVersion);
  const showUpgradeNotice = isAdmin && ((hasPanelUpdate && !(!!normTarget && dismissedVer === normTarget)) || ACTIVE_UPGRADE_STATES.has(upgradeJobStatus));
  const canDismissNotice = hasPanelUpdate && !isTaskVisible && !!normTarget;
  const dismissNotice = () => { if (!canDismissNotice) return; setDismissedVer(normTarget); lsSet(DISMISSED_KEY, normTarget); setShowUpgradeDialog(false); toast.success(t("v{0} 不再在左下角提醒", [normTarget])); };
  const navigate = (p: string) => { closeMobileNav(); if (p !== currentPath) { warmRoute(p); setLocation(p); } };
  useEffect(() => {
    const root = document.documentElement; if (!isMobile) { root.style.removeProperty("--justforward-mobile-header-offset"); return; }
    const header = mobileHeaderRef.current; if (!header) return;
    let frame = 0;
    const sync = () => { window.cancelAnimationFrame(frame); frame = window.requestAnimationFrame(() => { const h = Math.ceil(header.getBoundingClientRect().height || 0), st = Number.parseFloat(getComputedStyle(root).getPropertyValue("--justforward-safe-area-top")) || 0; root.style.setProperty("--justforward-mobile-header-offset", `${Math.max(h, 56 + st)}px`); }); };
    sync();
    const obs = typeof ResizeObserver !== "undefined" ? new ResizeObserver(sync) : null; obs?.observe(header);
    const vv = window.visualViewport; window.addEventListener("resize", sync); window.addEventListener("orientationchange", sync); vv?.addEventListener("resize", sync); vv?.addEventListener("scroll", sync);
    return () => { window.cancelAnimationFrame(frame); obs?.disconnect(); window.removeEventListener("resize", sync); window.removeEventListener("orientationchange", sync); vv?.removeEventListener("resize", sync); vv?.removeEventListener("scroll", sync); root.style.removeProperty("--justforward-mobile-header-offset"); };
  }, [isMobile]);
  const formattedTarget = formatVersionLabel(upgradeTargetVersion) || upgradeTargetVersion;
  const upgradeNotice = upgradeJobStatus === "running" ? { key: "running", heading: t("正在升级"), subtitle: upgradeProgress.label, title: upgradeProgress.label }
    : upgradeJobStatus === "success" ? { key: "success", heading: t("升级完成，正在重启"), subtitle: upgradeRefreshText, title: upgradeRefreshText }
    : upgradeJobStatus === "waiting_assets" ? { key: "waiting_assets", heading: t("发布资产构建中"), subtitle: displayUpgradeJob?.error || t("请稍后重新检查更新"), title: t("发布资产构建中") }
    : upgradeJobStatus === "error" ? { key: "error", heading: t("升级失败"), subtitle: displayUpgradeJob?.error || t("点击查看详情"), title: t("升级失败") }
    : { key: "available", heading: t("发现新版本"), subtitle: t("可升级到 {0}", [formattedTarget]), title: t("发现新版本 {0}", [formattedTarget]) };
  const renderStepIcon = (step: { done: boolean; active: boolean }, compact: boolean) => <IconMorph className="shrink-0" activeKey={step.done ? "done" : step.active ? "active" : "idle"} items={[{ key: "done", icon: <CheckCircleIcon className={cn(compact ? "h-3 w-3" : "h-3.5 w-3.5", "shrink-0 text-[var(--ink-terminal)]")} /> }, { key: "active", icon: <SpinnerGapIcon className={cn(step.active && "justforward-icon-spin", "shrink-0", compact ? "h-3 w-3" : "h-3.5 w-3.5 text-foreground")} /> }, { key: "idle", icon: <span className={cn("shrink-0 rounded-full border", compact ? "h-3 w-3 border-current/25" : "h-3.5 w-3.5 border-border")} /> }]} />;
  return (
    <>
      <Sidebar data-theme-part="sidebar" side="left" collapsible="icon" className="pearl-sidebar border-r border-border">
        <SidebarHeader className="h-14 justify-center mobile-sidebar-header">
          <div className={cn("flex w-full items-center gap-2", isDesktopCollapsed ? "justify-center px-0" : "pl-2 pr-0")}>
            {!isDesktopCollapsed ? <div className="flex flex-1 min-w-0 items-center justify-between"><div className="flex min-w-0 items-center gap-2">{logoMark}<span className="truncate text-[14px] font-medium tracking-[-0.02em] text-foreground">{siteTitle}</span></div><Tooltip><TooltipTrigger asChild><button type="button" onClick={toggleSidebar} data-icon-button="true" className="pearl-button flex h-8 w-8 shrink-0 items-center justify-center rounded-[8px] text-muted-foreground hover:bg-muted/70 hover:text-foreground focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30" aria-label={t("收起侧边栏")}><SidebarSimpleIcon className="h-4 w-4 shrink-0" /></button></TooltipTrigger><TooltipContent side="right">{t("收起侧边栏")}</TooltipContent></Tooltip></div>
              : <Tooltip><TooltipTrigger asChild><button type="button" onClick={toggleSidebar} data-icon-button="true" className="pearl-button collapsed-sidebar-logo-button flex h-8 w-8 items-center justify-center rounded-[8px] hover:bg-muted/70 focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30" aria-label={t("展开侧边栏")}>{logoMark}</button></TooltipTrigger><TooltipContent side="right">{t("展开侧边栏")}</TooltipContent></Tooltip>}
          </div>
        </SidebarHeader>
        <SidebarContent className="pearl-nav-content gap-1 pb-2 mobile-sidebar-content">
          {pendingSidebar ? <SidebarPresentation groups={pendingSidebar} path={currentPath} /> : sidebarGroups.map((g) => g.items.length > 0 && (
            <SidebarGroup key={g.label} className={g.cls}>
              <SidebarGroupLabel className="geist-eyebrow px-2 text-[var(--ink-subtle)]">{g.label}</SidebarGroupLabel>
              <SidebarMenu className={cn("px-0 py-0 mobile-sidebar-menu", isDesktopCollapsed && "items-center")}>
                {g.items.map((item) => { const active = currentPath === item.path; return <SidebarMenuItem key={item.path}><SidebarMenuButton isActive={active} aria-current={active ? "page" : undefined} onClick={() => navigate(item.path)} onPointerEnter={() => warmRoute(item.path, true)} onPointerLeave={cancelPrefetch} onFocus={() => warmRoute(item.path)} onBlur={cancelPrefetch} onPointerDown={() => warmRoute(item.path)} tooltip={item.label} className={cn("h-9 font-normal mobile-sidebar-menu-button", isDesktopCollapsed && "justify-center")}><item.icon className={cn("sidebar-nav-icon h-4 w-4", isDesktopCollapsed && "h-[17px] w-[17px]")} /><span className={cn(isDesktopCollapsed && "sr-only")}>{item.label}</span></SidebarMenuButton></SidebarMenuItem>; })}
              </SidebarMenu>
            </SidebarGroup>
          ))}
        </SidebarContent>
        <SidebarFooter className={cn("mobile-sidebar-footer", isDesktopCollapsed ? "items-center p-2" : "p-2")}>
          {showUpgradeNotice && (
            <Tooltip><TooltipTrigger asChild>
              <button type="button" onClick={() => { setShowUpgradeDialog(true); refetchUpgradeStatus(); }} className="pearl-button geist-card-inverted w-full rounded-[8px] px-3 py-2 text-left hover:opacity-90 focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/40 group-data-[collapsible=icon]:flex group-data-[collapsible=icon]:h-8 group-data-[collapsible=icon]:w-8 group-data-[collapsible=icon]:items-center group-data-[collapsible=icon]:justify-center group-data-[collapsible=icon]:px-0 group-data-[collapsible=icon]:py-0" aria-label={upgradeNotice.title}>
                <div className="flex items-center gap-2">
                  <IconMorph className="shrink-0" activeKey={upgradeNotice.key} items={[{ key: "running", icon: <SpinnerGapIcon className={cn("h-3.5 w-3.5 shrink-0", displayUpgradeJob?.status === "running" && "justforward-icon-spin")} /> }, { key: "success", icon: <CheckCircleIcon className="h-3.5 w-3.5 shrink-0 text-[#3dd68c] dark:text-[#297a3a]" /> }, { key: "waiting_assets", icon: <ArrowsClockwiseIcon className="h-3.5 w-3.5 shrink-0 opacity-75" /> }, { key: "error", icon: <WarningIcon className="h-3.5 w-3.5 shrink-0 text-[#ff4d6a] dark:text-[#d91b38]" /> }, { key: "available", icon: <RocketLaunchIcon className="h-3.5 w-3.5 shrink-0" /> }]} />
                  <div className="min-w-0 flex-1 group-data-[collapsible=icon]:hidden">
                    <p className="truncate text-xs font-medium">{upgradeNotice.heading}</p><p className="mt-1 truncate font-mono text-[11px] tabular-nums opacity-65">{upgradeNotice.subtitle}</p>
                    {(upgradeJobStatus === "running" || upgradeJobStatus === "waiting_assets") && <div className="mt-2 space-y-2"><Progress value={upgradeProgress.percent} className="h-1 bg-white/15 dark:bg-black/15" indicatorClassName="bg-white dark:bg-[#0a0a0a]" /><div className="space-y-1">{upgradeProgress.steps.map((s) => <div key={s.label} className="flex min-w-0 items-center gap-2 font-mono text-[10px] leading-4 opacity-75">{renderStepIcon(s, true)}<span className="truncate">{s.label}</span></div>)}</div></div>}
                  </div>
                </div>
              </button>
            </TooltipTrigger><TooltipContent side="right" hidden={!isDesktopCollapsed}>{upgradeNotice.title}</TooltipContent></Tooltip>
          )}
          <DropdownMenu modal={false} open={userMenuOpen} onOpenChange={setUserMenuOpen}>
            <Tooltip><TooltipTrigger asChild><DropdownMenuTrigger asChild>
              <button type="button" data-user-menu-trigger="" className="pearl-button group/user flex w-full items-center gap-2 rounded-[8px] bg-transparent bg-clip-padding px-2 py-2 text-left hover:bg-card hover:[box-shadow:var(--geist-shadow-subtle-2)] focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30 aria-expanded:bg-card aria-expanded:[box-shadow:var(--geist-shadow-subtle-2)] group-data-[collapsible=icon]:h-8 group-data-[collapsible=icon]:w-8 group-data-[collapsible=icon]:justify-center group-data-[collapsible=icon]:p-0" aria-label={accountDisplayName}>
                <UserAvatar user={user as any} decorative className="h-8 w-8 shrink-0 rounded-[4px] group-data-[collapsible=icon]:h-6 group-data-[collapsible=icon]:w-6" />
                <div className="min-w-0 flex-1 group-data-[collapsible=icon]:hidden">
                  <div className="truncate text-[13px] font-medium leading-4 tracking-[-0.015em] text-foreground">{accountDisplayName}</div>
                  <div className="mt-1 flex items-center gap-1 font-mono text-[11px] leading-none tracking-[0.02em] text-muted-foreground"><span aria-hidden="true" className={cn("size-1 shrink-0 rounded-full", isAdmin ? "bg-[var(--ink-terminal)]" : "bg-muted-foreground/50")} /><span className="truncate">{t(isAdmin ? "管理员" : "用户")}</span></div>
                </div>
                <CaretUpDownIcon className="h-3.5 w-3.5 shrink-0 text-muted-foreground/65 transition-colors duration-150 ease-[cubic-bezier(0.2,0,0,1)] group-hover/user:text-foreground group-data-[collapsible=icon]:hidden" aria-hidden="true" />
              </button>
            </DropdownMenuTrigger></TooltipTrigger><TooltipContent side="right" hidden={!isDesktopCollapsed || userMenuOpen}>{accountDisplayName}</TooltipContent></Tooltip>
            <DropdownMenuContent side={isDesktopCollapsed ? "right" : "top"} align="start" sideOffset={8} className="min-w-52">
              <DropdownMenuItem onSelect={openAccountDialog}><UserCircleIcon className="h-4 w-4" /><span>{t("账号信息")}</span></DropdownMenuItem>
              <DropdownMenuItem onSelect={() => { closeMobileNav(); setPasswordForm({ old: "", next: "", confirm: "" }); setShowChangePassword(true); }}><KeyIcon className="h-4 w-4" /><span>{t("修改密码")}</span></DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem variant="destructive" onSelect={() => { closeMobileNav(); void logout(); }}><SignOutIcon className="h-4 w-4" /><span>{t("退出登录")}</span></DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </SidebarFooter>
      </Sidebar>
      <SidebarInset data-theme-part="workspace" className="pearl-workspace">
        {!isMobile ? (
          <header data-theme-part="header" className="pearl-topbar">
            <div className="pearl-topbar-crumb"><span className="text-muted-foreground">{siteTitle}</span><span className="text-muted-foreground/45" aria-hidden="true">/</span><span className="font-medium text-foreground">{pendingSidebar ? pendingPageTitle(currentPath, pendingSidebar) : activeMenuItem?.label ?? pendingPageTitle(currentPath)}</span></div>
            <div className="pearl-topbar-actions" data-hit-gap-row="sm"><LanguageSelector /><ThemeSwitcher /></div>
          </header>
        ) : (
          <div ref={mobileHeaderRef} data-mobile-header="true" className="fixed inset-x-0 top-0 z-40 flex min-h-14 items-center justify-between border-b border-border bg-background/90 px-3 text-foreground backdrop-blur-[20px] md:sticky">
            <div className="flex items-center gap-2"><SidebarTrigger className="h-8 w-8 rounded-[8px]" /><span className="text-[14px] font-medium tracking-[-0.02em] text-foreground">{activeMenuItem?.label ?? siteTitle}</span></div>
            <div className="flex items-center gap-1" data-hit-gap-row="sm"><LanguageSelector /><ThemeSwitcher /></div>
          </div>
        )}
        <main data-theme-part="content" data-mobile-main="true" className="min-w-0 flex-1 px-4 pb-8 pt-5 sm:px-6 sm:py-6 lg:px-8">
          <div className="mx-auto w-full max-w-[1360px] min-w-0">
            {showRolloutAlert && panelUrlRollout && (
              <Alert variant="destructive" className="mb-5"><WarningIcon className="h-4 w-4 shrink-0" /><div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="min-w-0 space-y-1"><AlertTitle>{t("Agent 连接地址通信告警")}</AlertTitle><AlertDescription className="break-words text-xs sm:text-[13px]">{failedRolloutHosts.length > 3 ? t("{0} 等 {1} 台主机的 Agent 无法连通新的 Agent 连接地址（{2}），请检查网络或面板地址配置。", [failedRolloutNames, failedRolloutHosts.length, panelUrlRollout.targetPanelUrl]) : failedRolloutHosts.length > 0 ? t("{0}（共 {1} 台主机）的 Agent 无法连通新的 Agent 连接地址（{2}），请检查网络或面板地址配置。", [failedRolloutNames, failedRolloutHosts.length, panelUrlRollout.targetPanelUrl]) : t("部分主机的 Agent 无法连通新的 Agent 连接地址（{0}），请检查网络或面板地址配置。", [panelUrlRollout.targetPanelUrl])}</AlertDescription></div>
                <div className="flex shrink-0 flex-wrap items-center gap-2" data-hit-gap-row="md"><Button type="button" size="sm" variant="outline" onClick={() => navigate("/settings")}>{t("前往设置")}</Button><Button type="button" size="sm" variant="ghost" disabled={dismissRolloutAlert.isPending} onClick={() => dismissRolloutAlert.mutate({ rolloutId: panelUrlRollout.rolloutId || undefined })}>{t("忽略告警")}</Button></div>
              </div></Alert>
            )}
          </div>
          <div key={location} className="route-content-enter mx-auto w-full max-w-[1360px] min-w-0">{children}</div>
        </main>
      </SidebarInset>
      <Dialog open={showUpgradeDialog} onOpenChange={setShowUpgradeDialog}>
        <DialogContent className="w-[calc(100vw-2rem)] max-w-[560px] overflow-x-hidden sm:max-w-xl">
          <DialogHeader><DialogTitle className="flex items-center gap-2"><RocketLaunchIcon className="h-4 w-4 shrink-0 text-foreground" />{t("发现新版本")}</DialogTitle></DialogHeader>
          <div className="min-w-0 space-y-4 overflow-x-hidden py-1">
            <div className={cn("grid gap-3 text-sm sm:grid-cols-2", BOX_CLS)}>
              <div className="min-w-0"><p className="geist-eyebrow text-muted-foreground">{t("当前版本")}</p><p className="mt-1 break-all font-mono text-xs tabular-nums">{formatVersionLabel(upgradeStatus?.currentVersion || effectiveUpdateInfo?.currentVersion) || "-"}</p></div>
              <div className="min-w-0"><p className="geist-eyebrow text-muted-foreground">{t("目标版本")}</p><p className="mt-1 break-all font-mono text-xs tabular-nums">{formatVersionLabel(upgradeTargetVersion) || "-"}</p></div>
            </div>
            {ACTIVE_UPGRADE_STATES.has(upgradeJobStatus) && (
              <div className={cn("space-y-3", BOX_CLS)}>
                <div className="flex items-center justify-between gap-3 text-sm"><span className="font-medium">{upgradeProgress.label}</span><span className="font-mono text-xs text-muted-foreground tabular-nums">{upgradeProgress.percent}%</span></div>
                <Progress value={upgradeProgress.percent} className="h-1" />
                <div className="grid min-w-0 gap-2 sm:grid-cols-2">{upgradeProgress.steps.map((s) => <div key={s.label} className="flex min-w-0 items-center gap-2 text-xs">{renderStepIcon(s, false)}<span className={s.done || s.active ? "truncate text-foreground" : "truncate text-muted-foreground"}>{s.label}</span></div>)}</div>
              </div>
            )}
            {(upgradeJobStatus === "waiting_assets" || (!isTaskVisible && Boolean(effectiveUpdateInfo?.pendingReason))) && <div className={cn("text-sm text-foreground", BOX_CLS)}><div className="flex items-center gap-2 font-medium"><ArrowsClockwiseIcon className="h-4 w-4 shrink-0 text-muted-foreground" />{t("发布资产构建中")}</div><p className="mt-1 break-words text-xs leading-5 text-muted-foreground">{(upgradeJobStatus === "waiting_assets" ? displayUpgradeJob?.error : effectiveUpdateInfo?.pendingReason) || t("GitHub Actions 正在生成 Docker 镜像，请稍后重新检查更新。")}</p></div>}
            {upgradeJobStatus === "error" && <div className="rounded-[4px] border border-destructive/35 bg-card bg-clip-padding p-3 text-sm text-destructive"><div className="flex items-center gap-2 font-medium"><WarningIcon className="h-4 w-4 shrink-0" />{t("升级失败")}</div><p className="mt-1 text-xs">{displayUpgradeJob?.error || t("升级任务执行失败，请到系统设置查看日志。")}</p></div>}
            {upgradeJobStatus === "success" && <div className={cn("flex items-start gap-2 text-sm text-foreground", BOX_CLS)}><CheckCircleIcon className="h-4 w-4 shrink-0 text-[var(--ink-terminal)]" /><span className="font-medium">{t("升级任务已完成，面板正在重启。{0}。", [upgradeRefreshText])}</span></div>}
          </div>
          <DialogFooter className="gap-2">
            {canDismissNotice && <Button className="w-full gap-2 sm:w-auto" variant="outline" onClick={dismissNotice}><BellSlashIcon className="h-4 w-4 shrink-0" />{t("不再提醒")}</Button>}
            <Button className="w-full sm:w-auto" variant="outline" onClick={() => setShowUpgradeDialog(false)}>{t(upgradeJobStatus === "running" ? "后台执行" : "取消")}</Button>
            <SpinButton className="w-full sm:w-auto" pending={startUpgradeMut.isPending || upgradeJobStatus === "running"} icon={<RocketLaunchIcon className="h-4 w-4 shrink-0" />} disabled={!upgradeTargetVersion || !upgradeEnabled || (!isTaskVisible && Boolean(effectiveUpdateInfo?.pendingReason)) || upgradeJobStatus === "running" || upgradeJobStatus === "success" || startUpgradeMut.isPending} onClick={() => upgradeTargetVersion && startUpgradeMut.mutate({ targetVersion: upgradeTargetVersion })}>{t(upgradeJobStatus === "running" ? "升级中..." : "升级")}</SpinButton>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <Dialog open={showChangePassword} onOpenChange={setShowChangePassword}>
        <DialogContent className="w-[calc(100vw-1.5rem)] sm:max-w-md">
          <DialogHeader><DialogTitle className="flex items-center gap-2"><KeyIcon className="h-4 w-4 text-foreground" />{t("修改密码")}</DialogTitle></DialogHeader>
          <div className="space-y-4 py-1">{([{ id: "old-password", key: "old", label: t("当前密码"), ph: t("请输入当前密码") }, { id: "new-password", key: "next", label: t("新密码"), ph: t("至少 8 个字符") }, { id: "confirm-password", key: "confirm", label: t("确认新密码"), ph: t("再次输入新密码") }] as const).map((f) => <div key={f.id} className="space-y-2"><Label htmlFor={f.id}>{f.label}</Label><Input id={f.id} type="password" value={passwordForm[f.key]} onChange={(e) => setPasswordForm((p) => ({ ...p, [f.key]: e.target.value }))} placeholder={f.ph} /></div>)}</div>
          <DialogActions onCancel={() => setShowChangePassword(false)} onSubmit={handleChangePassword} submitDisabled={changePasswordMut.isPending} submitLabel={t(changePasswordMut.isPending ? "修改中..." : "确认修改")} />
        </DialogContent>
      </Dialog>
      <Dialog open={showAccountDialog} onOpenChange={setShowAccountDialog}>
        <DialogContent className="grid max-h-[min(90svh,calc(100svh-1.5rem))] w-[calc(100vw-1.5rem)] grid-rows-[auto_minmax(0,1fr)_auto] gap-4 overflow-hidden p-4 sm:max-h-[min(90svh,calc(100svh-3rem))] sm:w-full sm:max-w-xl sm:p-6">
          <DialogHeader><DialogTitle className="flex items-center gap-2"><UserCircleIcon className="h-4 w-4 text-foreground" />{t("账号信息")}</DialogTitle></DialogHeader>
          <div className="-mx-4 min-h-0 space-y-4 overflow-y-auto overscroll-contain px-4 py-1 sm:-mx-6 sm:px-6">
            <div className={cn("grid gap-3 text-sm", BOX_CLS, avatarQuotaUnlimited ? "sm:grid-cols-[minmax(0,0.8fr)_minmax(0,1.2fr)]" : "sm:grid-cols-[minmax(0,0.7fr)_minmax(0,1.15fr)_minmax(96px,0.45fr)]")}>
              <div className="flex min-w-0 flex-col justify-center"><p className="geist-eyebrow text-muted-foreground">{t("账号")}</p><p className="mt-1 truncate font-mono text-xs font-medium">{user?.username || "-"}</p></div>
              <div className="min-w-0 space-y-2"><Label htmlFor="account-display-name" className="text-xs text-muted-foreground">{t("显示名称")}</Label><div className="flex items-center gap-2"><Input id="account-display-name" value={displayNameDraft} onChange={(e) => setDisplayNameDraft(e.target.value)} maxLength={DISPLAY_NAME_MAX_LENGTH} placeholder={user?.username || t("请输入显示名称")} className="h-8 min-w-0 flex-1" /><Button type="button" size="sm" className="h-8 shrink-0" onClick={handleSaveDisplayName} disabled={updateProfileMut.isPending}>{t(updateProfileMut.isPending ? "保存中..." : "保存")}</Button></div></div>
              {!avatarQuotaUnlimited && <div className="flex min-w-0 flex-col justify-center"><p className="geist-eyebrow text-muted-foreground">{t("今日剩余")}</p><p className="mt-1 truncate font-mono text-xs font-medium tabular-nums">{avatarQuotaRemaining} / {avatarQuota?.limit ?? 3}{t(" 次")}</p></div>}
            </div>
            <div className={BOX_CLS}><AvatarPicker value={avatarDraft} onChange={setAvatarDraft} fallback={user?.id || user?.username} disabled={avatarBusy || avatarQuotaExhausted} randomDisabled={avatarQuotaExhausted} randomLoading={randomAvatarMut.isPending} onRandom={() => randomAvatarMut.mutate()} onError={(msg) => toast.error(msg)} controlsClassName="items-center" previewClassName="h-14 w-14" gridClassName="grid-cols-5 sm:grid-cols-6" /></div>
            {avatarQuotaExhausted && <div className={cn("text-xs text-muted-foreground", BOX_CLS)}>{t("今日头像修改次数已用完，明天可继续修改。")}</div>}
          </div>
          <DialogActions cancelLabel={t("关闭")} onCancel={() => setShowAccountDialog(false)} cancelDisabled={avatarBusy} onSubmit={handleSaveAvatar} submitDisabled={avatarBusy || avatarQuotaExhausted} submitLabel={t(updateAvatarMut.isPending ? "保存中..." : "保存头像")} />
        </DialogContent>
      </Dialog>
    </>
  );
}
