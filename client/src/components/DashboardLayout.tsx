import { t as translateText } from "@/i18n";
import { useAuth } from "@/_core/hooks/useAuth";
import LanguageSelector from "@/components/LanguageSelector";
import ThemeSwitcher from "@/components/ThemeSwitcher";
import PearlSidebarContent from "@/components/PearlSidebarContent";
import { Progress } from "@/components/ui/progress";
import { IconMorph, IconSwitch } from "@/components/ui/icon-switch";
import { Sidebar, SidebarFooter, SidebarHeader, SidebarInset, SidebarMenu, SidebarMenuButton, SidebarMenuItem, SidebarProvider, SidebarTrigger, useSidebar, SidebarGroup, SidebarGroupLabel } from "@/components/ui/sidebar";
import { SquaresFourIcon, SidebarSimpleIcon, HardDrivesIcon, ArrowsLeftRightIcon, UsersIcon, GearSixIcon, KeyIcon, SignOutIcon, UserCircleIcon, RocketLaunchIcon, PathIcon, LightningIcon, CheckCircleIcon, WarningIcon, SpinnerGapIcon, ArrowsClockwiseIcon, GlobeHemisphereWestIcon, BellSlashIcon, CaretUpDownIcon, type Icon } from "@phosphor-icons/react";
import { createContext, useContext, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { prefetchRoute } from "@/lib/routeModules";
import { useLocation } from "wouter";
import { Alert, AlertDescription, AlertTitle } from "./ui/alert";
import { Button } from "./ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "./ui/dialog";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "./ui/dropdown-menu";
import { Tooltip, TooltipContent, TooltipTrigger } from "./ui/tooltip";
import { Input } from "./ui/input";
import { Label } from "./ui/label";
import { trpc } from "@/lib/trpc";
import { toast } from "@/lib/localizedToast";
import { isAuthenticationFailure } from "@/lib/queryPolicy";
import { usePageVisible } from "@/hooks/usePageVisible";
import { cn } from "@/lib/utils";
import { getPanelUpgradeProgress, isPanelUpgradeStartPending, isTerminalFailedPanelUpgradeStatus, PANEL_UPGRADE_REFRESH_DELAY_MS, PANEL_UPGRADE_REFRESH_KEY, pickLatestUpdateInfo, readPanelUpgradeRefresh, startPanelUpgradeRefresh, useManualUpdateCheckPending, type PanelUpgradeRefresh } from "@/lib/panelUpgrade";
import { migrateLegacyAvatarValue } from "@/lib/avatar";
import { AvatarPicker } from "@/components/AvatarPicker";
import { UserAvatar } from "@/components/UserAvatar";
import { ADMIN_VISIT_CHECK_INTERVAL_MS } from "@shared/visitChecks";
import { formatVersionLabel } from "@shared/versions";
import { JustForwardLogo } from "@/components/JustForwardLogo";
import PanelStartView from "./PanelStartView";
import { readSiteBranding } from "@/lib/siteBranding";
import { readSidebarPresentation, saveSidebarPresentation } from "@/lib/sidebarPresentation";
import { pendingPageTitle, SidebarPresentation } from "./SidebarPresentation";

type SidebarNavItem = { icon: Icon; label: string; path: string };
type PanelUpgradeSession = { targetVersion: string; startedAt: number };
const DISPLAY_NAME_MAX_LENGTH = 24, UPGRADE_SESSION_KEY = "justforward.panel.upgrade", DISMISSED_KEY = "justforward.panel.upgrade.dismissedVersion", UPGRADE_TTL_MS = 2 * 60 * 60 * 1000;
const normVer = (v: string | null | undefined) => String(v || "").trim().replace(/^v/i, "");
function comparePanelVersions(a: string | null | undefined, b: string | null | undefined) {
  const split = (r: string | null | undefined) => { const n = normVer(r), i = n.indexOf("-"); return { c: (i >= 0 ? n.slice(0, i) : n).split(".").map((x) => Number.parseInt(x, 10) || 0), p: i >= 0 && n.slice(i + 1) ? n.slice(i + 1).split(".") : [] }; };
  const va = split(a), vb = split(b);
  for (let i = 0; i < Math.max(va.c.length, vb.c.length); i++) { const d = (va.c[i] || 0) - (vb.c[i] || 0); if (d) return d > 0 ? 1 : -1; }
  if (!va.p.length || !vb.p.length) return va.p.length === vb.p.length ? 0 : va.p.length ? -1 : 1;
  for (let i = 0; i < Math.max(va.p.length, vb.p.length); i++) {
    const l = va.p[i], r = vb.p[i]; if (l === r) continue; if (l === undefined) return -1; if (r === undefined) return 1;
    const ln = /^\d+$/.test(l) ? Number(l) : null, rn = /^\d+$/.test(r) ? Number(r) : null;
    return (ln !== null && rn !== null ? ln > rn : l > r) ? 1 : -1;
  }
  return 0;
}
const clearUpgradeSession = () => { if (typeof window !== "undefined") try { window.sessionStorage.removeItem(UPGRADE_SESSION_KEY); } catch {} };
const readDismissedVersion = () => { if (typeof window === "undefined") return ""; try { return normVer(window.localStorage.getItem(DISMISSED_KEY)); } catch { return ""; } };
const readUpgradeSession = (): PanelUpgradeSession | null => {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.sessionStorage.getItem(UPGRADE_SESSION_KEY); if (!raw) return null;
    const v = JSON.parse(raw), startedAt = Number(v?.startedAt);
    if (!v?.targetVersion || !Number.isFinite(startedAt) || Date.now() - startedAt > UPGRADE_TTL_MS) { clearUpgradeSession(); return null; }
    return { targetVersion: String(v.targetVersion), startedAt };
  } catch { clearUpgradeSession(); return null; }
};
const bindPageResume = (fn: () => void) => { window.addEventListener("focus", fn); window.addEventListener("pageshow", fn); document.addEventListener("visibilitychange", fn); return () => { window.removeEventListener("focus", fn); window.removeEventListener("pageshow", fn); document.removeEventListener("visibilitychange", fn); }; };

const DashboardShellContext = createContext(false);
export default function DashboardLayout({ children }: { children: React.ReactNode }) { return useContext(DashboardShellContext) ? <>{children}</> : <DashboardShell>{children}</DashboardShell>; }
function DashboardShell({ children }: { children: React.ReactNode }) {
  const { loading, user } = useAuth();
  if (loading) return <PanelStartView />;
  if (!user) { if (typeof window !== "undefined" && window.location.pathname !== "/login") window.location.href = "/login"; return null; }
  return <DashboardShellContext.Provider value={true}><SidebarProvider data-theme-part="shell" className="pearl-shell"><DashboardLayoutContent>{children}</DashboardLayoutContent></SidebarProvider></DashboardShellContext.Provider>;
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
  const canAutoCheck = isAdmin && pageVisible && !deferBg && (!isAdmin || !!systemSettings) && (systemSettings as any)?.updateAutoCheckEnabled !== false && (systemSettings as any)?.updateAutoCheckEnabled !== "false";
  const { data: updateInfo } = trpc.system.checkUpdate.useQuery(undefined, { enabled: canAutoCheck, refetchInterval: false, refetchOnWindowFocus: true, refetchOnReconnect: false, retry: false, staleTime: ADMIN_VISIT_CHECK_INTERVAL_MS });
  useEffect(() => { if (canAutoCheck) void utils.system.checkUpdate.fetch(undefined, { staleTime: ADMIN_VISIT_CHECK_INTERVAL_MS, retry: false }).catch(() => {}); }, [location, user?.id, canAutoCheck, utils]);

  const [cachedBranding] = useState(() => readSiteBranding());
  const siteTitle = publicInfo ? String((publicInfo as any)?.siteName || (publicInfo as any)?.siteTitle || "").trim() || "JustForward" : cachedBranding.siteTitle;
  const logoSrc = publicInfo ? String(publicInfo.siteLogoDataUrl || "").trim() : cachedBranding.siteLogoDataUrl;
  const [displayLogoSrc, setDisplayLogoSrc] = useState(logoSrc), [logoLoadFailed, setLogoLoadFailed] = useState(false);
  const logoMark = logoLoadFailed ? <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded-[4px] bg-primary text-primary-foreground"><LightningIcon className="h-3.5 w-3.5" /></div>
    : displayLogoSrc ? <img src={displayLogoSrc} alt={siteTitle} className="h-6 w-6 shrink-0 rounded-[4px] object-contain" onError={() => setLogoLoadFailed(true)} />
    : <JustForwardLogo size={22} alt={siteTitle} />;

  const [showUpgradeDialog, setShowUpgradeDialog] = useState(false), [upgradeCountdown, setUpgradeCountdown] = useState<number | null>(null);
  const [upgradeRefresh, setUpgradeRefresh] = useState<PanelUpgradeRefresh | null>(() => { try { const s = readPanelUpgradeRefresh(window.sessionStorage); return s?.completed ? null : s; } catch { return null; } });
  const [bgUpgrade, setBgUpgrade] = useState<PanelUpgradeSession | null>(() => readUpgradeSession()), [dismissedVer, setDismissedVer] = useState(() => readDismissedVersion());
  const upgradeRefreshScheduled = upgradeRefresh !== null;
  const { data: upgradeStatus, refetch: refetchUpgradeStatus } = trpc.system.upgradeStatus.useQuery(undefined, { enabled: isAdmin, refetchInterval: (q) => (isAuthenticationFailure(q.state.error) ? false : ((q.state.data as any)?.job?.status === "running" || bgUpgrade ? 2000 : false)), refetchOnWindowFocus: false, refetchIntervalInBackground: true, refetchOnReconnect: true, retry: false });
  const { data: panelUrlRollout } = trpc.system.panelUrlRolloutStatus.useQuery(undefined, { enabled: isAdmin, refetchInterval: (q) => (isAuthenticationFailure(q.state.error) ? false : q.state.data?.status === "running" ? 2000 : (q.state.data?.hasAlert && !q.state.data?.dismissed ? 30_000 : false)), refetchIntervalInBackground: false, refetchOnWindowFocus: true, retry: false });
  const dismissRolloutAlert = trpc.system.dismissPanelUrlRolloutAlert.useMutation({ onSuccess: () => { void utils.system.panelUrlRolloutStatus.invalidate(); }, onError: (e) => toast.error(e.message || translateText("操作失败")) });
  const startUpgradeMutation = trpc.system.startUpgrade.useMutation({
    onSuccess: (data) => {
      if (isPanelUpgradeStartPending(data)) { clearUpgradeSession(); setBgUpgrade(null); toast.info(data?.pendingReason || translateText("发布资产仍在构建中，请稍后重试")); void refetchUpgradeStatus(); return; }
      const targetVersion = data?.targetVersion || upgradeTargetVersion || "";
      if (targetVersion) {
        const next: PanelUpgradeSession = { targetVersion, startedAt: Date.now() };
        utils.system.upgradeStatus.setData(undefined, (prev) => prev ? { ...prev, job: { ...prev.job, status: "running", startedAt: new Date(next.startedAt).toISOString(), finishedAt: null, targetVersion, error: null, logs: ["[JustForward] Starting upgrade in background"] } } : prev);
        setBgUpgrade(next); try { window.sessionStorage.setItem(UPGRADE_SESSION_KEY, JSON.stringify(next)); } catch {}
      }
      setShowUpgradeDialog(false); toast.success(translateText("升级任务已在后台执行")); void refetchUpgradeStatus();
    },
    onError: (e) => toast.error(e.message || translateText("启动升级失败")),
  });
  const scheduleUpgradeRefresh = useCallback((jobKey: string) => {
    clearUpgradeSession(); if (upgradeRefresh) return;
    const next = { jobKey, deadline: Date.now() + PANEL_UPGRADE_REFRESH_DELAY_MS };
    try { const s = readPanelUpgradeRefresh(window.sessionStorage); if (s?.jobKey === jobKey && s.completed) return; window.sessionStorage.setItem(PANEL_UPGRADE_REFRESH_KEY, JSON.stringify(next)); } catch {}
    setUpgradeRefresh(next);
  }, [upgradeRefresh]);
  useEffect(() => {
    if (!isAdmin || !upgradeRefresh) return;
    const refresh = startPanelUpgradeRefresh(upgradeRefresh.deadline, { now: Date.now, timers: window, onCountdown: setUpgradeCountdown, onRefresh: () => { try { window.sessionStorage.setItem(PANEL_UPGRADE_REFRESH_KEY, JSON.stringify({ ...upgradeRefresh, completed: true })); } catch {} window.location.reload(); } });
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
    setBgUpgrade(next); try { window.sessionStorage.setItem(UPGRADE_SESSION_KEY, JSON.stringify(next)); } catch {}
  }, [bgUpgrade, upgradeStatus?.job?.startedAt, upgradeStatus?.job?.status, upgradeStatus?.job?.targetVersion]);
  useEffect(() => { if (upgradeStatus?.job?.status === "success") scheduleUpgradeRefresh(JSON.stringify(["upgrade", upgradeStatus.job.targetVersion, upgradeStatus.job.startedAt])); }, [scheduleUpgradeRefresh, upgradeStatus?.job]);
  useEffect(() => {
    if (!bgUpgrade?.targetVersion || upgradeStatus?.job?.status === "running") return;
    if (isTerminalFailedPanelUpgradeStatus(upgradeStatus?.job?.status) || Date.now() - bgUpgrade.startedAt > UPGRADE_TTL_MS) { clearUpgradeSession(); setBgUpgrade(null); return; }
    if (!upgradeStatus?.currentVersion || comparePanelVersions(upgradeStatus.currentVersion, bgUpgrade.targetVersion) < 0) return;
    clearUpgradeSession(); setBgUpgrade(null);
    scheduleUpgradeRefresh(JSON.stringify(upgradeStatus.job?.startedAt ? ["upgrade", upgradeStatus.job.targetVersion, upgradeStatus.job.startedAt] : ["upgrade", bgUpgrade.targetVersion, bgUpgrade.startedAt]));
  }, [bgUpgrade?.startedAt, bgUpgrade?.targetVersion, scheduleUpgradeRefresh, upgradeStatus?.currentVersion, upgradeStatus?.job?.status]);

  const [showAccountDialog, setShowAccountDialog] = useState(false), [showChangePassword, setShowChangePassword] = useState(false), [userMenuOpen, setUserMenuOpen] = useState(false);
  const [avatarDraft, setAvatarDraft] = useState(""), [displayNameDraft, setDisplayNameDraft] = useState(""), [passwordForm, setPasswordForm] = useState({ old: "", next: "", confirm: "" });
  const { data: avatarQuota } = trpc.users.avatarQuota.useQuery(undefined, { enabled: !!user && showAccountDialog, refetchOnWindowFocus: false, retry: false });
  const invAvatar = () => { utils.auth.me.invalidate(); utils.users.list.invalidate(); utils.users.avatarQuota.invalidate(); };
  const updateProfileMutation = trpc.auth.updateProfile.useMutation({ onSuccess: () => { utils.auth.me.invalidate(); utils.users.list.invalidate(); toast.success(translateText("显示名称已更新")); }, onError: (e) => toast.error(e.message || translateText("显示名称更新失败")) });
  const changePasswordMutation = trpc.auth.changePassword.useMutation({ onSuccess: () => { toast.success(translateText("密码修改成功")); setShowChangePassword(false); setPasswordForm({ old: "", next: "", confirm: "" }); }, onError: (e) => toast.error(e.message || translateText("密码修改失败")) });
  const updateAvatarMutation = trpc.users.updateAvatar.useMutation({ onSuccess: (d) => { invAvatar(); toast.success(d.quota?.unlimited ? translateText("头像已更新") : translateText("头像已更新，今日剩余 {0} 次", [d.quota?.remaining ?? 0])); }, onError: (e) => toast.error(e.message || translateText("头像更新失败")) });
  const randomAvatarMutation = trpc.users.randomAvatar.useMutation({ onSuccess: (d) => { setAvatarDraft(d.avatar); invAvatar(); toast.success(d.quota?.unlimited ? translateText("头像已随机更新") : translateText("头像已随机更新，今日剩余 {0} 次", [d.quota?.remaining ?? 0])); }, onError: (e) => toast.error(e.message || translateText("随机头像失败")) });
  const avatarQuotaRemaining = avatarQuota?.remaining ?? 3, avatarQuotaUnlimited = !!avatarQuota?.unlimited || isAdmin, avatarQuotaExhausted = !avatarQuotaUnlimited && avatarQuotaRemaining <= 0, avatarBusy = updateAvatarMutation.isPending || randomAvatarMutation.isPending;
  const closeMobileNav = () => { if (isMobile) setOpenMobile(false); };
  const openAccountDialog = () => { closeMobileNav(); if (user) { setAvatarDraft(migrateLegacyAvatarValue((user as any).avatar, `user-${user.id}`)); setDisplayNameDraft(String(user.name || user.username || "")); } setShowAccountDialog(true); };
  const openChangePasswordDialog = () => { closeMobileNav(); setPasswordForm({ old: "", next: "", confirm: "" }); setShowChangePassword(true); };
  const handleSaveDisplayName = () => { const n = displayNameDraft.trim(); if (!n) return void toast.error(translateText("显示名称不能为空")); if (n.length > DISPLAY_NAME_MAX_LENGTH) return void toast.error(translateText("显示名称最多 {0} 个字符", [DISPLAY_NAME_MAX_LENGTH])); if (n === String(user?.name || user?.username || "")) return void toast.info(translateText("显示名称没有变化")); updateProfileMutation.mutate({ name: n }); };
  const handleSaveAvatar = () => { if (!avatarDraft) return void toast.error(translateText("请选择头像")); if (avatarQuotaExhausted) return void toast.error(translateText("今日头像修改次数已用完")); updateAvatarMutation.mutate({ avatar: avatarDraft }); };
  const handleChangePassword = () => { if (!passwordForm.old) return void toast.error(translateText("请输入当前密码")); if (passwordForm.next.length < 8) return void toast.error(translateText("新密码至少8个字符")); if (passwordForm.next !== passwordForm.confirm) return void toast.error(translateText("两次输入的新密码不一致")); changePasswordMutation.mutate({ oldPassword: passwordForm.old, newPassword: passwordForm.next }); };

  const accountDisplayName = String(user?.name || "").trim() || String(user?.username || "").trim() || translateText("账号");
  const mainMenuItems: SidebarNavItem[] = [{ icon: SquaresFourIcon, label: translateText("仪表盘"), path: "/" }, { icon: HardDrivesIcon, label: translateText("主机监控"), path: "/hosts" }, { icon: PathIcon, label: translateText("隧道管理"), path: "/tunnels" }, { icon: ArrowsLeftRightIcon, label: translateText("转发规则"), path: "/rules" }];
  const adminMenuItems: SidebarNavItem[] = [{ icon: SquaresFourIcon, label: translateText("运维看板"), path: "/operations" }, { icon: UsersIcon, label: translateText("用户管理"), path: "/users" }, { icon: GlobeHemisphereWestIcon, label: translateText("网络测试"), path: "/looking-glass" }, { icon: GearSixIcon, label: translateText("系统设置"), path: "/settings" }];
  const primaryMenuItems: SidebarNavItem[] = isAdmin ? mainMenuItems : mainMenuItems.filter((i) => i.path !== "/hosts");
  const managementMenuItems: SidebarNavItem[] = isAdmin ? adminMenuItems : [];
  const allMenuItems = [...primaryMenuItems, ...managementMenuItems];
  const [cachedSidebar] = useState(() => readSidebarPresentation(`${user?.id}:${user?.role}`));
  const sidebarReady = publicInfoFetched && systemSettingsFetched, pendingSidebar = !sidebarReady && cachedSidebar.length > 0 ? cachedSidebar : null;
  const sidebarGroups = [{ label: translateText("主菜单"), items: primaryMenuItems, cls: "px-2 pt-3 pb-2 mobile-sidebar-group" }, { label: translateText("管理"), items: managementMenuItems, cls: "mt-1 shrink-0 border-t border-border px-2 pt-3 pb-2 mobile-sidebar-group mobile-sidebar-admin-group" }];
  const sidebarPresJson = JSON.stringify(sidebarGroups.map((g) => ({ label: g.label, items: g.items.map((i) => ({ path: i.path, label: i.label })) })));
  useEffect(() => { if (sidebarReady && publicInfo && user) saveSidebarPresentation(`${user.id}:${user.role}`, JSON.parse(sidebarPresJson)); }, [sidebarReady, !!publicInfo, user?.id, user?.role, sidebarPresJson]);

  const currentPath = location.split("?")[0] || "/", activeMenuItem = allMenuItems.find((i) => i.path === currentPath);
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
  const upgradeProgress = getPanelUpgradeProgress(displayUpgradeJob, translateText, { success: translateText("升级完成，正在等待面板恢复"), runningFallback: translateText("正在升级"), idle: translateText("等待确认升级") });
  const isTaskVisible = !!displayUpgradeJob?.status && displayUpgradeJob.status !== "idle", upgradeTargetVersion = isTaskVisible ? (displayUpgradeJob?.targetVersion || "") : (effectiveUpdateInfo?.latestVersion || "");
  const normTarget = normVer(upgradeTargetVersion), upgradeEnabled = !!upgradeStatus?.upgradeEnabled, upgradeJobStatus = displayUpgradeJob?.status;
  const upgradeRefreshText = upgradeCountdown !== null ? (upgradeCountdown > 0 ? translateText("{0} 秒后自动刷新", [upgradeCountdown]) : translateText("正在刷新页面")) : translateText("系统恢复后将自动刷新");
  const hasPanelUpdate = isAdmin && !manualCheckPending && Boolean(effectiveUpdateInfo?.hasUpdate && upgradeTargetVersion);
  const showUpgradeNotice = isAdmin && ((hasPanelUpdate && !(!!normTarget && dismissedVer === normTarget)) || ["running", "success", "waiting_assets", "error"].includes(String(upgradeJobStatus || "")));
  const canDismissNotice = hasPanelUpdate && !isTaskVisible && !!normTarget;
  const dismissNotice = () => { if (!canDismissNotice) return; setDismissedVer(normTarget); try { window.localStorage.setItem(DISMISSED_KEY, normTarget); } catch {} setShowUpgradeDialog(false); toast.success(translateText("v{0} 不再在左下角提醒", [normTarget])); };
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
  const upgradeNotice = upgradeJobStatus === "running" ? { key: "running", heading: translateText("正在升级"), subtitle: upgradeProgress.label, title: upgradeProgress.label }
    : upgradeJobStatus === "success" ? { key: "success", heading: translateText("升级完成，正在重启"), subtitle: upgradeRefreshText, title: upgradeRefreshText }
    : upgradeJobStatus === "waiting_assets" ? { key: "waiting_assets", heading: translateText("发布资产构建中"), subtitle: displayUpgradeJob?.error || translateText("请稍后重新检查更新"), title: translateText("发布资产构建中") }
    : upgradeJobStatus === "error" ? { key: "error", heading: translateText("升级失败"), subtitle: displayUpgradeJob?.error || translateText("点击查看详情"), title: translateText("升级失败") }
    : { key: "available", heading: translateText("发现新版本"), subtitle: translateText("可升级到 {0}", [formattedTarget]), title: translateText("发现新版本 {0}", [formattedTarget]) };
  const renderStepIcon = (step: { done: boolean; active: boolean }, compact: boolean) => (
    <IconMorph
      className="shrink-0"
      activeKey={step.done ? "done" : step.active ? "active" : "idle"}
      items={[
        { key: "done", icon: <CheckCircleIcon className={cn(compact ? "h-3 w-3" : "h-3.5 w-3.5", "shrink-0 text-[var(--ink-terminal)]")} /> },
        { key: "active", icon: <SpinnerGapIcon className={cn(step.active && "justforward-icon-spin", "shrink-0", compact ? "h-3 w-3" : "h-3.5 w-3.5 text-foreground")} /> },
        { key: "idle", icon: <span className={cn("shrink-0 rounded-full border", compact ? "h-3 w-3 border-current/25" : "h-3.5 w-3.5 border-border")} /> },
      ]}
    />
  );

  return (
    <>
      <Sidebar data-theme-part="sidebar" side="left" collapsible="icon" className="pearl-sidebar border-r border-border">
        <SidebarHeader className="h-14 justify-center mobile-sidebar-header">
          <div className={cn("flex w-full items-center gap-2", isDesktopCollapsed ? "justify-center px-0" : "pl-2 pr-0")}>
            {!isDesktopCollapsed ? <div className="flex items-center justify-between flex-1 min-w-0"><div className="flex items-center gap-2 min-w-0">{logoMark}<span className="truncate text-[14px] font-medium tracking-[-0.02em] text-foreground">{siteTitle}</span></div><div className="flex items-center gap-1"><Tooltip><TooltipTrigger asChild><button type="button" onClick={toggleSidebar} data-icon-button="true" className="pearl-button h-8 w-8 flex items-center justify-center rounded-[8px] text-muted-foreground hover:bg-muted/70 hover:text-foreground focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30 shrink-0" aria-label={translateText("收起侧边栏")}><SidebarSimpleIcon className="h-4 w-4 shrink-0" /></button></TooltipTrigger><TooltipContent side="right">{translateText("收起侧边栏")}</TooltipContent></Tooltip></div></div>
              : <Tooltip><TooltipTrigger asChild><button type="button" onClick={toggleSidebar} data-icon-button="true" className="pearl-button collapsed-sidebar-logo-button flex h-8 w-8 items-center justify-center rounded-[8px] hover:bg-muted/70 focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30" aria-label={translateText("展开侧边栏")}>{logoMark}</button></TooltipTrigger><TooltipContent side="right">{translateText("展开侧边栏")}</TooltipContent></Tooltip>}
          </div>
        </SidebarHeader>
        <PearlSidebarContent activeKey={currentPath} scrollKey={`${user?.id}:${user?.role}`} className="gap-1 pb-2 mobile-sidebar-content">
          {pendingSidebar ? <SidebarPresentation groups={pendingSidebar} path={currentPath} /> : sidebarGroups.map((g) => g.items.length > 0 && (
            <SidebarGroup key={g.label} className={g.cls}>
              <SidebarGroupLabel className="geist-eyebrow px-2 text-[var(--ink-subtle)]">{g.label}</SidebarGroupLabel>
              <SidebarMenu className={cn("px-0 py-0 mobile-sidebar-menu", isDesktopCollapsed && "items-center")}>
                {g.items.map((item) => { const active = currentPath === item.path; return <SidebarMenuItem key={item.path}><SidebarMenuButton isActive={active} aria-current={active ? "page" : undefined} onClick={() => navigate(item.path)} onPointerEnter={() => warmRoute(item.path, true)} onPointerLeave={cancelPrefetch} onFocus={() => warmRoute(item.path)} onBlur={cancelPrefetch} onPointerDown={() => warmRoute(item.path)} tooltip={item.label} className={cn("h-9 font-normal mobile-sidebar-menu-button", isDesktopCollapsed && "justify-center")}><item.icon className={cn("sidebar-nav-icon h-4 w-4", isDesktopCollapsed && "h-[17px] w-[17px]")} /><span className={cn(isDesktopCollapsed && "sr-only")}>{item.label}</span></SidebarMenuButton></SidebarMenuItem>; })}
              </SidebarMenu>
            </SidebarGroup>
          ))}
        </PearlSidebarContent>
        <SidebarFooter className={cn("mobile-sidebar-footer", isDesktopCollapsed ? "items-center p-2" : "p-2")}>
          {showUpgradeNotice && (
            <Tooltip>
              <TooltipTrigger asChild>
                <button type="button" onClick={() => { setShowUpgradeDialog(true); refetchUpgradeStatus(); }} className="pearl-button geist-card-inverted w-full rounded-[8px] px-3 py-2 text-left hover:opacity-90 focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/40 group-data-[collapsible=icon]:flex group-data-[collapsible=icon]:h-8 group-data-[collapsible=icon]:w-8 group-data-[collapsible=icon]:items-center group-data-[collapsible=icon]:justify-center group-data-[collapsible=icon]:px-0 group-data-[collapsible=icon]:py-0" aria-label={upgradeNotice.title}>
                  <div className="flex items-center gap-2">
                    <IconMorph className="shrink-0" activeKey={upgradeNotice.key} items={[{ key: "running", icon: <SpinnerGapIcon className={cn("h-3.5 w-3.5 shrink-0", displayUpgradeJob?.status === "running" && "justforward-icon-spin")} /> }, { key: "success", icon: <CheckCircleIcon className="h-3.5 w-3.5 shrink-0 text-[#3dd68c] dark:text-[#297a3a]" /> }, { key: "waiting_assets", icon: <ArrowsClockwiseIcon className="h-3.5 w-3.5 shrink-0 opacity-75" /> }, { key: "error", icon: <WarningIcon className="h-3.5 w-3.5 shrink-0 text-[#ff4d6a] dark:text-[#d91b38]" /> }, { key: "available", icon: <RocketLaunchIcon className="h-3.5 w-3.5 shrink-0" /> }]} />
                    <div className="min-w-0 flex-1 group-data-[collapsible=icon]:hidden">
                      <p className="truncate text-xs font-medium">{upgradeNotice.heading}</p><p className="mt-1 truncate font-mono text-[11px] tabular-nums opacity-65">{upgradeNotice.subtitle}</p>
                      {(upgradeJobStatus === "running" || upgradeJobStatus === "waiting_assets") && <div className="mt-2 space-y-2"><Progress value={upgradeProgress.percent} className="h-1 bg-white/15 dark:bg-black/15" indicatorClassName="bg-white dark:bg-[#0a0a0a]" /><div className="space-y-1">{upgradeProgress.steps.map((s) => <div key={s.label} className="flex min-w-0 items-center gap-2 font-mono text-[10px] leading-4 opacity-75">{renderStepIcon(s, true)}<span className="truncate">{s.label}</span></div>)}</div></div>}
                    </div>
                  </div>
                </button>
              </TooltipTrigger>
              <TooltipContent side="right" hidden={!isDesktopCollapsed}>{upgradeNotice.title}</TooltipContent>
            </Tooltip>
          )}
          <DropdownMenu modal={false} open={userMenuOpen} onOpenChange={setUserMenuOpen}>
            <Tooltip>
              <TooltipTrigger asChild>
                <DropdownMenuTrigger asChild>
                  <button type="button" data-user-menu-trigger="" className="pearl-button group/user flex w-full items-center gap-2 rounded-[8px] bg-transparent bg-clip-padding px-2 py-2 text-left hover:bg-card hover:[box-shadow:var(--geist-shadow-subtle-2)] focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30 aria-expanded:bg-card aria-expanded:[box-shadow:var(--geist-shadow-subtle-2)] group-data-[collapsible=icon]:h-8 group-data-[collapsible=icon]:w-8 group-data-[collapsible=icon]:justify-center group-data-[collapsible=icon]:p-0" aria-label={accountDisplayName}>
                    <UserAvatar user={user as any} decorative className="h-8 w-8 shrink-0 rounded-[4px] group-data-[collapsible=icon]:h-6 group-data-[collapsible=icon]:w-6" />
                    <div className="min-w-0 flex-1 group-data-[collapsible=icon]:hidden">
                      <div className="truncate text-[13px] font-medium leading-4 tracking-[-0.015em] text-foreground">{accountDisplayName}</div>
                      <div className="mt-1 flex items-center gap-1 font-mono text-[11px] leading-none tracking-[0.02em] text-muted-foreground">
                        <span aria-hidden="true" className={cn("size-1 shrink-0 rounded-full", isAdmin ? "bg-[var(--ink-terminal)]" : "bg-muted-foreground/50")} />
                        <span className="truncate">{isAdmin ? translateText("管理员") : translateText("用户")}</span>
                      </div>
                    </div>
                    <CaretUpDownIcon className="h-3.5 w-3.5 shrink-0 text-muted-foreground/65 transition-colors duration-150 ease-[cubic-bezier(0.2,0,0,1)] group-hover/user:text-foreground group-data-[collapsible=icon]:hidden" aria-hidden="true" />
                  </button>
                </DropdownMenuTrigger>
              </TooltipTrigger>
              <TooltipContent side="right" hidden={!isDesktopCollapsed || userMenuOpen}>{accountDisplayName}</TooltipContent>
            </Tooltip>
            <DropdownMenuContent side={isDesktopCollapsed ? "right" : "top"} align="start" sideOffset={8} className="min-w-52">
              <DropdownMenuItem onSelect={openAccountDialog}><UserCircleIcon className="h-4 w-4" /><span>{translateText("账号信息")}</span></DropdownMenuItem>
              <DropdownMenuItem onSelect={openChangePasswordDialog}><KeyIcon className="h-4 w-4" /><span>{translateText("修改密码")}</span></DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem variant="destructive" onSelect={() => { closeMobileNav(); void logout(); }}><SignOutIcon className="h-4 w-4" /><span>{translateText("退出登录")}</span></DropdownMenuItem>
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
                <div className="min-w-0 space-y-1"><AlertTitle>{translateText("Agent 连接地址通信告警")}</AlertTitle><AlertDescription className="break-words text-xs sm:text-[13px]">{failedRolloutHosts.length > 3 ? translateText("{0} 等 {1} 台主机的 Agent 无法连通新的 Agent 连接地址（{2}），请检查网络或面板地址配置。", [failedRolloutNames, failedRolloutHosts.length, panelUrlRollout.targetPanelUrl]) : failedRolloutHosts.length > 0 ? translateText("{0}（共 {1} 台主机）的 Agent 无法连通新的 Agent 连接地址（{2}），请检查网络或面板地址配置。", [failedRolloutNames, failedRolloutHosts.length, panelUrlRollout.targetPanelUrl]) : translateText("部分主机的 Agent 无法连通新的 Agent 连接地址（{0}），请检查网络或面板地址配置。", [panelUrlRollout.targetPanelUrl])}</AlertDescription></div>
                <div className="flex shrink-0 flex-wrap items-center gap-2" data-hit-gap-row="md"><Button type="button" size="sm" variant="outline" onClick={() => navigate("/settings")}>{translateText("前往设置")}</Button><Button type="button" size="sm" variant="ghost" disabled={dismissRolloutAlert.isPending} onClick={() => dismissRolloutAlert.mutate({ rolloutId: panelUrlRollout.rolloutId || undefined })}>{translateText("忽略告警")}</Button></div>
              </div></Alert>
            )}
          </div>
          <div key={location} className="route-content-enter mx-auto w-full max-w-[1360px] min-w-0">{children}</div>
        </main>
      </SidebarInset>
      <Dialog open={showUpgradeDialog} onOpenChange={setShowUpgradeDialog}>
        <DialogContent className="w-[calc(100vw-2rem)] max-w-[560px] overflow-x-hidden sm:max-w-xl">
          <DialogHeader><DialogTitle className="flex items-center gap-2"><RocketLaunchIcon className="h-4 w-4 shrink-0 text-foreground" />{translateText("发现新版本")}</DialogTitle></DialogHeader>
          <div className="min-w-0 space-y-4 overflow-x-hidden py-1">
            <div className="grid gap-3 rounded-[4px] border border-border bg-background bg-clip-padding p-3 text-sm sm:grid-cols-2">
              <div className="min-w-0"><p className="geist-eyebrow text-muted-foreground">{translateText("当前版本")}</p><p className="mt-1 break-all font-mono text-xs tabular-nums">{formatVersionLabel(upgradeStatus?.currentVersion || effectiveUpdateInfo?.currentVersion) || "-"}</p></div>
              <div className="min-w-0"><p className="geist-eyebrow text-muted-foreground">{translateText("目标版本")}</p><p className="mt-1 break-all font-mono text-xs tabular-nums">{formatVersionLabel(upgradeTargetVersion) || "-"}</p></div>
            </div>
            {["running", "success", "waiting_assets", "error"].includes(String(upgradeJobStatus || "")) && (
              <div className="space-y-3 rounded-[4px] border border-border bg-background bg-clip-padding p-3">
                <div className="flex items-center justify-between gap-3 text-sm"><span className="font-medium">{upgradeProgress.label}</span><span className="font-mono text-xs text-muted-foreground tabular-nums">{upgradeProgress.percent}%</span></div>
                <Progress value={upgradeProgress.percent} className="h-1" />
                <div className="grid min-w-0 gap-2 sm:grid-cols-2">{upgradeProgress.steps.map((s) => <div key={s.label} className="flex min-w-0 items-center gap-2 text-xs">{renderStepIcon(s, false)}<span className={s.done || s.active ? "truncate text-foreground" : "truncate text-muted-foreground"}>{s.label}</span></div>)}</div>
              </div>
            )}
            {(upgradeJobStatus === "waiting_assets" || (!isTaskVisible && Boolean(effectiveUpdateInfo?.pendingReason))) && <div className="rounded-[4px] border border-border bg-background bg-clip-padding p-3 text-sm text-foreground"><div className="flex items-center gap-2 font-medium"><ArrowsClockwiseIcon className="h-4 w-4 shrink-0 text-muted-foreground" />{translateText("发布资产构建中")}</div><p className="mt-1 break-words text-xs leading-5 text-muted-foreground">{(upgradeJobStatus === "waiting_assets" ? displayUpgradeJob?.error : effectiveUpdateInfo?.pendingReason) || translateText("GitHub Actions 正在生成 Docker 镜像，请稍后重新检查更新。")}</p></div>}
            {upgradeJobStatus === "error" && <div className="rounded-[4px] border border-destructive/35 bg-card bg-clip-padding p-3 text-sm text-destructive"><div className="flex items-center gap-2 font-medium"><WarningIcon className="h-4 w-4 shrink-0" />{translateText("升级失败")}</div><p className="mt-1 text-xs">{displayUpgradeJob?.error || translateText("升级任务执行失败，请到系统设置查看日志。")}</p></div>}
            {upgradeJobStatus === "success" && <div className="flex items-start gap-2 rounded-[4px] border border-border bg-background bg-clip-padding p-3 text-sm text-foreground"><CheckCircleIcon className="h-4 w-4 shrink-0 text-[var(--ink-terminal)]" /><span className="font-medium">{translateText("升级任务已完成，面板正在重启。{0}。", [upgradeRefreshText])}</span></div>}
          </div>
          <DialogFooter className="gap-2">
            {canDismissNotice && <Button className="w-full gap-2 sm:w-auto" variant="outline" onClick={dismissNotice}><BellSlashIcon className="h-4 w-4 shrink-0" />{translateText("不再提醒")}</Button>}
            <Button className="w-full sm:w-auto" variant="outline" onClick={() => setShowUpgradeDialog(false)}>{upgradeJobStatus === "running" ? translateText("后台执行") : translateText("取消")}</Button>
            <Button className="w-full gap-2 sm:w-auto" disabled={!upgradeTargetVersion || !upgradeEnabled || (!isTaskVisible && Boolean(effectiveUpdateInfo?.pendingReason)) || upgradeJobStatus === "running" || upgradeJobStatus === "success" || startUpgradeMutation.isPending} onClick={() => upgradeTargetVersion && startUpgradeMutation.mutate({ targetVersion: upgradeTargetVersion })}><IconSwitch active={startUpgradeMutation.isPending || upgradeJobStatus === "running"} activeIcon={<SpinnerGapIcon className={cn("h-4 w-4 shrink-0", (startUpgradeMutation.isPending || upgradeJobStatus === "running") && "justforward-icon-spin")} />} inactiveIcon={<RocketLaunchIcon className="h-4 w-4 shrink-0" />} />{upgradeJobStatus === "running" ? translateText("升级中...") : translateText("升级")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <Dialog open={showChangePassword} onOpenChange={setShowChangePassword}>
        <DialogContent className="w-[calc(100vw-1.5rem)] sm:max-w-md">
          <DialogHeader><DialogTitle className="flex items-center gap-2"><KeyIcon className="h-4 w-4 text-foreground" />{translateText("修改密码")}</DialogTitle></DialogHeader>
          <div className="space-y-4 py-1">{([{ id: "old-password", key: "old", label: translateText("当前密码"), ph: translateText("请输入当前密码") }, { id: "new-password", key: "next", label: translateText("新密码"), ph: translateText("至少 8 个字符") }, { id: "confirm-password", key: "confirm", label: translateText("确认新密码"), ph: translateText("再次输入新密码") }] as const).map((f) => <div key={f.id} className="space-y-2"><Label htmlFor={f.id}>{f.label}</Label><Input id={f.id} type="password" value={passwordForm[f.key]} onChange={(e) => setPasswordForm((p) => ({ ...p, [f.key]: e.target.value }))} placeholder={f.ph} /></div>)}</div>
          <DialogFooter><Button variant="outline" onClick={() => setShowChangePassword(false)}>{translateText("取消")}</Button><Button onClick={handleChangePassword} disabled={changePasswordMutation.isPending}>{changePasswordMutation.isPending ? translateText("修改中...") : translateText("确认修改")}</Button></DialogFooter>
        </DialogContent>
      </Dialog>
      <Dialog open={showAccountDialog} onOpenChange={setShowAccountDialog}>
        <DialogContent className="grid max-h-[min(90svh,calc(100svh-1.5rem))] w-[calc(100vw-1.5rem)] grid-rows-[auto_minmax(0,1fr)_auto] gap-4 overflow-hidden p-4 sm:max-h-[min(90svh,calc(100svh-3rem))] sm:w-full sm:max-w-xl sm:p-6">
          <DialogHeader><DialogTitle className="flex items-center gap-2"><UserCircleIcon className="h-4 w-4 text-foreground" />{translateText("账号信息")}</DialogTitle></DialogHeader>
          <div className="-mx-4 min-h-0 space-y-4 overflow-y-auto overscroll-contain px-4 py-1 sm:-mx-6 sm:px-6">
            <div className={`grid gap-3 rounded-[4px] border border-border bg-background bg-clip-padding p-3 text-sm ${avatarQuotaUnlimited ? "sm:grid-cols-[minmax(0,0.8fr)_minmax(0,1.2fr)]" : "sm:grid-cols-[minmax(0,0.7fr)_minmax(0,1.15fr)_minmax(96px,0.45fr)]"}`}>
              <div className="flex min-w-0 flex-col justify-center"><p className="geist-eyebrow text-muted-foreground">{translateText("账号")}</p><p className="mt-1 truncate font-mono text-xs font-medium">{user?.username || "-"}</p></div>
              <div className="min-w-0 space-y-2"><Label htmlFor="account-display-name" className="text-xs text-muted-foreground">{translateText("显示名称")}</Label><div className="flex items-center gap-2"><Input id="account-display-name" value={displayNameDraft} onChange={(e) => setDisplayNameDraft(e.target.value)} maxLength={DISPLAY_NAME_MAX_LENGTH} placeholder={user?.username || translateText("请输入显示名称")} className="h-8 min-w-0 flex-1" /><Button type="button" size="sm" className="h-8 shrink-0" onClick={handleSaveDisplayName} disabled={updateProfileMutation.isPending}>{updateProfileMutation.isPending ? translateText("保存中...") : translateText("保存")}</Button></div></div>
              {!avatarQuotaUnlimited && <div className="flex min-w-0 flex-col justify-center"><p className="geist-eyebrow text-muted-foreground">{translateText("今日剩余")}</p><p className="mt-1 truncate font-mono text-xs font-medium tabular-nums">{avatarQuotaRemaining} / {avatarQuota?.limit ?? 3}{translateText(" 次")}</p></div>}
            </div>
            <div className="rounded-[4px] border border-border bg-background bg-clip-padding p-3"><AvatarPicker value={avatarDraft} onChange={setAvatarDraft} fallback={user?.id || user?.username} disabled={avatarBusy || avatarQuotaExhausted} randomDisabled={avatarQuotaExhausted} randomLoading={randomAvatarMutation.isPending} onRandom={() => randomAvatarMutation.mutate()} onError={(msg) => toast.error(msg)} controlsClassName="items-center" previewClassName="h-14 w-14" gridClassName="grid-cols-5 sm:grid-cols-6" /></div>
            {avatarQuotaExhausted && <div className="rounded-[4px] border border-border bg-background bg-clip-padding p-3 text-xs text-muted-foreground">{translateText("今日头像修改次数已用完，明天可继续修改。")}</div>}
          </div>
          <DialogFooter><Button variant="outline" onClick={() => setShowAccountDialog(false)} disabled={avatarBusy}>{translateText("关闭")}</Button><Button onClick={handleSaveAvatar} disabled={avatarBusy || avatarQuotaExhausted}>{updateAvatarMutation.isPending ? translateText("保存中...") : translateText("保存头像")}</Button></DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
