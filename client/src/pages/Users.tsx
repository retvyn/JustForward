import { getFormatLocale, t as translateText } from "@/i18n";
import { translateErrorNotificationText } from "@/i18n/messages";
import { useAuth } from "@/_core/hooks/useAuth";
import AnimatedStatValue from "@/components/AnimatedStatValue";
import AutoAnimateContainer from "@/components/AutoAnimateContainer";
import DashboardLayout from "@/components/DashboardLayout";
import DataSectionLoading from "@/components/DataSectionLoading";
import DatePickerInput, { formatDateInputValue, parseDateInputValue } from "@/components/DatePickerInput";
import { PersistentPagination, usePersistentPageRequest, useServerPagination } from "@/components/PersistentPagination";
import { AvatarPicker } from "@/components/AvatarPicker";
import { UserAvatar } from "@/components/UserAvatar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { IconSwitch } from "@/components/ui/icon-switch";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { OptimisticSwitch, Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useAutoFitTableColumns } from "@/hooks/useAutoFitTableColumns";
import { useLocalTableLayout } from "@/hooks/useLocalTableLayout";
import { migrateLegacyAvatarValue } from "@/lib/avatar";
import { formatBytesInGB as formatBytes } from "@/lib/formatBytes";
import { toast } from "@/lib/localizedToast";
import { QueryErrorCard, ResizableColGroup, ResizableTableHeader, tableLayoutStyle } from "@/lib/pagePrimitives";
import { pollingInterval } from "@/lib/polling";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { getTunnelRouteText } from "@/lib/tunnelDisplay";
import { buildUserRuleLimitBadges } from "@/lib/userRuleLimits";
import { buildIdMap } from "@/lib/viewModelIndex";
import {
  ArrowCounterClockwiseIcon, ArrowLineDownIcon, ArrowLineUpIcon, ArrowsLeftRightIcon, CalendarDotsIcon, CheckIcon, DatabaseIcon,
  DotsThreeIcon, GaugeIcon, HardDrivesIcon, MagnifyingGlassIcon, PencilSimpleIcon, PlusIcon, ShieldIcon, SpinnerGapIcon, TrashIcon,
  UserIcon, UsersIcon, XCircleIcon,
} from "@phosphor-icons/react";
import { billingCalendarParts } from "@shared/billingTime";
import { FORWARD_TYPES, FORWARD_TYPE_LABELS, formatTunnelProtocolShort, type ForwardType } from "@shared/forwardTypes";
import type { TableColumn } from "@shared/tableLayout";
import { useEffect, useMemo, useRef, useState, type ElementType } from "react";
import { useLocation } from "wouter";

type UserTableColumnId = "id" | "user" | "traffic" | "expiresAt" | "forwardSwitch" | "ruleLimits" | "status" | "actions";
const USER_TABLE_COLUMNS: readonly TableColumn<UserTableColumnId>[] = [
  { id: "id", label: "ID", width: 56, min: 56, max: 300, autoMax: 84 },
  { id: "user", label: "用户", width: 180, min: 120, max: 1200, autoMax: 240 },
  { id: "traffic", label: "流量使用", width: 124, min: 112, max: 1200, autoMax: 200 },
  { id: "expiresAt", label: "到期时间", width: 100, min: 88, max: 1200, autoMax: 156 },
  { id: "forwardSwitch", label: "转发总开关", width: 144, min: 96, max: 1200, autoMax: 200 },
  { id: "ruleLimits", label: "规则限制", width: 112, min: 112, max: 1200, autoMax: 240 },
  { id: "status", label: "账户状态", width: 92, min: 80, max: 1200, autoMax: 128 },
  { id: "actions", label: "操作", width: 164, min: 108, max: 1200, autoMax: 196 },
];
const EMPTY_CREATE = { username: "", password: "", name: "", canAddRules: true };
const parsePos = (v: string, scale = 1) => { const n = parseFloat(String(v).trim()); return isNaN(n) || n <= 0 ? 0 : Math.floor(n * scale); };
const formatRate = (i: unknown, o: unknown) => { const s = Math.max(0, Math.floor(Number(i) || 0), Math.floor(Number(o) || 0)); return s > 0 ? translateText("上下行 {0}", [`${parseFloat(s.toFixed(2))} Mbps`]) : translateText("不限"); };
const userLabel = (u: any) => u?.name || u?.username || `#${u?.id}`;
const resetDayToday = () => Math.min(billingCalendarParts(new Date()).day, 28);
const getRowMetrics = (u: any) => {
  const limit = Number(u.trafficLimit) || 0, used = Number(u.trafficUsed) || 0;
  return { limit, used, pct: limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 0, isExpired: Boolean(u.expiresAt && new Date(u.expiresAt) <= new Date()), isOverLimit: limit > 0 && used >= limit, ruleLimitBadges: buildUserRuleLimitBadges(u, translateText, formatRate) };
};

function UserStatCard({ title, value, subtitle, icon: Icon, loading, cacheKey, fallbackValue, className }: {
  title: string; value: string | number; subtitle?: string; icon: ElementType; loading?: boolean; cacheKey: string; fallbackValue?: string | number; className?: string;
}) {
  return (
    <Card hoverable disableEnterAnimation className={`group relative overflow-hidden ${className || ""}`}>
      <CardContent className="relative p-3 sm:p-4">
        <div className="min-w-0 space-y-2">
          <div className="flex items-center justify-between gap-2"><p className="geist-eyebrow">{title}</p><Icon className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" /></div>
          <AnimatedStatValue as="p" value={value} loading={loading} cacheKey={cacheKey} fallbackValue={fallbackValue} className="break-words font-heading text-xl font-[450] leading-tight tracking-[-0.03em] text-foreground tabular-nums sm:text-2xl" />
          {subtitle && <AnimatedStatValue as="p" value={subtitle} loading={loading} cacheKey={`${cacheKey}.subtitle`} fallbackValue="" className="break-words font-mono text-[11px] tabular-nums text-muted-foreground" />}
        </div>
      </CardContent>
    </Card>
  );
}

function UsersContent() {
  const { user: currentUser } = useAuth(), [, setLocation] = useLocation(), utils = trpc.useUtils();
  const [showCreateUser, setShowCreateUser] = useState(false), [createForm, setCreateForm] = useState(EMPTY_CREATE);
  const [accountEdit, setAccountEdit] = useState<{ userId: number; label: string; username: string; displayName: string; password: string; avatar: string } | null>(null);
  const [confirmAction, setConfirmAction] = useState<{ open: boolean; kind: "resetTraffic" | "delete"; userId: number; userName: string } | null>(null);
  const closeConfirm = () => setConfirmAction((p) => (p ? { ...p, open: false } : null));

  const [showTraffic, setShowTraffic] = useState(false), [trafficUserId, setTrafficUserId] = useState<number | null>(null), [trafficUserName, setTrafficUserName] = useState("");
  const [tf, setTf] = useState({ displayRemark: "", trafficLimitInput: "", gostRateLimitInInput: "", expiresAtInput: "", trafficAutoReset: false, trafficResetDay: 1, maxRules: 0, maxPorts: 0, maxConnections: 0, maxIPs: 0 });
  const [allowedTypeSet, setAllowedTypeSet] = useState<Set<string>>(() => new Set(FORWARD_TYPES));
  const [allowedHostIds, setAllowedHostIds] = useState<number[]>([]), [allowedForwardGroupIds, setAllowedForwardGroupIds] = useState<number[]>([]), [allowedTunnelIds, setAllowedTunnelIds] = useState<number[]>([]);
  const [permSelects, setPermSelects] = useState({ host: "", port: "", tunnel: "" }), [savingTraffic, setSavingTraffic] = useState(false);

  const { data: allHosts } = trpc.hosts.options.useQuery(undefined, { enabled: showTraffic });
  const { data: allTunnels } = trpc.tunnels.options.useQuery(undefined, { enabled: showTraffic });
  const { data: allForwardGroups } = trpc.forwardGroups.options.useQuery(undefined, { enabled: showTraffic });
  const hostById = useMemo(() => buildIdMap(allHosts as any[]), [allHosts]);
  const permOpts = { enabled: showTraffic && !!trafficUserId, refetchOnWindowFocus: false } as const;
  const hostPerms = trpc.users.getHostPermissions.useQuery({ userId: trafficUserId! }, permOpts);
  const fgPerms = trpc.users.getForwardGroupPermissions.useQuery({ userId: trafficUserId! }, permOpts);
  const tunPerms = trpc.users.getTunnelPermissions.useQuery({ userId: trafficUserId! }, permOpts);
  const permLoading = showTraffic && !!trafficUserId && (hostPerms.isLoading || fgPerms.isLoading || tunPerms.isLoading);
  const permError = showTraffic && !!trafficUserId && (hostPerms.isError || fgPerms.isError || tunPerms.isError);
  const permReady = showTraffic && !!trafficUserId && !permError && hostPerms.data !== undefined && fgPerms.data !== undefined && tunPerms.data !== undefined;
  const closeTraffic = () => { setShowTraffic(false); setTrafficUserId(null); };

  const { data: userSummary, isLoading: summaryLoading } = trpc.users.summary.useQuery(undefined, { enabled: currentUser?.role === "admin", refetchInterval: adaptivePollingInterval(pollingInterval("slow")), refetchIntervalInBackground: false, placeholderData: (p) => p });
  const invalidateLists = (opts?: { options?: boolean; summary?: boolean; rules?: boolean }) => Promise.all([
    utils.users.list.invalidate(), utils.users.listPage.invalidate(),
    ...(opts?.options ? [utils.users.options.invalidate()] : []), ...(opts?.summary ? [utils.users.summary.invalidate()] : []),
    ...(opts?.rules ? [utils.rules.list.invalidate(), utils.rules.listPage.invalidate()] : []),
  ]);
  const updateFgPerms = trpc.users.setForwardGroupPermissions.useMutation({ onSuccess: (_, v) => { utils.users.getForwardGroupPermissions.setData({ userId: v.userId }, [...v.forwardGroupIds]); void utils.users.getForwardGroupPermissions.invalidate({ userId: v.userId }); void invalidateLists({ options: true }); }, onError: (e) => toast.error(e.message || translateText("更新端口转发授权失败")) });
  const updateHostPerms = trpc.users.setHostPermissions.useMutation({ onSuccess: (_, v) => { utils.users.getHostPermissions.setData({ userId: v.userId }, [...v.hostIds]); void utils.users.getHostPermissions.invalidate({ userId: v.userId }); void invalidateLists({ options: true }); }, onError: (e) => toast.error(e.message || translateText("更新主机授权失败")) });
  const updateTunPerms = trpc.users.setTunnelPermissions.useMutation({ onSuccess: (_, v) => { utils.users.getTunnelPermissions.setData({ userId: v.userId }, [...v.tunnelIds]); void utils.users.getTunnelPermissions.invalidate({ userId: v.userId }); void invalidateLists({ options: true }); }, onError: (e) => toast.error(e.message || translateText("更新隧道权限失败")) });

  useEffect(() => { if (showTraffic && trafficUserId && hostPerms.data) setAllowedHostIds([...hostPerms.data]); }, [showTraffic, trafficUserId, hostPerms.data]);
  useEffect(() => { if (showTraffic && trafficUserId && fgPerms.data) setAllowedForwardGroupIds([...fgPerms.data]); }, [showTraffic, trafficUserId, fgPerms.data]);
  useEffect(() => { if (showTraffic && trafficUserId && tunPerms.data) setAllowedTunnelIds([...tunPerms.data]); }, [showTraffic, trafficUserId, tunPerms.data]);
  useEffect(() => { if (currentUser && currentUser.role !== "admin") setLocation("/"); }, [currentUser, setLocation]);

  const userPageRequest = usePersistentPageRequest("justforward.users.page"), [userSearch, setUserSearch] = useState("");
  const userPageInput = { page: userPageRequest.page, pageSize: 12, search: userSearch } as const;
  const userPageQuery = trpc.users.listPage.useQuery(userPageInput, { enabled: currentUser?.role === "admin", placeholderData: (p) => p });
  const users = userPageQuery.data?.items, isLoading = userPageQuery.isLoading;
  const userPagination = useServerPagination(users || [], Number(userPageQuery.data?.totalItems || 0), userPageRequest, { isReady: !isLoading && !!userPageQuery.data });
  const pagedUsers = userPagination.items, adminCount = Number((userSummary as any)?.adminCount ?? (users || []).filter((u: any) => u.role === "admin").length);
  const userTableRef = useRef<HTMLTableElement | null>(null), userLayout = useLocalTableLayout("justforward.users.tableLayout", USER_TABLE_COLUMNS);
  const effectiveCols = useAutoFitTableColumns({ tableRef: userTableRef, columns: userLayout.columns, userWidths: userLayout.widths, deps: [isLoading, pagedUsers, currentUser?.id] });

  const patchCachedUser = (userId: number, patch: Record<string, unknown>, input = userPageInput) => { const cur = utils.users.listPage.getData(input); if (cur) utils.users.listPage.setData(input, { ...cur, items: cur.items.map((u: any) => (Number(u.id) === Number(userId) ? { ...u, ...patch } : u)) }); };
  const createUserMutation = trpc.users.create.useMutation({ onSuccess: () => { void invalidateLists({ options: true, summary: true }); toast.success(translateText("用户创建成功")); setShowCreateUser(false); setCreateForm(EMPTY_CREATE); }, onError: (e) => toast.error(e.message || translateText("创建用户失败")) });
  const resetPwdMutation = trpc.users.resetPassword.useMutation({ onSuccess: () => { void invalidateLists({ options: true }); toast.success(translateText("账户信息已更新")); setAccountEdit(null); }, onError: (e) => toast.error(e.message || translateText("更新账户信息失败")) });
  const deleteMutation = trpc.users.delete.useMutation({ onSuccess: () => { void invalidateLists({ options: true, summary: true }); toast.success(translateText("用户已删除")); closeConfirm(); }, onError: (e) => toast.error(e.message || translateText("删除用户失败")) });
  const updateTrafficMutation = trpc.users.updateTrafficSettings.useMutation({
    onSuccess: (_, v) => {
      const expiresAt = v.expiresAt ? parseDateInputValue(v.expiresAt) : null;
      patchCachedUser(v.userId, { displayRemark: v.displayRemark, manualTrafficLimit: v.trafficLimit, trafficLimit: v.trafficLimit, manualGostRateLimitIn: v.gostRateLimitIn, gostRateLimitIn: v.gostRateLimitIn, manualGostRateLimitOut: v.gostRateLimitOut, gostRateLimitOut: v.gostRateLimitOut, manualExpiresAt: expiresAt, expiresAt, trafficAutoReset: v.trafficAutoReset, trafficResetDay: v.trafficResetDay, manualMaxRules: v.maxRules, maxRules: v.maxRules, manualMaxPorts: v.maxPorts, maxPorts: v.maxPorts, manualMaxConnections: v.maxConnections, maxConnections: v.maxConnections, manualMaxIPs: v.maxIPs, maxIPs: v.maxIPs, allowedForwardTypes: v.allowedForwardTypes });
      void invalidateLists();
    },
    onError: (e) => toast.error(e.message || translateText("更新流量设置失败")),
  });
  const resetTrafficMutation = trpc.users.resetTraffic.useMutation({ onSuccess: (_, v) => { patchCachedUser(v.userId, { trafficUsed: 0 }); void invalidateLists(); toast.success(translateText("流量统计已重置")); closeConfirm(); }, onError: (e) => toast.error(e.message || translateText("重置流量失败")) });
  const toggleOpts = (patch: (on: boolean) => Record<string, unknown>, onMsg: string, offMsg: string, errMsg: string) => ({
    onMutate: async (v: { userId: number; enabled: boolean }) => { const input = userPageInput; await utils.users.listPage.cancel(input); const prev = utils.users.listPage.getData(input); patchCachedUser(v.userId, patch(v.enabled), input); return { prev, input }; },
    onSuccess: (_: unknown, v: { userId: number; enabled: boolean }, ctx?: { prev?: any; input?: typeof userPageInput }) => { patchCachedUser(v.userId, patch(v.enabled), ctx?.input ?? userPageInput); void utils.rules.list.invalidate(); toast.success(v.enabled ? onMsg : offMsg); },
    onError: (e: { message?: string }, _v: unknown, ctx?: { prev?: any; input?: typeof userPageInput }) => { if (ctx?.prev && ctx.input) utils.users.listPage.setData(ctx.input, ctx.prev); toast.error(e.message || errMsg); },
    onSettled: () => invalidateLists({ rules: true }),
  });
  const updateForwardAccess = trpc.users.setForwardAccess.useMutation(toggleOpts((e) => ({ canAddRules: e, manualCanAddRules: e }), translateText("用户转发已开启"), translateText("用户转发已关闭"), translateText("更新转发权限失败")));
  const updateAccountEnabled = trpc.users.setAccountEnabled.useMutation(toggleOpts((e) => ({ accountEnabled: e }), translateText("账户已启用"), translateText("账户已禁用，已有规则已失效"), translateText("更新账户状态失败")));

  if (currentUser?.role !== "admin") return null;

  const handleCreate = () => {
    if (!createForm.username.trim()) return void toast.error(translateText("请输入用户名"));
    if (createForm.name.trim().length > 24) return void toast.error(translateText("显示名称最多 24 个字符"));
    if (createForm.password.length < 8) return void toast.error(translateText("密码至少8个字符"));
    createUserMutation.mutate({ username: createForm.username.trim(), password: createForm.password, name: createForm.name.trim() || undefined, canAddRules: createForm.canAddRules });
  };
  const handleResetPwd = () => {
    if (!accountEdit) return;
    const username = accountEdit.username.trim(), pwd = accountEdit.password.trim();
    if (!username) return void toast.error(translateText("请输入账号"));
    if (accountEdit.displayName.trim().length > 24) return void toast.error(translateText("显示名称最多 24 个字符"));
    if (pwd && pwd.length < 8) return void toast.error(translateText("密码至少8个字符"));
    resetPwdMutation.mutate({ userId: accountEdit.userId, username, name: accountEdit.displayName.trim() || null, avatar: accountEdit.avatar || migrateLegacyAvatarValue("", `user-${accountEdit.userId}`), newPassword: pwd || undefined });
  };
  const openTraffic = (u: any) => {
    if (u.role === "admin") return void toast.info(translateText("管理员默认拥有全部权限，且不受流量/资源限制"));
    const lim = Number(u.manualTrafficLimit ?? u.trafficLimit) || 0, rate = Math.max(Number(u.manualGostRateLimitIn ?? u.gostRateLimitIn) || 0, Number(u.manualGostRateLimitOut ?? u.gostRateLimitOut) || 0);
    setTrafficUserId(u.id); setTrafficUserName(userLabel(u));
    setTf({ displayRemark: String(u.displayRemark || ""), trafficLimitInput: lim > 0 ? parseFloat((lim / 1073741824).toFixed(2)).toString() : "0", gostRateLimitInInput: rate > 0 ? String(rate) : "0", expiresAtInput: formatDateInputValue(u.manualExpiresAt ?? u.expiresAt), trafficAutoReset: !!u.trafficAutoReset, trafficResetDay: u.trafficResetDay || 1, maxRules: u.manualMaxRules ?? u.maxRules ?? 0, maxPorts: u.manualMaxPorts ?? u.maxPorts ?? 0, maxConnections: u.manualMaxConnections ?? u.maxConnections ?? 0, maxIPs: u.manualMaxIPs ?? u.maxIPs ?? 0 });
    const raw = u.allowedForwardTypes as string | null | undefined;
    setAllowedTypeSet(raw == null ? new Set(FORWARD_TYPES) : new Set(raw.split(",").map((s: string) => s.trim()).filter(Boolean)));
    setAllowedForwardGroupIds([]); setAllowedHostIds([]); setAllowedTunnelIds([]); setPermSelects({ host: "", port: "", tunnel: "" }); setShowTraffic(true);
  };
  const handleSaveTraffic = async () => {
    if (!trafficUserId || savingTraffic || permLoading || permError || !permReady) return;
    const uid = trafficUserId, allowed = FORWARD_TYPES.filter((x) => allowedTypeSet.has(x)), rate = parsePos(tf.gostRateLimitInInput);
    setSavingTraffic(true);
    try {
      await Promise.all([
        updateTrafficMutation.mutateAsync({ userId: uid, displayRemark: tf.displayRemark.trim().slice(0, 24) || null, trafficLimit: parsePos(tf.trafficLimitInput, 1073741824), gostRateLimitIn: rate, gostRateLimitOut: rate, expiresAt: tf.expiresAtInput.trim() || null, trafficAutoReset: tf.trafficAutoReset, trafficResetDay: tf.trafficResetDay, maxRules: tf.maxRules, maxPorts: tf.maxPorts, maxConnections: tf.maxConnections, maxIPs: tf.maxIPs, allowedForwardTypes: allowed.length === FORWARD_TYPES.length ? null : allowed.join(",") }),
        updateHostPerms.mutateAsync({ userId: uid, hostIds: allowedHostIds }), updateFgPerms.mutateAsync({ userId: uid, forwardGroupIds: allowedForwardGroupIds }), updateTunPerms.mutateAsync({ userId: uid, tunnelIds: allowedTunnelIds }),
      ]);
      toast.success(translateText("流量与权限设置已更新")); closeTraffic();
    } catch {} finally { setSavingTraffic(false); }
  };

  const addPerm = (v: string, setIds: (fn: (p: number[]) => number[]) => void, key: keyof typeof permSelects) => { const id = Number(v); if (!Number.isFinite(id)) return; setIds((p) => (p.includes(id) ? p : [...p, id])); setPermSelects((p) => ({ ...p, [key]: "" })); };
  const partition = <T extends { id: any }>(list: T[], ids: number[]) => { const s = new Set(ids), sel: T[] = [], avail: T[] = []; for (const item of list) (s.has(Number(item.id)) ? sel : avail).push(item); return [sel, avail] as const; };
  const [selPorts, availPorts] = partition((allForwardGroups || []).filter((g: any) => String(g?.groupMode || "port") === "port"), allowedForwardGroupIds);
  const [selHosts, availHosts] = partition(allHosts || [], allowedHostIds);
  const [selTunnels, availTunnels] = partition(allTunnels || [], allowedTunnelIds);

  const renderAcctSwitch = (u: any, compact = false) => {
    const on = u.accountEnabled !== false, isSelf = u.id === currentUser?.id, label = isSelf ? translateText("不能停用当前登录账号") : translateText("{0}账号 {1}", [on ? translateText("停用") : translateText("启用"), u.username || ""]);
    const control = <OptimisticSwitch checked={on} disabled={isSelf} onCheckedChangeAsync={(c) => updateAccountEnabled.mutateAsync({ userId: u.id, enabled: c })} className="shrink-0" aria-label={label} />;
    return (
      <div className={compact ? "flex min-w-0 items-center justify-between gap-2 rounded-[4px] border-0 bg-secondary/45 bg-clip-padding px-3 py-2 [box-shadow:var(--geist-shadow-subtle-2)]" : "flex items-center justify-center"}>
        {compact && <span className="min-w-0 truncate text-xs text-muted-foreground">{translateText("账户")}</span>}
        {isSelf ? (
          <Tooltip>
            <TooltipTrigger asChild><span className="inline-flex">{control}</span></TooltipTrigger>
            <TooltipContent>{label}</TooltipContent>
          </Tooltip>
        ) : control}
      </div>
    );
  };
  const renderMoreMenu = (u: any, cls = "h-8 px-2") => (
    <DropdownMenu>
      <DropdownMenuTrigger asChild><Button variant="ghost" size="sm" className={cls} aria-label={translateText("更多操作")}><DotsThreeIcon className="h-4 w-4 shrink-0" /><span className="text-xs">{translateText("更多")}</span></Button></DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-44">
        <DropdownMenuItem onSelect={() => setAccountEdit({ userId: u.id, label: userLabel(u), username: u.username || "", displayName: u.name || u.username || "", password: "", avatar: migrateLegacyAvatarValue(u.avatar, `user-${u.id}`) })}><UserIcon /><span>{translateText("账户信息")}</span></DropdownMenuItem>
        <DropdownMenuItem onSelect={() => setConfirmAction({ open: true, kind: "resetTraffic", userId: u.id, userName: userLabel(u) })}><ArrowCounterClockwiseIcon /><span>{translateText("重置流量统计")}</span></DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem disabled={u.id === currentUser?.id} onSelect={() => { if (u.id !== currentUser?.id) setConfirmAction({ open: true, kind: "delete", userId: u.id, userName: userLabel(u) }); }} variant="destructive"><TrashIcon /><span>{translateText("删除用户")}</span></DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
  const confirmPending = confirmAction?.kind === "delete" ? deleteMutation.isPending : resetTrafficMutation.isPending;

  return (
    <div className="space-y-6">
      <div className="pearl-page-header flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div className="min-w-0"><h1 className="font-heading text-[22px] font-[450] tracking-[-0.03em] [text-wrap:balance] [text-box:trim-both_cap_alphabetic] text-foreground sm:text-2xl">{translateText("用户管理")}</h1></div>
        <Button size="sm" className="gap-2" onClick={() => setShowCreateUser(true)}><PlusIcon className="h-4 w-4 shrink-0" /><span>{translateText("添加用户")}</span></Button>
      </div>
      <div className="stagger-children grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
        {[
          { title: translateText("用户总数"), value: userSummary?.totalUsers ?? userPageQuery.data?.totalItems ?? 0, subtitle: translateText("{0} 个管理员", [adminCount]), icon: UsersIcon, loading: summaryLoading || isLoading, cacheKey: "users.summary.totalUsers", fallbackValue: 0 },
          { title: translateText("转发规则"), value: userSummary?.totalRules ?? 0, subtitle: translateText("{0} 条已启用", [userSummary?.activeRules ?? 0]), icon: ArrowsLeftRightIcon, loading: summaryLoading, cacheKey: "users.summary.totalRules", fallbackValue: 0 },
          { title: translateText("入向流量"), value: formatBytes(userSummary?.totalTrafficIn ?? 0), icon: ArrowLineDownIcon, loading: summaryLoading, cacheKey: "users.summary.totalTrafficIn", fallbackValue: "0 B", className: "col-span-2 sm:col-span-1" },
          { title: translateText("出向流量"), value: formatBytes(userSummary?.totalTrafficOut ?? 0), icon: ArrowLineUpIcon, loading: summaryLoading, cacheKey: "users.summary.totalTrafficOut", fallbackValue: "0 B", className: "col-span-2 sm:col-span-1" },
        ].map((card) => <UserStatCard key={card.cacheKey} {...card} />)}
      </div>

      {isLoading && <DataSectionLoading className="sm:hidden" label={translateText("正在加载用户数据")} minHeight="min-h-[220px]" />}
      <div className="geist-card flex flex-col gap-2 p-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative w-full sm:max-w-sm">
          <MagnifyingGlassIcon className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <Input value={userSearch} onChange={(e) => { setUserSearch(e.target.value); userPageRequest.setPage(1); }} placeholder={translateText("搜索用户名 / 姓名 / 备注 / ID")} aria-label={translateText("搜索用户")} className="h-8 pl-9 pr-9 text-[13px] [@media(pointer:coarse)]:pr-11" />
          {userSearch && (
            <button
              type="button"
              aria-label={translateText("清空搜索")}
              className="absolute right-0 top-1/2 inline-flex h-8 w-8 -translate-y-1/2 items-center justify-center rounded-[4px] text-muted-foreground transition-[color,background-color,box-shadow,transform] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:text-foreground focus-visible:outline-none focus-visible:[box-shadow:0_0_0_2px_var(--ring)] active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 [@media(pointer:coarse)]:h-11 [@media(pointer:coarse)]:w-11"
              onClick={() => { setUserSearch(""); userPageRequest.setPage(1); }}
            >
              <XCircleIcon className="h-4 w-4 shrink-0" />
            </button>
          )}
        </div>
        <span className="shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">{Number(userPageQuery.data?.totalItems || 0)} / {Number(userSummary?.totalUsers ?? userPageQuery.data?.totalItems ?? 0)} {translateText("个用户")}</span>
      </div>

      {userPageQuery.isError ? <QueryErrorCard message={translateErrorNotificationText(userPageQuery.error?.message || "加载用户列表失败")} onRetry={() => void userPageQuery.refetch()} /> : (
        <>
          {!isLoading && users && users.length > 0 && (
            <AutoAnimateContainer className="space-y-3 sm:hidden">
              {pagedUsers.map((u: any) => {
                const { limit, used, pct, isExpired, isOverLimit, ruleLimitBadges } = getRowMetrics(u);
                return (
                  <div key={u.id} className="rounded-[12px] border-0 bg-card bg-clip-padding p-3 [box-shadow:var(--geist-shadow-subtle)]">
                    <div className="flex items-start gap-3">
                      <UserAvatar user={u} className="h-10 w-10 shrink-0" />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <p className="min-w-0 max-w-full truncate text-sm font-medium">{u.username || translateText("未命名")}</p>
                          <Badge variant={u.role === "admin" ? "default" : "outline"} className="h-5 px-2 text-[11px]">{u.role === "admin" ? translateText("管理员") : translateText("普通用户")}</Badge>
                          {u.id === currentUser?.id && <Badge variant="outline" className="h-5 px-2 text-[11px] text-primary">{translateText("当前")}</Badge>}
                          {u.accountEnabled === false && <Badge variant="destructive" className="h-5 px-2 text-[11px]">{translateText("账户禁用")}</Badge>}
                        </div>
                        <p className="mt-1 truncate font-mono text-xs tabular-nums text-muted-foreground">#{u.id}{u.displayRemark ? ` · ${u.displayRemark}` : ""}</p>
                      </div>
                    </div>
                    <div className="mt-3 grid gap-2">
                      <div className="rounded-[4px] border-0 bg-secondary/45 bg-clip-padding p-3 [box-shadow:var(--geist-shadow-subtle-2)]">
                        <div className="flex items-center justify-between gap-2 text-xs"><span className="shrink-0 text-muted-foreground">{translateText("流量额度")}</span><span className="min-w-0 truncate text-right font-mono tabular-nums">{formatBytes(used)} / {limit > 0 ? formatBytes(limit) : translateText("不限")}</span></div>
                        {limit > 0 && <Progress value={pct} aria-label={translateText("流量额度")} className="mt-2 h-2" indicatorClassName={isOverLimit ? "bg-destructive" : undefined} />}
                        {(isOverLimit || u.trafficAutoReset) && <div className="mt-2 flex flex-wrap gap-2">{isOverLimit && <Badge variant="destructive" className="h-5 px-2 text-[11px]">{translateText("超额")}</Badge>}{u.trafficAutoReset && <Badge variant="outline" className="h-5 px-2 text-[11px] tabular-nums">{translateText("每月")}{u.trafficResetDay || 1}{translateText("日重置")}</Badge>}</div>}
                      </div>
                      <div className="min-w-0 rounded-[4px] border-0 bg-secondary/45 bg-clip-padding p-3 text-xs [box-shadow:var(--geist-shadow-subtle-2)]">
                        <div className="flex items-center justify-between gap-2"><p className="text-muted-foreground">{translateText("到期时间")}</p>{isExpired && <Badge variant="destructive" className="h-5 shrink-0 px-2 text-[11px]">{translateText("已到期")}</Badge>}</div>
                        <p className={`mt-1 truncate font-mono font-medium tabular-nums ${isExpired ? "text-destructive" : ""}`}>{u.expiresAt ? new Date(u.expiresAt).toLocaleDateString(getFormatLocale()) : translateText("永久")}</p>
                      </div>
                      {ruleLimitBadges.length === 0 ? <div className="text-xs text-muted-foreground">{translateText("规则限制: ")}{translateText("无限制")}</div> : <div className="flex flex-wrap items-center gap-1 text-xs tabular-nums text-muted-foreground">{ruleLimitBadges.map((l) => <span key={l} className="inline-flex h-6 items-center whitespace-nowrap rounded-[4px] border-0 bg-secondary/45 bg-clip-padding px-2 [text-box:trim-both_cap_alphabetic] [box-shadow:var(--geist-shadow-subtle-2)]">{l}</span>)}</div>}
                      <div className="flex h-10 items-center justify-between rounded-[4px] border-0 bg-secondary/45 bg-clip-padding px-3 [box-shadow:var(--geist-shadow-subtle-2)]"><span className="text-xs text-muted-foreground">{translateText("转发总开关")}</span><OptimisticSwitch checked={u.role === "admin" || !!u.canAddRules} disabled={u.role === "admin"} onCheckedChangeAsync={(c) => updateForwardAccess.mutateAsync({ userId: u.id, enabled: c })} aria-label={translateText("转发总开关")} /></div>
                      <div className="grid grid-cols-[minmax(0,1fr)_auto_auto] items-center gap-2 pt-1" data-hit-gap-row="md">
                        {renderAcctSwitch(u, true)}
                        <Button variant="outline" size="sm" className="h-9 gap-2 px-2 text-xs" onClick={() => openTraffic(u)}><PencilSimpleIcon className="h-4 w-4 shrink-0" /><span>{translateText("编辑")}</span></Button>
                        {renderMoreMenu(u, "h-9 justify-center gap-1 border-0 bg-clip-padding px-2 text-xs [box-shadow:var(--geist-shadow-subtle-2)]")}
                      </div>
                    </div>
                  </div>
                );
              })}
            </AutoAnimateContainer>
          )}
          <Card className="hidden overflow-hidden sm:block">
            <CardContent className="p-0">
              {isLoading ? <div className="p-4"><DataSectionLoading label={translateText("正在加载用户数据")} /></div> : users && users.length > 0 ? (
                <Table floatingScrollbar ref={userTableRef} className="table-fixed" style={tableLayoutStyle(effectiveCols)}>
                  <ResizableColGroup columns={effectiveCols} />
                  <ResizableTableHeader columns={effectiveCols} rowClassName="hover:bg-transparent" onResize={userLayout.setColumnWidth} onReset={userLayout.resetColumnWidth} />
                  <AutoAnimateContainer as={TableBody}>
                    {pagedUsers.map((u: any) => {
                      const { limit, used, pct, isExpired, isOverLimit, ruleLimitBadges } = getRowMetrics(u);
                      return (
                        <TableRow key={u.id}>
                          <TableCell className="overflow-hidden text-center whitespace-nowrap"><span className="font-mono text-xs tabular-nums text-muted-foreground">#{u.id}</span></TableCell>
                          <TableCell className="overflow-hidden py-3">
                            <div className="mx-auto inline-flex max-w-full min-w-0 items-center gap-3 text-left">
                              <UserAvatar user={u} className="h-8 w-8 shrink-0" />
                              <div className="min-w-0">
                                <p className="truncate whitespace-nowrap text-sm font-medium leading-5">{u.username || translateText("未命名")}</p>
                                <div className="mt-1 flex min-w-0 items-center gap-1 whitespace-nowrap">
                                  <Badge variant={u.role === "admin" ? "default" : "outline"} className="h-5 w-fit shrink-0 px-2 text-[11px] leading-4">{u.role === "admin" ? translateText("管理员") : translateText("普通用户")}</Badge>
                                  {u.accountEnabled === false && <Badge variant="destructive" className="h-5 w-fit shrink-0 px-2 text-[11px]">{translateText("账户禁用")}</Badge>}
                                  {u.id === currentUser?.id && <span className="shrink-0 text-[11px] font-medium leading-4 [text-box:trim-both_cap_alphabetic] text-primary">{translateText("当前登录")}</span>}
                                </div>
                                {u.displayRemark && <p className="mt-1 truncate whitespace-nowrap text-xs text-muted-foreground">{u.displayRemark}</p>}
                              </div>
                            </div>
                          </TableCell>
                          <TableCell className="overflow-hidden">
                            <div className="mx-auto min-w-0 max-w-[13rem] space-y-2">
                              <div className="flex items-center justify-center gap-1">{isOverLimit && <Badge variant="destructive" className="h-5 shrink-0 px-2 py-0 text-[11px]">{translateText("超额")}</Badge>}<span className="truncate whitespace-nowrap text-xs tabular-nums">{formatBytes(used)} / {limit > 0 ? formatBytes(limit) : translateText("不限")}</span></div>
                              {limit > 0 && <Progress value={pct} aria-label={translateText("流量使用")} className="h-2" indicatorClassName={isOverLimit ? "bg-destructive" : undefined} />}
                            </div>
                          </TableCell>
                          <TableCell className="overflow-hidden">
                            <div className="flex min-w-0 flex-col items-center gap-1">{u.expiresAt ? <><div className="flex min-w-0 items-center gap-1 whitespace-nowrap"><CalendarDotsIcon className="h-3 w-3 shrink-0 text-muted-foreground" /><time className={`truncate font-mono text-xs tabular-nums ${isExpired ? "text-destructive" : "text-muted-foreground"}`}>{new Date(u.expiresAt).toLocaleDateString(getFormatLocale())}</time></div>{isExpired && <Badge variant="destructive" className="h-5 px-2 py-0 text-[11px]">{translateText("已到期")}</Badge>}</> : <span className="whitespace-nowrap text-xs text-muted-foreground">{translateText("不限")}</span>}</div>
                          </TableCell>
                          <TableCell className="overflow-hidden text-center">
                            <div className="mx-auto flex min-w-0 max-w-full flex-col items-center gap-1">
                              <div className="flex items-center justify-center gap-2 whitespace-nowrap">
                                <OptimisticSwitch checked={u.role === "admin" || !!u.canAddRules} disabled={u.role === "admin"} onCheckedChangeAsync={(c) => updateForwardAccess.mutateAsync({ userId: u.id, enabled: c })} className="shrink-0" aria-label={translateText("转发总开关")} />
                                <Badge variant="outline" className={u.canAddRules || u.role === "admin" ? "h-5 w-fit shrink-0 whitespace-nowrap border-[#297a3a]/30 bg-[#297a3a]/8 px-2 py-0 text-[10px] text-[var(--ink-terminal)] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10" : "h-5 w-fit shrink-0 whitespace-nowrap border-border px-2 py-0 text-[10px] text-muted-foreground"}>{u.canAddRules || u.role === "admin" ? translateText("转发启用") : translateText("转发停用")}</Badge>
                              </div>
                              {u.trafficAutoReset && <span className="whitespace-nowrap text-center text-[11px] tabular-nums text-muted-foreground">{translateText("每月")}{u.trafficResetDay || 1}{translateText("日重置")}</span>}
                            </div>
                          </TableCell>
                          <TableCell className="overflow-hidden">{ruleLimitBadges.length === 0 ? <span className="whitespace-nowrap text-xs text-muted-foreground">{translateText("无限制")}</span> : <div className="flex min-w-0 flex-wrap items-center justify-center gap-1 text-[11px] leading-none tabular-nums text-muted-foreground">{ruleLimitBadges.map((l) => <span key={l} className="inline-flex h-6 items-center whitespace-nowrap rounded-[4px] border-0 bg-secondary/45 bg-clip-padding px-2 [text-box:trim-both_cap_alphabetic] [box-shadow:var(--geist-shadow-subtle-2)]">{l}</span>)}</div>}</TableCell>
                          <TableCell className="overflow-hidden text-center"><div className="flex justify-center">{renderAcctSwitch(u)}</div></TableCell>
                          <TableCell className="overflow-hidden whitespace-nowrap">
                            <div className="flex items-center justify-center gap-2" data-hit-gap-row="md">
                              <Tooltip>
                                <TooltipTrigger asChild>
                                  <Button variant="outline" size="sm" className="h-8 gap-1 px-2 text-xs" onClick={() => openTraffic(u)}>
                                    <PencilSimpleIcon className="h-4 w-4 shrink-0" />
                                    <span>{translateText("编辑")}</span>
                                  </Button>
                                </TooltipTrigger>
                                <TooltipContent>{translateText("流量与权限")}</TooltipContent>
                              </Tooltip>
                              {renderMoreMenu(u, "h-8 gap-1 border-0 bg-clip-padding px-2 text-xs [box-shadow:var(--geist-shadow-subtle-2)]")}
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </AutoAnimateContainer>
                </Table>
              ) : (
                <div className="flex flex-col items-center justify-center py-20 text-muted-foreground">
                  <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-[8px] border-0 bg-secondary/60 bg-clip-padding [box-shadow:var(--geist-shadow-subtle-2)]"><UsersIcon className="h-6 w-6 opacity-50" /></div>
                  <p className="font-heading text-base font-[450] [text-wrap:balance] text-foreground">{userSearch.trim() ? translateText("没有匹配用户") : translateText("暂无其他用户")}</p>
                </div>
              )}
            </CardContent>
          </Card>
          {!isLoading && users && users.length > 0 && <PersistentPagination pagination={userPagination} itemName={translateText("个用户")} />}
        </>
      )}

      <Dialog open={showCreateUser} onOpenChange={setShowCreateUser}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader><DialogTitle>{translateText("添加用户")}</DialogTitle></DialogHeader>
          <div className="space-y-4 py-2">
            {([["create-username", translateText("用户名"), "username", "text", translateText("请输入登录用户名"), undefined, true], ["create-password", translateText("密码"), "password", "password", translateText("至少 8 个字符"), undefined, false], ["create-name", translateText("显示名称（可选）"), "name", "text", translateText("留空默认使用用户名"), 24, false]] as const).map(([id, label, key, type, ph, maxLength, autoFocus]) => (
              <div key={id} className="space-y-2"><Label htmlFor={id}>{label}</Label><Input id={id} type={type} value={createForm[key]} maxLength={maxLength} autoFocus={autoFocus} onChange={(e) => setCreateForm((p) => ({ ...p, [key]: e.target.value }))} placeholder={ph} /></div>
            ))}
            <div className="flex items-center justify-between gap-3 border-t border-border pt-4">
              <Label className="min-w-0">{translateText("转发总开关")}</Label>
              <Switch checked={createForm.canAddRules} onCheckedChange={(v) => setCreateForm((p) => ({ ...p, canAddRules: v }))} />
            </div>
          </div>
          <DialogFooter data-hit-gap-row="md">
            <Button variant="outline" onClick={() => setShowCreateUser(false)}>{translateText("取消")}</Button>
            <Button className="gap-2" onClick={handleCreate} disabled={createUserMutation.isPending}>
              <IconSwitch active={createUserMutation.isPending} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<PlusIcon className="h-4 w-4 shrink-0" />} />
              <span>{createUserMutation.isPending ? translateText("创建中...") : translateText("创建用户")}</span>
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!accountEdit} onOpenChange={(o) => { if (!o) setAccountEdit(null); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader><DialogTitle>{translateText("账户信息")}{accountEdit?.label ? ` · ${accountEdit.label}` : ""}</DialogTitle></DialogHeader>
          <div className="space-y-4 py-2">
            {([["reset-username", translateText("账号"), "username", "text", translateText("请输入账号"), undefined, true], ["reset-display-name", translateText("显示名称"), "displayName", "text", translateText("请输入显示名称"), 24, false], ["reset-password", translateText("新密码"), "password", "password", translateText("留空不修改密码"), undefined, false]] as const).map(([id, label, key, type, ph, maxLength, autoFocus]) => (
              <div key={id} className="space-y-2"><Label htmlFor={id}>{label}</Label><Input id={id} type={type} value={accountEdit?.[key] || ""} maxLength={maxLength} autoFocus={autoFocus} onChange={(e) => setAccountEdit((p) => p && { ...p, [key]: e.target.value })} placeholder={ph} /></div>
            ))}
            <div className="space-y-2"><Label>{translateText("用户头像")}</Label><AvatarPicker value={accountEdit?.avatar || ""} onChange={(v) => setAccountEdit((p) => p && { ...p, avatar: v })} fallback={accountEdit?.userId || accountEdit?.username || ""} disabled={resetPwdMutation.isPending} onError={(m) => toast.error(m)} /></div>
          </div>
          <DialogFooter data-hit-gap-row="md">
            <Button variant="outline" onClick={() => setAccountEdit(null)}>{translateText("取消")}</Button>
            <Button className="gap-2" onClick={handleResetPwd} disabled={resetPwdMutation.isPending}>
              <IconSwitch active={resetPwdMutation.isPending} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<CheckIcon className="h-4 w-4 shrink-0" />} />
              <span>{resetPwdMutation.isPending ? translateText("保存中...") : translateText("保存")}</span>
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!confirmAction?.open} onOpenChange={(o) => { if (!o) closeConfirm(); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{confirmAction?.kind === "delete" ? translateText("删除用户") : translateText("重置流量统计")}</DialogTitle>
            <DialogDescription className="[text-wrap:pretty]">{confirmAction?.kind === "delete" ? <>{translateText("确认删除用户 \"")}{confirmAction.userName}{translateText("\"？该操作不可撤销。")}</> : <>{translateText("确认清零 \"")}{confirmAction?.userName}{translateText("\" 当前周期的已用流量统计？")}</>}</DialogDescription>
          </DialogHeader>
          <DialogFooter data-hit-gap-row="md">
            <Button variant="outline" onClick={closeConfirm} disabled={confirmPending}>{translateText("取消")}</Button>
            <Button variant={confirmAction?.kind === "delete" ? "destructive" : "default"} className="gap-2" disabled={confirmPending} onClick={() => { if (!confirmAction) return; if (confirmAction.kind === "delete") deleteMutation.mutate({ userId: confirmAction.userId }); else resetTrafficMutation.mutate({ userId: confirmAction.userId }); }}>
              <IconSwitch
                active={confirmPending}
                className="h-4 w-4"
                activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />}
                inactiveIcon={confirmAction?.kind === "delete" ? <TrashIcon className="h-4 w-4 shrink-0" /> : <ArrowCounterClockwiseIcon className="h-4 w-4 shrink-0" />}
              />
              <span>{confirmAction?.kind === "delete" ? (deleteMutation.isPending ? translateText("删除中...") : translateText("确认删除")) : (resetTrafficMutation.isPending ? translateText("重置中...") : translateText("确认重置"))}</span>
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={showTraffic} onOpenChange={(o) => { if (o) setShowTraffic(true); else if (!savingTraffic) closeTraffic(); }}>
        <DialogContent className="sm:max-w-lg max-h-[90svh] flex flex-col">
          <DialogHeader><DialogTitle>{translateText("流量与权限设置")}{trafficUserName ? ` · ${trafficUserName}` : ""}</DialogTitle></DialogHeader>
          {permError && (
            <div className="flex shrink-0 items-center justify-between gap-3 rounded-[4px] border-0 bg-destructive/5 bg-clip-padding p-3 text-xs text-destructive [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_35%,transparent)]">
              <div className="flex items-start gap-2"><XCircleIcon className="h-4 w-4 shrink-0" /><span className="[text-wrap:pretty]">{translateText("读取用户授权配置失败，为避免覆盖现有授权已禁止保存，请重试。")}</span></div>
              <Button type="button" variant="outline" size="sm" className="h-8 shrink-0 px-3 text-xs" onClick={() => { if (hostPerms.isError) void hostPerms.refetch(); if (fgPerms.isError) void fgPerms.refetch(); if (tunPerms.isError) void tunPerms.refetch(); }}>{translateText("重试")}</Button>
            </div>
          )}
          <Tabs defaultValue="permission" className="flex-1 min-h-0 flex flex-col">
            <div className="shrink-0 min-w-0 overflow-x-auto pb-1">
              <TabsList className="w-max min-w-full flex-nowrap gap-1 rounded-[8px] p-1 [&>[role=tab]]:shrink-0 [&>[role=tab]]:whitespace-nowrap" data-hit-gap-row="sm">
                <TabsTrigger value="permission" className="min-h-8 gap-2 [@media(pointer:coarse)]:min-h-11"><ShieldIcon className="h-4 w-4 shrink-0" /><span>{translateText("权限")}</span></TabsTrigger>
                <TabsTrigger value="traffic" className="min-h-8 gap-2 [@media(pointer:coarse)]:min-h-11"><DatabaseIcon className="h-4 w-4 shrink-0" /><span>{translateText("流量")}</span></TabsTrigger>
                <TabsTrigger value="hosts" className="min-h-8 gap-2 [@media(pointer:coarse)]:min-h-11"><HardDrivesIcon className="h-4 w-4 shrink-0" /><span>{translateText("授权")}</span></TabsTrigger>
              </TabsList>
            </div>
            <TabsContent value="permission" className="-mx-1 mt-3 min-h-0 flex-1 space-y-5 overflow-y-auto px-1 py-1">
              <div className="grid grid-cols-2 gap-3">
                <div className="col-span-2 space-y-2"><div className="flex items-center justify-between gap-3"><Label>{translateText("用户备注")}</Label><span className="font-mono text-xs tabular-nums text-muted-foreground">{tf.displayRemark.trim().length}/24</span></div><Input value={tf.displayRemark} maxLength={24} onChange={(e) => setTf((p) => ({ ...p, displayRemark: e.target.value.slice(0, 24) }))} placeholder={translateText("可选，留空则不显示")} /></div>
                {([
                  { key: "maxRules", label: translateText("最大规则数") },
                  { key: "maxPorts", label: translateText("最大端口数") },
                  { key: "maxConnections", label: translateText("最大连接数"), min: 0 },
                  { key: "maxIPs", label: translateText("IP 限制"), min: 0 },
                ] as const).map((f) => (
                  <div key={f.key} className="space-y-2"><Label>{f.label}</Label><Input type="number" className="font-mono tabular-nums" min={"min" in f ? f.min : undefined} value={tf[f.key] || ""} onChange={(e) => setTf((p) => ({ ...p, [f.key]: parseInt(e.target.value) || 0 }))} placeholder={translateText("0=不限制")} /></div>
                ))}
              </div>
              <div className="space-y-2 border-t border-border pt-4">
                <Label className="text-sm font-medium">{translateText("允许使用的转发方式")}</Label>
                <div className="grid grid-cols-1 divide-y divide-border sm:grid-cols-2 sm:gap-x-6">{FORWARD_TYPES.map((type) => <div key={type} className="flex min-w-0 items-center justify-between gap-3 py-2.5"><span className="min-w-0 truncate text-xs font-medium">{FORWARD_TYPE_LABELS[type]}</span><Switch className="shrink-0" checked={allowedTypeSet.has(type)} onCheckedChange={(c) => setAllowedTypeSet((p) => { const n = new Set(p); if (c) n.add(type); else n.delete(type); return n; })} /></div>)}</div>
              </div>
            </TabsContent>
            <TabsContent value="traffic" className="-mx-1 mt-3 min-h-0 flex-1 space-y-4 overflow-y-auto px-1 py-1">
              <div className="space-y-2"><Label className="flex items-center gap-2 text-sm"><DatabaseIcon className="h-4 w-4 shrink-0" />{translateText("流量限额")}</Label><div className="flex items-center gap-2"><Input type="number" inputMode="decimal" min={0} step="0.01" value={tf.trafficLimitInput} onChange={(e) => setTf((p) => ({ ...p, trafficLimitInput: e.target.value }))} placeholder="0" className="flex-1 font-mono tabular-nums" /><span className="text-sm text-muted-foreground select-none">GB</span></div></div>
              <div className="space-y-2 border-t border-border pt-4">
                <Label className="flex items-center gap-2 text-sm"><GaugeIcon className="h-4 w-4 shrink-0" />{translateText("转发限速")}</Label>
                <div className="space-y-2"><Label className="text-xs text-muted-foreground">{translateText("最大速度")}</Label><div className="flex items-center gap-2"><Input type="number" inputMode="decimal" min={0} max={1000000} step="1" className="font-mono tabular-nums" value={tf.gostRateLimitInInput} onChange={(e) => setTf((p) => ({ ...p, gostRateLimitInInput: e.target.value }))} placeholder="0" /><span translate="no" className="notranslate text-xs text-muted-foreground select-none whitespace-nowrap">Mbps</span></div></div>
              </div>
              <div className="space-y-2 border-t border-border pt-4"><Label className="flex items-center gap-2 text-sm"><CalendarDotsIcon className="h-4 w-4 shrink-0" />{translateText("到期日期")}</Label><DatePickerInput value={tf.expiresAtInput} onChange={(v) => setTf((p) => ({ ...p, expiresAtInput: v }))} placeholder={translateText("永久有效")} /></div>
              <div className="space-y-2 border-t border-border pt-4">
                <div className="flex items-center justify-between gap-3"><p className="min-w-0 pr-3 text-sm font-medium flex items-center gap-2"><ArrowCounterClockwiseIcon className="h-4 w-4 shrink-0" />{translateText("启用月度自动重置")}</p><Switch checked={tf.trafficAutoReset} onCheckedChange={(c) => setTf((p) => ({ ...p, trafficAutoReset: c, trafficResetDay: c ? resetDayToday() : p.trafficResetDay }))} /></div>
                <div className="pearl-collapse" data-open={tf.trafficAutoReset ? "true" : "false"} aria-hidden={!tf.trafficAutoReset}>
                  <div>
                    <div className="space-y-2 pt-2"><Label>{translateText("重置日期（每月第几天）")}</Label><Select value={String(tf.trafficResetDay)} onValueChange={(v) => setTf((p) => ({ ...p, trafficResetDay: parseInt(v) }))} disabled={!tf.trafficAutoReset}><SelectTrigger className="tabular-nums"><SelectValue /></SelectTrigger><SelectContent>{Array.from({ length: 28 }, (_, i) => i + 1).map((d) => <SelectItem key={d} value={String(d)} className="tabular-nums">{translateText("每月 ")}{d}{translateText(" 日")}{d === resetDayToday() ? translateText("（今日）") : ""}</SelectItem>)}</SelectContent></Select></div>
                  </div>
                </div>
              </div>
            </TabsContent>
            <TabsContent value="hosts" className="-mx-1 mt-3 min-h-0 flex-1 space-y-5 overflow-y-auto px-1 py-1">
              {([
                { key: "ports", title: translateText("端口转发授权"), badge: `${selPorts.length}${translateText(" 条")}`, value: permSelects.port, onAdd: (v: string) => addPerm(v, setAllowedForwardGroupIds, "port"), onRemove: (id: number) => setAllowedForwardGroupIds((p) => p.filter((x) => x !== id)), available: availPorts, selected: selPorts, placeholder: availPorts.length ? translateText("选择要授权的端口转发") : translateText("暂无可添加端口转发"), optionLabel: (g: any) => `${g.name} · ${FORWARD_TYPE_LABELS[g.forwardType as ForwardType] || String(g.forwardType || "-")}`, renderItem: (g: any) => <div className="flex items-center gap-2 min-w-0"><span className="text-sm font-medium truncate">{g.name}</span><span className="text-[11px] text-muted-foreground font-mono truncate">{FORWARD_TYPE_LABELS[g.forwardType as ForwardType] || String(g.forwardType || "-")}</span></div> },
                { key: "tunnels", title: translateText("隧道转发授权"), badge: `${allowedTunnelIds.length}${translateText(" 条")}`, value: permSelects.tunnel, onAdd: (v: string) => addPerm(v, setAllowedTunnelIds, "tunnel"), onRemove: (id: number) => setAllowedTunnelIds((p) => p.filter((x) => x !== id)), available: availTunnels, selected: selTunnels, placeholder: availTunnels.length ? translateText("选择要授权的隧道") : translateText("暂无可添加隧道"), optionLabel: (t: any) => `${t.name} · ${getTunnelRouteText(t, hostById)}`, renderItem: (t: any) => <div className="min-w-0"><div className="flex items-center gap-2"><span className="text-sm font-medium truncate">{t.name}</span><Badge variant="outline" className="text-[11px] px-2 py-0">{formatTunnelProtocolShort(t.mode || "tls")}</Badge></div><p className="text-[11px] text-muted-foreground truncate">{getTunnelRouteText(t, hostById)}</p></div> },
                { key: "hosts", title: translateText("主机授权"), badge: `${allowedHostIds.length}${translateText(" 台")}`, value: permSelects.host, onAdd: (v: string) => addPerm(v, setAllowedHostIds, "host"), onRemove: (id: number) => setAllowedHostIds((p) => p.filter((x) => x !== id)), available: availHosts, selected: selHosts, placeholder: availHosts.length ? translateText("选择要授权的主机") : translateText("暂无可添加主机"), optionLabel: (h: any) => String(h.name || h.ip || translateText("主机 #{0}", [h.id])), renderItem: (h: any) => <span className="min-w-0 truncate text-sm font-medium">{String(h.name || h.ip || translateText("主机 #{0}", [h.id]))}</span> },
              ]).map((s) => (
                <div key={s.key} className="space-y-2">
                  <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between"><Label className="text-sm font-medium">{s.title}</Label><Badge variant="outline" className="text-[11px] tabular-nums">{s.badge}</Badge></div>
                  <Select value={s.value} onValueChange={s.onAdd} disabled={!s.available.length}><SelectTrigger className="h-9 w-full"><SelectValue placeholder={s.placeholder} /></SelectTrigger><SelectContent>{s.available.map((item: any) => { const lbl = s.optionLabel(item); return <SelectItem key={item.id} value={String(item.id)} textValue={lbl}>{lbl}</SelectItem>; })}</SelectContent></Select>
                  {s.selected.length > 0 && (
                    <AutoAnimateContainer className="divide-y divide-border border-t border-border">
                      {s.selected.map((item: any) => (
                        <div key={item.id} className="flex items-center justify-between gap-3 py-2.5">
                          {s.renderItem(item)}
                          <Tooltip>
                            <TooltipTrigger asChild>
                              <Button type="button" variant="ghost" size="icon" className="h-8 w-8 shrink-0" aria-label={translateText("移除授权")} onClick={() => s.onRemove(Number(item.id))}>
                                <TrashIcon className="h-4 w-4 shrink-0" />
                              </Button>
                            </TooltipTrigger>
                            <TooltipContent>{translateText("移除授权")}</TooltipContent>
                          </Tooltip>
                        </div>
                      ))}
                    </AutoAnimateContainer>
                  )}
                </div>
              ))}
            </TabsContent>
          </Tabs>
          <DialogFooter className="shrink-0" data-hit-gap-row="md">
            <Button variant="outline" onClick={closeTraffic} disabled={savingTraffic}>{translateText("取消")}</Button>
            <Button className="gap-2" onClick={() => void handleSaveTraffic()} disabled={savingTraffic || permLoading || permError || !permReady}>
              <IconSwitch active={savingTraffic || permLoading} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<CheckIcon className="h-4 w-4 shrink-0" />} />
              <span>{savingTraffic ? translateText("保存中...") : permLoading ? translateText("权限加载中...") : permError ? translateText("权限加载失败") : translateText("保存设置")}</span>
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export default function Users() { return <DashboardLayout><UsersContent /></DashboardLayout>; }
