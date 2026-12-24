import { t as translateText } from "@/i18n";
import { useAuth } from "@/_core/hooks/useAuth";
import AnimatedStatValue from "@/components/AnimatedStatValue";
import AutoAnimateContainer from "@/components/AutoAnimateContainer";
import DashboardLayout from "@/components/DashboardLayout";
import DataSectionLoading from "@/components/DataSectionLoading";
import { BraunTickMeter } from "@/components/geist/BraunTickMeter";
import HostAddressSelectors from "@/components/hosts/HostAddressSelectors";
import HostAgentInfoDialog from "@/components/hosts/HostAgentInfoDialog";
import HostCard, { HostActionButtons } from "@/components/hosts/HostCard";
import HostDeleteDialog from "@/components/hosts/HostDeleteDialog";
import HostInstallCommandDialog from "@/components/hosts/HostInstallCommandDialog";
import HostViewSelect, { type HostViewMode } from "@/components/hosts/HostViewSelect";
import { compareVersions, formatBytes, formatUptime, hostPrimaryAddressText, isAgentUpgradeTimedOut, isAgentVersionBehind } from "@/components/hosts/hostDisplay";
import ListSettings from "@/components/ListSettings";
import { MetricReadout } from "@/components/MetricReadout";
import { MobileFilterToggle, mobileFilterPanelClass } from "@/components/MobileFilterToggle";
import { PersistentPagination, usePersistentPageRequest, useServerPagination } from "@/components/PersistentPagination";
import { SortableDragHandle, SortableItem, SortableReorderContext, useSortableReorder } from "@/components/SortableDragHandle";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { IconSwitch } from "@/components/ui/icon-switch";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableRow } from "@/components/ui/table";
import { useAutoFitTableColumns } from "@/hooks/useAutoFitTableColumns";
import { useHostTableLayout } from "@/hooks/useHostTableLayout";
import { usePageVisible } from "@/hooks/usePageVisible";
import { toast } from "@/lib/localizedToast";
import { applyOptimisticOrder, EmptyStateCard, lsGet, lsSet, QueryErrorCard, readStoredViewMode, ResizableColGroup, ResizableTableHeader, tableLayoutStyle } from "@/lib/pagePrimitives";
import { visiblePollingInterval } from "@/lib/polling";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";
import { buildIdMap } from "@/lib/viewModelIndex";
import { normalizeHostCountryOverride } from "@shared/hostCountry";
import { hostNetworkSpeed, stampHostNetworkMetrics } from "@shared/hostNetworkSpeed";
import { hostTrafficExcluded, hostTrafficUsageBytes, normalizeHostTrafficMeasureMode, normalizeHostTrafficResetDay, type HostTrafficMeasureMode } from "@shared/hostTrafficPolicy";
import type { HostTableColumnId } from "@shared/hostTableLayout";
import { formatVersionLabel } from "@shared/versions";
import { ArrowDownIcon, ArrowsClockwiseIcon, ArrowsLeftRightIcon, ArrowUpIcon, CheckIcon, CpuIcon, DatabaseIcon, DownloadSimpleIcon, HardDrivesIcon, MagnifyingGlassIcon, MemoryIcon, PlusIcon, PulseIcon, SpinnerGapIcon, WarningIcon, type Icon as PhosphorIcon } from "@phosphor-icons/react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

type HostPageSize = 12 | 24 | 36 | 48;
type HostStatusFilter = "all" | "online" | "offline";
type HostForm = { name: string; ip: string; entryIp: string; tunnelEntryIp: string; networkInterface: string; preferredIpv4: string; preferredIpv6: string; countryOverrideEnabled: boolean; countryOverrideCode: string; portRangeStart: number | null; portRangeEnd: number | null; portAllowlist: string; blockHttp: boolean; blockSocks: boolean; blockTls: boolean; trafficLimitInput: string; trafficMeasureMode: HostTrafficMeasureMode; trafficAutoReset: boolean; trafficResetDay: number };

const VIEW_KEY = "justforward.hosts.viewMode", SIZE_KEY = "justforward.hosts.pageSize";
const PAGE_SIZES: HostPageSize[] = [12, 24, 36, 48];
const BYTES_PER_GIB = 1073741824;
const DEFAULT_FORM: HostForm = { name: "", ip: "", entryIp: "", tunnelEntryIp: "", networkInterface: "", preferredIpv4: "", preferredIpv6: "", countryOverrideEnabled: false, countryOverrideCode: "", portRangeStart: null, portRangeEnd: null, portAllowlist: "", blockHttp: false, blockSocks: false, blockTls: false, trafficLimitInput: "0", trafficMeasureMode: "both", trafficAutoReset: true, trafficResetDay: 1 };

const getStoredPageSize = (fb: HostPageSize = 12): HostPageSize => { const v = Number(lsGet(SIZE_KEY)) as HostPageSize; return PAGE_SIZES.includes(v) ? v : fb; };
function parseCustomPorts(value: string) {
  const text = String(value || "").trim();
  if (!text) return { ports: [] as number[], invalid: [] as string[], normalized: "" };
  const invalid: string[] = [], ports: number[] = [];
  for (const tok of text.split(",").map((i) => i.trim())) {
    const p = Number(tok);
    if (!tok || !/^\d+$/.test(tok) || !Number.isInteger(p) || p < 1 || p > 65535) invalid.push(tok || translateText("空值"));
    else ports.push(p);
  }
  const uniq = Array.from(new Set(ports)).sort((a, b) => a - b);
  return { ports: uniq, invalid, normalized: uniq.join(",") };
}
function matchesFilter(host: any, query: string) {
  const tokens = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!tokens.length) return true;
  const text = [host?.id, host?.name, host?.ip, host?.ipv4, host?.ipv6, host?.entryIp, host?.tunnelEntryIp, host?.osInfo, host?.cpuInfo, host?.agentVersion].map((v) => String(v || "").toLowerCase()).join(" ");
  return tokens.every((t) => text.includes(t));
}
const fmtBps = (v: number | null) => v === null ? "--/s" : `${formatBytes(v).replace(" ", "\u00a0")}/s`;
const fmtSizePair = (used: unknown, total: unknown) => { const u = Number(used), t = Number(total); return used != null && total != null && Number.isFinite(u) && Number.isFinite(t) && t > 0 ? `${formatBytes(u)} / ${formatBytes(t)}` : undefined; };

export function HostTableNameCell({ host }: { host: any }) {
  const online = !!host?.isOnline, name = String(host?.name || "").trim() || "-";
  return (
    <div className="flex w-full min-w-0 items-center justify-start gap-2 text-left">
      <span aria-hidden="true" className={cn("size-2 shrink-0 rounded-full", online ? "bg-[var(--ink-terminal)]" : "bg-muted-foreground/45")} />
      <span className="min-w-0 flex-1 truncate text-left text-[13px] font-[450] leading-5 text-foreground" title={name}>{name}</span>
    </div>
  );
}
export function HostListFlowPair({ inValue, outValue, inTitle, outTitle }: { inValue: string; outValue: string; inTitle?: string; outTitle?: string }) {
  return (
    <div className="mx-auto flex w-28 max-w-full flex-col gap-1 font-mono text-[11px] tabular-nums">
      {([{ key: "in", Icon: ArrowDownIcon, color: "text-[var(--ink-terminal)]", value: inValue, title: inTitle }, { key: "out", Icon: ArrowUpIcon, color: "text-muted-foreground", value: outValue, title: outTitle }]).map(({ key, Icon, color, value, title }) => (
        <div key={key} className="flex min-w-0 items-center justify-between gap-2" title={title}>
          <span className="inline-flex shrink-0 items-center text-[11px] text-muted-foreground"><Icon className={`h-3 w-3 shrink-0 ${color}`} weight="bold" aria-hidden="true" /></span>
          <span className="min-w-0 truncate text-right text-foreground tabular-nums" title={title}>{value}</span>
        </div>
      ))}
    </div>
  );
}
export function HostTrafficSummaryCard({ title, inValue, outValue, icon: Icon, loading, cacheKey, animated = true }: { title: string; inValue: string; outValue: string; icon: PhosphorIcon; loading?: boolean; cacheKey: string; animated?: boolean }) {
  const cls = "mt-1 block truncate font-heading text-lg font-[450] leading-tight tracking-[-0.03em] text-foreground tabular-nums sm:text-[21px]";
  return (
    <Card hoverable disableEnterAnimation className="h-full">
      <CardContent className="h-full p-4">
        <div className="pearl-metric-heading"><p className="pearl-metric-label">{title}</p><span aria-hidden="true" className="pearl-metric-icon"><Icon className="h-4 w-4" /></span></div>
        <div className="mt-3 grid grid-cols-2 gap-3 divide-x divide-border">
          {([{ key: "in", label: translateText("入向"), value: inValue, Icon: ArrowDownIcon, tone: "text-[var(--ink-terminal)]", col: "" }, { key: "out", label: translateText("出向"), value: outValue, Icon: ArrowUpIcon, tone: "text-muted-foreground", col: "pl-3" }]).map(({ key, label, value, Icon: Dir, tone, col }) => (
            <div key={key} className={cn("min-w-0", col)}>
              <div className="inline-flex items-center gap-1 font-mono text-[11px] uppercase tracking-[0.06em] text-muted-foreground"><Dir aria-hidden="true" className={cn("h-3 w-3 shrink-0", tone)} weight="bold" /><span>{label}</span></div>
              {animated ? <AnimatedStatValue as="p" value={value} loading={loading} cacheKey={`${cacheKey}.${key}`} fallbackValue="0 B" className={cls} title={value} /> : <p className={cls} title={value}>{value}</p>}
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}

function ResourceBar({ icon: Icon, label, value, detail, online }: { icon: PhosphorIcon; label: string; value: unknown; detail?: string; online: boolean }) {
  const pct = value == null ? null : Math.min(100, Math.max(0, Number(value) || 0));
  return (
    <div className="mx-auto w-full max-w-32 min-w-0 space-y-1 text-left" title={detail ? `${label}: ${detail}` : undefined}>
      <div className="flex items-center justify-between gap-1 font-mono text-[11px] tabular-nums"><span className="inline-flex items-center gap-1 text-muted-foreground"><Icon className="h-3 w-3 shrink-0" /></span><span className={cn("font-normal", online ? "text-foreground" : "text-muted-foreground")}>{pct === null ? "--" : `${pct}%`}</span></div>
      <BraunTickMeter value={online ? pct : null} ticks={18} compact label={label} showPip={false} />
    </div>
  );
}

function HostsContent() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin", utils = trpc.useUtils(), pageVisible = usePageVisible();
  const tableLayout = useHostTableLayout(user);
  useEffect(() => {
    if (!user?.id || !user?.hostTableLayout) return;
    const key = `justforward.hosts.versionColumnDefaultMigrated.v1:${user.id}`;
    if (lsGet(key) === "1") return;
    lsSet(key, "1");
    if (tableLayout.layout.hidden.includes("version") && tableLayout.layout.hidden.includes("uptime")) tableLayout.setLayout({ ...tableLayout.layout, hidden: tableLayout.layout.hidden.filter((id) => id !== "version") });
  }, [tableLayout.layout, tableLayout.setLayout, user?.hostTableLayout, user?.id]);

  const tableRef = useRef<HTMLTableElement | null>(null);
  const [viewMode, setViewMode] = useState<HostViewMode>(() => readStoredViewMode(VIEW_KEY));
  const [statusFilter, setStatusFilter] = useState<HostStatusFilter>("all");
  const [searchQuery, setSearchQuery] = useState(""), [mobileFiltersOpen, setMobileFiltersOpen] = useState(false);
  const [pageSize, setPageSize] = useState<HostPageSize>(() => getStoredPageSize());
  const pageReq = usePersistentPageRequest("justforward.hosts.page");
  const [showDialog, setShowDialog] = useState(false), [editingId, setEditingId] = useState<number | null>(null), [form, setForm] = useState<HostForm>(DEFAULT_FORM);
  const [deletingHostId, setDeletingHostId] = useState<number | null>(null), [upgradeHost, setUpgradeHost] = useState<any>(null), [bulkUpgradeOpen, setBulkUpgradeOpen] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false), lastCheckRef = useRef(0), upgradingRef = useRef<Map<number, string | null>>(new Map());
  const [installCmdHost, setInstallCmdHost] = useState<{ id: number; name: string } | null>(null), [agentInfoHostId, setAgentInfoHostId] = useState<number | null>(null);

  const normSearch = searchQuery.trim(), isFiltered = normSearch.length > 0, filterKey = `${statusFilter}:${normSearch}`, prevFilterRef = useRef(filterKey);
  useEffect(() => { if (prevFilterRef.current !== filterKey) { prevFilterRef.current = filterKey; pageReq.setPage(1); } }, [filterKey, pageReq.setPage]);

  const listInterval = visiblePollingInterval(statusFilter === "offline" ? "fast" : "slow", pageVisible), liveInterval = visiblePollingInterval("live", pageVisible);
  const serverCategory = statusFilter === "offline" ? ("offline" as const) : undefined;
  const pageQ = trpc.hosts.listPage.useQuery({ search: searchQuery, category: serverCategory, page: pageReq.page, pageSize }, { enabled: statusFilter !== "online", refetchInterval: adaptivePollingInterval(listInterval), refetchIntervalInBackground: false, refetchOnWindowFocus: true, staleTime: 25_000, placeholderData: (p) => p });
  const onlineQ = trpc.hosts.list.useQuery(undefined, { enabled: statusFilter === "online", refetchInterval: adaptivePollingInterval(listInterval), refetchIntervalInBackground: false, refetchOnWindowFocus: true, staleTime: 20_000 });
  const { data: sysSettings } = trpc.system.getSettings.useQuery();
  const latestAgentVer = sysSettings?.agentVersion || "";
  const { data: hostSummary } = trpc.hosts.summary.useQuery(undefined, { refetchInterval: adaptivePollingInterval(liveInterval), refetchIntervalInBackground: false, refetchOnWindowFocus: false });

  const filteredOnline = useMemo(() => statusFilter === "online" ? ((onlineQ.data || []) as any[]).filter((h) => !!h.isOnline && matchesFilter(h, normSearch)) : [], [normSearch, onlineQ.data, statusFilter]);
  const rawHosts = useMemo<any[]>(() => statusFilter === "online" ? filteredOnline.slice((pageReq.page - 1) * pageSize, pageReq.page * pageSize) : ((pageQ.data?.items || []) as any[]), [filteredOnline, pageQ.data?.items, pageReq.page, pageSize, statusFilter]);
  const pagination = useServerPagination(rawHosts, statusFilter === "online" ? filteredOnline.length : Number(pageQ.data?.totalItems || 0), pageReq, { pageSize, isReady: statusFilter === "online" ? !onlineQ.isLoading : !pageQ.isLoading });
  const pageHostIds = useMemo(() => rawHosts.map((h: any) => Number(h.id)).filter((id) => Number.isInteger(id) && id > 0).sort((a, b) => a - b), [rawHosts]);

  const { data: statusRows = [] } = trpc.hosts.statusSummary.useQuery({ hostIds: pageHostIds }, { enabled: !!liveInterval && pageHostIds.length > 0 && statusFilter !== "offline", refetchInterval: adaptivePollingInterval(liveInterval), refetchIntervalInBackground: false, refetchOnWindowFocus: false, placeholderData: (p: any) => p });
  const statusById = useMemo(() => buildIdMap(statusRows as any[]), [statusRows]);
  const [optOrder, setOptOrder] = useState<number[] | null>(null), reorderReq = useRef(0);
  const reorderMut = trpc.hosts.reorder.useMutation({ onError: (e) => toast.error(e.message || translateText("排序保存失败")) });
  const displayHosts = useMemo<any[]>(() => {
    const merged = rawHosts.map((h: any) => { const s = statusFilter === "offline" ? undefined : statusById.get(Number(h?.id)); return s ? { ...h, ...s } : h; });
    return applyOptimisticOrder(merged, optOrder);
  }, [statusById, optOrder, rawHosts, statusFilter]);
  const displayHostById = useMemo(() => buildIdMap(displayHosts), [displayHosts]);

  const watchMut = trpc.hosts.watchMetrics.useMutation();
  const watchMutRef = useRef(watchMut);
  watchMutRef.current = watchMut;
  const idKey = pageHostIds.join(",");
  useEffect(() => {
    if (!liveInterval || !pageHostIds.length) return;
    const ids = pageHostIds;
    watchMutRef.current.mutate({ hostIds: ids });
    const t = window.setInterval(() => { if (!watchMutRef.current.isPending) watchMutRef.current.mutate({ hostIds: ids }); }, Math.max(liveInterval, 8_000));
    return () => window.clearInterval(t);
  }, [liveInterval, idKey]);

  const liveOpts = { enabled: !!liveInterval && pageHostIds.length > 0, refetchInterval: adaptivePollingInterval(liveInterval), refetchIntervalInBackground: false };
  const { data: trafficRows = [] } = trpc.hosts.trafficSummary.useQuery({ hostIds: pageHostIds }, liveOpts);
  const trafficById = useMemo(() => new Map<number, any>((trafficRows as any[]).map((r) => [Number(r.hostId), r])), [trafficRows]);
  const { data: latestMetricResp = [], dataUpdatedAt: metricAt } = trpc.hosts.latestMetricsSummary.useQuery({ hostIds: pageHostIds }, liveOpts);
  const latestMetrics = useMemo(() => stampHostNetworkMetrics(latestMetricResp, metricAt), [latestMetricResp, metricAt]);
  const metricById = useMemo(() => new Map<number, any>((latestMetrics as any[]).map((r) => [Number(r.hostId), r])), [latestMetrics]);
  const metricSeriesById = useMemo(() => new Map<number, any[]>((latestMetrics as any[]).map((r) => [Number(r.hostId), [r]])), [latestMetrics]);

  const agentInfoHost = agentInfoHostId ? (displayHostById.get(agentInfoHostId) || null) : null;
  const { data: modalMetricsResp, dataUpdatedAt: modalAt } = trpc.hosts.metrics.useQuery({ hostId: agentInfoHostId || 0, limit: 2, live: true }, { enabled: !!agentInfoHostId, refetchInterval: adaptivePollingInterval(liveInterval), refetchIntervalInBackground: false });
  const modalMetrics = useMemo(() => modalMetricsResp?.length ? stampHostNetworkMetrics(modalMetricsResp, modalAt) : agentInfoHostId ? (metricSeriesById.get(agentInfoHostId) ?? null) : null, [agentInfoHostId, metricSeriesById, modalMetricsResp, modalAt]);

  const invalidateAll = useCallback(() => { void utils.hosts.list.invalidate(); void utils.hosts.options.invalidate(); void utils.hosts.listPage.invalidate(); void utils.hosts.statusSummary.invalidate(); void utils.hosts.trafficSummary.invalidate(); void utils.hosts.summary.invalidate(); void utils.tunnels.listPage.invalidate(); void utils.tunnels.list.invalidate(); void utils.tunnels.options.invalidate(); }, [utils.hosts, utils.tunnels]);
  const resetForm = () => { setForm(DEFAULT_FORM); setEditingId(null); };
  const createdNameRef = useRef("");
  const createMut = trpc.hosts.create.useMutation({ onSuccess: (c) => { invalidateAll(); setShowDialog(false); const n = createdNameRef.current; resetForm(); toast.success(translateText("主机添加成功")); if (c?.id) setInstallCmdHost({ id: c.id, name: n }); }, onError: (e) => toast.error(e.message || translateText("添加失败")) });
  const updateMut = trpc.hosts.update.useMutation({ onSuccess: () => { invalidateAll(); void utils.hosts.getById.invalidate(); setShowDialog(false); resetForm(); toast.success(translateText("主机更新成功")); }, onError: (e) => toast.error(e.message || translateText("更新失败")) });
  const resetTrafficMut = trpc.hosts.resetTraffic.useMutation({ onSuccess: () => { invalidateAll(); toast.success(translateText("主机本月流量已重置")); }, onError: (e) => toast.error(e.message || translateText("重置流量失败")) });
  const deleteMut = trpc.hosts.delete.useMutation({ onSettled: () => { void utils.hosts.deleteImpact.invalidate(); }, onSuccess: (d, v) => { setDeletingHostId(null); if (agentInfoHostId === v.id) setAgentInfoHostId(null); invalidateAll(); toast.success(d?.uninstallAgent ? translateText("主机已删除，已下发远端 Agent 卸载指令") : translateText("主机已删除")); }, onError: (e) => toast.error(e.message || translateText("删除失败")) });
  const upgradeMut = trpc.hosts.requestAgentUpgrade.useMutation({
    onSuccess: (d) => { invalidateAll(); setUpgradeHost(null); if ((d as any)?.skippedOffline) toast.info(translateText("主机离线，已跳过升级任务")); else if ((d as any)?.alreadyLatest) toast.info(translateText("该 Agent 已经是最新版本")); else toast.success(d?.pushed ? translateText("Agent 升级任务已推送，正在升级") : translateText("Agent 升级任务已记录，等待 Agent 回连后执行")); },
    onError: (e) => toast.error(e.message || translateText("下发升级任务失败")),
  });
  const bulkUpgradeMut = trpc.hosts.requestAgentUpgradeMany.useMutation({
    onSuccess: (d) => {
      invalidateAll(); void utils.hosts.upgradeCandidates.invalidate(); setBulkUpgradeOpen(false);
      const sl = (d as any)?.skippedLatest || 0, so = (d as any)?.skippedOffline || 0, sc = (d as any)?.scheduled || 0;
      toast.success(translateText("已安排 {0} 台 Agent 滚动升级，首批推送 {1} 台{2}{3}{4}", [d?.requested || 0, d?.pushed || 0, sc ? translateText("，等待后续批次 {0} 台", [sc]) : "", sl ? translateText("，跳过 {0} 台最新版本", [sl]) : "", so ? translateText("，跳过 {0} 台离线主机", [so]) : ""]));
    },
    onError: (e) => toast.error(e.message || translateText("批量下发升级任务失败")),
  });

  useEffect(() => {
    if (!displayHosts.length) return;
    const tracked = upgradingRef.current, ids = new Set<number>();
    for (const h of displayHosts) {
      ids.add(h.id);
      if (h.agentUpgradeRequested) tracked.set(h.id, h.agentUpgradeTargetVersion || latestAgentVer || null);
      else if (tracked.delete(h.id)) toast.success(translateText("{0} Agent 升级成功，当前版本 {1}", [h.name, formatVersionLabel(h.agentVersion) || translateText("已上报")]));
    }
    for (const id of Array.from(tracked.keys())) if (!ids.has(id)) tracked.delete(id);
  }, [displayHosts, latestAgentVer]);

  const openCreate = () => { resetForm(); setShowDialog(true); };
  const handleSelectHost = useCallback((h: any) => setAgentInfoHostId(Number(h.id)), []);
  const handleInstallCommand = useCallback((h: any) => setInstallCmdHost({ id: h.id, name: h.name }), []);
  const openEdit = useCallback((h: any) => {
    const lim = Math.max(0, Number(h.trafficLimit) || 0);
    setForm({
      name: h.name || "", ip: h.ip || "", entryIp: h.entryIp || "", tunnelEntryIp: h.tunnelEntryIp || "", networkInterface: h.networkInterface || "", preferredIpv4: h.preferredIpv4 || "", preferredIpv6: h.preferredIpv6 || "", countryOverrideEnabled: !!h.geoCountryCodeOverride, countryOverrideCode: h.geoCountryCodeOverride || "", portRangeStart: h.portRangeStart ?? null, portRangeEnd: h.portRangeEnd ?? null, portAllowlist: h.portAllowlist || "", blockHttp: !!h.blockHttp, blockSocks: !!h.blockSocks, blockTls: !!h.blockTls,
      trafficLimitInput: lim > 0 ? parseFloat((lim / BYTES_PER_GIB).toFixed(2)).toString() : "0",
      trafficMeasureMode: normalizeHostTrafficMeasureMode(h.trafficMeasureMode),
      trafficAutoReset: lim > 0 ? h.trafficAutoReset !== false : !!h.trafficAutoReset,
      trafficResetDay: normalizeHostTrafficResetDay(h.trafficResetDay),
    });
    setEditingId(h.id); setShowDialog(true);
  }, []);
  const handleSubmit = () => {
    const name = form.name.trim(), entry = form.entryIp.trim(), tunEntry = form.tunnelEntryIp.trim(), co = form.countryOverrideEnabled ? normalizeHostCountryOverride(form.countryOverrideCode) : null;
    const ps = form.portRangeStart, pe = form.portRangeEnd, cp = parseCustomPorts(form.portAllowlist);
    const rawLimit = form.trafficLimitInput.trim(), limitGb = rawLimit === "" ? 0 : Number(rawLimit), resetDay = Math.floor(Number(form.trafficResetDay));
    const err = !name ? translateText("请输入主机名称") : name.length > 128 ? translateText("主机名称不能超过 128 个字符") : entry.length > 253 ? translateText("入口 IP / 域名不能超过 253 个字符") : tunEntry.length > 128 ? translateText("内网地址不能超过 128 个字符") : isAdmin && form.countryOverrideEnabled && !co ? translateText("请输入有效的两位国家或地区代码") : (ps != null) !== (pe != null) ? translateText("请同时填写端口区间的起始和结束值，或同时留空") : ps != null && pe != null && (ps < 1 || ps > 65535 || pe < 1 || pe > 65535) ? translateText("端口区间必须在 1-65535 之间") : ps != null && pe != null && ps > pe ? translateText("端口区间起始值不能大于结束值") : cp.invalid.length > 0 ? translateText("自定义端口只能填写 1-65535 的整数，多个端口请使用英文逗号分隔") : isAdmin && (!Number.isFinite(limitGb) || limitGb < 0) ? translateText("月流量限额必须为大于等于 0 的数字") : isAdmin && (!Number.isInteger(resetDay) || resetDay < 1 || resetDay > 28) ? translateText("每月重置日必须在 1-28 之间") : null;
    if (err) { toast.error(err); return; }
    const trafficLimitBytes = limitGb > 0 ? Math.round(limitGb * BYTES_PER_GIB) : 0;
    const ni = form.networkInterface.trim(), shared = {
      name, portRangeStart: ps ?? null, portRangeEnd: pe ?? null, portAllowlist: cp.normalized || null,
      ...(isAdmin ? { blockHttp: form.blockHttp, blockSocks: form.blockSocks, blockTls: form.blockTls, trafficLimit: trafficLimitBytes, trafficMeasureMode: form.trafficMeasureMode, trafficAutoReset: trafficLimitBytes > 0 ? form.trafficAutoReset : false, trafficResetDay: resetDay, trafficFailoverEnabled: trafficLimitBytes > 0 } : {}),
    };
    if (editingId) updateMut.mutate({ id: editingId, ...shared, entryIp: entry || null, tunnelEntryIp: tunEntry || null, networkInterface: ni || null, preferredIpv4: form.preferredIpv4 || null, preferredIpv6: form.preferredIpv6 || null, geoCountryCodeOverride: isAdmin ? co : undefined });
    else { createdNameRef.current = name; createMut.mutate({ ...shared, ip: (form.ip || entry || "unknown").trim(), entryIp: entry || undefined, tunnelEntryIp: tunEntry || undefined, networkInterface: ni || undefined, geoCountryCodeOverride: co }); }
  };

  const isLatest = useCallback((h: any) => !!latestAgentVer && !!h?.agentVersion && compareVersions(h.agentVersion, latestAgentVer) >= 0, [latestAgentVer]);
  const reqUpgrade = useCallback((h: any) => { if (!h?.isOnline) toast.info(translateText("主机离线，无法下发升级任务")); else if (isLatest(h)) toast.info(translateText("该 Agent 已经是最新版本")); else setUpgradeHost(h); }, [isLatest]);
  const bulkCandQ = trpc.hosts.upgradeCandidates.useQuery({ search: searchQuery, category: serverCategory }, { enabled: bulkUpgradeOpen, staleTime: 5_000, refetchOnWindowFocus: false });
  const bulkIds = (bulkCandQ.data?.ids || []) as number[], bulkOffline = Number(bulkCandQ.data?.offlineItems || 0);
  const checkUpdate = async () => {
    const now = Date.now(), wait = 30_000 - (now - lastCheckRef.current);
    if (wait > 0) { toast.info(translateText("请 {0} 秒后重试", [Math.ceil(wait / 1000)])); return; }
    try {
      setCheckingUpdate(true); lastCheckRef.current = now; await utils.system.getSettings.invalidate();
      const [lh, ls] = await Promise.all([utils.hosts.list.fetch(), utils.system.getSettings.fetch()]);
      const count = lh.filter((h: any) => isAgentVersionBehind(h.agentVersion, ls?.agentVersion || "")).length;
      toast.success(count > 0 ? translateText("发现 {0} 台 Agent 有新版本", [count]) : translateText("Agent 版本检查完成，暂无新版本"));
    } catch (e: any) { toast.error(e?.message || translateText("检查 Agent 更新失败")); } finally { setCheckingUpdate(false); }
  };

  const sortingOn = statusFilter === "all" && !isFiltered && displayHosts.length > 1;
  const sortable = useSortableReorder({
    items: displayHosts, getId: (h: any) => Number(h.id), disabled: !sortingOn || pageQ.isPlaceholderData || reorderMut.isPending,
    onReorder: (next) => {
      const ids = next.map((h: any) => Number(h.id)).filter((id) => Number.isInteger(id) && id > 0), req = ++reorderReq.current;
      setOptOrder(ids);
      reorderMut.mutate({ ids, startIndex: (pagination.currentPage - 1) * pagination.pageSize }, {
        onError: () => { if (reorderReq.current === req) setOptOrder(null); },
        onSettled: async () => { await utils.hosts.listPage.invalidate(); if (reorderReq.current === req) setOptOrder(null); },
      });
    },
  });

  const totalCount = Number(hostSummary?.totalHosts ?? pageQ.data?.scopeTotalItems ?? 0), onlineCount = Number(hostSummary?.onlineHosts ?? pageQ.data?.onlineItems ?? 0);
  const offlineCount = Math.max(0, Number(pageQ.data?.categoryCounts?.offline ?? (totalCount - onlineCount)));
  const updateCount = Number(pageQ.data?.outdatedItems || 0), onlineOutdated = Number(pageQ.data?.onlineOutdatedItems || 0);
  const activeQ = statusFilter === "online" ? onlineQ : pageQ, initialLoading = activeQ.isLoading && displayHosts.length === 0;
  const customPortState = useMemo(() => parseCustomPorts(form.portAllowlist), [form.portAllowlist]), isPending = createMut.isPending || updateMut.isPending;
  const effCols = useAutoFitTableColumns({ tableRef, columns: tableLayout.columns, userWidths: tableLayout.layout.widths, deps: [viewMode, activeQ.isError, initialLoading, displayHosts, sortingOn, isAdmin, latestAgentVer, metricById.size, trafficById.size] });

  const renderCell = (h: any, col: HostTableColumnId) => {
    const m = metricById.get(h.id);
    switch (col) {
      case "name": return <HostTableNameCell host={h} />;
      case "status": {
        const excluded = hostTrafficExcluded(h);
        return (
          <div className="mx-auto flex flex-col items-center gap-1">
            <span className={cn("inline-flex items-center justify-center gap-2 whitespace-nowrap font-mono text-[11px] font-normal", h.isOnline ? "text-[var(--ink-terminal)]" : "text-destructive")}><span className={cn("size-2 shrink-0 rounded-full", h.isOnline ? "bg-[var(--ink-terminal)]" : "bg-destructive")} />{h.isOnline ? translateText("在线") : translateText("离线")}</span>
            {excluded && <Badge variant="outline" className="h-4 border-destructive/35 px-1 text-[10px] font-normal text-destructive">{translateText("月流量达限")}</Badge>}
          </div>
        );
      }
      case "address": return <span className="block truncate font-mono text-xs tabular-nums text-muted-foreground" title={hostPrimaryAddressText(h)}>{hostPrimaryAddressText(h)}</span>;
      case "version": {
        const to = isAgentUpgradeTimedOut(h);
        return <div className="flex min-w-0 items-center justify-center gap-1 whitespace-nowrap"><span className="truncate font-mono text-xs tabular-nums text-muted-foreground">{formatVersionLabel(h.agentVersion) || "—"}</span>{h.agentUpgradeRequested ? <Badge variant="outline" className={cn("shrink-0 whitespace-nowrap px-2 py-0 text-[10px]", to ? "border-destructive/35 text-destructive" : "border-border text-foreground")}>{to ? translateText("升级失败") : translateText("升级中")}</Badge> : isAgentVersionBehind(h.agentVersion, latestAgentVer) ? <Badge variant="secondary" className="shrink-0 whitespace-nowrap px-2 py-0 text-[10px]">{translateText("新版本")}</Badge> : null}</div>;
      }
      case "uptime": return <span className="block truncate text-xs tabular-nums text-muted-foreground">{m?.uptime == null ? "--" : formatUptime(m.uptime)}</span>;
      case "cpu": return <ResourceBar icon={CpuIcon} label="CPU" value={m?.cpuUsage} detail={h.cpuInfo ? String(h.cpuInfo) : undefined} online={!!h.isOnline} />;
      case "memory": return <ResourceBar icon={MemoryIcon} label={translateText("内存")} value={m?.memoryUsage} detail={fmtSizePair(m?.memoryUsed, h.memoryTotal)} online={!!h.isOnline} />;
      case "total": {
        const tr = trafficById.get(h.id), inT = formatBytes(m?.networkIn != null ? Number(m.networkIn) : Number(tr?.bytesIn || 0)), outT = formatBytes(m?.networkOut != null ? Number(m.networkOut) : Number(tr?.bytesOut || 0));
        const limit = Math.max(0, Number(h.trafficLimit || 0)), used = limit > 0 ? hostTrafficUsageBytes(tr, h.trafficMeasureMode) : 0, excluded = hostTrafficExcluded(h);
        return (
          <div className="space-y-1">
            <HostListFlowPair inValue={inT} outValue={outT} inTitle={translateText("累计入向：{0}", [inT])} outTitle={translateText("累计出向：{0}", [outT])} />
            {limit > 0 && <div className={cn("truncate text-[10px] tabular-nums", excluded ? "font-medium text-destructive" : "text-muted-foreground")} title={translateText("本月已用 {0} / 限额 {1}", [formatBytes(used), formatBytes(limit)])}>{formatBytes(used)} / {formatBytes(limit)}</div>}
          </div>
        );
      }
      case "network": { const sp = hostNetworkSpeed(m, undefined, { isOnline: !!h.isOnline }); return <HostListFlowPair inValue={fmtBps(sp.in)} outValue={fmtBps(sp.out)} inTitle={translateText("实时入向")} outTitle={translateText("实时出向")} />; }
      case "actions": return <HostActionButtons host={h} onInstallCommand={isAdmin ? (x) => setInstallCmdHost({ id: x.id, name: x.name }) : undefined} onEdit={openEdit} onDelete={setDeletingHostId} onUpgrade={reqUpgrade} canUpgrade={isAdmin} isAdmin={isAdmin} className="flex items-center justify-center gap-1" buttonClassName="h-8 w-8" />;
    }
  };
  const renderUpgradeDlg = (o: { open: boolean; onOpenChange: (v: boolean) => void; title: string; rows: Array<{ label: string; value: string; mono?: boolean }>; pending: boolean; disabled: boolean; cancelDisabled?: boolean; onConfirm: () => void }) => (
    <Dialog open={o.open} onOpenChange={o.onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader><DialogTitle className="flex items-center gap-2"><DownloadSimpleIcon className="h-5 w-5 shrink-0 text-primary" />{o.title}</DialogTitle></DialogHeader>
        {o.rows.length > 0 && <div className="space-y-3 rounded-[4px] border border-border bg-secondary/45 bg-clip-padding p-3 text-sm">{o.rows.map((r) => <div key={r.label} className="flex items-center justify-between gap-3"><span className="text-muted-foreground">{r.label}</span><span className={r.mono ? "font-mono tabular-nums" : "font-medium tabular-nums"}>{r.value}</span></div>)}</div>}
        <DialogFooter data-hit-gap-row="md">
          <Button variant="outline" onClick={() => o.onOpenChange(false)} disabled={o.cancelDisabled}>{translateText("取消")}</Button>
          <Button className="gap-2" disabled={o.disabled} onClick={o.onConfirm}>
            <IconSwitch className="h-4 w-4" active={o.pending} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4" />} inactiveIcon={<DownloadSimpleIcon className="h-4 w-4" />} />
            {o.pending ? translateText("下发中...") : translateText("确认升级")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );

  return (
    <div data-theme-part="hosts" className="space-y-4">
      <div data-theme-part="hosts-toolbar" className="pearl-page-header flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div className="min-w-0">
          <h1 className="text-balance font-heading text-[22px] font-[450] tracking-[-0.03em] text-foreground sm:text-2xl">{translateText("主机监控")}</h1>
          <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
            <span className="inline-flex items-center gap-2"><span aria-hidden="true" className="size-2 rounded-full bg-[var(--ink-terminal)]" /><AnimatedStatValue value={translateText("{0} / {1} 在线", [onlineCount, totalCount])} loading={initialLoading} cacheKey="hosts.header.online" fallbackValue={translateText("0 / 0 在线")} /></span>
            {updateCount > 0 && <span className="inline-flex items-center gap-1 text-foreground tabular-nums"><WarningIcon className="h-3 w-3 shrink-0" />{updateCount}{translateText(" 台发现新版本")}</span>}
          </div>
        </div>
        <div className="responsive-actions pearl-toolbar flex flex-wrap items-center gap-2 sm:justify-end" data-hit-gap-row="md">
          {isAdmin && onlineOutdated > 0 && <Button variant="outline" size="sm" className="gap-2 tabular-nums" onClick={() => setBulkUpgradeOpen(true)}><DownloadSimpleIcon className="h-4 w-4 shrink-0" /><span>{translateText("一键升级")} ({onlineOutdated})</span></Button>}
          {isAdmin && <Button variant="outline" size="sm" className="gap-2" disabled={checkingUpdate} onClick={() => void checkUpdate()}><ArrowsClockwiseIcon className={cn("h-4 w-4 shrink-0", checkingUpdate && "justforward-icon-spin")} /><span>{translateText("检查更新")}</span></Button>}
          <Button variant="outline" size="sm" className="gap-2" onClick={() => void activeQ.refetch()}><ArrowsClockwiseIcon className="h-4 w-4 shrink-0" /><span>{translateText("刷新")}</span></Button>
          {isAdmin && <Button size="sm" className="gap-2" onClick={openCreate}><PlusIcon className="h-4 w-4 shrink-0" /><span>{translateText("添加主机")}</span></Button>}
        </div>
      </div>

      <div className="stagger-children grid gap-4 md:grid-cols-3">
        <Card hoverable disableEnterAnimation className="h-full"><CardContent className="h-full p-4"><MetricReadout title={translateText("节点在线状态")} icon={HardDrivesIcon} value={<AnimatedStatValue as="span" value={`${onlineCount} / ${totalCount}`} loading={initialLoading} cacheKey="hosts.summary.online" fallbackValue="0 / 0" className="block truncate" />} hint={translateText("离线 {0} 台", [offlineCount])} /></CardContent></Card>
        <HostTrafficSummaryCard title={translateText("全网实时速率")} icon={PulseIcon} inValue={fmtBps(hostSummary?.currentTrafficIn ?? 0)} outValue={fmtBps(hostSummary?.currentTrafficOut ?? 0)} loading={initialLoading} cacheKey="hosts.summary.speed" />
        <HostTrafficSummaryCard title={translateText("全网累计流量")} icon={ArrowsLeftRightIcon} inValue={formatBytes(hostSummary?.totalTrafficIn ?? 0)} outValue={formatBytes(hostSummary?.totalTrafficOut ?? 0)} loading={initialLoading} cacheKey="hosts.summary.total" animated={false} />
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div data-hit-gap-row="sm" className="pearl-segmented inline-flex items-center gap-1 rounded-[8px] bg-secondary p-1">
            {([{ id: "all" as const, dot: "", label: translateText("全部"), count: totalCount }, { id: "online" as const, dot: "bg-[var(--ink-terminal)]", label: translateText("在线"), count: onlineCount }, { id: "offline" as const, dot: "bg-destructive", label: translateText("离线"), count: offlineCount }]).map(({ id, dot, label, count }) => {
              const active = statusFilter === id;
              return (
                <button key={id} type="button" aria-pressed={active} className={cn("relative inline-flex h-8 shrink-0 items-center gap-2 rounded-[4px] bg-clip-padding px-3 text-xs font-[450] touch-manipulation [text-box:trim-both_cap_alphabetic] transition-[transform,background-color,color] duration-150 ease-[cubic-bezier(0.2,0,0,1)] active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30 [@media(pointer:coarse)]:min-h-11", active ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-foreground")} onClick={() => setStatusFilter(id)}>
                  {dot ? <span aria-hidden="true" className={cn("size-2 shrink-0 rounded-full", dot)} /> : null}
                  <span>{label}</span>
                  <span className={cn("font-mono text-[10px] tabular-nums", active ? "text-primary-foreground/75" : "text-muted-foreground")}>{count}</span>
                </button>
              );
            })}
          </div>
          <div className="relative min-w-[212px] flex-1 sm:w-[264px] sm:flex-none"><MagnifyingGlassIcon className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" /><Input value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} placeholder={translateText("搜索主机名称 / IP / 系统 / Agent 版本")} className="h-8 pl-9 text-[13px]" /></div>
          <div className={mobileFilterPanelClass(mobileFiltersOpen)}>
            <Select value={String(pageSize)} onValueChange={(v) => { const n = Number(v) as HostPageSize; if (PAGE_SIZES.includes(n) && n !== pageSize) { pageReq.setPage(1); setPageSize(n); lsSet(SIZE_KEY, String(n)); } }}>
              <SelectTrigger aria-label={translateText("每页数量")} className="h-8 w-full shrink-0 whitespace-nowrap text-xs tabular-nums sm:w-28"><SelectValue /></SelectTrigger>
              <SelectContent>{PAGE_SIZES.map((s) => <SelectItem key={s} value={String(s)} className="tabular-nums">{translateText("{0} 台/页", [s])}</SelectItem>)}</SelectContent>
            </Select>
          </div>
        </div>
        <div className="flex items-center gap-2" data-hit-gap-row="md">
          <MobileFilterToggle open={mobileFiltersOpen} onOpenChange={setMobileFiltersOpen} activeCount={isFiltered ? 1 : 0} />
          <HostViewSelect value={viewMode} onChange={(m) => { setViewMode(m); lsSet(VIEW_KEY, m); }} />
          {viewMode === "table" && <ListSettings variant="toolbar" columns={tableLayout.allColumns} layout={tableLayout.layout} onChange={tableLayout.setLayout} onReset={tableLayout.reset} />}
        </div>
      </div>

      {activeQ.isError ? <QueryErrorCard message={activeQ.error?.message || translateText("加载主机列表失败")} onRetry={() => void activeQ.refetch()} /> : initialLoading ? (
        <DataSectionLoading label={translateText("正在加载节点监控数据...")} />
      ) : displayHosts.length === 0 ? (
        <EmptyStateCard icon={<HardDrivesIcon className="h-10 w-10 text-muted-foreground/50" />} title={isFiltered || statusFilter !== "all" ? translateText("没有匹配的主机节点") : translateText("暂无主机节点")} description="" action={isAdmin && !isFiltered && statusFilter === "all" ? <Button size="sm" className="mt-1 gap-2" onClick={openCreate}><PlusIcon className="h-4 w-4" />{translateText("添加主机")}</Button> : undefined} />
      ) : viewMode === "table" ? (
        <Table floatingScrollbar ref={tableRef} className="table-fixed" style={tableLayoutStyle(effCols, sortingOn ? "40px" : undefined)}>
          <ResizableColGroup columns={effCols} prefixClass={sortingOn ? "w-10" : undefined} />
          <ResizableTableHeader columns={effCols} prefixClass={sortingOn ? "w-10 !px-1" : undefined} onResize={(id, w) => tableLayout.setLayout({ ...tableLayout.layout, widths: { ...tableLayout.layout.widths, [id]: w } })} onReset={(id) => { const next = { ...tableLayout.layout.widths }; delete next[id]; tableLayout.setLayout({ ...tableLayout.layout, widths: next }); }} />
          <SortableReorderContext sortable={sortable} strategy="vertical">
            <TableBody>
              {displayHosts.map((h: any) => (
                <SortableItem key={h.id} id={Number(h.id)} itemKind="row" disabled={!sortingOn}>
                  {({ itemProps, handleProps, isDragging }) => (
                    <TableRow {...itemProps} onClick={() => setAgentInfoHostId(Number(h.id))} className={cn("group/sortable cursor-pointer transition-[background-color,color] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:bg-muted/50", isDragging && "opacity-60")}>
                      {sortingOn && <TableCell className="w-10 !px-1" onClick={(e) => e.stopPropagation()}><SortableDragHandle dragHandleProps={handleProps} className="mx-auto h-8 w-8" /></TableCell>}
                      {effCols.map((col) => <TableCell key={col.id} className={cn("overflow-hidden py-3", col.id === "name" ? "px-4 text-left" : "text-center")} onClick={col.id === "actions" ? (e) => e.stopPropagation() : undefined}>{renderCell(h, col.id)}</TableCell>)}
                    </TableRow>
                  )}
                </SortableItem>
              ))}
            </TableBody>
          </SortableReorderContext>
        </Table>
      ) : (
        <SortableReorderContext sortable={sortable}>
          <AutoAnimateContainer key={[viewMode, normSearch || "all", statusFilter, pagination.currentPage, pageSize].join(":")} className="stagger-children grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3">
            {displayHosts.map((h: any) => (
              <SortableItem key={h.id} id={Number(h.id)} disabled={!sortingOn}>
                {({ itemProps, handleProps, isDragging }) => (
                  <div {...itemProps} className="h-full">
                    <HostCard host={h} traffic={trafficById.get(h.id) ?? null} onSelect={handleSelectHost} onInstallCommand={isAdmin ? handleInstallCommand : undefined} onEdit={openEdit} onDelete={setDeletingHostId} onUpgrade={reqUpgrade} canUpgrade={isAdmin} isAdmin={isAdmin} metrics={metricSeriesById.get(h.id) ?? null} latestAgentVersion={latestAgentVer} refreshInterval={liveInterval} compact={false} dragHandle={sortingOn ? <SortableDragHandle dragHandleProps={handleProps} /> : undefined} sortableClassName={isDragging ? "opacity-60 [box-shadow:0_0_0_2px_color-mix(in_srgb,var(--primary)_40%,transparent),var(--geist-shadow-elevated)]" : undefined} />
                  </div>
                )}
              </SortableItem>
            ))}
          </AutoAnimateContainer>
        </SortableReorderContext>
      )}
      <PersistentPagination pagination={pagination} itemName={translateText("台")} />

      <HostAgentInfoDialog host={agentInfoHost} metrics={modalMetrics} traffic={agentInfoHost ? (trafficById.get(agentInfoHost.id) ?? null) : null} open={!!agentInfoHost} onOpenChange={(o) => { if (!o) setAgentInfoHostId(null); }} isAdmin={isAdmin} canUpgrade={isAdmin} latestAgentVersion={latestAgentVer} onUpgrade={reqUpgrade} onEdit={openEdit} onResetTraffic={isAdmin ? (h) => resetTrafficMut.mutate({ hostId: Number(h.id) }) : undefined} resetTrafficPending={resetTrafficMut.isPending} />
      <HostInstallCommandDialog open={!!installCmdHost} hostId={installCmdHost?.id ?? null} hostName={installCmdHost?.name ?? null} onOpenChange={(o) => { if (!o) setInstallCmdHost(null); }} />
      {deletingHostId !== null && <HostDeleteDialog hostId={deletingHostId} onClose={() => setDeletingHostId(null)} onDelete={({ id, confirmOfflineCleanup, uninstallAgent }) => deleteMut.mutate({ id, confirmOfflineCleanup, uninstallAgent })} pending={deleteMut.isPending} />}

      {renderUpgradeDlg({ open: !!upgradeHost, onOpenChange: (o) => !o && setUpgradeHost(null), title: translateText("升级 Agent"), rows: upgradeHost ? [{ label: translateText("主机"), value: upgradeHost.name }, { label: translateText("当前 Agent"), value: formatVersionLabel(upgradeHost.agentVersion) || translateText("未上报"), mono: true }, { label: translateText("目标版本"), value: formatVersionLabel(latestAgentVer) || "-", mono: true }] : [], pending: upgradeMut.isPending, disabled: !upgradeHost || upgradeMut.isPending, onConfirm: () => { if (!upgradeHost) return; if (isLatest(upgradeHost)) { toast.info(translateText("该 Agent 已经是最新版本")); setUpgradeHost(null); return; } upgradeMut.mutate({ hostId: upgradeHost.id, targetVersion: latestAgentVer || null }); } })}
      {renderUpgradeDlg({ open: bulkUpgradeOpen, onOpenChange: setBulkUpgradeOpen, title: translateText("一键升级 Agent"), rows: [{ label: translateText("升级数量"), value: `${bulkIds.length}${translateText(" 台")}` }, ...(bulkOffline > 0 ? [{ label: translateText("已跳过离线主机"), value: `${bulkOffline}${translateText(" 台")}` }] : []), { label: translateText("目标版本"), value: formatVersionLabel(latestAgentVer) || "-", mono: true }], pending: bulkUpgradeMut.isPending, disabled: bulkCandQ.isLoading || !bulkIds.length || bulkUpgradeMut.isPending, cancelDisabled: bulkUpgradeMut.isPending, onConfirm: () => { if (!bulkIds.length) { toast.info(translateText("暂无需要升级的 Agent")); setBulkUpgradeOpen(false); return; } bulkUpgradeMut.mutate({ hostIds: bulkIds, targetVersion: latestAgentVer || null }); } })}

      <Dialog open={showDialog} onOpenChange={(o) => { setShowDialog(o); if (!o) resetForm(); }}>
        <DialogContent className="max-h-[88svh] overflow-y-auto sm:max-w-[40rem]">
          <DialogHeader><DialogTitle>{editingId ? translateText("编辑主机") : translateText("添加主机")}</DialogTitle></DialogHeader>
          <div className="space-y-5 py-1">
            <section className="space-y-4">
              <div className="grid min-w-0 gap-4 sm:grid-cols-2">
                <div className="min-w-0 space-y-2"><Label className="text-sm">{translateText("主机名称")}</Label><Input placeholder={translateText("例如: 香港节点-01")} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
                <div className="min-w-0 space-y-2"><Label className="text-sm">{translateText("入口 IP / 域名")}</Label><Input placeholder={translateText("例如: example.com 或 1.2.3.4")} value={form.entryIp} onChange={(e) => setForm({ ...form, entryIp: e.target.value })} /></div>
              </div>
              {editingId && <HostAddressSelectors host={displayHostById.get(editingId)} preferredIpv4={form.preferredIpv4} preferredIpv6={form.preferredIpv6} onChange={(f, v) => setForm((p) => ({ ...p, [f]: v }))} />}
              <div className="grid min-w-0 gap-4 sm:grid-cols-2">
                <div className="min-w-0 space-y-2"><Label className="text-sm">{translateText("内网地址 ")}</Label><Input placeholder={translateText("10.0.0.8 或 node-a.internal")} value={form.tunnelEntryIp} onChange={(e) => setForm({ ...form, tunnelEntryIp: e.target.value })} /></div>
                <div className="min-w-0 space-y-2"><Label className="text-sm">{translateText("网卡名称 ")}</Label><Input placeholder="eth0, ens33, bond0" value={form.networkInterface} onChange={(e) => setForm({ ...form, networkInterface: e.target.value })} /></div>
              </div>
            </section>
            <section className="space-y-3 border-t border-border pt-4">
              <div className="flex items-center justify-between gap-3"><Label className="text-sm font-medium">{translateText("端口限制")}</Label></div>
              <div className="grid grid-cols-2 gap-4">
                {([["portRangeStart", translateText("起始端口"), translateText("例如: 10000")], ["portRangeEnd", translateText("结束端口"), translateText("例如: 20000")]] as const).map(([f, lbl, ph]) => (
                  <div key={f} className="space-y-2"><Label className="text-xs text-muted-foreground">{lbl}</Label><Input type="number" min={1} max={65535} step={1} placeholder={ph} className="font-mono tabular-nums" value={form[f] ?? ""} onChange={(e) => { const v = e.target.value ? parseInt(e.target.value, 10) : null; setForm({ ...form, [f]: Number.isFinite(v) ? v : null }); }} /></div>
                ))}
              </div>
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-3"><Label className="text-xs text-muted-foreground">{translateText("自定义端口白名单")}</Label>{!customPortState.invalid.length && customPortState.ports.length > 0 && <span className="font-mono text-xs tabular-nums text-muted-foreground">{customPortState.ports.length}{translateText(" 个")}</span>}</div>
                <Input placeholder={translateText("例如: 80,443,8443")} value={form.portAllowlist} onChange={(e) => setForm({ ...form, portAllowlist: e.target.value })} className={cn("font-mono tabular-nums", customPortState.invalid.length > 0 && "[box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_45%,transparent)] focus-visible:ring-destructive/30")} />
                {customPortState.invalid.length > 0 && <p className="text-xs text-pretty text-destructive">{translateText("自定义端口只能填写 1-65535 的整数，多个端口请使用英文逗号分隔")}</p>}
              </div>
              {form.portRangeStart != null && form.portRangeEnd != null && form.portRangeStart > form.portRangeEnd && <p className="text-xs text-destructive">{translateText("起始端口不能大于结束端口")}</p>}
            </section>
            {isAdmin && (
              <section className="space-y-3 border-t border-border pt-4">
                <div className="flex items-center justify-between gap-3"><Label className="flex items-center gap-2 text-sm font-medium"><DatabaseIcon className="h-4 w-4 shrink-0" />{translateText("月流量限制")}</Label><span className="text-xs text-muted-foreground">{translateText("仅作用于隧道转发")}</span></div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">{translateText("月流量限额")}</Label>
                    <div className="relative">
                      <Input type="number" inputMode="decimal" min={0} step="0.01" placeholder="0" className="pr-10 font-mono tabular-nums" value={form.trafficLimitInput} onChange={(e) => setForm((p) => ({ ...p, trafficLimitInput: e.target.value }))} />
                      <span className="pointer-events-none absolute inset-y-0 right-3 flex items-center text-xs text-muted-foreground">GB</span>
                    </div>
                  </div>
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">{translateText("流量统计方式")}</Label>
                    <Select value={form.trafficMeasureMode} onValueChange={(v) => setForm((p) => ({ ...p, trafficMeasureMode: normalizeHostTrafficMeasureMode(v) }))}>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="both">{translateText("双向总计（入向 + 出向）")}</SelectItem>
                        <SelectItem value="outbound">{translateText("仅计出向流量")}</SelectItem>
                        <SelectItem value="max">{translateText("出入向取最大值")}</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
                {Number(form.trafficLimitInput) > 0 && (
                  <div className="grid gap-3 rounded-[4px] border border-border bg-secondary/45 bg-clip-padding p-3 sm:grid-cols-2">
                    <label className="flex cursor-pointer items-center justify-between gap-3 text-xs">
                      <span className="font-medium text-foreground">{translateText("每月自动重置流量")}</span>
                      <Switch checked={form.trafficAutoReset} onCheckedChange={(c) => setForm((p) => ({ ...p, trafficAutoReset: c }))} />
                    </label>
                    {form.trafficAutoReset && (
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <Label className="shrink-0 text-xs text-muted-foreground">{translateText("每月重置日")}</Label>
                        <div className="flex items-center gap-2">
                          <Input type="number" min={1} max={28} step={1} className="h-8 w-20 text-center font-mono tabular-nums" value={form.trafficResetDay} onChange={(e) => setForm((p) => ({ ...p, trafficResetDay: Number(e.target.value) || 1 }))} />
                          <span className="text-muted-foreground">{translateText("日")}</span>
                        </div>
                      </div>
                    )}
                  </div>
                )}
                {editingId && (() => {
                  const curHost = displayHostById.get(editingId);
                  const tr = trafficById.get(editingId);
                  const curLim = Math.max(0, Number(curHost?.trafficLimit || 0));
                  const used = hostTrafficUsageBytes(tr, form.trafficMeasureMode);
                  const excluded = hostTrafficExcluded(curHost);
                  if (curLim <= 0 && used <= 0) return null;
                  return (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-[4px] border border-border bg-secondary/45 bg-clip-padding px-3 py-2 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-muted-foreground">{translateText("本月已用：")}</span>
                        <span className="font-mono font-medium tabular-nums">{formatBytes(used)}{curLim > 0 ? ` / ${formatBytes(curLim)}` : ""}</span>
                        {excluded && <Badge variant="outline" className="h-5 border-destructive/35 px-2 text-[10px] font-normal text-destructive">{translateText("月流量达限 · 隧道已禁用")}</Badge>}
                      </div>
                      <Button type="button" variant="outline" size="sm" className="h-8 gap-2 px-3 text-xs" disabled={resetTrafficMut.isPending} onClick={() => resetTrafficMut.mutate({ hostId: editingId })}>
                        <IconSwitch className="h-4 w-4" active={resetTrafficMut.isPending} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4" />} inactiveIcon={<ArrowsClockwiseIcon className="h-4 w-4" />} />
                        {translateText("重置本月流量")}
                      </Button>
                    </div>
                  );
                })()}
              </section>
            )}
            {isAdmin && (
              <section className="space-y-3 border-t border-border pt-4">
                <div className="flex items-center justify-between gap-3"><Label className="text-sm font-medium">{translateText("协议屏蔽")}</Label></div>
                <div className="grid gap-2 sm:grid-cols-3">
                  {([["blockHttp", "HTTP"], ["blockSocks", "SOCKS"], ["blockTls", "TLS"]] as const).map(([f, l]) => <label key={f} className="flex min-w-0 cursor-pointer items-center justify-between gap-3 rounded-[4px] border border-border bg-secondary/45 bg-clip-padding px-3 py-2"><span className="min-w-0 truncate text-sm font-medium">{l}</span><Switch className="shrink-0" checked={form[f]} onCheckedChange={(c) => setForm({ ...form, [f]: c })} /></label>)}
                </div>
              </section>
            )}
          </div>
          <DialogFooter data-hit-gap-row="md">
            <Button variant="outline" onClick={() => { setShowDialog(false); resetForm(); }} disabled={isPending}>{translateText("取消")}</Button>
            <Button className="gap-2" onClick={handleSubmit} disabled={isPending}>
              <IconSwitch className="h-4 w-4" active={isPending} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4" />} inactiveIcon={editingId ? <CheckIcon className="h-4 w-4" /> : <PlusIcon className="h-4 w-4" />} />
              {editingId ? translateText("保存") : translateText("创建并获取安装命令")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export default function Hosts() { return <DashboardLayout><HostsContent /></DashboardLayout>; }
