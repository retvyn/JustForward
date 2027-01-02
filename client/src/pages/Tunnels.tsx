import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowDownIcon, ArrowRightIcon, ArrowsClockwiseIcon, ArrowsLeftRightIcon, ArrowUpIcon, CaretRightIcon, CheckIcon, GraphIcon, HardDrivesIcon, PencilSimpleIcon, PlusIcon, PulseIcon, SpinnerGapIcon, StarIcon, TrashIcon, WarningIcon, XIcon } from "@phosphor-icons/react";
import { t } from "@/i18n";
import { useAuth } from "@/_core/hooks/useAuth";
import { HostMultiSelect } from "@/components/HostMultiSelect";
import { LatencyRating } from "@/components/LatencyRating";
import { LinkSpeedTestButton } from "@/components/LinkSpeedTest";
import { PersistentPagination, usePersistentPageRequest, useServerPagination } from "@/components/PersistentPagination";
import { SortableDragHandle, SortableItem, SortableReorderContext, useOptimisticSortableOrder, useSortableReorder } from "@/components/SortableDragHandle";
import { Badge, Button, Card, CardContent, Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger, IconSwitch, Input, Label, Popover, PopoverContent, PopoverTrigger, Select, SelectContent, SelectItem, SelectTrigger, SelectValue, SlidingTabsList, OptimisticSwitch, Switch, Table, TableBody, TableCell, TableRow, Tabs } from "@/components/ui";
import { useAutoFitTableColumns } from "@/hooks/useAutoFitTableColumns";
import { useLocalTableLayout } from "@/hooks/useLocalTableLayout";
import { usePageVisible } from "@/hooks/usePageVisible";
import { useUrlTab } from "@/hooks/useUrlTab";
import { toast } from "@/lib/localizedToast";
import { resolveTunnelOperationalStatus } from "@/lib/operationalStatus";
import { DataSectionLoading, DeleteImpactGuard, DialogActions, EmptyStateCard, Field, findJustForwardUnsupportedHosts, HostViewSelect, type HostViewMode, lsSet, PageHeader, PortRangeFields, QueryErrorCard, RateMultiplierFields, readStoredViewMode, ResizableColGroup, ResizableTableHeader, SearchInput, tableLayoutStyle, TipIconButton, validateRateAndMultiplier, WithTip } from "@/lib/pagePrimitives";
import { formatEffectivePortRange, hostPrimaryIp, validatePortRangeInputs } from "@/lib/portRange";
import { adaptivePollingInterval, visiblePollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { formatTunnelTestToastMessage, getTunnelCardRouteSummary, isTunnelTestPendingResult, tunnelEndpointName } from "@/lib/tunnelDisplay";
import { cn } from "@/lib/utils";
import { buildIdMap, formatTrafficMultiplierInput } from "@/lib/viewModelIndex";
import { formatLinkLimits, ForwardGroupsContent, LinkCardHeader, LinkLimitBadges, LinkStatusBadges } from "@/pages/ForwardGroups";
import { FORWARD_PROTOCOL_SHORT_LABELS, formatTunnelProtocolShort, getTunnelEngineByMode, GOST_TUNNEL_PROTOCOLS, isForwardProtocolEnabled, isJustForwardTunnelProtocol, isLoadBalanceStrategySupported, isRealmTunnelProtocol, isTunnelLinkSpeedSupported, JUSTFORWARD_TUNNEL_PROTOCOLS, maxTunnelExitHostsForEngine, normalizeForwardProtocolSettings, REALM_TUNNEL_PROTOCOLS, TUNNEL_ENGINE_LABELS, TUNNEL_PROTOCOLS, type TunnelEngine, type TunnelProtocol } from "@shared/forwardTypes";
import { hostTrafficExcluded } from "@shared/hostMeta";
import type { TableColumn } from "@shared/tableLayout";
import { trafficMultiplierFromInput } from "@shared/trafficMultiplier";

const LINK_SECTIONS = ["tunnels", "ports"] as const;
type LinkSection = (typeof LINK_SECTIONS)[number];
type TunnelLB = "round_robin" | "fallback" | "random" | "ip_hash" | "latency";
type TunnelNet = "public" | "private";
type TunnelColId = "name" | "route" | "protocol" | "portRange" | "latency" | "limits" | "status" | "actions";
type TunnelForm = { name: string; mode: TunnelProtocol; certDomain: string; entryHostIds: number[]; exitHostIds: number[]; networkType: TunnelNet; loadBalanceStrategy: TunnelLB; udpExpectReply: boolean; portRangeStart: string; portRangeEnd: string; rateLimitMbps: string; trafficMultiplier: string };
type LinkLatRow = { entryHostId: number; entryHostName: string; exitHostId: number; exitHostName: string; isPrimaryExit?: boolean; disabledByTraffic?: boolean; latencyMs: number | null; isTimeout?: boolean; pending?: boolean };

const LINK_SECTION_TABS = [{ value: "tunnels" as const, label: "隧道转发", icon: GraphIcon }, { value: "ports" as const, label: "端口转发", icon: ArrowsLeftRightIcon }];
const TUNNEL_COLS: readonly TableColumn<TunnelColId>[] = [
  { id: "name", label: "隧道名称", width: 180, min: 96, max: 1200, autoMax: 280 }, { id: "route", label: "转发路径", width: 260, min: 120, max: 1200, autoMax: 340 },
  { id: "protocol", label: "转发协议", width: 200, min: 100, max: 1200, autoMax: 280 }, { id: "portRange", label: "端口范围", width: 130, min: 88, max: 1200, autoMax: 180 },
  { id: "latency", label: "链路延迟", width: 180, min: 100, max: 1200, autoMax: 300 }, { id: "limits", label: "限速 / 倍率", width: 136, min: 88, max: 1200, autoMax: 200 },
  { id: "status", label: "状态", width: 140, min: 84, max: 1200, autoMax: 180 }, { id: "actions", label: "操作", width: 204, min: 120, max: 1200, autoMax: 240 },
];
const LB_OPTS: Array<{ value: TunnelLB; label: string }> = [{ value: "round_robin", label: "轮询模式 - 依次轮换" }, { value: "latency", label: "智能分载 - 延迟自适应" }, { value: "fallback", label: "主备模式 - 自上而下" }, { value: "random", label: "随机模式 - 随机选择" }, { value: "ip_hash", label: "哈希模式 - IP哈希" }];
const LB_SHORT: Record<TunnelLB, string> = { round_robin: "轮询", latency: "智能分载", fallback: "主备", random: "随机", ip_hash: "IP哈希" };
const VIEW_KEY = "justforward.tunnels.viewMode", SEC_KEY = "justforward.tunnels.section", PAGE_SIZE = 12, BAD_ADDR = new Set(["", "unknown", "0.0.0.0", "::", "[::]", "[::0]", "::0"]);
const normProto = (v: unknown, fb: TunnelProtocol = "tls"): TunnelProtocol => { const s = String(v || "").trim().toLowerCase(); return isJustForwardTunnelProtocol(s) ? "jf_tc_l4" : (TUNNEL_PROTOCOLS as readonly string[]).includes(s) ? (s as TunnelProtocol) : fb; };
const normLb = (v: unknown): TunnelLB => { const s = String(v || "").trim().toLowerCase(); return s === "fallback" || s === "random" || s === "ip_hash" || s === "latency" ? s : "round_robin"; };
const normAddr = (v: unknown) => { const s = String(v ?? "").trim(); return !s || BAD_ADDR.has(s.toLowerCase()) ? "" : s; };
const defaultForm = (mode: TunnelProtocol = "tls"): TunnelForm => ({ name: "", mode, certDomain: "", entryHostIds: [], exitHostIds: [], networkType: "public", loadBalanceStrategy: "round_robin", udpExpectReply: false, portRangeStart: "", portRangeEnd: "", rateLimitMbps: "0", trafficMultiplier: "1" });
const exitPreviewAddr = (h: any, net: TunnelNet) => {
  const priv = normAddr(h?.tunnelEntryIp), pub = [h?.entryIp, h?.preferredIpv4, h?.ipv4, h?.preferredIpv6, h?.ipv6, h?.ip].map(normAddr).find(Boolean) || "";
  return net === "private" && priv ? { address: priv, isPrivate: true, hasPrivateIp: true } : pub ? { address: pub, isPrivate: false, hasPrivateIp: Boolean(priv) } : priv ? { address: priv, isPrivate: true, hasPrivateIp: true } : { address: "-", isPrivate: false, hasPrivateIp: false };
};
const TrafficExcludedBadge = () => <Badge variant="outline" className="h-4 shrink-0 border-destructive/35 px-1 text-[10px] font-normal text-destructive">{t("月流量达限")}</Badge>;
const renderLatVal = (r: LinkLatRow) => r.disabledByTraffic ? <TrafficExcludedBadge /> : r.pending ? <span className="shrink-0 text-[11px] text-muted-foreground">{t("探测中")}</span> : <LatencyRating latencyMs={r.latencyMs} isTimeout={!!r.isTimeout} emptyText={t("未测试")} timeoutText={t("超时")} icon="none" className="shrink-0" />;
const fmtLatLbl = (r: LinkLatRow, me: boolean, mx: boolean) => (me && mx ? `${r.entryHostName} → ${r.exitHostName}` : mx ? r.exitHostName : r.entryHostName);
const LinkLatencyPopover = ({ rows, multiEntry, multiExit, isFallback, align }: { rows: LinkLatRow[]; multiEntry: boolean; multiExit: boolean; isFallback: boolean; align: "center" | "end" }) => (
  <Popover>
    <PopoverTrigger asChild><button type="button" className="inline-flex min-h-8 items-center self-start -mx-1 rounded-[4px] px-1 text-[11px] font-medium tabular-nums text-primary touch-manipulation [text-box:trim-both_cap_alphabetic] transition-[transform,color] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:underline active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 [@media(pointer:coarse)]:min-h-11">{t("查看全部 {0} 条链路", [rows.length])}</button></PopoverTrigger>
    <PopoverContent align={align} className="w-80 space-y-2 p-3 text-xs">
      <div className="font-medium text-foreground">{t("各主机链路延迟")}</div>
      <div className="max-h-64 divide-y divide-border overflow-y-auto tabular-nums">{rows.map((r) => <div key={`${r.entryHostId}-${r.exitHostId}`} className="flex items-center justify-between gap-2 py-2 first:pt-0 last:pb-0"><span className="flex min-w-0 items-center gap-2 truncate"><span className="truncate">{fmtLatLbl(r, multiEntry, multiExit)}</span>{isFallback && multiExit && <Badge variant={r.isPrimaryExit ? "default" : "secondary"} className="h-4 shrink-0 px-1 text-[10px]">{t(r.isPrimaryExit ? "主" : "备")}</Badge>}</span>{renderLatVal(r)}</div>)}</div>
    </PopoverContent>
  </Popover>
);

function TunnelLatencyTestAction({ tunnelId, entryHosts, exitHosts, loadBalanceStrategy, testing, disabled, onRun }: {
  tunnelId: number; entryHosts: any[]; exitHosts: any[]; loadBalanceStrategy?: string | null; testing: boolean; disabled: boolean; onRun: (tid: number, pair?: { entryHostId: number; exitHostId: number }) => void;
}) {
  const isMulti = entryHosts.length > 1 || exitHosts.length > 1, [open, setOpen] = useState(false);
  const pickFirst = (list: any[]) => Number((list.find((h) => !!h?.isOnline && !hostTrafficExcluded(h)) ?? list[0])?.id || 0);
  const [entryId, setEntryId] = useState(() => pickFirst(entryHosts)), [exitId, setExitId] = useState(() => pickFirst(exitHosts));
  useEffect(() => { setEntryId((p) => (entryHosts.some((h) => Number(h.id) === p) ? p : pickFirst(entryHosts))); }, [entryHosts]);
  useEffect(() => { setExitId((p) => (exitHosts.some((h) => Number(h.id) === p) ? p : pickFirst(exitHosts))); }, [exitHosts]);
  const icon = <IconSwitch className="h-4 w-4" active={testing} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4" />} inactiveIcon={<PulseIcon className="h-4 w-4" />} />;
  if (!isMulti) return <TipIconButton label={t("链路延迟")} icon={icon} disabled={disabled} wrapDisabled onClick={() => onRun(tunnelId)} />;
  const isFb = normLb(loadBalanceStrategy) === "fallback", selEntry = entryHosts.find((h) => Number(h.id) === entryId), selExit = exitHosts.find((h) => Number(h.id) === exitId);
  const pairDisabled = disabled || !selEntry || !selExit || entryId === exitId || hostTrafficExcluded(selEntry) || hostTrafficExcluded(selExit);
  const hostSuffix = (h: any) => (hostTrafficExcluded(h) ? ` (${t("月流量达限")})` : !h.isOnline ? ` (${t("离线")})` : "");
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <WithTip tip={t("链路延迟测试")} hidden={open} wrapperClassName={cn("inline-flex", disabled && "cursor-not-allowed")}><PopoverTrigger asChild><Button type="button" variant="ghost" size="icon" className="h-8 w-8" aria-label={t("链路延迟测试")} disabled={disabled}>{icon}</Button></PopoverTrigger></WithTip>
      <PopoverContent align="end" className="w-72 space-y-3 p-3 text-xs">
        <div className="flex items-center justify-between gap-2"><span className="font-medium text-foreground">{t("链路延迟测试")}</span><Button type="button" size="sm" variant="secondary" className="h-8 px-3 text-xs" disabled={disabled} onClick={() => { setOpen(false); onRun(tunnelId); }}>{t("测试全部链路")}</Button></div>
        <div className="space-y-2 border-t border-border pt-3">
          {([["入口主机", entryId, setEntryId, entryHosts, false], ["出口主机", exitId, setExitId, exitHosts, true]] as const).map(([lbl, val, setVal, list, isExit]) => (
            <div key={lbl} className="space-y-1"><Label className="text-[11px] text-muted-foreground">{t(lbl)}</Label><Select value={val > 0 ? String(val) : ""} onValueChange={(v) => setVal(Number(v))}><SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger><SelectContent>{list.map((h, idx) => <SelectItem key={h.id} value={String(h.id)} className="tabular-nums">{h.name}{isExit && isFb ? ` (${idx === 0 ? t("主") : t("备 {0}", [idx])})` : ""}{hostSuffix(h)}</SelectItem>)}</SelectContent></Select></div>
          ))}
          <Button type="button" size="sm" className="h-8 w-full text-xs" disabled={pairDisabled} onClick={() => { setOpen(false); onRun(tunnelId, { entryHostId: entryId, exitHostId: exitId }); }}>{t("测试所选主机对")}</Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}

export default function Tunnels() {
  const { user } = useAuth(), isAdmin = user?.role === "admin", utils = trpc.useUtils();
  const [activeSection, setActiveSection] = useUrlTab<LinkSection>({ values: LINK_SECTIONS, defaultValue: "tunnels", queryKey: "tab", storageKey: SEC_KEY });
  const [viewMode, setViewMode] = useState<HostViewMode>(() => readStoredViewMode(VIEW_KEY));
  const [searchQuery, setSearchQuery] = useState(""), normSearch = searchQuery.trim(), pageReq = usePersistentPageRequest("justforward.tunnels.page"), prevSearch = useRef(normSearch);
  useEffect(() => { if (prevSearch.current !== normSearch) { prevSearch.current = normSearch; pageReq.setPage(1); } }, [normSearch, pageReq.setPage]);
  const [portCreateKey, setPortCreateKey] = useState(0);
  const { data: sysSettings } = trpc.system.getSettings.useQuery(), protoSettings = useMemo(() => normalizeForwardProtocolSettings(sysSettings?.forwardProtocols), [sysSettings?.forwardProtocols]);
  const defaultProto = useMemo<TunnelProtocol>(() => TUNNEL_PROTOCOLS.find((p) => isForwardProtocolEnabled(protoSettings, p)) ?? "tls", [protoSettings]);
  const { data: hosts = [] } = trpc.hosts.options.useQuery(undefined, { enabled: isAdmin, staleTime: 25_000 }), hostById = useMemo(() => buildIdMap(hosts as any[]), [hosts]);
  const refreshMs = visiblePollingInterval("slow", usePageVisible());
  const sectionCounts = trpc.tunnels.sectionCounts.useQuery({ search: searchQuery }, { refetchInterval: adaptivePollingInterval(refreshMs), refetchIntervalInBackground: false, staleTime: 20_000 });
  const pageQ = trpc.tunnels.listPage.useQuery({ search: searchQuery, page: pageReq.page, pageSize: PAGE_SIZE }, { enabled: activeSection === "tunnels", refetchInterval: adaptivePollingInterval(refreshMs), refetchIntervalInBackground: false, refetchOnWindowFocus: true, staleTime: 20_000, placeholderData: (p) => p });
  const [showDialog, setShowDialog] = useState(false), [editingId, setEditingId] = useState<number | null>(null), [netTouched, setNetTouched] = useState(false), [form, setForm] = useState<TunnelForm>(() => defaultForm(defaultProto));
  const [deletingTunnel, setDeletingTunnel] = useState<any | null>(null), [deleteAction, setDeleteAction] = useState<"migrate" | "delete">("migrate"), [migrateToId, setMigrateToId] = useState(""), userPickedDelAction = useRef(false);
  const delImpactQ = trpc.tunnels.deleteImpact.useQuery({ id: Number(deletingTunnel?.id || 0) }, { enabled: isAdmin && !!deletingTunnel?.id, staleTime: 0 });
  const migOptsQ = trpc.tunnels.options.useQuery(undefined, { enabled: isAdmin && !!deletingTunnel?.id, staleTime: 10_000 });
  const migTargets = useMemo(() => (deletingTunnel?.id ? ((migOptsQ.data || []) as any[]).filter((x) => Number(x.id) !== Number(deletingTunnel.id) && x.isEnabled !== false) : []), [deletingTunnel?.id, migOptsQ.data]);
  useEffect(() => { userPickedDelAction.current = false; }, [deletingTunnel?.id]);
  useEffect(() => {
    if (!deletingTunnel) { userPickedDelAction.current = false; setDeleteAction("migrate"); setMigrateToId(""); return; }
    if (migOptsQ.isLoading) return;
    if (!migTargets.length) { setDeleteAction("delete"); setMigrateToId(""); }
    else { if (!userPickedDelAction.current) setDeleteAction("migrate"); if (!migrateToId || !migTargets.some((x) => String(x.id) === migrateToId)) setMigrateToId(String(migTargets[0].id)); }
  }, [deletingTunnel, migOptsQ.isLoading, migTargets, migrateToId]);
  const invalidateAll = () => { void utils.tunnels.listPage.invalidate(); void utils.tunnels.list.invalidate(); void utils.tunnels.options.invalidate(); void utils.tunnels.sectionCounts.invalidate(); void utils.rules.list.invalidate(); void utils.rules.listPage.invalidate(); };
  const closeDialog = () => { setShowDialog(false); setEditingId(null); setNetTouched(false); setForm(defaultForm(defaultProto)); };
  const createMut = trpc.tunnels.create.useMutation({ onSuccess: () => { invalidateAll(); closeDialog(); toast.success(t("隧道已创建")); }, onError: (e) => toast.error(e.message || t("创建隧道失败")) });
  const updateMut = trpc.tunnels.update.useMutation({ onSuccess: () => { invalidateAll(); closeDialog(); toast.success(t("隧道已更新")); }, onError: (e) => toast.error(e.message || t("更新隧道失败")) });
  const toggleMut = trpc.tunnels.update.useMutation({ onSuccess: () => invalidateAll() });
  const deleteMut = trpc.tunnels.delete.useMutation({ onSuccess: (_d, v) => { invalidateAll(); setDeletingTunnel(null); toast.success(t(v.migrateToTunnelId ? "关联规则已迁移，隧道已删除" : "隧道已删除")); }, onError: (e) => toast.error(e.message || t("删除隧道失败")) });
  const [testingId, setTestingId] = useState<number | null>(null), testRunRef = useRef(0), pollTimerRef = useRef<number | null>(null);
  useEffect(() => () => { testRunRef.current += 1; if (pollTimerRef.current !== null) { window.clearTimeout(pollTimerRef.current); pollTimerRef.current = null; } }, []);
  const pollTest = async (tid: number, runId: number) => {
    for (let i = 0; i < 35; i++) {
      await new Promise<void>((r) => { pollTimerRef.current = window.setTimeout(() => { pollTimerRef.current = null; r(); }, 400); });
      if (testRunRef.current !== runId) return;
      try {
        const row: any = await utils.tunnels.getById.fetch({ id: tid }, { staleTime: 0 });
        if (testRunRef.current !== runId) return;
        if (row && !isTunnelTestPendingResult({ status: row.lastTestStatus, message: row.lastTestMessage })) {
          invalidateAll(); setTestingId((p) => (p === tid ? null : p));
          if (row.lastTestStatus === "success" || (row.lastTestStatus !== "failed" && row.latestLatencyMs != null && !row.latestLatencyIsTimeout)) toast.success(formatTunnelTestToastMessage(row.lastTestMessage, row.latestLatencyMs != null ? t("隧道连通性正常（{0}ms）", [Math.round(Number(row.latestLatencyMs))]) : t("隧道连通性测试成功")));
          else toast.error(formatTunnelTestToastMessage(row.lastTestMessage, t("隧道连通性测试失败")));
          return;
        }
      } catch {}
    }
    if (testRunRef.current === runId) { invalidateAll(); setTestingId((p) => (p === tid ? null : p)); toast.info(t("隧道测试已下发，请稍候查看延迟结果")); }
  };
  const testMut = trpc.tunnels.test.useMutation();
  const runTest = (tid: number, pair?: { entryHostId: number; exitHostId: number }) => {
    if (testingId !== null || testMut.isPending) return;
    const runId = ++testRunRef.current; setTestingId(tid);
    testMut.mutate({ id: tid, ...(pair || {}) }, {
      onSuccess: (res: any) => {
        if (testRunRef.current !== runId) return;
        void utils.tunnels.listPage.invalidate();
        if (isTunnelTestPendingResult(res)) return void pollTest(tid, runId);
        invalidateAll(); setTestingId((p) => (p === tid ? null : p));
        if (res?.success === false || res?.status === "failed") toast.error(formatTunnelTestToastMessage(res?.message, t("隧道连通性测试失败")));
        else toast.success(formatTunnelTestToastMessage(res?.message, t("隧道连通性测试成功")));
      },
      onError: (e) => { if (testRunRef.current === runId) { setTestingId((p) => (p === tid ? null : p)); toast.error(formatTunnelTestToastMessage(e?.message, t("隧道测试失败"))); } },
    });
  };
  const reorderMut = trpc.tunnels.reorder.useMutation({ onError: (e) => toast.error(e.message || t("排序保存失败")) });
  const order = useOptimisticSortableOrder({ items: (pageQ.data?.items || []) as any[], getId: (x: any) => Number(x.id) });
  const items = order.items, pagination = useServerPagination(items, Number(pageQ.data?.totalItems || 0), pageReq, { pageSize: PAGE_SIZE, isReady: !pageQ.isLoading });
  const sortingOn = isAdmin && !normSearch && items.length > 1, tableRef = useRef<HTMLTableElement | null>(null);
  const layout = useLocalTableLayout("justforward.tunnels.tableLayout", TUNNEL_COLS);
  const visCols = useMemo(() => (isAdmin ? layout.columns : layout.columns.filter((c) => c.id !== "actions")), [isAdmin, layout.columns]);
  const effCols = useAutoFitTableColumns({ tableRef, columns: visCols, userWidths: layout.widths, deps: [activeSection, viewMode, items, sortingOn, isAdmin, hosts] });
  const sortable = useSortableReorder({
    items, getId: (x: any) => Number(x.id), disabled: !sortingOn || pageQ.isPlaceholderData || reorderMut.isPending,
    onReorder: (next) => {
      const ids = next.map((x: any) => Number(x.id)).filter((id) => Number.isInteger(id) && id > 0), req = order.begin(next);
      reorderMut.mutate({ ids, startIndex: (pagination.currentPage - 1) * pagination.pageSize }, { onError: () => order.release(req), onSettled: () => order.resync(req, () => utils.tunnels.listPage.invalidate()) });
    },
  });
  const openCreate = () => { setEditingId(null); setNetTouched(false); setForm(defaultForm(defaultProto)); setShowDialog(true); };
  const openEdit = (x: any) => {
    const pick = (a: any, fb: any) => (Array.isArray(a) && a.length ? a.map(Number).filter((n: number) => n > 0) : fb ? [Number(fb)] : []);
    const mode = normProto(x.mode, defaultProto), rawLb = normLb(x.loadBalanceStrategy);
    setEditingId(Number(x.id)); setNetTouched(true);
    setForm({ name: x.name || "", mode, certDomain: x.certDomain || "", entryHostIds: pick(x.entryHostIds, x.entryHostId), exitHostIds: pick(x.exitHostIds, x.exitHostId), networkType: x.networkType === "private" ? "private" : "public", loadBalanceStrategy: rawLb, udpExpectReply: !!x.udpExpectReply, portRangeStart: x.portRangeStart != null ? String(x.portRangeStart) : "", portRangeEnd: x.portRangeEnd != null ? String(x.portRangeEnd) : "", rateLimitMbps: String(Number(x.rateLimitMbps || 0)), trafficMultiplier: formatTrafficMultiplierInput(x.trafficMultiplier) });
    setShowDialog(true);
  };
  const handleSubmit = () => {
    const name = form.name.trim(), entryHostIds = Array.from(new Set(form.entryHostIds.filter((n) => Number.isInteger(n) && n > 0))), exitHostIds = Array.from(new Set(form.exitHostIds.filter((n) => Number.isInteger(n) && n > 0)));
    if (!name || !entryHostIds.length || !exitHostIds.length) return void toast.error(t("请填写隧道名称，并至少选择 1 台入口主机和 1 台出口主机"));
    const eng = getTunnelEngineByMode(form.mode), maxExits = maxTunnelExitHostsForEngine(eng);
    if (exitHostIds.length > maxExits) return void toast.error(t("出口主机最多支持 {0} 台", [maxExits]));
    if (!isLoadBalanceStrategySupported(eng, form.loadBalanceStrategy)) return void toast.error(t("当前隧道引擎不支持所选负载策略"));
    const eSet = new Set(entryHostIds); if (exitHostIds.some((n) => eSet.has(n))) return void toast.error(t("入口主机和出口主机不能重叠"));
    const pr = validatePortRangeInputs(form.portRangeStart, form.portRangeEnd); if (!pr.ok) return void toast.error(pr.error);
    const rm = validateRateAndMultiplier(form.rateLimitMbps, form.trafficMultiplier); if (!rm.ok) return void toast.error(rm.error);
    const basePayload = { name, mode: form.mode, certDomain: isRealmTunnelProtocol(form.mode) && form.mode !== "realm_tcp" ? (form.certDomain.trim() || null) : null, entryHostId: entryHostIds[0], exitHostId: exitHostIds[0], entryHostIds, exitHostIds, networkType: form.networkType, loadBalanceStrategy: form.loadBalanceStrategy, udpExpectReply: isJustForwardTunnelProtocol(form.mode) && exitHostIds.length > 1 && form.loadBalanceStrategy === "fallback" && !!form.udpExpectReply, hopHostIds: [entryHostIds[0], exitHostIds[0]], entryGroupId: null, exitGroupId: null, portRangeStart: pr.start, portRangeEnd: pr.end, rateLimitMbps: rm.rateLimitMbps, trafficMultiplier: trafficMultiplierFromInput(rm.multInput) };
    editingId
      ? updateMut.mutate({ id: editingId, ...basePayload })
      : createMut.mutate({ ...basePayload, proxyProtocolReceive: false, proxyProtocolSend: false, proxyProtocolExitReceive: false, proxyProtocolExitSend: false, proxyProtocolVersion: 2 as const, blockHttp: false, blockSocks: false, blockTls: false });
  };
  const confirmDelete = () => {
    if (!deletingTunnel) return;
    const rc = Number(delImpactQ.data?.forwardRuleCount || 0);
    if (rc > 0 && deleteAction === "migrate") { const tid = Number(migrateToId); if (!Number.isInteger(tid) || tid <= 0) return void toast.error(t("请选择要迁移规则的目标隧道")); deleteMut.mutate({ id: Number(deletingTunnel.id), migrateToTunnelId: tid }); return; }
    deleteMut.mutate({ id: Number(deletingTunnel.id), confirmRules: rc > 0 });
  };
  const isSaving = createMut.isPending || updateMut.isPending, ruleCount = Number(delImpactQ.data?.forwardRuleCount || 0);
  const renderToggle = (x: any, cls?: string) => <OptimisticSwitch checked={x.isEnabled !== false} onCheckedChangeAsync={(c) => toggleMut.mutateAsync({ id: Number(x.id), isEnabled: c })} onToggleSuccess={() => toast.success(t("隧道状态已更新"))} onToggleError={(e) => toast.error(e instanceof Error ? e.message : t("更新状态失败"))} aria-label={t(x.isEnabled !== false ? "停用" : "启用")} className={cls} />;
  const renderActions = (x: any, vm: { entryHosts: any[]; exitHosts: any[] }, opts: { includeSwitch?: boolean; centered?: boolean } = {}) => !isAdmin ? null : (
    <div data-hit-gap-row="sm" className={opts.centered ? "inline-flex items-center justify-center gap-1" : "flex shrink-0 items-center justify-end gap-1"}>
      <TunnelLatencyTestAction tunnelId={Number(x.id)} entryHosts={vm.entryHosts} exitHosts={vm.exitHosts} loadBalanceStrategy={x.loadBalanceStrategy} testing={testingId === Number(x.id)} disabled={testingId !== null || testMut.isPending} onRun={runTest} />
      {isTunnelLinkSpeedSupported(x) && <LinkSpeedTestButton resourceType="tunnel" resourceId={x.id} name={x.name} entryHosts={vm.entryHosts} exitHosts={vm.exitHosts} loadBalanceStrategy={x.loadBalanceStrategy} />}
      {opts.includeSwitch !== false && renderToggle(x)}
      <TipIconButton label={t("编辑隧道")} icon={<PencilSimpleIcon className="h-4 w-4 shrink-0" />} onClick={() => openEdit(x)} />
      <TipIconButton label={t("删除隧道")} icon={<TrashIcon className="h-4 w-4 shrink-0" />} className="h-8 w-8 text-muted-foreground hover:bg-destructive/10 hover:text-destructive" onClick={() => setDeletingTunnel(x)} />
    </div>
  );
  const formEngine = getTunnelEngineByMode(form.mode), maxExitHosts = maxTunnelExitHostsForEngine(formEngine), supportedLbOpts = useMemo(() => LB_OPTS.filter((o) => isLoadBalanceStrategySupported(formEngine, o.value)), [formEngine]);
  const lbStrategyUnsupported = !isLoadBalanceStrategySupported(formEngine, form.loadBalanceStrategy);
  const currentUnsupportedLbOpt = useMemo(() => (lbStrategyUnsupported ? LB_OPTS.find((o) => o.value === form.loadBalanceStrategy) ?? null : null), [form.loadBalanceStrategy, lbStrategyUnsupported]);
  const entrySet = useMemo(() => new Set(form.entryHostIds), [form.entryHostIds]), exitSet = useMemo(() => new Set(form.exitHostIds), [form.exitHostIds]);
  const selectedTunnelHosts = useMemo(() => Array.from(new Set([...form.entryHostIds, ...form.exitHostIds])).map((id) => hostById.get(id)).filter(Boolean), [form.entryHostIds, form.exitHostIds, hostById]);
  const jfUnsupported = useMemo(() => findJustForwardUnsupportedHosts(selectedTunnelHosts), [selectedTunnelHosts]), jfDisabledByHost = selectedTunnelHosts.length > 0 && jfUnsupported.length > 0;
  const jfSysDisabled = JUSTFORWARD_TUNNEL_PROTOCOLS.every((p) => !isForwardProtocolEnabled(protoSettings, p));
  const exitPreviews = useMemo(() => form.exitHostIds.map((id) => { const h = hostById.get(id); return h ? { id, name: String(h.name || `#${id}`), ...exitPreviewAddr(h, form.networkType) } : null; }).filter((x): x is NonNullable<typeof x> => x !== null), [form.exitHostIds, form.networkType, hostById]);
  const autoNetType = (prev: TunnelNet, exitIds: number[]): TunnelNet => editingId || netTouched ? prev : exitIds.some((id) => Boolean(normAddr(hostById.get(id)?.tunnelEntryIp))) ? "private" : "public";
  const renderHostExcluded = (h: any) => (hostTrafficExcluded(h) ? <TrafficExcludedBadge /> : null);
  const resolveVm = (x: any) => {
    const entryHosts: any[] = Array.isArray(x.entryHosts) && x.entryHosts.length ? x.entryHosts : [hostById.get(Number(x.entryHostId)) || x.entryHost].filter(Boolean);
    const exitHosts: any[] = Array.isArray(x.exitHosts) && x.exitHosts.length ? x.exitHosts : [hostById.get(Number(x.exitHostId)) || x.exitHost].filter(Boolean);
    const proto = normProto(x.mode);
    return {
      entryHosts, exitHosts, linkLatencies: (Array.isArray(x.linkLatencies) ? x.linkLatencies : []) as LinkLatRow[], engine: TUNNEL_ENGINE_LABELS[getTunnelEngineByMode(proto)], shortProto: t(formatTunnelProtocolShort(proto)),
      portRangeText: formatEffectivePortRange(x, entryHosts), entryLabel: entryHosts[0]?.name || tunnelEndpointName(x, "entry", hostById), exitLabel: exitHosts[0]?.name || tunnelEndpointName(x, "exit", hostById),
      hasPrivate: Array.isArray(x.effectiveDialAddresses) && x.effectiveDialAddresses.some((d: any) => d?.isPrivate),
      opStatus: resolveTunnelOperationalStatus({ isEnabled: x.isEnabled !== false, entryHosts, exitHosts, latestLatencyMs: x.latestLatencyMs, latestLatencyIsTimeout: !!x.latestLatencyIsTimeout, lastTestStatus: x.lastTestStatus }),
    };
  };
  const renderEndpt = (list: any[], label: string) => <span className="inline-flex min-w-0 items-center gap-2"><span className={cn("size-2 shrink-0 rounded-full", list.some((h) => h?.isOnline) ? "bg-[var(--ink-terminal)]" : "bg-destructive")} /><span className="min-w-0 truncate">{label}</span>{list.length > 1 && <Badge variant="secondary" className="h-4 shrink-0 px-1 text-[10px] font-normal tabular-nums">+{list.length - 1}</Badge>}</span>;
  const privateBadge = <Badge variant="outline" className="h-5 shrink-0 rounded-[4px] border-[#297a3a]/30 bg-[#297a3a]/8 px-2 text-[10px] font-normal text-[var(--ink-terminal)] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10">{t("内网优先")}</Badge>;
  return (
    <div className="space-y-4">
      <PageHeader title={t("隧道管理")} actions={
        <div className="responsive-actions pearl-toolbar flex flex-wrap items-center gap-2 sm:justify-end" data-hit-gap-row="md">
          <HostViewSelect value={viewMode} onChange={(m) => { setViewMode(m); lsSet(VIEW_KEY, m); }} />
          <Button variant="outline" size="sm" className="gap-2" onClick={() => { void sectionCounts.refetch(); if (activeSection === "tunnels") void pageQ.refetch(); else void utils.forwardGroups.listPage.invalidate(); }}><ArrowsClockwiseIcon className="h-4 w-4 shrink-0" /><span>{t("刷新")}</span></Button>
          {isAdmin && <Button size="sm" className="gap-2" onClick={() => { if (activeSection === "tunnels") openCreate(); else setPortCreateKey((v) => v + 1); }}><PlusIcon className="h-4 w-4 shrink-0" /><span>{t(activeSection === "tunnels" ? "新建隧道转发" : "新建端口转发")}</span></Button>}
        </div>
      } />
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <Tabs value={activeSection} onValueChange={(v) => setActiveSection(v as LinkSection)}><SlidingTabsList items={LINK_SECTION_TABS.map((i) => ({ ...i, label: t(i.label), badge: i.value === "tunnels" ? (sectionCounts.data?.tunnels ?? null) : (sectionCounts.data?.ports ?? null) }))} activeValue={activeSection} onValueChange={setActiveSection} ariaLabel={t("隧道管理")} minItemWidthRem={7.75} /></Tabs>
        <SearchInput value={searchQuery} onChange={setSearchQuery} placeholder={t(activeSection === "tunnels" ? "搜索隧道名称 / 主机 / 协议" : "搜索端口转发名称 / 主机 / 工具")} wrapperClassName="relative w-full sm:w-80" inputClassName="h-8 pl-9 text-[13px]" iconClassName="left-3 h-4 w-4" />
      </div>
      {activeSection === "ports" ? <ForwardGroupsContent viewMode={viewMode} createRequestKey={portCreateKey} searchQuery={searchQuery} /> : pageQ.isLoading && !items.length ? <DataSectionLoading label={t("正在加载隧道转发列表...")} /> : pageQ.isError ? <QueryErrorCard message={pageQ.error?.message || t("加载隧道列表失败")} onRetry={() => void pageQ.refetch()} /> : !items.length ? (
        <EmptyStateCard icon={<GraphIcon className="h-10 w-10 text-muted-foreground/50" />} title={t(normSearch ? "没有匹配的隧道" : "暂无隧道转发")} action={isAdmin && !normSearch ? <Button size="sm" className="mt-1 gap-2" onClick={openCreate}><PlusIcon className="h-4 w-4" />{t("新建隧道转发")}</Button> : undefined} />
      ) : viewMode === "table" ? (
        <Table ref={tableRef} className="table-fixed" style={tableLayoutStyle(effCols, sortingOn ? "40px" : undefined)}>
          <ResizableColGroup columns={effCols} prefixClass={sortingOn ? "w-10" : undefined} />
          <ResizableTableHeader columns={effCols} prefixClass={sortingOn ? "w-10 px-1" : undefined} onResize={layout.setColumnWidth} onReset={layout.resetColumnWidth} />
          <SortableReorderContext sortable={sortable} strategy="vertical">
            <TableBody>{items.map((x) => {
              const vm = resolveVm(x), { entryHosts, exitHosts, linkLatencies, engine, shortProto, portRangeText, entryLabel, exitLabel, hasPrivate, opStatus } = vm;
              const me = entryHosts.length > 1, mx = exitHosts.length > 1, isFb = normLb(x.loadBalanceStrategy) === "fallback", limitsText = formatLinkLimits(x.rateLimitMbps, x.trafficMultiplier);
              return (
                <SortableItem key={x.id} id={Number(x.id)} itemKind="row" disabled={!sortingOn}>{({ itemProps, handleProps, isDragging }) => (
                  <TableRow {...itemProps} className={cn("group/sortable", isDragging && "opacity-60")}>
                    {sortingOn && <TableCell className="w-10 px-1"><SortableDragHandle dragHandleProps={handleProps} className="mx-auto h-8 w-8" /></TableCell>}
                    <TableCell className="overflow-hidden font-medium"><div className="min-w-0 truncate whitespace-nowrap" title={x.name}>{x.name}</div></TableCell>
                    <TableCell className="overflow-hidden"><div className="flex min-w-0 items-center justify-center gap-2 whitespace-nowrap text-xs" title={`${entryLabel}${me ? ` +${entryHosts.length - 1}` : ""} → ${exitLabel}${mx ? ` +${exitHosts.length - 1}` : ""}`}>{renderEndpt(entryHosts, entryLabel)}<ArrowRightIcon className="h-3 w-3 shrink-0 text-muted-foreground" />{renderEndpt(exitHosts, exitLabel)}</div></TableCell>
                    <TableCell className="overflow-hidden"><div className="flex min-w-0 items-center justify-center gap-2 overflow-hidden py-1 whitespace-nowrap"><Badge variant="secondary" className="shrink-0 text-[11px] font-medium">{engine}</Badge>{!isJustForwardTunnelProtocol(x.mode) && <Badge variant="outline" className="shrink-0 font-mono text-xs">{shortProto}</Badge>}<Badge variant="outline" className="shrink-0 text-[11px] font-normal">{t(LB_SHORT[normLb(x.loadBalanceStrategy)])}</Badge>{hasPrivate && privateBadge}</div></TableCell>
                    <TableCell className="overflow-hidden font-mono text-xs text-muted-foreground tabular-nums"><span className="block min-w-0 truncate whitespace-nowrap" title={portRangeText}>{portRangeText}</span></TableCell>
                    <TableCell className="overflow-hidden text-center">{linkLatencies.length > 1 ? (
                      <div className="mx-auto flex max-w-full flex-col gap-1 text-left text-[11px] tabular-nums">
                        {linkLatencies.slice(0, 2).map((r) => { const lbl = fmtLatLbl(r, me, mx); return <div key={`${r.entryHostId}-${r.exitHostId}`} className="flex min-w-0 items-center justify-between gap-2"><span className="min-w-0 truncate text-muted-foreground" title={lbl}>{lbl}</span>{renderLatVal(r)}</div>; })}
                        {linkLatencies.length > 2 && <LinkLatencyPopover rows={linkLatencies} multiEntry={me} multiExit={mx} isFallback={isFb} align="center" />}
                      </div>
                    ) : <div className="flex min-w-0 items-center justify-center whitespace-nowrap"><LatencyRating latencyMs={x.latestLatencyMs} isTimeout={!!x.latestLatencyIsTimeout} emptyText={t("未测试")} timeoutText={t("超时")} icon="none" /></div>}</TableCell>
                    <TableCell className="overflow-hidden text-xs text-muted-foreground tabular-nums"><span className="block min-w-0 truncate whitespace-nowrap" title={limitsText}>{limitsText}</span></TableCell>
                    <TableCell className="overflow-hidden"><LinkStatusBadges enabled={x.isEnabled !== false} opStatus={opStatus} /></TableCell>
                    {isAdmin && <TableCell className="overflow-hidden whitespace-nowrap">{renderActions(x, vm, { centered: true })}</TableCell>}
                  </TableRow>
                )}</SortableItem>
              );
            })}</TableBody>
          </SortableReorderContext>
        </Table>
      ) : (
        <SortableReorderContext sortable={sortable}>
          <div className="stagger-children grid gap-4 sm:grid-cols-2 xl:grid-cols-3">{items.map((x) => {
            const vm = resolveVm(x), { entryHosts, exitHosts, linkLatencies, engine, shortProto, portRangeText, entryLabel, exitLabel, hasPrivate, opStatus } = vm;
            const me = entryHosts.length > 1, mx = exitHosts.length > 1, isFb = normLb(x.loadBalanceStrategy) === "fallback";
            const cardSummary = me || mx ? `${entryLabel}${me ? ` +${entryHosts.length - 1}` : ""} → ${exitLabel}${mx ? ` +${exitHosts.length - 1}` : ""}` : getTunnelCardRouteSummary(x, hostById);
            const dialByHost = new Map<number, string>((Array.isArray(x.effectiveDialAddresses) ? x.effectiveDialAddresses : []).filter((e: any) => Number(e?.hostId || 0) > 0 && e?.address).map((e: any) => [Number(e.hostId), String(e.address)]));
            const routeModeLabel = isJustForwardTunnelProtocol(x.mode) ? engine : `${engine} · ${shortProto}`;
            return (
              <SortableItem key={x.id} id={Number(x.id)} disabled={!sortingOn}>{({ itemProps, handleProps, isDragging }) => (
                <div {...itemProps}>
                  <Card interactive disableEnterAnimation className={cn("group/sortable h-full", isDragging && "opacity-60 [box-shadow:0_0_0_2px_color-mix(in_srgb,var(--foreground)_25%,transparent),var(--geist-shadow-elevated)]")}>
                    <LinkCardHeader name={x.name} enabled={x.isEnabled !== false} opStatus={opStatus} dragHandle={sortingOn ? <SortableDragHandle dragHandleProps={handleProps} /> : undefined} toggle={isAdmin ? renderToggle(x, "shrink-0") : undefined} />
                    <CardContent className="space-y-3 text-xs">
                      <Dialog>
                        <DialogTrigger asChild><button type="button" aria-label={t("链路详情")} className="pearl-button flex h-9 w-full min-w-0 items-center gap-2 rounded-[4px] border border-border bg-background bg-clip-padding px-3 text-left font-mono text-xs hover:bg-muted/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30"><span className="min-w-0 flex-1 truncate text-foreground">{cardSummary}</span><Badge variant="outline" className="shrink-0">{routeModeLabel}</Badge><CaretRightIcon className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" /></button></DialogTrigger>
                        <DialogContent>
                          <DialogHeader><DialogTitle>{t("链路详情")}</DialogTitle><DialogDescription>{x.name} · {routeModeLabel}</DialogDescription></DialogHeader>
                          <div className="divide-y divide-border text-xs">
                            {([{ key: "entry", title: t("入口主机"), list: entryHosts, addr: (h: any) => hostPrimaryIp(h) }, { key: "exit", title: t("出口主机"), list: exitHosts, addr: (h: any) => dialByHost.get(Number(h.id)) || hostPrimaryIp(h) }]).map(({ key, title, list, addr }) => (
                              <div key={key} className="space-y-2 py-3 first:pt-0"><span className="tabular-nums text-muted-foreground">{title} ({list.length})</span><div className="space-y-1.5">{list.map((h: any, idx: number) => <div key={h.id} className="flex items-center justify-between gap-2 font-medium"><span className="inline-flex min-w-0 items-center gap-2 truncate"><HardDrivesIcon className="h-4 w-4 shrink-0 text-muted-foreground" /><span className="truncate">{h.name}</span>{key === "exit" && isFb && list.length > 1 && <Badge variant={idx === 0 ? "default" : "secondary"} className="h-4 shrink-0 px-2 text-[10px] tabular-nums">{idx === 0 ? t("主") : t("备 {0}", [idx])}</Badge>}{hostTrafficExcluded(h) && <TrafficExcludedBadge />}</span><span className="shrink-0 font-mono tabular-nums text-muted-foreground">{addr(h)}</span></div>)}</div></div>
                            ))}
                            {linkLatencies.length > 0 && <div className="space-y-2 py-3 tabular-nums"><span className="tabular-nums text-muted-foreground">{t("各主机链路延迟")} ({linkLatencies.length})</span><div className="space-y-1.5">{linkLatencies.map((r) => <div key={`${r.entryHostId}-${r.exitHostId}`} className="flex items-center justify-between gap-2"><span className="min-w-0 truncate font-medium">{r.entryHostName} → {r.exitHostName}</span>{renderLatVal(r)}</div>)}</div></div>}
                            <div className="flex items-center justify-between pt-3"><span className="text-muted-foreground">{t("端口范围")}</span><span className="font-mono font-medium tabular-nums">{portRangeText}</span></div>
                          </div>
                        </DialogContent>
                      </Dialog>
                      <div className="flex items-center justify-between text-xs"><span className="text-muted-foreground">{t("端口范围")}</span><span className="font-mono tabular-nums text-foreground">{portRangeText}</span></div>
                      <div className="space-y-2">
                        <div className="flex items-center justify-between text-xs"><span className="text-muted-foreground">{t("链路延迟")}</span><LatencyRating latencyMs={x.latestLatencyMs} isTimeout={!!x.latestLatencyIsTimeout} emptyText={t("未测试")} timeoutText={t("超时")} icon="none" /></div>
                        {linkLatencies.length > 1 && (
                          <div className="space-y-1 border-t border-border pt-2 text-[11px] tabular-nums">
                            {linkLatencies.slice(0, 4).map((r) => { const lbl = fmtLatLbl(r, me, mx); return <div key={`${r.entryHostId}-${r.exitHostId}`} className="flex min-w-0 items-center justify-between gap-2"><span className="flex min-w-0 items-center gap-1 truncate text-muted-foreground" title={lbl}><span className="truncate">{lbl}</span>{isFb && mx && <Badge variant={r.isPrimaryExit ? "default" : "secondary"} className="h-4 shrink-0 px-1 text-[9px]">{t(r.isPrimaryExit ? "主" : "备")}</Badge>}</span>{renderLatVal(r)}</div>; })}
                            {linkLatencies.length > 4 && <LinkLatencyPopover rows={linkLatencies} multiEntry={me} multiExit={mx} isFallback={isFb} align="end" />}
                          </div>
                        )}
                      </div>
                      <LinkLimitBadges rateLimitMbps={x.rateLimitMbps} mult={x.trafficMultiplier} suffix={<><Badge variant="outline" className="h-5 rounded-[4px] px-2 text-[11px] font-normal">{t(LB_SHORT[normLb(x.loadBalanceStrategy)])}</Badge>{hasPrivate && privateBadge}</>} />
                      {isAdmin && <div className="flex items-center justify-end border-t border-border pt-3">{renderActions(x, vm, { includeSwitch: false })}</div>}
                    </CardContent>
                  </Card>
                </div>
              )}</SortableItem>
            );
          })}</div>
        </SortableReorderContext>
      )}
      {activeSection === "tunnels" && <PersistentPagination pagination={pagination} itemName={t("条")} />}
      {isAdmin && (
        <Dialog open={showDialog} onOpenChange={(o) => { if (o) setShowDialog(true); else closeDialog(); }}>
          <DialogContent className="max-h-[88svh] overflow-y-auto sm:max-w-xl">
            <DialogHeader><DialogTitle>{t(editingId ? "编辑隧道转发" : "新建隧道转发")}</DialogTitle></DialogHeader>
            <div className="space-y-4 py-1">
              <Field label={t("隧道名称")}><Input placeholder={t("例如: 沪港 TLS 专线")} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></Field>
              <div className={cn("grid gap-3", isJustForwardTunnelProtocol(form.mode) ? "sm:grid-cols-2" : "sm:grid-cols-3")}>
                <Field label={t("隧道引擎")}>
                  <Select value={formEngine} onValueChange={(v) => { const eng = v as TunnelEngine, cands = eng === "realm" ? REALM_TUNNEL_PROTOCOLS : eng === "justforward" ? JUSTFORWARD_TUNNEL_PROTOCOLS : GOST_TUNNEL_PROTOCOLS; setForm((p) => ({ ...p, mode: cands.find((m) => isForwardProtocolEnabled(protoSettings, m)) ?? cands[0] })); }}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent><SelectItem value="gost">GOST</SelectItem><SelectItem value="realm">Realm</SelectItem><SelectItem value="justforward" disabled={jfSysDisabled || jfDisabledByHost}>JustForward{jfSysDisabled ? ` (${t("系统已禁用")})` : jfDisabledByHost ? ` (${t("当前主机不支持")})` : ""}</SelectItem></SelectContent>
                  </Select>
                </Field>
                {!isJustForwardTunnelProtocol(form.mode) && <Field label={t("转发协议")}><Select value={form.mode} onValueChange={(v) => setForm({ ...form, mode: v as TunnelProtocol })}><SelectTrigger><SelectValue /></SelectTrigger><SelectContent>{(formEngine === "realm" ? REALM_TUNNEL_PROTOCOLS : GOST_TUNNEL_PROTOCOLS).map((p) => { const dis = !isForwardProtocolEnabled(protoSettings, p); return <SelectItem key={p} value={p} disabled={dis}>{t(FORWARD_PROTOCOL_SHORT_LABELS[p])}{dis ? ` (${t("系统已禁用")})` : ""}</SelectItem>; })}</SelectContent></Select></Field>}
                <Field label={t("负载策略")}><Select value={form.loadBalanceStrategy} onValueChange={(v) => setForm({ ...form, loadBalanceStrategy: normLb(v) })}><SelectTrigger><SelectValue /></SelectTrigger><SelectContent>{currentUnsupportedLbOpt && <SelectItem value={currentUnsupportedLbOpt.value} disabled textValue={t(LB_SHORT[currentUnsupportedLbOpt.value])}>{t(currentUnsupportedLbOpt.label)} ({t("当前引擎不支持")})</SelectItem>}{supportedLbOpts.map((o) => <SelectItem key={o.value} value={o.value} textValue={t(LB_SHORT[o.value])}>{t(o.label)}</SelectItem>)}</SelectContent></Select></Field>
              </div>
              {lbStrategyUnsupported && <div role="alert" data-testid="tunnel-unsupported-lb-strategy" className="flex items-start gap-2 rounded-[4px] border border-destructive/40 bg-destructive/5 bg-clip-padding p-3 text-xs leading-5 text-destructive"><WarningIcon className="mt-0.5 h-4 w-4 shrink-0" /><p className="text-pretty">{t("{0} 引擎不支持「{1}」负载策略，请切换为支持的策略后再保存", [TUNNEL_ENGINE_LABELS[formEngine], t(LB_SHORT[form.loadBalanceStrategy])])}</p></div>}
              {isJustForwardTunnelProtocol(form.mode) && form.exitHostIds.length > 1 && form.loadBalanceStrategy === "fallback" && (
                <div className="flex items-start justify-between gap-3 rounded-[4px] border border-border bg-secondary/40 bg-clip-padding px-3 py-2">
                  <div className="space-y-0.5">
                    <Label htmlFor="tunnel-udp-expect-reply" className="text-xs font-medium">{t("UDP 主备无回复自动切换")}</Label>
                    <p className="text-[11px] leading-4 text-pretty text-muted-foreground">{t("仅适用于需要后端返回响应的 UDP 协议（如 DNS / RPC）。单向 UDP 流量请保持关闭，避免误判故障。")}</p>
                  </div>
                  <Switch id="tunnel-udp-expect-reply" checked={form.udpExpectReply} onCheckedChange={(checked) => setForm((p) => ({ ...p, udpExpectReply: checked }))} />
                </div>
              )}
              {form.exitHostIds.length > maxExitHosts && <div role="alert" data-testid="tunnel-exit-limit-warning" className="flex items-start gap-2 rounded-[4px] border border-destructive/40 bg-destructive/5 bg-clip-padding p-3 text-xs leading-5 text-destructive"><WarningIcon className="mt-0.5 h-4 w-4 shrink-0" /><p className="text-pretty">{t("{0} 引擎出口主机最多支持 {1} 台，当前已选 {2} 台", [TUNNEL_ENGINE_LABELS[formEngine], maxExitHosts, form.exitHostIds.length])}</p></div>}
              {isJustForwardTunnelProtocol(form.mode) && jfUnsupported.length > 0 && <div role="alert" data-testid="tunnel-justforward-preflight" className="flex items-start gap-2 rounded-[4px] border border-border bg-secondary/70 bg-clip-padding p-3 text-xs leading-5 text-foreground"><WarningIcon className="mt-0.5 h-4 w-4 shrink-0 text-foreground" /><div className="space-y-1 font-[450]">{jfUnsupported.map((h) => <p key={h.name} className="text-pretty">{t("所选主机不支持 {0} 转发引擎：{1}", ["JustForward", `${h.name}（${h.reason}）`])}</p>)}</div></div>}
              {isRealmTunnelProtocol(form.mode) && form.mode !== "realm_tcp" && <Field label={t("伪装域名 (SNI / Host)")}><Input placeholder="www.bing.com" value={form.certDomain} onChange={(e) => setForm({ ...form, certDomain: e.target.value })} /></Field>}
              <Field label={t("入口主机（可多选）")}><HostMultiSelect hosts={hosts as any[]} value={form.entryHostIds} onChange={(next) => { const s = new Set(next); setForm((p) => { const ex = p.exitHostIds.filter((id) => !s.has(id)); return { ...p, entryHostIds: next, exitHostIds: ex, networkType: autoNetType(p.networkType, ex) }; }); }} disabledHostIds={exitSet} disabledReason={t("已选为出口")} placeholder={t("请选择至少 1 台入口主机")} renderHostBadge={renderHostExcluded} /></Field>
              <Field label={t("出口主机（可多选，最多 {0} 台）", [maxExitHosts])}>
                <HostMultiSelect hosts={hosts as any[]} value={form.exitHostIds} onChange={(next) => { if (next.length > maxExitHosts && next.length > form.exitHostIds.length) { toast.error(t("出口主机最多支持 {0} 台", [maxExitHosts])); return; } setForm((p) => ({ ...p, exitHostIds: next, networkType: autoNetType(p.networkType, next) })); }} disabledHostIds={entrySet} disabledReason={t("已选为入口")} placeholder={t("请选择至少 1 台出口主机")} getSelectedTag={form.loadBalanceStrategy === "fallback" ? (_id, idx) => (idx === 0 ? t("主") : t("备 {0}", [idx])) : undefined} renderHostBadge={renderHostExcluded} />
                {form.loadBalanceStrategy === "fallback" && form.exitHostIds.length > 0 && (
                  <div className="space-y-2 text-xs">
                    <span className="font-medium text-foreground">{t("主备优先级顺序")}</span>
                    <div className="divide-y divide-border overflow-hidden rounded-[4px] border border-border bg-card bg-clip-padding">
                      {form.exitHostIds.map((hid, idx) => {
                        const h = hostById.get(hid), name = String(h?.name || `#${hid}`), move = (d: -1 | 1) => setForm((p) => { const next = [...p.exitHostIds]; [next[idx], next[idx + d]] = [next[idx + d], next[idx]]; return { ...p, exitHostIds: next }; });
                        return (
                          <div key={hid} className="flex items-center justify-between gap-2 px-3 py-2">
                            <div className="flex min-w-0 items-center gap-2"><Badge variant={idx === 0 ? "default" : "secondary"} className="h-5 shrink-0 px-2 text-[11px] tabular-nums">{idx === 0 ? t("主出口") : t("备 {0}", [idx])}</Badge><span className={cn("size-2 shrink-0 rounded-full", h?.isOnline ? "bg-[var(--ink-terminal)]" : "bg-destructive/80")} /><span className="truncate font-medium text-foreground" title={name}>{name}</span>{hostTrafficExcluded(h) && <TrafficExcludedBadge />}</div>
                            <div className="flex shrink-0 items-center gap-1" data-hit-gap-row="sm">
                              {idx > 0 && <Button type="button" variant="outline" size="sm" className="h-8 gap-1 px-2 text-xs" onClick={() => setForm((p) => ({ ...p, exitHostIds: [hid, ...p.exitHostIds.filter((x) => x !== hid)] }))}><StarIcon className="h-3 w-3 shrink-0" />{t("设为主")}</Button>}
                              <TipIconButton label={t("上移")} icon={<ArrowUpIcon className="h-4 w-4 shrink-0" />} disabled={idx === 0} wrapDisabled onClick={() => move(-1)} />
                              <TipIconButton label={t("下移")} icon={<ArrowDownIcon className="h-4 w-4 shrink-0" />} disabled={idx === form.exitHostIds.length - 1} wrapDisabled onClick={() => move(1)} />
                              <TipIconButton label={t("移除")} icon={<XIcon className="h-4 w-4 shrink-0" />} className="h-8 w-8 text-muted-foreground hover:bg-destructive/10 hover:text-destructive" onClick={() => setForm((p) => { const next = p.exitHostIds.filter((x) => x !== hid); return { ...p, exitHostIds: next, networkType: autoNetType(p.networkType, next) }; })} />
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </Field>
              {(exitPreviews.some((i) => i.hasPrivateIp) || form.networkType === "private") && (
                <Field label={t("连接地址")}>
                  <Select value={form.networkType} onValueChange={(v) => { setNetTouched(true); setForm((p) => ({ ...p, networkType: v === "private" ? "private" : "public" })); }}><SelectTrigger><SelectValue /></SelectTrigger><SelectContent><SelectItem value="public">{t("默认入口地址")}</SelectItem><SelectItem value="private">{t("专用内网地址优先")}</SelectItem></SelectContent></Select>
                  {exitPreviews.length > 0 && <div className="space-y-1.5 border-t border-border pt-2 text-xs">{exitPreviews.map((i) => <div key={i.id} className="flex items-center justify-between gap-2"><span className="truncate font-[450] text-foreground">{i.name}</span><span className={cn("inline-flex min-h-5 shrink-0 items-center rounded-[2px] bg-clip-padding px-2 font-mono text-[11px] tabular-nums [text-box:trim-both_cap_alphabetic]", i.isPrivate ? "border border-[#297a3a]/30 bg-[#297a3a]/8 text-[var(--ink-terminal)] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10" : "border border-border bg-secondary/60 text-muted-foreground")}>{t(i.isPrivate ? "内网: {0}" : "入口: {0}", [i.address])}</span></div>)}{form.networkType === "private" && exitPreviews.some((i) => !i.hasPrivateIp) && <p className="text-[11px] text-pretty text-muted-foreground">{t("部分出口主机未配置专用内网地址，将自动回退使用默认入口地址。")}</p>}</div>}
                </Field>
              )}
              <PortRangeFields start={form.portRangeStart} end={form.portRangeEnd} onStart={(portRangeStart) => setForm({ ...form, portRangeStart })} onEnd={(portRangeEnd) => setForm({ ...form, portRangeEnd })} />
              <RateMultiplierFields rate={form.rateLimitMbps} mult={form.trafficMultiplier} onRate={(rateLimitMbps) => setForm({ ...form, rateLimitMbps })} onMult={(trafficMultiplier) => setForm({ ...form, trafficMultiplier })} />
            </div>
            <DialogActions onCancel={closeDialog} onSubmit={handleSubmit} cancelDisabled={isSaving} pending={isSaving} submitIcon={editingId ? <CheckIcon className="h-4 w-4" /> : <PlusIcon className="h-4 w-4" />} submitDisabled={isSaving || (isJustForwardTunnelProtocol(form.mode) && jfDisabledByHost)} submitLabel={t(editingId ? "保存" : "创建隧道")} />
          </DialogContent>
        </Dialog>
      )}
      {isAdmin && (
        <Dialog open={!!deletingTunnel} onOpenChange={(o) => { if (!o && !deleteMut.isPending) setDeletingTunnel(null); }}>
          <DialogContent className="sm:max-w-lg">
            <DialogHeader><DialogTitle>{t("删除隧道")}{deletingTunnel ? ` · ${deletingTunnel.name}` : ""}</DialogTitle></DialogHeader>
            <DeleteImpactGuard isLoading={delImpactQ.isLoading} isError={delImpactQ.isError} isFetching={delImpactQ.isFetching} errorMessage={delImpactQ.error?.message} fallbackError="获取隧道关联规则失败，请重试" onRetry={() => void delImpactQ.refetch()}>
              {ruleCount > 0 ? (
                <div className="space-y-3 text-sm">
                  <p className="rounded-[4px] border border-border bg-secondary/70 bg-clip-padding p-3 text-pretty text-foreground tabular-nums">{t("当前隧道关联了 {0} 条转发规则，请选择处理方式：", [ruleCount])}</p>
                  <div className="space-y-2">
                    <label className={cn("flex cursor-pointer items-start gap-3 rounded-[4px] border bg-clip-padding p-3 transition-[background-color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none", deleteAction === "migrate" ? "border-transparent bg-primary/5 [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--primary)_35%,transparent)]" : "border-border bg-secondary/45", !migOptsQ.isLoading && !migTargets.length && "cursor-not-allowed opacity-55")}>
                      <input type="radio" name="tunnel-delete-rule-action" checked={deleteAction === "migrate"} disabled={!migOptsQ.isLoading && !migTargets.length} onChange={() => { userPickedDelAction.current = true; setDeleteAction("migrate"); }} className="mt-1" />
                      <div className="min-w-0 flex-1 space-y-2">
                        <div className="font-medium">{t("将关联规则迁移至其他隧道")}</div>
                        {(migOptsQ.isLoading || !migTargets.length) && <p className="text-xs text-pretty text-muted-foreground">{t(migOptsQ.isLoading ? "读取中..." : "当前没有其他可用的启用隧道，无法迁移。")}</p>}
                        {deleteAction === "migrate" && migTargets.length > 0 && <Select value={migrateToId} onValueChange={setMigrateToId}><SelectTrigger className="h-8 text-xs"><SelectValue placeholder={t("选择目标隧道")} /></SelectTrigger><SelectContent>{migTargets.map((target) => <SelectItem key={target.id} value={String(target.id)}>{target.name} ({getTunnelCardRouteSummary(target, hostById)})</SelectItem>)}</SelectContent></Select>}
                      </div>
                    </label>
                    <label className={cn("flex cursor-pointer items-start gap-3 rounded-[4px] border bg-clip-padding p-3 transition-[background-color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none", deleteAction === "delete" ? "border-transparent bg-destructive/5 [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_40%,transparent)]" : "border-border bg-secondary/45")}>
                      <input type="radio" name="tunnel-delete-rule-action" checked={deleteAction === "delete"} onChange={() => { userPickedDelAction.current = true; setDeleteAction("delete"); }} className="mt-1" />
                      <div className="min-w-0 flex-1 space-y-1"><div className="font-medium text-destructive">{t("连同关联规则一并删除")}</div><p className="text-xs text-pretty text-muted-foreground tabular-nums">{t("删除该隧道及其名下全部 {0} 条转发规则，此操作不可撤销。", [ruleCount])}</p></div>
                    </label>
                  </div>
                </div>
              ) : <p className="text-sm text-pretty">{t("该隧道当前没有关联转发规则，确定要删除吗？")}</p>}
            </DeleteImpactGuard>
            <DialogActions onCancel={() => setDeletingTunnel(null)} onSubmit={confirmDelete} cancelDisabled={deleteMut.isPending} pending={deleteMut.isPending} submitVariant={ruleCount > 0 && deleteAction === "migrate" ? "default" : "destructive"} submitIcon={ruleCount > 0 && deleteAction === "migrate" ? <ArrowRightIcon className="h-4 w-4" /> : <TrashIcon className="h-4 w-4" />} submitDisabled={deleteMut.isPending || delImpactQ.isFetching || delImpactQ.isError || !delImpactQ.data || (ruleCount > 0 && deleteAction === "migrate" && (migOptsQ.isLoading || !migrateToId))} submitLabel={t(ruleCount > 0 && deleteAction === "migrate" ? "迁移规则并删除隧道" : "确认删除")} />
          </DialogContent>
        </Dialog>
      )}
    </div>
  );
}
