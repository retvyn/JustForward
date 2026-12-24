import { t as translateText } from "@/i18n";
import { translateErrorNotificationText } from "@/i18n/messages";
import { useAuth } from "@/_core/hooks/useAuth";
import AutoAnimateContainer from "@/components/AutoAnimateContainer";
import DashboardLayout from "@/components/DashboardLayout";
import DataSectionLoading from "@/components/DataSectionLoading";
import { HostMultiSelect } from "@/components/HostMultiSelect";
import HostViewSelect from "@/components/hosts/HostViewSelect";
import { LatencyRating } from "@/components/LatencyRating";
import { LINK_SECTIONS, LinkSectionTabs, type LinkSection } from "@/components/LinkSectionTabs";
import { LinkSpeedTestButton } from "@/components/LinkSpeedTest";
import { PersistentPagination, usePersistentPageRequest, useServerPagination } from "@/components/PersistentPagination";
import { SortableDragHandle, SortableItem, SortableReorderContext, useSortableReorder } from "@/components/SortableDragHandle";
import { TunnelCardRoute } from "@/components/TunnelCardSummary";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { IconSwitch } from "@/components/ui/icon-switch";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableRow } from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useAutoFitTableColumns } from "@/hooks/useAutoFitTableColumns";
import { useLocalTableLayout } from "@/hooks/useLocalTableLayout";
import { usePageVisible } from "@/hooks/usePageVisible";
import { useUrlTab } from "@/hooks/useUrlTab";
import { toast } from "@/lib/localizedToast";
import { operationalBadgeClass, resolveTunnelOperationalStatus } from "@/lib/operationalStatus";
import { applyOptimisticOrder, EmptyStateCard, lsSet, PortRangeFields, QueryErrorCard, readStoredViewMode, ResizableColGroup, ResizableTableHeader, tableLayoutStyle, validateRateAndMultiplier } from "@/lib/pagePrimitives";
import { visiblePollingInterval } from "@/lib/polling";
import { formatEffectivePortRange, hostPrimaryIp, validatePortRangeInputs } from "@/lib/portRange";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { formatTrafficMultiplierInput } from "@/lib/rulePageHelpers";
import { trpc } from "@/lib/trpc";
import { formatTunnelTestToastMessage, getTunnelCardRouteSummary, isTunnelTestPendingResult, tunnelEndpointName } from "@/lib/tunnelDisplay";
import { cn } from "@/lib/utils";
import { buildIdMap } from "@/lib/viewModelIndex";
import { ForwardGroupsContent } from "@/pages/ForwardGroups";
import {
  FORWARD_PROTOCOL_SHORT_LABELS, formatTunnelProtocolShort, getTunnelEngineByMode, GOST_TUNNEL_PROTOCOLS,
  isForwardProtocolEnabled, isJustForwardTunnelProtocol, isRealmTunnelProtocol, JUSTFORWARD_TUNNEL_PROTOCOLS,
  normalizeForwardProtocolSettings, REALM_TUNNEL_PROTOCOLS, TUNNEL_ENGINE_LABELS,
  TUNNEL_PROTOCOLS, type ForwardType, type TunnelEngine, type TunnelProtocol,
} from "@shared/forwardTypes";
import type { TableColumn } from "@shared/tableLayout";
import { formatTrafficMultiplier, trafficMultiplierFromInput } from "@shared/trafficMultiplier";
import { hostTrafficExcluded } from "@shared/hostTrafficPolicy";
import { ArrowDownIcon, ArrowRightIcon, ArrowsClockwiseIcon, ArrowUpIcon, CheckIcon, GaugeIcon, GraphIcon, HardDrivesIcon, MagnifyingGlassIcon, PencilSimpleIcon, PlusIcon, PulseIcon, SpinnerGapIcon, StarIcon, TrashIcon, WarningIcon, XIcon } from "@phosphor-icons/react";
import { useEffect, useMemo, useRef, useState } from "react";

type TunnelViewMode = "card" | "table";
type TunnelLoadBalanceStrategy = "round_robin" | "fallback" | "random" | "ip_hash";
type TunnelNetworkType = "public" | "private";
type TunnelColId = "name" | "route" | "protocol" | "portRange" | "latency" | "limits" | "status" | "actions";
type TunnelForm = { name: string; mode: TunnelProtocol; certDomain: string; entryHostIds: number[]; exitHostIds: number[]; networkType: TunnelNetworkType; loadBalanceStrategy: TunnelLoadBalanceStrategy; portRangeStart: string; portRangeEnd: string; rateLimitMbps: string; trafficMultiplier: string };

const TUNNEL_COLS: readonly TableColumn<TunnelColId>[] = [
  { id: "name", label: "隧道名称", width: 180, min: 96, max: 1200, autoMax: 280 },
  { id: "route", label: "转发路径", width: 260, min: 120, max: 1200, autoMax: 340 },
  { id: "protocol", label: "转发协议", width: 200, min: 100, max: 1200, autoMax: 280 },
  { id: "portRange", label: "端口范围", width: 130, min: 88, max: 1200, autoMax: 180 },
  { id: "latency", label: "链路延迟", width: 180, min: 100, max: 1200, autoMax: 300 },
  { id: "limits", label: "限速 / 倍率", width: 136, min: 88, max: 1200, autoMax: 200 },
  { id: "status", label: "状态", width: 140, min: 84, max: 1200, autoMax: 180 },
  { id: "actions", label: "操作", width: 204, min: 120, max: 1200, autoMax: 240 },
];
const LB_OPTS: Array<{ value: TunnelLoadBalanceStrategy; label: string }> = [
  { value: "round_robin", label: "轮询模式 - 依次轮换" }, { value: "fallback", label: "主备模式 - 自上而下" },
  { value: "random", label: "随机模式 - 随机选择" }, { value: "ip_hash", label: "哈希模式 - IP哈希" },
];
const LB_SHORT: Record<TunnelLoadBalanceStrategy, string> = { round_robin: "轮询", fallback: "主备", random: "随机", ip_hash: "IP哈希" };
const VIEW_KEY = "justforward.tunnels.viewMode", SEC_KEY = "justforward.tunnels.section", PAGE_SIZE = 12;
const BAD_ADDR = new Set(["", "unknown", "0.0.0.0", "::", "[::]", "[::0]", "::0"]);
const normProto = (v: unknown, fb: TunnelProtocol = "tls"): TunnelProtocol => { const s = String(v || "").trim().toLowerCase(); if (isJustForwardTunnelProtocol(s)) return "jf_tc_l4"; return (TUNNEL_PROTOCOLS as readonly string[]).includes(s) ? (s as TunnelProtocol) : fb; };
const normLb = (v: unknown): TunnelLoadBalanceStrategy => { const s = String(v || "").trim().toLowerCase(); return s === "fallback" || s === "random" || s === "ip_hash" || s === "round_robin" ? s : "round_robin"; };
const normAddr = (v: unknown) => { const s = String(v ?? "").trim(); return !s || BAD_ADDR.has(s.toLowerCase()) ? "" : s; };
const defaultForm = (mode: TunnelProtocol = "tls"): TunnelForm => ({ name: "", mode, certDomain: "", entryHostIds: [], exitHostIds: [], networkType: "public", loadBalanceStrategy: "round_robin", portRangeStart: "", portRangeEnd: "", rateLimitMbps: "0", trafficMultiplier: "1" });
function exitPreviewAddr(host: any, net: TunnelNetworkType) {
  const priv = normAddr(host?.tunnelEntryIp);
  const pub = [host?.entryIp, host?.preferredIpv4, host?.ipv4, host?.preferredIpv6, host?.ipv6, host?.ip].map(normAddr).find(Boolean) || "";
  if (net === "private" && priv) return { address: priv, isPrivate: true, hasPrivateIp: true };
  if (pub) return { address: pub, isPrivate: false, hasPrivateIp: Boolean(priv) };
  return priv ? { address: priv, isPrivate: true, hasPrivateIp: true } : { address: "-", isPrivate: false, hasPrivateIp: false };
}

type TunnelLinkLatencyRow = {
  entryHostId: number; entryHostName: string; exitHostId: number; exitHostName: string;
  isPrimaryExit?: boolean; disabledByTraffic?: boolean; entryTrafficExcluded?: boolean; exitTrafficExcluded?: boolean;
  latencyMs: number | null; isTimeout?: boolean; pending?: boolean;
};
function TunnelLatencyTestAction({ tunnelId, entryHosts, exitHosts, loadBalanceStrategy, testing, disabled, onRun }: {
  tunnelId: number; entryHosts: any[]; exitHosts: any[]; loadBalanceStrategy?: string | null;
  testing: boolean; disabled: boolean; onRun: (tid: number, pair?: { entryHostId: number; exitHostId: number }) => void;
}) {
  const isMulti = entryHosts.length > 1 || exitHosts.length > 1;
  const [open, setOpen] = useState(false);
  const pickFirst = (list: any[]) => Number((list.find((h) => !!h?.isOnline && !hostTrafficExcluded(h)) ?? list[0])?.id || 0);
  const [entryId, setEntryId] = useState<number>(() => pickFirst(entryHosts));
  const [exitId, setExitId] = useState<number>(() => pickFirst(exitHosts));
  useEffect(() => { setEntryId((p) => (entryHosts.some((h) => Number(h.id) === p) ? p : pickFirst(entryHosts))); }, [entryHosts]);
  useEffect(() => { setExitId((p) => (exitHosts.some((h) => Number(h.id) === p) ? p : pickFirst(exitHosts))); }, [exitHosts]);
  if (!isMulti) {
    return (
      <Tooltip>
        <TooltipTrigger asChild>
          <span className={cn("inline-flex", disabled && "cursor-not-allowed")}>
            <Button type="button" variant="ghost" size="icon" className="h-8 w-8" aria-label={translateText("链路延迟")} disabled={disabled} onClick={() => onRun(tunnelId)}>
              <IconSwitch className="h-4 w-4" active={testing} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4" />} inactiveIcon={<PulseIcon className="h-4 w-4" />} />
            </Button>
          </span>
        </TooltipTrigger>
        <TooltipContent side="top">{translateText("链路延迟")}</TooltipContent>
      </Tooltip>
    );
  }
  const isFallback = normLb(loadBalanceStrategy) === "fallback";
  const selEntry = entryHosts.find((h) => Number(h.id) === entryId);
  const selExit = exitHosts.find((h) => Number(h.id) === exitId);
  const pairDisabled = disabled || !selEntry || !selExit || entryId === exitId || hostTrafficExcluded(selEntry) || hostTrafficExcluded(selExit);
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <Tooltip>
        <TooltipTrigger asChild>
          <span className={cn("inline-flex", disabled && "cursor-not-allowed")}>
            <PopoverTrigger asChild>
              <Button type="button" variant="ghost" size="icon" className="h-8 w-8" aria-label={translateText("链路延迟测试")} disabled={disabled}>
                <IconSwitch className="h-4 w-4" active={testing} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4" />} inactiveIcon={<PulseIcon className="h-4 w-4" />} />
              </Button>
            </PopoverTrigger>
          </span>
        </TooltipTrigger>
        <TooltipContent side="top" hidden={open}>{translateText("链路延迟测试")}</TooltipContent>
      </Tooltip>
      <PopoverContent align="end" className="w-72 space-y-3 p-3 text-xs">
        <div className="flex items-center justify-between gap-2">
          <span className="font-medium text-foreground">{translateText("链路延迟测试")}</span>
          <Button type="button" size="sm" variant="secondary" className="h-8 px-3 text-xs" disabled={disabled} onClick={() => { setOpen(false); onRun(tunnelId); }}>{translateText("测试全部链路")}</Button>
        </div>
        <div className="space-y-2 border-t border-border pt-3">
          <div className="space-y-1">
            <Label className="text-[11px] text-muted-foreground">{translateText("入口主机")}</Label>
            <Select value={entryId > 0 ? String(entryId) : ""} onValueChange={(v) => setEntryId(Number(v))}>
              <SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger>
              <SelectContent>{entryHosts.map((h) => <SelectItem key={h.id} value={String(h.id)}>{h.name}{hostTrafficExcluded(h) ? ` (${translateText("月流量达限")})` : !h.isOnline ? ` (${translateText("离线")})` : ""}</SelectItem>)}</SelectContent>
            </Select>
          </div>
          <div className="space-y-1">
            <Label className="text-[11px] text-muted-foreground">{translateText("出口主机")}</Label>
            <Select value={exitId > 0 ? String(exitId) : ""} onValueChange={(v) => setExitId(Number(v))}>
              <SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger>
              <SelectContent>{exitHosts.map((h, idx) => <SelectItem key={h.id} value={String(h.id)} className="tabular-nums">{h.name}{isFallback ? ` (${idx === 0 ? translateText("主") : translateText("备 {0}", [idx])})` : ""}{hostTrafficExcluded(h) ? ` (${translateText("月流量达限")})` : !h.isOnline ? ` (${translateText("离线")})` : ""}</SelectItem>)}</SelectContent>
            </Select>
          </div>
          <Button type="button" size="sm" className="h-8 w-full text-xs" disabled={pairDisabled} onClick={() => { setOpen(false); onRun(tunnelId, { entryHostId: entryId, exitHostId: exitId }); }}>{translateText("测试所选主机对")}</Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}
function renderLinkLatencyValue(item: TunnelLinkLatencyRow) {
  if (item.disabledByTraffic) return <Badge variant="outline" className="h-4 shrink-0 border-destructive/35 px-1 text-[10px] font-normal text-destructive">{translateText("月流量达限")}</Badge>;
  if (item.pending) return <span className="shrink-0 text-[11px] text-muted-foreground">{translateText("探测中")}</span>;
  return <LatencyRating latencyMs={item.latencyMs} isTimeout={!!item.isTimeout} emptyText={translateText("未测试")} timeoutText={translateText("超时")} icon="none" className="shrink-0" />;
}
function formatLinkLatencyLabel(item: TunnelLinkLatencyRow, multiEntry: boolean, multiExit: boolean) {
  if (multiEntry && multiExit) return `${item.entryHostName} → ${item.exitHostName}`;
  if (multiExit) return item.exitHostName;
  return item.entryHostName;
}
function TunnelsContent() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin", utils = trpc.useUtils();
  const [activeSection, setActiveSection] = useUrlTab<LinkSection>({ values: LINK_SECTIONS, defaultValue: "tunnels", queryKey: "tab", storageKey: SEC_KEY });
  const [viewMode, setViewMode] = useState<TunnelViewMode>(() => readStoredViewMode(VIEW_KEY));
  const onViewMode = (m: TunnelViewMode) => { setViewMode(m); lsSet(VIEW_KEY, m); };
  const [searchQuery, setSearchQuery] = useState(""), normSearch = searchQuery.trim();
  const pageReq = usePersistentPageRequest("justforward.tunnels.page"), prevSearch = useRef(normSearch);
  useEffect(() => { if (prevSearch.current !== normSearch) { prevSearch.current = normSearch; pageReq.setPage(1); } }, [normSearch, pageReq.setPage]);

  const [portCreateKey, setPortCreateKey] = useState(0);
  const { data: sysSettings } = trpc.system.getSettings.useQuery();
  const protoSettings = useMemo(() => normalizeForwardProtocolSettings(sysSettings?.forwardProtocols), [sysSettings?.forwardProtocols]);
  const defaultProto = useMemo<TunnelProtocol>(() => TUNNEL_PROTOCOLS.find((p) => isForwardProtocolEnabled(protoSettings, p)) ?? "tls", [protoSettings]);
  const { data: hosts = [] } = trpc.hosts.options.useQuery(undefined, { enabled: isAdmin, staleTime: 25_000 });
  const hostById = useMemo(() => buildIdMap(hosts as any[]), [hosts]);
  const pageVisible = usePageVisible();
  const refreshMs = visiblePollingInterval("slow", pageVisible);
  const sectionCounts = trpc.tunnels.sectionCounts.useQuery({ search: searchQuery }, { refetchInterval: adaptivePollingInterval(refreshMs), refetchIntervalInBackground: false, staleTime: 20_000 });
  const pageQ = trpc.tunnels.listPage.useQuery({ search: searchQuery, page: pageReq.page, pageSize: PAGE_SIZE }, { enabled: activeSection === "tunnels", refetchInterval: adaptivePollingInterval(refreshMs), refetchIntervalInBackground: false, refetchOnWindowFocus: true, staleTime: 20_000, placeholderData: (p) => p });

  const [showDialog, setShowDialog] = useState(false), [editingId, setEditingId] = useState<number | null>(null), [netTouched, setNetTouched] = useState(false);
  const [form, setForm] = useState<TunnelForm>(() => defaultForm(defaultProto));
  const [deletingTunnel, setDeletingTunnel] = useState<any | null>(null);
  const [deleteAction, setDeleteAction] = useState<"migrate" | "delete">("migrate"), [migrateToId, setMigrateToId] = useState("");
  const userPickedDelAction = useRef(false);
  const delImpactQ = trpc.tunnels.deleteImpact.useQuery({ id: Number(deletingTunnel?.id || 0) }, { enabled: isAdmin && !!deletingTunnel?.id, staleTime: 0 });
  const migOptsQ = trpc.tunnels.options.useQuery(undefined, { enabled: isAdmin && !!deletingTunnel?.id, staleTime: 10_000 });
  const migTargets = useMemo(() => deletingTunnel?.id ? ((migOptsQ.data || []) as any[]).filter((t) => Number(t.id) !== Number(deletingTunnel.id) && t.isEnabled !== false) : [], [deletingTunnel?.id, migOptsQ.data]);
  useEffect(() => { userPickedDelAction.current = false; }, [deletingTunnel?.id]);
  useEffect(() => {
    if (!deletingTunnel) { userPickedDelAction.current = false; setDeleteAction("migrate"); setMigrateToId(""); return; }
    if (migOptsQ.isLoading) return;
    if (!migTargets.length) { setDeleteAction("delete"); setMigrateToId(""); }
    else { if (!userPickedDelAction.current) setDeleteAction("migrate"); if (!migrateToId || !migTargets.some((t) => String(t.id) === migrateToId)) setMigrateToId(String(migTargets[0].id)); }
  }, [deletingTunnel, migOptsQ.isLoading, migTargets, migrateToId]);

  const invalidateAll = () => { void utils.tunnels.listPage.invalidate(); void utils.tunnels.list.invalidate(); void utils.tunnels.options.invalidate(); void utils.tunnels.sectionCounts.invalidate(); void utils.rules.list.invalidate(); void utils.rules.listPage.invalidate(); };
  const closeDialog = () => { setShowDialog(false); setEditingId(null); setNetTouched(false); setForm(defaultForm(defaultProto)); };
  const createMut = trpc.tunnels.create.useMutation({ onSuccess: () => { invalidateAll(); closeDialog(); toast.success(translateText("隧道已创建")); }, onError: (e) => toast.error(e.message || translateText("创建隧道失败")) });
  const updateMut = trpc.tunnels.update.useMutation({ onSuccess: () => { invalidateAll(); closeDialog(); toast.success(translateText("隧道已更新")); }, onError: (e) => toast.error(e.message || translateText("更新隧道失败")) });
  const toggleMut = trpc.tunnels.update.useMutation({ onSuccess: () => { invalidateAll(); toast.success(translateText("隧道状态已更新")); }, onError: (e) => toast.error(e.message || translateText("更新状态失败")) });
  const deleteMut = trpc.tunnels.delete.useMutation({
    onSuccess: (_d, v) => { invalidateAll(); setDeletingTunnel(null); toast.success(v.migrateToTunnelId ? translateText("关联规则已迁移，隧道已删除") : translateText("隧道已删除")); },
    onError: (e) => toast.error(e.message || translateText("删除隧道失败")),
  });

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
          if (row.lastTestStatus === "success" || (row.lastTestStatus !== "failed" && row.latestLatencyMs != null && !row.latestLatencyIsTimeout)) toast.success(formatTunnelTestToastMessage(row.lastTestMessage, row.latestLatencyMs != null ? translateText("隧道连通性正常（{0}ms）", [Math.round(Number(row.latestLatencyMs))]) : translateText("隧道连通性测试成功")));
          else toast.error(formatTunnelTestToastMessage(row.lastTestMessage, translateText("隧道连通性测试失败")));
          return;
        }
      } catch {}
    }
    if (testRunRef.current === runId) { invalidateAll(); setTestingId((p) => (p === tid ? null : p)); toast.info(translateText("隧道测试已下发，请稍候查看延迟结果")); }
  };
  const testMut = trpc.tunnels.test.useMutation();
  const runTest = (tid: number, pair?: { entryHostId: number; exitHostId: number }) => {
    if (testingId !== null || testMut.isPending) return;
    const runId = ++testRunRef.current; setTestingId(tid);
    testMut.mutate({ id: tid, ...(pair ? { entryHostId: pair.entryHostId, exitHostId: pair.exitHostId } : {}) }, {
      onSuccess: (res: any) => {
        if (testRunRef.current !== runId) return;
        void utils.tunnels.listPage.invalidate();
        if (isTunnelTestPendingResult(res)) { void pollTest(tid, runId); return; }
        invalidateAll(); setTestingId((p) => (p === tid ? null : p));
        if (res?.success === false || res?.status === "failed") toast.error(formatTunnelTestToastMessage(res?.message, translateText("隧道连通性测试失败")));
        else toast.success(formatTunnelTestToastMessage(res?.message, translateText("隧道连通性测试成功")));
      },
      onError: (e) => { if (testRunRef.current === runId) { setTestingId((p) => (p === tid ? null : p)); toast.error(formatTunnelTestToastMessage(e?.message, translateText("隧道测试失败"))); } },
    });
  };

  const [optOrder, setOptOrder] = useState<number[] | null>(null), reorderReq = useRef(0);
  const reorderMut = trpc.tunnels.reorder.useMutation({ onError: (e) => toast.error(e.message || translateText("排序保存失败")) });
  const items = useMemo<any[]>(() => applyOptimisticOrder((pageQ.data?.items || []) as any[], optOrder), [pageQ.data?.items, optOrder]);
  const pagination = useServerPagination(items, Number(pageQ.data?.totalItems || 0), pageReq, { pageSize: PAGE_SIZE, isReady: !pageQ.isLoading });
  const sortingOn = isAdmin && !normSearch && items.length > 1;
  const tableRef = useRef<HTMLTableElement | null>(null);
  const layout = useLocalTableLayout("justforward.tunnels.tableLayout", TUNNEL_COLS);
  const visCols = useMemo(() => (isAdmin ? layout.columns : layout.columns.filter((c) => c.id !== "actions")), [isAdmin, layout.columns]);
  const effCols = useAutoFitTableColumns({ tableRef, columns: visCols, userWidths: layout.widths, deps: [activeSection, viewMode, items, sortingOn, isAdmin, hosts] });
  const sortable = useSortableReorder({
    items, getId: (t: any) => Number(t.id), disabled: !sortingOn || pageQ.isPlaceholderData || reorderMut.isPending,
    onReorder: (next) => {
      const ids = next.map((t: any) => Number(t.id)).filter((id) => Number.isInteger(id) && id > 0), req = ++reorderReq.current;
      setOptOrder(ids);
      reorderMut.mutate({ ids, startIndex: (pagination.currentPage - 1) * pagination.pageSize }, {
        onError: () => { if (reorderReq.current === req) setOptOrder(null); },
        onSettled: async () => { await utils.tunnels.listPage.invalidate(); if (reorderReq.current === req) setOptOrder(null); },
      });
    },
  });

  const openCreate = () => { setEditingId(null); setNetTouched(false); setForm(defaultForm(defaultProto)); setShowDialog(true); };
  const openEdit = (t: any) => {
    const pick = (a: any, fb: any) => Array.isArray(a) && a.length ? a.map(Number).filter((x: number) => x > 0) : (fb ? [Number(fb)] : []);
    setEditingId(Number(t.id)); setNetTouched(true);
    setForm({ name: t.name || "", mode: normProto(t.mode, defaultProto), certDomain: t.certDomain || "", entryHostIds: pick(t.entryHostIds, t.entryHostId), exitHostIds: pick(t.exitHostIds, t.exitHostId), networkType: t.networkType === "private" ? "private" : "public", loadBalanceStrategy: normLb(t.loadBalanceStrategy), portRangeStart: t.portRangeStart != null ? String(t.portRangeStart) : "", portRangeEnd: t.portRangeEnd != null ? String(t.portRangeEnd) : "", rateLimitMbps: String(Number(t.rateLimitMbps || 0)), trafficMultiplier: formatTrafficMultiplierInput(t.trafficMultiplier) });
    setShowDialog(true);
  };
  const handleSubmit = () => {
    const name = form.name.trim(), entryHostIds = Array.from(new Set(form.entryHostIds.filter((x) => Number.isInteger(x) && x > 0))), exitHostIds = Array.from(new Set(form.exitHostIds.filter((x) => Number.isInteger(x) && x > 0)));
    if (!name || !entryHostIds.length || !exitHostIds.length) { toast.error(translateText("请填写隧道名称，并至少选择 1 台入口主机和 1 台出口主机")); return; }
    const entrySet = new Set(entryHostIds);
    if (exitHostIds.some((x) => entrySet.has(x))) { toast.error(translateText("入口主机和出口主机不能重叠")); return; }
    const pr = validatePortRangeInputs(form.portRangeStart, form.portRangeEnd); if (!pr.ok) { toast.error(pr.error); return; }
    const rm = validateRateAndMultiplier(form.rateLimitMbps, form.trafficMultiplier); if (!rm.ok) { toast.error(rm.error); return; }
    const payload = {
      name, mode: form.mode, certDomain: isRealmTunnelProtocol(form.mode) && form.mode !== "realm_tcp" ? (form.certDomain.trim() || null) : null,
      entryHostId: entryHostIds[0], exitHostId: exitHostIds[0], entryHostIds, exitHostIds, networkType: form.networkType, loadBalanceStrategy: form.loadBalanceStrategy,
      hopHostIds: [entryHostIds[0], exitHostIds[0]], entryGroupId: null, exitGroupId: null, portRangeStart: pr.start, portRangeEnd: pr.end,
      rateLimitMbps: rm.rateLimitMbps, trafficMultiplier: trafficMultiplierFromInput(rm.multInput),
      proxyProtocolReceive: false, proxyProtocolSend: false, proxyProtocolExitReceive: false, proxyProtocolExitSend: false, proxyProtocolVersion: 2 as const,
      blockHttp: false, blockSocks: false, blockTls: false,
    };
    if (editingId) updateMut.mutate({ id: editingId, ...payload }); else createMut.mutate(payload);
  };
  const confirmDelete = () => {
    if (!deletingTunnel) return;
    const rc = Number(delImpactQ.data?.forwardRuleCount || 0);
    if (rc > 0 && deleteAction === "migrate") {
      const targetId = Number(migrateToId);
      if (!Number.isInteger(targetId) || targetId <= 0) { toast.error(translateText("请选择要迁移规则的目标隧道")); return; }
      deleteMut.mutate({ id: Number(deletingTunnel.id), migrateToTunnelId: targetId }); return;
    }
    deleteMut.mutate({ id: Number(deletingTunnel.id), confirmRules: rc > 0 });
  };

  const isSaving = createMut.isPending || updateMut.isPending, ruleCount = Number(delImpactQ.data?.forwardRuleCount || 0);
  const renderActions = (t: any, vm: { entryHosts: any[]; exitHosts: any[] }, opts: { includeSwitch?: boolean; centered?: boolean } = {}) => !isAdmin ? null : (
    <div data-hit-gap-row="sm" className={opts.centered ? "inline-flex items-center justify-center gap-1" : "flex shrink-0 items-center justify-end gap-1"}>
      <TunnelLatencyTestAction tunnelId={Number(t.id)} entryHosts={vm.entryHosts} exitHosts={vm.exitHosts} loadBalanceStrategy={t.loadBalanceStrategy} testing={testingId === Number(t.id)} disabled={testingId !== null || testMut.isPending} onRun={runTest} />
      <LinkSpeedTestButton resourceType="tunnel" resourceId={t.id} name={t.name} entryHosts={vm.entryHosts} exitHosts={vm.exitHosts} loadBalanceStrategy={t.loadBalanceStrategy} />
      {opts.includeSwitch !== false && <Switch checked={t.isEnabled !== false} disabled={toggleMut.isPending} onCheckedChange={(c) => toggleMut.mutate({ id: Number(t.id), isEnabled: c })} aria-label={t.isEnabled !== false ? translateText("停用") : translateText("启用")} />}
      <Tooltip>
        <TooltipTrigger asChild>
          <Button type="button" variant="ghost" size="icon" className="h-8 w-8" aria-label={translateText("编辑隧道")} onClick={() => openEdit(t)}><PencilSimpleIcon className="h-4 w-4 shrink-0" /></Button>
        </TooltipTrigger>
        <TooltipContent side="top">{translateText("编辑隧道")}</TooltipContent>
      </Tooltip>
      <Tooltip>
        <TooltipTrigger asChild>
          <Button type="button" variant="ghost" size="icon" className="h-8 w-8 text-muted-foreground hover:bg-destructive/10 hover:text-destructive" aria-label={translateText("删除隧道")} onClick={() => setDeletingTunnel(t)}><TrashIcon className="h-4 w-4 shrink-0" /></Button>
        </TooltipTrigger>
        <TooltipContent side="top">{translateText("删除隧道")}</TooltipContent>
      </Tooltip>
    </div>
  );

  const entrySet = useMemo(() => new Set(form.entryHostIds), [form.entryHostIds]);
  const exitSet = useMemo(() => new Set(form.exitHostIds), [form.exitHostIds]);
  const selectedTunnelHosts = useMemo(() => {
    const ids = Array.from(new Set([...form.entryHostIds, ...form.exitHostIds]));
    return ids.map((id) => hostById.get(id)).filter(Boolean);
  }, [form.entryHostIds, form.exitHostIds, hostById]);
  const jfTunnelUnsupportedHosts = useMemo(() => {
    const out: Array<{ name: string; reason: string }> = [];
    for (const h of selectedTunnelHosts) {
      const tools = (h as any)?.forwardTools as Partial<Record<ForwardType, boolean>> | undefined;
      const reasons = (h as any)?.forwardToolReasons as Partial<Record<ForwardType, string>> | undefined;
      const st = tools?.justforward;
      const online = Boolean((h as any)?.isOnline);
      if (st === false || (st === undefined && online)) {
        out.push({
          name: String((h as any)?.name || `#${(h as any)?.id || ""}`),
          reason: reasons?.justforward || translateText("Agent 版本过低或内核不支持（需 Linux 5.10+、BTF 与 fq 队列）"),
        });
      }
    }
    return out;
  }, [selectedTunnelHosts]);
  const jfTunnelDisabledByHost = selectedTunnelHosts.length > 0 && jfTunnelUnsupportedHosts.length > 0;
  const jfTunnelSystemDisabled = JUSTFORWARD_TUNNEL_PROTOCOLS.every((p) => !isForwardProtocolEnabled(protoSettings, p));
  const exitPreviews = useMemo(() => form.exitHostIds.map((id) => { const h = hostById.get(id); return h ? { id, name: String(h.name || `#${id}`), ...exitPreviewAddr(h, form.networkType) } : null; }).filter((x): x is NonNullable<typeof x> => x !== null), [form.exitHostIds, form.networkType, hostById]);
  const resolveVm = (t: any) => {
    const entryHosts: any[] = Array.isArray(t.entryHosts) && t.entryHosts.length ? t.entryHosts : [hostById.get(Number(t.entryHostId)) || t.entryHost].filter(Boolean);
    const exitHosts: any[] = Array.isArray(t.exitHosts) && t.exitHosts.length ? t.exitHosts : [hostById.get(Number(t.exitHostId)) || t.exitHost].filter(Boolean);
    const proto = normProto(t.mode);
    const linkLatencies: TunnelLinkLatencyRow[] = Array.isArray(t.linkLatencies) ? t.linkLatencies : [];
    return {
      entryHosts, exitHosts, linkLatencies, engine: TUNNEL_ENGINE_LABELS[getTunnelEngineByMode(proto)], shortProto: translateText(formatTunnelProtocolShort(proto)),
      portRangeText: formatEffectivePortRange(t, entryHosts), entryLabel: entryHosts[0]?.name || tunnelEndpointName(t, "entry", hostById), exitLabel: exitHosts[0]?.name || tunnelEndpointName(t, "exit", hostById),
      hasPrivate: Array.isArray(t.effectiveDialAddresses) && t.effectiveDialAddresses.some((d: any) => d?.isPrivate),
      opStatus: resolveTunnelOperationalStatus({ isEnabled: t.isEnabled !== false, entryHosts, exitHosts, latestLatencyMs: t.latestLatencyMs, latestLatencyIsTimeout: !!t.latestLatencyIsTimeout, lastTestStatus: t.lastTestStatus }),
    };
  };
  const setExitAsPrimary = (hostId: number) => setForm((p) => ({ ...p, exitHostIds: [hostId, ...p.exitHostIds.filter((id) => id !== hostId)] }));
  const moveExitHost = (index: number, delta: -1 | 1) => setForm((p) => {
    const target = index + delta;
    if (target < 0 || target >= p.exitHostIds.length) return p;
    const next = [...p.exitHostIds];
    [next[index], next[target]] = [next[target], next[index]];
    return { ...p, exitHostIds: next };
  });
  const removeExitHost = (hostId: number) => setForm((p) => {
    const next = p.exitHostIds.filter((id) => id !== hostId);
    return { ...p, exitHostIds: next, networkType: autoNetType(p.networkType, next) };
  });
  const autoNetType = (prev: TunnelNetworkType, exitIds: number[]): TunnelNetworkType => editingId || netTouched ? prev : exitIds.some((id) => Boolean(normAddr(hostById.get(id)?.tunnelEntryIp))) ? "private" : "public";
  const renderEndpt = (list: any[], label: string) => (
    <span className="inline-flex min-w-0 items-center gap-2">
      <span className={cn("size-2 shrink-0 rounded-full", list.some((h) => h?.isOnline) ? "bg-[var(--ink-terminal)]" : "bg-destructive")} />
      <span className="min-w-0 truncate">{label}</span>
      {list.length > 1 && <Badge variant="secondary" className="h-4 shrink-0 px-1 text-[10px] font-normal tabular-nums">+{list.length - 1}</Badge>}
    </span>
  );

  return (
    <div className="space-y-4">
      <div className="pearl-page-header flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div className="min-w-0">
          <h1 className="text-balance font-heading text-[22px] font-[450] tracking-[-0.03em] text-foreground sm:text-2xl">{translateText("隧道管理")}</h1>
        </div>
        <div className="responsive-actions pearl-toolbar flex flex-wrap items-center gap-2 sm:justify-end" data-hit-gap-row="md">
          <HostViewSelect value={viewMode} onChange={onViewMode} />
          <Button variant="outline" size="sm" className="gap-2" onClick={() => { void sectionCounts.refetch(); if (activeSection === "tunnels") void pageQ.refetch(); else void utils.forwardGroups.listPage.invalidate(); }}><ArrowsClockwiseIcon className="h-4 w-4 shrink-0" /><span>{translateText("刷新")}</span></Button>
          {isAdmin && <Button size="sm" className="gap-2" onClick={() => { if (activeSection === "tunnels") openCreate(); else setPortCreateKey((v) => v + 1); }}><PlusIcon className="h-4 w-4 shrink-0" /><span>{activeSection === "tunnels" ? translateText("新建隧道转发") : translateText("新建端口转发")}</span></Button>}
        </div>
      </div>

      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <LinkSectionTabs activeSection={activeSection} onSectionChange={setActiveSection} counts={{ tunnels: sectionCounts.data?.tunnels, ports: sectionCounts.data?.ports }} />
        <div className="relative w-full sm:w-80">
          <MagnifyingGlassIcon className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <Input value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} placeholder={activeSection === "tunnels" ? translateText("搜索隧道名称 / 主机 / 协议") : translateText("搜索端口转发名称 / 主机 / 工具")} className="h-8 pl-9 text-[13px]" />
        </div>
      </div>

      {activeSection === "ports" ? (
        <ForwardGroupsContent mode="port" embedded viewMode={viewMode} onViewModeChange={onViewMode} hideHeaderActions createRequestKey={portCreateKey} searchQuery={searchQuery} />
      ) : pageQ.isLoading && items.length === 0 ? (
        <DataSectionLoading label={translateText("正在加载隧道转发列表...")} />
      ) : pageQ.isError ? (
        <QueryErrorCard message={pageQ.error?.message || translateText("加载隧道列表失败")} onRetry={() => void pageQ.refetch()} />
      ) : items.length === 0 ? (
        <EmptyStateCard icon={<GraphIcon className="h-10 w-10 text-muted-foreground/50" />} title={normSearch ? translateText("没有匹配的隧道") : translateText("暂无隧道转发")} description="" action={isAdmin && !normSearch ? <Button size="sm" className="mt-1 gap-2" onClick={openCreate}><PlusIcon className="h-4 w-4" />{translateText("新建隧道转发")}</Button> : undefined} />
      ) : viewMode === "table" ? (
        <Table floatingScrollbar ref={tableRef} className="table-fixed" style={tableLayoutStyle(effCols, sortingOn ? "40px" : undefined)}>
          <ResizableColGroup columns={effCols} prefixClass={sortingOn ? "w-10" : undefined} />
          <ResizableTableHeader columns={effCols} prefixClass={sortingOn ? "w-10 px-1" : undefined} onResize={layout.setColumnWidth} onReset={layout.resetColumnWidth} />
          <SortableReorderContext sortable={sortable} strategy="vertical">
            <TableBody>
              {items.map((t) => {
                const vm = resolveVm(t);
                const { entryHosts, exitHosts, linkLatencies, engine, shortProto, portRangeText, entryLabel, exitLabel, hasPrivate, opStatus } = vm;
                const multiEntry = entryHosts.length > 1, multiExit = exitHosts.length > 1, isMultiLink = linkLatencies.length > 1;
                const isFallback = normLb(t.loadBalanceStrategy) === "fallback";
                const routeTitle = `${entryLabel}${multiEntry ? ` +${entryHosts.length - 1}` : ""} → ${exitLabel}${multiExit ? ` +${exitHosts.length - 1}` : ""}`;
                const limitsText = `${Number(t.rateLimitMbps || 0) > 0 ? `${t.rateLimitMbps} Mbps` : translateText("不限速")} · ${formatTrafficMultiplier(t.trafficMultiplier)}`;
                return (
                  <SortableItem key={t.id} id={Number(t.id)} itemKind="row" disabled={!sortingOn}>
                    {({ itemProps, handleProps, isDragging }) => (
                      <TableRow {...itemProps} className={cn("group/sortable", isDragging && "opacity-60")}>
                        {sortingOn && <TableCell className="w-10 px-1"><SortableDragHandle dragHandleProps={handleProps} className="mx-auto h-8 w-8" /></TableCell>}
                        <TableCell className="overflow-hidden font-medium"><div className="min-w-0 truncate whitespace-nowrap" title={t.name}>{t.name}</div></TableCell>
                        <TableCell className="overflow-hidden"><div className="flex min-w-0 items-center justify-center gap-2 whitespace-nowrap text-xs" title={routeTitle}>{renderEndpt(entryHosts, entryLabel)}<ArrowRightIcon className="h-3 w-3 shrink-0 text-muted-foreground" />{renderEndpt(exitHosts, exitLabel)}</div></TableCell>
                        <TableCell className="overflow-hidden">
                          <div className="flex min-w-0 items-center justify-center gap-2 overflow-hidden py-1 whitespace-nowrap">
                            <Badge variant="secondary" className="shrink-0 text-[11px] font-medium">{engine}</Badge>
                            {!isJustForwardTunnelProtocol(t.mode) && <Badge variant="outline" className="shrink-0 font-mono text-xs">{shortProto}</Badge>}
                            <Badge variant="outline" className="shrink-0 text-[11px] font-normal">{translateText(LB_SHORT[normLb(t.loadBalanceStrategy)])}</Badge>
                            {hasPrivate && <Badge variant="outline" className="shrink-0 border-[#297a3a]/30 bg-[#297a3a]/8 text-[10px] font-normal text-[var(--ink-terminal)] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10">{translateText("内网优先")}</Badge>}
                          </div>
                        </TableCell>
                        <TableCell className="overflow-hidden font-mono text-xs text-muted-foreground tabular-nums"><span className="block min-w-0 truncate whitespace-nowrap" title={portRangeText}>{portRangeText}</span></TableCell>
                        <TableCell className="overflow-hidden text-center">
                          {isMultiLink ? (
                            <div className="mx-auto flex max-w-full flex-col gap-1 text-left text-[11px] tabular-nums">
                              {linkLatencies.slice(0, 2).map((row) => {
                                const lbl = formatLinkLatencyLabel(row, multiEntry, multiExit);
                                return <div key={`${row.entryHostId}-${row.exitHostId}`} className="flex min-w-0 items-center justify-between gap-2"><span className="min-w-0 truncate text-muted-foreground" title={lbl}>{lbl}</span>{renderLinkLatencyValue(row)}</div>;
                              })}
                              {linkLatencies.length > 2 && (
                                <Popover>
                                  <PopoverTrigger asChild><button type="button" className="inline-flex min-h-8 items-center self-start -mx-1 rounded-[4px] px-1 text-[11px] font-medium tabular-nums text-primary touch-manipulation [text-box:trim-both_cap_alphabetic] transition-[transform,color] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:underline active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 [@media(pointer:coarse)]:min-h-11">{translateText("查看全部 {0} 条链路", [linkLatencies.length])}</button></PopoverTrigger>
                                  <PopoverContent align="center" className="w-80 space-y-2 p-3 text-xs">
                                    <div className="font-medium text-foreground">{translateText("各主机链路延迟")}</div>
                                    <div className="max-h-64 divide-y divide-border overflow-y-auto tabular-nums">
                                      {linkLatencies.map((row) => (
                                        <div key={`${row.entryHostId}-${row.exitHostId}`} className="flex items-center justify-between gap-2 py-2 first:pt-0 last:pb-0">
                                          <span className="flex min-w-0 items-center gap-2 truncate"><span className="truncate">{formatLinkLatencyLabel(row, multiEntry, multiExit)}</span>{isFallback && multiExit && <Badge variant={row.isPrimaryExit ? "default" : "secondary"} className="h-4 shrink-0 px-1 text-[10px]">{row.isPrimaryExit ? translateText("主") : translateText("备")}</Badge>}</span>
                                          {renderLinkLatencyValue(row)}
                                        </div>
                                      ))}
                                    </div>
                                  </PopoverContent>
                                </Popover>
                              )}
                            </div>
                          ) : <div className="flex min-w-0 items-center justify-center whitespace-nowrap"><LatencyRating latencyMs={t.latestLatencyMs} isTimeout={!!t.latestLatencyIsTimeout} emptyText={translateText("未测试")} timeoutText={translateText("超时")} icon="none" /></div>}
                        </TableCell>
                        <TableCell className="overflow-hidden text-xs text-muted-foreground tabular-nums"><span className="block min-w-0 truncate whitespace-nowrap" title={limitsText}>{limitsText}</span></TableCell>
                        <TableCell className="overflow-hidden"><div className="flex min-w-0 items-center justify-center gap-2 overflow-hidden py-1 whitespace-nowrap" title={opStatus.title}>{t.isEnabled !== false && <Badge variant="outline" className="shrink-0 border-[#297a3a]/30 text-[var(--ink-terminal)] dark:border-[#3dd68c]/30">{translateText("已启用")}</Badge>}<Badge variant="outline" className={cn("shrink-0", operationalBadgeClass(opStatus.tone))}>{opStatus.label}</Badge></div></TableCell>
                        {isAdmin && <TableCell className="overflow-hidden whitespace-nowrap">{renderActions(t, vm, { centered: true })}</TableCell>}
                      </TableRow>
                    )}
                  </SortableItem>
                );
              })}
            </TableBody>
          </SortableReorderContext>
        </Table>
      ) : (
        <SortableReorderContext sortable={sortable}>
          <AutoAnimateContainer className="stagger-children grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
            {items.map((t) => {
              const vm = resolveVm(t);
              const { entryHosts, exitHosts, linkLatencies, engine, shortProto, portRangeText, entryLabel, exitLabel, hasPrivate, opStatus } = vm;
              const multiEntry = entryHosts.length > 1, multiExit = exitHosts.length > 1, isMultiLink = linkLatencies.length > 1;
              const isFallback = normLb(t.loadBalanceStrategy) === "fallback";
              const cardSummary = multiEntry || multiExit ? `${entryLabel}${multiEntry ? ` +${entryHosts.length - 1}` : ""} → ${exitLabel}${multiExit ? ` +${exitHosts.length - 1}` : ""}` : getTunnelCardRouteSummary(t, hostById);
              const dialByHost = new Map<number, { address: string; isPrivate: boolean }>((Array.isArray(t.effectiveDialAddresses) ? t.effectiveDialAddresses : []).filter((e: any) => Number(e?.hostId || 0) > 0 && e?.address).map((e: any) => [Number(e.hostId), { address: String(e.address), isPrivate: !!e.isPrivate }]));
              return (
                <SortableItem key={t.id} id={Number(t.id)} disabled={!sortingOn}>
                  {({ itemProps, handleProps, isDragging }) => (
                    <div {...itemProps}>
                      <Card interactive disableEnterAnimation className={cn("group/sortable h-full", isDragging && "opacity-60 [box-shadow:0_0_0_2px_color-mix(in_srgb,var(--foreground)_25%,transparent),var(--geist-shadow-elevated)]")}>
                        <CardHeader className="pb-2">
                          <div className="flex items-start justify-between gap-2">
                            <div className="flex min-w-0 items-center gap-2">
                              {sortingOn && <SortableDragHandle dragHandleProps={handleProps} />}
                              <div className="min-w-0">
                                <div className="flex items-center gap-2">
                                  <span aria-hidden="true" className={cn("size-2 shrink-0 rounded-full", t.isEnabled !== false && (opStatus.tone === "success" || opStatus.tone === "info") ? "bg-[var(--ink-terminal)]" : opStatus.tone === "danger" ? "bg-destructive" : "bg-muted-foreground/45")} />
                                  <CardTitle className="truncate text-[14px] font-[450] tracking-[-0.015em]" title={t.name}>{t.name}</CardTitle>
                                </div>
                                <div className="mt-2 flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted-foreground" title={opStatus.title}>
                                  {t.isEnabled !== false && <span className="text-[var(--ink-terminal)]">{translateText("已启用")}</span>}
                                  <Badge variant="outline" className={cn("h-5 rounded-[4px] px-2 text-[10px] font-normal", operationalBadgeClass(opStatus.tone))}>{opStatus.label}</Badge>
                                </div>
                              </div>
                            </div>
                            {isAdmin && <Switch checked={t.isEnabled !== false} disabled={toggleMut.isPending} onCheckedChange={(c) => toggleMut.mutate({ id: Number(t.id), isEnabled: c })} aria-label={t.isEnabled !== false ? translateText("停用") : translateText("启用")} className="shrink-0" />}
                          </div>
                        </CardHeader>
                        <CardContent className="space-y-3 text-xs">
                          <TunnelCardRoute summary={cardSummary} name={t.name} mode={isJustForwardTunnelProtocol(t.mode) ? engine : `${engine} · ${shortProto}`}>
                            <div className="divide-y divide-border text-xs">
                              {([{ key: "entry", title: translateText("入口主机"), list: entryHosts, addr: (h: any) => hostPrimaryIp(h) }, { key: "exit", title: translateText("出口主机"), list: exitHosts, addr: (h: any) => dialByHost.get(Number(h.id))?.address || hostPrimaryIp(h) }]).map(({ key, title, list, addr }) => (
                                <div key={key} className="space-y-2 py-3 first:pt-0">
                                  <span className="tabular-nums text-muted-foreground">{title} ({list.length})</span>
                                  <div className="space-y-1.5">{list.map((h: any, idx: number) => <div key={h.id} className="flex items-center justify-between gap-2 font-medium"><span className="inline-flex min-w-0 items-center gap-2 truncate"><HardDrivesIcon className="h-4 w-4 shrink-0 text-muted-foreground" /><span className="truncate">{h.name}</span>{key === "exit" && isFallback && list.length > 1 && <Badge variant={idx === 0 ? "default" : "secondary"} className="h-4 shrink-0 px-2 text-[10px] tabular-nums">{idx === 0 ? translateText("主") : translateText("备 {0}", [idx])}</Badge>}{hostTrafficExcluded(h) && <Badge variant="outline" className="h-4 shrink-0 border-destructive/35 px-1 text-[10px] font-normal text-destructive">{translateText("月流量达限")}</Badge>}</span><span className="shrink-0 font-mono tabular-nums text-muted-foreground">{addr(h)}</span></div>)}</div>
                                </div>
                              ))}
                              {linkLatencies.length > 0 && (
                                <div className="space-y-2 py-3 tabular-nums">
                                  <span className="tabular-nums text-muted-foreground">{translateText("各主机链路延迟")} ({linkLatencies.length})</span>
                                  <div className="space-y-1.5">{linkLatencies.map((row) => <div key={`${row.entryHostId}-${row.exitHostId}`} className="flex items-center justify-between gap-2"><span className="min-w-0 truncate font-medium">{row.entryHostName} → {row.exitHostName}</span>{renderLinkLatencyValue(row)}</div>)}</div>
                                </div>
                              )}
                              <div className="flex items-center justify-between pt-3"><span className="text-muted-foreground">{translateText("端口范围")}</span><span className="font-mono font-medium tabular-nums">{portRangeText}</span></div>
                            </div>
                          </TunnelCardRoute>
                          <div className="flex items-center justify-between text-xs"><span className="text-muted-foreground">{translateText("端口范围")}</span><span className="font-mono tabular-nums text-foreground">{portRangeText}</span></div>
                          <div className="space-y-2">
                            <div className="flex items-center justify-between text-xs"><span className="text-muted-foreground">{translateText("链路延迟")}</span><LatencyRating latencyMs={t.latestLatencyMs} isTimeout={!!t.latestLatencyIsTimeout} emptyText={translateText("未测试")} timeoutText={translateText("超时")} icon="none" /></div>
                            {isMultiLink && (
                              <div className="space-y-1 border-t border-border pt-2 text-[11px] tabular-nums">
                                {linkLatencies.slice(0, 4).map((row) => {
                                  const lbl = formatLinkLatencyLabel(row, multiEntry, multiExit);
                                  return (
                                    <div key={`${row.entryHostId}-${row.exitHostId}`} className="flex min-w-0 items-center justify-between gap-2">
                                      <span className="flex min-w-0 items-center gap-1 truncate text-muted-foreground" title={lbl}>
                                        <span className="truncate">{lbl}</span>
                                        {isFallback && multiExit && <Badge variant={row.isPrimaryExit ? "default" : "secondary"} className="h-4 shrink-0 px-1 text-[9px]">{row.isPrimaryExit ? translateText("主") : translateText("备")}</Badge>}
                                      </span>
                                      {renderLinkLatencyValue(row)}
                                    </div>
                                  );
                                })}
                                {linkLatencies.length > 4 && (
                                  <Popover>
                                    <PopoverTrigger asChild><button type="button" className="inline-flex min-h-8 items-center -mx-1 rounded-[4px] px-1 text-[11px] font-medium tabular-nums text-primary touch-manipulation [text-box:trim-both_cap_alphabetic] transition-[transform,color] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:underline active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 [@media(pointer:coarse)]:min-h-11">{translateText("查看全部 {0} 条链路", [linkLatencies.length])}</button></PopoverTrigger>
                                    <PopoverContent align="end" className="w-80 space-y-2 p-3 text-xs">
                                      <div className="font-medium text-foreground">{translateText("各主机链路延迟")}</div>
                                      <div className="max-h-64 divide-y divide-border overflow-y-auto tabular-nums">
                                        {linkLatencies.map((row) => (
                                          <div key={`${row.entryHostId}-${row.exitHostId}`} className="flex items-center justify-between gap-2 py-2 first:pt-0 last:pb-0">
                                            <span className="min-w-0 truncate">{formatLinkLatencyLabel(row, multiEntry, multiExit)}</span>
                                            {renderLinkLatencyValue(row)}
                                          </div>
                                        ))}
                                      </div>
                                    </PopoverContent>
                                  </Popover>
                                )}
                              </div>
                            )}
                          </div>
                          <div className="flex flex-wrap items-center gap-2">
                            <Badge variant="secondary" className="h-5 rounded-[4px] px-2 font-normal tabular-nums"><GaugeIcon className="h-3 w-3 shrink-0" />{Number(t.rateLimitMbps || 0) > 0 ? `${t.rateLimitMbps} Mbps` : translateText("不限速")}</Badge>
                            <Badge variant="secondary" className="h-5 rounded-[4px] px-2 font-normal tabular-nums">{translateText("倍率 ")}{formatTrafficMultiplier(t.trafficMultiplier)}</Badge>
                            <Badge variant="outline" className="h-5 rounded-[4px] px-2 text-[11px] font-normal">{translateText(LB_SHORT[normLb(t.loadBalanceStrategy)])}</Badge>
                            {hasPrivate && <Badge variant="outline" className="h-5 rounded-[4px] border-[#297a3a]/30 bg-[#297a3a]/8 px-2 text-[10px] font-normal text-[var(--ink-terminal)] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10">{translateText("内网优先")}</Badge>}
                          </div>
                          {isAdmin && <div className="flex items-center justify-end border-t border-border pt-3">{renderActions(t, vm, { includeSwitch: false })}</div>}
                        </CardContent>
                      </Card>
                    </div>
                  )}
                </SortableItem>
              );
            })}
          </AutoAnimateContainer>
        </SortableReorderContext>
      )}
      {activeSection === "tunnels" && <PersistentPagination pagination={pagination} itemName={translateText("条")} />}

      {isAdmin && (
        <Dialog open={showDialog} onOpenChange={(o) => { if (o) setShowDialog(true); else closeDialog(); }}>
          <DialogContent className="max-h-[88svh] overflow-y-auto sm:max-w-xl">
            <DialogHeader><DialogTitle>{editingId ? translateText("编辑隧道转发") : translateText("新建隧道转发")}</DialogTitle></DialogHeader>
            <div className="space-y-4 py-1">
              <div className="space-y-2"><Label>{translateText("隧道名称")}</Label><Input placeholder={translateText("例如: 沪港 TLS 专线")} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
              <div className={cn("grid gap-3", isJustForwardTunnelProtocol(form.mode) ? "sm:grid-cols-2" : "sm:grid-cols-3")}>
                <div className="space-y-2">
                  <Label>{translateText("隧道引擎")}</Label>
                  <Select value={getTunnelEngineByMode(form.mode)} onValueChange={(v) => {
                    const eng = v as TunnelEngine;
                    const cands = eng === "realm" ? REALM_TUNNEL_PROTOCOLS : eng === "justforward" ? JUSTFORWARD_TUNNEL_PROTOCOLS : GOST_TUNNEL_PROTOCOLS;
                    setForm({ ...form, mode: cands.find((p) => isForwardProtocolEnabled(protoSettings, p)) ?? cands[0] });
                  }}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="gost">GOST</SelectItem>
                      <SelectItem value="realm">Realm</SelectItem>
                      <SelectItem value="justforward" disabled={jfTunnelSystemDisabled || jfTunnelDisabledByHost}>
                        JustForward{jfTunnelSystemDisabled ? ` (${translateText("系统已禁用")})` : jfTunnelDisabledByHost ? ` (${translateText("当前主机不支持")})` : ""}
                      </SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                {!isJustForwardTunnelProtocol(form.mode) && (
                  <div className="space-y-2">
                    <Label>{translateText("转发协议")}</Label>
                    <Select value={form.mode} onValueChange={(v) => setForm({ ...form, mode: v as TunnelProtocol })}>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>{(getTunnelEngineByMode(form.mode) === "realm" ? REALM_TUNNEL_PROTOCOLS : GOST_TUNNEL_PROTOCOLS).map((p) => {
                        const dis = !isForwardProtocolEnabled(protoSettings, p);
                        return <SelectItem key={p} value={p} disabled={dis}>{translateText(FORWARD_PROTOCOL_SHORT_LABELS[p])}{dis ? ` (${translateText("系统已禁用")})` : ""}</SelectItem>;
                      })}</SelectContent>
                    </Select>
                  </div>
                )}
                <div className="space-y-2">
                  <Label>{translateText("负载策略")}</Label>
                  <Select value={form.loadBalanceStrategy} onValueChange={(v) => setForm({ ...form, loadBalanceStrategy: normLb(v) })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>{LB_OPTS.map((o) => <SelectItem key={o.value} value={o.value} textValue={translateText(LB_SHORT[o.value])}>{translateText(o.label)}</SelectItem>)}</SelectContent>
                  </Select>
                </div>
              </div>
              {isJustForwardTunnelProtocol(form.mode) && jfTunnelUnsupportedHosts.length > 0 && (
                <div role="alert" data-testid="tunnel-justforward-preflight" className="flex items-start gap-2 rounded-[4px] border border-border bg-secondary/70 bg-clip-padding p-3 text-xs leading-5 text-foreground">
                  <WarningIcon className="mt-0.5 h-4 w-4 shrink-0 text-foreground" />
                  <div className="space-y-1 font-[450]">
                    {jfTunnelUnsupportedHosts.map((h) => (
                      <p key={h.name} className="text-pretty">{translateText("所选主机不支持 {0} 转发引擎：{1}", ["JustForward", `${h.name}（${h.reason}）`])}</p>
                    ))}
                  </div>
                </div>
              )}
              {isRealmTunnelProtocol(form.mode) && form.mode !== "realm_tcp" && (
                <div className="space-y-2">
                  <Label>{translateText("伪装域名 (SNI / Host)")}</Label>
                  <Input placeholder="www.bing.com" value={form.certDomain} onChange={(e) => setForm({ ...form, certDomain: e.target.value })} />
                </div>
              )}
              <div className="space-y-2">
                <Label>{translateText("入口主机（可多选）")}</Label>
                <HostMultiSelect
                  hosts={hosts as any[]} value={form.entryHostIds}
                  onChange={(next) => { const s = new Set(next); setForm((p) => { const ex = p.exitHostIds.filter((id) => !s.has(id)); return { ...p, entryHostIds: next, exitHostIds: ex, networkType: autoNetType(p.networkType, ex) }; }); }}
                  disabledHostIds={exitSet} disabledReason={translateText("已选为出口")} placeholder={translateText("请选择至少 1 台入口主机")}
                  renderHostBadge={(h) => hostTrafficExcluded(h) ? <Badge variant="outline" className="h-4 shrink-0 border-destructive/35 px-1 text-[10px] font-normal text-destructive">{translateText("月流量达限")}</Badge> : null}
                />
              </div>
              <div className="space-y-2">
                <Label>{translateText("出口主机（可多选）")}</Label>
                <HostMultiSelect
                  hosts={hosts as any[]} value={form.exitHostIds}
                  onChange={(next) => setForm((p) => ({ ...p, exitHostIds: next, networkType: autoNetType(p.networkType, next) }))}
                  disabledHostIds={entrySet} disabledReason={translateText("已选为入口")} placeholder={translateText("请选择至少 1 台出口主机")}
                  getSelectedTag={form.loadBalanceStrategy === "fallback" ? (_id, idx) => (idx === 0 ? translateText("主") : translateText("备 {0}", [idx])) : undefined}
                  renderHostBadge={(h) => hostTrafficExcluded(h) ? <Badge variant="outline" className="h-4 shrink-0 border-destructive/35 px-1 text-[10px] font-normal text-destructive">{translateText("月流量达限")}</Badge> : null}
                />
                {form.loadBalanceStrategy === "fallback" && form.exitHostIds.length > 0 && (
                  <div className="space-y-2 text-xs">
                    <span className="font-medium text-foreground">{translateText("主备优先级顺序")}</span>
                    <div className="divide-y divide-border overflow-hidden rounded-[4px] border border-border bg-card bg-clip-padding">
                      {form.exitHostIds.map((hid, idx) => {
                        const h = hostById.get(hid);
                        const name = String(h?.name || `#${hid}`);
                        const excluded = hostTrafficExcluded(h);
                        return (
                          <div key={hid} className="flex items-center justify-between gap-2 px-3 py-2">
                            <div className="flex min-w-0 items-center gap-2">
                              <Badge variant={idx === 0 ? "default" : "secondary"} className="h-5 shrink-0 px-2 text-[11px] tabular-nums">{idx === 0 ? translateText("主出口") : translateText("备 {0}", [idx])}</Badge>
                              <span className={cn("size-2 shrink-0 rounded-full", h?.isOnline ? "bg-[var(--ink-terminal)]" : "bg-destructive/80")} />
                              <span className="truncate font-medium text-foreground" title={name}>{name}</span>
                              {excluded && <Badge variant="outline" className="h-4 shrink-0 border-destructive/35 px-1 text-[10px] font-normal text-destructive">{translateText("月流量达限")}</Badge>}
                            </div>
                            <div className="flex shrink-0 items-center gap-1" data-hit-gap-row="sm">
                              {idx > 0 && <Button type="button" variant="outline" size="sm" className="h-8 gap-1 px-2 text-xs" onClick={() => setExitAsPrimary(hid)}><StarIcon className="h-3 w-3 shrink-0" />{translateText("设为主")}</Button>}
                              <Tooltip>
                                <TooltipTrigger asChild>
                                  <span className={cn("relative inline-flex", idx === 0 ? "cursor-not-allowed" : "before:content-[''] before:absolute before:inset-y-0 before:right-full before:w-1")}>
                                    <Button type="button" variant="ghost" size="icon" className="h-8 w-8" aria-label={translateText("上移")} disabled={idx === 0} onClick={() => moveExitHost(idx, -1)}><ArrowUpIcon className="h-4 w-4 shrink-0" /></Button>
                                  </span>
                                </TooltipTrigger>
                                <TooltipContent side="top">{translateText("上移")}</TooltipContent>
                              </Tooltip>
                              <Tooltip>
                                <TooltipTrigger asChild>
                                  <span className={cn("relative inline-flex", idx === form.exitHostIds.length - 1 ? "cursor-not-allowed" : "before:content-[''] before:absolute before:inset-y-0 before:right-full before:w-1")}>
                                    <Button type="button" variant="ghost" size="icon" className="h-8 w-8" aria-label={translateText("下移")} disabled={idx === form.exitHostIds.length - 1} onClick={() => moveExitHost(idx, 1)}><ArrowDownIcon className="h-4 w-4 shrink-0" /></Button>
                                  </span>
                                </TooltipTrigger>
                                <TooltipContent side="top">{translateText("下移")}</TooltipContent>
                              </Tooltip>
                              <Tooltip>
                                <TooltipTrigger asChild>
                                  <Button type="button" variant="ghost" size="icon" className="h-8 w-8 text-muted-foreground hover:bg-destructive/10 hover:text-destructive" aria-label={translateText("移除")} onClick={() => removeExitHost(hid)}><XIcon className="h-4 w-4 shrink-0" /></Button>
                                </TooltipTrigger>
                                <TooltipContent side="top">{translateText("移除")}</TooltipContent>
                              </Tooltip>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
              {(exitPreviews.some((i) => i.hasPrivateIp) || form.networkType === "private") && (
                <div className="space-y-2">
                  <Label>{translateText("连接地址")}</Label>
                  <Select value={form.networkType} onValueChange={(v) => { setNetTouched(true); setForm((p) => ({ ...p, networkType: v === "private" ? "private" : "public" })); }}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent><SelectItem value="public">{translateText("默认入口地址")}</SelectItem><SelectItem value="private">{translateText("专用内网地址优先")}</SelectItem></SelectContent>
                  </Select>
                  {exitPreviews.length > 0 && (
                    <div className="space-y-1.5 border-t border-border pt-2 text-xs">
                      {exitPreviews.map((i) => <div key={i.id} className="flex items-center justify-between gap-2"><span className="truncate font-[450] text-foreground">{i.name}</span><span className={cn("inline-flex min-h-5 shrink-0 items-center rounded-[2px] bg-clip-padding px-2 font-mono text-[11px] tabular-nums [text-box:trim-both_cap_alphabetic]", i.isPrivate ? "border border-[#297a3a]/30 bg-[#297a3a]/8 text-[var(--ink-terminal)] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10" : "border border-border bg-secondary/60 text-muted-foreground")}>{i.isPrivate ? translateText("内网: {0}", [i.address]) : translateText("入口: {0}", [i.address])}</span></div>)}
                      {form.networkType === "private" && exitPreviews.some((i) => !i.hasPrivateIp) && <p className="text-[11px] text-pretty text-muted-foreground">{translateText("部分出口主机未配置专用内网地址，将自动回退使用默认入口地址。")}</p>}
                    </div>
                  )}
                </div>
              )}
              <PortRangeFields start={form.portRangeStart} end={form.portRangeEnd} onStart={(v) => setForm({ ...form, portRangeStart: v })} onEnd={(v) => setForm({ ...form, portRangeEnd: v })} />
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-2"><Label>{translateText("限速 (Mbps)")}</Label><Input type="number" min={0} max={1000000} className="font-mono tabular-nums" value={form.rateLimitMbps} onChange={(e) => setForm({ ...form, rateLimitMbps: e.target.value })} placeholder="0" /></div>
                <div className="space-y-2"><Label>{translateText("流量倍率")}</Label><Input type="number" step="0.01" min={0.01} max={50} className="font-mono tabular-nums" value={form.trafficMultiplier} onChange={(e) => setForm({ ...form, trafficMultiplier: e.target.value })} placeholder="1" /></div>
              </div>
            </div>
            <DialogFooter data-hit-gap-row="md">
              <Button variant="outline" onClick={closeDialog} disabled={isSaving}>{translateText("取消")}</Button>
              <Button className="gap-2" onClick={handleSubmit} disabled={isSaving || (isJustForwardTunnelProtocol(form.mode) && jfTunnelDisabledByHost)}>
                <IconSwitch className="h-4 w-4" active={isSaving} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4" />} inactiveIcon={editingId ? <CheckIcon className="h-4 w-4" /> : <PlusIcon className="h-4 w-4" />} />
                {editingId ? translateText("保存") : translateText("创建隧道")}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}

      {isAdmin && (
        <Dialog open={!!deletingTunnel} onOpenChange={(o) => { if (!o && !deleteMut.isPending) setDeletingTunnel(null); }}>
          <DialogContent className="sm:max-w-lg">
            <DialogHeader><DialogTitle>{translateText("删除隧道")}{deletingTunnel ? ` · ${deletingTunnel.name}` : ""}</DialogTitle></DialogHeader>
            {delImpactQ.isLoading ? <div className="flex items-center gap-2 py-4 text-sm text-muted-foreground"><SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" /><span>{translateText("正在检查关联规则...")}</span></div> : delImpactQ.isError ? (
              <div role="alert" className="space-y-3 rounded-[4px] border border-destructive/35 bg-destructive/5 bg-clip-padding p-3 text-sm text-destructive">
                <p className="break-words text-pretty">{translateErrorNotificationText(delImpactQ.error?.message || "获取隧道关联规则失败，请重试")}</p>
                <Button type="button" size="sm" variant="outline" disabled={delImpactQ.isFetching} onClick={() => void delImpactQ.refetch()}>{translateText("重新检查")}</Button>
              </div>
            ) : ruleCount > 0 ? (
              <div className="space-y-3 text-sm">
                <p className="rounded-[4px] border border-border bg-secondary/70 bg-clip-padding p-3 text-pretty text-foreground tabular-nums">{translateText("当前隧道关联了 {0} 条转发规则，请选择处理方式：", [ruleCount])}</p>
                <div className="space-y-2">
                  <label className={cn("flex cursor-pointer items-start gap-3 rounded-[4px] border bg-clip-padding p-3 transition-[background-color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none", deleteAction === "migrate" ? "border-transparent bg-primary/5 [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--primary)_35%,transparent)]" : "border-border bg-secondary/45", !migOptsQ.isLoading && !migTargets.length && "cursor-not-allowed opacity-55")}>
                    <input type="radio" name="tunnel-delete-rule-action" checked={deleteAction === "migrate"} disabled={!migOptsQ.isLoading && !migTargets.length} onChange={() => { userPickedDelAction.current = true; setDeleteAction("migrate"); }} className="mt-1" />
                    <div className="min-w-0 flex-1 space-y-2">
                      <div className="font-medium">{translateText("将关联规则迁移至其他隧道")}</div>
                      {(migOptsQ.isLoading || !migTargets.length) && <p className="text-xs text-pretty text-muted-foreground">{migOptsQ.isLoading ? translateText("读取中...") : translateText("当前没有其他可用的启用隧道，无法迁移。")}</p>}
                      {deleteAction === "migrate" && migTargets.length > 0 && (
                        <Select value={migrateToId} onValueChange={setMigrateToId}><SelectTrigger className="h-8 text-xs"><SelectValue placeholder={translateText("选择目标隧道")} /></SelectTrigger><SelectContent>{migTargets.map((target) => <SelectItem key={target.id} value={String(target.id)}>{target.name} ({getTunnelCardRouteSummary(target, hostById)})</SelectItem>)}</SelectContent></Select>
                      )}
                    </div>
                  </label>
                  <label className={cn("flex cursor-pointer items-start gap-3 rounded-[4px] border bg-clip-padding p-3 transition-[background-color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none", deleteAction === "delete" ? "border-transparent bg-destructive/5 [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_40%,transparent)]" : "border-border bg-secondary/45")}>
                    <input type="radio" name="tunnel-delete-rule-action" checked={deleteAction === "delete"} onChange={() => { userPickedDelAction.current = true; setDeleteAction("delete"); }} className="mt-1" />
                    <div className="min-w-0 flex-1 space-y-1"><div className="font-medium text-destructive">{translateText("连同关联规则一并删除")}</div><p className="text-xs text-pretty text-muted-foreground tabular-nums">{translateText("删除该隧道及其名下全部 {0} 条转发规则，此操作不可撤销。", [ruleCount])}</p></div>
                  </label>
                </div>
              </div>
            ) : <p className="text-sm text-pretty">{translateText("该隧道当前没有关联转发规则，确定要删除吗？")}</p>}
            <DialogFooter data-hit-gap-row="md">
              <Button variant="outline" onClick={() => setDeletingTunnel(null)} disabled={deleteMut.isPending}>{translateText("取消")}</Button>
              <Button className="gap-2" variant={ruleCount > 0 && deleteAction === "migrate" ? "default" : "destructive"} disabled={deleteMut.isPending || delImpactQ.isFetching || delImpactQ.isError || !delImpactQ.data || (ruleCount > 0 && deleteAction === "migrate" && (migOptsQ.isLoading || !migrateToId))} onClick={confirmDelete}>
                <IconSwitch className="h-4 w-4" active={deleteMut.isPending} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4" />} inactiveIcon={ruleCount > 0 && deleteAction === "migrate" ? <ArrowRightIcon className="h-4 w-4" /> : <TrashIcon className="h-4 w-4" />} />
                {ruleCount > 0 && deleteAction === "migrate" ? translateText("迁移规则并删除隧道") : translateText("确认删除")}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </div>
  );
}

export default function Tunnels() { return <DashboardLayout><TunnelsContent /></DashboardLayout>; }
