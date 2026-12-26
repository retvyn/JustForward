import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ArrowsLeftRightIcon, CaretRightIcon, CheckIcon, GaugeIcon, HardDrivesIcon, PencilSimpleIcon, PlusIcon, TrashIcon, WarningIcon } from "@phosphor-icons/react";
import { getFormatLocale, t } from "@/i18n";
import { useAuth } from "@/_core/hooks/useAuth";
import { HostMultiSelect } from "@/components/HostMultiSelect";
import { PersistentPagination, usePersistentPageRequest, useServerPagination } from "@/components/PersistentPagination";
import { SortableDragHandle, SortableItem, SortableReorderContext, useOptimisticSortableOrder, useSortableReorder } from "@/components/SortableDragHandle";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle, Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger, Input, Select, SelectContent, SelectItem, SelectTrigger, SelectValue, OptimisticSwitch, Table, TableBody, TableCell, TableRow } from "@/components/ui";
import { useAutoFitTableColumns } from "@/hooks/useAutoFitTableColumns";
import { useLocalTableLayout } from "@/hooks/useLocalTableLayout";
import { usePageVisible } from "@/hooks/usePageVisible";
import { toast } from "@/lib/localizedToast";
import { operationalBadgeClass, resolvePortForwardOperationalStatus } from "@/lib/operationalStatus";
import { DataSectionLoading, DeleteImpactGuard, DialogActions, EmptyStateCard, Field, findJustForwardUnsupportedHosts, PortRangeFields, QueryErrorCard, RateMultiplierFields, ResizableColGroup, ResizableTableHeader, tableLayoutStyle, TipIconButton, validateRateAndMultiplier, WithTip } from "@/lib/pagePrimitives";
import { formatEffectivePortRange, hostPrimaryIp, validatePortRangeInputs } from "@/lib/portRange";
import { adaptivePollingInterval, visiblePollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";
import { buildIdMap, formatTrafficMultiplierInput } from "@/lib/viewModelIndex";
import { FORWARD_TYPES, FORWARD_TYPE_LABELS, isForwardProtocolEnabled, normalizeForwardProtocolSettings, type ForwardType } from "@shared/forwardTypes";
import type { PortEntryRuntimeSummary as PortRuntimeSummary } from "../../../shared/diagnostics";
import type { TableColumn } from "@shared/tableLayout";
import { formatTrafficMultiplier, trafficMultiplierFromInput } from "@shared/trafficMultiplier";

type ColId = "name" | "entryHost" | "tool" | "portRange" | "limits" | "status" | "actions";
type PortForm = { name: string; remark: string; hostIds: number[]; forwardType: ForwardType; portRangeStart: string; portRangeEnd: string; rateLimitMbps: string; trafficMultiplier: string; isEnabled: boolean };
type OpStatusLike = { label: string; title?: string; tone: Parameters<typeof operationalBadgeClass>[0] };
const FG_COLS: readonly TableColumn<ColId>[] = [
  { id: "name", label: "名称", width: 180, min: 96, max: 1200, autoMax: 280 }, { id: "entryHost", label: "入口主机", width: 240, min: 112, max: 1200, autoMax: 320 },
  { id: "tool", label: "转发工具", width: 108, min: 80, max: 1200, autoMax: 160 }, { id: "portRange", label: "端口范围", width: 130, min: 88, max: 1200, autoMax: 180 },
  { id: "limits", label: "限速 / 倍率", width: 136, min: 88, max: 1200, autoMax: 200 }, { id: "status", label: "状态", width: 140, min: 84, max: 1200, autoMax: 180 },
  { id: "actions", label: "操作", width: 132, min: 96, max: 1200, autoMax: 200 },
];
const PAGE_SIZE = 12;
const defaultForm = (tool: ForwardType = "realm"): PortForm => ({ name: "", remark: "", hostIds: [], forwardType: tool, portRangeStart: "", portRangeEnd: "", rateLimitMbps: "0", trafficMultiplier: "1", isEnabled: true });
const fmtTime = (v: number | null | undefined) => (v ? new Date(v).toLocaleString(getFormatLocale(), { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "—");

export const formatLinkLimits = (rateLimitMbps: unknown, mult: unknown) => `${Number(rateLimitMbps || 0) > 0 ? `${rateLimitMbps} Mbps` : t("不限速")} · ${formatTrafficMultiplier(mult)}`;
export const LinkStatusBadges = ({ enabled, opStatus }: { enabled: boolean; opStatus: OpStatusLike }) => (
  <div className="flex min-w-0 items-center justify-center gap-2 overflow-hidden py-1 whitespace-nowrap" title={opStatus.title}>
    {enabled && <Badge variant="outline" className="shrink-0 border-[#297a3a]/30 text-[var(--ink-terminal)] dark:border-[#3dd68c]/30">{t("已启用")}</Badge>}
    <Badge variant="outline" className={cn("shrink-0", operationalBadgeClass(opStatus.tone))}>{opStatus.label}</Badge>
  </div>
);
export const LinkCardHeader = ({ name, remark, enabled, opStatus, dragHandle, toggle }: { name: string; remark?: string | null; enabled: boolean; opStatus: OpStatusLike; dragHandle?: ReactNode; toggle?: ReactNode }) => (
  <CardHeader className="pb-2">
    <div className="flex items-start justify-between gap-2">
      <div className="flex min-w-0 items-center gap-2">
        {dragHandle}
        <div className="min-w-0">
          <div className="flex items-center gap-2"><span aria-hidden="true" className={cn("size-2 shrink-0 rounded-full", enabled && (opStatus.tone === "success" || opStatus.tone === "info") ? "bg-[var(--ink-terminal)]" : opStatus.tone === "danger" ? "bg-destructive" : "bg-muted-foreground/45")} /><CardTitle className="truncate text-[14px] font-[450] tracking-[-0.015em]" title={name}>{name}</CardTitle></div>
          <div className="mt-2 flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted-foreground" title={opStatus.title}>{enabled && <span className="text-[var(--ink-terminal)]">{t("已启用")}</span>}<Badge variant="outline" className={cn("h-5 rounded-[4px] px-2 text-[10px] font-normal", operationalBadgeClass(opStatus.tone))}>{opStatus.label}</Badge></div>
          {remark && <p className="mt-1 truncate text-xs text-muted-foreground">{remark}</p>}
        </div>
      </div>
      {toggle}
    </div>
  </CardHeader>
);
export const LinkLimitBadges = ({ rateLimitMbps, mult, prefix, suffix }: { rateLimitMbps: unknown; mult: unknown; prefix?: ReactNode; suffix?: ReactNode }) => (
  <div className="flex flex-wrap items-center gap-2">
    {prefix}
    <Badge variant="secondary" className="h-5 rounded-[4px] px-2 font-normal tabular-nums"><GaugeIcon className="h-3 w-3 shrink-0" />{Number(rateLimitMbps || 0) > 0 ? `${rateLimitMbps} Mbps` : t("不限速")}</Badge>
    <Badge variant="secondary" className="h-5 rounded-[4px] px-2 font-normal tabular-nums">{t("倍率 ")}{formatTrafficMultiplier(mult)}</Badge>
    {suffix}
  </div>
);

function PortEntryRuntimeButton({ summary, resourceName }: { summary: PortRuntimeSummary; resourceName?: string }) {
  const labels = { running: t("运行正常"), degraded: t("部分运行"), offline: t("离线"), excluded: t("流量达量已排除"), pending: t("等待下发"), idle: t("暂无启用规则"), disabled: t("停用") };
  return (
    <Dialog>
      <DialogTrigger asChild><Button variant="outline" size="sm" className="h-auto w-full min-w-0 justify-between gap-2 rounded-[4px] border-border bg-card bg-clip-padding px-3 py-2 text-xs font-normal"><span className="min-w-0 truncate font-mono tabular-nums text-muted-foreground">{t("入口节点 {0}/{1}", [summary.runningHostCount, summary.expectedHostCount])}</span><span className="inline-flex shrink-0 items-center gap-1">{t("节点详情")}<CaretRightIcon className="h-3.5 w-3.5" /></span></Button></DialogTrigger>
      <DialogContent className="flex max-h-[85svh] flex-col sm:max-w-xl">
        <DialogHeader className="shrink-0 pr-8"><DialogTitle>{t("节点详情")}</DialogTitle><DialogDescription className="break-words font-mono tabular-nums [overflow-wrap:anywhere]">{resourceName && <span>{resourceName} · </span>}{t("入口节点 {0}/{1}", [summary.runningHostCount, summary.expectedHostCount])}</DialogDescription></DialogHeader>
        <div className="-mx-1 min-h-0 space-y-3 overflow-y-auto overscroll-contain px-1 py-1 text-xs [overflow-wrap:anywhere]">
          {summary.nodes.map((node) => <div key={node.memberId} className="space-y-1 rounded-[4px] border border-border bg-secondary/45 bg-clip-padding p-3">
            <div className="flex flex-wrap items-center justify-between gap-2"><span className="min-w-0 break-words font-[450]">{node.hostName || t("主机 #{0}", [node.hostId])}</span><span className={node.status === "running" ? "text-[var(--ink-terminal)]" : "text-muted-foreground"}>{node.status === "pending" && (node.runtimeErrors.length > 0 || node.syncDiagnostic) ? t("执行失败") : labels[node.status]}</span></div>
            <p className="font-mono tabular-nums text-muted-foreground">{t("运行规则 {0}/{1}", [node.runningRuleCount, node.expectedRuleCount])}</p>
            {node.unconfirmedRules?.map((r) => <p key={r.ruleId} className="font-mono tabular-nums text-muted-foreground">{r.name || t("规则 #{0}", [r.ruleId])}{r.sourcePort > 0 ? ` · :${r.sourcePort}` : ""} · {t(r.state === "not-synced" ? "规则尚未同步" : r.state === "disabled" ? "节点规则已停用" : "等待 Agent 确认运行状态")}</p>)}
            {node.syncDiagnostic && <div className="space-y-1 font-mono tabular-nums text-destructive"><p>{t("配置同步失败：{0} 条规则，尝试 {1} 次", [node.syncDiagnostic.failedRuleCount, node.syncDiagnostic.attempts])}</p><p>{t("最近失败 {0}", [fmtTime(node.syncDiagnostic.lastFailedAt)])}</p><p>{t("最早重试 {0}", [fmtTime(node.syncDiagnostic.nextRetryAt)])}</p>{node.syncDiagnostic.errors.map((e, i) => <p className="break-words" key={`${e.ruleId}:${i}`}>{t("规则 #{0}", [e.ruleId])} · {e.message}</p>)}</div>}
            {node.runtimeErrors.map((e) => <div key={e.runtimeRuleId} className="space-y-1 break-words font-mono tabular-nums text-destructive"><p>{t("规则 #{0}", [e.ruleId])} · {e.message}</p><p>{t("最近失败 {0}", [fmtTime(e.reportedAt)])}{e.consecutiveFailures ? ` · ${t("连续失败 {0} 次", [e.consecutiveFailures])}` : ""}</p><p>{e.retryNotBefore ? t("Agent 最早重试 {0}", [fmtTime(e.retryNotBefore)]) : t("等待 Agent 重试，旧版未上报具体重试时间")}</p></div>)}
          </div>)}
        </div>
        <DialogFooter className="shrink-0"><DialogClose asChild><Button variant="outline">{t("关闭")}</Button></DialogClose></DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function ForwardGroupsContent({ viewMode, createRequestKey, searchQuery = "" }: { viewMode: "card" | "table"; createRequestKey?: number; searchQuery?: string }) {
  const { user } = useAuth(), isAdmin = user?.role === "admin", utils = trpc.useUtils(), normSearch = searchQuery.trim();
  const pageReq = usePersistentPageRequest("justforward.portForwards.page"), prevSearch = useRef(normSearch);
  useEffect(() => { if (prevSearch.current !== normSearch) { prevSearch.current = normSearch; pageReq.setPage(1); } }, [normSearch, pageReq.setPage]);
  const { data: sysSettings } = trpc.system.getSettings.useQuery(), protoSettings = useMemo(() => normalizeForwardProtocolSettings(sysSettings?.forwardProtocols), [sysSettings?.forwardProtocols]);
  const fallbackTool = useMemo<ForwardType>(() => FORWARD_TYPES.find((ft) => isForwardProtocolEnabled(protoSettings, ft)) ?? "realm", [protoSettings]);
  const { data: hosts = [] } = trpc.hosts.options.useQuery(undefined, { enabled: isAdmin, staleTime: 25_000 }), hostById = useMemo(() => buildIdMap(hosts as any[]), [hosts]);
  const getEntryHosts = (g: any) => Array.isArray(g?.members) ? g.members.filter((m: any) => Number(m?.hostId || 0) > 0).map((m: any) => hostById.get(Number(m.hostId)) || m.host).filter(Boolean) : [];
  const hasPending = (list: unknown) => Array.isArray(list) && list.some((g: any) => g?.isEnabled !== false && resolvePortForwardOperationalStatus({ isEnabled: g?.isEnabled !== false, entryHosts: getEntryHosts(g), entryRuntime: g?.entryRuntime })?.state === "pending");
  const pageVisible = usePageVisible(), fastPoll = adaptivePollingInterval(visiblePollingInterval("fast", pageVisible)), slowPoll = adaptivePollingInterval(visiblePollingInterval("slow", pageVisible));
  const pageQ = trpc.forwardGroups.listPage.useQuery({ groupMode: "port", search: searchQuery, page: pageReq.page, pageSize: PAGE_SIZE }, { refetchInterval: (q) => (hasPending((q.state.data as any)?.items) ? fastPoll(q) : slowPoll(q)), refetchIntervalInBackground: false, refetchOnWindowFocus: true, staleTime: 2_000, placeholderData: (p) => p });
  const [showDialog, setShowDialog] = useState(false), [editingId, setEditingId] = useState<number | null>(null), [form, setForm] = useState<PortForm>(() => defaultForm(fallbackTool)), [deletingGroup, setDeletingGroup] = useState<any | null>(null);
  const selectedEntryHosts = useMemo(() => form.hostIds.map((id) => hostById.get(id)).filter(Boolean), [form.hostIds, hostById]);
  const jfUnsupported = useMemo(() => findJustForwardUnsupportedHosts(selectedEntryHosts), [selectedEntryHosts]), jfDisabledByHost = selectedEntryHosts.length > 0 && jfUnsupported.length > 0;
  const preflightQ = trpc.forwardGroups.toolPreflight.useQuery({ hostIds: form.hostIds, forwardType: form.forwardType }, { enabled: showDialog && isAdmin && form.hostIds.length > 0, staleTime: 10_000, retry: false });
  const delImpactQ = trpc.forwardGroups.deleteImpact.useQuery({ id: Number(deletingGroup?.id || 0) }, { enabled: isAdmin && !!deletingGroup?.id, staleTime: 0 });
  const invalidateAll = () => { void utils.forwardGroups.listPage.invalidate(); void utils.forwardGroups.list.invalidate(); void utils.forwardGroups.options.invalidate(); void utils.tunnels.sectionCounts.invalidate(); };
  const closeDialog = () => { setShowDialog(false); setEditingId(null); setForm(defaultForm(fallbackTool)); };
  const createMut = trpc.forwardGroups.create.useMutation({ onSuccess: () => { invalidateAll(); closeDialog(); toast.success(t("端口转发已创建")); }, onError: (e) => toast.error(e.message || t("创建失败")) });
  const updateMut = trpc.forwardGroups.update.useMutation({ onSuccess: () => { invalidateAll(); closeDialog(); toast.success(t("端口转发已更新")); }, onError: (e) => toast.error(e.message || t("更新失败")) });
  const toggleMut = trpc.forwardGroups.toggle.useMutation({ onSuccess: () => invalidateAll() });
  const deleteMut = trpc.forwardGroups.delete.useMutation({ onSuccess: () => { invalidateAll(); setDeletingGroup(null); toast.success(t("端口转发已删除")); }, onError: (e) => toast.error(e.message || t("删除失败")) });
  const reorderMut = trpc.forwardGroups.reorderGroups.useMutation({ onError: (e) => toast.error(e.message || t("排序保存失败")) });
  const openCreate = () => { setEditingId(null); setForm(defaultForm(fallbackTool)); setShowDialog(true); };
  const openEdit = (g: any) => {
    const ids = Array.isArray(g.members) ? Array.from(new Set<number>(g.members.map((m: any) => Number(m?.hostId || 0)).filter((id: number) => Number.isInteger(id) && id > 0))) : [];
    const rawTool = String(g.forwardType || fallbackTool).toLowerCase() as ForwardType;
    setEditingId(Number(g.id));
    setForm({ name: g.name || "", remark: g.remark || "", hostIds: ids, forwardType: (FORWARD_TYPES as readonly string[]).includes(rawTool) ? rawTool : fallbackTool, portRangeStart: g.portRangeStart != null ? String(g.portRangeStart) : "", portRangeEnd: g.portRangeEnd != null ? String(g.portRangeEnd) : "", rateLimitMbps: String(Number(g.rateLimitMbps || 0)), trafficMultiplier: formatTrafficMultiplierInput(g.trafficMultiplier), isEnabled: g.isEnabled !== false });
    setShowDialog(true);
  };
  const lastCreateKey = useRef<number | undefined>(createRequestKey);
  useEffect(() => { if (isAdmin && createRequestKey && createRequestKey !== lastCreateKey.current) { lastCreateKey.current = createRequestKey; openCreate(); } }, [createRequestKey, isAdmin]);
  const order = useOptimisticSortableOrder({ items: (pageQ.data?.items || []) as any[], getId: (g: any) => Number(g.id) });
  const items = order.items, pagination = useServerPagination(items, Number(pageQ.data?.totalItems || 0), pageReq, { pageSize: PAGE_SIZE, isReady: !pageQ.isLoading });
  const sortingOn = isAdmin && !normSearch && items.length > 1, tableRef = useRef<HTMLTableElement | null>(null);
  const layout = useLocalTableLayout("justforward.forwardGroups.tableLayout", FG_COLS);
  const visCols = useMemo(() => (isAdmin ? layout.columns : layout.columns.filter((c) => c.id !== "actions")), [isAdmin, layout.columns]);
  const effCols = useAutoFitTableColumns({ tableRef, columns: visCols, userWidths: layout.widths, deps: [viewMode, items, sortingOn, isAdmin, hosts] });
  const sortable = useSortableReorder({
    items, getId: (g: any) => Number(g.id), disabled: !sortingOn || pageQ.isPlaceholderData || reorderMut.isPending,
    onReorder: (next) => {
      const ids = next.map((g: any) => Number(g.id)).filter((id) => Number.isInteger(id) && id > 0), req = order.begin(next);
      reorderMut.mutate({ groupMode: "port", ids, startIndex: (pagination.currentPage - 1) * pagination.pageSize }, { onError: () => order.release(req), onSettled: () => order.resync(req, () => utils.forwardGroups.listPage.invalidate()) });
    },
  });
  const handleSubmit = () => {
    const name = form.name.trim(), hostIds = Array.from(new Set(form.hostIds.filter((id) => Number.isInteger(id) && id > 0)));
    if (!name) return void toast.error(t("请填写端口转发名称"));
    if (!hostIds.length) return void toast.error(t("请至少选择 1 台入口主机"));
    const pr = validatePortRangeInputs(form.portRangeStart, form.portRangeEnd); if (!pr.ok) return void toast.error(pr.error);
    const rm = validateRateAndMultiplier(form.rateLimitMbps, form.trafficMultiplier); if (!rm.ok) return void toast.error(rm.error);
    const payload = { name, remark: form.remark.trim() || null, groupMode: "port" as const, groupType: "host" as const, entryGroupId: null, protocol: "both" as const, forwardType: form.forwardType, justforwardTcpMode: "tc_l4" as const, portRangeStart: pr.start, portRangeEnd: pr.end, rateLimitMbps: rm.rateLimitMbps, trafficMultiplier: trafficMultiplierFromInput(rm.multInput), proxyProtocolReceive: false, proxyProtocolSend: false, proxyProtocolVersion: 2 as const, isEnabled: form.isEnabled, members: hostIds.map((hostId, priority) => ({ memberType: "host" as const, hostId, priority, isEnabled: true })) };
    editingId ? updateMut.mutate({ id: editingId, ...payload }) : createMut.mutate(payload);
  };
  const isSaving = createMut.isPending || updateMut.isPending;
  const preflightWarnings = useMemo(() => {
    const seen = new Set<string>(), out: string[] = [], toolLabel = FORWARD_TYPE_LABELS[form.forwardType] || form.forwardType;
    const add = (m: string) => { if (m && !seen.has(m)) { seen.add(m); out.push(m); } };
    for (const row of Array.isArray(preflightQ.data) ? preflightQ.data : []) {
      if (row?.status !== "missing") continue;
      const d = row.reason ? `${row.hostName || `#${row.hostId || ""}`}（${row.reason}）` : String(row.hostName || `#${row.hostId || ""}`);
      add(t(form.forwardType === "justforward" ? "所选入口不支持 {0} 转发引擎：{1}" : "所选入口缺少转发工具 {0}：{1}", [toolLabel, d]));
    }
    if (form.forwardType === "justforward" && !out.length) for (const h of jfUnsupported) add(t("所选入口不支持 {0} 转发引擎：{1}", [toolLabel, h.reason ? `${h.name}（${h.reason}）` : h.name]));
    return out;
  }, [preflightQ.data, form.forwardType, jfUnsupported]);
  const renderToggle = (g: any, cls?: string) => <OptimisticSwitch checked={g.isEnabled !== false} onCheckedChangeAsync={(c) => toggleMut.mutateAsync({ id: Number(g.id), isEnabled: c })} onToggleSuccess={() => toast.success(t("状态已更新"))} onToggleError={(e) => toast.error(e instanceof Error ? e.message : t("切换状态失败"))} aria-label={t(g.isEnabled !== false ? "停用" : "启用")} className={cls} />;
  const renderActions = (g: any, opts: { includeSwitch?: boolean; centered?: boolean } = {}) => !isAdmin ? null : (
    <div data-hit-gap-row="sm" className={cn("flex shrink-0 items-center gap-1", opts.centered ? "justify-center" : "justify-end")}>
      {opts.includeSwitch !== false && renderToggle(g)}
      <TipIconButton label={t("编辑")} icon={<PencilSimpleIcon className="h-4 w-4 shrink-0" />} onClick={() => openEdit(g)} />
      <TipIconButton label={t("删除")} icon={<TrashIcon className="h-4 w-4 shrink-0" />} className="h-8 w-8 text-muted-foreground hover:bg-destructive/10 hover:text-destructive" onClick={() => setDeletingGroup(g)} />
    </div>
  );
  const resolveVm = (g: any) => { const entryHosts = getEntryHosts(g), tk = String(g.forwardType || "realm"); return { entryHosts, tool: FORWARD_TYPE_LABELS[tk as ForwardType] || tk, portRangeText: formatEffectivePortRange(g, entryHosts), opStatus: resolvePortForwardOperationalStatus({ isEnabled: g.isEnabled !== false, entryHosts, entryRuntime: g.entryRuntime }) }; };
  return (
    <div className="space-y-4">
      {pageQ.isLoading && !items.length ? <DataSectionLoading label={t("正在加载端口转发配置...")} /> : pageQ.isError ? <QueryErrorCard message={pageQ.error?.message || t("加载失败")} onRetry={() => void pageQ.refetch()} /> : !items.length ? (
        <EmptyStateCard icon={<ArrowsLeftRightIcon className="h-10 w-10 text-muted-foreground/50" />} title={t(normSearch ? "没有匹配的端口转发" : "暂无端口转发")} action={isAdmin && !normSearch ? <Button size="sm" className="mt-1 gap-2" onClick={openCreate}><PlusIcon className="h-4 w-4" />{t("新建端口转发")}</Button> : undefined} />
      ) : viewMode === "table" ? (
        <Table ref={tableRef} className="table-fixed" style={tableLayoutStyle(effCols, sortingOn ? "40px" : undefined)}>
          <ResizableColGroup columns={effCols} prefixClass={sortingOn ? "w-10" : undefined} />
          <ResizableTableHeader columns={effCols} prefixClass={sortingOn ? "w-10 px-1" : undefined} onResize={layout.setColumnWidth} onReset={layout.resetColumnWidth} />
          <SortableReorderContext sortable={sortable} strategy="vertical">
            <TableBody>{items.map((g) => {
              const { entryHosts, tool, portRangeText, opStatus } = resolveVm(g), primary = entryHosts[0] || null, limitsText = formatLinkLimits(g.rateLimitMbps, g.trafficMultiplier);
              const label = primary?.name || t("未绑定主机"), title = primary && entryHosts.length === 1 ? `${label} (${hostPrimaryIp(primary)})` : entryHosts.length > 1 ? `${label} +${entryHosts.length - 1}` : label;
              return (
                <SortableItem key={g.id} id={Number(g.id)} itemKind="row" disabled={!sortingOn}>{({ itemProps, handleProps, isDragging }) => (
                  <TableRow {...itemProps} className={cn("group/sortable", isDragging && "opacity-60")}>
                    {sortingOn && <TableCell className="w-10 px-1"><SortableDragHandle dragHandleProps={handleProps} className="mx-auto h-8 w-8" /></TableCell>}
                    <TableCell className="overflow-hidden font-medium"><div className="min-w-0"><div className="truncate whitespace-nowrap" title={g.name}>{g.name}</div>{g.remark && <p className="truncate whitespace-nowrap text-xs text-muted-foreground" title={g.remark}>{g.remark}</p>}</div></TableCell>
                    <TableCell className="overflow-hidden"><div className="flex min-w-0 items-center justify-center gap-2 whitespace-nowrap text-xs" title={title}><span className={cn("size-2 shrink-0 rounded-full", entryHosts.some((h: any) => h?.isOnline) ? "bg-[var(--ink-terminal)]" : "bg-destructive")} /><span className="min-w-0 truncate font-[450]">{label}</span>{primary && entryHosts.length === 1 && <span className="shrink-0 font-mono tabular-nums text-muted-foreground">({hostPrimaryIp(primary)})</span>}{entryHosts.length > 1 && <Badge variant="secondary" className="h-4 shrink-0 px-2 text-[10px] font-normal tabular-nums">+{entryHosts.length - 1}</Badge>}</div></TableCell>
                    <TableCell className="overflow-hidden text-center whitespace-nowrap"><Badge variant="outline" className="font-mono text-xs">{tool}</Badge></TableCell>
                    <TableCell className="overflow-hidden font-mono text-xs text-muted-foreground tabular-nums"><span className="block min-w-0 truncate whitespace-nowrap" title={portRangeText}>{portRangeText}</span></TableCell>
                    <TableCell className="overflow-hidden text-xs text-muted-foreground tabular-nums"><span className="block min-w-0 truncate whitespace-nowrap" title={limitsText}>{limitsText}</span></TableCell>
                    <TableCell className="overflow-hidden"><LinkStatusBadges enabled={g.isEnabled !== false} opStatus={opStatus} /></TableCell>
                    {isAdmin && <TableCell className="overflow-hidden whitespace-nowrap">{renderActions(g, { centered: true })}</TableCell>}
                  </TableRow>
                )}</SortableItem>
              );
            })}</TableBody>
          </SortableReorderContext>
        </Table>
      ) : (
        <SortableReorderContext sortable={sortable}>
          <div className="stagger-children grid gap-4 sm:grid-cols-2 xl:grid-cols-3">{items.map((g) => {
            const { entryHosts, tool, portRangeText, opStatus } = resolveVm(g);
            return (
              <SortableItem key={g.id} id={Number(g.id)} disabled={!sortingOn}>{({ itemProps, handleProps, isDragging }) => (
                <div {...itemProps}>
                  <Card interactive disableEnterAnimation className={cn("group/sortable h-full", isDragging && "opacity-60 [box-shadow:0_0_0_2px_color-mix(in_srgb,var(--foreground)_25%,transparent),var(--geist-shadow-elevated)]")}>
                    <LinkCardHeader name={g.name} remark={g.remark} enabled={g.isEnabled !== false} opStatus={opStatus} dragHandle={sortingOn ? <SortableDragHandle dragHandleProps={handleProps} /> : undefined} toggle={isAdmin ? renderToggle(g, "shrink-0") : undefined} />
                    <CardContent className="space-y-3 text-xs">
                      <div className="min-w-0 space-y-2 border-t border-border pt-3">
                        <span className="block font-mono text-[11px] uppercase tracking-[0.06em] text-muted-foreground">{t("入口主机")}</span>
                        <div className="flex min-w-0 flex-wrap gap-1">
                          {entryHosts.map((h: any) => <span key={h.id} className={`inline-flex min-h-5 max-w-full items-center gap-1 rounded-[4px] border bg-clip-padding px-2 py-0 font-mono text-[11px] tabular-nums ${h.isOnline ? "border-[#297a3a]/30 bg-[#297a3a]/8 text-[var(--ink-terminal)] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10" : "border-border bg-card text-muted-foreground"}`}><HardDrivesIcon className="h-3 w-3 shrink-0" /><span className="truncate">{`${h.name} (${hostPrimaryIp(h)})`}</span></span>)}
                          {!entryHosts.length && <span className="text-xs text-muted-foreground">{t("暂无成员")}</span>}
                        </div>
                        {g.entryRuntime && <PortEntryRuntimeButton summary={g.entryRuntime} resourceName={g.name} />}
                      </div>
                      <div className="flex items-center justify-between text-xs"><span className="text-muted-foreground">{t("端口范围")}</span><span className="font-mono tabular-nums text-foreground">{portRangeText}</span></div>
                      <LinkLimitBadges rateLimitMbps={g.rateLimitMbps} mult={g.trafficMultiplier} prefix={<Badge variant="outline" className="font-mono text-[11px]">{tool}</Badge>} />
                      {isAdmin && <div className="flex items-center justify-end border-t border-border pt-3">{renderActions(g, { includeSwitch: false })}</div>}
                    </CardContent>
                  </Card>
                </div>
              )}</SortableItem>
            );
          })}</div>
        </SortableReorderContext>
      )}
      <PersistentPagination pagination={pagination} itemName={t("项")} />
      {isAdmin && (
        <Dialog open={showDialog} onOpenChange={(o) => { if (o) setShowDialog(true); else closeDialog(); }}>
          <DialogContent className="max-h-[88svh] overflow-y-auto sm:max-w-xl">
            <DialogHeader><DialogTitle>{t(editingId ? "编辑端口转发" : "新建端口转发")}</DialogTitle></DialogHeader>
            <div className="space-y-4 py-1">
              <Field label={t("名称")}><Input placeholder={t("例如: 香港 BGP 直连转发")} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></Field>
              <Field label={t("入口主机（可多选）")}><HostMultiSelect hosts={hosts as any[]} value={form.hostIds} onChange={(hostIds) => setForm({ ...form, hostIds })} placeholder={t("请选择至少 1 台入口主机")} /></Field>
              <Field label={t("转发工具")}>
                <Select value={form.forwardType} onValueChange={(v) => setForm({ ...form, forwardType: v as ForwardType })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>{FORWARD_TYPES.map((tool) => { const sysDis = !isForwardProtocolEnabled(protoSettings, tool), hostDis = tool === "justforward" && jfDisabledByHost; return <SelectItem key={tool} value={tool} disabled={sysDis || hostDis}>{FORWARD_TYPE_LABELS[tool]}{sysDis ? ` (${t("系统已禁用")})` : hostDis ? ` (${t("当前主机不支持")})` : ""}</SelectItem>; })}</SelectContent>
                </Select>
                {jfDisabledByHost && form.forwardType !== "justforward" && <WithTip tip={jfUnsupported.map((h) => <p key={h.name}>{h.name}: {h.reason}</p>)} contentClassName="max-w-80 space-y-1 text-pretty text-xs"><p tabIndex={0} className="inline-flex items-center gap-1 text-[11px] text-muted-foreground"><WarningIcon className="h-3.5 w-3.5 shrink-0" /><span>{t("JustForward 已禁用：{0} 不支持", [jfUnsupported.map((h) => h.name).join("、")])}</span></p></WithTip>}
                {preflightWarnings.length > 0 && <div role="alert" data-testid="port-forward-tool-preflight" className="flex items-start gap-2 rounded-[4px] border border-border bg-secondary/70 bg-clip-padding p-3 text-xs leading-5 text-foreground"><WarningIcon className="mt-0.5 h-4 w-4 shrink-0 text-foreground" /><div className="space-y-1 font-[450]">{preflightWarnings.map((w, i) => <p key={i} className="text-pretty">{w}</p>)}</div></div>}
              </Field>
              <PortRangeFields start={form.portRangeStart} end={form.portRangeEnd} onStart={(portRangeStart) => setForm({ ...form, portRangeStart })} onEnd={(portRangeEnd) => setForm({ ...form, portRangeEnd })} />
              <RateMultiplierFields rate={form.rateLimitMbps} mult={form.trafficMultiplier} onRate={(rateLimitMbps) => setForm({ ...form, rateLimitMbps })} onMult={(trafficMultiplier) => setForm({ ...form, trafficMultiplier })} />
              <Field label={t("备注")}><Input placeholder={t("可选说明")} value={form.remark} onChange={(e) => setForm({ ...form, remark: e.target.value })} /></Field>
            </div>
            <DialogActions onCancel={closeDialog} onSubmit={handleSubmit} cancelDisabled={isSaving} pending={isSaving} submitIcon={editingId ? <CheckIcon className="h-4 w-4" /> : <PlusIcon className="h-4 w-4" />} submitDisabled={isSaving || (form.forwardType === "justforward" && jfDisabledByHost)} submitLabel={t(editingId ? "保存" : "创建")} />
          </DialogContent>
        </Dialog>
      )}
      {isAdmin && (
        <Dialog open={!!deletingGroup} onOpenChange={(o) => { if (!o && !deleteMut.isPending) setDeletingGroup(null); }}>
          <DialogContent className="sm:max-w-md">
            <DialogHeader><DialogTitle>{t("删除端口转发")}{deletingGroup ? ` · ${deletingGroup.name}` : ""}</DialogTitle></DialogHeader>
            <DeleteImpactGuard isLoading={delImpactQ.isLoading} isError={delImpactQ.isError} isFetching={delImpactQ.isFetching} errorMessage={delImpactQ.error?.message} fallbackError="获取端口转发关联规则失败，请重试" onRetry={() => void delImpactQ.refetch()}>
              <div className="space-y-2 text-sm">{Number(delImpactQ.data?.forwardRuleCount || 0) > 0 ? <div role="alert" className="flex items-start gap-2 rounded-[4px] border border-border bg-secondary/70 bg-clip-padding p-3 leading-5 text-foreground"><WarningIcon className="mt-0.5 h-4 w-4 shrink-0 text-foreground" /><p className="font-[450] text-pretty tabular-nums">{t("当前端口转发关联了 {0} 条转发规则，确认删除将一并移除这些关联规则。", [delImpactQ.data?.forwardRuleCount])}</p></div> : <p className="text-pretty">{t("确定要删除该端口转发配置吗？此操作不可撤销。")}</p>}</div>
            </DeleteImpactGuard>
            <DialogActions onCancel={() => setDeletingGroup(null)} onSubmit={() => deletingGroup && deleteMut.mutate({ id: Number(deletingGroup.id), confirmRules: Number(delImpactQ.data?.forwardRuleCount || 0) > 0 })} cancelDisabled={deleteMut.isPending} pending={deleteMut.isPending} submitVariant="destructive" submitIcon={<TrashIcon className="h-4 w-4" />} submitDisabled={deleteMut.isPending || delImpactQ.isFetching || delImpactQ.isError || !delImpactQ.data} submitLabel={t("确认删除")} />
          </DialogContent>
        </Dialog>
      )}
    </div>
  );
}
