import { t as translateText } from "@/i18n";
import { translateErrorNotificationText } from "@/i18n/messages";
import { useAuth } from "@/_core/hooks/useAuth";
import AutoAnimateContainer from "@/components/AutoAnimateContainer";
import DataSectionLoading from "@/components/DataSectionLoading";
import { ForwardGroupMembers } from "@/components/ForwardGroupMembers";
import { HostMultiSelect } from "@/components/HostMultiSelect";
import HostViewSelect from "@/components/hosts/HostViewSelect";
import { PersistentPagination, usePersistentPageRequest, useServerPagination } from "@/components/PersistentPagination";
import { PortEntryRuntimeSummary } from "@/components/PortEntryRuntimeSummary";
import { SortableDragHandle, SortableItem, SortableReorderContext, useSortableReorder } from "@/components/SortableDragHandle";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableRow } from "@/components/ui/table";
import { useAutoFitTableColumns } from "@/hooks/useAutoFitTableColumns";
import { useLocalTableLayout } from "@/hooks/useLocalTableLayout";
import { usePageVisible } from "@/hooks/usePageVisible";
import { toast } from "@/lib/localizedToast";
import { operationalBadgeClass, resolvePortForwardOperationalStatus } from "@/lib/operationalStatus";
import { applyOptimisticOrder, EmptyStateCard, lsSet, PortRangeFields, QueryErrorCard, readStoredViewMode, ResizableColGroup, ResizableTableHeader, tableLayoutStyle, validateRateAndMultiplier } from "@/lib/pagePrimitives";
import { visiblePollingInterval } from "@/lib/polling";
import { formatEffectivePortRange, hostPrimaryIp, validatePortRangeInputs } from "@/lib/portRange";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { formatTrafficMultiplierInput } from "@/lib/rulePageHelpers";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";
import { buildIdMap } from "@/lib/viewModelIndex";
import { FORWARD_TYPES, FORWARD_TYPE_LABELS, isForwardProtocolEnabled, normalizeForwardProtocolSettings, type ForwardType } from "@shared/forwardTypes";
import type { TableColumn } from "@shared/tableLayout";
import { formatTrafficMultiplier, trafficMultiplierFromInput } from "@shared/trafficMultiplier";
import { ArrowsClockwiseIcon, ArrowsLeftRightIcon, GaugeIcon, HardDrivesIcon, PencilSimpleIcon, PlusIcon, SpinnerGapIcon, TrashIcon, WarningIcon } from "@phosphor-icons/react";
import { useEffect, useMemo, useRef, useState } from "react";

type ForwardGroupViewMode = "card" | "table";
type ColId = "name" | "entryHost" | "tool" | "portRange" | "limits" | "status" | "actions";
type ForwardGroupsContentProps = { mode?: "port"; embedded?: boolean; viewMode?: ForwardGroupViewMode; onViewModeChange?: (m: ForwardGroupViewMode) => void; hideHeaderActions?: boolean; createRequestKey?: number; editRequest?: { id: number; requestKey: number } | null; onEditRequestConsumed?: () => void; searchQuery?: string };
type PortForm = { name: string; remark: string; hostIds: number[]; forwardType: ForwardType; portRangeStart: string; portRangeEnd: string; rateLimitMbps: string; trafficMultiplier: string; isEnabled: boolean };

const FG_COLS: readonly TableColumn<ColId>[] = [
  { id: "name", label: "名称", width: 180, min: 96, max: 1200, autoMax: 280 },
  { id: "entryHost", label: "入口主机", width: 240, min: 112, max: 1200, autoMax: 320 },
  { id: "tool", label: "转发工具", width: 108, min: 80, max: 1200, autoMax: 160 },
  { id: "portRange", label: "端口范围", width: 130, min: 88, max: 1200, autoMax: 180 },
  { id: "limits", label: "限速 / 倍率", width: 136, min: 88, max: 1200, autoMax: 200 },
  { id: "status", label: "状态", width: 140, min: 84, max: 1200, autoMax: 180 },
  { id: "actions", label: "操作", width: 132, min: 96, max: 1200, autoMax: 200 },
];
const VIEW_KEY = "justforward.portForwards.viewMode", PAGE_SIZE = 12;
const defaultForm = (tool: ForwardType = "realm"): PortForm => ({ name: "", remark: "", hostIds: [], forwardType: tool, portRangeStart: "", portRangeEnd: "", rateLimitMbps: "0", trafficMultiplier: "1", isEnabled: true });

export function ForwardGroupsContent({ embedded = false, viewMode: ctrlView, onViewModeChange, hideHeaderActions = false, createRequestKey, editRequest, onEditRequestConsumed, searchQuery = "" }: ForwardGroupsContentProps) {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin", utils = trpc.useUtils();
  const [innerView, setInnerView] = useState<ForwardGroupViewMode>(() => readStoredViewMode(VIEW_KEY));
  const viewMode = ctrlView ?? innerView;
  const setViewMode = (m: ForwardGroupViewMode) => { setInnerView(m); lsSet(VIEW_KEY, m); onViewModeChange?.(m); };

  const normSearch = searchQuery.trim(), pageReq = usePersistentPageRequest("justforward.portForwards.page"), prevSearch = useRef(normSearch);
  useEffect(() => { if (prevSearch.current !== normSearch) { prevSearch.current = normSearch; pageReq.setPage(1); } }, [normSearch, pageReq.setPage]);

  const { data: sysSettings } = trpc.system.getSettings.useQuery();
  const protoSettings = useMemo(() => normalizeForwardProtocolSettings(sysSettings?.forwardProtocols), [sysSettings?.forwardProtocols]);
  const fallbackTool = useMemo<ForwardType>(() => FORWARD_TYPES.find((t) => isForwardProtocolEnabled(protoSettings, t)) ?? "realm", [protoSettings]);
  const { data: hosts = [] } = trpc.hosts.options.useQuery(undefined, { enabled: isAdmin, staleTime: 25_000 });
  const hostById = useMemo(() => buildIdMap(hosts as any[]), [hosts]);
  const getEntryHosts = (g: any) => Array.isArray(g?.members) ? g.members.filter((m: any) => Number(m?.hostId || 0) > 0).map((m: any) => hostById.get(Number(m.hostId)) || m.host).filter(Boolean) : [];
  const hasPending = (list: unknown): boolean => Array.isArray(list) && list.some((g: any) => g?.isEnabled !== false && resolvePortForwardOperationalStatus({ isEnabled: g?.isEnabled !== false, entryHosts: getEntryHosts(g), entryRuntime: g?.entryRuntime })?.state === "pending");

  const pageVisible = usePageVisible();
  const [hasPendingGroup, setHasPendingGroup] = useState(false);
  const fastPoll = adaptivePollingInterval(visiblePollingInterval("fast", pageVisible)), slowPoll = adaptivePollingInterval(visiblePollingInterval("slow", pageVisible));
  const pageQ = trpc.forwardGroups.listPage.useQuery({ groupMode: "port", search: searchQuery, page: pageReq.page, pageSize: PAGE_SIZE }, {
    refetchInterval: (q) => (hasPending((q.state.data as any)?.items) ? fastPoll(q) : slowPoll(q)), refetchIntervalInBackground: false, refetchOnWindowFocus: true, staleTime: hasPendingGroup ? 2_000 : 20_000, placeholderData: (p) => p,
  });
  const anyPending = useMemo(() => hasPending(pageQ.data?.items), [pageQ.data?.items, hostById]);
  useEffect(() => { setHasPendingGroup(anyPending); }, [anyPending]);

  const [showDialog, setShowDialog] = useState(false), [editingId, setEditingId] = useState<number | null>(null), [form, setForm] = useState<PortForm>(() => defaultForm(fallbackTool)), [deletingGroup, setDeletingGroup] = useState<any | null>(null);
  const preflightQ = trpc.forwardGroups.toolPreflight.useQuery({ hostIds: form.hostIds, forwardType: form.forwardType }, { enabled: showDialog && isAdmin && form.hostIds.length > 0, staleTime: 10_000, retry: false });
  const delImpactQ = trpc.forwardGroups.deleteImpact.useQuery({ id: Number(deletingGroup?.id || 0) }, { enabled: isAdmin && !!deletingGroup?.id, staleTime: 0 });
  const invalidateAll = () => { void utils.forwardGroups.listPage.invalidate(); void utils.forwardGroups.list.invalidate(); void utils.forwardGroups.options.invalidate(); void utils.tunnels.sectionCounts.invalidate(); };
  const closeDialog = () => { setShowDialog(false); setEditingId(null); setForm(defaultForm(fallbackTool)); };

  const createMut = trpc.forwardGroups.create.useMutation({ onSuccess: () => { invalidateAll(); closeDialog(); toast.success(translateText("端口转发已创建")); }, onError: (e) => toast.error(e.message || translateText("创建失败")) });
  const updateMut = trpc.forwardGroups.update.useMutation({ onSuccess: () => { invalidateAll(); closeDialog(); toast.success(translateText("端口转发已更新")); }, onError: (e) => toast.error(e.message || translateText("更新失败")) });
  const toggleMut = trpc.forwardGroups.toggle.useMutation({ onSuccess: () => { invalidateAll(); toast.success(translateText("状态已更新")); }, onError: (e) => toast.error(e.message || translateText("切换状态失败")) });
  const deleteMut = trpc.forwardGroups.delete.useMutation({ onSuccess: () => { invalidateAll(); setDeletingGroup(null); toast.success(translateText("端口转发已删除")); }, onError: (e) => toast.error(e.message || translateText("删除失败")) });
  const [optOrder, setOptOrder] = useState<number[] | null>(null), reorderReq = useRef(0);
  const reorderMut = trpc.forwardGroups.reorderGroups.useMutation({ onError: (e) => toast.error(e.message || translateText("排序保存失败")) });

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

  const items = useMemo<any[]>(() => applyOptimisticOrder((pageQ.data?.items || []) as any[], optOrder), [pageQ.data?.items, optOrder]);
  useEffect(() => { if (!isAdmin || !editRequest?.id) return; const target = items.find((g) => Number(g.id) === editRequest.id); if (target) { openEdit(target); onEditRequestConsumed?.(); } }, [editRequest, items, isAdmin]);

  const pagination = useServerPagination(items, Number(pageQ.data?.totalItems || 0), pageReq, { pageSize: PAGE_SIZE, isReady: !pageQ.isLoading });
  const sortingOn = isAdmin && !normSearch && items.length > 1;
  const tableRef = useRef<HTMLTableElement | null>(null);
  const layout = useLocalTableLayout("justforward.forwardGroups.tableLayout", FG_COLS);
  const visCols = useMemo(() => (isAdmin ? layout.columns : layout.columns.filter((c) => c.id !== "actions")), [isAdmin, layout.columns]);
  const effCols = useAutoFitTableColumns({ tableRef, columns: visCols, userWidths: layout.widths, deps: [viewMode, items, sortingOn, isAdmin, hosts] });
  const sortable = useSortableReorder({
    items, getId: (g: any) => Number(g.id), disabled: !sortingOn || pageQ.isPlaceholderData || reorderMut.isPending,
    onReorder: (next) => {
      const ids = next.map((g: any) => Number(g.id)).filter((id) => Number.isInteger(id) && id > 0), req = ++reorderReq.current;
      setOptOrder(ids);
      reorderMut.mutate({ groupMode: "port", ids, startIndex: (pagination.currentPage - 1) * pagination.pageSize }, {
        onError: () => { if (reorderReq.current === req) setOptOrder(null); },
        onSettled: async () => { await utils.forwardGroups.listPage.invalidate(); if (reorderReq.current === req) setOptOrder(null); },
      });
    },
  });

  const handleSubmit = () => {
    const name = form.name.trim(), hostIds = Array.from(new Set(form.hostIds.filter((id) => Number.isInteger(id) && id > 0)));
    if (!name) { toast.error(translateText("请填写端口转发名称")); return; }
    if (!hostIds.length) { toast.error(translateText("请至少选择 1 台入口主机")); return; }
    const pr = validatePortRangeInputs(form.portRangeStart, form.portRangeEnd); if (!pr.ok) { toast.error(pr.error); return; }
    const rm = validateRateAndMultiplier(form.rateLimitMbps, form.trafficMultiplier); if (!rm.ok) { toast.error(rm.error); return; }
    const payload = { name, remark: form.remark.trim() || null, groupMode: "port" as const, groupType: "host" as const, entryGroupId: null, protocol: "both" as const, forwardType: form.forwardType, portRangeStart: pr.start, portRangeEnd: pr.end, rateLimitMbps: rm.rateLimitMbps, trafficMultiplier: trafficMultiplierFromInput(rm.multInput), proxyProtocolReceive: false, proxyProtocolSend: false, proxyProtocolVersion: 2 as const, isEnabled: form.isEnabled, members: hostIds.map((hostId, priority) => ({ memberType: "host" as const, hostId, priority, isEnabled: true })) };
    if (editingId) updateMut.mutate({ id: editingId, ...payload }); else createMut.mutate(payload);
  };

  const isSaving = createMut.isPending || updateMut.isPending;
  const preflightWarnings = (preflightQ.data as any)?.warnings as string[] | undefined;
  const renderActions = (g: any, opts: { includeSwitch?: boolean; centered?: boolean } = {}) => !isAdmin ? null : (
    <div className={cn("flex shrink-0 items-center gap-1", opts.centered ? "justify-center" : "justify-end")}>
      {opts.includeSwitch !== false && <Switch checked={g.isEnabled !== false} disabled={toggleMut.isPending} onCheckedChange={(c) => toggleMut.mutate({ id: Number(g.id), isEnabled: c })} aria-label={g.isEnabled !== false ? translateText("停用") : translateText("启用")} />}
      <Button type="button" variant="ghost" size="icon" className="h-7 w-7" title={translateText("编辑")} aria-label={translateText("编辑")} onClick={() => openEdit(g)}><PencilSimpleIcon className="h-3.5 w-3.5" /></Button>
      <Button type="button" variant="ghost" size="icon" className="h-7 w-7 text-kumo-subtle hover:bg-kumo-danger-tint hover:text-kumo-danger" title={translateText("删除")} aria-label={translateText("删除")} onClick={() => setDeletingGroup(g)}><TrashIcon className="h-3.5 w-3.5" /></Button>
    </div>
  );
  const resolveVm = (g: any) => {
    const entryHosts = getEntryHosts(g);
    return { entryHosts, tool: String(g.forwardType || "realm"), portRangeText: formatEffectivePortRange(g, entryHosts), opStatus: resolvePortForwardOperationalStatus({ isEnabled: g.isEnabled !== false, entryHosts, entryRuntime: g.entryRuntime }) };
  };

  return (
    <div className="space-y-4">
      {!embedded && !hideHeaderActions && (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div><h1 className="text-xl font-semibold sm:text-2xl">{translateText("端口转发")}</h1><p className="mt-1 text-xs text-muted-foreground">{isAdmin ? translateText("配置单机直连端口转发节点与转发工具") : translateText("查看管理员为您分配的可用端口转发")}</p></div>
          <div className="flex items-center gap-2"><HostViewSelect value={viewMode} onChange={setViewMode} /><Button variant="outline" size="sm" onClick={() => void pageQ.refetch()}><ArrowsClockwiseIcon className="h-3.5 w-3.5" />{translateText("刷新")}</Button>{isAdmin && <Button size="sm" onClick={openCreate}><PlusIcon className="h-4 w-4" />{translateText("新建端口转发")}</Button>}</div>
        </div>
      )}
      {pageQ.isLoading && items.length === 0 ? <DataSectionLoading label={translateText("正在加载端口转发配置...")} /> : pageQ.isError ? (
        <QueryErrorCard message={pageQ.error?.message || translateText("加载失败")} onRetry={() => void pageQ.refetch()} />
      ) : items.length === 0 ? (
        <EmptyStateCard icon={<ArrowsLeftRightIcon className="h-10 w-10 text-muted-foreground/50" />} title={normSearch ? translateText("没有匹配的端口转发") : translateText("暂无端口转发")} description={normSearch ? translateText("请尝试更换搜索关键字") : isAdmin ? translateText("创建端口转发后，可在转发规则中将其作为单机直连入口使用") : translateText("管理员暂未为您分配可用的端口转发")} action={isAdmin && !normSearch ? <Button size="sm" className="mt-1 gap-1.5" onClick={openCreate}><PlusIcon className="h-4 w-4" />{translateText("新建端口转发")}</Button> : undefined} />
      ) : viewMode === "table" ? (
        <Table floatingScrollbar ref={tableRef} className="table-fixed" style={tableLayoutStyle(effCols, sortingOn ? "32px" : undefined)}>
          <ResizableColGroup columns={effCols} prefixClass={sortingOn ? "w-8" : undefined} />
          <ResizableTableHeader columns={effCols} prefixClass={sortingOn ? "w-8 px-1" : undefined} onResize={layout.setColumnWidth} onReset={layout.resetColumnWidth} />
          <SortableReorderContext sortable={sortable} strategy="vertical">
            <TableBody>
              {items.map((g) => {
                const { entryHosts, tool, portRangeText, opStatus } = resolveVm(g), primary = entryHosts[0] || null;
                const limitsText = `${Number(g.rateLimitMbps || 0) > 0 ? `${g.rateLimitMbps} Mbps` : translateText("不限速")} · ${formatTrafficMultiplier(g.trafficMultiplier)}`;
                const label = primary?.name || translateText("未绑定主机");
                const title = primary && entryHosts.length === 1 ? `${label} (${hostPrimaryIp(primary)})` : entryHosts.length > 1 ? `${label} +${entryHosts.length - 1}` : label;
                return (
                  <SortableItem key={g.id} id={Number(g.id)} itemKind="row" disabled={!sortingOn}>
                    {({ itemProps, handleProps, isDragging }) => (
                      <TableRow {...itemProps} className={cn("group/sortable", isDragging && "opacity-60")}>
                        {sortingOn && <TableCell className="w-8 px-1"><SortableDragHandle dragHandleProps={handleProps} /></TableCell>}
                        <TableCell className="overflow-hidden font-medium"><div className="min-w-0"><div className="truncate whitespace-nowrap" title={g.name}>{g.name}</div>{g.remark && <p className="truncate whitespace-nowrap text-xs text-muted-foreground" title={g.remark}>{g.remark}</p>}</div></TableCell>
                        <TableCell className="overflow-hidden"><div className="flex min-w-0 items-center justify-center gap-1.5 whitespace-nowrap text-xs" title={title}><span className={cn("h-1.5 w-1.5 shrink-0 rounded-full", entryHosts.some((h: any) => h?.isOnline) ? "bg-emerald-500" : "bg-destructive")} /><span className="min-w-0 truncate font-medium">{label}</span>{primary && entryHosts.length === 1 && <span className="shrink-0 font-mono text-muted-foreground">({hostPrimaryIp(primary)})</span>}{entryHosts.length > 1 && <Badge variant="secondary" className="h-4 shrink-0 px-1.5 text-[10px] font-normal">+{entryHosts.length - 1}</Badge>}</div></TableCell>
                        <TableCell className="overflow-hidden text-center whitespace-nowrap"><Badge variant="outline" className="font-mono text-xs">{tool}</Badge></TableCell>
                        <TableCell className="overflow-hidden font-mono text-xs text-muted-foreground tabular-nums"><span className="block min-w-0 truncate whitespace-nowrap" title={portRangeText}>{portRangeText}</span></TableCell>
                        <TableCell className="overflow-hidden text-xs text-muted-foreground tabular-nums"><span className="block min-w-0 truncate whitespace-nowrap" title={limitsText}>{limitsText}</span></TableCell>
                        <TableCell className="overflow-hidden"><div className="flex min-w-0 items-center justify-center gap-1.5 overflow-hidden whitespace-nowrap" title={opStatus.title}>{g.isEnabled !== false && <Badge variant="outline" className="shrink-0 border-emerald-500/35 text-emerald-600 dark:text-emerald-400">{translateText("已启用")}</Badge>}<Badge variant="outline" className={cn("shrink-0", operationalBadgeClass(opStatus.tone))}>{opStatus.label}</Badge></div></TableCell>
                        {isAdmin && <TableCell className="overflow-hidden whitespace-nowrap">{renderActions(g, { centered: true })}</TableCell>}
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
          <AutoAnimateContainer className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
            {items.map((g) => {
              const { entryHosts, tool, portRangeText, opStatus } = resolveVm(g);
              const members = entryHosts.map((h: any) => ({ id: h.id, label: `${h.name} (${hostPrimaryIp(h)})`, active: !!h.isOnline, icon: <HardDrivesIcon className="h-3 w-3 shrink-0" /> }));
              return (
                <SortableItem key={g.id} id={Number(g.id)} disabled={!sortingOn}>
                  {({ itemProps, handleProps, isDragging }) => (
                    <div {...itemProps}>
                      <Card interactive className={cn("group/sortable h-full border-kumo-hairline bg-kumo-base transition-colors hover:border-kumo-line", isDragging && "opacity-60 ring-2 ring-primary/40")}>
                        <CardHeader className="pb-2">
                          <div className="flex items-start justify-between gap-2">
                            <div className="flex min-w-0 items-center gap-2">
                              <span className="pearl-icon-badge h-7 w-7 text-primary"><ArrowsLeftRightIcon className="h-3.5 w-3.5" /></span>
                              {sortingOn && <SortableDragHandle dragHandleProps={handleProps} />}
                              <div className="min-w-0">
                                <CardTitle className="truncate text-sm font-semibold" title={g.name}>{g.name}</CardTitle>
                                <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground" title={opStatus.title}>{g.isEnabled !== false && <span className="text-emerald-600 dark:text-emerald-400">{translateText("已启用")}</span>}<Badge variant="outline" className={cn("h-4 rounded px-1.5 text-[10px] font-medium", operationalBadgeClass(opStatus.tone))}>{opStatus.label}</Badge></div>
                                {g.remark && <p className="mt-0.5 truncate text-xs text-muted-foreground">{g.remark}</p>}
                              </div>
                            </div>
                            {isAdmin && <Switch checked={g.isEnabled !== false} disabled={toggleMut.isPending} onCheckedChange={(c) => toggleMut.mutate({ id: Number(g.id), isEnabled: c })} aria-label={g.isEnabled !== false ? translateText("停用") : translateText("启用")} className="mt-0.5 shrink-0" />}
                          </div>
                        </CardHeader>
                        <CardContent className="space-y-3 text-xs">
                          <ForwardGroupMembers title={translateText("入口主机")} members={members}>
                            <p className="text-[11px] text-muted-foreground">{translateText("出口：同入口主机 / 规则直连目标")}</p>
                            {g.entryRuntime && <PortEntryRuntimeSummary summary={g.entryRuntime} resourceName={g.name} />}
                          </ForwardGroupMembers>
                          <div className="flex items-center justify-between text-xs"><span className="text-muted-foreground">{translateText("端口范围")}</span><span className="font-mono tabular-nums text-foreground">{portRangeText}</span></div>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge variant="outline" className="font-mono text-[11px]">{tool}</Badge>
                            <Badge variant="secondary" className="h-5 rounded px-1.5 font-normal"><GaugeIcon className="h-3 w-3" />{Number(g.rateLimitMbps || 0) > 0 ? `${g.rateLimitMbps} Mbps` : translateText("不限速")}</Badge>
                            <Badge variant="secondary" className="h-5 rounded px-1.5 font-normal">{translateText("倍率 ")}{formatTrafficMultiplier(g.trafficMultiplier)}</Badge>
                          </div>
                          {isAdmin && <div className="flex items-center justify-end border-t border-kumo-hairline pt-2">{renderActions(g, { includeSwitch: false })}</div>}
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
      <PersistentPagination pagination={pagination} itemName={translateText("项")} />

      {isAdmin && (
        <Dialog open={showDialog} onOpenChange={(o) => { if (o) setShowDialog(true); else closeDialog(); }}>
          <DialogContent className="max-h-[88svh] overflow-y-auto sm:max-w-xl">
            <DialogHeader><DialogTitle>{editingId ? translateText("编辑端口转发") : translateText("新建端口转发")}</DialogTitle><DialogDescription>{translateText("支持选择一台或多台入口主机直连目标地址的端口转发，创建后可在转发规则中使用。")}</DialogDescription></DialogHeader>
            <div className="space-y-4 py-1">
              <div className="space-y-2"><Label>{translateText("名称")}</Label><Input placeholder={translateText("例如: 香港 BGP 直连转发")} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
              <div className="space-y-2"><Label>{translateText("入口主机（可多选）")}</Label><HostMultiSelect hosts={hosts as any[]} value={form.hostIds} onChange={(next) => setForm({ ...form, hostIds: next })} placeholder={translateText("请选择至少 1 台入口主机")} /></div>
              <div className="space-y-2">
                <Label>{translateText("转发工具")}</Label>
                <Select value={form.forwardType} onValueChange={(v) => setForm({ ...form, forwardType: v as ForwardType })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>{FORWARD_TYPES.map((tool) => { const dis = !isForwardProtocolEnabled(protoSettings, tool); return <SelectItem key={tool} value={tool} disabled={dis}>{FORWARD_TYPE_LABELS[tool]}{dis ? ` (${translateText("系统已禁用")})` : ""}</SelectItem>; })}</SelectContent>
                </Select>
                {preflightWarnings && preflightWarnings.length > 0 && <div role="alert" data-testid="port-forward-tool-preflight" className="flex items-start gap-2 rounded-md border border-kumo-line bg-kumo-recessed p-3 text-xs text-kumo-default"><WarningIcon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600 dark:text-amber-400" /><div className="space-y-0.5 font-medium">{preflightWarnings.map((w, i) => <p key={i}>{w}</p>)}</div></div>}
              </div>
              <PortRangeFields start={form.portRangeStart} end={form.portRangeEnd} onStart={(v) => setForm({ ...form, portRangeStart: v })} onEnd={(v) => setForm({ ...form, portRangeEnd: v })} />
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-2"><Label>{translateText("限速 (Mbps)")}</Label><Input type="number" min={0} max={1000000} value={form.rateLimitMbps} onChange={(e) => setForm({ ...form, rateLimitMbps: e.target.value })} placeholder="0" /><p className="text-[11px] text-muted-foreground">{translateText("0 表示不限速")}</p></div>
                <div className="space-y-2"><Label>{translateText("流量倍率")}</Label><Input type="number" step="0.01" min={0.01} max={50} value={form.trafficMultiplier} onChange={(e) => setForm({ ...form, trafficMultiplier: e.target.value })} placeholder="1" /><p className="text-[11px] text-muted-foreground">{translateText("1 = 1x 原速统计")}</p></div>
              </div>
              <div className="space-y-2"><Label>{translateText("备注")} <span className="text-xs text-muted-foreground">{translateText("可选")}</span></Label><Input placeholder={translateText("可选说明")} value={form.remark} onChange={(e) => setForm({ ...form, remark: e.target.value })} /></div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={closeDialog} disabled={isSaving}>{translateText("取消")}</Button>
              <Button onClick={handleSubmit} disabled={isSaving}>{isSaving && <SpinnerGapIcon className="h-4 w-4 animate-spin" />}{editingId ? translateText("保存") : translateText("创建")}</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}

      {isAdmin && (
        <Dialog open={!!deletingGroup} onOpenChange={(o) => { if (!o && !deleteMut.isPending) setDeletingGroup(null); }}>
          <DialogContent className="sm:max-w-md">
            <DialogHeader><DialogTitle>{translateText("删除端口转发")}{deletingGroup ? ` · ${deletingGroup.name}` : ""}</DialogTitle><DialogDescription>{translateText("删除前将检查是否有关联转发规则。")}</DialogDescription></DialogHeader>
            {delImpactQ.isLoading ? <div className="flex items-center gap-2 py-3 text-sm text-muted-foreground"><SpinnerGapIcon className="h-4 w-4 animate-spin" /><span>{translateText("正在检查关联规则...")}</span></div> : delImpactQ.isError ? (
              <div role="alert" className="space-y-3 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive"><p className="break-words">{translateErrorNotificationText(delImpactQ.error?.message || "获取端口转发关联规则失败，请重试")}</p><Button type="button" size="sm" variant="outline" disabled={delImpactQ.isFetching} onClick={() => void delImpactQ.refetch()}>{translateText("重新检查")}</Button></div>
            ) : (
              <div className="space-y-2 text-sm">
                {Number(delImpactQ.data?.forwardRuleCount || 0) > 0 ? <div role="alert" className="flex items-start gap-2 rounded-md border border-kumo-line bg-kumo-recessed p-3 text-kumo-default"><WarningIcon className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" /><p className="font-medium">{translateText("当前端口转发关联了 {0} 条转发规则，确认删除将一并移除这些关联规则。", [delImpactQ.data?.forwardRuleCount])}</p></div> : <p>{translateText("确定要删除该端口转发配置吗？此操作不可撤销。")}</p>}
              </div>
            )}
            <DialogFooter>
              <Button variant="outline" onClick={() => setDeletingGroup(null)} disabled={deleteMut.isPending}>{translateText("取消")}</Button>
              <Button variant="destructive" disabled={deleteMut.isPending || delImpactQ.isFetching || delImpactQ.isError || !delImpactQ.data} onClick={() => deletingGroup && deleteMut.mutate({ id: Number(deletingGroup.id), confirmRules: Number(delImpactQ.data?.forwardRuleCount || 0) > 0 })}>{deleteMut.isPending && <SpinnerGapIcon className="h-4 w-4 animate-spin" />}{translateText("确认删除")}</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </div>
  );
}
