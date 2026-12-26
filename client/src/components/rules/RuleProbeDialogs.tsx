import { Fragment, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ArrowRightIcon, GitBranchIcon, PulseIcon } from "@phosphor-icons/react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip as RTooltip, XAxis, YAxis } from "recharts";
import { getFormatLocale, t, useLanguage } from "@/i18n";
import { forwardGroupSelfTestSource } from "@shared/forwardGroup";
import { DEFAULT_LATENCY_TIME_RANGE_HOURS, LatencyHistoryDayStrip, LatencyHistoryTodayButton, latencyTimeRangeLabel, LatencyTimeRangeSelect, useLatencyHistoryDays, type LatencyTimeRangeHours } from "@/components/LatencyHistoryDays";
import { extractLinkTestFailureReason, LinkTestProbeView, parseLinkTestMessage, type LinkTestPlannedSegment } from "@/components/LinkTestLatencySummary";
import { useMotionEnabled } from "@/components/MotionPolicy";
import { Badge, Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, Label, Skeleton, Switch } from "@/components/ui";
import { applyLatencyPeakCut, clipLatencyForChart, getLatencyStabilityStats, getLatencyYAxisMax, getLatencyYAxisTicks, normalizeLatencyProbeCounts, shouldWaitForFreshLatencySeries } from "@/lib/latencyChart";
import { addNodeMetaAliases, targetGeoNodeMeta } from "@/lib/linkTestNodeMeta";
import { toast } from "@/lib/localizedToast";
import { CHART_AXIS, SpinButton } from "@/lib/pagePrimitives";
import { adaptivePollingInterval, pollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";

type ChainedRouteHopItem = { ruleId: number; ruleName: string; routeType: "tunnel" | "port" | "chain" | "group"; sourcePort: number; targetIp: string; targetPort: number };
type TcpingChartPoint = { label: string; fullLabel: string; latency: number; chartLatency: number; isTimeout: boolean; probeCount?: number | null; probeSuccesses?: number | null; minLatencyMs?: number | null; maxLatencyMs?: number | null };
type HopEdge = { from: string; to: string; fromHostId?: number | null; toHostId?: number | null; hopIndex?: number | null; hopCount?: number | null };

const animatedKeys = new Set<number>(), pad2 = (n: number) => String(n).padStart(2, "0");
const fmtTime = (s: string | Date) => { const d = new Date(s); return `${pad2(d.getMonth() + 1)}/${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`; };
const fmtMs = (v: number | null) => (v === null ? "--" : `${v} ms`);
const VAL_CLS = "break-words text-xs font-semibold tabular-nums sm:text-sm";
const routeTypeLabel = (rt: ChainedRouteHopItem["routeType"]) => t(rt === "tunnel" ? "隧道转发" : rt === "chain" ? "转发链" : rt === "group" ? "转发组" : "端口转发");

function formatChainedTooltipLines(payload: any): string[] {
  if (!payload) return [];
  if (Array.isArray(payload.items) && payload.items.length > 0) {
    return payload.items.map((i: any) => {
      const l = routeTypeLabel(i.routeType);
      return i.kind === "same-virtual" ? t("{0} · {1} :{2} → {3}", [i.hostLabel || "", l, i.sourcePort, i.targetAddr]) : t(i.kind === "same-dnat" ? "本机串联 {0}：{1} (:{2} → {3})" : "{0}：{1} (:{2} → {3})", [l, i.ruleName, i.sourcePort, i.targetAddr]);
    });
  }
  return Array.isArray(payload.lines) ? payload.lines : [];
}

function useChainedRuleTopology(ruleId: number, open: boolean, baseNodeMeta?: Record<string, any>) {
  const language = useLanguage();
  const { data: topo } = trpc.rules.linkTopology.useQuery({ ruleId }, { enabled: open, staleTime: 10_000, refetchOnMount: "always", refetchOnWindowFocus: false });
  const isChained = !!topo?.isChained && Array.isArray(topo.plannedSegments) && topo.plannedSegments.length > 0;
  const chainedIp = isChained ? String(topo?.finalTargetIp || "").trim() : "";
  const { data: geoRows } = trpc.rules.targetGeoBatch.useQuery({ targets: chainedIp ? [chainedIp] : [] }, { enabled: open && isChained && !!chainedIp, staleTime: 86_400_000, refetchOnWindowFocus: false });
  const view = useMemo(() => {
    if (!isChained || !topo) return { isChained: false as const, nodeMeta: baseNodeMeta, nodeTooltips: undefined as Record<string, ReactNode> | undefined, plannedSegments: undefined as LinkTestPlannedSegment[] | undefined };
    const nodeMeta: Record<string, any> = { ...(baseNodeMeta || {}), ...(topo.nodeMeta || {}) };
    const geoRow = (geoRows || []).find((r: any) => String(r?.target || "").trim().toLowerCase() === chainedIp.toLowerCase());
    if (geoRow?.geo && topo.targetLabel && !(nodeMeta[topo.targetLabel] || nodeMeta[topo.targetLabel.toLowerCase()])?.countryCode) {
      addNodeMetaAliases(nodeMeta, [topo.targetLabel, topo.finalTarget, chainedIp, topo.finalTarget ? `目标 ${topo.finalTarget}` : ""], targetGeoNodeMeta(topo.targetLabel, topo.finalTarget || chainedIp, geoRow.geo));
    }
    let nodeTooltips: Record<string, ReactNode> | undefined;
    if (topo.nodeTooltips && typeof topo.nodeTooltips === "object") {
      const map: Record<string, ReactNode> = {};
      for (const [k, v] of Object.entries(topo.nodeTooltips as Record<string, any>)) {
        const lines = formatChainedTooltipLines(v);
        if (v && lines.length) map[k] = <div className="space-y-1"><div className="font-semibold text-foreground">{v.title}</div>{lines.map((line, i) => <div key={`${k}-${i}`} className="tabular-nums text-pretty text-muted-foreground">{line}</div>)}</div>;
      }
      if (Object.keys(map).length) nodeTooltips = map;
    }
    const plannedSegments = topo.plannedSegments.map((s: any) => ({ ...s, fromMeta: (s.fromHostId ? nodeMeta[String(s.fromHostId)] : undefined) || nodeMeta[s.from] || s.fromMeta, toMeta: (s.toHostId ? nodeMeta[String(s.toHostId)] : undefined) || nodeMeta[s.to] || s.toMeta }));
    return { isChained: true as const, nodeMeta, nodeTooltips, plannedSegments };
  }, [baseNodeMeta, chainedIp, geoRows, isChained, language, topo]);
  return { topo, chained: view };
}

function ChainedRouteBanner({ items, finalTarget }: { items: readonly ChainedRouteHopItem[]; finalTarget?: string | null }) {
  if (!items || items.length < 2) return null;
  const targetText = String(finalTarget || "").trim();
  return <div data-chained-route-banner="true" className="rounded-[8px] border border-border bg-muted/25 bg-clip-padding px-3 py-2 text-xs leading-5">
    <div className="flex flex-wrap items-center gap-2">
      <span className="inline-flex shrink-0 items-center gap-1 font-medium text-muted-foreground [text-box:trim-both_cap_alphabetic]"><GitBranchIcon className="h-3.5 w-3.5 shrink-0 text-primary" aria-hidden="true" />{t("串联链路")}</span>
      {items.map((item, i) => <Fragment key={`${item.ruleId}-${i}`}>
        {i > 0 && <ArrowRightIcon className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />}
        <span className="inline-flex min-w-0 max-w-full items-center gap-1 rounded-[4px] border border-border bg-card bg-clip-padding px-2 py-1"><Badge variant="outline" className={cn("h-4 shrink-0 rounded-[2px] px-1 py-0 text-[10px] font-normal leading-none [text-box:trim-both_cap_alphabetic]", item.routeType === "tunnel" ? "border-border bg-secondary text-foreground" : "border-[#297a3a]/30 bg-[#297a3a]/8 text-[var(--ink-terminal)] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10")}>{routeTypeLabel(item.routeType)}</Badge><span className="max-w-[11rem] truncate font-[450] text-foreground">{item.ruleName}</span>{i > 0 && item.sourcePort > 0 && <span className="shrink-0 font-mono text-[11px] text-muted-foreground tabular-nums">:{item.sourcePort}</span>}</span>
      </Fragment>)}
      {targetText && <><ArrowRightIcon className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" /><span className="inline-flex max-w-full items-center rounded-[4px] border border-border bg-background/90 bg-clip-padding px-2 py-1 font-mono text-[11px] text-muted-foreground tabular-nums"><span className="truncate">{targetText}</span></span></>}
    </div>
  </div>;
}

function TcpingTooltip({ active, payload, label }: any) {
  const d = active ? payload?.[0]?.payload : null;
  if (!d) return null;
  const lat = Number(d.latency || 0), c = normalizeLatencyProbeCounts(d);
  return (
    <div className="pointer-events-none rounded-[8px] bg-popover bg-clip-padding px-3 py-2 text-popover-foreground [box-shadow:var(--geist-shadow-subtle-2)]">
      <p className="mb-1 font-mono text-[11px] tabular-nums text-muted-foreground">{d.fullLabel || label}</p>
      {c.isTimeout ? <p className="font-mono text-sm font-[450] text-destructive">{t("超时")}</p> : lat > 0 ? <p className="font-mono text-sm font-[450] tabular-nums"><span className={lat < 100 ? "text-[var(--ink-terminal)]" : lat < 200 ? "text-foreground" : "text-destructive"}>{lat}ms</span></p> : <p className="text-sm text-muted-foreground">{t("无数据")}</p>}
      {c.probeCount > 1 && c.probeSuccesses < c.probeCount && <p className="mt-1 text-xs tabular-nums text-muted-foreground">{t("本轮探测失败 {0}/{1}（{2}%）", [c.probeCount - c.probeSuccesses, c.probeCount, ((c.probeCount - c.probeSuccesses) / c.probeCount * 100).toFixed(0)])}</p>}
    </div>
  );
}

export function TcpingDetailDialog({ ruleId, ruleName, isForwardChain = false, open, onOpenChange }: { ruleId: number; ruleName: string; isForwardChain?: boolean; open: boolean; onOpenChange: (v: boolean) => void }) {
  const [peakCut, setPeakCut] = useState(false), [hours, setHours] = useState<LatencyTimeRangeHours>(DEFAULT_LATENCY_TIME_RANGE_HOURS), language = useLanguage();
  const history = useLatencyHistoryDays(hours, open, pollingInterval("slow", open)), refetchMs = adaptivePollingInterval(history.refetchInterval);
  const qOpts = { enabled: open, refetchInterval: refetchMs, refetchIntervalInBackground: false, refetchOnMount: "always" as const, refetchOnWindowFocus: false };
  const { data: counterStats } = trpc.rules.probeStatistics.useQuery({ ruleId, ...history.input }, qOpts);
  const { data, isLoading, isFetching, isFetchedAfterMount } = trpc.rules.tcpingSeries.useQuery({ ruleId, ...history.input }, qOpts);
  const daily = trpc.rules.tcpingSeries.useQuery({ ruleId, ...history.summaryInput }, { enabled: open, staleTime: 60_000, refetchInterval: adaptivePollingInterval(open ? 300_000 : false), refetchIntervalInBackground: false, refetchOnWindowFocus: false });
  const { topo, chained } = useChainedRuleTopology(ruleId, open);
  const { data: latestChained } = trpc.rules.latestTest.useQuery({ ruleId, includeActive: false }, { enabled: open && chained.isChained, staleTime: 10_000, refetchOnMount: "always", refetchInterval: refetchMs, refetchIntervalInBackground: false, refetchOnWindowFocus: false });
  const parsedChained = useMemo(() => parseLinkTestMessage(latestChained?.message), [latestChained?.message]);
  const waitFresh = shouldWaitForFreshLatencySeries({ open, isFetching, isFetchedAfterMount, series: data as any });
  const series = waitFresh ? undefined : (data as any[] | undefined);
  const rawChart = useMemo<TcpingChartPoint[]>(() => history.filter(series).map((d) => { const c = normalizeLatencyProbeCounts(d), l = Number(d.latencyMs) || 0, label = fmtTime(d.recordedAt); return { label, fullLabel: label, latency: c.isTimeout ? 0 : l, chartLatency: c.isTimeout ? 0 : clipLatencyForChart(l), isTimeout: c.isTimeout, probeCount: c.probeCount, probeSuccesses: c.probeSuccesses, minLatencyMs: d.minLatencyMs, maxLatencyMs: d.maxLatencyMs }; }), [series, hours, history.selectedDay]);
  const chartData = useMemo<TcpingChartPoint[]>(() => (peakCut ? applyLatencyPeakCut(rawChart, [{ dataKey: "latency", timeoutKey: "isTimeout" }, { dataKey: "chartLatency", timeoutKey: "isTimeout" }]) as TcpingChartPoint[] : rawChart), [peakCut, rawChart]);
  const yMax = useMemo(() => (chartData.length ? getLatencyYAxisMax(Math.max(...chartData.map((d) => d.chartLatency)), 120) : 120), [chartData]);
  const yTicks = useMemo(() => getLatencyYAxisTicks(yMax), [yMax]);
  const stats = useMemo(() => getLatencyStabilityStats(rawChart, counterStats ?? null), [rawChart, counterStats, language]);
  const shouldAnim = useMotionEnabled() && open && chartData.length > 0 && !animatedKeys.has(ruleId);
  useEffect(() => { if (shouldAnim) animatedKeys.add(ruleId); }, [shouldAnim, ruleId]);
  const statCards: Array<[string, ReactNode]> = [
    [t(isForwardChain ? "逐跳探测次数" : "实际探测次数"), <p className={VAL_CLS}>{counterStats !== undefined && !counterStats?.available ? "--" : stats.total}</p>],
    [t("最大延迟"), <p className={VAL_CLS}>{fmtMs(stats.max)}</p>],
    [t(isForwardChain ? "逐跳探测失败率" : "链路探测丢包率"), <p className={VAL_CLS}>{stats.total === 0 ? "--" : `${stats.lossRate.toFixed(2)}%`}</p>],
    [t("最小延迟"), <p className={VAL_CLS}>{fmtMs(stats.min)}</p>],
    [t("平均延迟"), <p className={VAL_CLS}>{fmtMs(stats.avg)}</p>],
    [t("探测稳定性"), <><p className={VAL_CLS}>{stats.score === null ? "--" : `${stats.score}/100`}</p><p className={`break-words text-[11px] font-medium ${stats.rating.className}`}>{stats.rating.label}</p></>],
  ];
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[96svh] w-[calc(100vw-0.75rem)] max-w-[95vw] flex-col gap-3 overflow-hidden p-3 sm:max-w-3xl sm:p-6">
        <DialogHeader className="@container/latency-header space-y-0">
          <div className="grid min-w-0 gap-3 @min-[40rem]/latency-header:grid-cols-[minmax(0,1fr)_auto]">
            <div className="min-w-0 space-y-1" data-latency-heading="true"><DialogTitle className="text-base sm:text-lg">{t("链路延迟")} - {ruleName}</DialogTitle><DialogDescription className="text-xs sm:text-sm"><span className="font-mono tabular-nums">{history.selectedDay ? history.label : latencyTimeRangeLabel(hours)}</span></DialogDescription></div>
            <div data-latency-controls="true" data-hit-gap-row="md" className="flex min-w-0 flex-wrap items-center gap-2 @min-[40rem]/latency-header:self-start @min-[40rem]/latency-header:justify-end @min-[40rem]/latency-header:pr-10">
              <LatencyTimeRangeSelect value={hours} daySelected={!!history.selectedDay} onChange={(h) => { setHours(h); history.setSelectedDay(null); }} />
              <LatencyHistoryTodayButton onClick={history.today} />
              <div className="flex shrink-0 items-center gap-2"><Switch id={`tcping-peak-cut-${ruleId}`} checked={peakCut} onCheckedChange={setPeakCut} /><Label htmlFor={`tcping-peak-cut-${ruleId}`} className="cursor-pointer text-xs text-muted-foreground">{t("削峰")}</Label></div>
            </div>
          </div>
        </DialogHeader>
        <div className="-mx-1 min-h-0 flex-1 space-y-3 overflow-y-auto overscroll-contain px-1 py-1">
          {chained.isChained && topo && <div className="space-y-2"><ChainedRouteBanner items={topo.chainItems} finalTarget={topo.finalTarget} /><div className="rounded-[8px] border border-border bg-muted/15 bg-clip-padding px-3 py-2"><LinkTestProbeView parsed={parsedChained} fallbackLatencyMs={typeof latestChained?.latencyMs === "number" && latestChained.latencyMs > 0 ? latestChained.latencyMs : null} isSuccess={latestChained?.status === "success"} isTesting={latestChained?.status === "pending" || latestChained?.status === "running"} sourceLabel={topo.sourceLabel} targetLabel={topo.targetLabel} nodeMeta={chained.nodeMeta} nodeTooltips={chained.nodeTooltips} plannedSegments={chained.plannedSegments} ignorePlannedResultsWhenDetailsPresent compactFrom={3} mobileStacked wrapDesktopRows /></div></div>}
          <div className="h-[42svh] min-h-[220px] w-full sm:h-72">
            {(isLoading || waitFresh) && !series ? <Skeleton className="h-full w-full" /> : !chartData.length ? <div className="flex h-full items-center justify-center text-sm text-muted-foreground">{t("暂无链路延迟数据")}</div> : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={chartData} margin={{ top: 8, right: 12, left: -8, bottom: 0 }}>
                  <defs><linearGradient id="tcpingGradientRule" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="var(--ink-terminal)" stopOpacity={0.22} /><stop offset="95%" stopColor="var(--ink-terminal)" stopOpacity={0.01} /></linearGradient></defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                  <XAxis dataKey="label" {...CHART_AXIS} minTickGap={48} interval="preserveStartEnd" />
                  <YAxis {...CHART_AXIS} tickFormatter={(v) => `${v}ms`} width={44} domain={[0, yMax]} allowDecimals={false} ticks={yTicks} />
                  <RTooltip content={<TcpingTooltip />} cursor={{ stroke: "var(--border)", strokeDasharray: "3 3" }} offset={12} wrapperStyle={{ pointerEvents: "none" }} />
                  <Area type="monotone" dataKey="chartLatency" name={t("链路延迟")} stroke="var(--ink-terminal)" strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round" fill="url(#tcpingGradientRule)" dot={false} activeDot={{ r: 3.5, fill: "var(--ink-terminal)", stroke: "var(--card)", strokeWidth: 2 }} isAnimationActive={shouldAnim} animationDuration={shouldAnim ? 200 : 0} />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
          <LatencyHistoryDayStrip days={history.days} selectedDay={history.selectedDay} onSelect={history.setSelectedDay} samples={daily.data} loading={daily.isLoading} error={daily.isError} />
          <div className="space-y-2" data-latency-stats="true">
            <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,6.5rem),1fr))] gap-2">{statCards.map(([l, c]) => <div key={l} className="pearl-hover-card latency-stat-card min-w-0 rounded-[4px] border border-border bg-background bg-clip-padding px-3 py-2"><p title={l} className="break-words text-[11px] leading-snug text-muted-foreground">{l}</p><div className="mt-1 min-w-0">{c}</div></div>)}</div>
            {counterStats !== undefined && (counterStats?.available ? (counterStats.latestAt ? <p className="font-mono text-[11px] tabular-nums text-muted-foreground">{new Date(counterStats.latestAt).toLocaleString(getFormatLocale())}</p> : null) : <p className="text-[11px] leading-relaxed text-muted-foreground">{t("暂无累计探测统计，请升级 Agent 并等待上报。")}</p>)}
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}

function hasConnectedMultiHop(edges: HopEdge[]) {
  if (edges.length < 2) return false;
  if (edges.some((e) => Number(e.hopCount || 0) >= 2 || (e.hopIndex != null && Number(e.hopIndex) >= 1))) return true;
  const norm = (v: string) => v.replace(/^第\s*\d+\s*跳\s*/i, "").replace(/^\d+\s*\/\s*\d+\s*/, "").replace(/\s+/g, " ").trim().toLowerCase();
  const fKeys = new Set<string>(), fLabels = new Set<string>();
  const rows = edges.map((e) => { const fk = e.fromHostId && Number(e.fromHostId) > 0 ? `host:${Number(e.fromHostId)}` : norm(e.from), tk = e.toHostId && Number(e.toHostId) > 0 ? `host:${Number(e.toHostId)}` : norm(e.to), fl = norm(e.from), tl = norm(e.to); if (fk && tk && fk !== tk) { fKeys.add(fk); if (fl) fLabels.add(fl); } return { fk, tk, tl }; });
  return rows.some((e) => !!e.fk && !!e.tk && e.fk !== e.tk && (fKeys.has(e.tk) || (!!e.tl && fLabels.has(e.tl))));
}

export function SelfTestDialog({ ruleId, ruleName, isUdpOnly, sourceLabel, targetLabel, nodeMeta, plannedSegments, open, onOpenChange }: {
  ruleId: number; ruleName: string; isUdpOnly?: boolean; sourceLabel?: string; targetLabel?: string; nodeMeta?: Record<string, any>; plannedSegments?: LinkTestPlannedSegment[]; open: boolean; onOpenChange: (v: boolean) => void;
}) {
  const utils = trpc.useUtils(), [optimisticTesting, setOptimisticTesting] = useState(false), [activeTestId, setActiveTestId] = useState<number | null>(null);
  const manualTestRef = useRef(false), lastFailureToastKey = useRef("");
  const { data: latest } = trpc.rules.latestTest.useQuery({ ruleId, includeActive: optimisticTesting }, { enabled: open, refetchInterval: adaptivePollingInterval(pollingInterval("interactive", open)), refetchIntervalInBackground: false, refetchOnWindowFocus: false });
  const { topo, chained } = useChainedRuleTopology(ruleId, open, nodeMeta);
  const resetManual = () => { setOptimisticTesting(false); setActiveTestId(null); manualTestRef.current = false; };
  const startMutation = trpc.rules.startSelfTest.useMutation({
    onSuccess: (d) => { const id = Number(d?.id) || 0; id > 0 ? setActiveTestId(id) : resetManual(); utils.rules.latestTest.invalidate({ ruleId }); utils.rules.linkTopology.invalidate({ ruleId }); },
    onError: (e) => { resetManual(); toast.error(e?.message || t("下发失败")); },
  });
  const status = latest?.status as string | undefined, isServerTesting = status === "pending" || status === "running", isTerminal = !!status && !isServerTesting, latestTestId = Number((latest as any)?.id) || 0;
  useEffect(() => { if (!open) resetManual(); }, [open]);
  useEffect(() => {
    if (!optimisticTesting || !activeTestId || !isTerminal || latestTestId < activeTestId || latest == null) return;
    utils.rules.latestTest.setData({ ruleId, includeActive: false }, latest); setOptimisticTesting(false);
    void Promise.all([utils.rules.trafficSummary.invalidate(), utils.rules.tcpingSeries.invalidate({ ruleId }), utils.rules.probeStatistics.invalidate({ ruleId }), utils.rules.listPage.invalidate(), utils.rules.list.invalidate()]);
    setActiveTestId(null); if (status === "success") manualTestRef.current = false;
  }, [activeTestId, isTerminal, latest, latestTestId, optimisticTesting, ruleId, status, utils]);
  useEffect(() => { if (startMutation.isError) { setOptimisticTesting(false); setActiveTestId(null); } }, [startMutation.isError]);
  const isTesting = startMutation.isPending || optimisticTesting || isServerTesting, isSuccess = status === "success", awaitingNew = optimisticTesting && (!activeTestId || latestTestId < activeTestId);
  const parsedMessage = useMemo(() => parseLinkTestMessage(awaitingNew ? null : latest?.message), [awaitingNew, latest?.message]);
  const testSource = forwardGroupSelfTestSource(latest);
  const testSegments: LinkTestPlannedSegment[] | undefined = parsedMessage.kind === "port-entry-summary" ? undefined : chained.isChained ? chained.plannedSegments
    : testSource ? [{ from: testSource.label, to: testSource.targetLabel || targetLabel || ruleName, fromHostId: testSource.hostId, toHostId: null, fromMeta: nodeMeta?.[String(testSource.hostId)], toMeta: nodeMeta?.[testSource.targetLabel || targetLabel || ruleName] }] : plannedSegments;
  const hasMultiHop = useMemo(() => (testSegments && hasConnectedMultiHop(testSegments)) || hasConnectedMultiHop(parsedMessage.details.map((d) => { const ps = String(d.routeLabel || d.hopLabel || "").replace(/^第\s*\d+\s*跳\s*/, "").replace(/\s+/g, " ").trim().split(/\s*(?:->|→|=>|至|到)\s*/).map((p) => p.trim()).filter(Boolean); return { from: ps[0] || "", to: ps.slice(1).join(" -> "), fromHostId: d.fromHostId, toHostId: d.toHostId, hopIndex: d.hopIndex, hopCount: d.hopCount }; })), [parsedMessage.details, testSegments]);
  const segCount = testSegments?.length || parsedMessage.details.length || 0;
  useEffect(() => {
    if (!open) { lastFailureToastKey.current = ""; return; }
    if (isTesting || !manualTestRef.current || !latest || isSuccess || !isTerminal) return;
    const reason = extractLinkTestFailureReason(parsedMessage), key = `${ruleId}:${status}:${latest?.updatedAt || ""}:${reason}`;
    if (lastFailureToastKey.current === key) return;
    lastFailureToastKey.current = key; manualTestRef.current = false;
    toast.error(t(status === "timeout" ? "转发链路自测超时" : "转发链路自测失败"), { ...(reason ? { description: reason } : {}), duration: 5000 });
  }, [open, isTesting, isSuccess, isTerminal, latest, latest?.updatedAt, parsedMessage, ruleId, status]);
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className={`${hasMultiHop || segCount >= 3 ? "sm:max-w-4xl" : segCount >= 2 ? "sm:max-w-3xl" : "sm:max-w-xl"} min-w-0`}>
        <DialogHeader><DialogTitle className="flex items-center gap-2"><PulseIcon className="h-5 w-5 shrink-0" /><span className="truncate">{t("链路延迟")} — {ruleName}</span></DialogTitle></DialogHeader>
        {isUdpOnly && <p className="text-xs leading-5 text-pretty text-muted-foreground">{t("UDP 延迟仅供参考，不代表实际延迟。")}</p>}
        {chained.isChained && topo && (topo.chainItems?.length ?? 0) >= 2 && <ChainedRouteBanner items={topo.chainItems} finalTarget={topo.finalTarget} />}
        <LinkTestProbeView parsed={parsedMessage} fallbackLatencyMs={!awaitingNew && typeof latest?.latencyMs === "number" && latest.latencyMs > 0 ? latest.latencyMs : null} isSuccess={isSuccess} isTesting={isTesting} sourceLabel={(chained.isChained && topo?.sourceLabel) || testSource?.label || sourceLabel} targetLabel={(chained.isChained && topo?.targetLabel) || targetLabel} nodeMeta={chained.nodeMeta} nodeTooltips={chained.nodeTooltips} plannedSegments={testSegments} ignorePlannedResultsWhenDetailsPresent compactFrom={3} roomyNodes mobileStacked wrapDesktopRows />
        <DialogFooter data-hit-gap-row="md" className="gap-2">
          <SpinButton pending={isTesting} icon={<PulseIcon className="h-4 w-4 shrink-0" />} className="w-full min-w-0 sm:w-auto sm:min-w-[128px]" disabled={isTesting} onClick={() => { manualTestRef.current = true; setOptimisticTesting(true); setActiveTestId(null); startMutation.mutate({ ruleId }); }}>
            {t(isTesting ? "探测中..." : "检测链路延迟")}
          </SpinButton>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
