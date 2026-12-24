import { useEffect, useMemo, useState } from "react";
import { ArrowDownIcon, ArrowUpIcon, CheckCircleIcon, CaretRightIcon, ProhibitIcon, GaugeIcon, SpinnerGapIcon, WarningIcon } from "@phosphor-icons/react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { toast } from "@/lib/localizedToast";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { getFormatLocale, t } from "@/i18n";
import { cn } from "@/lib/utils";
import { formatVersionLabel } from "@shared/versions";
import { hostTrafficExcluded, type HostTrafficPolicy } from "@shared/hostTrafficPolicy";
import { useAuth } from "@/_core/hooks/useAuth";
import { useMotionEnabled } from "@/components/MotionPolicy";
import { LINK_SPEED_DOWNLOAD_COLOR, LINK_SPEED_UPLOAD_COLOR, LinkSpeedGauge } from "@/components/LinkSpeedGauge";
import { gaugeStops, peakOfSamples } from "@/lib/linkSpeedGauge";
import { resolveLinkSpeedInitialJob } from "@/lib/linkSpeedPlayback";
import { useLinkSpeedPlayback } from "@/hooks/useLinkSpeedPlayback";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { IconMorph, IconSwitch } from "@/components/ui/icon-switch";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { segmentedControlClassName, segmentedOptionClassName } from "@/components/ui/segmented";
import { Tooltip as UiTooltip, TooltipContent as UiTooltipContent, TooltipTrigger as UiTooltipTrigger } from "@/components/ui/tooltip";
import { linkSpeedActive, type LinkSpeedDirection, type LinkSpeedMeasurement, type LinkSpeedStatus } from "@shared/linkSpeed";

export type LinkSpeedHostOption = { id: number; name: string; isOnline?: boolean | null } & HostTrafficPolicy;

const DIRECTION_COLOR: Record<LinkSpeedDirection, string> = { upload: LINK_SPEED_UPLOAD_COLOR, download: LINK_SPEED_DOWNLOAD_COLOR };
const UNITS = ["B", "KB", "MB", "GB", "TB"];
const SPEED_CHART_MARGIN = { top: 8, right: 12, left: 0, bottom: 0 } as const;
const SPEED_AXIS_TICK = { fontSize: 10, fill: "var(--muted-foreground)", fontFamily: "var(--font-mono)" } as const;
const SPEED_AXIS_LINE = { stroke: "var(--border)" } as const;
const SPEED_TOOLTIP_CONTENT_STYLE = { backgroundColor: "var(--popover)", border: "none", borderRadius: "8px", boxShadow: "var(--geist-shadow-subtle-2)", color: "var(--popover-foreground)", fontFamily: "var(--font-mono)", fontSize: "12px" } as const;
const SPEED_TOOLTIP_LABEL_STYLE = { color: "var(--muted-foreground)" } as const;
const formatSpeedSecond = (v: unknown) => `${v}s`;
const bytes = (v: number) => { let u = 0; while (v >= 1024 && u < 4) { v /= 1024; u++; } return `${v.toFixed(u ? 2 : 0)} ${UNITS[u]}`; };
const rate = (v?: number) => `${(v || 0).toFixed(2)} Mbps`;
const compactMbps = (v?: number) => { const m = v || 0; return m.toFixed(m >= 1000 ? 0 : m >= 100 ? 1 : 2); };

function DirectionIcon({ direction, className }: { direction: LinkSpeedDirection; className?: string }) {
  const Icon = direction === "upload" ? ArrowUpIcon : ArrowDownIcon;
  return <Icon className={cn("h-4 w-4 shrink-0", className)} style={{ color: DIRECTION_COLOR[direction] }} aria-hidden />;
}

function Measurement({ direction, title, result, udp }: { direction: LinkSpeedDirection; title: string; result?: LinkSpeedMeasurement; udp: boolean }) {
  const rows: Array<[string, string]> = result ? [
    [t("峰值速度"), rate(result.peakMbps)], [t("接收数据量"), bytes(result.bytes)], [t("实际时长"), `${(result.durationMs / 1000).toFixed(2)} s`],
    ...(udp ? [[t("接收 / 发送包数"), `${result.packets || 0} / ${result.sentPackets || 0}`], [t("丢包"), `${result.lostPackets || 0} (${(result.lossPercent || 0).toFixed(2)}%)`], [t("抖动"), `${(result.jitterMs || 0).toFixed(2)} ms`]] as Array<[string, string]> : []),
  ] : [];
  return <div className="min-w-0 pt-3 sm:pt-0 sm:first:pr-5 sm:last:pl-5">
    <p className="flex items-center gap-2 text-sm text-muted-foreground"><DirectionIcon direction={direction} />{title}</p>
    <p className="mt-2 text-2xl font-semibold tabular-nums">{result ? result.mbps.toFixed(2) : "—"}<span className="ml-2 text-sm font-normal text-muted-foreground">Mbps</span></p>
    {rows.length > 0 && <dl className="mt-3 grid grid-cols-2 gap-x-3 gap-y-2 border-t border-border pt-3 text-xs">{rows.map(([k, v]) => <div key={k} className="contents"><dt className="text-muted-foreground">{k}</dt><dd className="text-right font-mono tabular-nums">{v}</dd></div>)}</dl>}
  </div>;
}

function PhaseBar({ direction, label, seconds, percent, animated }: { direction: LinkSpeedDirection; label: string; seconds: number; percent: number; animated: boolean }) {
  return <div className="min-w-0">
    <div className="h-1 overflow-hidden rounded-full bg-muted" role="progressbar" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(percent)}>
      <div className={cn("h-full w-full origin-left rounded-full motion-reduce:transition-none", animated && "transition-transform duration-150 ease-[cubic-bezier(0.2,0,0,1)]")} style={{ transform: `scaleX(${Math.max(0, Math.min(100, percent)) / 100})`, backgroundColor: DIRECTION_COLOR[direction] }} />
    </div>
    <p className="mt-2 flex items-center justify-between text-xs text-muted-foreground"><span className="flex items-center gap-1"><DirectionIcon direction={direction} className="h-3 w-3" />{label}</span><span className="font-mono tabular-nums">{seconds}s</span></p>
  </div>;
}

export function LinkSpeedTestButton({ resourceType, resourceId, name, entryHosts, exitHosts, loadBalanceStrategy }: {
  resourceType: "tunnel" | "chain"; resourceId: number; name: string;
  entryHosts?: LinkSpeedHostOption[]; exitHosts?: LinkSpeedHostOption[]; loadBalanceStrategy?: string | null;
}) {
  const [open, setOpen] = useState(false), [protocol, setProtocol] = useState<"tcp" | "udp">("tcp"), [duration, setDuration] = useState("10"), [offeredRate, setOfferedRate] = useState("100");
  const [initial, setInitial] = useState<LinkSpeedStatus | null>(null);
  const entryList = useMemo(() => (entryHosts || []).filter((h) => Number(h?.id) > 0), [entryHosts]);
  const exitList = useMemo(() => (exitHosts || []).filter((h) => Number(h?.id) > 0), [exitHosts]);
  const pickDefaultHostId = (list: LinkSpeedHostOption[]) => {
    const ready = list.find((h) => !!h.isOnline && !hostTrafficExcluded(h));
    return Number((ready ?? list[0])?.id || 0);
  };
  const [selectedEntryId, setSelectedEntryId] = useState<number>(() => pickDefaultHostId(entryList));
  const [selectedExitId, setSelectedExitId] = useState<number>(() => pickDefaultHostId(exitList));
  useEffect(() => {
    setSelectedEntryId((prev) => (entryList.some((h) => Number(h.id) === prev) ? prev : pickDefaultHostId(entryList)));
  }, [entryList, resourceId]);
  useEffect(() => {
    setSelectedExitId((prev) => (exitList.some((h) => Number(h.id) === prev) ? prev : pickDefaultHostId(exitList)));
  }, [exitList, resourceId]);
  const showHostSelectors = resourceType === "tunnel" && entryList.length > 0 && exitList.length > 0;
  const selectedEntryHost = entryList.find((h) => Number(h.id) === selectedEntryId) ?? null;
  const selectedExitHost = exitList.find((h) => Number(h.id) === selectedExitId) ?? null;
  const hostPairIssue = showHostSelectors
    ? (!selectedEntryHost || !selectedExitHost ? t("请选择测速入口与出口主机")
      : selectedEntryId === selectedExitId ? t("测速入口主机和出口主机不能相同")
      : hostTrafficExcluded(selectedEntryHost) ? t("入口主机「{0}」月流量已达限，已在隧道中禁用", [selectedEntryHost.name])
      : hostTrafficExcluded(selectedExitHost) ? t("出口主机「{0}」月流量已达限，已在隧道中禁用", [selectedExitHost.name])
      : !selectedEntryHost.isOnline ? t("入口主机「{0}」当前离线", [selectedEntryHost.name])
      : !selectedExitHost.isOnline ? t("出口主机「{0}」当前离线", [selectedExitHost.name])
      : null)
    : null;
  const isFallback = String(loadBalanceStrategy || "").trim().toLowerCase() === "fallback";
  const formatHostOptLabel = (h: LinkSpeedHostOption, roleTag?: string) => {
    const tags = [roleTag, hostTrafficExcluded(h) ? t("月流量达限") : !h.isOnline ? t("离线") : ""].filter(Boolean);
    return tags.length ? `${h.name} (${tags.join(" · ")})` : h.name;
  };
  const motionEnabled = useMotionEnabled(), { user } = useAuth(), utils = trpc.useUtils();
  const last = trpc.linkSpeed.latest.useQuery({ resourceType, resourceId }, { enabled: open, staleTime: 0 });
  useEffect(() => { setInitial(null); }, [resourceType, resourceId]);
  const query = trpc.linkSpeed.status.useQuery({ id: initial?.id || "00000000-0000-0000-0000-000000000000" }, { enabled: open && !!initial, refetchInterval: (q) => (q.state.error?.data?.code === "NOT_FOUND" || !linkSpeedActive(q.state.data?.state || initial?.state) ? false : adaptivePollingInterval(500)(q)), refetchIntervalInBackground: false });
  const status = query.data?.id === initial?.id ? query.data : initial, jobLost = query.error?.data?.code === "NOT_FOUND", active = !jobLost && linkSpeedActive(status?.state);
  useEffect(() => { setInitial((prev) => { const next = resolveLinkSpeedInitialJob(prev, last.data, { open, isFetching: last.isFetching, active }); return next === prev ? prev : next; }); }, [open, last.data, last.isFetching, active]);
  const start = trpc.linkSpeed.start.useMutation({
    onSuccess: (result) => { void utils.linkSpeed.latest.cancel({ resourceType, resourceId }); setInitial(result); utils.linkSpeed.latest.setData({ resourceType, resourceId }, result); utils.linkSpeed.status.setData({ id: result.id }, result); },
    onError: (e) => toast.error(e.message),
  });
  const cancel = trpc.linkSpeed.cancel.useMutation({
    onSuccess: (result) => { void utils.linkSpeed.latest.cancel({ resourceType, resourceId }); setInitial(result); utils.linkSpeed.latest.setData({ resourceType, resourceId }, result); utils.linkSpeed.status.setData({ id: result.id }, result); },
    onError: (e) => toast.error(e.message),
  });
  const playback = useLinkSpeedPlayback(status, open && motionEnabled && !jobLost), samples = playback.samples, latest = samples.at(-1);
  const displayState = playback.pending ? latest?.direction ?? status?.samples[0]?.direction ?? status?.state : status?.state;
  const liveDirection = !jobLost && (active || playback.pending) && (displayState === "upload" || displayState === "download") ? displayState : undefined;
  const liveMbps = liveDirection && latest?.direction === liveDirection ? latest.mbps : 0, phaseSeconds = status?.duration || Number(duration) || 10;
  const phasePercent = (dir: LinkSpeedDirection) => !status ? 0 : displayState === "completed" || (dir === "upload" && displayState === "download") ? 100 : displayState !== dir ? (status[dir] ? 100 : 0) : Math.min(100, ((latest?.direction === dir ? latest.elapsedMs : 0) / (status.duration * 1000)) * 100);
  const uploadPeak = useMemo(() => (open ? (status?.upload?.peakMbps ?? peakOfSamples(samples, "upload")) : 0), [open, status?.upload?.peakMbps, samples]);
  const downloadPeak = useMemo(() => (open ? (status?.download?.peakMbps ?? peakOfSamples(samples, "download")) : 0), [open, status?.download?.peakMbps, samples]);
  const stops = useMemo(() => (open ? gaugeStops(Math.max(uploadPeak, downloadPeak, status?.upload?.mbps || 0, status?.download?.mbps || 0)) : []), [open, uploadPeak, downloadPeak, status?.upload?.mbps, status?.download?.mbps]);
  const chart = useMemo(() => {
    if (!open || !samples.length) return [];
    const offsetMs = (status?.duration || 10) * 1000;
    return samples.map((s) => ({ second: Number(((s.elapsedMs + (s.direction === "download" ? offsetMs : 0)) / 1000).toFixed(2)), [s.direction]: s.mbps }));
  }, [open, samples, status?.duration]);
  const stateLabel = status ? ({ preparing: t("准备链路"), upload: t("上传测速中"), download: t("下载测速中"), completed: t("测速完成"), cancelled: t("已取消"), error: t("测速失败") })[displayState || status.state] : t("等待测速数据");
  const gaugeLabel = [stateLabel, status?.upload ? `${t("上传")} ${rate(status.upload.mbps)}` : "", status?.download ? `${t("下载")} ${rate(status.download.mbps)}` : "", liveDirection ? rate(liveMbps) : ""].filter(Boolean).join("，");
  const locked = active || start.isPending;
  const readout = () => {
    if (liveDirection) return <><span className="text-[2.5rem] font-semibold leading-none tracking-tight tabular-nums">{compactMbps(liveMbps)}</span><span className="mt-1 text-xs text-muted-foreground">Mbps</span><span className="mt-2 flex items-center gap-1 text-sm"><DirectionIcon direction={liveDirection} />{stateLabel}</span></>;
    if (status?.state === "completed") return <>{(["download", "upload"] as const).map((dir) => <span key={dir} className="flex items-center gap-2 text-[1.75rem] font-semibold leading-tight tabular-nums"><DirectionIcon direction={dir} className="h-5 w-5" />{compactMbps(status[dir]?.mbps)}</span>)}<span className="mt-1 text-xs text-muted-foreground">Mbps</span><span className="mt-2 flex items-center gap-1 text-sm text-muted-foreground"><CheckCircleIcon className="h-4 w-4" aria-hidden />{stateLabel}</span></>;
    const iconKey = active && status?.state === "preparing" ? "preparing" : status?.state === "error" ? "error" : status?.state === "cancelled" ? "cancelled" : "idle";
    return <><IconMorph activeKey={iconKey} items={[{ key: "preparing", icon: <SpinnerGapIcon className={cn("h-7 w-7 text-muted-foreground", iconKey === "preparing" && "justforward-icon-spin")} /> }, { key: "error", icon: <WarningIcon className="h-7 w-7 text-destructive" /> }, { key: "cancelled", icon: <ProhibitIcon className="h-7 w-7 text-muted-foreground" /> }, { key: "idle", icon: <GaugeIcon className="h-7 w-7 text-muted-foreground" /> }]} /><span className={cn("mt-2 text-sm text-muted-foreground", status?.state === "error" && "text-destructive")}>{stateLabel}</span></>;
  };
  if (user?.role !== "admin") return null;
  const durId = `speed-duration-${resourceType}-${resourceId}`, rateId = `speed-rate-${resourceType}-${resourceId}`;
  const invalidInput = start.isPending || !!hostPairIssue || !Number.isInteger(Number(duration)) || Number(duration) < 3 || Number(duration) > 30 || (protocol === "udp" && (!Number.isFinite(Number(offeredRate)) || Number(offeredRate) < 1 || Number(offeredRate) > 1000));
  return <>
    <UiTooltip>
      <UiTooltipTrigger asChild>
        <Button variant="ghost" size="icon" className="h-8 w-8" aria-label={t("链路测速")} onClick={() => setOpen(true)}><GaugeIcon className="h-3.5 w-3.5" /></Button>
      </UiTooltipTrigger>
      <UiTooltipContent>{t("链路测速")}</UiTooltipContent>
    </UiTooltip>
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent className="grid-rows-[auto_minmax(0,1fr)] !overflow-hidden sm:max-w-2xl">
        <DialogHeader><DialogTitle className="flex items-center gap-2"><GaugeIcon className="h-5 w-5" />{t("链路测速")}</DialogTitle><DialogDescription>{name}</DialogDescription></DialogHeader>
        <div className="-mx-1 min-h-0 space-y-4 overflow-y-auto overscroll-contain px-1 py-1">
          <div className="space-y-3">
            <LinkSpeedGauge stops={stops} upload={liveDirection === "upload" ? liveMbps : status?.upload?.mbps} download={liveDirection === "download" ? liveMbps : status?.download?.mbps} uploadPeak={status?.upload || liveDirection === "upload" ? uploadPeak : 0} downloadPeak={status?.download || liveDirection === "download" ? downloadPeak : 0} liveDirection={liveDirection} animated={motionEnabled} label={gaugeLabel}><div className="flex flex-col items-center" aria-live="polite">{readout()}</div></LinkSpeedGauge>
            <div className="mx-auto grid max-w-md grid-cols-2 gap-2">
              <PhaseBar direction="upload" label={t("上传")} seconds={phaseSeconds} percent={phasePercent("upload")} animated={motionEnabled} />
              <PhaseBar direction="download" label={t("下载")} seconds={phaseSeconds} percent={phasePercent("download")} animated={motionEnabled} />
            </div>
          </div>
          {status?.error && <p role="alert" className="text-sm text-destructive">{t(status.error)}</p>}
          {query.error && <p role="alert" className="text-sm text-destructive">{t(query.error.message)}</p>}
          {showHostSelectors && (
            <div className="space-y-2 border-t border-border pt-4">
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="min-w-0 space-y-1">
                  <Label className="text-xs text-muted-foreground">{t("测速入口主机")}</Label>
                  <Select value={selectedEntryId > 0 ? String(selectedEntryId) : ""} onValueChange={(v) => setSelectedEntryId(Number(v))} disabled={locked}>
                    <SelectTrigger className="h-9 text-xs"><SelectValue placeholder={t("选择入口主机")} /></SelectTrigger>
                    <SelectContent>
                      {entryList.map((h) => {
                        const excl = hostTrafficExcluded(h);
                        return <SelectItem key={h.id} value={String(h.id)}>
                          <span className="inline-flex items-center gap-2"><span className={cn("size-2 shrink-0 rounded-full", excl ? "bg-foreground/60" : h.isOnline ? "bg-[#297a3a] dark:bg-[#3dd68c]" : "bg-destructive")} /><span>{formatHostOptLabel(h)}</span></span>
                        </SelectItem>;
                      })}
                    </SelectContent>
                  </Select>
                </div>
                <div className="min-w-0 space-y-1">
                  <Label className="text-xs text-muted-foreground">{t("测速出口主机")}</Label>
                  <Select value={selectedExitId > 0 ? String(selectedExitId) : ""} onValueChange={(v) => setSelectedExitId(Number(v))} disabled={locked}>
                    <SelectTrigger className="h-9 text-xs"><SelectValue placeholder={t("选择出口主机")} /></SelectTrigger>
                    <SelectContent>
                      {exitList.map((h, idx) => {
                        const excl = hostTrafficExcluded(h);
                        const roleTag = isFallback && exitList.length > 1 ? (idx === 0 ? t("主") : t("备 {0}", [idx])) : undefined;
                        return <SelectItem key={h.id} value={String(h.id)}>
                          <span className="inline-flex items-center gap-2"><span className={cn("size-2 shrink-0 rounded-full", excl ? "bg-foreground/60" : h.isOnline ? "bg-[#297a3a] dark:bg-[#3dd68c]" : "bg-destructive")} /><span>{formatHostOptLabel(h, roleTag)}</span></span>
                        </SelectItem>;
                      })}
                    </SelectContent>
                  </Select>
                </div>
              </div>
              {hostPairIssue && <p className="text-xs text-destructive">{hostPairIssue}</p>}
            </div>
          )}
          <div className="flex flex-wrap items-end gap-3 border-t border-border pt-4">
            <div className="space-y-2"><Label className="flex h-8 items-start">{t("协议")}</Label><div role="radiogroup" aria-label={t("协议")} className={cn(segmentedControlClassName, "grid h-10 grid-cols-2 gap-1")}>{([ "tcp", "udp" ] as const).map((v) => <button key={v} type="button" role="radio" aria-checked={protocol === v} disabled={locked} onClick={() => setProtocol(v)} className={segmentedOptionClassName(protocol === v, locked, "px-4")}>{v.toUpperCase()}</button>)}</div></div>
            <div className="min-w-32 flex-1 space-y-2"><Label className="flex h-8 items-start" htmlFor={durId}>{t("每方向时长")}</Label><div className="relative"><Input id={durId} className="pr-10 font-mono tabular-nums" type="number" min={3} max={30} value={duration} onChange={(e) => setDuration(e.target.value)} disabled={locked} /><span className="pointer-events-none absolute inset-y-0 right-3 flex items-center text-xs text-muted-foreground" aria-hidden="true">{t("秒")}</span></div></div>
            {protocol === "udp" && <div className="min-w-32 flex-1 space-y-2"><Label className="flex h-8 items-start" htmlFor={rateId}>{t("UDP 发送速率")}</Label><div className="relative"><Input id={rateId} className="pr-14 font-mono tabular-nums" type="number" min={1} max={1000} value={offeredRate} onChange={(e) => setOfferedRate(e.target.value)} disabled={locked} /><span className="pointer-events-none absolute inset-y-0 right-3 flex items-center text-xs text-muted-foreground" aria-hidden="true">Mbps</span></div></div>}
            {active ? <Button variant="outline" className="w-full sm:w-auto" disabled={cancel.isPending} onClick={() => status && cancel.mutate({ id: status.id })}>{t("停止测速")}</Button>
              : <Button className="w-full sm:w-auto" disabled={invalidInput} onClick={() => start.mutate({ resourceType, resourceId, protocol, duration: Number(duration), rateMbps: protocol === "udp" ? Number(offeredRate) : 100, ...(showHostSelectors && selectedEntryId > 0 && selectedExitId > 0 ? { entryHostId: selectedEntryId, exitHostId: selectedExitId } : {}) })}><IconSwitch active={start.isPending} activeIcon={<SpinnerGapIcon className={cn("h-4 w-4", start.isPending && "justforward-icon-spin")} />} inactiveIcon={<GaugeIcon className="h-4 w-4" />} />{t("开始测速")}</Button>}
          </div>
          {status && <>
            <div className="grid divide-y divide-border border-t border-border pt-4 sm:grid-cols-2 sm:divide-x sm:divide-y-0"><Measurement direction="upload" title={t("上传（入口 → 出口）")} result={status.upload} udp={status.protocol === "udp"} /><Measurement direction="download" title={t("下载（出口 → 入口）")} result={status.download} udp={status.protocol === "udp"} /></div>
            {chart.length > 0 && <div className="h-36 min-w-0" aria-label={t("实时速度曲线")}><ResponsiveContainer width="100%" height="100%"><AreaChart data={chart} margin={SPEED_CHART_MARGIN}><CartesianGrid stroke="var(--color-kumo-hairline)" strokeDasharray="3 3" vertical={false} /><XAxis dataKey="second" type="number" domain={[0, status.duration * 2]} tickFormatter={formatSpeedSecond} tick={SPEED_AXIS_TICK} axisLine={SPEED_AXIS_LINE} tickLine={false} /><YAxis width={52} tick={SPEED_AXIS_TICK} axisLine={SPEED_AXIS_LINE} tickLine={false} /><Tooltip contentStyle={SPEED_TOOLTIP_CONTENT_STYLE} labelStyle={SPEED_TOOLTIP_LABEL_STYLE} labelFormatter={formatSpeedSecond} formatter={(v, key) => [rate(Number(v ?? 0)), key === "upload" ? t("上传") : t("下载")]} />{(["upload", "download"] as const).map((dir) => <Area key={dir} dataKey={dir} name={dir} stroke={DIRECTION_COLOR[dir]} fill={DIRECTION_COLOR[dir]} fillOpacity={0.12} isAnimationActive={false} />)}</AreaChart></ResponsiveContainer></div>}
            <div className="space-y-2 text-xs text-muted-foreground">
              <ol className="flex flex-wrap items-center gap-2">{status.route.map((node, i) => <li key={`${node.hostId}-${i}`} className="flex min-w-0 items-center gap-2">{i > 0 && <CaretRightIcon className="h-3.5 w-3.5 shrink-0" aria-hidden />}<span className="min-w-0 break-words rounded-[4px] border border-border bg-card bg-clip-padding px-2 py-1"><span className="font-medium text-foreground">{node.name}</span> {node.transport}{node.agentVersion && <span className="ml-1 font-mono tabular-nums text-muted-foreground">Agent {formatVersionLabel(node.agentVersion)}</span>}{node.osInfo && <span className="ml-1 text-muted-foreground">{node.osInfo}</span>}</span></li>)}</ol>
              <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono tabular-nums"><span>{status.protocol.toUpperCase()}</span><span>{status.duration}s ↑ / {status.duration}s ↓</span>{status.rateMbps > 0 && <span>{t("发送上限")} {rate(status.rateMbps)}</span>}<span>{new Date(status.createdAt).toLocaleString(getFormatLocale())}</span>{status.finishedAt && <span>{t("结束时间")} {new Date(status.finishedAt).toLocaleTimeString(getFormatLocale())}</span>}</div>
              {status.benchmark && <p className="font-mono text-[11px] tabular-nums text-muted-foreground/80">v{status.benchmark.formatVersion} · Panel {formatVersionLabel(status.benchmark.panelVersion) || status.benchmark.panelVersion}</p>}
            </div>
          </>}
        </div>
      </DialogContent>
    </Dialog>
  </>;
}
