import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowDownIcon, ArrowUpIcon, CaretRightIcon, CheckCircleIcon, GaugeIcon, ProhibitIcon, SpinnerGapIcon, WarningIcon } from "@phosphor-icons/react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { getFormatLocale, t } from "@/i18n";
import { useAuth } from "@/_core/hooks/useAuth";
import { useMotionEnabled } from "@/components/MotionPolicy";
import { Button, Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, IconMorph, Input, Label, Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui";
import { formatBytes } from "@/lib/formatBytes";
import { toast } from "@/lib/localizedToast";
import { SpinButton, TipIconButton } from "@/lib/pagePrimitives";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";
import { linkSpeedActive, type LinkSpeedDirection, type LinkSpeedMeasurement, type LinkSpeedSample, type LinkSpeedStatus } from "@shared/diagnostics";
import { hostTrafficExcluded, type HostTrafficPolicy } from "@shared/hostMeta";
import { formatVersionLabel } from "@shared/versions";

type LinkSpeedHostOption = { id: number; name: string; isOnline?: boolean | null } & HostTrafficPolicy;
const DIR_COLOR: Record<LinkSpeedDirection, string> = { upload: "var(--traffic-out)", download: "var(--traffic-in)" };
const STD_STOPS = [0, 5, 10, 50, 100, 250, 500, 1000], HI_STOPS = [0, 10, 50, 100, 500, 1000, 2500, 5000, 10000];
const AXIS = { tick: { fontSize: 10, fill: "var(--muted-foreground)", fontFamily: "var(--font-mono)" }, axisLine: { stroke: "var(--border)" }, tickLine: false } as const;
const TIP_STYLE = { backgroundColor: "var(--popover)", border: "none", borderRadius: "8px", boxShadow: "var(--geist-shadow-subtle-2)", color: "var(--popover-foreground)", fontFamily: "var(--font-mono)", fontSize: "12px" } as const;
const fmtSec = (v: unknown) => `${v}s`, rate = (v?: number) => `${(v || 0).toFixed(2)} Mbps`, compactMbps = (v?: number) => { const m = v || 0; return m.toFixed(m >= 1000 ? 0 : m >= 100 ? 1 : 2); };
const gaugeFrac = (mbps: number | undefined, stops: readonly number[]) => { const v = Number(mbps); if (!Number.isFinite(v) || v <= 0) return 0; const segs = stops.length - 1; for (let i = 1; i <= segs; i++) if (v <= stops[i]) return (i - 1 + (v - stops[i - 1]) / (stops[i] - stops[i - 1])) / segs; return 1; };
const peakOf = (samples: readonly LinkSpeedSample[], dir: LinkSpeedDirection) => samples.reduce((m, s) => (s.direction === dir && s.mbps > m ? s.mbps : m), 0);
const polar = (r: number, frac: number) => { const rad = ((135 + 270 * frac) * Math.PI) / 180; return { x: 160 + r * Math.cos(rad), y: 150 + r * Math.sin(rad) }; };

class PlaybackBuffer {
  id = ""; count = 0; private seen = 0; private queue: { count: number; at: number }[] = [];
  get pending() { return this.queue.length > 0; }
  receive(status: LinkSpeedStatus, now: number, animated = true) {
    const fresh = this.id !== status.id || status.samples.length < this.seen;
    if (fresh) { this.id = status.id; this.count = this.seen = 0; this.queue = []; }
    if (!animated || status.state === "error" || status.state === "cancelled" || (fresh && status.state === "completed")) { this.count = this.seen = status.samples.length; this.queue = []; return; }
    this.advance(now);
    for (let i = this.seen; i < status.samples.length; i++) { const prev = status.samples[i - 1], cur = status.samples[i], gap = prev?.direction === cur.direction ? Math.max(1, Math.min(500, cur.elapsedMs - prev.elapsedMs)) : 100; this.queue.push({ count: i + 1, at: Math.max(now, this.queue.at(-1)?.at ?? now) + gap }); }
    this.seen = status.samples.length;
    const shift = Math.max(0, (this.queue.at(-1)?.at ?? now) - now - 600);
    if (shift) for (const p of this.queue) p.at -= shift;
    this.advance(now);
  }
  advance(now: number) { while (this.queue.length && this.queue[0].at <= now) this.count = this.queue.shift()!.count; }
}
function usePlayback(status: LinkSpeedStatus | null | undefined, animated: boolean) {
  const buf = useRef(new PlaybackBuffer()), [view, setView] = useState({ id: "", count: 0, pending: false });
  useEffect(() => {
    if (!status) return;
    const pb = buf.current; pb.receive(status, performance.now(), animated);
    const pub = () => setView((p) => (p.id === pb.id && p.count === pb.count && p.pending === pb.pending ? p : { id: pb.id, count: pb.count, pending: pb.pending }));
    pub();
    if (!pb.pending) return;
    const timer = window.setInterval(() => { pb.advance(performance.now()); pub(); if (!pb.pending) window.clearInterval(timer); }, 25);
    return () => window.clearInterval(timer);
  }, [status, animated]);
  const immediate = !animated || status?.state === "error" || status?.state === "cancelled" || (view.id !== status?.id && status?.state === "completed"), count = view.id === status?.id ? view.count : 0;
  return { samples: immediate ? status?.samples ?? [] : status?.samples.slice(0, count) ?? [], pending: !immediate && !!status && (view.pending || count < status.samples.length) };
}
function DialArc({ r, color, frac, peakFrac, live, animated }: { r: number; color: string; frac: number; peakFrac: number; live: boolean; animated: boolean }) {
  const len = 0.75 * 2 * Math.PI * r, c = Math.max(0, Math.min(1, frac)), s = polar(r, 0), e = polar(r, 1), d = `M ${s.x.toFixed(2)} ${s.y.toFixed(2)} A ${r} ${r} 0 1 1 ${e.x.toFixed(2)} ${e.y.toFixed(2)}`;
  const pk = peakFrac > 0 && peakFrac - c > 0.004 ? { i: polar(r - 6, peakFrac), o: polar(r + 6, peakFrac) } : null, pip = live ? polar(r, c) : null;
  return <g><path d={d} fill="none" stroke="var(--muted)" strokeWidth={10} strokeLinecap="round" /><path d={d} fill="none" stroke={color} strokeWidth={10} strokeLinecap="round" strokeDasharray={`${len.toFixed(2)} ${len.toFixed(2)}`} strokeDashoffset={(len * (1 - c)).toFixed(2)} style={{ opacity: c > 0 ? 1 : 0 }} className={cn(animated && "transition-[stroke-dashoffset,opacity] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none")} />{pk && <line x1={pk.i.x} y1={pk.i.y} x2={pk.o.x} y2={pk.o.y} stroke={color} strokeWidth={2} strokeLinecap="round" />}{pip && <circle cx={pip.x} cy={pip.y} r={7.5} fill="var(--background)" stroke={color} strokeWidth={3} />}</g>;
}
const DirIcon = ({ direction, className }: { direction: LinkSpeedDirection; className?: string }) => { const Icon = direction === "upload" ? ArrowUpIcon : ArrowDownIcon; return <Icon className={cn("h-4 w-4 shrink-0", className)} style={{ color: DIR_COLOR[direction] }} aria-hidden />; };
function Measurement({ direction, title, result, udp }: { direction: LinkSpeedDirection; title: string; result?: LinkSpeedMeasurement; udp: boolean }) {
  const rows: Array<[string, string]> = result ? [[t("峰值速度"), rate(result.peakMbps)], [t("接收数据量"), formatBytes(result.bytes)], [t("实际时长"), `${(result.durationMs / 1000).toFixed(2)} s`], ...(udp ? [[t("接收 / 发送包数"), `${result.packets || 0} / ${result.sentPackets || 0}`], [t("丢包"), `${result.lostPackets || 0} (${(result.lossPercent || 0).toFixed(2)}%)`], [t("抖动"), `${(result.jitterMs || 0).toFixed(2)} ms`]] as Array<[string, string]> : [])] : [];
  return <div className="min-w-0 pt-3 sm:pt-0 sm:first:pr-5 sm:last:pl-5"><p className="flex items-center gap-2 text-sm text-muted-foreground"><DirIcon direction={direction} />{title}</p><p className="mt-2 text-2xl font-semibold tabular-nums">{result ? result.mbps.toFixed(2) : "—"}<span className="ml-2 text-sm font-normal text-muted-foreground">Mbps</span></p>{rows.length > 0 && <dl className="mt-3 grid grid-cols-2 gap-x-3 gap-y-2 border-t border-border pt-3 text-xs">{rows.map(([k, v]) => <div key={k} className="contents"><dt className="text-muted-foreground">{k}</dt><dd className="text-right font-mono tabular-nums">{v}</dd></div>)}</dl>}</div>;
}

export function LinkSpeedTestButton({ resourceType, resourceId, name, entryHosts, exitHosts, loadBalanceStrategy }: { resourceType: "tunnel" | "chain"; resourceId: number; name: string; entryHosts?: LinkSpeedHostOption[]; exitHosts?: LinkSpeedHostOption[]; loadBalanceStrategy?: string | null }) {
  const [open, setOpen] = useState(false), [protocol, setProtocol] = useState<"tcp" | "udp">("tcp"), [duration, setDuration] = useState("10"), [offeredRate, setOfferedRate] = useState("100"), [initial, setInitial] = useState<LinkSpeedStatus | null>(null);
  const entryList = useMemo(() => (entryHosts || []).filter((h) => Number(h?.id) > 0), [entryHosts]), exitList = useMemo(() => (exitHosts || []).filter((h) => Number(h?.id) > 0), [exitHosts]);
  const pickDef = (list: LinkSpeedHostOption[]) => Number((list.find((h) => !!h.isOnline && !hostTrafficExcluded(h)) ?? list[0])?.id || 0);
  const [entryId, setEntryId] = useState(() => pickDef(entryList)), [exitId, setExitId] = useState(() => pickDef(exitList));
  useEffect(() => setEntryId((p) => (entryList.some((h) => Number(h.id) === p) ? p : pickDef(entryList))), [entryList, resourceId]);
  useEffect(() => setExitId((p) => (exitList.some((h) => Number(h.id) === p) ? p : pickDef(exitList))), [exitList, resourceId]);
  const showSel = resourceType === "tunnel" && entryList.length > 0 && exitList.length > 0, selEntry = entryList.find((h) => Number(h.id) === entryId) ?? null, selExit = exitList.find((h) => Number(h.id) === exitId) ?? null;
  const hostPairIssue = showSel ? (!selEntry || !selExit ? t("请选择测速入口与出口主机") : entryId === exitId ? t("测速入口主机和出口主机不能相同") : hostTrafficExcluded(selEntry) ? t("入口主机「{0}」月流量已达限，已在隧道中禁用", [selEntry.name]) : hostTrafficExcluded(selExit) ? t("出口主机「{0}」月流量已达限，已在隧道中禁用", [selExit.name]) : !selEntry.isOnline ? t("入口主机「{0}」当前离线", [selEntry.name]) : !selExit.isOnline ? t("出口主机「{0}」当前离线", [selExit.name]) : null) : null;
  const isFallback = String(loadBalanceStrategy || "").trim().toLowerCase() === "fallback";
  const fmtHost = (h: LinkSpeedHostOption, roleTag?: string) => { const tags = [roleTag, hostTrafficExcluded(h) ? t("月流量达限") : !h.isOnline ? t("离线") : ""].filter(Boolean); return tags.length ? `${h.name} (${tags.join(" · ")})` : h.name; };
  const motionEnabled = useMotionEnabled(), { user } = useAuth(), utils = trpc.useUtils();
  const last = trpc.linkSpeed.latest.useQuery({ resourceType, resourceId }, { enabled: open, staleTime: 0 });
  useEffect(() => setInitial(null), [resourceType, resourceId]);
  const query = trpc.linkSpeed.status.useQuery({ id: initial?.id || "00000000-0000-0000-0000-000000000000" }, { enabled: open && !!initial, refetchInterval: (q) => (q.state.error?.data?.code === "NOT_FOUND" || !linkSpeedActive(q.state.data?.state || initial?.state) ? false : adaptivePollingInterval(500)(q)), refetchIntervalInBackground: false });
  const status = query.data?.id === initial?.id ? query.data : initial, jobLost = query.error?.data?.code === "NOT_FOUND", active = !jobLost && linkSpeedActive(status?.state);
  useEffect(() => setInitial((p) => (!open ? null : !last.data ? p : !p ? (last.isFetching ? null : last.data) : !last.isFetching && !active && last.data.id !== p.id ? last.data : p)), [open, last.data, last.isFetching, active]);
  const onJob = { onSuccess: (r: LinkSpeedStatus) => { void utils.linkSpeed.latest.cancel({ resourceType, resourceId }); setInitial(r); utils.linkSpeed.latest.setData({ resourceType, resourceId }, r); utils.linkSpeed.status.setData({ id: r.id }, r); }, onError: (e: { message: string }) => toast.error(e.message) };
  const start = trpc.linkSpeed.start.useMutation(onJob), cancel = trpc.linkSpeed.cancel.useMutation(onJob);
  const playback = usePlayback(status, open && motionEnabled && !jobLost), samples = playback.samples, latest = samples.at(-1);
  const displayState = playback.pending ? latest?.direction ?? status?.samples[0]?.direction ?? status?.state : status?.state;
  const liveDir = !jobLost && (active || playback.pending) && (displayState === "upload" || displayState === "download") ? displayState : undefined;
  const liveMbps = liveDir && latest?.direction === liveDir ? latest.mbps : 0, phaseSec = status?.duration || Number(duration) || 10;
  const phasePct = (d: LinkSpeedDirection) => !status ? 0 : displayState === "completed" || (d === "upload" && displayState === "download") ? 100 : displayState !== d ? (status[d] ? 100 : 0) : Math.min(100, ((latest?.direction === d ? latest.elapsedMs : 0) / (status.duration * 1000)) * 100);
  const ulPeak = useMemo(() => (open ? (status?.upload?.peakMbps ?? peakOf(samples, "upload")) : 0), [open, status?.upload?.peakMbps, samples]);
  const dlPeak = useMemo(() => (open ? (status?.download?.peakMbps ?? peakOf(samples, "download")) : 0), [open, status?.download?.peakMbps, samples]);
  const stops = useMemo(() => (open ? (Math.max(ulPeak, dlPeak, status?.upload?.mbps || 0, status?.download?.mbps || 0) > 1000 ? HI_STOPS : STD_STOPS) : []), [open, ulPeak, dlPeak, status?.upload?.mbps, status?.download?.mbps]);
  const chart = useMemo(() => (!open || !samples.length ? [] : samples.map((s) => ({ second: Number(((s.elapsedMs + (s.direction === "download" ? (status?.duration || 10) * 1000 : 0)) / 1000).toFixed(2)), [s.direction]: s.mbps }))), [open, samples, status?.duration]);
  const stateLabel = status ? ({ preparing: t("准备链路"), upload: t("上传测速中"), download: t("下载测速中"), completed: t("测速完成"), cancelled: t("已取消"), error: t("测速失败") })[displayState || status.state] : t("等待测速数据");
  const gaugeLabel = [stateLabel, status?.upload ? `${t("上传")} ${rate(status.upload.mbps)}` : "", status?.download ? `${t("下载")} ${rate(status.download.mbps)}` : "", liveDir ? rate(liveMbps) : ""].filter(Boolean).join("，");
  const locked = active || start.isPending, invalidInput = start.isPending || !!hostPairIssue || !Number.isInteger(Number(duration)) || Number(duration) < 3 || Number(duration) > 30 || (protocol === "udp" && (!Number.isFinite(Number(offeredRate)) || Number(offeredRate) < 1 || Number(offeredRate) > 1000));
  if (user?.role !== "admin") return null;
  const iconKey = active && status?.state === "preparing" ? "preparing" : status?.state === "error" ? "error" : status?.state === "cancelled" ? "cancelled" : "idle";
  const durId = `speed-duration-${resourceType}-${resourceId}`, rateId = `speed-rate-${resourceType}-${resourceId}`;
  return <>
    <TipIconButton label={t("链路测速")} icon={<GaugeIcon className="h-3.5 w-3.5" />} onClick={() => setOpen(true)} />
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent className="grid-rows-[auto_minmax(0,1fr)] !overflow-hidden sm:max-w-2xl">
        <DialogHeader><DialogTitle className="flex items-center gap-2"><GaugeIcon className="h-5 w-5" />{t("链路测速")}</DialogTitle><DialogDescription>{name}</DialogDescription></DialogHeader>
        <div className="-mx-1 min-h-0 space-y-4 overflow-y-auto overscroll-contain px-1 py-1">
          <div className="space-y-3">
            <div className="relative mx-auto w-full max-w-[340px]">
              <svg viewBox="0 0 320 256" role="img" aria-label={gaugeLabel} className="block aspect-[5/4] w-full select-none">
                <DialArc r={132} color={DIR_COLOR.download} frac={gaugeFrac(liveDir === "download" ? liveMbps : status?.download?.mbps, stops)} peakFrac={gaugeFrac(status?.download || liveDir === "download" ? dlPeak : 0, stops)} live={liveDir === "download"} animated={motionEnabled} />
                <DialArc r={116} color={DIR_COLOR.upload} frac={gaugeFrac(liveDir === "upload" ? liveMbps : status?.upload?.mbps, stops)} peakFrac={gaugeFrac(status?.upload || liveDir === "upload" ? ulPeak : 0, stops)} live={liveDir === "upload"} animated={motionEnabled} />
                {stops.length > 1 && stops.map((stop, i) => { const pt = polar(92, i / (stops.length - 1)); return <text key={stop} x={pt.x} y={pt.y} textAnchor="middle" dominantBaseline="central" className="fill-muted-foreground font-mono text-[11px] tabular-nums">{stop >= 1000 ? `${stop / 1000}G` : String(stop)}</text>; })}
              </svg>
              <div className="pointer-events-none absolute inset-x-0 top-[58.6%] flex -translate-y-1/2 flex-col items-center px-16 text-center">
                <div className="flex flex-col items-center" aria-live="polite">
                  {liveDir ? <><span className="text-[2.5rem] font-semibold leading-none tracking-tight tabular-nums">{compactMbps(liveMbps)}</span><span className="mt-1 text-xs text-muted-foreground">Mbps</span><span className="mt-2 flex items-center gap-1 text-sm"><DirIcon direction={liveDir} />{stateLabel}</span></>
                    : status?.state === "completed" ? <>{(["download", "upload"] as const).map((d) => <span key={d} className="flex items-center gap-2 text-[1.75rem] font-semibold leading-tight tabular-nums"><DirIcon direction={d} className="h-5 w-5" />{compactMbps(status[d]?.mbps)}</span>)}<span className="mt-1 text-xs text-muted-foreground">Mbps</span><span className="mt-2 flex items-center gap-1 text-sm text-muted-foreground"><CheckCircleIcon className="h-4 w-4" aria-hidden />{stateLabel}</span></>
                    : <><IconMorph activeKey={iconKey} items={[{ key: "preparing", icon: <SpinnerGapIcon className={cn("h-7 w-7 text-muted-foreground", iconKey === "preparing" && "justforward-icon-spin")} /> }, { key: "error", icon: <WarningIcon className="h-7 w-7 text-destructive" /> }, { key: "cancelled", icon: <ProhibitIcon className="h-7 w-7 text-muted-foreground" /> }, { key: "idle", icon: <GaugeIcon className="h-7 w-7 text-muted-foreground" /> }]} /><span className={cn("mt-2 text-sm text-muted-foreground", status?.state === "error" && "text-destructive")}>{stateLabel}</span></>}
                </div>
              </div>
            </div>
            <div className="mx-auto grid max-w-md grid-cols-2 gap-2">
              {([["upload", t("上传")], ["download", t("下载")]] as const).map(([dir, lbl]) => {
                const pct = phasePct(dir);
                return <div key={dir} className="min-w-0"><div className="h-1 overflow-hidden rounded-full bg-muted" role="progressbar" aria-label={lbl} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(pct)}><div className={cn("h-full w-full origin-left rounded-full motion-reduce:transition-none", motionEnabled && "transition-transform duration-150 ease-[cubic-bezier(0.2,0,0,1)]")} style={{ transform: `scaleX(${Math.max(0, Math.min(100, pct)) / 100})`, backgroundColor: DIR_COLOR[dir] }} /></div><p className="mt-2 flex items-center justify-between text-xs text-muted-foreground"><span className="flex items-center gap-1"><DirIcon direction={dir} className="h-3 w-3" />{lbl}</span><span className="font-mono tabular-nums">{phaseSec}s</span></p></div>;
              })}
            </div>
          </div>
          {status?.error && <p role="alert" className="text-sm text-destructive">{t(status.error)}</p>}
          {query.error && <p role="alert" className="text-sm text-destructive">{t(query.error.message)}</p>}
          {showSel && (
            <div className="space-y-2 border-t border-border pt-4">
              <div className="grid gap-3 sm:grid-cols-2">
                {([{ label: t("测速入口主机"), ph: t("选择入口主机"), list: entryList, val: entryId, set: setEntryId, isExit: false }, { label: t("测速出口主机"), ph: t("选择出口主机"), list: exitList, val: exitId, set: setExitId, isExit: true }]).map((s) => (
                  <div key={s.label} className="min-w-0 space-y-1"><Label className="text-xs text-muted-foreground">{s.label}</Label><Select value={s.val > 0 ? String(s.val) : ""} onValueChange={(v) => s.set(Number(v))} disabled={locked}><SelectTrigger className="h-9 text-xs"><SelectValue placeholder={s.ph} /></SelectTrigger><SelectContent>{s.list.map((h, idx) => <SelectItem key={h.id} value={String(h.id)}><span className="inline-flex items-center gap-2"><span className={cn("size-2 shrink-0 rounded-full", hostTrafficExcluded(h) ? "bg-foreground/60" : h.isOnline ? "bg-[#297a3a] dark:bg-[#3dd68c]" : "bg-destructive")} /><span>{fmtHost(h, s.isExit && isFallback && s.list.length > 1 ? (idx === 0 ? t("主") : t("备 {0}", [idx])) : undefined)}</span></span></SelectItem>)}</SelectContent></Select></div>
                ))}
              </div>
              {hostPairIssue && <p className="text-xs text-destructive">{hostPairIssue}</p>}
            </div>
          )}
          <div className="flex flex-wrap items-end gap-3 border-t border-border pt-4">
            <div className="space-y-2"><Label className="flex h-8 items-start">{t("协议")}</Label><div role="radiogroup" aria-label={t("协议")} className="pearl-segmented grid h-10 grid-cols-2 gap-1 rounded-[8px] bg-secondary p-1">{(["tcp", "udp"] as const).map((v) => <button key={v} type="button" role="radio" aria-checked={protocol === v} disabled={locked} onClick={() => setProtocol(v)} className={cn("group relative flex h-8 min-h-8 min-w-0 items-center justify-center gap-2 rounded-[4px] border-0 px-4 text-center text-[13px] font-[450] transition-[transform,background-color,color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] active:scale-[0.98] [@media(pointer:coarse)]:h-11 motion-reduce:transition-none", protocol === v ? "bg-card text-foreground shadow-[0_1px_2px_rgba(0,0,0,0.06)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]" : "text-muted-foreground hover:text-foreground", locked && "cursor-not-allowed opacity-50 hover:text-muted-foreground active:scale-100")}>{v.toUpperCase()}</button>)}</div></div>
            <div className="min-w-32 flex-1 space-y-2"><Label className="flex h-8 items-start" htmlFor={durId}>{t("每方向时长")}</Label><div className="relative"><Input id={durId} className="pr-10 font-mono tabular-nums" type="number" min={3} max={30} value={duration} onChange={(e) => setDuration(e.target.value)} disabled={locked} /><span className="pointer-events-none absolute inset-y-0 right-3 flex items-center text-xs text-muted-foreground" aria-hidden="true">{t("秒")}</span></div></div>
            {protocol === "udp" && <div className="min-w-32 flex-1 space-y-2"><Label className="flex h-8 items-start" htmlFor={rateId}>{t("UDP 发送速率")}</Label><div className="relative"><Input id={rateId} className="pr-14 font-mono tabular-nums" type="number" min={1} max={1000} value={offeredRate} onChange={(e) => setOfferedRate(e.target.value)} disabled={locked} /><span className="pointer-events-none absolute inset-y-0 right-3 flex items-center text-xs text-muted-foreground" aria-hidden="true">Mbps</span></div></div>}
            {active ? <Button variant="outline" className="w-full sm:w-auto" disabled={cancel.isPending} onClick={() => status && cancel.mutate({ id: status.id })}>{t("停止测速")}</Button>
              : <SpinButton pending={start.isPending} icon={<GaugeIcon className="h-4 w-4" />} className="w-full sm:w-auto" disabled={invalidInput} onClick={() => start.mutate({ resourceType, resourceId, protocol, duration: Number(duration), rateMbps: protocol === "udp" ? Number(offeredRate) : 100, ...(showSel && entryId > 0 && exitId > 0 ? { entryHostId: entryId, exitHostId: exitId } : {}) })}>{t("开始测速")}</SpinButton>}
          </div>
          {status && <>
            <div className="grid divide-y divide-border border-t border-border pt-4 sm:grid-cols-2 sm:divide-x sm:divide-y-0"><Measurement direction="upload" title={t("上传（入口 → 出口）")} result={status.upload} udp={status.protocol === "udp"} /><Measurement direction="download" title={t("下载（出口 → 入口）")} result={status.download} udp={status.protocol === "udp"} /></div>
            {chart.length > 0 && <div className="h-36 min-w-0" aria-label={t("实时速度曲线")}><ResponsiveContainer width="100%" height="100%"><AreaChart data={chart} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}><CartesianGrid stroke="var(--color-kumo-hairline)" strokeDasharray="3 3" vertical={false} /><XAxis dataKey="second" type="number" domain={[0, status.duration * 2]} tickFormatter={fmtSec} {...AXIS} /><YAxis width={52} {...AXIS} /><Tooltip contentStyle={TIP_STYLE} labelStyle={{ color: "var(--muted-foreground)" }} labelFormatter={fmtSec} formatter={(v, key) => [rate(Number(v ?? 0)), t(key === "upload" ? "上传" : "下载")]} />{(["upload", "download"] as const).map((dir) => <Area key={dir} dataKey={dir} name={dir} stroke={DIR_COLOR[dir]} fill={DIR_COLOR[dir]} fillOpacity={0.12} isAnimationActive={false} />)}</AreaChart></ResponsiveContainer></div>}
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
