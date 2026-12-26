import { memo, useEffect, useMemo, useState } from "react";
import { t, useLanguage } from "@/i18n";
import { useAuth } from "@/_core/hooks/useAuth";
import DatePickerInput from "@/components/DatePickerInput";
import { useMotionEnabled } from "@/components/MotionPolicy";
import UserSelect from "@/components/UserSelect";
import { Button, Card, CardContent, CardHeader, CardTitle, Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger, Label, Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui";
import { usePageVisible } from "@/hooks/usePageVisible";
import { formatIecBytes } from "@/lib/formatBytes";
import { CHART_AXIS, CHART_TIP_STYLE, Field, lsGet, lsSet, MetricReadout, PageHeader, WithTip } from "@/lib/pagePrimitives";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";
import { ArrowLineDownIcon, ArrowLineUpIcon, ArrowsClockwiseIcon, ArrowUpRightIcon, HardDrivesIcon, PulseIcon, WarningCircleIcon } from "@phosphor-icons/react";
import { operationsDate } from "@shared/billingTime";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { useLocation } from "wouter";

const REFRESH_SECONDS = [0, 30, 60, 180] as const;
type RefreshSeconds = (typeof REFRESH_SECONDS)[number];
const normRefresh = (v: unknown): RefreshSeconds => { const n = Number(v); return (typeof v === "string" || typeof v === "number") && String(v).trim() && REFRESH_SECONDS.includes(n as RefreshSeconds) ? (n as RefreshSeconds) : 60; };
const refreshKey = (uid?: number) => `justforward.operations.refreshSeconds:${uid || 0}`;
type RankingRow = { id: string | number; name?: string | null; bytesIn: number | string; bytesOut: number | string };

const RankingEntries = ({ rows, max, ruleLabels }: { rows: RankingRow[]; max: number; ruleLabels: boolean }) => (
  <ol className="space-y-3">{rows.map((row, idx) => {
    const label = row.name?.trim() || (ruleLabels ? t("规则 #{0}", [row.id]) : `#${row.id}`), total = Number(row.bytesIn) + Number(row.bytesOut), pct = Math.max(0, Math.min(100, (100 * total) / max));
    return (
      <li key={row.id} className="min-w-0 space-y-2">
        <div className="flex items-center justify-between gap-3 text-[13px]"><span className="flex min-w-0 items-center gap-2"><span className="w-5 shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">{String(idx + 1).padStart(2, "0")}</span><span className="truncate font-[450] text-foreground" title={ruleLabels ? `${label} · #${row.id}` : label}>{label}</span></span><span className="shrink-0 font-mono text-xs tabular-nums text-muted-foreground">{formatIecBytes(total)}</span></div>
        <div className="h-1 overflow-hidden rounded-full bg-secondary"><div className="h-full w-full rounded-full bg-foreground will-change-transform transition-transform duration-200 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none" style={{ transform: `translateX(-${100 - pct}%)` }} /></div>
      </li>
    );
  })}</ol>
);

function RankingCard({ title, rows, ruleLabels = false }: { title: string; rows: RankingRow[]; ruleLabels?: boolean }) {
  const ranked = rows.slice(0, 10), max = Math.max(1, ...ranked.map((r) => Number(r.bytesIn) + Number(r.bytesOut)));
  return (
    <Dialog>
      <Card className="min-w-0 self-start">
        <CardHeader className="flex-row items-center justify-between gap-2 space-y-0 pb-3">
          <CardTitle className="min-w-0 font-heading text-[14px] font-[450] tracking-[-0.015em]">{title}</CardTitle>
          {ranked.length > 5 && <DialogTrigger asChild><Button variant="ghost" size="sm" className="h-8 shrink-0 gap-1 px-2 text-xs text-muted-foreground" aria-label={`${title} · ${t("更多")}`}>{t("更多")}<ArrowUpRightIcon className="size-3.5" /></Button></DialogTrigger>}
        </CardHeader>
        <CardContent>{!ranked.length ? <p className="text-sm text-muted-foreground">{t("暂无数据")}</p> : <RankingEntries rows={ranked.slice(0, 5)} max={max} ruleLabels={ruleLabels} />}</CardContent>
      </Card>
      <DialogContent className="sm:max-w-xl"><DialogHeader><DialogTitle>{title}</DialogTitle></DialogHeader><RankingEntries rows={ranked} max={max} ruleLabels={ruleLabels} /></DialogContent>
    </Dialog>
  );
}

const OperationsTrafficTrendCard = memo(function OperationsTrafficTrendCard({ trend, motionEnabled }: { trend: Array<{ date: string; bytesIn: number; bytesOut: number }>; motionEnabled: boolean }) {
  useLanguage();
  const [animated, setAnimated] = useState(false), shouldAnim = motionEnabled && trend.length > 0 && !animated;
  return (
    <Card>
      <CardHeader><CardTitle className="font-heading text-[15px] font-[450] tracking-[-0.02em]">{t("流量趋势")}</CardTitle></CardHeader>
      <CardContent><div className="h-64 min-w-0 overflow-hidden">{trend.length ? (
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={trend}>
            <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
            <XAxis dataKey="date" {...CHART_AXIS} /><YAxis tickFormatter={formatIecBytes} width={80} {...CHART_AXIS} />
            <Tooltip formatter={(v) => formatIecBytes(Array.isArray(v) ? v[0] : v)} contentStyle={CHART_TIP_STYLE} labelStyle={{ color: "var(--muted-foreground)" }} />
            <Area isAnimationActive={shouldAnim} animationDuration={shouldAnim ? 220 : 0} onAnimationEnd={() => setAnimated(true)} type="monotone" dataKey="bytesIn" name={t("入向流量")} stroke="var(--traffic-in)" strokeWidth={1.75} fill="var(--traffic-in)" fillOpacity={0.14} />
            <Area isAnimationActive={shouldAnim} animationDuration={shouldAnim ? 220 : 0} type="monotone" dataKey="bytesOut" name={t("出向流量")} stroke="var(--traffic-out)" strokeWidth={1.5} strokeDasharray="4 3" fill="var(--traffic-out)" fillOpacity={0.07} />
          </AreaChart>
        </ResponsiveContainer>
      ) : <div className="flex h-full items-center justify-center text-sm text-muted-foreground">{t("暂无数据")}</div>}</div></CardContent>
    </Card>
  );
});

export default function OperationsPage() {
  const { user } = useAuth(), motionEnabled = useMotionEnabled(), utils = trpc.useUtils(), [location] = useLocation(), visible = usePageVisible();
  const [refreshSec, setRefreshSec] = useState<RefreshSeconds>(() => normRefresh(lsGet(refreshKey(user?.id))));
  useEffect(() => { setRefreshSec(normRefresh(lsGet(refreshKey(user?.id)))); }, [user?.id]);
  const refreshMs: number | false = visible && location.split("?")[0] === "/operations" && refreshSec > 0 ? refreshSec * 1000 : false;
  const [userScope, setUserScope] = useState("all"), today = operationsDate(), minimum = operationsDate(Date.now() / 1000 - 29 * 86400);
  const [from, setFrom] = useState(today), [to, setTo] = useState(today), [dates, setDates] = useState({ from: today, to: today });
  const scopeUserId: "self" | "all" | number = userScope === "self" || userScope === "all" ? userScope : Number(userScope);
  const overview = trpc.operations.overview.useQuery({ ...dates, userId: scopeUserId }, { refetchInterval: refreshMs === false ? false : adaptivePollingInterval(refreshMs), refetchIntervalInBackground: false, refetchOnWindowFocus: false, refetchOnReconnect: false });
  const trend = useMemo(() => (overview.data?.trend || []).map((r: any) => ({ ...r, date: operationsDate(Number(r.dayStart)), bytesIn: Number(r.bytesIn), bytesOut: Number(r.bytesOut) })), [overview.data?.trend]);
  const { totalIn, totalOut } = useMemo(() => trend.reduce((a, r: any) => ({ totalIn: a.totalIn + r.bytesIn, totalOut: a.totalOut + r.bytesOut }), { totalIn: 0, totalOut: 0 }), [trend]);
  const { online, hostCount } = useMemo(() => (overview.data?.current || []).reduce((a, r: any) => { const c = Number(r.count) || 0; return { online: a.online + (r.isOnline === true || Number(r.isOnline) === 1 ? c : 0), hostCount: a.hostCount + c }; }, { online: 0, hostCount: 0 }), [overview.data?.current]);
  const cards = [{ title: t("入向流量"), value: formatIecBytes(totalIn), icon: ArrowLineDownIcon, direction: "inbound" as const }, { title: t("出向流量"), value: formatIecBytes(totalOut), icon: ArrowLineUpIcon, direction: "outbound" as const }, { title: t("总流量"), value: formatIecBytes(totalIn + totalOut), icon: PulseIcon }, { title: t("当前在线主机"), value: `${online}/${hostCount}`, icon: HardDrivesIcon }];
  const rankings = [{ title: t("用户流量排行"), rows: overview.data?.users || [] }, { title: t("主机流量排行"), rows: overview.data?.hosts || [] }, { title: t("规则流量排行"), rows: overview.data?.rules || [], ruleLabels: true }, { title: t("资源流量排行"), rows: overview.data?.resources || [] }];
  const periodStart = dates.from.replaceAll("-", "/"), periodEnd = dates.to.replaceAll("-", "/");
  return (
    <div className="w-full min-w-0 space-y-6">
      <PageHeader title={t("运维看板")} meta={<p className="mt-1 font-mono text-xs tabular-nums text-muted-foreground">{dates.from === dates.to ? periodStart : `${periodStart} – ${periodEnd}`} · UTC+8</p>} actions={
        <div className="pearl-toolbar flex flex-wrap items-center gap-2" data-hit-gap-row="md">
          <div className="flex items-center gap-2">
            <WithTip tip={t("仅在当前页面可见时自动刷新")}><Label htmlFor="operations-refresh" className="shrink-0 text-sm text-muted-foreground">{t("自动刷新")}</Label></WithTip>
            <Select value={String(refreshSec)} onValueChange={(v) => { const n = normRefresh(v); setRefreshSec(n); lsSet(refreshKey(user?.id), String(n)); }}><SelectTrigger id="operations-refresh" className="h-10 w-28 font-mono tabular-nums"><SelectValue>{refreshSec ? `${refreshSec}s` : t("不刷新")}</SelectValue></SelectTrigger><SelectContent>{REFRESH_SECONDS.map((v) => <SelectItem key={v} value={String(v)} className="font-mono tabular-nums">{v ? `${v}s` : t("不刷新")}</SelectItem>)}</SelectContent></Select>
          </div>
          <Button variant="outline" size="sm" className="gap-2" onClick={() => void utils.operations.invalidate()} disabled={overview.isFetching}><ArrowsClockwiseIcon className={cn("size-4 shrink-0", overview.isFetching && "justforward-icon-spin")} />{t("刷新")}</Button>
        </div>
      } />
      {(import.meta as any).env?.VITE_JUSTFORWARD_DEV_PANEL === "1" && <p className="rounded-[8px] border border-border bg-secondary/60 bg-clip-padding px-3 py-2 font-mono text-xs text-pretty text-muted-foreground">{t("本地演示数据，不代表真实流量或 IP 位置。")}</p>}
      <div className="geist-card pearl-toolbar grid grid-cols-1 items-end gap-3 p-4 sm:grid-cols-2 lg:flex lg:flex-wrap">
        <Field htmlFor="operations-from" label={t("开始日期")} labelClassName="block leading-5" className="min-w-0 lg:w-48"><DatePickerInput id="operations-from" min={minimum} max={to} value={from} onChange={setFrom} allowClear={false} /></Field>
        <Field htmlFor="operations-to" label={t("结束日期")} labelClassName="block leading-5" className="min-w-0 lg:w-48"><DatePickerInput id="operations-to" min={from} max={today} value={to} onChange={setTo} allowClear={false} /></Field>
        <Field htmlFor="operations-user" label={t("用户")} labelClassName="block leading-5" className="min-w-0 lg:w-56"><UserSelect id="operations-user" className="h-9" value={userScope} excludeUserId={user?.id} specialOptions={[{ value: "all", label: t("所有用户") }, { value: "self", label: t("管理员") }]} onValueChange={setUserScope} /></Field>
        <div data-hit-gap-row="md" className="flex min-w-0 flex-wrap items-center gap-2 sm:col-span-2">
          <Button onClick={() => setDates({ from, to })}>{t("查询")}</Button>
          <Button variant="outline" onClick={() => { const v = operationsDate(); setFrom(v); setTo(v); setDates({ from: v, to: v }); }}>{t("当天")}</Button>
          <Button variant="ghost" onClick={() => { setFrom(minimum); setTo(today); setDates({ from: minimum, to: today }); }}>{t("最近 30 天")}</Button>
        </div>
      </div>
      {overview.error && <div role="alert" className="flex items-center gap-2 rounded-[8px] border border-destructive/35 bg-destructive/5 bg-clip-padding p-3 text-sm text-destructive"><WarningCircleIcon className="size-4 shrink-0" />{overview.error.message}</div>}
      <div className="stagger-children grid gap-4 sm:grid-cols-2 xl:grid-cols-4">{cards.map((c) => <Card key={c.title} hoverable disableEnterAnimation className="h-full"><CardContent className="h-full p-4"><MetricReadout title={c.title} value={overview.isLoading ? "—" : c.value} icon={c.icon} direction={c.direction} /></CardContent></Card>)}</div>
      <OperationsTrafficTrendCard trend={trend} motionEnabled={motionEnabled} />
      <div className="stagger-children grid items-start gap-4 md:grid-cols-2 xl:grid-cols-4">{rankings.map((r) => <RankingCard key={r.title} {...r} />)}</div>
    </div>
  );
}
