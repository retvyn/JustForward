import { memo, useMemo, useState } from "react";
import { t, useLanguage } from "@/i18n";
import { useAuth } from "@/_core/hooks/useAuth";
import DashboardLayout from "@/components/DashboardLayout";
import { useMotionEnabled } from "@/components/MotionPolicy";
import OperationsDateFilter from "@/components/OperationsDateFilter";
import OperationsPeriodSummary from "@/components/OperationsPeriodSummary";
import Ranking, { operationsBytes as bytes } from "@/components/OperationsRanking";
import OperationsRefreshSelect from "@/components/OperationsRefreshSelect";
import { SummaryMetricCard } from "@/components/SummaryMetricCard";
import UserSelect from "@/components/UserSelect";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { useOperationsRefresh } from "@/hooks/useOperationsRefresh";
import { operationsRefreshOptions } from "@/lib/operationsRefresh";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";
import { ArrowLineDownIcon, ArrowLineUpIcon, ArrowsClockwiseIcon, HardDrivesIcon, PulseIcon, WarningCircleIcon } from "@phosphor-icons/react";
import { operationsDate } from "@shared/operations";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

const OPS_AXIS_PROPS = { tick: { fontSize: 10, fill: "var(--muted-foreground)", fontFamily: "var(--font-mono)" }, axisLine: { stroke: "var(--border)" }, tickLine: false } as const;
const OPS_TOOLTIP_CONTENT_STYLE = { backgroundColor: "var(--popover)", backgroundClip: "padding-box", border: "none", borderRadius: "8px", boxShadow: "var(--geist-shadow-elevated)", color: "var(--popover-foreground)", fontSize: "12px", fontFamily: "var(--font-mono)", fontVariantNumeric: "tabular-nums" } as const;
const OPS_TOOLTIP_LABEL_STYLE = { color: "var(--muted-foreground)" } as const;
const formatOpsTooltip = (v: unknown) => bytes(v);

const OperationsTrafficTrendCard = memo(function OperationsTrafficTrendCard({ trend, motionEnabled }: { trend: Array<{ date: string; bytesIn: number; bytesOut: number }>; motionEnabled: boolean }) {
  useLanguage();
  const [animated, setAnimated] = useState(false);
  const shouldAnim = motionEnabled && trend.length > 0 && !animated;
  return (
    <Card>
      <CardHeader><CardTitle className="font-heading text-[15px] font-[450] tracking-[-0.02em]">{t("流量趋势")}</CardTitle></CardHeader>
      <CardContent>
        <div className="h-64 min-w-0 overflow-hidden">
          {trend.length ? (
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trend}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                <XAxis dataKey="date" {...OPS_AXIS_PROPS} /><YAxis tickFormatter={bytes} width={80} {...OPS_AXIS_PROPS} />
                <Tooltip formatter={formatOpsTooltip} contentStyle={OPS_TOOLTIP_CONTENT_STYLE} labelStyle={OPS_TOOLTIP_LABEL_STYLE} />
                <Area isAnimationActive={shouldAnim} animationDuration={shouldAnim ? 220 : 0} onAnimationEnd={() => setAnimated(true)} type="monotone" dataKey="bytesIn" name={t("入向流量")} stroke="var(--traffic-in)" strokeWidth={1.75} fill="var(--traffic-in)" fillOpacity={0.14} />
                <Area isAnimationActive={shouldAnim} animationDuration={shouldAnim ? 220 : 0} type="monotone" dataKey="bytesOut" name={t("出向流量")} stroke="var(--traffic-out)" strokeWidth={1.5} strokeDasharray="4 3" fill="var(--traffic-out)" fillOpacity={0.07} />
              </AreaChart>
            </ResponsiveContainer>
          ) : <div className="flex h-full items-center justify-center text-sm text-muted-foreground">{t("暂无数据")}</div>}
        </div>
      </CardContent>
    </Card>
  );
});

export default function OperationsPage() {
  const { user } = useAuth(), motionEnabled = useMotionEnabled(), autoRefresh = useOperationsRefresh(user?.id), utils = trpc.useUtils();
  const [userScope, setUserScope] = useState("all"), today = operationsDate(), minimum = operationsDate(Date.now() / 1000 - 29 * 86400);
  const [from, setFrom] = useState(today), [to, setTo] = useState(today), [dates, setDates] = useState({ from: today, to: today });
  const scopeUserId: "self" | "all" | number = userScope === "self" || userScope === "all" ? userScope : Number(userScope);
  const overview = trpc.operations.overview.useQuery({ ...dates, userId: scopeUserId }, operationsRefreshOptions(autoRefresh.interval));
  const trend = useMemo(() => (overview.data?.trend || []).map((r: any) => ({ ...r, date: operationsDate(Number(r.dayStart)), bytesIn: Number(r.bytesIn), bytesOut: Number(r.bytesOut) })), [overview.data?.trend]);
  const { totalIn, totalOut } = useMemo(() => trend.reduce((acc, r: any) => ({ totalIn: acc.totalIn + r.bytesIn, totalOut: acc.totalOut + r.bytesOut }), { totalIn: 0, totalOut: 0 }), [trend]);
  const { online, hostCount } = useMemo(() => (overview.data?.current || []).reduce((acc, r: any) => {
    const count = Number(r.count) || 0;
    return { online: acc.online + (r.isOnline === true || Number(r.isOnline) === 1 ? count : 0), hostCount: acc.hostCount + count };
  }, { online: 0, hostCount: 0 }), [overview.data?.current]);
  const cards = [
    { title: t("入向流量"), value: bytes(totalIn), icon: ArrowLineDownIcon, direction: "inbound" as const },
    { title: t("出向流量"), value: bytes(totalOut), icon: ArrowLineUpIcon, direction: "outbound" as const },
    { title: t("总流量"), value: bytes(totalIn + totalOut), icon: PulseIcon },
    { title: t("当前在线主机"), value: `${online}/${hostCount}`, icon: HardDrivesIcon },
  ];
  const rankings = [
    { title: t("用户流量排行"), rows: overview.data?.users || [] },
    { title: t("主机流量排行"), rows: overview.data?.hosts || [] },
    { title: t("规则流量排行"), rows: overview.data?.rules || [], ruleLabels: true },
    { title: t("资源流量排行"), rows: overview.data?.resources || [] },
  ];
  return (
    <DashboardLayout>
      <div className="w-full min-w-0 space-y-6">
        <div className="pearl-page-header">
          <div><h1 className="text-balance font-heading text-[22px] font-[450] tracking-[-0.03em] text-foreground sm:text-2xl">{t("运维看板")}</h1><OperationsPeriodSummary {...dates} /></div>
          <div className="pearl-toolbar flex flex-wrap items-center gap-2" data-hit-gap-row="md">
            <OperationsRefreshSelect seconds={autoRefresh.seconds} onChange={autoRefresh.onChange} />
            <Button variant="outline" size="sm" className="gap-2" onClick={() => { void utils.operations.invalidate(); }} disabled={overview.isFetching}><ArrowsClockwiseIcon className={cn("size-4 shrink-0", overview.isFetching && "justforward-icon-spin")} />{t("刷新")}</Button>
          </div>
        </div>
        {(import.meta as any).env?.VITE_JUSTFORWARD_DEV_PANEL === "1" && <p className="rounded-[8px] border border-border bg-secondary/60 bg-clip-padding px-3 py-2 font-mono text-xs text-pretty text-muted-foreground">{t("本地演示数据，不代表真实流量或 IP 位置。")}</p>}
        <OperationsDateFilter from={from} to={to} minimum={minimum} today={today} onFromChange={setFrom} onToChange={setTo} onApply={() => setDates({ from, to })} onToday={() => { const v = operationsDate(); setFrom(v); setTo(v); setDates({ from: v, to: v }); }} onMonth={() => { setFrom(minimum); setTo(today); setDates({ from: minimum, to: today }); }}>
          <div className="min-w-0 space-y-2 lg:w-56">
            <Label htmlFor="operations-user" className="block leading-5">{t("用户")}</Label>
            <UserSelect id="operations-user" className="h-9" value={userScope} excludeUserId={user?.id} specialOptions={[{ value: "all", label: t("所有用户") }, { value: "self", label: t("管理员") }]} onValueChange={setUserScope} />
          </div>
        </OperationsDateFilter>
        {overview.error && <div role="alert" className="flex items-center gap-2 rounded-[8px] border border-destructive/35 bg-destructive/5 bg-clip-padding p-3 text-sm text-destructive"><WarningCircleIcon className="size-4 shrink-0" />{overview.error.message}</div>}
        <div className="stagger-children grid gap-4 sm:grid-cols-2 xl:grid-cols-4">{cards.map((c) => <SummaryMetricCard key={c.title} {...c} value={overview.isLoading ? "—" : c.value} />)}</div>
        <OperationsTrafficTrendCard trend={trend} motionEnabled={motionEnabled} />
        <div className="stagger-children grid items-start gap-4 md:grid-cols-2 xl:grid-cols-4">{rankings.map((r) => <Ranking key={r.title} {...r} />)}</div>
      </div>
    </DashboardLayout>
  );
}
