import { getFormatLocale, t as translateText, useLanguage } from "@/i18n";
import { useAuth } from "@/_core/hooks/useAuth";
import AnimatedStatValue, { StatValuePersistenceContext } from "@/components/AnimatedStatValue";
import DashboardLayout from "@/components/DashboardLayout";
import { MetricReadout } from "@/components/MetricReadout";
import { useMotionEnabled } from "@/components/MotionPolicy";
import PanelStartView from "@/components/PanelStartView";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Skeleton } from "@/components/ui/skeleton";
import { formatBytes, formatBytesInGB } from "@/lib/formatBytes";
import { toast } from "@/lib/localizedToast";
import { pollingInterval } from "@/lib/polling";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { evaluateQuickStart } from "@/lib/quickStart";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";
import { ArrowLineDownIcon, ArrowLineUpIcon, ArrowRightIcon, ArrowsLeftRightIcon, ChartBarIcon, CheckCircleIcon, HardDrivesIcon, InfoIcon, LightningIcon, PathIcon, PulseIcon, ShieldIcon, WifiHighIcon } from "@phosphor-icons/react";
import { memo, useEffect, useMemo, useState } from "react";
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip as RTooltip, XAxis, YAxis } from "recharts";
import { Redirect, useLocation } from "wouter";

const WELCOME_KEY = "justforward.loginWelcome", RULE_ACTIVE_COLOR = "var(--chart-1)", PIE_MAX = 5;
const PIE_COLORS = ["var(--chart-1)", "var(--chart-2)", "var(--chart-4)", "var(--chart-5)", "var(--chart-3)", "#14b8a6", "#ec4899", "#f97316", "#64748b", "#a3a3a3"];
const TIP_STYLE = { backgroundColor: "var(--color-kumo-overlay)", borderColor: "var(--color-kumo-line)", color: "var(--text-color-kumo-default)" } as const;
const AREA_MARGIN = { top: 10, right: 16, left: 0, bottom: 0 } as const;
const PIE_MARGIN = { top: 4, right: 4, bottom: 4, left: 4 } as const;
const PIE_TOOLTIP_WRAPPER = { pointerEvents: "none" } as const;
const AXIS_TICK = { fontSize: 11, fill: "var(--text-color-kumo-subtle)" } as const;
const AXIS_LINE = { stroke: "var(--color-kumo-hairline)" } as const;
const AREA_CURSOR = { stroke: "var(--color-kumo-line)", strokeDasharray: "3 3" } as const;
const AREA_Y_DOMAIN: [number, (m: number) => number] = [0, (m: number) => Math.max(1024, Math.ceil((m || 0) * 1.2))];
const formatAreaYAxis = (v: number) => formatBytes(v).replace(" ", "\u00A0");
type TrafficPieDatum = { id: number | string; name: string; value: number; color: string; percent: number };
type TrafficSectionData = Array<{ id: number; name: string; value: number }>;
type TrafficSeriesPoint = { label: string; fullLabel: string; bytesIn: number; bytesOut: number };

const fmtTime = (v: string | Date) => { const d = new Date(v); if (Number.isNaN(d.getTime())) return "-"; const p = (n: number) => String(n).padStart(2, "0"); return `${p(d.getMonth() + 1)}/${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`; };
const fmtDate = (v?: string | Date | null) => { const d = v ? new Date(v) : null; return !d || Number.isNaN(d.getTime()) ? translateText("永久有效") : d.toLocaleDateString(getFormatLocale()); };
export function getExpiryStatus(v: string | Date | null | undefined, now = Date.now()) {
  const exp = v ? new Date(v).getTime() : Number.NaN;
  if (Number.isNaN(exp)) return { label: translateText("永久有效"), tone: "normal" as const };
  const diff = exp - now;
  if (diff <= 0) return { label: translateText("已到期"), tone: "danger" as const };
  if (diff < 86_400_000) return { label: translateText("今日到期"), tone: "warning" as const };
  const days = Math.ceil(diff / 86_400_000);
  return { label: translateText("剩余 {0} 天", [days]), tone: days <= 7 ? "warning" as const : "normal" as const };
}

export function DashboardStatCard({ title, value, subtitle, icon: Icon, loading, cacheKey, fallbackValue, className, index = 0, direction }: {
  title: string; value: string | number; subtitle?: string; icon: React.ElementType; loading?: boolean; cacheKey: string; fallbackValue?: string | number; className?: string; index?: number; direction?: "inbound" | "outbound";
}) {
  return (
    <div className={cn("min-w-0", className)}>
      <Card enterIndex={index} interactive hoverable disableEnterAnimation className="pearl-stat h-full border-kumo-hairline">
        <CardContent className="p-4">
          <MetricReadout title={title} icon={Icon} direction={direction} value={<AnimatedStatValue as="p" value={value} loading={loading} cacheKey={cacheKey} fallbackValue={fallbackValue} className="[overflow-wrap:anywhere]" />} hint={subtitle && <AnimatedStatValue as="p" value={subtitle} loading={loading} cacheKey={`${cacheKey}.subtitle`} fallbackValue="" className="break-words" />} />
        </CardContent>
      </Card>
    </div>
  );
}

function CircularProgress({ value, color }: { value: number; color: string }) {
  const size = 78, sw = 6, r = (size - sw) / 2, c = r * 2 * Math.PI;
  return (
    <div className="relative inline-flex items-center justify-center">
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="currentColor" strokeWidth={sw} className="text-kumo-fill" />
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={color} strokeWidth={sw} strokeDasharray={c} strokeDashoffset={c - (Math.min(value, 100) / 100) * c} strokeLinecap="round" className="transition-[stroke-dashoffset] duration-300 ease-[cubic-bezier(.22,1,.36,1)] motion-reduce:transition-none" />
      </svg>
      <span className="absolute text-sm font-bold tabular-nums">{Math.round(value)}%</span>
    </div>
  );
}

function TrafficTooltip({ active, payload, label }: any) {
  const d = active ? payload?.[0]?.payload : null;
  if (!d) return null;
  return (
    <div className="rounded-lg border px-3 py-2 shadow-md" style={TIP_STYLE}>
      <p className="mb-1.5 text-xs" style={{ color: "var(--text-color-kumo-subtle)" }}>{d.fullLabel || label}</p>
      <div className="space-y-1">{([["var(--traffic-in)", "入向", d.bytesIn], ["var(--traffic-out)", "出向", d.bytesOut]] as const).map(([bg, t, v]) => <p key={t} className="flex items-center gap-1.5 text-xs tabular-nums"><span className="h-2 w-2 rounded-full" style={{ backgroundColor: bg }} /><span className="text-muted-foreground">{translateText(t)}</span><span className="ml-auto font-semibold">{formatBytes(v)}</span></p>)}</div>
    </div>
  );
}
function PieTooltip({ active, payload }: any) {
  const item = active ? payload?.[0]?.payload : null;
  if (!item) return null;
  return (
    <div className="rounded-lg border px-3 py-2 shadow-md" style={TIP_STYLE}>
      <div className="flex items-center gap-2"><span className="h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: item.color }} /><p className="max-w-52 truncate text-xs font-medium">{item.name}</p></div>
      <div className="mt-1.5 flex items-center gap-3 text-xs tabular-nums" style={{ color: "var(--text-color-kumo-subtle)" }}><span>{formatBytes(item.value)}</span><span>{item.percent}%</span></div>
    </div>
  );
}

const TrafficPieSection = memo(function TrafficPieSection({ title, data, loading, wide = false }: { title: string; data: TrafficSectionData; loading: boolean; wide?: boolean }) {
  const language = useLanguage(), [animated, setAnimated] = useState(false), motionEnabled = useMotionEnabled();
  const chartData = useMemo<TrafficPieDatum[]>(() => {
    const norm = data.map((i) => ({ ...i, value: Number(i.value) || 0 })).filter((i) => i.value > 0).sort((a, b) => b.value - a.value);
    const vis = norm.slice(0, PIE_MAX), rest = norm.slice(PIE_MAX);
    const merged = rest.length ? [...vis, { id: "other", name: translateText("其他"), value: rest.reduce((s, i) => s + i.value, 0) }] : vis;
    const sum = merged.reduce((s, i) => s + i.value, 0);
    return merged.map((i, idx) => ({ id: i.id, name: i.name, value: i.value, color: PIE_COLORS[idx % PIE_COLORS.length], percent: sum > 0 ? Number(((i.value / sum) * 100).toFixed(1)) : 0 }));
  }, [data, language]);
  const total = chartData.reduce((s, i) => s + i.value, 0), shouldAnim = motionEnabled && chartData.length > 0 && total > 0 && !animated;
  return (
    <section aria-label={title} className="min-w-0 p-4 sm:p-5">
      <div className="mb-3 flex items-center justify-between gap-3"><h3 className="flex items-center gap-2 text-sm font-medium text-muted-foreground"><ChartBarIcon className="h-4 w-4" />{title}</h3><span className="text-[11px] text-muted-foreground">{translateText("近 24H")}</span></div>
      {loading && !chartData.length ? (
        <div className="grid gap-3 sm:grid-cols-[170px_minmax(0,1fr)] lg:grid-cols-1 2xl:grid-cols-[170px_minmax(0,1fr)]">
          <div className="flex h-44 min-w-0 items-center justify-center"><div className="relative flex h-32 w-32 items-center justify-center"><div className="absolute inset-0 rounded-full border-[18px] border-muted/70" /><div className="absolute inset-0 animate-spin rounded-full border-[18px] border-transparent border-r-blue-600/30 border-t-blue-600/80" /><div className="absolute inset-7 rounded-full bg-card/90 shadow-inner" /><div className="relative space-y-2 text-center"><Skeleton className="mx-auto h-4 w-16" /><Skeleton className="mx-auto h-2.5 w-8" /></div></div></div>
          <div className="space-y-2 py-1 text-xs">{[0, 1, 2].map((i) => <div key={i} className="grid grid-cols-[minmax(0,1fr)_4.75rem_3rem] items-center gap-2 border-t border-border/50 py-1.5 first:border-t-0"><div className="flex min-w-0 items-center gap-2"><Skeleton className="h-2.5 w-2.5 shrink-0 rounded-full" /><Skeleton className="h-3 w-5 shrink-0" /><Skeleton className="h-3 min-w-0 flex-1" /></div><Skeleton className="ml-auto h-3 w-16" /><Skeleton className="ml-auto h-3 w-9" /></div>)}</div>
        </div>
      ) : !chartData.length || total <= 0 ? (
        <div className="flex h-44 flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-kumo-hairline bg-kumo-recessed/50 text-sm text-muted-foreground"><ChartBarIcon className="h-5 w-5 text-muted-foreground/50" />{translateText("暂无流量数据")}</div>
      ) : (
        <div className={cn("grid gap-3", wide ? "sm:grid-cols-[220px_minmax(0,1fr)] sm:items-center sm:gap-x-6 xl:grid-cols-[260px_minmax(0,1fr)]" : "sm:grid-cols-[170px_minmax(0,1fr)] lg:grid-cols-1 2xl:grid-cols-[170px_minmax(0,1fr)]")}>
          <div className={cn("h-44 min-w-0", wide && "sm:h-56")}>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart margin={PIE_MARGIN}>
                <Pie data={chartData} dataKey="value" nameKey="name" cx="50%" cy="50%" startAngle={90} endAngle={-270} innerRadius="60%" outerRadius="80%" paddingAngle={2} minAngle={3} cornerRadius={6} label={false} labelLine={false} isAnimationActive={shouldAnim} animationBegin={shouldAnim ? 80 : 0} animationDuration={shouldAnim ? 900 : 0} animationEasing="ease-out" onAnimationEnd={() => setAnimated(true)}>
                  {chartData.map((i) => <Cell key={i.id} fill={i.color} stroke="transparent" strokeWidth={0} />)}
                </Pie>
                <text x="50%" y="46%" textAnchor="middle" dominantBaseline="central" className="fill-foreground text-sm font-semibold tabular-nums">{formatBytes(total)}</text>
                <text x="50%" y="59%" textAnchor="middle" dominantBaseline="central" className="fill-muted-foreground text-[11px]">{translateText("合计")}</text>
                <RTooltip content={<PieTooltip />} wrapperStyle={PIE_TOOLTIP_WRAPPER} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className={cn("max-h-44 min-w-0 overflow-y-auto text-xs", wide && "sm:max-h-56")}>
            {chartData.map((item, idx) => (
              <div key={item.id} className="grid min-w-0 grid-cols-[minmax(0,1fr)_minmax(4.75rem,max-content)_3rem] items-center gap-2 border-t border-border/50 py-1.5 first:border-t-0">
                <div className="flex min-w-0 items-center gap-2"><span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ backgroundColor: item.color }} /><span className="w-5 shrink-0 text-[11px] font-semibold text-muted-foreground">#{idx + 1}</span><span className="min-w-0 truncate font-medium" title={item.name}>{item.name}</span></div>
                <div className="whitespace-nowrap text-right text-muted-foreground tabular-nums">{formatBytes(item.value)}</div>
                <div className="whitespace-nowrap text-right font-semibold tabular-nums">{item.percent}%</div>
                <div aria-hidden="true" className="pearl-share-track col-span-3 h-1 overflow-hidden rounded-full bg-muted"><div className="h-full w-full origin-left rounded-full transition-transform duration-300 ease-[cubic-bezier(0.22,1,0.36,1)] motion-reduce:transition-none" style={{ transform: `scaleX(${Math.max(0, Math.min(100, item.percent)) / 100})`, backgroundColor: item.color }} /></div>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
});

const DashboardTrafficTrendCard = memo(function DashboardTrafficTrendCard({ chartData, loading, motionEnabled }: { chartData: TrafficSeriesPoint[]; loading: boolean; motionEnabled: boolean }) {
  useLanguage();
  const [animated, setAnimated] = useState(false);
  const shouldAnim = motionEnabled && chartData.length > 0 && !animated;
  return (
    <Card variant="featured" className="border-border/40">
      <CardHeader className="pb-2">
        <div className="flex items-center justify-between">
          <CardTitle className="flex items-center gap-2 text-sm font-medium text-muted-foreground"><ChartBarIcon className="h-4 w-4" />{translateText("近 24H 流量展示")}<span className="text-xs font-normal text-muted-foreground/80">{translateText("每小时汇总")}</span></CardTitle>
          <div className="flex items-center gap-4 text-xs text-muted-foreground"><span className="flex items-center gap-1.5"><span className="h-0.5 w-4 rounded-full" style={{ backgroundColor: "var(--traffic-in)" }} />{translateText("入向")}</span><span className="flex items-center gap-1.5"><span className="h-0 w-4 border-t-2 border-dashed" style={{ borderColor: "var(--traffic-out)" }} />{translateText("出向")}</span></div>
        </div>
        <p className="mt-1 flex items-center gap-1 text-xs text-muted-foreground/80"><InfoIcon className="h-3 w-3" />{translateText("每小时汇总一次可见规则流量。")}</p>
      </CardHeader>
      <CardContent>
        <div className="h-52 w-full sm:h-64">
          {loading ? <Skeleton className="h-full w-full" /> : !chartData.length ? <div className="flex h-full items-center justify-center text-sm text-muted-foreground">{translateText("暂无流量数据")}</div> : (
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData} margin={AREA_MARGIN}>
                <defs>
                  <linearGradient id="trafficInGradient" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="var(--traffic-in)" stopOpacity={0.3} /><stop offset="95%" stopColor="var(--traffic-in)" stopOpacity={0.02} /></linearGradient>
                  <linearGradient id="trafficOutGradient" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="var(--traffic-out)" stopOpacity={0.18} /><stop offset="95%" stopColor="var(--traffic-out)" stopOpacity={0.01} /></linearGradient>
                </defs>
                <CartesianGrid vertical={false} strokeDasharray="3 5" stroke="var(--color-kumo-hairline)" />
                <XAxis dataKey="label" tick={AXIS_TICK} axisLine={AXIS_LINE} tickLine={false} minTickGap={60} interval="preserveStartEnd" />
                <YAxis tick={AXIS_TICK} axisLine={AXIS_LINE} tickLine={false} tickFormatter={formatAreaYAxis} width={68} domain={AREA_Y_DOMAIN} allowDecimals={false} />
                <RTooltip content={<TrafficTooltip />} cursor={AREA_CURSOR} />
                <Area isAnimationActive={shouldAnim} animationDuration={shouldAnim ? 600 : 0} onAnimationEnd={() => setAnimated(true)} type="monotone" dataKey="bytesIn" name={translateText("入向")} stroke="var(--traffic-in)" strokeWidth={2} fill="url(#trafficInGradient)" dot={false} />
                <Area isAnimationActive={shouldAnim} animationDuration={shouldAnim ? 600 : 0} type="monotone" dataKey="bytesOut" name={translateText("出向")} stroke="var(--traffic-out)" strokeWidth={2} strokeDasharray="6 4" fill="url(#trafficOutGradient)" dot={false} />
              </AreaChart>
            </ResponsiveContainer>
          )}
        </div>
      </CardContent>
    </Card>
  );
});

const hasData = (d: TrafficSectionData) => d.some((i) => Number(i.value) > 0);
export const DashboardTrafficOverview = memo(function DashboardTrafficOverview({ tunnelData, portData, loading }: { tunnelData: TrafficSectionData; portData: TrafficSectionData; groupData?: TrafficSectionData; loading: boolean }) {
  useLanguage();
  const sections = [{ key: "tunnel", title: translateText("隧道流量"), data: tunnelData }, { key: "port", title: translateText("端口转发流量"), data: portData }];
  const visible = loading ? sections : sections.filter((s) => hasData(s.data)), empty = loading ? [] : sections.filter((s) => !hasData(s.data));
  return (
    <Card className="border-kumo-hairline">
      {!loading && empty.length > 0 && <div className="flex min-w-0 flex-wrap items-center gap-2 border-b border-kumo-hairline px-4 py-3 text-xs sm:px-5"><span className="shrink-0 font-medium text-muted-foreground">{translateText("暂无数据")}</span>{empty.map((s) => <span key={s.key} className="inline-flex min-w-0 max-w-full items-center gap-1.5 rounded-md bg-kumo-recessed px-2 py-1 text-muted-foreground"><span className="truncate">{s.title}</span><span className="shrink-0 text-muted-foreground">{translateText("暂无")}</span></span>)}</div>}
      <div className={`grid min-w-0 divide-y divide-kumo-hairline ${visible.length >= 2 ? "lg:grid-cols-2 lg:divide-x lg:divide-y-0" : "lg:grid-cols-1"}`}>{visible.map((s) => <TrafficPieSection key={s.key} title={s.title} data={s.data} loading={loading} wide={visible.length === 1 && !loading} />)}</div>
    </Card>
  );
});
export const DashboardStatusOverview = memo(function DashboardStatusOverview({ isAdmin, loading, onlineHosts, totalHosts, activeRules, totalRules }: { isAdmin: boolean; loading: boolean; onlineHosts: number; totalHosts: number; activeRules: number; totalRules: number }) {
  useLanguage();
  const sections = [
    ...(isAdmin ? [{ title: translateText("主机在线率"), Icon: WifiHighIcon, color: "var(--chart-2)", dotClass: "bg-emerald-500", dotStyle: undefined, rate: totalHosts > 0 ? Math.round((onlineHosts / totalHosts) * 100) : 0, onLbl: translateText("在线 "), on: onlineHosts, offLbl: translateText("离线 "), off: totalHosts - onlineHosts }] : []),
    { title: translateText("规则启用率"), Icon: LightningIcon, color: RULE_ACTIVE_COLOR, dotClass: "", dotStyle: { backgroundColor: RULE_ACTIVE_COLOR }, rate: totalRules > 0 ? Math.round((activeRules / totalRules) * 100) : 0, onLbl: translateText("已启用 "), on: activeRules, offLbl: translateText("停用 "), off: totalRules - activeRules },
  ];
  return (
    <Card className="border-kumo-hairline">
      <div className={`grid min-w-0 divide-y divide-kumo-hairline lg:divide-x lg:divide-y-0 ${isAdmin ? "lg:grid-cols-3" : "lg:grid-cols-2"}`}>
        {sections.map((s) => (
          <section key={s.title} aria-label={s.title} className="min-w-0 p-4 sm:p-5">
            <h3 className="mb-4 flex items-center gap-2 text-sm font-medium text-muted-foreground"><s.Icon className="h-4 w-4" />{s.title}</h3>
            <div className="flex items-center gap-5">{loading ? <Skeleton className="h-20 w-20 rounded-full" /> : <CircularProgress value={s.rate} color={s.color} />}<div className="space-y-2 text-sm tabular-nums"><div className="flex items-center gap-2"><span className={cn("h-2 w-2 rounded-full", s.dotClass)} style={s.dotStyle} />{s.onLbl}{s.on}</div><div className="flex items-center gap-2 text-muted-foreground"><span className="h-2 w-2 rounded-full bg-muted-foreground/30" />{s.offLbl}{s.off}</div></div></div>
          </section>
        ))}
        <section aria-label={translateText("系统概览")} className="min-w-0 p-4 sm:p-5">
          <h3 className="mb-4 flex items-center gap-2 text-sm font-medium text-muted-foreground"><PulseIcon className="h-4 w-4" />{translateText("系统概览")}</h3>
          <div className="flex min-h-20 flex-col justify-center gap-3"><div className="flex flex-wrap items-center justify-between gap-2"><span className="text-sm text-muted-foreground">{translateText("用户角色")}</span><Badge variant="secondary" className="px-2 py-0.5 text-[11px]">{isAdmin ? <><ShieldIcon className="h-3 w-3" />{translateText("管理员")}</> : translateText("普通用户")}</Badge></div></div>
        </section>
      </div>
    </Card>
  );
});

function DashboardContent() {
  const motionEnabled = useMotionEnabled(), { user } = useAuth(), [, setLocation] = useLocation(), isAdmin = user?.role === "admin";
  const normalPoll = { refetchInterval: adaptivePollingInterval(pollingInterval("normal")), refetchIntervalInBackground: false, placeholderData: (p: any) => p };
  const slowPoll = { refetchInterval: adaptivePollingInterval(pollingInterval("slow")), refetchIntervalInBackground: false, staleTime: 25_000, placeholderData: (p: any) => p };
  const { data: stats, isLoading, isError: statsErr, dataUpdatedAt: statsAt } = trpc.dashboard.stats.useQuery(undefined, normalPoll);
  const { data: qsStats } = trpc.dashboard.quickStart.useQuery(undefined, { enabled: isAdmin, refetchOnMount: "always", refetchInterval: adaptivePollingInterval(pollingInterval("normal")), refetchIntervalInBackground: false });
  const qs = useMemo(() => evaluateQuickStart(qsStats), [qsStats]);
  const { data: totals, isLoading: totalsLoading, isError: totalsErr, dataUpdatedAt: totalsAt } = trpc.dashboard.trafficTotals.useQuery(undefined, { ...normalPoll, staleTime: 5000 });
  const { data: userTraffic = [], isLoading: utLoading } = trpc.dashboard.userTraffic.useQuery(undefined, { refetchInterval: adaptivePollingInterval(pollingInterval("slow")), refetchIntervalInBackground: false, placeholderData: (p) => p });
  const { data: breakdown, isLoading: bdLoading, isError: bdErr, dataUpdatedAt: bdAt } = trpc.dashboard.trafficBreakdown.useQuery({ hours: 24, limit: 30 }, slowPoll);
  const { data: series, isLoading: trendLoading, isError: trendErr, dataUpdatedAt: trendAt } = trpc.dashboard.trafficSeries.useQuery({ hours: 24, bucketMinutes: 60 }, slowPoll);

  const chartData = useMemo(() => (series || []).map((p: any) => { const t = fmtTime(p.bucket); return { label: t, fullLabel: t, bytesIn: Number(p.bytesIn) || 0, bytesOut: Number(p.bytesOut) || 0 }; }), [series]);
  const curTraffic = useMemo(() => userTraffic.find((i: any) => Number(i.id) === Number(user?.id)) || user, [userTraffic, user]);
  const [cachedBd, setCachedBd] = useState<typeof breakdown | null>(null);
  useEffect(() => { setCachedBd(null); }, [user?.id]);
  useEffect(() => { if (breakdown) setCachedBd(breakdown); }, [breakdown]);
  const visBd = breakdown || cachedBd;
  const limit = Number((curTraffic as any)?.trafficLimit) || 0, used = Number((curTraffic as any)?.trafficUsed) || 0, pct = limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 0;
  const acctLoading = utLoading && !curTraffic, failed = statsErr || totalsErr || bdErr || trendErr;
  const updatedAt = Math.min(...[statsAt, totalsAt, bdAt, trendAt].filter((a) => a > 0));
  const scope = user?.id ? String(user.id) : "current", expAt = (curTraffic as any)?.expiresAt ?? null, canFwd = isAdmin || !!(curTraffic as any)?.canAddRules;
  const expiry = canFwd ? getExpiryStatus(expAt) : { label: "---", tone: "normal" as const };
  const quotaText = limit > 0 ? `${formatBytesInGB(used)} / ${formatBytesInGB(limit)} (${pct}%)` : translateText("{0} / 不限", [formatBytesInGB(used)]);
  const mapList = (a?: any[]) => (a || []).map((i: any) => ({ id: Number(i.id), name: i.name, value: Number(i.totalBytes) || 0 }));
  const tunnelData = useMemo(() => mapList(visBd?.tunnelRules), [visBd?.tunnelRules]), portData = useMemo(() => mapList(visBd?.portRules), [visBd?.portRules]);

  return (
    <div className="space-y-6">
      <div className="pearl-page-header">
        <div><h1 className="text-xl font-semibold sm:text-2xl">{translateText("仪表盘")}</h1><p className="mt-1 text-xs text-muted-foreground" title={stats?.summaryUpdatedAt ? translateText("上次更新：{0}", [new Date(stats.summaryUpdatedAt).toLocaleString(getFormatLocale())]) : undefined}>{translateText("流量与节点统计约每分钟更新")}</p></div>
        {failed && <Badge variant="outline" title={Number.isFinite(updatedAt) ? translateText("上次更新：{0}", [new Date(updatedAt).toLocaleString(getFormatLocale())]) : undefined} className="max-w-full gap-1.5 whitespace-normal border-kumo-line bg-kumo-recessed px-3 py-1.5 text-kumo-default"><span className="h-1.5 w-1.5 shrink-0 rounded-full bg-amber-500" aria-hidden="true" />{translateText("部分数据更新失败，保留上次结果")}</Badge>}
      </div>

      {isAdmin && qsStats && !qs.allDone && (
        <Card className="border-kumo-line bg-kumo-base">
          <CardHeader className="pb-3"><CardTitle className="flex items-center gap-2 text-sm font-semibold"><LightningIcon className="h-4 w-4 text-primary" />{translateText("快速开始")}</CardTitle></CardHeader>
          <CardContent className="grid gap-3 md:grid-cols-3">
            {[
              { key: "hosts", done: qs.hostsDone, icon: HardDrivesIcon, title: translateText("1. 添加 Linux 主机"), desc: qs.hostsDone ? translateText("已接入 {0} 台主机（{1} 台在线）", [qsStats.totalHosts, qsStats.onlineHosts]) : translateText("添加入口或出口服务器并执行 Agent 一键安装命令。"), action: translateText("前往主机监控"), path: "/hosts" },
              { key: "tunnels", done: qs.linksDone, icon: PathIcon, title: translateText("2. 配置隧道或端口转发"), desc: qs.linksDone ? translateText("已配置 {0} 条隧道、{1} 个端口转发入口", [qsStats.totalTunnels, qsStats.totalForwardGroups]) : translateText("在主机之间建立 GOST / Realm 加密隧道，或创建端口转发入口。"), action: translateText("前往隧道管理"), path: "/tunnels" },
              { key: "rules", done: qs.rulesDone, icon: ArrowsLeftRightIcon, title: translateText("3. 创建转发规则"), desc: qs.rulesDone ? translateText("已创建 {0} 条转发规则", [qsStats.totalRules]) : translateText("为业务服务分配入口端口并配置目标地址，支持单条与批量管理。"), action: translateText("前往转发规则"), path: "/rules" },
            ].map((s) => { const I = s.icon; return (
              <div key={s.key} className={cn("flex flex-col justify-between gap-3 rounded-lg border p-3.5", s.done ? "border-emerald-500/30 bg-kumo-recessed" : "border-kumo-hairline bg-kumo-recessed")}>
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2"><span className="inline-flex items-center gap-1.5 text-sm font-medium"><I className={cn("h-4 w-4 shrink-0", s.done ? "text-emerald-600 dark:text-emerald-400" : "text-primary")} />{s.title}</span>{s.done && <Badge variant="outline" className="h-5 shrink-0 gap-1 border-emerald-500/30 bg-emerald-500/10 px-1.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300"><CheckCircleIcon className="h-3.5 w-3.5 shrink-0" />{translateText("已完成")}</Badge>}</div>
                  <p className="text-xs leading-5 text-muted-foreground">{s.desc}</p>
                </div>
                <div><Button type="button" size="sm" variant={s.done ? "outline" : "default"} className="gap-1.5" onClick={() => setLocation(s.path)}>{s.action}<ArrowRightIcon className="h-3.5 w-3.5" /></Button></div>
              </div>
            ); })}
          </CardContent>
        </Card>
      )}

      <div className={`grid grid-cols-2 gap-3 sm:gap-4 ${isAdmin ? "lg:grid-cols-4" : "lg:grid-cols-3"}`}>
        {isAdmin && <DashboardStatCard title={translateText("主机总数")} value={stats?.totalHosts ?? 0} subtitle={translateText("{0} 台在线", [stats?.onlineHosts ?? 0])} icon={HardDrivesIcon} loading={isLoading || !stats} cacheKey="home.stats.totalHosts" fallbackValue="—" index={0} />}
        <DashboardStatCard title={translateText("转发规则")} value={stats?.totalRules ?? 0} subtitle={translateText("{0} 条已启用", [stats?.activeRules ?? 0])} icon={ArrowsLeftRightIcon} loading={isLoading || !stats} cacheKey="home.stats.totalRules" fallbackValue="—" className={isAdmin ? undefined : "col-span-2 lg:col-span-1"} index={isAdmin ? 1 : 0} />
        <DashboardStatCard title={translateText("入向流量")} direction="inbound" value={formatBytes(totals?.totalTrafficIn ?? 0)} subtitle={translateText("累计入向")} icon={ArrowLineDownIcon} loading={totalsLoading || !totals} cacheKey="home.stats.totalTrafficIn" fallbackValue="—" index={isAdmin ? 2 : 1} />
        <DashboardStatCard title={translateText("出向流量")} direction="outbound" value={formatBytes(totals?.totalTrafficOut ?? 0)} subtitle={translateText("累计出向")} icon={ArrowLineUpIcon} loading={totalsLoading || !totals} cacheKey="home.stats.totalTrafficOut" fallbackValue="—" index={isAdmin ? 3 : 2} />
      </div>

      <Card className="relative overflow-hidden border-border/60 bg-card">
        <div className="absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-primary/40 to-transparent" />
        <CardHeader className="pb-3">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <CardTitle className="flex items-center gap-2 text-sm font-medium text-muted-foreground"><ShieldIcon className="h-4 w-4" />{isAdmin ? translateText("我的账户") : translateText("我的账户状态")}</CardTitle>
            {isAdmin ? <Badge variant="outline" className="w-fit self-start border-emerald-500/30 text-emerald-600">{translateText("管理员权限")}</Badge> : (
              <div className="flex flex-wrap gap-2"><Badge variant={canFwd ? "outline" : "destructive"} className={canFwd ? "border-emerald-500/30 text-emerald-600" : ""}>{canFwd ? translateText("转发已启用") : translateText("转发已停用")}</Badge><Badge variant={expiry.tone === "danger" ? "destructive" : "outline"} className={expiry.tone === "warning" ? "border-amber-500/40 text-amber-600" : ""}>{expiry.label}</Badge></div>
            )}
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {isAdmin ? (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="pearl-hover-card rounded-lg border border-border/50 bg-background/35 p-3"><p className="flex items-center gap-1 text-xs text-muted-foreground"><PulseIcon className="h-3 w-3" />{translateText("我的已用流量")}</p><AnimatedStatValue as="p" value={formatBytes(used)} loading={acctLoading} cacheKey={`home.account.${scope}.trafficUsed`} fallbackValue="0 B" className="mt-1 text-xl font-semibold tabular-nums" /><p className="mt-1 text-[11px] text-muted-foreground">{translateText("按当前登录账号统计")}</p></div>
              <div className="pearl-hover-card rounded-lg border border-border/50 bg-background/35 p-3"><p className="flex items-center gap-1 text-xs text-muted-foreground"><ShieldIcon className="h-3 w-3" />{translateText("权限状态")}</p><p className="mt-1 text-xl font-semibold">{translateText("管理员")}</p><p className="mt-1 text-[11px] text-muted-foreground">{translateText("无配额与主机权限限制")}</p></div>
            </div>
          ) : (
            <>
              <div className="grid gap-3 sm:grid-cols-2">{([[translateText("流量额度"), quotaText, "planProgress"], [translateText("到期时间"), canFwd ? fmtDate(expAt) : "---", "planExpiry"]] as const).map(([l, v, k]) => <div key={k} className="pearl-hover-card rounded-lg border border-border/50 bg-background/35 p-3"><p className="text-xs text-muted-foreground">{l}</p><AnimatedStatValue as="p" value={v} loading={acctLoading} cacheKey={`home.account.${scope}.${k}`} fallbackValue="---" className="mt-1 text-xl font-semibold tabular-nums" /></div>)}</div>
              <div className="space-y-2"><div className="flex items-center justify-between gap-3 text-xs text-muted-foreground"><span>{translateText("流量额度使用进度")}</span><span className="tabular-nums">{quotaText}</span></div><Progress value={limit > 0 ? pct : 0} className="h-2" />{(curTraffic as any)?.trafficAutoReset && <p className="text-[11px] text-muted-foreground">{translateText("每月 {0} 日自动重置流量。", [(curTraffic as any).trafficResetDay || 1])}</p>}</div>
            </>
          )}
        </CardContent>
      </Card>

      <DashboardTrafficTrendCard chartData={chartData} loading={trendLoading && !series} motionEnabled={motionEnabled} />
      <DashboardTrafficOverview tunnelData={tunnelData} portData={portData} loading={bdLoading} />
      <DashboardStatusOverview isAdmin={isAdmin} loading={isLoading} onlineHosts={stats?.onlineHosts ?? 0} totalHosts={stats?.totalHosts ?? 0} activeRules={stats?.activeRules ?? 0} totalRules={stats?.totalRules ?? 0} />
    </div>
  );
}

export default function Home() {
  const { user, loading } = useAuth();
  useEffect(() => {
    if (!user || typeof window === "undefined") return;
    try {
      const name = window.sessionStorage.getItem(WELCOME_KEY);
      if (name) { window.sessionStorage.removeItem(WELCOME_KEY); toast.success(translateText("欢迎回来！{0} 用户", [name])); }
    } catch {}
  }, [user?.id]);
  if (loading) return <PanelStartView />;
  if (!user) return <Redirect to="/login" />;
  return <DashboardLayout><StatValuePersistenceContext.Provider value={false}><DashboardContent /></StatValuePersistenceContext.Provider></DashboardLayout>;
}
