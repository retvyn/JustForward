import { getFormatLocale, t as translateText, useLanguage } from "@/i18n";
import { useAuth } from "@/_core/hooks/useAuth";
import AnimatedStatValue, { StatValuePersistenceContext } from "@/components/AnimatedStatValue";
import DashboardLayout from "@/components/DashboardLayout";
import { BraunTickMeter } from "@/components/geist/BraunTickMeter";
import { MicroSparkline } from "@/components/geist/Primitives";
import { MetricReadout } from "@/components/MetricReadout";
import { useMotionEnabled } from "@/components/MotionPolicy";
import PanelStartView from "@/components/PanelStartView";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { formatBytes, formatBytesInGB } from "@/lib/formatBytes";
import { toast } from "@/lib/localizedToast";
import { pollingInterval } from "@/lib/polling";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { evaluateQuickStart } from "@/lib/quickStart";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";
import { ArrowLineDownIcon, ArrowRightIcon, ArrowsLeftRightIcon, ArrowUpRightIcon, ChartBarIcon, CheckIcon, HardDrivesIcon, LightningIcon, PathIcon, PulseIcon, ShieldIcon, WifiHighIcon } from "@phosphor-icons/react";
import { memo, useEffect, useMemo, useState } from "react";
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip as RTooltip, XAxis, YAxis } from "recharts";
import { Redirect, useLocation } from "wouter";

const WELCOME_KEY = "justforward.loginWelcome", PIE_MAX = 5;
const PIE_COLORS = ["var(--chart-1)", "var(--chart-2)", "var(--chart-3)", "var(--chart-4)", "var(--chart-5)", "#8f8f8f", "#737373", "#525252", "#404040", "#a3a3a3"];
const TIP_STYLE = { backgroundColor: "var(--popover)", boxShadow: "var(--geist-shadow-elevated)", color: "var(--popover-foreground)" } as const;
const AREA_MARGIN = { top: 8, right: 16, left: 0, bottom: 0 } as const;
const PIE_MARGIN = { top: 4, right: 4, bottom: 4, left: 4 } as const;
const PIE_TOOLTIP_WRAPPER = { pointerEvents: "none" } as const;
const AXIS_TICK = { fontSize: 11, fill: "var(--muted-foreground)" } as const;
const AXIS_LINE = { stroke: "var(--border)" } as const;
const AREA_CURSOR = { stroke: "var(--ink-faint)", strokeDasharray: "3 3" } as const;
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

export function DashboardStatCard({ title, value, subtitle, icon: Icon, loading, cacheKey, fallbackValue, className, direction }: {
  title: string; value: string | number; subtitle?: string; icon: React.ElementType; loading?: boolean; cacheKey: string; fallbackValue?: string | number; className?: string; index?: number; direction?: "inbound" | "outbound";
}) {
  return (
    <div className={cn("min-w-0", className)}>
      <Card interactive hoverable disableEnterAnimation className="pearl-stat h-full">
        <CardContent className="p-4">
          <MetricReadout title={title} icon={Icon} direction={direction} value={<AnimatedStatValue as="p" value={value} loading={loading} cacheKey={cacheKey} fallbackValue={fallbackValue} className="[overflow-wrap:anywhere]" />} hint={subtitle && <AnimatedStatValue as="p" value={subtitle} loading={loading} cacheKey={`${cacheKey}.subtitle`} fallbackValue="" className="break-words" />} />
        </CardContent>
      </Card>
    </div>
  );
}

function TrafficTooltip({ active, payload, label }: any) {
  const d = active ? payload?.[0]?.payload : null;
  if (!d) return null;
  return (
    <div className="rounded-[8px] bg-clip-padding px-3 py-2" style={TIP_STYLE}>
      <p className="mb-2 font-mono text-[11px] tabular-nums text-muted-foreground">{d.fullLabel || label}</p>
      <div className="space-y-1">
        {([["var(--traffic-in)", "入向", d.bytesIn], ["var(--traffic-out)", "出向", d.bytesOut]] as const).map(([bg, t, v]) => (
          <p key={t} className="flex items-center gap-2 font-mono text-xs tabular-nums">
            <span className="size-2 rounded-full" style={{ backgroundColor: bg }} />
            <span className="text-muted-foreground">{translateText(t)}</span>
            <span className="ml-auto font-medium text-foreground">{formatBytes(v)}</span>
          </p>
        ))}
      </div>
    </div>
  );
}
function PieTooltip({ active, payload }: any) {
  const item = active ? payload?.[0]?.payload : null;
  if (!item) return null;
  return (
    <div className="rounded-[8px] bg-clip-padding px-3 py-2" style={TIP_STYLE}>
      <div className="flex items-center gap-2">
        <span className="size-2 rounded-[2px]" style={{ backgroundColor: item.color }} />
        <p className="max-w-52 truncate text-xs font-medium text-foreground">{item.name}</p>
      </div>
      <div className="mt-1 flex items-center gap-3 font-mono text-[11px] text-muted-foreground tabular-nums">
        <span>{formatBytes(item.value)}</span>
        <span>{item.percent}%</span>
      </div>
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
    <section aria-label={title} className="min-w-0 p-5">
      <div className="mb-3 flex items-center justify-between gap-3">
        <h3 className="flex items-center gap-2 text-balance font-heading text-[14px] font-[450] tracking-[-0.02em] text-foreground [text-box:trim-both_cap_alphabetic]">
          <ChartBarIcon className="h-4 w-4 text-muted-foreground" />
          {title}
        </h3>
        <span className="font-mono text-[11px] tracking-[0.04em] text-muted-foreground uppercase tabular-nums">{translateText("近 24H")}</span>
      </div>
      {loading && !chartData.length ? (
        <div className="grid gap-3 sm:grid-cols-[170px_minmax(0,1fr)] lg:grid-cols-1 2xl:grid-cols-[170px_minmax(0,1fr)]">
          <div className="flex h-44 min-w-0 items-center justify-center">
            <Skeleton className="h-32 w-32 rounded-full" />
          </div>
          <div className="space-y-2 py-1 text-xs">{[0, 1, 2].map((i) => <div key={i} className="grid grid-cols-[minmax(0,1fr)_4.75rem_3rem] items-center gap-2 border-t border-border py-2 first:border-t-0"><Skeleton className="h-3 w-full" /><Skeleton className="ml-auto h-3 w-14" /><Skeleton className="ml-auto h-3 w-8" /></div>)}</div>
        </div>
      ) : !chartData.length || total <= 0 ? (
        <div className="flex h-44 flex-col items-center justify-center gap-2 rounded-[4px] border border-dashed border-border bg-background bg-clip-padding text-xs text-muted-foreground">
          <ChartBarIcon className="h-4 w-4 text-muted-foreground/60" />
          <span>{translateText("暂无流量数据")}</span>
        </div>
      ) : (
        <div className={cn("grid gap-4", wide ? "sm:grid-cols-[210px_minmax(0,1fr)] sm:items-center sm:gap-x-6 xl:grid-cols-[240px_minmax(0,1fr)]" : "sm:grid-cols-[170px_minmax(0,1fr)] lg:grid-cols-1 2xl:grid-cols-[170px_minmax(0,1fr)]")}>
          <div className={cn("h-44 min-w-0", wide && "sm:h-52")}>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart margin={PIE_MARGIN}>
                <Pie data={chartData} dataKey="value" nameKey="name" cx="50%" cy="50%" startAngle={90} endAngle={-270} innerRadius="64%" outerRadius="82%" paddingAngle={2} minAngle={3} cornerRadius={4} label={false} labelLine={false} isAnimationActive={shouldAnim} animationBegin={0} animationDuration={shouldAnim ? 220 : 0} animationEasing="ease-out" onAnimationEnd={() => setAnimated(true)}>
                  {chartData.map((i) => <Cell key={i.id} fill={i.color} stroke="transparent" strokeWidth={0} />)}
                </Pie>
                <text x="50%" y="46%" textAnchor="middle" dominantBaseline="central" className="fill-foreground font-mono text-xs font-medium tabular-nums">{formatBytes(total)}</text>
                <text x="50%" y="59%" textAnchor="middle" dominantBaseline="central" className="fill-muted-foreground font-mono text-[10px] uppercase">{translateText("合计")}</text>
                <RTooltip content={<PieTooltip />} wrapperStyle={PIE_TOOLTIP_WRAPPER} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className={cn("max-h-44 min-w-0 overflow-y-auto text-xs", wide && "sm:max-h-52")}>
            {chartData.map((item, idx) => (
              <div key={item.id} className="grid min-w-0 grid-cols-[minmax(0,1fr)_minmax(4.75rem,max-content)_3rem] items-center gap-2 border-t border-border py-2 first:border-t-0">
                <div className="flex min-w-0 items-center gap-2">
                  <span className="size-2 shrink-0 rounded-[2px]" style={{ backgroundColor: item.color }} />
                  <span className="w-5 shrink-0 font-mono text-[11px] text-muted-foreground tabular-nums">{String(idx + 1).padStart(2, "0")}</span>
                  <span className="min-w-0 truncate text-foreground" title={item.name}>{item.name}</span>
                </div>
                <div className="whitespace-nowrap text-right font-mono text-[11px] text-muted-foreground tabular-nums">{formatBytes(item.value)}</div>
                <div className="whitespace-nowrap text-right font-mono text-[11px] font-medium text-foreground tabular-nums">{item.percent}%</div>
                <div aria-hidden="true" className="pearl-share-track col-span-3 h-1 overflow-hidden rounded-full bg-secondary">
                  <div className="h-full w-full origin-left rounded-full transition-transform duration-200 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none" style={{ transform: `scaleX(${Math.max(0, Math.min(100, item.percent)) / 100})`, backgroundColor: item.color }} />
                </div>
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
    <Card variant="featured">
      <CardHeader className="border-b border-border pb-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <CardTitle className="flex items-center gap-2 text-[15px]">
            <span>{translateText("近 24H 流量展示")}</span>
          </CardTitle>
          <div className="flex items-center gap-4 font-mono text-[11px] text-muted-foreground">
            <span className="flex items-center gap-2">
              <span className="h-[2px] w-4 rounded-full" style={{ backgroundColor: "var(--traffic-in)" }} />
              {translateText("入向")}
            </span>
            <span className="flex items-center gap-2">
              <span className="h-0 w-4 border-t-2 border-dashed" style={{ borderColor: "var(--traffic-out)" }} />
              {translateText("出向")}
            </span>
          </div>
        </div>
      </CardHeader>
      <CardContent className="pt-4">
        <div className="h-52 w-full sm:h-60">
          {loading ? <Skeleton className="h-full w-full" /> : !chartData.length ? (
            <div className="flex h-full items-center justify-center font-mono text-xs text-muted-foreground">{translateText("暂无流量数据")}</div>
          ) : (
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData} margin={AREA_MARGIN}>
                <defs>
                  <linearGradient id="trafficInGradient" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--traffic-in)" stopOpacity={0.14} />
                    <stop offset="95%" stopColor="var(--traffic-in)" stopOpacity={0.01} />
                  </linearGradient>
                  <linearGradient id="trafficOutGradient" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--traffic-out)" stopOpacity={0.14} />
                    <stop offset="95%" stopColor="var(--traffic-out)" stopOpacity={0.01} />
                  </linearGradient>
                </defs>
                <CartesianGrid vertical={false} strokeDasharray="2 4" stroke="var(--border)" />
                <XAxis dataKey="label" tick={AXIS_TICK} axisLine={AXIS_LINE} tickLine={false} minTickGap={60} interval="preserveStartEnd" />
                <YAxis tick={AXIS_TICK} axisLine={AXIS_LINE} tickLine={false} tickFormatter={formatAreaYAxis} width={68} domain={AREA_Y_DOMAIN} allowDecimals={false} />
                <RTooltip content={<TrafficTooltip />} cursor={AREA_CURSOR} />
                <Area isAnimationActive={shouldAnim} animationDuration={shouldAnim ? 220 : 0} onAnimationEnd={() => setAnimated(true)} type="monotone" dataKey="bytesIn" name={translateText("入向")} stroke="var(--traffic-in)" strokeWidth={1.75} fill="url(#trafficInGradient)" dot={false} />
                <Area isAnimationActive={shouldAnim} animationDuration={shouldAnim ? 220 : 0} type="monotone" dataKey="bytesOut" name={translateText("出向")} stroke="var(--traffic-out)" strokeWidth={1.75} strokeDasharray="5 3" fill="url(#trafficOutGradient)" dot={false} />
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
    <Card>
      {!loading && empty.length > 0 && (
        <div className="flex min-w-0 flex-wrap items-center gap-2 border-b border-border px-5 py-3 font-mono text-[11px]">
          <span className="shrink-0 text-muted-foreground uppercase">{translateText("暂无数据")}</span>
          {empty.map((s) => (
            <span key={s.key} className="inline-flex min-h-6 min-w-0 max-w-full items-center gap-2 rounded-[4px] bg-secondary bg-clip-padding px-2 text-muted-foreground [text-box:trim-both_cap_alphabetic]">
              <span className="truncate">{s.title}</span>
              <span aria-hidden="true">·</span>
              <span className="shrink-0">{translateText("暂无")}</span>
            </span>
          ))}
        </div>
      )}
      <div className={`stagger-children grid min-w-0 divide-y divide-border ${visible.length >= 2 ? "lg:grid-cols-2 lg:divide-x lg:divide-y-0" : "lg:grid-cols-1"}`}>
        {visible.map((s) => <TrafficPieSection key={s.key} title={s.title} data={s.data} loading={loading} wide={visible.length === 1 && !loading} />)}
      </div>
    </Card>
  );
});

export const DashboardStatusOverview = memo(function DashboardStatusOverview({ isAdmin, loading, onlineHosts, totalHosts, activeRules, totalRules }: { isAdmin: boolean; loading: boolean; onlineHosts: number; totalHosts: number; activeRules: number; totalRules: number }) {
  useLanguage();
  const hostRate = totalHosts > 0 ? (onlineHosts / totalHosts) * 100 : null;
  const ruleRate = totalRules > 0 ? (activeRules / totalRules) * 100 : null;
  const sections = [
    ...(isAdmin ? [{ title: translateText("主机在线率"), Icon: WifiHighIcon, rate: hostRate, onLbl: translateText("在线 "), on: onlineHosts, offLbl: translateText("离线 "), off: Math.max(0, totalHosts - onlineHosts), tone: (totalHosts > 0 && onlineHosts < totalHosts ? (onlineHosts === 0 ? "critical" : "warning") : "online") as "online" | "warning" | "critical" }] : []),
    { title: translateText("规则启用率"), Icon: LightningIcon, rate: ruleRate, onLbl: translateText("已启用 "), on: activeRules, offLbl: translateText("停用 "), off: Math.max(0, totalRules - activeRules), tone: "online" as const },
  ];
  return (
    <Card>
      <div className={`stagger-children grid min-w-0 divide-y divide-border lg:divide-x lg:divide-y-0 ${isAdmin ? "lg:grid-cols-3" : "lg:grid-cols-2"}`}>
        {sections.map((s) => (
          <section key={s.title} aria-label={s.title} className="flex min-w-0 flex-col justify-between gap-3 p-5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="flex items-center gap-2 text-balance text-xs text-muted-foreground [text-box:trim-both_cap_alphabetic]"><s.Icon className="h-4 w-4" />{s.title}</h3>
              <span className="font-mono text-sm font-[450] text-foreground tabular-nums">
                {loading ? "--" : s.rate === null ? "--" : `${Math.round(s.rate)}%`}
              </span>
            </div>
            {loading ? <Skeleton className="h-3 w-full" /> : (
              <BraunTickMeter compact value={s.rate} ticks={28} tone={s.tone} highLoadAt={101} label={s.title} />
            )}
            <div className="flex items-center gap-4 font-mono text-[11px] tabular-nums">
              <span className="inline-flex items-center gap-2 text-foreground">
                <span className="size-2 rounded-full bg-[var(--ink-terminal)]" />
                {s.onLbl}{s.on}
              </span>
              <span className="inline-flex items-center gap-2 text-muted-foreground">
                <span className="size-2 rounded-full bg-[var(--ink-faint)]" />
                {s.offLbl}{s.off}
              </span>
            </div>
          </section>
        ))}
        <section aria-label={translateText("系统概览")} className="flex min-w-0 flex-col justify-between gap-3 p-5">
          <h3 className="flex items-center gap-2 text-balance text-xs text-muted-foreground [text-box:trim-both_cap_alphabetic]"><PulseIcon className="h-4 w-4 shrink-0" />{translateText("系统概览")}</h3>
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs text-muted-foreground">{translateText("用户角色")}</span>
            <Badge variant="outline" className="gap-1">
              {isAdmin ? <><ShieldIcon className="h-3 w-3 shrink-0" />{translateText("管理员")}</> : translateText("普通用户")}
            </Badge>
          </div>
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
  const trafficSpark = useMemo(() => chartData.map((p) => p.bytesIn + p.bytesOut), [chartData]);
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

  const totalHosts = stats?.totalHosts ?? 0, onlineHosts = stats?.onlineHosts ?? 0, offlineHosts = Math.max(0, totalHosts - onlineHosts);
  const hostOnlinePct = totalHosts > 0 ? (onlineHosts / totalHosts) * 100 : null;
  const totalRules = stats?.totalRules ?? 0, activeRules = stats?.activeRules ?? 0;
  const ruleActivePct = totalRules > 0 ? (activeRules / totalRules) * 100 : null;
  const totalTrafficIn = totals?.totalTrafficIn ?? 0, totalTrafficOut = totals?.totalTrafficOut ?? 0;

  return (
    <div className="space-y-6">
      <div className="pearl-page-header">
        <div>
          <h1>{translateText("仪表盘")}</h1>
        </div>
        {failed && (
          Number.isFinite(updatedAt) ? (
            <Tooltip>
              <TooltipTrigger asChild>
                <Badge variant="outline" className="max-w-full gap-2 whitespace-normal px-3 py-1">
                  <span className="size-2 shrink-0 rounded-full bg-destructive" aria-hidden="true" />
                  {translateText("部分数据更新失败，保留上次结果")}
                </Badge>
              </TooltipTrigger>
              <TooltipContent side="bottom">{translateText("上次更新：{0}", [new Date(updatedAt).toLocaleString(getFormatLocale())])}</TooltipContent>
            </Tooltip>
          ) : (
            <Badge variant="outline" className="max-w-full gap-2 whitespace-normal px-3 py-1">
              <span className="size-2 shrink-0 rounded-full bg-destructive" aria-hidden="true" />
              {translateText("部分数据更新失败，保留上次结果")}
            </Badge>
          )
        )}
      </div>

      {isAdmin && qsStats && !qs.allDone && (
        <div className="geist-card overflow-hidden">
          <div className="flex items-center justify-between border-b border-border px-5 py-3">
            <span className="font-heading text-[14px] font-[450] tracking-[-0.02em] text-foreground [text-box:trim-both_cap_alphabetic]">{translateText("快速开始")}</span>
            <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
              {[qs.hostsDone, qs.linksDone, qs.rulesDone].filter(Boolean).length} / 3
            </span>
          </div>
          <div className="stagger-children grid divide-y divide-border md:grid-cols-3 md:divide-x md:divide-y-0">
            {[
              { key: "hosts", done: qs.hostsDone, icon: HardDrivesIcon, title: translateText("1. 添加 Linux 主机"), desc: qs.hostsDone ? translateText("已接入 {0} 台主机（{1} 台在线）", [qsStats.totalHosts, qsStats.onlineHosts]) : "", action: translateText("前往主机监控"), path: "/hosts" },
              { key: "tunnels", done: qs.linksDone, icon: PathIcon, title: translateText("2. 配置隧道或端口转发"), desc: qs.linksDone ? translateText("已配置 {0} 条隧道、{1} 个端口转发入口", [qsStats.totalTunnels, qsStats.totalForwardGroups]) : "", action: translateText("前往隧道管理"), path: "/tunnels" },
              { key: "rules", done: qs.rulesDone, icon: ArrowsLeftRightIcon, title: translateText("3. 创建转发规则"), desc: qs.rulesDone ? translateText("已创建 {0} 条转发规则", [qsStats.totalRules]) : "", action: translateText("前往转发规则"), path: "/rules" },
            ].map((s) => (
              <div key={s.key} className="flex flex-col justify-between gap-4 p-5">
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[13px] font-medium tabular-nums text-foreground [text-box:trim-both_cap_alphabetic]">{s.title}</span>
                    {s.done && (
                      <span className="inline-flex items-center gap-1 font-mono text-[11px] text-[var(--ink-terminal)] [text-box:trim-both_cap_alphabetic]">
                        <CheckIcon className="h-3 w-3" weight="bold" />
                        {translateText("已完成")}
                      </span>
                    )}
                  </div>
                  {s.desc && <p className="text-xs leading-[1.54] text-pretty tabular-nums text-muted-foreground">{s.desc}</p>}
                </div>
                <div>
                  <Button type="button" size="sm" variant={s.done ? "outline" : "default"} className="gap-2" onClick={() => setLocation(s.path)}>
                    {s.action}
                    <ArrowRightIcon className="h-4 w-4" />
                  </Button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Vitals-inspired 12-column signature KPI band + Inverted Account Card */}
      <div className="stagger-children grid grid-cols-1 gap-4 lg:grid-cols-12">
        <section aria-label={translateText("仪表盘")} className="geist-card stagger-children grid grid-cols-1 divide-y divide-border overflow-hidden sm:grid-cols-3 sm:divide-x sm:divide-y-0 lg:col-span-8">
          {isAdmin ? (
            <button
              type="button"
              onClick={() => setLocation("/hosts")}
              className="flex cursor-pointer flex-col justify-between gap-4 p-5 text-left touch-manipulation transition-[transform,background-color,color] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:bg-muted/30 active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 focus-visible:ring-2 focus-visible:ring-ring/30 focus-visible:outline-none focus-visible:ring-inset"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[12px] text-muted-foreground">{translateText("主机总数")}</span>
                <ArrowUpRightIcon aria-hidden="true" className="h-4 w-4 shrink-0 text-muted-foreground" />
              </div>
              <div className="space-y-3">
                <div className="flex items-baseline gap-2">
                  <AnimatedStatValue as="span" value={onlineHosts} loading={isLoading || !stats} cacheKey="home.stats.onlineHosts" fallbackValue="—" className="font-heading text-[30px] leading-none font-[450] tracking-[-0.03em] text-foreground tabular-nums" />
                  <span className="font-mono text-xs text-muted-foreground tabular-nums">/ {stats ? totalHosts : "—"}</span>
                </div>
                <BraunTickMeter compact value={hostOnlinePct} ticks={24} tone={offlineHosts > 0 ? (onlineHosts === 0 ? "critical" : "warning") : "online"} highLoadAt={101} label={translateText("主机在线率")} />
              </div>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-muted-foreground tabular-nums">
                <span className="inline-flex items-center gap-2">
                  <span aria-hidden="true" className={cn("size-2 rounded-full", offlineHosts > 0 ? "bg-destructive" : "bg-[var(--ink-terminal)]")} />
                  {translateText("{0} 台在线", [onlineHosts])}
                </span>
                {offlineHosts > 0 && <span className="text-destructive">{translateText("离线 {0} 台", [offlineHosts])}</span>}
              </div>
            </button>
          ) : (
            <div className="flex flex-col justify-between gap-4 p-5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[12px] text-muted-foreground">{translateText("入向流量")}</span>
                <ArrowLineDownIcon aria-hidden="true" className="h-4 w-4 text-foreground" />
              </div>
              <div className="space-y-3">
                <AnimatedStatValue as="p" value={formatBytes(totalTrafficIn)} loading={totalsLoading || !totals} cacheKey="home.stats.totalTrafficIn" fallbackValue="—" className="truncate font-heading text-[26px] leading-none font-[450] tracking-[-0.03em] text-foreground tabular-nums" />
                <MicroSparkline data={trafficSpark} width={160} height={24} variant="light" className="w-full" />
              </div>
            </div>
          )}

          <button
            type="button"
            onClick={() => setLocation("/rules")}
            className="flex cursor-pointer flex-col justify-between gap-4 p-5 text-left touch-manipulation transition-[transform,background-color,color] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:bg-muted/30 active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 focus-visible:ring-2 focus-visible:ring-ring/30 focus-visible:outline-none focus-visible:ring-inset"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-[12px] text-muted-foreground">{translateText("转发规则")}</span>
              <ArrowUpRightIcon aria-hidden="true" className="h-4 w-4 shrink-0 text-muted-foreground" />
            </div>
            <div className="space-y-3">
              <div className="flex items-baseline gap-2">
                <AnimatedStatValue as="span" value={activeRules} loading={isLoading || !stats} cacheKey="home.stats.activeRules" fallbackValue="—" className="font-heading text-[30px] leading-none font-[450] tracking-[-0.03em] text-foreground tabular-nums" />
                <span className="font-mono text-xs text-muted-foreground tabular-nums">/ {stats ? totalRules : "—"}</span>
              </div>
              <BraunTickMeter compact value={ruleActivePct} ticks={24} tone="online" highLoadAt={101} label={translateText("规则启用率")} />
            </div>
            <div className="font-mono text-[11px] text-muted-foreground tabular-nums">
              {translateText("{0} 条已启用", [activeRules])}
            </div>
          </button>

          <div className="flex flex-col justify-between gap-4 p-5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[12px] text-muted-foreground">{isAdmin ? translateText("总流量") : translateText("出向流量")}</span>
              <span aria-hidden="true" className="size-2 rounded-full bg-[var(--ink-terminal)]" />
            </div>
            <div className="space-y-3">
              <AnimatedStatValue
                as="p"
                value={formatBytes(isAdmin ? totalTrafficIn + totalTrafficOut : totalTrafficOut)}
                loading={totalsLoading || !totals}
                cacheKey={isAdmin ? "home.stats.totalTrafficAll" : "home.stats.totalTrafficOut"}
                fallbackValue="—"
                className="truncate font-heading text-[26px] leading-none font-[450] tracking-[-0.03em] text-foreground tabular-nums"
              />
              <MicroSparkline data={trafficSpark} width={160} height={24} variant="light" className="w-full" />
            </div>
            {isAdmin && (
              <div className="truncate font-mono text-[11px] text-muted-foreground tabular-nums">
                ↓ {formatBytes(totalTrafficIn)} · ↑ {formatBytes(totalTrafficOut)}
              </div>
            )}
          </div>
        </section>

        {/* Inverted Accent Card (Vitals MasterStatusCard pattern) */}
        <section aria-label={isAdmin ? translateText("我的账户") : translateText("我的账户状态")} className="geist-card-inverted flex h-full flex-col justify-between p-5 lg:col-span-4">
          <div className="flex items-start justify-between gap-3 border-b border-white/15 pb-4 dark:border-black/15">
            <div className="min-w-0 space-y-1">
              <div className="text-[13px] font-medium tracking-[-0.015em] [text-box:trim-both_cap_alphabetic]">{isAdmin ? translateText("我的账户") : translateText("我的账户状态")}</div>
              <div className="truncate font-mono text-[11px] text-white/55 dark:text-[#0a0a0a]/55">
                {user?.name || user?.username || "-"}
              </div>
            </div>
            <span className="inline-flex min-h-6 shrink-0 items-center gap-2 rounded-[4px] border border-white/15 bg-clip-padding px-2 font-mono text-[10px] tracking-[0.04em] uppercase [text-box:trim-both_cap_alphabetic] dark:border-black/15">
              <span aria-hidden="true" className={cn("size-2 rounded-full", canFwd ? "bg-[#3dd68c] dark:bg-[#297a3a]" : "bg-[#ff4d6a] dark:bg-[#d91b38]")} />
              {isAdmin ? translateText("管理员") : canFwd ? translateText("转发已启用") : translateText("转发已停用")}
            </span>
          </div>

          {isAdmin ? (
            <>
              <div className="grid grid-cols-2 gap-3 border-b border-white/15 py-4 dark:border-black/15">
                <div className="min-w-0">
                  <div className="font-mono text-[10px] tracking-[0.04em] text-white/50 uppercase dark:text-[#0a0a0a]/55">{translateText("我的已用流量")}</div>
                  <AnimatedStatValue as="p" value={formatBytes(used)} loading={acctLoading} cacheKey={`home.account.${scope}.trafficUsed`} fallbackValue="0 B" className="mt-1 truncate font-mono text-sm font-medium tabular-nums" />
                </div>
                <div className="min-w-0">
                  <div className="font-mono text-[10px] tracking-[0.04em] text-white/50 uppercase dark:text-[#0a0a0a]/55">{translateText("权限状态")}</div>
                  <div className="mt-1 truncate font-mono text-sm font-medium">{translateText("管理员")}</div>
                </div>
              </div>
              <div className="pt-4">
                <BraunTickMeter inverted ticks={24} tone={offlineHosts > 0 ? (onlineHosts === 0 ? "critical" : "warning") : "online"} highLoadAt={101} label={translateText("主机在线率")} value={hostOnlinePct} valueText={hostOnlinePct === null ? "--" : `${Math.round(hostOnlinePct)}%`} />
              </div>
            </>
          ) : (
            <>
              <div className="grid grid-cols-2 gap-3 border-b border-white/15 py-4 dark:border-black/15">
                <div className="min-w-0">
                  <div className="font-mono text-[10px] tracking-[0.04em] text-white/50 uppercase dark:text-[#0a0a0a]/55">{translateText("到期时间")}</div>
                  <AnimatedStatValue as="p" value={canFwd ? fmtDate(expAt) : "---"} loading={acctLoading} cacheKey={`home.account.${scope}.planExpiry`} fallbackValue="---" className="mt-1 truncate font-mono text-xs tabular-nums" />
                </div>
                <div className="min-w-0">
                  <div className="font-mono text-[10px] tracking-[0.04em] text-white/50 uppercase dark:text-[#0a0a0a]/55">{translateText("账户状态")}</div>
                  <div className={cn("mt-1 truncate font-mono text-xs tabular-nums", expiry.tone === "danger" && "text-[#ff4d6a] dark:text-[#d91b38]")}>{expiry.label}</div>
                </div>
              </div>
              <div className="space-y-3 pt-4">
                <BraunTickMeter inverted ticks={24} label={translateText("流量额度")} value={limit > 0 ? pct : 0} valueText={limit > 0 ? `${pct}%` : translateText("不限")} detail={quotaText} />
                {(curTraffic as any)?.trafficAutoReset && (
                  <p className="font-mono text-[10px] text-pretty tabular-nums text-white/55 dark:text-[#0a0a0a]/55">
                    {translateText("每月 {0} 日自动重置流量。", [(curTraffic as any).trafficResetDay || 1])}
                  </p>
                )}
              </div>
            </>
          )}
        </section>
      </div>

      <DashboardTrafficTrendCard chartData={chartData} loading={trendLoading && !series} motionEnabled={motionEnabled} />
      <DashboardTrafficOverview tunnelData={tunnelData} portData={portData} loading={bdLoading} />
      <DashboardStatusOverview isAdmin={isAdmin} loading={isLoading} onlineHosts={onlineHosts} totalHosts={totalHosts} activeRules={activeRules} totalRules={totalRules} />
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
