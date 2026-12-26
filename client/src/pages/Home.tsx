import { getFormatLocale, t as translateText, useLanguage } from "@/i18n";
import { useAuth } from "@/_core/hooks/useAuth";
import AnimatedStatValue, { StatValuePersistenceContext } from "@/components/AnimatedStatValue";
import { BraunTickMeter } from "@/components/geist/BraunTickMeter";
import { useMotionEnabled } from "@/components/MotionPolicy";
import PanelStartView from "@/components/PanelStartView";
import { Badge, Button, Card, CardContent, Skeleton, Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui";
import { formatBytes, formatBytesInGB } from "@/lib/formatBytes";
import { toast } from "@/lib/localizedToast";
import { adaptivePollingInterval, pollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";
import { ArrowLineDownIcon, ArrowRightIcon, ArrowUpRightIcon, CheckIcon, LightningIcon, PulseIcon, ShieldIcon, WifiHighIcon } from "@phosphor-icons/react";
import { lazy, memo, Suspense, useEffect, useId, useMemo } from "react";
import { Redirect, useLocation } from "wouter";

const HomeTrafficCharts = lazy(() => import("@/components/HomeTrafficCharts"));
const WELCOME_KEY = "justforward.loginWelcome";
const fmtTime = (v: string | Date) => { const d = new Date(v); if (Number.isNaN(d.getTime())) return "-"; const p = (n: number) => String(n).padStart(2, "0"); return `${p(d.getMonth() + 1)}/${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`; };
const fmtDate = (v?: string | Date | null) => { const d = v ? new Date(v) : null; return !d || Number.isNaN(d.getTime()) ? translateText("永久有效") : d.toLocaleDateString(getFormatLocale()); };
function getExpiryStatus(v: string | Date | null | undefined, now = Date.now()) {
  const exp = v ? new Date(v).getTime() : Number.NaN;
  if (Number.isNaN(exp)) return { label: translateText("永久有效"), tone: "normal" as const };
  const diff = exp - now;
  if (diff <= 0) return { label: translateText("已到期"), tone: "danger" as const };
  if (diff < 86_400_000) return { label: translateText("今日到期"), tone: "warning" as const };
  const days = Math.ceil(diff / 86_400_000);
  return { label: translateText("剩余 {0} 天", [days]), tone: days <= 7 ? "warning" as const : "normal" as const };
}

function MicroSparkline({ data, height = 24, className }: { data: ReadonlyArray<number>; height?: number; className?: string }) {
  const gradId = useId();
  const { linePath, areaPath, last } = useMemo(() => {
    const vals = data.filter(Number.isFinite);
    if (!vals.length) return { linePath: "", areaPath: "", last: null as { x: number; y: number } | null };
    let lo = Math.min(...vals), hi = Math.max(...vals);
    if (hi - lo < 1e-6) { const s = Math.max(1, Math.abs(lo) * 0.15); lo -= s; hi += s; }
    const d = Math.max(1, vals.length - 1), pts = vals.map((v, i) => ({ x: 3 + (vals.length === 1 ? 77 : (i / d) * 154), y: 3 + (1 - (v - lo) / (hi - lo)) * 18 }));
    const coords = pts.map((p) => `${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(" L ");
    return { linePath: pts.length === 1 ? `M ${(pts[0].x - 0.5).toFixed(1)} ${pts[0].y.toFixed(1)} L ${(pts[0].x + 0.5).toFixed(1)} ${pts[0].y.toFixed(1)}` : `M ${coords}`, areaPath: pts.length > 1 ? `M ${pts[0].x.toFixed(1)} 22 L ${coords} L ${pts.at(-1)!.x.toFixed(1)} 22 Z` : "", last: pts.at(-1)! };
  }, [data]);
  return (
    <svg viewBox="0 0 160 24" preserveAspectRatio="none" style={{ height }} aria-hidden="true" className={cn("block w-full shrink-0", className)}>
      <defs><linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="var(--foreground)" stopOpacity="0.08" /><stop offset="100%" stopColor="var(--foreground)" stopOpacity="0" /></linearGradient></defs>
      <line x1="2" y1="21.5" x2="158" y2="21.5" stroke="var(--border)" strokeWidth="1" strokeDasharray="2 2" />
      {areaPath && <path d={areaPath} fill={`url(#${gradId})`} />}
      {linePath && <path d={linePath} fill="none" stroke="var(--foreground)" strokeWidth="1.25" strokeLinecap="round" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />}
      {last && <circle cx={last.x} cy={last.y} r="2" fill="var(--foreground)" />}
    </svg>
  );
}

const DashboardStatusOverview = memo(function DashboardStatusOverview({ isAdmin, loading, onlineHosts, totalHosts, activeRules, totalRules }: { isAdmin: boolean; loading: boolean; onlineHosts: number; totalHosts: number; activeRules: number; totalRules: number }) {
  useLanguage();
  const sections = [
    ...(isAdmin ? [{ title: translateText("主机在线率"), Icon: WifiHighIcon, rate: totalHosts > 0 ? (onlineHosts / totalHosts) * 100 : null, onLbl: translateText("在线 "), on: onlineHosts, offLbl: translateText("离线 "), off: Math.max(0, totalHosts - onlineHosts), tone: (totalHosts > 0 && onlineHosts < totalHosts ? (onlineHosts === 0 ? "critical" : "warning") : "online") as "online" | "warning" | "critical" }] : []),
    { title: translateText("规则启用率"), Icon: LightningIcon, rate: totalRules > 0 ? (activeRules / totalRules) * 100 : null, onLbl: translateText("已启用 "), on: activeRules, offLbl: translateText("停用 "), off: Math.max(0, totalRules - activeRules), tone: "online" as const },
  ];
  return (
    <Card><div className={`stagger-children grid min-w-0 divide-y divide-border lg:divide-x lg:divide-y-0 ${isAdmin ? "lg:grid-cols-3" : "lg:grid-cols-2"}`}>
      {sections.map((s) => (
        <section key={s.title} aria-label={s.title} className="flex min-w-0 flex-col justify-between gap-3 p-5">
          <div className="flex items-center justify-between gap-2"><h3 className="flex items-center gap-2 text-balance text-xs text-muted-foreground [text-box:trim-both_cap_alphabetic]"><s.Icon className="h-4 w-4" />{s.title}</h3><span className="font-mono text-sm font-[450] text-foreground tabular-nums">{loading || s.rate === null ? "--" : `${Math.round(s.rate)}%`}</span></div>
          {loading ? <Skeleton className="h-3 w-full" /> : <BraunTickMeter compact value={s.rate} ticks={28} tone={s.tone} highLoadAt={101} label={s.title} />}
          <div className="flex items-center gap-4 font-mono text-[11px] tabular-nums"><span className="inline-flex items-center gap-2 text-foreground"><span className="size-2 rounded-full bg-[var(--ink-terminal)]" />{s.onLbl}{s.on}</span><span className="inline-flex items-center gap-2 text-muted-foreground"><span className="size-2 rounded-full bg-[var(--ink-faint)]" />{s.offLbl}{s.off}</span></div>
        </section>
      ))}
      <section aria-label={translateText("系统概览")} className="flex min-w-0 flex-col justify-between gap-3 p-5">
        <h3 className="flex items-center gap-2 text-balance text-xs text-muted-foreground [text-box:trim-both_cap_alphabetic]"><PulseIcon className="h-4 w-4 shrink-0" />{translateText("系统概览")}</h3>
        <div className="flex items-center justify-between gap-2"><span className="text-xs text-muted-foreground">{translateText("用户角色")}</span><Badge variant="outline" className="gap-1">{isAdmin ? <><ShieldIcon className="h-3 w-3 shrink-0" />{translateText("管理员")}</> : translateText("普通用户")}</Badge></div>
      </section>
    </div></Card>
  );
});

const ChartsFallback = () => <div className="space-y-6"><Card variant="featured"><CardContent className="p-5"><Skeleton className="h-52 w-full sm:h-60" /></CardContent></Card><Card><CardContent className="p-5"><Skeleton className="h-44 w-full" /></CardContent></Card></div>;

function DashboardContent() {
  const motionEnabled = useMotionEnabled(), { user } = useAuth(), [, setLocation] = useLocation(), isAdmin = user?.role === "admin";
  const normalPoll = { refetchInterval: adaptivePollingInterval(pollingInterval("normal")), refetchIntervalInBackground: false, placeholderData: (p: any) => p };
  const slowPoll = { refetchInterval: adaptivePollingInterval(pollingInterval("slow")), refetchIntervalInBackground: false, staleTime: 25_000, placeholderData: (p: any) => p };
  const { data: stats, isLoading, isError: statsErr, dataUpdatedAt: statsAt } = trpc.dashboard.stats.useQuery(undefined, normalPoll);
  const { data: qsStats } = trpc.dashboard.quickStart.useQuery(undefined, { enabled: isAdmin, refetchOnMount: "always", refetchInterval: adaptivePollingInterval(pollingInterval("normal")), refetchIntervalInBackground: false });
  const { data: totals, isLoading: totalsLoading, isError: totalsErr, dataUpdatedAt: totalsAt } = trpc.dashboard.trafficTotals.useQuery(undefined, { ...normalPoll, staleTime: 5000 });
  const { data: userTraffic = [], isLoading: utLoading } = trpc.dashboard.userTraffic.useQuery(undefined, { refetchInterval: adaptivePollingInterval(pollingInterval("slow")), refetchIntervalInBackground: false, placeholderData: (p) => p });
  const { data: breakdown, isLoading: bdLoading, isError: bdErr, dataUpdatedAt: bdAt } = trpc.dashboard.trafficBreakdown.useQuery({ hours: 24, limit: 30 }, slowPoll);
  const { data: series, isLoading: trendLoading, isError: trendErr, dataUpdatedAt: trendAt } = trpc.dashboard.trafficSeries.useQuery({ hours: 24, bucketMinutes: 60 }, slowPoll);
  const hostsDone = (Number(qsStats?.totalHosts) || 0) > 0, linksDone = (Number(qsStats?.totalTunnels) || 0) > 0 || (Number(qsStats?.totalForwardGroups) || 0) > 0, rulesDone = (Number(qsStats?.totalRules) || 0) > 0;
  const chartData = useMemo(() => (series || []).map((p: any) => { const label = fmtTime(p.bucket); return { label, fullLabel: label, bytesIn: Number(p.bytesIn) || 0, bytesOut: Number(p.bytesOut) || 0 }; }), [series]);
  const trafficSpark = useMemo(() => chartData.map((p) => p.bytesIn + p.bytesOut), [chartData]);
  const curTraffic = useMemo(() => userTraffic.find((i: any) => Number(i.id) === Number(user?.id)) || user, [userTraffic, user]);
  const limit = Number((curTraffic as any)?.trafficLimit) || 0, used = Number((curTraffic as any)?.trafficUsed) || 0, pct = limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 0;
  const acctLoading = utLoading && !curTraffic, failed = statsErr || totalsErr || bdErr || trendErr, updatedAt = Math.min(...[statsAt, totalsAt, bdAt, trendAt].filter((a) => a > 0));
  const scope = user?.id ? String(user.id) : "current", expAt = (curTraffic as any)?.expiresAt ?? null, canFwd = isAdmin || !!(curTraffic as any)?.canAddRules;
  const expiry = canFwd ? getExpiryStatus(expAt) : { label: "---", tone: "normal" as const }, quotaText = limit > 0 ? `${formatBytesInGB(used)} / ${formatBytesInGB(limit)} (${pct}%)` : translateText("{0} / 不限", [formatBytesInGB(used)]);
  const mapList = (a?: any[]) => (a || []).map((i: any) => ({ id: Number(i.id), name: i.name, value: Number(i.totalBytes) || 0 }));
  const tunnelData = useMemo(() => mapList(breakdown?.tunnelRules), [breakdown?.tunnelRules]), portData = useMemo(() => mapList(breakdown?.portRules), [breakdown?.portRules]);
  const totalHosts = stats?.totalHosts ?? 0, onlineHosts = stats?.onlineHosts ?? 0, offlineHosts = Math.max(0, totalHosts - onlineHosts), hostOnlinePct = totalHosts > 0 ? (onlineHosts / totalHosts) * 100 : null;
  const totalRules = stats?.totalRules ?? 0, activeRules = stats?.activeRules ?? 0, ruleActivePct = totalRules > 0 ? (activeRules / totalRules) * 100 : null;
  const totalTrafficIn = totals?.totalTrafficIn ?? 0, totalTrafficOut = totals?.totalTrafficOut ?? 0;
  const failBadge = <Badge variant="outline" className="max-w-full gap-2 whitespace-normal px-3 py-1"><span className="size-2 shrink-0 rounded-full bg-destructive" aria-hidden="true" />{translateText("部分数据更新失败，保留上次结果")}</Badge>;
  const navTileCls = "flex cursor-pointer flex-col justify-between gap-4 p-5 text-left touch-manipulation transition-[transform,background-color,color] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:bg-muted/30 active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 focus-visible:ring-2 focus-visible:ring-ring/30 focus-visible:outline-none focus-visible:ring-inset";
  return (
    <div className="space-y-6">
      <div className="pearl-page-header">
        <div><h1>{translateText("仪表盘")}</h1></div>
        {failed && (Number.isFinite(updatedAt) ? <Tooltip><TooltipTrigger asChild>{failBadge}</TooltipTrigger><TooltipContent side="bottom">{translateText("上次更新：{0}", [new Date(updatedAt).toLocaleString(getFormatLocale())])}</TooltipContent></Tooltip> : failBadge)}
      </div>
      {isAdmin && qsStats && !(hostsDone && linksDone && rulesDone) && (
        <div className="geist-card overflow-hidden">
          <div className="flex items-center justify-between border-b border-border px-5 py-3"><span className="font-heading text-[14px] font-[450] tracking-[-0.02em] text-foreground [text-box:trim-both_cap_alphabetic]">{translateText("快速开始")}</span><span className="font-mono text-[11px] text-muted-foreground tabular-nums">{[hostsDone, linksDone, rulesDone].filter(Boolean).length} / 3</span></div>
          <div className="stagger-children grid divide-y divide-border md:grid-cols-3 md:divide-x md:divide-y-0">
            {[
              { key: "hosts", done: hostsDone, title: translateText("1. 添加 Linux 主机"), desc: hostsDone ? translateText("已接入 {0} 台主机（{1} 台在线）", [qsStats.totalHosts, qsStats.onlineHosts]) : "", action: translateText("前往主机监控"), path: "/hosts" },
              { key: "tunnels", done: linksDone, title: translateText("2. 配置隧道或端口转发"), desc: linksDone ? translateText("已配置 {0} 条隧道、{1} 个端口转发入口", [qsStats.totalTunnels, qsStats.totalForwardGroups]) : "", action: translateText("前往隧道管理"), path: "/tunnels" },
              { key: "rules", done: rulesDone, title: translateText("3. 创建转发规则"), desc: rulesDone ? translateText("已创建 {0} 条转发规则", [qsStats.totalRules]) : "", action: translateText("前往转发规则"), path: "/rules" },
            ].map((s) => (
              <div key={s.key} className="flex flex-col justify-between gap-4 p-5">
                <div className="space-y-2"><div className="flex items-center justify-between gap-2"><span className="text-[13px] font-medium tabular-nums text-foreground [text-box:trim-both_cap_alphabetic]">{s.title}</span>{s.done && <span className="inline-flex items-center gap-1 font-mono text-[11px] text-[var(--ink-terminal)] [text-box:trim-both_cap_alphabetic]"><CheckIcon className="h-3 w-3" weight="bold" />{translateText("已完成")}</span>}</div>{s.desc && <p className="text-xs leading-[1.54] text-pretty tabular-nums text-muted-foreground">{s.desc}</p>}</div>
                <div><Button type="button" size="sm" variant={s.done ? "outline" : "default"} className="gap-2" onClick={() => setLocation(s.path)}>{s.action}<ArrowRightIcon className="h-4 w-4" /></Button></div>
              </div>
            ))}
          </div>
        </div>
      )}
      <div className="stagger-children grid grid-cols-1 gap-4 lg:grid-cols-12">
        <section aria-label={translateText("仪表盘")} className="geist-card stagger-children grid grid-cols-1 divide-y divide-border overflow-hidden sm:grid-cols-3 sm:divide-x sm:divide-y-0 lg:col-span-8">
          {isAdmin ? (
            <button type="button" onClick={() => setLocation("/hosts")} className={navTileCls}>
              <div className="flex items-center justify-between gap-2"><span className="text-[12px] text-muted-foreground">{translateText("主机总数")}</span><ArrowUpRightIcon aria-hidden="true" className="h-4 w-4 shrink-0 text-muted-foreground" /></div>
              <div className="space-y-3"><div className="flex items-baseline gap-2"><AnimatedStatValue as="span" value={onlineHosts} loading={isLoading || !stats} cacheKey="home.stats.onlineHosts" fallbackValue="—" className="font-heading text-[30px] leading-none font-[450] tracking-[-0.03em] text-foreground tabular-nums" /><span className="font-mono text-xs text-muted-foreground tabular-nums">/ {stats ? totalHosts : "—"}</span></div><BraunTickMeter compact value={hostOnlinePct} ticks={24} tone={offlineHosts > 0 ? (onlineHosts === 0 ? "critical" : "warning") : "online"} highLoadAt={101} label={translateText("主机在线率")} /></div>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-muted-foreground tabular-nums"><span className="inline-flex items-center gap-2"><span aria-hidden="true" className={cn("size-2 rounded-full", offlineHosts > 0 ? "bg-destructive" : "bg-[var(--ink-terminal)]")} />{translateText("{0} 台在线", [onlineHosts])}</span>{offlineHosts > 0 && <span className="text-destructive">{translateText("离线 {0} 台", [offlineHosts])}</span>}</div>
            </button>
          ) : (
            <div className="flex flex-col justify-between gap-4 p-5"><div className="flex items-center justify-between gap-2"><span className="text-[12px] text-muted-foreground">{translateText("入向流量")}</span><ArrowLineDownIcon aria-hidden="true" className="h-4 w-4 text-foreground" /></div><div className="space-y-3"><AnimatedStatValue as="p" value={formatBytes(totalTrafficIn)} loading={totalsLoading || !totals} cacheKey="home.stats.totalTrafficIn" fallbackValue="—" className="truncate font-heading text-[26px] leading-none font-[450] tracking-[-0.03em] text-foreground tabular-nums" /><MicroSparkline data={trafficSpark} /></div></div>
          )}
          <button type="button" onClick={() => setLocation("/rules")} className={navTileCls}>
            <div className="flex items-center justify-between gap-2"><span className="text-[12px] text-muted-foreground">{translateText("转发规则")}</span><ArrowUpRightIcon aria-hidden="true" className="h-4 w-4 shrink-0 text-muted-foreground" /></div>
            <div className="space-y-3"><div className="flex items-baseline gap-2"><AnimatedStatValue as="span" value={activeRules} loading={isLoading || !stats} cacheKey="home.stats.activeRules" fallbackValue="—" className="font-heading text-[30px] leading-none font-[450] tracking-[-0.03em] text-foreground tabular-nums" /><span className="font-mono text-xs text-muted-foreground tabular-nums">/ {stats ? totalRules : "—"}</span></div><BraunTickMeter compact value={ruleActivePct} ticks={24} tone="online" highLoadAt={101} label={translateText("规则启用率")} /></div>
            <div className="font-mono text-[11px] text-muted-foreground tabular-nums">{translateText("{0} 条已启用", [activeRules])}</div>
          </button>
          <div className="flex flex-col justify-between gap-4 p-5">
            <div className="flex items-center justify-between gap-2"><span className="text-[12px] text-muted-foreground">{isAdmin ? translateText("总流量") : translateText("出向流量")}</span><span aria-hidden="true" className="size-2 rounded-full bg-[var(--ink-terminal)]" /></div>
            <div className="space-y-3"><AnimatedStatValue as="p" value={formatBytes(isAdmin ? totalTrafficIn + totalTrafficOut : totalTrafficOut)} loading={totalsLoading || !totals} cacheKey={isAdmin ? "home.stats.totalTrafficAll" : "home.stats.totalTrafficOut"} fallbackValue="—" className="truncate font-heading text-[26px] leading-none font-[450] tracking-[-0.03em] text-foreground tabular-nums" /><MicroSparkline data={trafficSpark} /></div>
            {isAdmin && <div className="truncate font-mono text-[11px] text-muted-foreground tabular-nums">↓ {formatBytes(totalTrafficIn)} · ↑ {formatBytes(totalTrafficOut)}</div>}
          </div>
        </section>
        <section aria-label={isAdmin ? translateText("我的账户") : translateText("我的账户状态")} className="geist-card-inverted flex h-full flex-col justify-between p-5 lg:col-span-4">
          <div className="flex items-start justify-between gap-3 border-b border-white/15 pb-4 dark:border-black/15">
            <div className="min-w-0 space-y-1"><div className="text-[13px] font-medium tracking-[-0.015em] [text-box:trim-both_cap_alphabetic]">{isAdmin ? translateText("我的账户") : translateText("我的账户状态")}</div><div className="truncate font-mono text-[11px] text-white/55 dark:text-[#0a0a0a]/55">{user?.name || user?.username || "-"}</div></div>
            <span className="inline-flex min-h-6 shrink-0 items-center gap-2 rounded-[4px] border border-white/15 bg-clip-padding px-2 font-mono text-[10px] tracking-[0.04em] uppercase [text-box:trim-both_cap_alphabetic] dark:border-black/15"><span aria-hidden="true" className={cn("size-2 rounded-full", canFwd ? "bg-[#3dd68c] dark:bg-[#297a3a]" : "bg-[#ff4d6a] dark:bg-[#d91b38]")} />{isAdmin ? translateText("管理员") : canFwd ? translateText("转发已启用") : translateText("转发已停用")}</span>
          </div>
          {isAdmin ? (
            <>
              <div className="grid grid-cols-2 gap-3 border-b border-white/15 py-4 dark:border-black/15">
                <div className="min-w-0"><div className="font-mono text-[10px] tracking-[0.04em] text-white/50 uppercase dark:text-[#0a0a0a]/55">{translateText("我的已用流量")}</div><AnimatedStatValue as="p" value={formatBytes(used)} loading={acctLoading} cacheKey={`home.account.${scope}.trafficUsed`} fallbackValue="0 B" className="mt-1 truncate font-mono text-sm font-medium tabular-nums" /></div>
                <div className="min-w-0"><div className="font-mono text-[10px] tracking-[0.04em] text-white/50 uppercase dark:text-[#0a0a0a]/55">{translateText("权限状态")}</div><div className="mt-1 truncate font-mono text-sm font-medium">{translateText("管理员")}</div></div>
              </div>
              <div className="pt-4"><BraunTickMeter inverted ticks={24} tone={offlineHosts > 0 ? (onlineHosts === 0 ? "critical" : "warning") : "online"} highLoadAt={101} label={translateText("主机在线率")} value={hostOnlinePct} valueText={hostOnlinePct === null ? "--" : `${Math.round(hostOnlinePct)}%`} /></div>
            </>
          ) : (
            <>
              <div className="grid grid-cols-2 gap-3 border-b border-white/15 py-4 dark:border-black/15">
                <div className="min-w-0"><div className="font-mono text-[10px] tracking-[0.04em] text-white/50 uppercase dark:text-[#0a0a0a]/55">{translateText("到期时间")}</div><AnimatedStatValue as="p" value={canFwd ? fmtDate(expAt) : "---"} loading={acctLoading} cacheKey={`home.account.${scope}.planExpiry`} fallbackValue="---" className="mt-1 truncate font-mono text-xs tabular-nums" /></div>
                <div className="min-w-0"><div className="font-mono text-[10px] tracking-[0.04em] text-white/50 uppercase dark:text-[#0a0a0a]/55">{translateText("账户状态")}</div><div className={cn("mt-1 truncate font-mono text-xs tabular-nums", expiry.tone === "danger" && "text-[#ff4d6a] dark:text-[#d91b38]")}>{expiry.label}</div></div>
              </div>
              <div className="space-y-3 pt-4"><BraunTickMeter inverted ticks={24} label={translateText("流量额度")} value={limit > 0 ? pct : 0} valueText={limit > 0 ? `${pct}%` : translateText("不限")} detail={quotaText} />{(curTraffic as any)?.trafficAutoReset && <p className="font-mono text-[10px] text-pretty tabular-nums text-white/55 dark:text-[#0a0a0a]/55">{translateText("每月 {0} 日自动重置流量。", [(curTraffic as any).trafficResetDay || 1])}</p>}</div>
            </>
          )}
        </section>
      </div>
      <Suspense fallback={<ChartsFallback />}><HomeTrafficCharts chartData={chartData} trendLoading={trendLoading && !series} tunnelData={tunnelData} portData={portData} breakdownLoading={bdLoading} motionEnabled={motionEnabled} /></Suspense>
      <DashboardStatusOverview isAdmin={isAdmin} loading={isLoading} onlineHosts={onlineHosts} totalHosts={totalHosts} activeRules={activeRules} totalRules={totalRules} />
    </div>
  );
}

export default function Home() {
  const { user, loading } = useAuth();
  useEffect(() => { if (!user || typeof window === "undefined") return; try { const name = window.sessionStorage.getItem(WELCOME_KEY); if (name) { window.sessionStorage.removeItem(WELCOME_KEY); toast.success(translateText("欢迎回来！{0} 用户", [name])); } } catch {} }, [user?.id]);
  if (loading) return <PanelStartView />;
  if (!user) return <Redirect to="/login" />;
  return <StatValuePersistenceContext.Provider value={false}><DashboardContent /></StatValuePersistenceContext.Provider>;
}
