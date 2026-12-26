import { memo, useMemo, useState } from "react";
import { t as translateText, useLanguage } from "@/i18n";
import { Card, CardContent, CardHeader, CardTitle, Skeleton } from "@/components/ui";
import { useMotionEnabled } from "@/components/MotionPolicy";
import { formatBytes } from "@/lib/formatBytes";
import { CHART_AXIS, CHART_TIP_STYLE } from "@/lib/pagePrimitives";
import { cn } from "@/lib/utils";
import { ChartBarIcon } from "@phosphor-icons/react";
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip as RTooltip, XAxis, YAxis } from "recharts";

const PIE_COLORS = ["var(--chart-1)", "var(--chart-2)", "var(--chart-3)", "var(--chart-4)", "var(--chart-5)", "#8f8f8f", "#737373", "#525252", "#404040", "#a3a3a3"];
const AREA_Y_DOMAIN: [number, (m: number) => number] = [0, (m) => Math.max(1024, Math.ceil((m || 0) * 1.2))];
const fmtY = (v: number) => formatBytes(v).replace(" ", "\u00A0");

export type TrafficSectionData = Array<{ id: number; name: string; value: number }>;
export type TrafficSeriesPoint = { label: string; fullLabel: string; bytesIn: number; bytesOut: number };

const TrafficTooltip = ({ active, payload, label }: any) => {
  const d = active ? payload?.[0]?.payload : null;
  return !d ? null : <div className="rounded-[8px] bg-clip-padding px-3 py-2" style={CHART_TIP_STYLE}><p className="mb-2 font-mono text-[11px] tabular-nums text-muted-foreground">{d.fullLabel || label}</p><div className="space-y-1">{([["var(--traffic-in)", "入向", d.bytesIn], ["var(--traffic-out)", "出向", d.bytesOut]] as const).map(([bg, k, v]) => <p key={k} className="flex items-center gap-2 font-mono text-xs tabular-nums"><span className="size-2 rounded-full" style={{ backgroundColor: bg }} /><span className="text-muted-foreground">{translateText(k)}</span><span className="ml-auto font-medium text-foreground">{formatBytes(v)}</span></p>)}</div></div>;
};
const PieTooltip = ({ active, payload }: any) => {
  const i = active ? payload?.[0]?.payload : null;
  return !i ? null : <div className="rounded-[8px] bg-clip-padding px-3 py-2" style={CHART_TIP_STYLE}><div className="flex items-center gap-2"><span className="size-2 rounded-[2px]" style={{ backgroundColor: i.color }} /><p className="max-w-52 truncate text-xs font-medium text-foreground">{i.name}</p></div><div className="mt-1 flex items-center gap-3 font-mono text-[11px] text-muted-foreground tabular-nums"><span>{formatBytes(i.value)}</span><span>{i.percent}%</span></div></div>;
};

const TrafficPieSection = memo(function TrafficPieSection({ title, data, loading, wide = false }: { title: string; data: TrafficSectionData; loading: boolean; wide?: boolean }) {
  const language = useLanguage(), [animated, setAnimated] = useState(false), motionEnabled = useMotionEnabled();
  const chartData = useMemo(() => {
    const norm = data.map((i) => ({ ...i, value: Number(i.value) || 0 })).filter((i) => i.value > 0).sort((a, b) => b.value - a.value);
    const vis = norm.slice(0, 5), rest = norm.slice(5), merged = rest.length ? [...vis, { id: "other" as const, name: translateText("其他"), value: rest.reduce((s, i) => s + i.value, 0) }] : vis;
    const sum = merged.reduce((s, i) => s + i.value, 0);
    return merged.map((i, idx) => ({ id: i.id, name: i.name, value: i.value, color: PIE_COLORS[idx % PIE_COLORS.length], percent: sum > 0 ? Number(((i.value / sum) * 100).toFixed(1)) : 0 }));
  }, [data, language]);
  const total = chartData.reduce((s, i) => s + i.value, 0), shouldAnim = motionEnabled && chartData.length > 0 && total > 0 && !animated;
  return (
    <section aria-label={title} className="min-w-0 p-5">
      <div className="mb-3 flex items-center justify-between gap-3"><h3 className="flex items-center gap-2 text-balance font-heading text-[14px] font-[450] tracking-[-0.02em] text-foreground [text-box:trim-both_cap_alphabetic]"><ChartBarIcon className="h-4 w-4 text-muted-foreground" />{title}</h3><span className="font-mono text-[11px] tracking-[0.04em] text-muted-foreground uppercase tabular-nums">{translateText("近 24H")}</span></div>
      {loading && !chartData.length ? (
        <div className="grid gap-3 sm:grid-cols-[170px_minmax(0,1fr)] lg:grid-cols-1 2xl:grid-cols-[170px_minmax(0,1fr)]"><div className="flex h-44 min-w-0 items-center justify-center"><Skeleton className="h-32 w-32 rounded-full" /></div><div className="space-y-2 py-1 text-xs">{[0, 1, 2].map((i) => <div key={i} className="grid grid-cols-[minmax(0,1fr)_4.75rem_3rem] items-center gap-2 border-t border-border py-2 first:border-t-0"><Skeleton className="h-3 w-full" /><Skeleton className="ml-auto h-3 w-14" /><Skeleton className="ml-auto h-3 w-8" /></div>)}</div></div>
      ) : !chartData.length || total <= 0 ? (
        <div className="flex h-44 flex-col items-center justify-center gap-2 rounded-[4px] border border-dashed border-border bg-background bg-clip-padding text-xs text-muted-foreground"><ChartBarIcon className="h-4 w-4 text-muted-foreground/60" /><span>{translateText("暂无流量数据")}</span></div>
      ) : (
        <div className={cn("grid gap-4", wide ? "sm:grid-cols-[210px_minmax(0,1fr)] sm:items-center sm:gap-x-6 xl:grid-cols-[240px_minmax(0,1fr)]" : "sm:grid-cols-[170px_minmax(0,1fr)] lg:grid-cols-1 2xl:grid-cols-[170px_minmax(0,1fr)]")}>
          <div className={cn("h-44 min-w-0", wide && "sm:h-52")}>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart margin={{ top: 4, right: 4, bottom: 4, left: 4 }}>
                <Pie data={chartData} dataKey="value" nameKey="name" cx="50%" cy="50%" startAngle={90} endAngle={-270} innerRadius="64%" outerRadius="82%" paddingAngle={2} minAngle={3} cornerRadius={4} label={false} labelLine={false} isAnimationActive={shouldAnim} animationBegin={0} animationDuration={shouldAnim ? 220 : 0} animationEasing="ease-out" onAnimationEnd={() => setAnimated(true)}>
                  {chartData.map((i) => <Cell key={i.id} fill={i.color} stroke="transparent" strokeWidth={0} />)}
                </Pie>
                <text x="50%" y="46%" textAnchor="middle" dominantBaseline="central" className="fill-foreground font-mono text-xs font-medium tabular-nums">{formatBytes(total)}</text>
                <text x="50%" y="59%" textAnchor="middle" dominantBaseline="central" className="fill-muted-foreground font-mono text-[10px] uppercase">{translateText("合计")}</text>
                <RTooltip content={<PieTooltip />} wrapperStyle={{ pointerEvents: "none" }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className={cn("max-h-44 min-w-0 overflow-y-auto text-xs", wide && "sm:max-h-52")}>
            {chartData.map((item, idx) => (
              <div key={item.id} className="grid min-w-0 grid-cols-[minmax(0,1fr)_minmax(4.75rem,max-content)_3rem] items-center gap-2 border-t border-border py-2 first:border-t-0">
                <div className="flex min-w-0 items-center gap-2"><span className="size-2 shrink-0 rounded-[2px]" style={{ backgroundColor: item.color }} /><span className="w-5 shrink-0 font-mono text-[11px] text-muted-foreground tabular-nums">{String(idx + 1).padStart(2, "0")}</span><span className="min-w-0 truncate text-foreground" title={item.name}>{item.name}</span></div>
                <div className="whitespace-nowrap text-right font-mono text-[11px] text-muted-foreground tabular-nums">{formatBytes(item.value)}</div>
                <div className="whitespace-nowrap text-right font-mono text-[11px] font-medium text-foreground tabular-nums">{item.percent}%</div>
                <div aria-hidden="true" className="pearl-share-track col-span-3 h-1 overflow-hidden rounded-full bg-secondary"><div className="h-full w-full origin-left rounded-full transition-transform duration-200 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none" style={{ transform: `scaleX(${Math.max(0, Math.min(100, item.percent)) / 100})`, backgroundColor: item.color }} /></div>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
});

const hasData = (d: TrafficSectionData) => d.some((i) => Number(i.value) > 0);
export default memo(function HomeTrafficCharts({ chartData, trendLoading, tunnelData, portData, breakdownLoading, motionEnabled }: {
  chartData: TrafficSeriesPoint[]; trendLoading: boolean; tunnelData: TrafficSectionData; portData: TrafficSectionData; breakdownLoading: boolean; motionEnabled: boolean;
}) {
  useLanguage();
  const [animated, setAnimated] = useState(false), shouldAnim = motionEnabled && chartData.length > 0 && !animated;
  const sections = [{ key: "tunnel", title: translateText("隧道流量"), data: tunnelData }, { key: "port", title: translateText("端口转发流量"), data: portData }];
  const visible = breakdownLoading ? sections : sections.filter((s) => hasData(s.data)), empty = breakdownLoading ? [] : sections.filter((s) => !hasData(s.data));
  return (
    <>
      <Card variant="featured">
        <CardHeader className="border-b border-border pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <CardTitle className="flex items-center gap-2 text-[15px]"><span>{translateText("近 24H 流量展示")}</span></CardTitle>
            <div className="flex items-center gap-4 font-mono text-[11px] text-muted-foreground">
              <span className="flex items-center gap-2"><span className="h-[2px] w-4 rounded-full" style={{ backgroundColor: "var(--traffic-in)" }} />{translateText("入向")}</span>
              <span className="flex items-center gap-2"><span className="h-0 w-4 border-t-2 border-dashed" style={{ borderColor: "var(--traffic-out)" }} />{translateText("出向")}</span>
            </div>
          </div>
        </CardHeader>
        <CardContent className="pt-4">
          <div className="h-52 w-full sm:h-60">
            {trendLoading ? <Skeleton className="h-full w-full" /> : !chartData.length ? <div className="flex h-full items-center justify-center font-mono text-xs text-muted-foreground">{translateText("暂无流量数据")}</div> : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={chartData} margin={{ top: 8, right: 16, left: 0, bottom: 0 }}>
                  <defs>{[["trafficInGradient", "var(--traffic-in)"], ["trafficOutGradient", "var(--traffic-out)"]].map(([id, c]) => <linearGradient key={id} id={id} x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor={c} stopOpacity={0.14} /><stop offset="95%" stopColor={c} stopOpacity={0.01} /></linearGradient>)}</defs>
                  <CartesianGrid vertical={false} strokeDasharray="2 4" stroke="var(--border)" />
                  <XAxis dataKey="label" {...CHART_AXIS} minTickGap={60} interval="preserveStartEnd" />
                  <YAxis {...CHART_AXIS} tickFormatter={fmtY} width={68} domain={AREA_Y_DOMAIN} allowDecimals={false} />
                  <RTooltip content={<TrafficTooltip />} cursor={{ stroke: "var(--ink-faint)", strokeDasharray: "3 3" }} />
                  <Area isAnimationActive={shouldAnim} animationDuration={shouldAnim ? 220 : 0} onAnimationEnd={() => setAnimated(true)} type="monotone" dataKey="bytesIn" name={translateText("入向")} stroke="var(--traffic-in)" strokeWidth={1.75} fill="url(#trafficInGradient)" dot={false} />
                  <Area isAnimationActive={shouldAnim} animationDuration={shouldAnim ? 220 : 0} type="monotone" dataKey="bytesOut" name={translateText("出向")} stroke="var(--traffic-out)" strokeWidth={1.75} strokeDasharray="5 3" fill="url(#trafficOutGradient)" dot={false} />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </CardContent>
      </Card>
      <Card>
        {!breakdownLoading && empty.length > 0 && <div className="flex min-w-0 flex-wrap items-center gap-2 border-b border-border px-5 py-3 font-mono text-[11px]"><span className="shrink-0 text-muted-foreground uppercase">{translateText("暂无数据")}</span>{empty.map((s) => <span key={s.key} className="inline-flex min-h-6 min-w-0 max-w-full items-center gap-2 rounded-[4px] bg-secondary bg-clip-padding px-2 text-muted-foreground [text-box:trim-both_cap_alphabetic]"><span className="truncate">{s.title}</span><span aria-hidden="true">·</span><span className="shrink-0">{translateText("暂无")}</span></span>)}</div>}
        <div className={`stagger-children grid min-w-0 divide-y divide-border ${visible.length >= 2 ? "lg:grid-cols-2 lg:divide-x lg:divide-y-0" : "lg:grid-cols-1"}`}>{visible.map((s) => <TrafficPieSection key={s.key} title={s.title} data={s.data} loading={breakdownLoading} wide={visible.length === 1 && !breakdownLoading} />)}</div>
      </Card>
    </>
  );
});
