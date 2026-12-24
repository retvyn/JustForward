import { getFormatLocale, t as translateText } from "@/i18n";
import { BraunTickMeter } from "@/components/geist/BraunTickMeter";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { IconSwitch } from "@/components/ui/icon-switch";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { FORWARD_TYPES, FORWARD_TYPE_LABELS, type ForwardType } from "@shared/forwardTypes";
import { hostNetworkSpeed } from "@shared/hostNetworkSpeed";
import { hostTrafficExcluded, hostTrafficUsageBytes, normalizeHostTrafficMeasureMode, normalizeHostTrafficResetDay } from "@shared/hostTrafficPolicy";
import { formatVersionLabel } from "@shared/versions";
import { ArrowDownIcon, ArrowsClockwiseIcon, ArrowsLeftRightIcon, ArrowUpIcon, ClockIcon, CpuIcon, DatabaseIcon, DownloadSimpleIcon, HardDrivesIcon, MemoryIcon, PencilSimpleIcon, PulseIcon, ShieldCheckIcon, SpinnerGapIcon, TerminalWindowIcon } from "@phosphor-icons/react";
import { formatBytes, formatHostPortRange, formatNetworkSpeed, formatUptime, isAgentUpgradeTimedOut, isAgentVersionBehind, metricBytesOrNull } from "./hostDisplay";
import { InstallCommandBlocks } from "./HostInstallCommandDialog";

type HostAgentInfoDialogProps = { host: any | null; metrics?: any[] | null; traffic?: { bytesIn?: number; bytesOut?: number } | null; open: boolean; onOpenChange: (open: boolean) => void; isAdmin: boolean; canUpgrade: boolean; latestAgentVersion?: string; onUpgrade?: (host: any) => void; onEdit?: (host: any) => void; onResetTraffic?: (host: any) => void; resetTrafficPending?: boolean };
function formatDateTime(value: unknown): string {
  if (!value) return "-";
  const d = value instanceof Date ? value : new Date(value as string | number);
  if (Number.isNaN(d.getTime())) return "-";
  try { return new Intl.DateTimeFormat(getFormatLocale(), { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }).format(d); } catch { return d.toLocaleString(); }
}

export function HostAgentTrafficCards({ speedIn, speedOut, totalIn, totalOut }: { speedIn: string; speedOut: string; totalIn: string; totalOut: string }) {
  return <>{[{ key: "speed", Icon: PulseIcon, title: translateText("实时上下行速率"), inVal: speedIn, outVal: speedOut }, { key: "total", Icon: ArrowsLeftRightIcon, title: translateText("累计上下行流量"), inVal: totalIn, outVal: totalOut }].map(({ key, Icon, title, inVal, outVal }) => (
    <div key={key} className="min-w-0 border-t border-border pt-3">
      <div className="mb-2 flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.06em] text-muted-foreground"><Icon className="h-4 w-4 shrink-0" /><span>{title}</span></div>
      <div className="grid grid-cols-1 divide-y divide-border text-xs sm:grid-cols-2 sm:divide-x sm:divide-y-0">
        {[{ dir: "in", DirIcon: ArrowDownIcon, cls: "text-[var(--ink-terminal)]", label: translateText("入向"), val: inVal, pad: "pb-2 sm:pb-0 sm:pr-3" }, { dir: "out", DirIcon: ArrowUpIcon, cls: "text-muted-foreground", label: translateText("出向"), val: outVal, pad: "pt-2 sm:pt-0 sm:pl-3" }].map(({ dir, DirIcon, cls, label, val, pad }) => (
          <div key={dir} className={`flex min-w-0 flex-wrap items-center justify-between gap-x-2 gap-y-1 ${pad}`}>
            <span className="inline-flex shrink-0 items-center gap-1 font-mono text-[11px] text-muted-foreground"><DirIcon className={`h-3 w-3 shrink-0 ${cls}`} weight="bold" aria-hidden="true" /><span>{label}</span></span>
            <span className="ml-auto min-w-0 max-w-full truncate text-right font-mono text-xs text-foreground tabular-nums" title={val}>{val}</span>
          </div>
        ))}
      </div>
    </div>
  ))}</>;
}

export default function HostAgentInfoDialog({ host, metrics, traffic, open, onOpenChange, isAdmin, canUpgrade, latestAgentVersion, onUpgrade, onEdit, onResetTraffic, resetTrafficPending }: HostAgentInfoDialogProps) {
  if (!host) return null;
  const isOnline = !!host.isOnline, [latest, prev] = [metrics?.[0] ?? null, metrics?.[1] ?? null], cpuUsage = Number(latest?.cpuUsage ?? 0), memUsage = Number(latest?.memoryUsage ?? 0);
  const memUsed = latest?.memoryUsed == null ? null : Number(latest.memoryUsed), memTotal = host.memoryTotal == null ? null : Number(host.memoryTotal);
  const speed = hostNetworkSpeed(latest, prev, { isOnline }), totalIn = metricBytesOrNull(latest?.networkIn), totalOut = metricBytesOrNull(latest?.networkOut);
  const needsUpdate = isAgentVersionBehind(host.agentVersion, latestAgentVersion), upgradeTimedOut = isAgentUpgradeTimedOut(host);
  const monthlyLimit = Math.max(0, Number(host.trafficLimit || 0));
  const measureMode = normalizeHostTrafficMeasureMode(host.trafficMeasureMode);
  const monthlyUsed = hostTrafficUsageBytes(traffic, measureMode);
  const monthlyPct = monthlyLimit > 0 ? Math.min(100, Math.round((monthlyUsed / monthlyLimit) * 100)) : 0;
  const trafficExcluded = hostTrafficExcluded(host);
  const measureLabel = measureMode === "outbound" ? translateText("仅计出向") : measureMode === "max" ? translateText("出入取大") : translateText("双向总计");
  const forwardTools = (host.forwardTools || {}) as Partial<Record<ForwardType, boolean>>, forwardToolReasons = (host.forwardToolReasons || {}) as Partial<Record<ForwardType, string>>, blocked = [host.blockHttp && "HTTP", host.blockSocks && "SOCKS", host.blockTls && "TLS"].filter(Boolean) as string[];
  const specRows: Array<{ label: string; value: string; mono?: boolean; title?: string }> = [
    { label: translateText("系统 / 架构"), value: host.osInfo || "-", title: host.osInfo || "" },
    { label: translateText("入口 IP / 域名"), value: host.entryIp || host.ipv4 || host.ip || "-", mono: true },
    { label: translateText("检测 IPv4"), value: host.ipv4 || (host.ip && host.ip !== "unknown" && !String(host.ip).includes(":") ? host.ip : "-"), mono: true },
    { label: translateText("检测 IPv6"), value: host.ipv6 || "-", mono: true },
    { label: translateText("内网 / 隧道地址"), value: host.tunnelEntryIp || "-", mono: true },
    { label: translateText("端口范围"), value: formatHostPortRange(host), mono: true },
    { label: translateText("网卡名称"), value: host.networkInterface || translateText("自动检测"), mono: true },
    { label: translateText("协议屏蔽"), value: blocked.length ? blocked.join(" / ") : translateText("未启用") },
  ];

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] max-w-3xl overflow-y-auto">
        <DialogHeader>
          <div className="flex flex-wrap items-center justify-between gap-2 pr-8">
            <DialogTitle className="flex items-center gap-2 text-lg"><HardDrivesIcon className="h-4 w-4 text-primary" /><span>{translateText("Agent 节点信息")}</span><span className="text-muted-foreground">·</span><span className="break-all">{host.name}</span></DialogTitle>
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="outline" className={isOnline ? "border-border bg-secondary text-foreground" : "border-destructive/35 bg-destructive/8 text-destructive"}><span className={`inline-block size-2 rounded-full ${isOnline ? "bg-[var(--ink-terminal)]" : "bg-destructive"}`} />{isOnline ? translateText("在线") : translateText("离线")}</Badge>
              <Badge variant="outline" className="font-mono text-xs tabular-nums">{formatVersionLabel(host.agentVersion) || translateText("未上报")}</Badge>
              {needsUpdate && <Badge variant="secondary">{translateText("有新版本")}</Badge>}
              {host.agentUpgradeRequested && <Badge variant="outline" className={upgradeTimedOut ? "border-destructive/35 text-destructive" : "border-border text-foreground"}>{upgradeTimedOut ? translateText("升级失败") : translateText("升级中")}</Badge>}
              {trafficExcluded && <Badge variant="outline" className="border-destructive/35 text-destructive">{translateText("月流量达限 · 隧道已禁用")}</Badge>}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
            <span className="inline-flex items-center gap-1"><ClockIcon className="h-3 w-3 shrink-0" />{translateText("最近心跳")}: {formatDateTime(host.lastHeartbeat)}</span>
          </div>
        </DialogHeader>
        <div className="space-y-4">
          <div className="grid gap-x-6 gap-y-4 border-t border-border pt-4 sm:grid-cols-2">
            <div className="space-y-2">
              <BraunTickMeter value={latest && isOnline ? cpuUsage : null} ticks={24} label={<span className="inline-flex items-center gap-2"><CpuIcon className="h-4 w-4" />CPU</span>} valueText={latest ? `${cpuUsage}%` : "--"} detail={host.cpuInfo || translateText("未上报 CPU 型号")} />
            </div>
            <div className="space-y-2">
              <BraunTickMeter value={latest && isOnline ? memUsage : null} ticks={24} label={<span className="inline-flex items-center gap-2"><MemoryIcon className="h-4 w-4" />{translateText("内存")}</span>} valueText={latest ? (memUsed !== null && memTotal ? `${formatBytes(memUsed)} / ${formatBytes(memTotal)} (${memUsage}%)` : `${memUsage}%`) : "--"} />
              <div className="flex items-center justify-between font-mono text-[11px] text-muted-foreground"><span>{translateText("开机时间")}</span><span className="text-foreground tabular-nums">{formatUptime(latest?.uptime)}</span></div>
            </div>
            <HostAgentTrafficCards speedIn={formatNetworkSpeed(speed.in)} speedOut={formatNetworkSpeed(speed.out)} totalIn={totalIn === null ? "--" : formatBytes(totalIn)} totalOut={totalOut === null ? "--" : formatBytes(totalOut)} />
          </div>
          {monthlyLimit > 0 && (
            <div className={`space-y-2 border-t pt-4 text-xs ${trafficExcluded ? "border-destructive/35" : "border-border"}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.06em] text-muted-foreground"><DatabaseIcon className="h-4 w-4" /><span>{translateText("月流量限制")}</span><span className="normal-case tracking-normal tabular-nums">({measureLabel}{host.trafficAutoReset ? ` · ${translateText("每月 {0} 日重置", [normalizeHostTrafficResetDay(host.trafficResetDay)])}` : ""})</span></span>
                <div className="flex items-center gap-2">
                  <span className={`font-mono text-xs tabular-nums ${trafficExcluded ? "text-destructive" : "text-foreground"}`}>{formatBytes(monthlyUsed)} / {formatBytes(monthlyLimit)} ({monthlyPct}%)</span>
                  {isAdmin && onResetTraffic && (
                    <Button type="button" variant="outline" size="sm" className="h-8 gap-2 px-3 text-xs" disabled={resetTrafficPending} onClick={() => onResetTraffic(host)}>
                      <IconSwitch className="h-4 w-4" active={!!resetTrafficPending} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4" />} inactiveIcon={<ArrowsClockwiseIcon className="h-4 w-4" />} />
                      {translateText("重置本月流量")}
                    </Button>
                  )}
                </div>
              </div>
              <BraunTickMeter value={monthlyPct} ticks={32} compact tone={trafficExcluded || monthlyPct >= 100 ? "critical" : "auto"} />
            </div>
          )}
          <div className="border-t border-border pt-4">
            <h4 className="geist-eyebrow mb-3">{translateText("节点网络与基础信息")}</h4>
            <dl className="grid gap-x-6 gap-y-2 text-xs sm:grid-cols-2">{specRows.map(({ label, value, mono, title }) => <div key={label} className="flex items-center justify-between gap-3"><dt className="shrink-0 text-muted-foreground">{label}</dt><dd className={`min-w-0 truncate text-right tabular-nums ${mono ? "font-mono text-foreground" : title !== undefined ? "font-[450] text-foreground" : "text-foreground"}`} title={title}>{value}</dd></div>)}</dl>
          </div>
          <div className="border-t border-border pt-4">
            <div className="geist-eyebrow mb-2 flex items-center gap-2"><ShieldCheckIcon className="h-4 w-4 shrink-0" /><span>{translateText("已检测转发工具")}</span></div>
            <div className="flex flex-wrap gap-2">{FORWARD_TYPES.map((tool) => {
              const rawSt = forwardTools[tool];
              const isJustForward = tool === "justforward";
              const st = isJustForward && rawSt === undefined && isOnline ? false : rawSt;
              const reason = forwardToolReasons[tool] || (isJustForward && st === false && rawSt === undefined ? translateText("当前主机 Agent 未上报 JustForward 能力，请先升级 Agent") : "");
              const cls = st === true ? "border-[#297a3a]/30 bg-[#297a3a]/8 text-[var(--ink-terminal)] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10" : st === false ? "border-border bg-secondary text-muted-foreground line-through" : "border-border bg-card text-muted-foreground";
              const statusLabel = st === true ? translateText("可用") : st === false ? translateText(isJustForward ? "不支持" : "未安装") : translateText("待检测");
              const badge = <Badge key={tool} tabIndex={reason ? 0 : undefined} variant="outline" className={`gap-2 font-mono text-[11px] ${cls}`}><span>{FORWARD_TYPE_LABELS[tool]}</span><span className="font-sans text-[10px] opacity-80">{statusLabel}</span></Badge>;
              return reason ? <Tooltip key={tool}><TooltipTrigger asChild>{badge}</TooltipTrigger><TooltipContent className="max-w-72 text-pretty text-xs">{reason}</TooltipContent></Tooltip> : badge;
            })}</div>
            {(() => {
              const rawJf = forwardTools.justforward;
              const jfUnsupported = rawJf === false || (rawJf === undefined && isOnline);
              if (!jfUnsupported) return null;
              const jfReason = forwardToolReasons.justforward || translateText("当前主机 Agent 未上报 JustForward 能力，请先升级 Agent");
              return <p className="mt-2 font-mono text-[11px] text-pretty text-muted-foreground">{translateText("JustForward 不可用原因：{0}", [jfReason])}</p>;
            })()}
          </div>
          {isAdmin && <section className="space-y-3"><div className="geist-eyebrow flex items-center gap-2"><TerminalWindowIcon className="h-4 w-4 shrink-0" /><span>{translateText("Agent 安装与卸载命令")}</span></div><InstallCommandBlocks hostId={host.id} enabled={open && isAdmin} onNavigateSettings={() => onOpenChange(false)} /></section>}
        </div>
        <DialogFooter className="flex-wrap gap-2" data-hit-gap-row="md">
          {isAdmin && onEdit && <Button type="button" variant="outline" className="gap-2" onClick={() => { onOpenChange(false); onEdit(host); }}><PencilSimpleIcon className="h-4 w-4 shrink-0" />{translateText("编辑主机")}</Button>}
          {isAdmin && onUpgrade && <Button type="button" variant="outline" className="gap-2" disabled={!canUpgrade || !isOnline} onClick={() => onUpgrade(host)}><DownloadSimpleIcon className="h-4 w-4 shrink-0" />{translateText("升级 Agent")}</Button>}
          <Button type="button" onClick={() => onOpenChange(false)}>{translateText("关闭")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
