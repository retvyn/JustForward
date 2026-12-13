import { getFormatLocale, t as translateText } from "@/i18n";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Progress } from "@/components/ui/progress";
import { FORWARD_TYPES, FORWARD_TYPE_LABELS, type ForwardType } from "@shared/forwardTypes";
import { hostNetworkSpeed } from "@shared/hostNetworkSpeed";
import { hostTrafficExcluded, hostTrafficUsageBytes, normalizeHostTrafficMeasureMode, normalizeHostTrafficResetDay } from "@shared/hostTrafficPolicy";
import { formatVersionLabel } from "@shared/versions";
import { PulseIcon, ArrowDownIcon, ArrowsLeftRightIcon, ArrowUpIcon, ClockIcon, CpuIcon, DatabaseIcon, DownloadSimpleIcon, MemoryIcon, PencilSimpleIcon, HardDrivesIcon, ShieldCheckIcon, SpinnerGapIcon, TerminalWindowIcon } from "@phosphor-icons/react";
import { formatBytes, formatHostPortRange, formatNetworkSpeed, formatUptime, isAgentUpgradeTimedOut, isAgentVersionBehind, metricBytesOrNull, metricUsageIndicatorClass } from "./hostDisplay";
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
    <div key={key} className="rounded-lg border border-kumo-hairline bg-kumo-recessed p-3">
      <div className="mb-2 flex items-center gap-1.5 text-xs text-kumo-subtle"><Icon className="h-3.5 w-3.5 shrink-0" /><span>{title}</span></div>
      <div className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
        {[{ dir: "in", DirIcon: ArrowDownIcon, cls: "text-chart-1", label: translateText("入向"), val: inVal }, { dir: "out", DirIcon: ArrowUpIcon, cls: "text-chart-2", label: translateText("出向"), val: outVal }].map(({ dir, DirIcon, cls, label, val }) => (
          <div key={dir} className="flex min-w-0 flex-wrap items-center justify-between gap-x-1.5 gap-y-0.5 rounded bg-kumo-base px-2 py-1.5 ring-1 ring-kumo-hairline">
            <span className="inline-flex shrink-0 items-center gap-1 text-[11px] text-kumo-subtle"><DirIcon className={`h-3 w-3 shrink-0 ${cls}`} weight="bold" aria-hidden="true" /><span>{label}</span></span>
            <span className="ml-auto min-w-0 max-w-full truncate text-right font-mono font-medium tabular-nums" title={val}>{val}</span>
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
  const forwardTools = (host.forwardTools || {}) as Partial<Record<ForwardType, boolean>>, blocked = [host.blockHttp && "HTTP", host.blockSocks && "SOCKS", host.blockTls && "TLS"].filter(Boolean) as string[];
  const specRows: Array<{ label: string; value: string; mono?: boolean; title?: string; bordered?: boolean }> = [
    { label: translateText("系统 / 架构"), value: host.osInfo || "-", title: host.osInfo || "", bordered: true },
    { label: translateText("入口 IP / 域名"), value: host.entryIp || host.ipv4 || host.ip || "-", mono: true, bordered: true },
    { label: translateText("检测 IPv4"), value: host.ipv4 || (host.ip && host.ip !== "unknown" && !String(host.ip).includes(":") ? host.ip : "-"), mono: true, bordered: true },
    { label: translateText("检测 IPv6"), value: host.ipv6 || "-", mono: true, bordered: true },
    { label: translateText("内网 / 隧道地址"), value: host.tunnelEntryIp || "-", mono: true, bordered: true },
    { label: translateText("端口范围"), value: formatHostPortRange(host), mono: true, bordered: true },
    { label: translateText("网卡名称"), value: host.networkInterface || translateText("自动检测"), mono: true },
    { label: translateText("协议屏蔽"), value: blocked.length ? blocked.join(" / ") : translateText("未启用") },
  ];

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] max-w-3xl overflow-y-auto">
        <DialogHeader>
          <div className="flex flex-wrap items-center justify-between gap-2 pr-6">
            <DialogTitle className="flex items-center gap-2 text-lg"><HardDrivesIcon className="h-4 w-4 text-primary" /><span>{translateText("Agent 节点信息")}</span><span className="text-muted-foreground">·</span><span className="break-all">{host.name}</span></DialogTitle>
            <div className="flex items-center gap-1.5">
              <Badge variant="outline" className={isOnline ? "border-kumo-line bg-kumo-recessed text-kumo-default" : "border-destructive/35 bg-kumo-recessed text-destructive"}><span className={`mr-1.5 inline-block h-1.5 w-1.5 rounded-full ${isOnline ? "bg-emerald-500" : "bg-destructive"}`} />{isOnline ? translateText("在线") : translateText("离线")}</Badge>
              <Badge variant="outline" className="font-mono text-xs">{formatVersionLabel(host.agentVersion) || translateText("未上报")}</Badge>
              {needsUpdate && <Badge variant="outline" className="border-kumo-line bg-kumo-recessed text-kumo-default">{translateText("有新版本")}</Badge>}
              {host.agentUpgradeRequested && <Badge variant="outline" className={upgradeTimedOut ? "border-destructive/35 bg-kumo-recessed text-destructive" : "border-kumo-line bg-kumo-recessed text-kumo-default"}>{upgradeTimedOut ? translateText("升级失败") : translateText("升级中")}</Badge>}
              {trafficExcluded && <Badge variant="outline" className="border-destructive/35 bg-kumo-recessed text-destructive">{translateText("月流量达限 · 隧道已禁用")}</Badge>}
            </div>
          </div>
          <DialogDescription className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs"><span className="inline-flex items-center gap-1"><ClockIcon className="h-3.5 w-3.5" />{translateText("最近心跳")}: {formatDateTime(host.lastHeartbeat)}</span></DialogDescription>
        </DialogHeader>
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-2 rounded-lg border border-kumo-hairline bg-kumo-recessed p-3">
              <div className="flex items-center justify-between text-xs"><span className="inline-flex items-center gap-1.5 text-kumo-subtle"><CpuIcon className="h-3.5 w-3.5" />CPU</span><span className="font-semibold tabular-nums">{latest ? `${cpuUsage}%` : "-"}</span></div>
              <Progress value={latest ? cpuUsage : 0} className="h-2" indicatorClassName={metricUsageIndicatorClass(isOnline)} />
              <p className="truncate text-[11px] text-kumo-subtle" title={host.cpuInfo || ""}>{host.cpuInfo || translateText("未上报 CPU 型号")}</p>
            </div>
            <div className="space-y-2 rounded-lg border border-kumo-hairline bg-kumo-recessed p-3">
              <div className="flex items-center justify-between text-xs"><span className="inline-flex items-center gap-1.5 text-kumo-subtle"><MemoryIcon className="h-3.5 w-3.5" />{translateText("内存")}</span><span className="font-semibold tabular-nums">{latest ? (memUsed !== null && memTotal ? `${formatBytes(memUsed)} / ${formatBytes(memTotal)} (${memUsage}%)` : `${memUsage}%`) : "-"}</span></div>
              <Progress value={latest ? memUsage : 0} className="h-2" indicatorClassName={metricUsageIndicatorClass(isOnline)} />
              <div className="flex items-center justify-between text-[11px] text-kumo-subtle"><span>{translateText("开机时间")}</span><span className="font-medium text-kumo-default tabular-nums">{formatUptime(latest?.uptime)}</span></div>
            </div>
            <HostAgentTrafficCards speedIn={formatNetworkSpeed(speed.in)} speedOut={formatNetworkSpeed(speed.out)} totalIn={totalIn === null ? "--" : formatBytes(totalIn)} totalOut={totalOut === null ? "--" : formatBytes(totalOut)} />
          </div>
          {monthlyLimit > 0 && (
            <div className={`space-y-2 rounded-lg border p-3 text-xs ${trafficExcluded ? "border-destructive/35 bg-destructive/5" : "border-kumo-hairline bg-kumo-recessed"}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-semibold text-kumo-subtle"><DatabaseIcon className="h-3.5 w-3.5" /><span>{translateText("月流量限制")}</span><span className="font-normal">({measureLabel}{host.trafficAutoReset ? ` · ${translateText("每月 {0} 日重置", [normalizeHostTrafficResetDay(host.trafficResetDay)])}` : ""})</span></span>
                <div className="flex items-center gap-2">
                  <span className={`font-mono font-semibold tabular-nums ${trafficExcluded ? "text-destructive" : ""}`}>{formatBytes(monthlyUsed)} / {formatBytes(monthlyLimit)} ({monthlyPct}%)</span>
                  {isAdmin && onResetTraffic && (
                    <Button type="button" variant="outline" size="sm" className="h-7 px-2 text-xs" disabled={resetTrafficPending} onClick={() => onResetTraffic(host)}>
                      {resetTrafficPending && <SpinnerGapIcon className="h-3 w-3 animate-spin" />}{translateText("重置本月流量")}
                    </Button>
                  )}
                </div>
              </div>
              <Progress value={monthlyPct} className="h-2" indicatorClassName={trafficExcluded || monthlyPct >= 100 ? "bg-destructive" : monthlyPct >= 85 ? "bg-amber-500" : metricUsageIndicatorClass(isOnline)} />
              <p className="text-[11px] text-kumo-subtle">{translateText("达到月流量限制后将自动在隧道转发中禁用该主机，不影响端口转发。")}</p>
            </div>
          )}
          <div className="rounded-lg border border-kumo-hairline bg-kumo-recessed p-3">
            <h4 className="mb-2.5 text-xs font-semibold text-kumo-subtle">{translateText("节点网络与基础信息")}</h4>
            <dl className="grid gap-x-4 gap-y-2 text-xs sm:grid-cols-2">{specRows.map(({ label, value, mono, title, bordered }) => <div key={label} className={`flex items-center justify-between gap-2${bordered ? " border-b border-kumo-hairline pb-1.5" : ""}`}><dt className="shrink-0 text-kumo-subtle">{label}</dt><dd className={`min-w-0 truncate text-right ${mono ? "font-mono" : title !== undefined ? "font-medium" : ""}`} title={title}>{value}</dd></div>)}</dl>
          </div>
          <div className="rounded-lg border border-kumo-hairline bg-kumo-recessed p-3">
            <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-kumo-subtle"><ShieldCheckIcon className="h-3.5 w-3.5" /><span>{translateText("已检测转发工具")}</span></div>
            <div className="flex flex-wrap gap-2">{FORWARD_TYPES.map((tool) => { const st = forwardTools[tool], cls = st === true ? "border-emerald-500/35 bg-kumo-success-tint text-kumo-success" : st === false ? "border-kumo-hairline bg-kumo-tint text-kumo-subtle line-through" : "border-kumo-hairline bg-kumo-base text-kumo-subtle"; return <Badge key={tool} variant="outline" className={`gap-1.5 font-mono text-xs ${cls}`}><span>{FORWARD_TYPE_LABELS[tool]}</span><span className="font-sans text-[10px] opacity-80">{st === true ? translateText("可用") : st === false ? translateText("未安装") : translateText("待检测")}</span></Badge>; })}</div>
          </div>
          {isAdmin && <div className="rounded-lg border border-kumo-hairline bg-kumo-recessed p-3"><div className="mb-2.5 flex items-center gap-1.5 text-xs font-semibold text-kumo-subtle"><TerminalWindowIcon className="h-3.5 w-3.5" /><span>{translateText("Agent 安装与卸载命令")}</span></div><InstallCommandBlocks hostId={host.id} enabled={open && isAdmin} onNavigateSettings={() => onOpenChange(false)} /></div>}
        </div>
        <DialogFooter className="flex-wrap gap-2">
          {isAdmin && onEdit && <Button type="button" variant="outline" onClick={() => { onOpenChange(false); onEdit(host); }}><PencilSimpleIcon className="h-3.5 w-3.5" />{translateText("编辑主机")}</Button>}
          {isAdmin && onUpgrade && <Button type="button" variant="outline" disabled={!canUpgrade || !isOnline} onClick={() => onUpgrade(host)}><DownloadSimpleIcon className="h-3.5 w-3.5" />{translateText("升级 Agent")}</Button>}
          <Button type="button" onClick={() => onOpenChange(false)}>{translateText("关闭")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
