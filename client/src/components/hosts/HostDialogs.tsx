import { useEffect, useState } from "react";
import { Link, useLocation } from "wouter";
import { ArrowDownIcon, ArrowsClockwiseIcon, ArrowsLeftRightIcon, ArrowUpIcon, CheckIcon, ClockIcon, CopyIcon, CpuIcon, DatabaseIcon, DownloadSimpleIcon, GearSixIcon, HardDrivesIcon, InfoIcon, MemoryIcon, PencilSimpleIcon, PulseIcon, ShieldCheckIcon, SpinnerGapIcon, TerminalWindowIcon, TrashIcon, WarningIcon } from "@phosphor-icons/react";
import { getFormatLocale, t } from "@/i18n";
import { translateErrorNotificationText } from "@/i18n/messages";
import { BraunTickMeter } from "@/components/geist/BraunTickMeter";
import { Badge, Button, Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle, IconSwitch, Switch, Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui";
import { SpinButton, useCopyState } from "@/lib/pagePrimitives";
import { assessPanelBackendUrl } from "@/lib/panelBackendUrlWarning";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";
import { FORWARD_TYPES, FORWARD_TYPE_LABELS, type ForwardType } from "@shared/forwardTypes";
import { hostNetworkSpeed, hostTrafficExcluded, hostTrafficUsageBytes, normalizeHostTrafficMeasureMode, normalizeHostTrafficResetDay } from "@shared/hostMeta";
import { formatVersionLabel } from "@shared/versions";
import { formatBytes, formatHostPortRange, formatNetworkSpeed, formatUptime, isAgentUpgradeTimedOut, isAgentVersionBehind, metricBytesOrNull } from "./hostDisplay";

const COPY_ERR = "复制未成功。请检查浏览器权限；HTTP 访问建议使用 HTTPS，也可手动复制。";
const fmtDateTime = (v: unknown) => {
  if (!v) return "-";
  const d = v instanceof Date ? v : new Date(v as string | number);
  if (Number.isNaN(d.getTime())) return "-";
  try { return new Intl.DateTimeFormat(getFormatLocale(), { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }).format(d); } catch { return d.toLocaleString(); }
};

function InstallCommandBlocks({ hostId, enabled = true, onNavigateSettings }: { hostId: number; enabled?: boolean; onNavigateSettings?: () => void }) {
  const { copiedKey, copy } = useCopyState<"install" | "uninstall">(), [, setLocation] = useLocation();
  const { data, isLoading, error } = trpc.hosts.getInstallCommand.useQuery({ hostId }, { enabled: enabled && hostId > 0, retry: false });
  const goToSettings = () => { onNavigateSettings?.(); setLocation("/settings?tab=system"); };
  if (isLoading) return <div className="flex items-center gap-2 rounded-[4px] bg-card bg-clip-padding p-4 font-mono text-xs text-muted-foreground [box-shadow:var(--geist-shadow-subtle-2)]"><SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0 text-foreground" /><span>{t("正在生成 Agent 安装命令...")}</span></div>;
  if (error) return <div role="alert" className="space-y-3 rounded-[4px] bg-card bg-clip-padding p-3 text-sm text-destructive [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_35%,transparent)]"><p className="text-pretty">{error.message || t("获取安装命令失败")}</p><Button type="button" variant="outline" size="sm" className="h-8 gap-2 text-xs" onClick={goToSettings}><GearSixIcon className="h-4 w-4 shrink-0" />{t("前往系统设置配置面板后端地址")}</Button></div>;
  if (!data) return null;
  const urlCheck = assessPanelBackendUrl(data.panelBackendUrl);
  const panels = [
    { key: "install" as const, title: t("一键安装命令（在目标服务器以 root 运行）"), text: data.installCommand, btnLabel: t("复制安装命令"), variant: "default" as const, checkCls: "text-[#3dd68c] dark:text-[#297a3a]", cmd: true },
    { key: "uninstall" as const, title: t("卸载命令"), text: data.uninstallCommand, btnLabel: t("复制卸载命令"), variant: "outline" as const, checkCls: "text-[var(--ink-terminal)]", cmd: false },
  ];
  return (
    <div className="space-y-4">
      {urlCheck.level === "loopback" && (
        <div role="alert" className="space-y-3 rounded-[4px] bg-card bg-clip-padding p-3 text-xs leading-relaxed [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_35%,transparent)]">
          <div className="flex items-start gap-2"><WarningIcon className="mt-0 h-4 w-4 shrink-0 text-destructive" /><div className="space-y-1"><p className="font-medium text-pretty text-foreground">{t("当前面板后端地址为本机回环地址，远程 Linux 主机无法访问")}</p><p className="text-pretty text-muted-foreground tabular-nums">{t("检测到后端地址为 {0}。如果目标主机不是本机，请先在系统设置中填写公网 IP 或域名后再复制安装命令。", [data.panelBackendUrl])}</p></div></div>
          <Button type="button" variant="outline" size="sm" className="h-8 gap-2 text-xs" onClick={goToSettings}><GearSixIcon className="h-4 w-4 shrink-0" />{t("前往系统设置配置面板后端地址")}</Button>
        </div>
      )}
      {urlCheck.level === "private" && (
        <div role="status" className="flex flex-wrap items-center justify-between gap-2 rounded-[4px] bg-card bg-clip-padding p-3 text-xs leading-relaxed [box-shadow:var(--geist-shadow-subtle-2)]">
          <div className="flex min-w-0 flex-1 items-start gap-2"><InfoIcon className="mt-0 h-4 w-4 shrink-0 text-foreground" /><p className="min-w-0 text-pretty text-muted-foreground tabular-nums">{t("当前面板后端地址为内网地址（{0}），仅同一内网或专线可达；公网主机请先在系统设置配置公网后端地址。", [urlCheck.hostname])}</p></div>
          <Button type="button" variant="outline" size="sm" className="h-8 shrink-0 gap-2 text-xs" onClick={goToSettings}><GearSixIcon className="h-4 w-4 shrink-0" />{t("配置后端地址")}</Button>
        </div>
      )}
      {data.panelBackendUrl && <div className="flex flex-wrap items-center justify-between gap-2 rounded-[4px] border border-border bg-background bg-clip-padding px-3 py-2 text-xs"><span className="geist-eyebrow text-muted-foreground">{t("面板后端地址")}</span><span className="break-all font-mono text-foreground tabular-nums">{data.panelBackendUrl}</span></div>}
      {panels.map((p) => (
        <div key={p.key} className="overflow-hidden rounded-[8px] bg-card bg-clip-padding text-foreground [box-shadow:var(--geist-shadow-subtle-2)]">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-2">
            <span className="geist-eyebrow text-foreground">{p.title}</span>
            <Button type="button" variant={p.variant} size="sm" className="h-8 shrink-0 gap-2 text-xs" onClick={() => void copy(p.key, p.text, { success: t("已复制到剪贴板"), error: t(COPY_ERR) })}>
              <IconSwitch className="h-4 w-4" active={copiedKey === p.key} activeIcon={<CheckIcon className={`h-4 w-4 ${p.checkCls}`} />} inactiveIcon={<CopyIcon className="h-4 w-4" />} />
              {copiedKey === p.key ? t("已复制") : p.btnLabel}
            </Button>
          </div>
          <div className="flex items-start gap-2 p-4 font-mono text-[12px] leading-[1.6] tabular-nums">
            <span aria-hidden="true" className={p.cmd ? "mt-[1px] shrink-0 text-[10px] text-foreground select-none" : "shrink-0 text-muted-foreground select-none"}>{p.cmd ? "▲" : "·"}</span>
            <span className={p.cmd ? "min-w-0 break-all whitespace-pre-wrap text-foreground select-all" : "min-w-0 break-all whitespace-pre-wrap text-muted-foreground"}>{p.text}</span>
          </div>
        </div>
      ))}
    </div>
  );
}

export function HostInstallCommandDialog({ open, hostId, hostName, onOpenChange }: { open: boolean; hostId: number | null; hostName?: string | null; onOpenChange: (open: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader><DialogTitle className="flex items-center gap-2"><TerminalWindowIcon className="h-4 w-4 shrink-0 text-foreground" /><span>{t("安装 Agent")}{hostName ? ` · ${hostName}` : ""}</span></DialogTitle></DialogHeader>
        {hostId ? <InstallCommandBlocks hostId={hostId} enabled={open} onNavigateSettings={() => onOpenChange(false)} /> : null}
        <DialogFooter data-hit-gap-row="md"><Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t("完成")}</Button></DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function HostAgentInfoDialog({ host, metrics, traffic, open, onOpenChange, isAdmin, canUpgrade, latestAgentVersion, onUpgrade, onEdit, onResetTraffic, resetTrafficPending }: {
  host: any | null; metrics?: any[] | null; traffic?: { bytesIn?: number; bytesOut?: number } | null; open: boolean; onOpenChange: (open: boolean) => void; isAdmin: boolean; canUpgrade: boolean; latestAgentVersion?: string; onUpgrade?: (host: any) => void; onEdit?: (host: any) => void; onResetTraffic?: (host: any) => void; resetTrafficPending?: boolean;
}) {
  if (!host) return null;
  const isOnline = !!host.isOnline, [latest, prev] = [metrics?.[0] ?? null, metrics?.[1] ?? null], cpuUsage = Number(latest?.cpuUsage ?? 0), memUsage = Number(latest?.memoryUsage ?? 0);
  const memUsed = latest?.memoryUsed == null ? null : Number(latest.memoryUsed), memTotal = host.memoryTotal == null ? null : Number(host.memoryTotal);
  const speed = hostNetworkSpeed(latest, prev, { isOnline }), totalIn = metricBytesOrNull(latest?.networkIn), totalOut = metricBytesOrNull(latest?.networkOut);
  const needsUpdate = isAgentVersionBehind(host.agentVersion, latestAgentVersion), upgradeTimedOut = isAgentUpgradeTimedOut(host);
  const monthlyLimit = Math.max(0, Number(host.trafficLimit || 0)), measureMode = normalizeHostTrafficMeasureMode(host.trafficMeasureMode);
  const monthlyUsed = hostTrafficUsageBytes(traffic, measureMode), monthlyPct = monthlyLimit > 0 ? Math.min(100, Math.round((monthlyUsed / monthlyLimit) * 100)) : 0, trafficExcluded = hostTrafficExcluded(host);
  const measureLabel = t(measureMode === "outbound" ? "仅计出向" : measureMode === "max" ? "出入取大" : "双向总计");
  const forwardTools = (host.forwardTools || {}) as Partial<Record<ForwardType, boolean>>, forwardToolReasons = (host.forwardToolReasons || {}) as Partial<Record<ForwardType, string>>, blocked = [host.blockHttp && "HTTP", host.blockSocks && "SOCKS", host.blockTls && "TLS"].filter(Boolean) as string[];
  const jfMissing = forwardTools.justforward === false || (forwardTools.justforward === undefined && isOnline), jfReason = forwardToolReasons.justforward || t("当前主机 Agent 未上报 JustForward 能力，请先升级 Agent");
  const specRows: Array<{ label: string; value: string; mono?: boolean; title?: string }> = [
    { label: t("系统 / 架构"), value: host.osInfo || "-", title: host.osInfo || "" },
    { label: t("入口 IP / 域名"), value: host.entryIp || host.ipv4 || host.ip || "-", mono: true },
    { label: t("检测 IPv4"), value: host.ipv4 || (host.ip && host.ip !== "unknown" && !String(host.ip).includes(":") ? host.ip : "-"), mono: true },
    { label: t("检测 IPv6"), value: host.ipv6 || "-", mono: true },
    { label: t("内网 / 隧道地址"), value: host.tunnelEntryIp || "-", mono: true },
    { label: t("端口范围"), value: formatHostPortRange(host), mono: true },
    { label: t("网卡名称"), value: host.networkInterface || t("自动检测"), mono: true },
    { label: t("协议屏蔽"), value: blocked.length ? blocked.join(" / ") : t("未启用") },
  ];
  const trafficBlocks = [
    { key: "speed", Icon: PulseIcon, title: t("实时上下行速率"), inVal: formatNetworkSpeed(speed.in), outVal: formatNetworkSpeed(speed.out) },
    { key: "total", Icon: ArrowsLeftRightIcon, title: t("累计上下行流量"), inVal: totalIn === null ? "--" : formatBytes(totalIn), outVal: totalOut === null ? "--" : formatBytes(totalOut) },
  ];
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] max-w-3xl overflow-y-auto">
        <DialogHeader>
          <div className="flex flex-wrap items-center justify-between gap-2 pr-8">
            <DialogTitle className="flex items-center gap-2 text-lg"><HardDrivesIcon className="h-4 w-4 text-primary" /><span>{t("Agent 节点信息")}</span><span className="text-muted-foreground">·</span><span className="break-all">{host.name}</span></DialogTitle>
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="outline" className={isOnline ? "border-border bg-secondary text-foreground" : "border-destructive/35 bg-destructive/8 text-destructive"}><span className={`inline-block size-2 rounded-full ${isOnline ? "bg-[var(--ink-terminal)]" : "bg-destructive"}`} />{t(isOnline ? "在线" : "离线")}</Badge>
              <Badge variant="outline" className="font-mono text-xs tabular-nums">{formatVersionLabel(host.agentVersion) || t("未上报")}</Badge>
              {needsUpdate && <Badge variant="secondary">{t("有新版本")}</Badge>}
              {host.agentUpgradeRequested && <Badge variant="outline" className={upgradeTimedOut ? "border-destructive/35 text-destructive" : "border-border text-foreground"}>{t(upgradeTimedOut ? "升级失败" : "升级中")}</Badge>}
              {trafficExcluded && <Badge variant="outline" className="border-destructive/35 text-destructive">{t("月流量达限 · 隧道已禁用")}</Badge>}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground"><span className="inline-flex items-center gap-1"><ClockIcon className="h-3 w-3 shrink-0" />{t("最近心跳")}: {fmtDateTime(host.lastHeartbeat)}</span></div>
        </DialogHeader>
        <div className="space-y-4">
          <div className="grid gap-x-6 gap-y-4 border-t border-border pt-4 sm:grid-cols-2">
            <BraunTickMeter value={latest && isOnline ? cpuUsage : null} ticks={24} label={<span className="inline-flex items-center gap-2"><CpuIcon className="h-4 w-4" />CPU</span>} valueText={latest ? `${cpuUsage}%` : "--"} detail={host.cpuInfo || t("未上报 CPU 型号")} />
            <div className="space-y-2">
              <BraunTickMeter value={latest && isOnline ? memUsage : null} ticks={24} label={<span className="inline-flex items-center gap-2"><MemoryIcon className="h-4 w-4" />{t("内存")}</span>} valueText={latest ? (memUsed !== null && memTotal ? `${formatBytes(memUsed)} / ${formatBytes(memTotal)} (${memUsage}%)` : `${memUsage}%`) : "--"} />
              <div className="flex items-center justify-between font-mono text-[11px] text-muted-foreground"><span>{t("开机时间")}</span><span className="text-foreground tabular-nums">{formatUptime(latest?.uptime)}</span></div>
            </div>
            {trafficBlocks.map(({ key, Icon, title, inVal, outVal }) => (
              <div key={key} className="min-w-0 border-t border-border pt-3">
                <div className="mb-2 flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.06em] text-muted-foreground"><Icon className="h-4 w-4 shrink-0" /><span>{title}</span></div>
                <div className="grid grid-cols-1 divide-y divide-border text-xs sm:grid-cols-2 sm:divide-x sm:divide-y-0">
                  {([["in", ArrowDownIcon, "text-[var(--ink-terminal)]", t("入向"), inVal, "pb-2 sm:pb-0 sm:pr-3"], ["out", ArrowUpIcon, "text-muted-foreground", t("出向"), outVal, "pt-2 sm:pt-0 sm:pl-3"]] as const).map(([dir, DirIcon, cls, label, val, pad]) => (
                    <div key={dir} className={`flex min-w-0 flex-wrap items-center justify-between gap-x-2 gap-y-1 ${pad}`}><span className="inline-flex shrink-0 items-center gap-1 font-mono text-[11px] text-muted-foreground"><DirIcon className={`h-3 w-3 shrink-0 ${cls}`} weight="bold" aria-hidden="true" /><span>{label}</span></span><span className="ml-auto min-w-0 max-w-full truncate text-right font-mono text-xs text-foreground tabular-nums" title={val}>{val}</span></div>
                  ))}
                </div>
              </div>
            ))}
          </div>
          {monthlyLimit > 0 && (
            <div className={`space-y-2 border-t pt-4 text-xs ${trafficExcluded ? "border-destructive/35" : "border-border"}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.06em] text-muted-foreground"><DatabaseIcon className="h-4 w-4" /><span>{t("月流量限制")}</span><span className="normal-case tracking-normal tabular-nums">({measureLabel}{host.trafficAutoReset ? ` · ${t("每月 {0} 日重置", [normalizeHostTrafficResetDay(host.trafficResetDay)])}` : ""})</span></span>
                <div className="flex items-center gap-2">
                  <span className={`font-mono text-xs tabular-nums ${trafficExcluded ? "text-destructive" : "text-foreground"}`}>{formatBytes(monthlyUsed)} / {formatBytes(monthlyLimit)} ({monthlyPct}%)</span>
                  {isAdmin && onResetTraffic && <SpinButton type="button" variant="outline" size="sm" className="h-8 px-3 text-xs" pending={!!resetTrafficPending} icon={<ArrowsClockwiseIcon className="h-4 w-4" />} disabled={resetTrafficPending} onClick={() => onResetTraffic(host)}>{t("重置本月流量")}</SpinButton>}
                </div>
              </div>
              <BraunTickMeter value={monthlyPct} ticks={32} compact tone={trafficExcluded || monthlyPct >= 100 ? "critical" : "auto"} />
            </div>
          )}
          <div className="border-t border-border pt-4">
            <h4 className="geist-eyebrow mb-3">{t("节点网络与基础信息")}</h4>
            <dl className="grid gap-x-6 gap-y-2 text-xs sm:grid-cols-2">{specRows.map(({ label, value, mono, title }) => <div key={label} className="flex items-center justify-between gap-3"><dt className="shrink-0 text-muted-foreground">{label}</dt><dd className={`min-w-0 truncate text-right tabular-nums ${mono ? "font-mono text-foreground" : title !== undefined ? "font-[450] text-foreground" : "text-foreground"}`} title={title}>{value}</dd></div>)}</dl>
          </div>
          <div className="border-t border-border pt-4">
            <div className="geist-eyebrow mb-2 flex items-center gap-2"><ShieldCheckIcon className="h-4 w-4 shrink-0" /><span>{t("已检测转发工具")}</span></div>
            <div className="flex flex-wrap gap-2">{FORWARD_TYPES.map((tool) => {
              const rawSt = forwardTools[tool], isJf = tool === "justforward", st = isJf && rawSt === undefined && isOnline ? false : rawSt;
              const reason = forwardToolReasons[tool] || (isJf && st === false && rawSt === undefined ? jfReason : "");
              const cls = st === true ? "border-[#297a3a]/30 bg-[#297a3a]/8 text-[var(--ink-terminal)] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10" : st === false ? "border-border bg-secondary text-muted-foreground line-through" : "border-border bg-card text-muted-foreground";
              const badge = <Badge key={tool} tabIndex={reason ? 0 : undefined} variant="outline" className={`gap-2 font-mono text-[11px] ${cls}`}><span>{FORWARD_TYPE_LABELS[tool]}</span><span className="font-sans text-[10px] opacity-80">{t(st === true ? "可用" : st === false ? (isJf ? "不支持" : "未安装") : "待检测")}</span></Badge>;
              return reason ? <Tooltip key={tool}><TooltipTrigger asChild>{badge}</TooltipTrigger><TooltipContent className="max-w-72 text-pretty text-xs">{reason}</TooltipContent></Tooltip> : badge;
            })}</div>
            {jfMissing && <p className="mt-2 font-mono text-[11px] text-pretty text-muted-foreground">{t("JustForward 不可用原因：{0}", [jfReason])}</p>}
          </div>
          {isAdmin && <section className="space-y-3"><div className="geist-eyebrow flex items-center gap-2"><TerminalWindowIcon className="h-4 w-4 shrink-0" /><span>{t("Agent 安装与卸载命令")}</span></div><InstallCommandBlocks hostId={host.id} enabled={open && isAdmin} onNavigateSettings={() => onOpenChange(false)} /></section>}
        </div>
        <DialogFooter className="flex-wrap gap-2" data-hit-gap-row="md">
          {isAdmin && onEdit && <Button type="button" variant="outline" className="gap-2" onClick={() => { onOpenChange(false); onEdit(host); }}><PencilSimpleIcon className="h-4 w-4 shrink-0" />{t("编辑主机")}</Button>}
          {isAdmin && onUpgrade && <Button type="button" variant="outline" className="gap-2" disabled={!canUpgrade || !isOnline} onClick={() => onUpgrade(host)}><DownloadSimpleIcon className="h-4 w-4 shrink-0" />{t("升级 Agent")}</Button>}
          <Button type="button" onClick={() => onOpenChange(false)}>{t("关闭")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function HostDeleteDialog({ hostId, onClose, onDelete, pending }: { hostId: number; onClose: () => void; onDelete: (input: { id: number; confirmOfflineCleanup: boolean; uninstallAgent: boolean }) => void; pending: boolean }) {
  const [confirmOfflineCleanup, setConfirmOfflineCleanup] = useState(false), [uninstallRemoteAgent, setUninstallRemoteAgent] = useState(true), utils = trpc.useUtils();
  const prepare = trpc.hosts.prepareDelete.useMutation({ retry: false, onSuccess: async (d) => { utils.hosts.deleteImpact.setData({ id: d.hostId }, d); await utils.hosts.deleteImpact.invalidate({ id: d.hostId }); } });
  const prepareDelete = prepare.mutate;
  useEffect(() => { setConfirmOfflineCleanup(false); setUninstallRemoteAgent(true); prepareDelete({ id: hostId }); }, [hostId, prepareDelete]);
  const impact = trpc.hosts.deleteImpact.useQuery({ id: hostId }, { enabled: prepare.isSuccess, retry: false, staleTime: 0, refetchInterval: (q) => (q.state.data?.pendingCleanupCount ? adaptivePollingInterval(3000)(q) : false), refetchIntervalInBackground: false });
  const data = impact.data, waiting = !!data?.online && data.pendingCleanupCount > 0, offlineCleanup = !!data && !data.online && data.pendingCleanupCount > 0;
  return (
    <Dialog open onOpenChange={(open) => { if (!open && !pending) onClose(); }}>
      <DialogContent className="max-w-lg">
        <DialogHeader><DialogTitle className="break-words">{t("删除主机")}{data ? ` · ${data.hostName}` : ""}</DialogTitle></DialogHeader>
        {(prepare.isPending || (!prepare.isError && impact.isLoading)) && <p className="flex items-center gap-2 text-sm"><SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />{t("正在检查关联配置...")}</p>}
        {prepare.isError && <p role="alert" className="break-words text-sm text-pretty text-destructive">{translateErrorNotificationText(prepare.error.message)}</p>}
        {impact.isError && <p role="alert" className="break-words text-sm text-pretty text-destructive">{translateErrorNotificationText(impact.error.message)}</p>}
        {data && (
          <div className="max-h-[50vh] space-y-4 overflow-y-auto text-sm">
            {data.blocked ? (
              <>
                <p className="font-[450] text-pretty text-foreground">{t("该主机仍被以下配置使用，请先移除引用。停用的配置也会保留依赖保护。")}</p>
                {[{ label: "转发规则", refs: data.rules, href: "/rules" }, { label: "端口转发", refs: data.groups, href: "/tunnels?tab=ports" }, { label: "隧道转发", refs: data.tunnels, href: "/tunnels?tab=tunnels" }].filter((s) => s.refs.count > 0).map((s) => (
                  <section key={s.href} className="rounded-[4px] border border-border bg-secondary/45 bg-clip-padding p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 font-medium"><span className="tabular-nums">{t(s.label)} ({s.refs.count})</span><Link href={s.href} className="text-primary underline" onClick={onClose}>{t("前往处理")}</Link></div>
                    <ul className="mt-2 space-y-1 break-words text-muted-foreground">{s.refs.items.map((item) => <li key={item.id} className="tabular-nums"><Link href={s.href} className="text-primary underline" onClick={onClose}>{item.name} (#{item.id})</Link></li>)}{s.refs.count > s.refs.items.length && <li className="tabular-nums">{t("仅展示前 50 项")}</li>}</ul>
                  </section>
                ))}
              </>
            ) : (
              <>
                <p className="text-pretty">{t("确定要删除此主机吗？删除后相关状态和配置会同步移除。")}</p>
                {data.online ? <div className="rounded-[4px] border border-border bg-secondary/45 bg-clip-padding p-3"><label className="flex cursor-pointer items-center justify-between gap-3"><span className="font-medium">{t("同时彻底卸载远端主机上的 Agent")}</span><Switch checked={uninstallRemoteAgent} disabled={pending} onCheckedChange={setUninstallRemoteAgent} /></label></div>
                  : !offlineCleanup && <p className="rounded-[4px] border border-border bg-secondary/45 bg-clip-padding p-3 text-xs leading-relaxed text-pretty text-muted-foreground">{t("当前主机离线，面板无法自动下发 Agent 自卸载指令；若服务器仍可访问，请登录服务器手动执行安装脚本的 --uninstall 完成清理。")}</p>}
              </>
            )}
            {waiting && <p role="status" className="text-pretty text-muted-foreground">{t("Agent 正在清理已移除的规则，将自动刷新检查结果；不需要重新保存规则。")}</p>}
            {offlineCleanup && !data.blocked && (
              <div className="space-y-3 rounded-[4px] border border-destructive/35 bg-destructive/5 bg-clip-padding p-3">
                <p className="text-pretty text-destructive">{t("主机离线，无法确认旧转发已停止。移除面板记录不会停止离线主机上的进程，请自行停止或卸载 Agent。")}</p>
                <label className="flex cursor-pointer items-center gap-3"><Switch checked={confirmOfflineCleanup} disabled={pending} onCheckedChange={setConfirmOfflineCleanup} /><span>{t("我已了解风险，仍要移除离线主机记录")}</span></label>
              </div>
            )}
          </div>
        )}
        <DialogFooter className="flex-wrap gap-2" data-hit-gap-row="md">
          <Button variant="outline" className="gap-2" disabled={pending || prepare.isPending || impact.isFetching} onClick={() => { setConfirmOfflineCleanup(false); prepareDelete({ id: hostId }); }}><ArrowsClockwiseIcon className={cn("h-4 w-4 shrink-0", (prepare.isPending || impact.isFetching) && "justforward-icon-spin")} />{t("重新检查")}</Button>
          <Button variant="outline" disabled={pending} onClick={onClose}>{t("取消")}</Button>
          <SpinButton variant="destructive" pending={pending} icon={<TrashIcon className="h-4 w-4" />} disabled={pending || !prepare.isSuccess || impact.isFetching || impact.isError || !data || data.blocked || waiting || (offlineCleanup && !confirmOfflineCleanup)} onClick={() => onDelete({ id: hostId, confirmOfflineCleanup: offlineCleanup && confirmOfflineCleanup, uninstallAgent: !!data?.online && uninstallRemoteAgent })}>{t("删除")}</SpinButton>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
