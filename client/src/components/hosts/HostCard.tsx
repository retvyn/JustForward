import { t as translateText, useLanguage } from "@/i18n";
import { BraunTickMeter } from "@/components/geist/BraunTickMeter";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { ClockIcon, DownloadSimpleIcon, DotsThreeIcon, GraphIcon, PencilSimpleIcon, TerminalWindowIcon, TrashIcon } from "@phosphor-icons/react";
import { memo, useEffect, useMemo, useState, type ReactNode } from "react";
import { cn } from "@/lib/utils";
import { hostNetworkSpeed, stampHostNetworkMetrics } from "@shared/hostNetworkSpeed";
import { hostTrafficExcluded, hostTrafficUsageBytes, normalizeHostTrafficResetDay } from "@shared/hostTrafficPolicy";
import { formatVersionLabel } from "@shared/versions";
import { formatBytes, formatHostPortRange, formatNetworkSpeed, formatUptime, hostPrimaryAddressText, isAgentUpgradeTimedOut, isAgentVersionBehind, metricBytesOrNull, readCachedHostMetrics, writeCachedHostMetrics } from "./hostDisplay";

const formatOptionalBytes = (v: number | null) => v === null ? "--" : formatBytes(v), compactOs = (v: unknown) => String(v || "").replace(/\s*\([^)]*\)\s*/g, " ").replace(/\s+/g, " ").trim() || "";
type HostCardProps = { host: any; traffic?: { bytesIn?: number; bytesOut?: number } | null; onSelect?: (host: any) => void; onInstallCommand?: (host: any) => void; onEdit: (host: any) => void; onDelete: (id: number) => void; onUpgrade: (host: any) => void; metrics?: any[] | null; canUpgrade: boolean; isAdmin?: boolean; latestAgentVersion?: string; refreshInterval: number | false; compact?: boolean; dragHandle?: ReactNode; sortableClassName?: string };
type HostActionButtonsProps = Pick<HostCardProps, "host" | "onInstallCommand" | "onEdit" | "onDelete" | "onUpgrade" | "canUpgrade" | "isAdmin"> & { className?: string; buttonClassName?: string };

export function HostActionButtons({ host, onInstallCommand, onEdit, onDelete, onUpgrade, canUpgrade, isAdmin = true, className = "flex shrink-0 items-center justify-end gap-1", buttonClassName = "h-8 w-8" }: HostActionButtonsProps) {
  const [menuOpen, setMenuOpen] = useState(false);
  if (!isAdmin) return null;
  const isOnline = !!host.isOnline, stop = (e: { stopPropagation: () => void }) => e.stopPropagation();
  const upgradeTitle = !isOnline ? translateText("主机离线，无法下发升级任务") : isAgentUpgradeTimedOut(host) ? translateText("升级超时，可重新下发") : translateText("升级 Agent");
  return (
    <div data-theme-part="host-actions" data-hit-gap-row="sm" className={className} onClick={stop} onKeyDown={stop}>
      {onInstallCommand && (
        <Tooltip>
          <TooltipTrigger asChild>
            <Button type="button" variant="ghost" size="icon" className={buttonClassName} aria-label={translateText("安装命令")} onClick={(e) => { stop(e); onInstallCommand(host); }}>
              <TerminalWindowIcon className="h-4 w-4" />
            </Button>
          </TooltipTrigger>
          <TooltipContent side="top">{translateText("安装命令")}</TooltipContent>
        </Tooltip>
      )}
      <Tooltip>
        <TooltipTrigger asChild>
          <Button type="button" variant="ghost" size="icon" className={buttonClassName} aria-label={translateText("编辑主机")} onClick={(e) => { stop(e); onEdit(host); }}>
            <PencilSimpleIcon className="h-4 w-4" />
          </Button>
        </TooltipTrigger>
        <TooltipContent side="top">{translateText("编辑主机")}</TooltipContent>
      </Tooltip>
      <DropdownMenu open={menuOpen} onOpenChange={setMenuOpen}>
        <Tooltip>
          <TooltipTrigger asChild>
            <DropdownMenuTrigger asChild>
              <Button type="button" variant="ghost" size="icon" className={buttonClassName} aria-label={translateText("更多操作")} onClick={stop}>
                <DotsThreeIcon className="h-4 w-4" />
              </Button>
            </DropdownMenuTrigger>
          </TooltipTrigger>
          <TooltipContent side="top" hidden={menuOpen}>{translateText("更多操作")}</TooltipContent>
        </Tooltip>
        <DropdownMenuContent align="end" className="w-40 min-w-40" onClick={stop}>
          {(!canUpgrade || !isOnline || isAgentUpgradeTimedOut(host)) ? (
            <Tooltip>
              <TooltipTrigger asChild>
                <span className="block">
                  <DropdownMenuItem disabled={!canUpgrade || !isOnline} onSelect={() => onUpgrade(host)}><DownloadSimpleIcon /><span>{translateText("升级 Agent")}</span></DropdownMenuItem>
                </span>
              </TooltipTrigger>
              <TooltipContent side="left">{upgradeTitle}</TooltipContent>
            </Tooltip>
          ) : (
            <DropdownMenuItem onSelect={() => onUpgrade(host)}><DownloadSimpleIcon /><span>{translateText("升级 Agent")}</span></DropdownMenuItem>
          )}
          <DropdownMenuSeparator />
          <DropdownMenuItem variant="destructive" onSelect={() => onDelete(host.id)}><TrashIcon /><span>{translateText("删除主机")}</span></DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    </div>
  );
}

const HostCard = memo(function HostCard({ host, traffic, onSelect, onInstallCommand, onEdit, onDelete, onUpgrade, metrics: externalMetrics, canUpgrade, isAdmin = true, latestAgentVersion, refreshInterval, compact = false, dragHandle, sortableClassName }: HostCardProps) {
  useLanguage();
  const hasExternal = externalMetrics !== undefined;
  const { data: queriedRes, dataUpdatedAt } = trpc.hosts.metrics.useQuery({ hostId: host.id, limit: 2, live: !!refreshInterval }, { enabled: !hasExternal, refetchInterval: hasExternal ? false : adaptivePollingInterval(refreshInterval ?? false), refetchIntervalInBackground: false });
  const queriedMetrics = useMemo(() => queriedRes ? stampHostNetworkMetrics(queriedRes, dataUpdatedAt) : undefined, [queriedRes, dataUpdatedAt]);
  const metrics = hasExternal ? externalMetrics : queriedMetrics, cached = useMemo(() => readCachedHostMetrics(host.id), [host.id]), displayMetrics = !metrics?.length ? cached : metrics;
  const [latest, prev] = [displayMetrics?.[0], displayMetrics?.[1]], memUsed = latest?.memoryUsed == null ? null : Number(latest.memoryUsed), memTotal = host.memoryTotal == null ? null : Number(host.memoryTotal);
  const cpuUsage = latest ? Number(latest.cpuUsage ?? 0) : null, memUsage = latest ? Number(latest.memoryUsage ?? 0) : null, isOnline = !!host.isOnline;
  const speed = hostNetworkSpeed(latest, prev, { isOnline }), hostName = String(host.name || "-").trim() || "-", osInfoText = compactOs(host.osInfo);
  const needsUpdate = isAgentVersionBehind(host.agentVersion, latestAgentVersion), upgradeTimedOut = isAgentUpgradeTimedOut(host);
  const monthlyLimit = Math.max(0, Number(host.trafficLimit || 0));
  const monthlyUsed = monthlyLimit > 0 ? hostTrafficUsageBytes(traffic, host.trafficMeasureMode) : 0;
  const monthlyPct = monthlyLimit > 0 ? Math.min(100, Math.round((monthlyUsed / monthlyLimit) * 100)) : 0;
  const trafficExcluded = hostTrafficExcluded(host);
  useEffect(() => { if (metrics?.length) writeCachedHostMetrics(host.id, metrics); }, [host.id, metrics]);
  const handleCardClick = () => onSelect?.(host);

  const memDetail = memUsed !== null && memTotal ? `${formatBytes(memUsed)} / ${formatBytes(memTotal)}` : undefined;
  const totalIn = formatOptionalBytes(metricBytesOrNull(latest?.networkIn));
  const totalOut = formatOptionalBytes(metricBytesOrNull(latest?.networkOut));

  return (
    <article
      onClick={onSelect ? handleCardClick : undefined}
      data-theme-part="host-card"
      data-theme-host-card="true"
      data-theme-host-status={isOnline ? "online" : "offline"}
      data-theme-card-mode={compact ? "compact" : "standard"}
      className={cn(
        "geist-card host-card-shell group relative flex h-full flex-col justify-between p-5 text-left transition-[box-shadow,opacity] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none",
        "hover:[box-shadow:var(--geist-shadow-hover)]",
        onSelect && "cursor-pointer",
        !isOnline && "opacity-75 focus-within:opacity-100 hover:opacity-100",
        dragHandle && "group/sortable",
        sortableClassName,
      )}
    >
      {/* Zone 1: Quiet Header (Vitals NodeSpecimenCard pattern) */}
      <div className="space-y-2">
        <div className="flex min-w-0 items-center justify-between gap-2">
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <Tooltip>
              <TooltipTrigger asChild>
                <span
                  aria-label={isOnline ? translateText("在线") : translateText("离线")}
                  className={cn("size-2 shrink-0 rounded-full", isOnline ? "bg-[var(--ink-terminal)]" : "bg-muted-foreground/45")}
                />
              </TooltipTrigger>
              <TooltipContent side="top">{isOnline ? translateText("在线") : translateText("离线")}</TooltipContent>
            </Tooltip>
            {onSelect ? (
              <Tooltip>
                <TooltipTrigger asChild>
                  <button
                    type="button"
                    onClick={(e) => { e.stopPropagation(); handleCardClick(); }}
                    className="inline-flex min-h-8 min-w-0 items-center truncate rounded-[4px] text-left text-[15px] font-medium leading-snug tracking-[-0.02em] text-foreground outline-none touch-manipulation transition-[transform,color] duration-150 ease-[cubic-bezier(0.2,0,0,1)] active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 focus-visible:ring-2 focus-visible:ring-ring/30 [@media(pointer:coarse)]:min-h-11"
                  >
                    <span className="truncate">{hostName}</span>
                  </button>
                </TooltipTrigger>
                <TooltipContent side="top">{hostName}</TooltipContent>
              </Tooltip>
            ) : (
              <h3 className="min-w-0 truncate text-balance text-[15px] font-medium leading-snug tracking-[-0.02em] text-foreground" title={hostName}>
                {hostName}
              </h3>
            )}
          </div>
          <div className="flex shrink-0 items-center gap-1">
            {dragHandle && <span onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>{dragHandle}</span>}
            <HostActionButtons host={host} onInstallCommand={onInstallCommand} onEdit={onEdit} onDelete={onDelete} onUpgrade={onUpgrade} canUpgrade={canUpgrade} isAdmin={isAdmin} />
          </div>
        </div>

        <div className="flex min-w-0 flex-wrap items-center justify-between gap-x-2 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
          <span className="min-w-0 truncate" title={hostPrimaryAddressText(host)}>{hostPrimaryAddressText(host)}</span>
          <span className="inline-flex shrink-0 items-center gap-2">
            <span>{formatVersionLabel(host.agentVersion) || translateText("未上报")}</span>
            {!compact && osInfoText && (
              <>
                <span aria-hidden="true">·</span>
                <span className="max-w-[112px] truncate" title={host.osInfo || ""}>{osInfoText}</span>
              </>
            )}
          </span>
        </div>

        {(needsUpdate || host.agentUpgradeRequested || trafficExcluded) && (
          <div className="flex flex-wrap gap-2 pt-1">
            {needsUpdate && !host.agentUpgradeRequested && <Badge variant="outline">{translateText("新版")}</Badge>}
            {host.agentUpgradeRequested && <Badge variant={upgradeTimedOut ? "destructive" : "secondary"}>{upgradeTimedOut ? translateText("升级失败") : translateText("升级中")}</Badge>}
            {trafficExcluded && <Badge variant="destructive">{translateText("月流量达限 · 隧道禁用")}</Badge>}
          </div>
        )}
      </div>

      {/* Zone 2: Precision BraunTickMeter Metrics Band */}
      <div className="my-3 border-y border-border py-3">
        {latest ? (
          <div className="grid grid-cols-2 gap-4">
            {[
              { key: "cpu", label: "CPU", value: isOnline ? cpuUsage : null, detail: undefined as string | undefined },
              { key: "mem", label: translateText("内存"), value: isOnline ? memUsage : null, detail: memDetail },
            ].map((m) => {
              const isValid = m.value !== null && Number.isFinite(m.value);
              const pct = isValid ? Math.min(100, Math.max(0, m.value as number)) : null;
              const isHigh = pct !== null && pct >= 90;
              return (
                <div key={m.key} className="flex min-w-0 flex-col gap-2" title={m.detail}>
                  <span className="font-mono text-[10px] tracking-[0.071em] text-muted-foreground uppercase">{m.label}</span>
                  <div className="flex items-baseline justify-between gap-2">
                    <span className={cn("font-heading text-[20px] leading-none font-[450] tracking-[-0.03em] tabular-nums", !isValid ? "text-muted-foreground" : isHigh ? "text-destructive" : "text-foreground")}>
                      {pct !== null ? `${Math.round(pct)}%` : "—"}
                    </span>
                    {!compact && m.detail && <span className="truncate font-mono text-[10px] text-muted-foreground tabular-nums">{m.detail}</span>}
                  </div>
                  <BraunTickMeter value={pct} ticks={18} compact label={m.label} />
                </div>
              );
            })}
          </div>
        ) : (
          <div className="py-2 text-center font-mono text-[11px] text-muted-foreground">
            {translateText("暂无监控数据，点击查看 Agent 安装命令")}
          </div>
        )}

        {monthlyLimit > 0 && (
          <div className="mt-3 border-t border-border pt-3">
            <BraunTickMeter
              ticks={24}
              value={monthlyPct}
              highLoadAt={90}
              tone={trafficExcluded ? "critical" : "auto"}
              label={`${translateText("本月流量")}${host.trafficAutoReset ? ` · ${translateText("每月 {0} 日重置", [normalizeHostTrafficResetDay(host.trafficResetDay)])}` : ""}`}
              valueText={`${formatBytes(monthlyUsed)} / ${formatBytes(monthlyLimit)} (${monthlyPct}%)`}
            />
          </div>
        )}
      </div>

      {/* Zone 3: Quiet Telemetry Footer */}
      <div className="space-y-1 font-mono text-[11px] text-muted-foreground tabular-nums">
        <div className="flex items-center justify-between gap-2">
          <span className="min-w-0 truncate" title={`${translateText("实时速率")}: ↓ ${formatNetworkSpeed(speed.in)} / ↑ ${formatNetworkSpeed(speed.out)}`}>
            ↓ {formatNetworkSpeed(speed.in)} · ↑ {formatNetworkSpeed(speed.out)}
          </span>
          <span className="inline-flex shrink-0 items-center gap-1" title={translateText("端口范围")}>
            <GraphIcon className="h-3 w-3 shrink-0" />
            {formatHostPortRange(host)}
          </span>
        </div>
        <div className="flex items-center justify-between gap-2 text-[10px] text-[var(--ink-subtle)]">
          <span className="min-w-0 truncate" title={`${translateText("累计流量")}: ↓ ${totalIn} / ↑ ${totalOut}`}>
            Σ ↓ {totalIn} · ↑ {totalOut}
          </span>
          {!isOnline ? (
            <span className="inline-flex min-h-5 items-center rounded-[2px] bg-primary bg-clip-padding px-2 text-[10px] leading-none text-primary-foreground [text-box:trim-both_cap_alphabetic]">
              {translateText("离线")}
            </span>
          ) : (
            <span className="inline-flex shrink-0 items-center gap-1">
              <ClockIcon className="h-3 w-3 shrink-0" />
              {latest ? formatUptime(latest.uptime) : "—"}
            </span>
          )}
        </div>
      </div>
    </article>
  );
});

export default HostCard;
