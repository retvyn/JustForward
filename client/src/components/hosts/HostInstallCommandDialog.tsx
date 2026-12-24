import { t as translateText } from "@/i18n";
import { CliOutputPanel } from "@/components/geist/Primitives";
import { copyTextToClipboard } from "@/lib/clipboard";
import { assessPanelBackendUrl } from "@/lib/panelBackendUrlWarning";
import { trpc } from "@/lib/trpc";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { CheckIcon, CopyIcon, GearSixIcon, InfoIcon, SpinnerGapIcon, TerminalWindowIcon, WarningIcon } from "@phosphor-icons/react";
import { IconSwitch } from "@/components/ui/icon-switch";
import { useEffect, useRef, useState } from "react";
import { useLocation } from "wouter";
import { toast } from "@/lib/localizedToast";

export function InstallCommandBlocks({ hostId, enabled = true, onNavigateSettings }: { hostId: number; enabled?: boolean; onNavigateSettings?: () => void }) {
  const [copiedKey, setCopiedKey] = useState<"install" | "uninstall" | null>(null), timerRef = useRef<number | null>(null), [, setLocation] = useLocation();
  useEffect(() => () => { if (timerRef.current !== null) window.clearTimeout(timerRef.current); }, []);
  const { data, isLoading, error } = trpc.hosts.getInstallCommand.useQuery({ hostId }, { enabled: enabled && hostId > 0, retry: false });
  const goToSettings = () => { onNavigateSettings?.(); setLocation("/settings?tab=system"); };
  const handleCopy = async (key: "install" | "uninstall", value: string) => {
    if (await copyTextToClipboard(value)) { setCopiedKey(key); toast.success(translateText("已复制到剪贴板")); if (timerRef.current !== null) window.clearTimeout(timerRef.current); timerRef.current = window.setTimeout(() => { timerRef.current = null; setCopiedKey((c) => (c === key ? null : c)); }, 1800); }
    else toast.error(translateText("复制未成功。请检查浏览器权限；HTTP 访问建议使用 HTTPS，也可手动复制。"));
  };
  if (isLoading) return <div className="flex items-center gap-2 rounded-[4px] bg-card bg-clip-padding p-4 font-mono text-xs text-muted-foreground [box-shadow:var(--geist-shadow-subtle-2)]"><SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0 text-foreground" /><span>{translateText("正在生成 Agent 安装命令...")}</span></div>;
  if (error) return <div role="alert" className="space-y-3 rounded-[4px] bg-card bg-clip-padding p-3 text-sm text-destructive [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_35%,transparent)]"><p className="text-pretty">{error.message || translateText("获取安装命令失败")}</p><Button type="button" variant="outline" size="sm" className="h-8 gap-2 text-xs" onClick={goToSettings}><GearSixIcon className="h-4 w-4 shrink-0" />{translateText("前往系统设置配置面板后端地址")}</Button></div>;
  if (!data) return null;

  const urlAssessment = assessPanelBackendUrl(data.panelBackendUrl);
  return (
    <div className="space-y-4">
      {urlAssessment.level === "loopback" && (
        <div role="alert" className="space-y-3 rounded-[4px] bg-card bg-clip-padding p-3 text-xs leading-relaxed [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_35%,transparent)]">
          <div className="flex items-start gap-2"><WarningIcon className="mt-0 h-4 w-4 shrink-0 text-destructive" /><div className="space-y-1"><p className="font-medium text-pretty text-foreground">{translateText("当前面板后端地址为本机回环地址，远程 Linux 主机无法访问")}</p><p className="text-pretty text-muted-foreground tabular-nums">{translateText("检测到后端地址为 {0}。如果目标主机不是本机，请先在系统设置中填写公网 IP 或域名后再复制安装命令。", [data.panelBackendUrl])}</p></div></div>
          <Button type="button" variant="outline" size="sm" className="h-8 gap-2 text-xs" onClick={goToSettings}><GearSixIcon className="h-4 w-4 shrink-0" />{translateText("前往系统设置配置面板后端地址")}</Button>
        </div>
      )}
      {urlAssessment.level === "private" && (
        <div role="status" className="flex flex-wrap items-center justify-between gap-2 rounded-[4px] bg-card bg-clip-padding p-3 text-xs leading-relaxed [box-shadow:var(--geist-shadow-subtle-2)]">
          <div className="flex min-w-0 flex-1 items-start gap-2"><InfoIcon className="mt-0 h-4 w-4 shrink-0 text-foreground" /><p className="min-w-0 text-pretty text-muted-foreground tabular-nums">{translateText("当前面板后端地址为内网地址（{0}），仅同一内网或专线可达；公网主机请先在系统设置配置公网后端地址。", [urlAssessment.hostname])}</p></div>
          <Button type="button" variant="outline" size="sm" className="h-8 shrink-0 gap-2 text-xs" onClick={goToSettings}><GearSixIcon className="h-4 w-4 shrink-0" />{translateText("配置后端地址")}</Button>
        </div>
      )}
      {data.panelBackendUrl && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-[4px] border border-border bg-background bg-clip-padding px-3 py-2 text-xs">
          <span className="geist-eyebrow text-muted-foreground">{translateText("面板后端地址")}</span>
          <span className="break-all font-mono text-foreground tabular-nums">{data.panelBackendUrl}</span>
        </div>
      )}
      <CliOutputPanel
        title={translateText("一键安装命令（在目标服务器以 root 运行）")}
        action={
          <Button type="button" variant="default" size="sm" className="h-8 gap-2 text-xs" onClick={() => void handleCopy("install", data.installCommand)}>
            <IconSwitch className="h-4 w-4" active={copiedKey === "install"} activeIcon={<CheckIcon className="h-4 w-4 text-[#3dd68c] dark:text-[#297a3a]" />} inactiveIcon={<CopyIcon className="h-4 w-4" />} />
            {copiedKey === "install" ? translateText("已复制") : translateText("复制安装命令")}
          </Button>
        }
        lines={[{ kind: "cmd", text: data.installCommand }]}
      />
      <CliOutputPanel
        title={translateText("卸载命令")}
        action={
          <Button type="button" variant="outline" size="sm" className="h-8 gap-2 text-xs" onClick={() => void handleCopy("uninstall", data.uninstallCommand)}>
            <IconSwitch className="h-4 w-4" active={copiedKey === "uninstall"} activeIcon={<CheckIcon className="h-4 w-4 text-[var(--ink-terminal)]" />} inactiveIcon={<CopyIcon className="h-4 w-4" />} />
            {copiedKey === "uninstall" ? translateText("已复制") : translateText("复制卸载命令")}
          </Button>
        }
        lines={[{ kind: "meta", text: data.uninstallCommand }]}
      />
    </div>
  );
}

export default function HostInstallCommandDialog({ open, hostId, hostName, onOpenChange }: { open: boolean; hostId: number | null; hostName?: string | null; onOpenChange: (open: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2"><TerminalWindowIcon className="h-4 w-4 shrink-0 text-foreground" /><span>{translateText("安装 Agent")}{hostName ? ` · ${hostName}` : ""}</span></DialogTitle>
        </DialogHeader>
        {hostId ? <InstallCommandBlocks hostId={hostId} enabled={open} onNavigateSettings={() => onOpenChange(false)} /> : null}
        <DialogFooter data-hit-gap-row="md"><Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{translateText("完成")}</Button></DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
