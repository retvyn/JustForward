import { Loader } from "@cloudflare/kumo/components/loader";
import { t as translateText } from "@/i18n";
import { copyTextToClipboard } from "@/lib/clipboard";
import { assessPanelBackendUrl } from "@/lib/panelBackendUrlWarning";
import { trpc } from "@/lib/trpc";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { CheckIcon, CopyIcon, GearSixIcon, InfoIcon, TerminalWindowIcon, WarningIcon } from "@phosphor-icons/react";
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
  if (isLoading) return <div className="flex items-center gap-2 rounded-lg border border-kumo-hairline bg-kumo-recessed p-4 text-sm text-kumo-subtle"><Loader size="sm" className="text-kumo-brand" /><span>{translateText("正在生成 Agent 安装命令...")}</span></div>;
  if (error) return <div role="alert" className="space-y-2.5 rounded-lg border border-kumo-danger/40 bg-kumo-danger-tint p-3 text-sm text-kumo-danger"><p>{error.message || translateText("获取安装命令失败")}</p><Button type="button" variant="outline" size="sm" className="h-7 gap-1.5 text-xs" onClick={goToSettings}><GearSixIcon className="h-3.5 w-3.5" />{translateText("前往系统设置配置面板后端地址")}</Button></div>;
  if (!data) return null;

  const urlAssessment = assessPanelBackendUrl(data.panelBackendUrl);
  const cmdBlocks = [
    { key: "install" as const, title: translateText("一键安装命令（在目标服务器以 root 运行）"), copyLabel: translateText("复制安装命令"), cmd: data.installCommand, titleCls: "text-kumo-default", btnVariant: "outline" as const, preCls: "border-kumo-line bg-kumo-base p-3 text-kumo-default" },
    { key: "uninstall" as const, title: translateText("卸载命令"), copyLabel: translateText("复制卸载命令"), cmd: data.uninstallCommand, titleCls: "text-kumo-subtle", btnVariant: "ghost" as const, preCls: "border-kumo-hairline bg-kumo-recessed p-2.5 text-kumo-subtle" },
  ];
  return (
    <div className="space-y-3">
      {urlAssessment.level === "loopback" && (
        <div role="alert" className="space-y-2 rounded-lg border border-kumo-line bg-kumo-recessed p-3 text-xs leading-relaxed text-kumo-default">
          <div className="flex items-start gap-2"><WarningIcon className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" /><div className="space-y-1"><p className="font-semibold text-kumo-default">{translateText("当前面板后端地址为本机回环地址，远程 Linux 主机无法访问")}</p><p className="text-muted-foreground">{translateText("检测到后端地址为 {0}。如果目标主机不是本机，请先在系统设置中填写公网 IP 或域名后再复制安装命令。", [data.panelBackendUrl])}</p></div></div>
          <Button type="button" variant="outline" size="sm" className="h-7 gap-1.5 bg-kumo-base text-xs" onClick={goToSettings}><GearSixIcon className="h-3.5 w-3.5" />{translateText("前往系统设置配置面板后端地址")}</Button>
        </div>
      )}
      {urlAssessment.level === "private" && (
        <div role="status" className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-kumo-line bg-kumo-recessed p-3 text-xs leading-relaxed text-kumo-default">
          <div className="flex min-w-0 flex-1 items-start gap-2"><InfoIcon className="mt-0.5 h-4 w-4 shrink-0 text-primary" /><p className="min-w-0">{translateText("当前面板后端地址为内网地址（{0}），仅同一内网或专线可达；公网主机请先在系统设置配置公网后端地址。", [urlAssessment.hostname])}</p></div>
          <Button type="button" variant="outline" size="sm" className="h-7 shrink-0 gap-1.5 text-xs" onClick={goToSettings}><GearSixIcon className="h-3.5 w-3.5" />{translateText("配置后端地址")}</Button>
        </div>
      )}
      {data.panelBackendUrl && <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-kumo-hairline bg-kumo-recessed px-3 py-2 text-xs"><span className="text-kumo-subtle">{translateText("面板后端地址")}</span><span className="font-mono text-kumo-default break-all">{data.panelBackendUrl}</span></div>}
      {cmdBlocks.map(({ key, title, copyLabel, cmd, titleCls, btnVariant, preCls }) => (
        <div key={key} className="space-y-2">
          <div className="flex items-center justify-between gap-2"><span className={`text-xs font-medium ${titleCls}`}>{title}</span><Button type="button" variant={btnVariant} size="sm" className="h-7 gap-1.5 px-2.5 text-xs" onClick={() => void handleCopy(key, cmd)}><IconSwitch active={copiedKey === key} activeIcon={<CheckIcon className="h-3.5 w-3.5 text-emerald-500" />} inactiveIcon={<CopyIcon className="h-3.5 w-3.5" />} />{copiedKey === key ? translateText("已复制") : copyLabel}</Button></div>
          <pre className={`overflow-x-auto rounded-lg border font-mono text-xs leading-relaxed whitespace-pre-wrap break-all ${preCls}`}>{cmd}</pre>
        </div>
      ))}
    </div>
  );
}

export default function HostInstallCommandDialog({ open, hostId, hostName, onOpenChange }: { open: boolean; hostId: number | null; hostName?: string | null; onOpenChange: (open: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader><DialogTitle className="flex items-center gap-2"><TerminalWindowIcon className="h-4 w-4 text-primary" /><span>{translateText("安装 Agent")}{hostName ? ` · ${hostName}` : ""}</span></DialogTitle><DialogDescription>{translateText("该命令已绑定当前主机的专属 Token，运行后节点将自动上线并上报状态。")}</DialogDescription></DialogHeader>
        {hostId ? <InstallCommandBlocks hostId={hostId} enabled={open} onNavigateSettings={() => onOpenChange(false)} /> : null}
        <DialogFooter><Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{translateText("完成")}</Button></DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
