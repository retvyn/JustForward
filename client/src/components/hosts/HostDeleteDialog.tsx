import { t } from "@/i18n";
import { translateErrorNotificationText } from "@/i18n/messages";
import { useEffect, useState } from "react";
import { Link } from "wouter";
import { SpinnerGapIcon } from "@phosphor-icons/react";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";

export type HostDeleteDialogSubmitInput = { id: number; confirmOfflineCleanup: boolean; uninstallAgent: boolean };
export const resolveHostDeletePayload = (i: { hostId: number; online: boolean; offlineCleanup: boolean; confirmOfflineCleanup: boolean; uninstallRemoteAgent: boolean }): HostDeleteDialogSubmitInput => ({ id: i.hostId, confirmOfflineCleanup: i.offlineCleanup && i.confirmOfflineCleanup, uninstallAgent: i.online && i.uninstallRemoteAgent });

export function HostDeleteUninstallControl({ online, offlineCleanup, uninstallRemoteAgent, onUninstallRemoteAgentChange, disabled = false }: { online: boolean; offlineCleanup: boolean; uninstallRemoteAgent: boolean; onUninstallRemoteAgentChange: (checked: boolean) => void; disabled?: boolean }) {
  if (online) return (
    <div className="space-y-2 rounded-md border border-kumo-hairline bg-kumo-recessed p-3">
      <label className="flex cursor-pointer items-center justify-between gap-3"><span className="font-medium">{t("同时彻底卸载远端主机上的 Agent")}</span><Switch checked={uninstallRemoteAgent} disabled={disabled} onCheckedChange={onUninstallRemoteAgentChange} /></label>
      <p className="text-xs leading-relaxed text-muted-foreground">{uninstallRemoteAgent ? t("开启后（默认），面板将通知在线 Agent 清理当前面板实例的受管转发规则与进程，并移除对应的系统服务、配置、运行状态及二进制文件（多面板共存主机上的其他面板实例不受影响）。") : t("已关闭远端卸载：仅删除面板主机记录，保留远端服务器上的 Agent 服务与配置（适用于迁移主机等场景）。")}</p>
    </div>
  );
  return offlineCleanup ? null : <p className="rounded-md border border-kumo-hairline bg-kumo-recessed p-3 text-xs leading-relaxed text-muted-foreground">{t("当前主机离线，面板无法自动下发 Agent 自卸载指令；若服务器仍可访问，请登录服务器手动执行安装脚本的 --uninstall 完成清理。")}</p>;
}

export default function HostDeleteDialog({ hostId, onClose, onDelete, pending }: { hostId: number; onClose: () => void; onDelete: (input: HostDeleteDialogSubmitInput) => void; pending: boolean }) {
  const [confirmOfflineCleanup, setConfirmOfflineCleanup] = useState(false), [uninstallRemoteAgent, setUninstallRemoteAgent] = useState(true), utils = trpc.useUtils();
  const prepare = trpc.hosts.prepareDelete.useMutation({ retry: false, onSuccess: async (d) => { utils.hosts.deleteImpact.setData({ id: d.hostId }, d); await utils.hosts.deleteImpact.invalidate({ id: d.hostId }); } });
  const prepareDelete = prepare.mutate;
  useEffect(() => { setConfirmOfflineCleanup(false); setUninstallRemoteAgent(true); prepareDelete({ id: hostId }); }, [hostId, prepareDelete]);
  const impact = trpc.hosts.deleteImpact.useQuery({ id: hostId }, { enabled: prepare.isSuccess, retry: false, staleTime: 0, refetchInterval: (q) => (q.state.data?.pendingCleanupCount ? adaptivePollingInterval(3000)(q) : false), refetchIntervalInBackground: false });
  const data = impact.data, waiting = !!data?.online && data.pendingCleanupCount > 0, offlineCleanup = !!data && !data.online && data.pendingCleanupCount > 0;

  return (
    <Dialog open onOpenChange={(open) => { if (!open && !pending) onClose(); }}>
      <DialogContent className="max-w-lg">
        <DialogHeader><DialogTitle className="break-words">{t("删除主机")}{data ? ` · ${data.hostName}` : ""}</DialogTitle><DialogDescription>{t("删除前检查真实依赖；移除关联隧道或端口转发后即可安全删除。")}</DialogDescription></DialogHeader>
        {(prepare.isPending || (!prepare.isError && impact.isLoading)) && <p className="flex items-center gap-2 text-sm"><SpinnerGapIcon className="h-4 w-4 animate-spin" />{t("正在检查关联配置...")}</p>}
        {prepare.isError && <p role="alert" className="break-words text-sm text-destructive">{translateErrorNotificationText(prepare.error.message)}</p>}
        {impact.isError && <p role="alert" className="break-words text-sm text-destructive">{translateErrorNotificationText(impact.error.message)}</p>}
        {data && (
          <div className="max-h-[50vh] space-y-4 overflow-y-auto text-sm">
            {data.blocked ? (
              <>
                <p className="text-amber-600 dark:text-amber-400">{t("该主机仍被以下配置使用，请先移除引用。停用的配置也会保留依赖保护。")}</p>
                {[{ label: "转发规则", refs: data.rules, href: "/rules" }, { label: "端口转发", refs: data.groups, href: "/tunnels?tab=ports" }, { label: "隧道转发", refs: data.tunnels, href: "/tunnels?tab=tunnels" }].filter((s) => s.refs.count > 0).map((s) => (
                  <section key={s.href} className="rounded-md border p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 font-medium"><span>{t(s.label)} ({s.refs.count})</span><Link href={s.href} className="text-primary underline" onClick={onClose}>{t("前往处理")}</Link></div>
                    <ul className="mt-2 space-y-1 break-words text-muted-foreground">
                      {s.refs.items.map((item) => <li key={item.id}><Link href={s.href} className="text-primary underline" onClick={onClose}>{item.name} (#{item.id})</Link></li>)}
                      {s.refs.count > s.refs.items.length && <li>{t("仅展示前 50 项")}</li>}
                    </ul>
                  </section>
                ))}
              </>
            ) : (
              <>
                <p>{t("确定要删除此主机吗？删除后相关状态和配置会同步移除。")}</p>
                <HostDeleteUninstallControl online={data.online} offlineCleanup={offlineCleanup} uninstallRemoteAgent={uninstallRemoteAgent} onUninstallRemoteAgentChange={setUninstallRemoteAgent} disabled={pending} />
              </>
            )}
            {waiting && <p role="status" className="text-amber-600 dark:text-amber-400">{t("Agent 正在清理已移除的规则，将自动刷新检查结果；不需要重新保存规则。")}</p>}
            {offlineCleanup && !data.blocked && (
              <div className="space-y-3 rounded-md border border-destructive/40 p-3">
                <p className="text-destructive">{t("主机离线，无法确认旧转发已停止。移除面板记录不会停止离线主机上的进程，请自行停止或卸载 Agent。")}</p>
                <label className="flex items-center gap-3"><Switch checked={confirmOfflineCleanup} disabled={pending} onCheckedChange={setConfirmOfflineCleanup} /><span>{t("我已了解风险，仍要移除离线主机记录")}</span></label>
              </div>
            )}
          </div>
        )}
        <DialogFooter className="flex-wrap gap-2">
          <Button variant="outline" disabled={pending || prepare.isPending || impact.isFetching} onClick={() => { setConfirmOfflineCleanup(false); prepareDelete({ id: hostId }); }}>{t("重新检查")}</Button>
          <Button variant="outline" disabled={pending} onClick={onClose}>{t("取消")}</Button>
          <Button variant="destructive" disabled={pending || !prepare.isSuccess || impact.isFetching || impact.isError || !data || data.blocked || waiting || (offlineCleanup && !confirmOfflineCleanup)} onClick={() => onDelete(resolveHostDeletePayload({ hostId, online: !!data?.online, offlineCleanup, confirmOfflineCleanup, uninstallRemoteAgent }))}>{pending && <SpinnerGapIcon className="h-4 w-4 animate-spin" />}{t("删除")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
