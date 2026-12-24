import { useEffect, useRef } from "react";
import { t as translateText } from "@/i18n";
import { trpc } from "@/lib/trpc";
import { toast } from "@/lib/localizedToast";
import { isAuthenticationFailure } from "@/lib/queryPolicy";
import { assessPanelBackendUrl } from "@/lib/panelBackendUrlWarning";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge, type BadgeVariant } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { IconMorph, IconSwitch } from "@/components/ui/icon-switch";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ArrowsClockwiseIcon, CheckCircleIcon, CheckIcon, SpinnerGapIcon, WarningIcon } from "@phosphor-icons/react";

type HostRolloutStatus = "testing" | "applied" | "failed" | "timeout" | "offline";
export interface AgentPanelUrlSectionProps { panelUrlInput: string; configuredPanelUrl: string; onPanelUrlInputChange: (value: string) => void; onSave: () => void; saving: boolean; startedRolloutId?: string | null; }
const HOST_BADGES: Record<HostRolloutStatus, { label: string; variant: BadgeVariant; spinning?: boolean }> = {
  applied: { label: "已连通并更新", variant: "success" }, testing: { label: "测试中", variant: "info", spinning: true },
  failed: { label: "无法连通", variant: "error" }, timeout: { label: "测试超时", variant: "error" }, offline: { label: "离线待同步", variant: "outline" },
};

export default function AgentPanelUrlSection({ panelUrlInput, configuredPanelUrl, onPanelUrlInputChange, onSave, saving, startedRolloutId = null }: AgentPanelUrlSectionProps) {
  const utils = trpc.useUtils(), prevConfiguredRef = useRef(configuredPanelUrl);
  const trackRef = useRef({ lastStarted: null as string | null, sawRunning: null as string | null, pendingToast: null as string | null, toastedKey: null as string | null });
  const { data: rolloutStatus } = trpc.system.panelUrlRolloutStatus.useQuery(undefined, { refetchInterval: (q) => (isAuthenticationFailure(q.state.error) ? false : q.state.data?.status === "running" ? 1500 : false), refetchIntervalInBackground: false, refetchOnWindowFocus: true, retry: false });
  const triggerRolloutMutation = trpc.system.triggerPanelUrlRollout.useMutation({
    onSuccess: (next) => { trackRef.current.pendingToast = next.rolloutId; trackRef.current.toastedKey = null; utils.system.panelUrlRolloutStatus.setData(undefined, next); void utils.system.panelUrlRolloutStatus.invalidate(); toast.info(translateText("已重新下发 Agent 连接地址并开始通信测试")); },
    onError: (e) => toast.error(e.message || translateText("下发失败")),
  });
  useEffect(() => { if (prevConfiguredRef.current !== configuredPanelUrl) { prevConfiguredRef.current = configuredPanelUrl; void utils.system.panelUrlRolloutStatus.invalidate(); } }, [configuredPanelUrl, utils]);
  useEffect(() => {
    const tr = trackRef.current;
    if (startedRolloutId && startedRolloutId !== tr.lastStarted) { tr.lastStarted = startedRolloutId; tr.pendingToast = startedRolloutId; tr.toastedKey = null; }
    const rid = rolloutStatus?.rolloutId, st = rolloutStatus?.status;
    if (!rid || !st || st === "idle") return;
    if (st === "running") { tr.sawRunning = rid; return; }
    const key = `${rid}:${st}`;
    if ((tr.sawRunning !== rid && tr.pendingToast !== rid) || tr.toastedKey === key) return;
    tr.toastedKey = key; if (tr.pendingToast === rid) tr.pendingToast = null; if (tr.sawRunning === rid) tr.sawRunning = null;
    const c = rolloutStatus.counts, failed = (c?.failed ?? 0) + (c?.timeout ?? 0), applied = c?.applied ?? 0, offline = c?.offline ?? 0, online = c?.online ?? 0;
    if (failed > 0) toast.error(translateText("有 {0} 台主机的 Agent 无法连通新的连接地址，请及时检查", [failed]));
    else if (applied > 0) toast.success(translateText("所有在线主机的 Agent 已更新连接地址并通过通信测试（{0} 台）", [applied]));
    else if (offline > 0 && online === 0) toast.info(translateText("当前无在线主机，{0} 台离线主机恢复上线后将自动同步新地址", [offline]));
  }, [rolloutStatus, startedRolloutId]);

  const isRunning = rolloutStatus?.status === "running", c = rolloutStatus?.counts, failedCount = (c?.failed ?? 0) + (c?.timeout ?? 0), appliedCount = c?.applied ?? 0, onlineCount = c?.online ?? 0, offlineCount = c?.offline ?? 0;
  const testing = isRunning || triggerRolloutMutation.isPending, loopback = assessPanelBackendUrl(panelUrlInput.trim() || (typeof window !== "undefined" ? window.location.origin : ""));

  return (
    <div className="space-y-3">
      <div className="space-y-2">
        <Label htmlFor="settings-panel-public-url">{translateText("Agent 连接地址")}</Label>
        <div className="flex flex-col gap-2 sm:flex-row">
          <Input id="settings-panel-public-url" placeholder={translateText("例如：https://agent.example.com 或 http://1.2.3.4:54322")} value={panelUrlInput} onChange={(e) => onPanelUrlInputChange(e.target.value)} className="flex-1 font-mono" />
          <div className="flex shrink-0 flex-wrap items-center gap-2" data-hit-gap-row="md">
            <Button onClick={onSave} disabled={saving} className="gap-2">
              <IconSwitch active={saving} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<CheckIcon className="h-4 w-4 shrink-0" />} />
              <span>{translateText("保存")}</span>
            </Button>
            {configuredPanelUrl.trim().length > 0 && (
              <Button type="button" variant="outline" onClick={() => triggerRolloutMutation.mutate()} disabled={saving || testing} className="gap-2">
                <IconSwitch active={testing} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<ArrowsClockwiseIcon className="h-4 w-4 shrink-0" />} />
                <span>{testing ? translateText("测试中...") : translateText("重新下发并测试")}</span>
              </Button>
            )}
          </div>
        </div>
        {loopback.level === "loopback" && (
          <div role="alert" className="flex items-start gap-2 rounded-[4px] border-0 bg-secondary/70 bg-clip-padding p-3 text-xs text-foreground [box-shadow:var(--geist-shadow-subtle-2)]">
            <WarningIcon className="h-4 w-4 shrink-0 text-foreground" />
            <p className="font-[450] [text-wrap:pretty]">{translateText("当前检测到回环地址，远程 Linux 节点无法通过 localhost/127.0.0.1 连接面板，请填写公网 IP 或域名。")}</p>
          </div>
        )}
      </div>
      {rolloutStatus && rolloutStatus.status !== "idle" && rolloutStatus.rolloutId && (
        <div className="space-y-3 border-t border-border pt-4">
          {failedCount > 0 && <Alert variant="destructive"><WarningIcon className="h-4 w-4 shrink-0" /><AlertTitle>{translateText("Agent 连接地址通信测试告警")}</AlertTitle><AlertDescription>{translateText("有 {0} 台主机的 Agent 无法连通 {1}，已自动保留原连接地址以防失联。请检查域名解析、防火墙或反向代理配置后重试。", [failedCount, rolloutStatus.targetPanelUrl])}</AlertDescription></Alert>}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0 space-y-1">
              <div className="flex items-center gap-2 text-xs font-[450] text-foreground">
                <IconMorph
                  activeKey={isRunning ? "running" : failedCount > 0 ? "failed" : "ok"}
                  className="h-4 w-4"
                  items={[
                    { key: "running", icon: <SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0 text-foreground" /> },
                    { key: "failed", icon: <WarningIcon className="h-4 w-4 shrink-0 text-destructive" /> },
                    { key: "ok", icon: <CheckCircleIcon className="h-4 w-4 shrink-0 text-[var(--ink-terminal)]" /> },
                  ]}
                />
                <span>{translateText("Agent 地址下发与通信测试")}</span>
              </div>
              <p className="break-all font-mono text-[11px] tabular-nums text-muted-foreground">{translateText("目标地址：{0}", [rolloutStatus.targetPanelUrl])}</p>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs tabular-nums">
              {onlineCount > 0 && <Badge variant={appliedCount === onlineCount && failedCount === 0 ? "success" : "secondary"}>{translateText("已更新 {0}/{1}", [appliedCount, onlineCount])}</Badge>}
              {failedCount > 0 && <Badge variant="error">{translateText("异常 {0}", [failedCount])}</Badge>}
              {offlineCount > 0 && <Badge variant="outline">{translateText("离线 {0}", [offlineCount])}</Badge>}
            </div>
          </div>
          {rolloutStatus.hosts.length === 0 ? <p className="text-xs [text-wrap:pretty] text-muted-foreground">{translateText("当前没有需要同步的主机（已跳过独立配置连接地址的主机）")}</p> : (
            <div className="max-h-60 divide-y divide-border/70 overflow-y-auto rounded-[4px] border-0 bg-card bg-clip-padding [box-shadow:var(--geist-shadow-subtle-2)]">
              {rolloutStatus.hosts.map((host) => {
                const badge = HOST_BADGES[host.status as HostRolloutStatus] ?? HOST_BADGES.offline, fail = host.status === "failed" || host.status === "timeout";
                const hostIconKey = host.status === "testing" ? "testing" : host.status === "applied" ? "applied" : fail ? "failed" : "offline";
                return (
                  <div key={host.hostId} className="space-y-1 px-3 py-2 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="min-w-0 flex items-center gap-2"><span className="truncate font-medium text-foreground">{host.hostName}</span>{host.ip && <span className="truncate font-mono text-[11px] tabular-nums text-muted-foreground">{host.ip}</span>}</div>
                      <Badge variant={badge.variant} className="shrink-0 gap-1">
                        <IconMorph
                          activeKey={hostIconKey}
                          className="h-3 w-3"
                          items={[
                            { key: "testing", icon: <SpinnerGapIcon className="justforward-icon-spin h-3 w-3 shrink-0" /> },
                            { key: "applied", icon: <CheckCircleIcon className="h-3 w-3 shrink-0" /> },
                            { key: "failed", icon: <WarningIcon className="h-3 w-3 shrink-0" /> },
                            { key: "offline", icon: <span className="h-2 w-2 rounded-full bg-current opacity-45" /> },
                          ]}
                        />
                        <span>{translateText(badge.label)}</span>
                      </Badge>
                    </div>
                    {host.error && <p className={`break-words text-[11px] [text-wrap:pretty] ${fail ? "text-destructive" : "text-muted-foreground"}`}>{translateText(host.error)}</p>}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
