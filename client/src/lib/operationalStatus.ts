import { t } from "@/i18n";
import { hostTrafficExcluded, type HostTrafficPolicy } from "@shared/hostMeta";
import type { PortEntryRuntimeSummary } from "@shared/diagnostics";

type Tone = "success" | "info" | "warning" | "danger" | "muted";
const st = <S extends string>(state: S, label: string, tone: Tone, title: string) => ({ state, label, tone, title });

export const operationalBadgeClass = (tone: Tone) =>
  tone === "danger" ? "border-destructive/25 bg-destructive/10 text-destructive" : tone === "success" ? "border-border bg-card text-[var(--ink-terminal)]" : tone === "muted" ? "border-border bg-secondary text-muted-foreground" : "border-border bg-card text-foreground";

export function resolveTunnelOperationalStatus(input: { isEnabled: boolean; entryHosts: ReadonlyArray<{ isOnline?: boolean | null } & HostTrafficPolicy>; exitHosts: ReadonlyArray<{ isOnline?: boolean | null } & HostTrafficPolicy>; latestLatencyMs?: number | null; latestLatencyIsTimeout?: boolean | null; lastTestStatus?: string | null }) {
  if (!input.isEnabled) return st("disabled", t("已停用"), "muted", t("隧道已停用，不会下发和转发流量"));
  const enTot = input.entryHosts.length, exTot = input.exitHosts.length;
  const enOn = input.entryHosts.filter((h) => !!h?.isOnline).length, exOn = input.exitHosts.filter((h) => !!h?.isOnline).length;
  const enExcl = input.entryHosts.filter((h) => hostTrafficExcluded(h)).length, exExcl = input.exitHosts.filter((h) => hostTrafficExcluded(h)).length;
  const enAv = input.entryHosts.filter((h) => !!h?.isOnline && !hostTrafficExcluded(h)).length, exAv = input.exitHosts.filter((h) => !!h?.isOnline && !hostTrafficExcluded(h)).length;
  const enOff = enTot > 0 && enOn === 0, exOff = exTot > 0 && exOn === 0, enBlk = enTot > 0 && enAv === 0 && !enOff && enExcl > 0, exBlk = exTot > 0 && exAv === 0 && !exOff && exExcl > 0;
  if (enBlk && exBlk) return st("offline", t("流量达限"), "danger", t("入口与出口主机月流量均已达限，隧道已自动禁用"));
  if (enBlk) return st("offline", t("入口限流"), "danger", t("全部在线入口主机月流量已达限，隧道已自动禁用"));
  if (exBlk) return st("offline", t("出口限流"), "danger", t("全部在线出口主机月流量已达限，隧道已自动禁用"));
  if (enOff && exOff) return st("offline", t("节点离线"), "danger", t("入口与出口主机均离线"));
  if (enOff) return st("offline", t("入口离线"), "danger", t("全部入口主机均离线"));
  if (exOff) return st("offline", t("出口离线"), "danger", t("全部出口主机均离线"));
  if (input.latestLatencyIsTimeout || String(input.lastTestStatus || "").trim().toLowerCase() === "failed") return st("unhealthy", t("探测超时"), "danger", t("隧道已启用且节点在线，但最近一次连通探测失败或超时"));
  if (enExcl > 0 || exExcl > 0) return st("degraded", t("部分受限"), "warning", t("部分主机月流量达限已在隧道中禁用（可用入口 {0}/{1}，可用出口 {2}/{3}）", [enAv, enTot, exAv, exTot]));
  if ((enTot > 1 && enOn < enTot) || (exTot > 1 && exOn < exTot)) return st("degraded", t("部分在线"), "warning", t("部分入口或出口主机离线（入口 {0}/{1}，出口 {2}/{3}）", [enOn, enTot, exOn, exTot]));
  if (typeof input.latestLatencyMs === "number" && Number.isFinite(input.latestLatencyMs) && input.latestLatencyMs >= 0) return st("healthy", t("探测正常"), "success", t("隧道已启用，节点在线且最近探测可达（{0}ms）", [Math.round(input.latestLatencyMs)]));
  return st("online", t("节点在线"), "info", t("隧道已启用且节点在线，尚未执行连通探测"));
}

export function resolvePortForwardOperationalStatus(input: { isEnabled: boolean; entryHosts: ReadonlyArray<{ isOnline?: boolean | null }>; entryRuntime?: PortEntryRuntimeSummary | null }) {
  if (!input.isEnabled) return st("disabled", t("已停用"), "muted", t("端口转发已停用"));
  const total = input.entryHosts.length;
  if (!total) return st("offline", t("未绑定主机"), "danger", t("未绑定入口主机"));
  const online = input.entryHosts.filter((h) => !!h?.isOnline).length;
  if (!online) return st("offline", t("主机离线"), "danger", t("全部入口主机均离线"));
  const rt = input.entryRuntime;
  if (rt && Array.isArray(rt.nodes) && rt.nodes.length > 0) {
    if (rt.nodes.some((n) => (n.runtimeErrors?.length || 0) > 0 || !!n.syncDiagnostic)) return st("error", t("同步异常"), "danger", t("部分入口节点配置同步或监听失败，请查看节点详情"));
    if (rt.nodes.some((n) => (n.expectedRuleCount || 0) > 0)) {
      if (rt.expectedHostCount > 0 && rt.runningHostCount >= rt.expectedHostCount) return st("listening", t("监听正常"), "success", t("全部入口节点（{0}/{1}）均已确认规则监听", [rt.runningHostCount, rt.expectedHostCount]));
      if (rt.runningHostCount > 0) return st("degraded", t("部分监听"), "warning", t("仅部分入口节点确认监听（{0}/{1}），请查看节点详情", [rt.runningHostCount, rt.expectedHostCount]));
      return st("pending", t("等待监听"), "warning", t("规则已启用，等待入口节点 Agent 确认监听"));
    }
    return online < total ? st("degraded", t("部分在线"), "warning", t("入口主机在线 {0}/{1}，当前暂无启用规则", [online, total])) : st("idle", t("就绪（无规则）"), "info", t("端口转发已启用且入口主机在线，当前暂无启用规则"));
  }
  return online < total ? st("degraded", t("部分在线"), "warning", t("部分入口主机离线（{0}/{1} 在线）", [online, total])) : st("online", t("节点在线"), "info", t("端口转发已启用且入口主机在线"));
}
