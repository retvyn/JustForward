import { t as translateText } from "@/i18n";
import { hostTrafficExcluded, type HostTrafficPolicy } from "@shared/hostTrafficPolicy";
import type { PortEntryRuntimeSummary } from "@shared/portEntryDiagnostics";

export type OperationalStatusTone = "success" | "info" | "warning" | "danger" | "muted";
export type TunnelOperationalStatus = { state: "disabled" | "offline" | "unhealthy" | "degraded" | "healthy" | "online"; label: string; tone: OperationalStatusTone; title: string };
export type PortForwardOperationalStatus = { state: "disabled" | "offline" | "error" | "listening" | "degraded" | "pending" | "idle" | "online"; label: string; tone: OperationalStatusTone; title: string };

const status = <S extends string>(state: S, label: string, tone: OperationalStatusTone, title: string) => ({ state, label, tone, title });

export function operationalBadgeClass(tone: OperationalStatusTone): string {
  if (tone === "danger") return "border-destructive/25 bg-destructive/10 text-destructive";
  if (tone === "success") return "border-border bg-card text-[var(--ink-terminal)]";
  if (tone === "muted") return "border-border bg-secondary text-muted-foreground";
  return "border-border bg-card text-foreground";
}

export function resolveTunnelOperationalStatus(input: {
  isEnabled: boolean;
  entryHosts: ReadonlyArray<{ isOnline?: boolean | null } & HostTrafficPolicy>;
  exitHosts: ReadonlyArray<{ isOnline?: boolean | null } & HostTrafficPolicy>;
  latestLatencyMs?: number | null;
  latestLatencyIsTimeout?: boolean | null;
  lastTestStatus?: string | null;
}): TunnelOperationalStatus {
  if (!input.isEnabled) return status("disabled", translateText("已停用"), "muted", translateText("隧道已停用，不会下发和转发流量"));

  const entryTotal = input.entryHosts.length, exitTotal = input.exitHosts.length;
  const entryOnline = input.entryHosts.filter((h) => !!h?.isOnline).length;
  const exitOnline = input.exitHosts.filter((h) => !!h?.isOnline).length;
  const entryExcl = input.entryHosts.filter((h) => hostTrafficExcluded(h)).length;
  const exitExcl = input.exitHosts.filter((h) => hostTrafficExcluded(h)).length;
  const entryAvail = input.entryHosts.filter((h) => !!h?.isOnline && !hostTrafficExcluded(h)).length;
  const exitAvail = input.exitHosts.filter((h) => !!h?.isOnline && !hostTrafficExcluded(h)).length;
  const entryAllOff = entryTotal > 0 && entryOnline === 0;
  const exitAllOff = exitTotal > 0 && exitOnline === 0;
  const entryBlockedByTraffic = entryTotal > 0 && entryAvail === 0 && !entryAllOff && entryExcl > 0;
  const exitBlockedByTraffic = exitTotal > 0 && exitAvail === 0 && !exitAllOff && exitExcl > 0;

  if (entryBlockedByTraffic && exitBlockedByTraffic) return status("offline", translateText("流量达限"), "danger", translateText("入口与出口主机月流量均已达限，隧道已自动禁用"));
  if (entryBlockedByTraffic) return status("offline", translateText("入口限流"), "danger", translateText("全部在线入口主机月流量已达限，隧道已自动禁用"));
  if (exitBlockedByTraffic) return status("offline", translateText("出口限流"), "danger", translateText("全部在线出口主机月流量已达限，隧道已自动禁用"));

  if (entryAllOff && exitAllOff) return status("offline", translateText("节点离线"), "danger", translateText("入口与出口主机均离线"));
  if (entryAllOff) return status("offline", translateText("入口离线"), "danger", translateText("全部入口主机均离线"));
  if (exitAllOff) return status("offline", translateText("出口离线"), "danger", translateText("全部出口主机均离线"));

  if (input.latestLatencyIsTimeout || String(input.lastTestStatus || "").trim().toLowerCase() === "failed") {
    return status("unhealthy", translateText("探测超时"), "danger", translateText("隧道已启用且节点在线，但最近一次连通探测失败或超时"));
  }
  if (entryExcl > 0 || exitExcl > 0) {
    return status("degraded", translateText("部分受限"), "warning", translateText("部分主机月流量达限已在隧道中禁用（可用入口 {0}/{1}，可用出口 {2}/{3}）", [entryAvail, entryTotal, exitAvail, exitTotal]));
  }
  if ((entryTotal > 1 && entryOnline < entryTotal) || (exitTotal > 1 && exitOnline < exitTotal)) {
    return status("degraded", translateText("部分在线"), "warning", translateText("部分入口或出口主机离线（入口 {0}/{1}，出口 {2}/{3}）", [entryOnline, entryTotal, exitOnline, exitTotal]));
  }
  if (typeof input.latestLatencyMs === "number" && Number.isFinite(input.latestLatencyMs) && input.latestLatencyMs >= 0) {
    return status("healthy", translateText("探测正常"), "success", translateText("隧道已启用，节点在线且最近探测可达（{0}ms）", [Math.round(input.latestLatencyMs)]));
  }
  return status("online", translateText("节点在线"), "info", translateText("隧道已启用且节点在线，尚未执行连通探测"));
}

export function resolvePortForwardOperationalStatus(input: {
  isEnabled: boolean;
  entryHosts: ReadonlyArray<{ isOnline?: boolean | null }>;
  entryRuntime?: PortEntryRuntimeSummary | null;
}): PortForwardOperationalStatus {
  if (!input.isEnabled) return status("disabled", translateText("已停用"), "muted", translateText("端口转发已停用"));
  const totalHosts = input.entryHosts.length;
  if (totalHosts === 0) return status("offline", translateText("未绑定主机"), "danger", translateText("未绑定入口主机"));
  const onlineHosts = input.entryHosts.filter((h) => !!h?.isOnline).length;
  if (onlineHosts === 0) return status("offline", translateText("主机离线"), "danger", translateText("全部入口主机均离线"));

  const runtime = input.entryRuntime;
  if (runtime && Array.isArray(runtime.nodes) && runtime.nodes.length > 0) {
    if (runtime.nodes.some((n) => (n.runtimeErrors?.length || 0) > 0 || !!n.syncDiagnostic)) {
      return status("error", translateText("同步异常"), "danger", translateText("部分入口节点配置同步或监听失败，请查看节点详情"));
    }
    if (runtime.nodes.some((n) => (n.expectedRuleCount || 0) > 0)) {
      if (runtime.expectedHostCount > 0 && runtime.runningHostCount >= runtime.expectedHostCount) {
        return status("listening", translateText("监听正常"), "success", translateText("全部入口节点（{0}/{1}）均已确认规则监听", [runtime.runningHostCount, runtime.expectedHostCount]));
      }
      if (runtime.runningHostCount > 0) {
        return status("degraded", translateText("部分监听"), "warning", translateText("仅部分入口节点确认监听（{0}/{1}），请查看节点详情", [runtime.runningHostCount, runtime.expectedHostCount]));
      }
      return status("pending", translateText("等待监听"), "warning", translateText("规则已启用，等待入口节点 Agent 确认监听"));
    }
    if (onlineHosts < totalHosts) return status("degraded", translateText("部分在线"), "warning", translateText("入口主机在线 {0}/{1}，当前暂无启用规则", [onlineHosts, totalHosts]));
    return status("idle", translateText("就绪（无规则）"), "info", translateText("端口转发已启用且入口主机在线，当前暂无启用规则"));
  }
  if (onlineHosts < totalHosts) return status("degraded", translateText("部分在线"), "warning", translateText("部分入口主机离线（{0}/{1} 在线）", [onlineHosts, totalHosts]));
  return status("online", translateText("节点在线"), "info", translateText("端口转发已启用且入口主机在线"));
}
