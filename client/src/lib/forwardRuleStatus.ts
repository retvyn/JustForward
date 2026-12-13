import { t as translateText } from "@/i18n";
import { LINK_PROBE_FRESH_MS, LINK_PROBE_MAX_FUTURE_SKEW_MS } from "@shared/linkProbePolicy";

export type ForwardRuleVisualState = "disabled" | "running" | "pending" | "error";
export type ForwardGroupConfigStatus = "available" | "pending" | "unavailable" | "error" | "disabled";
export type ForwardRuleVisualStatus = { state: ForwardRuleVisualState; title: string };

export function preferLastKnownForwardRuleVisualStatus(current: ForwardRuleVisualStatus, lastKnown?: { state?: ForwardRuleVisualState; title?: string | null } | null): ForwardRuleVisualStatus {
  if (current.state !== "pending" || !lastKnown || lastKnown.state === "pending" || !["running", "error", "disabled"].includes(String(lastKnown.state))) return current;
  const title = String(lastKnown.title || "").trim();
  return { state: lastKnown.state!, title: title ? translateText("{0}（上次状态，等待新的上报）", [title]) : translateText("上次状态，等待新的上报") };
}
function timestampMillis(value: unknown) {
  if (value instanceof Date) return value.getTime();
  if (typeof value === "number" && Number.isFinite(value)) return value > 0 && value < 1e12 ? value * 1000 : value;
  const ts = new Date(String(value || "")).getTime();
  return Number.isFinite(ts) ? ts : 0;
}
export function resolveForwardRuleVisualStatus(input: {
  ruleEnabled: boolean; ruleRunning?: boolean; resourceAccessAllowed?: boolean; groupEnabled: boolean; groupConfigStatus: ForwardGroupConfigStatus;
  runtimeStatus?: string | null; runningCount?: number; expectedCount?: number; latestLatencyMs?: number | null; latestLatencyIsTimeout?: boolean; latestLatencyAt?: Date | string | number | null;
}, now = Date.now()): ForwardRuleVisualStatus {
  if (input.resourceAccessAllowed === false) return { state: "error", title: translateText("资源授权失效") };
  if (!input.ruleEnabled || !input.groupEnabled || input.groupConfigStatus === "disabled") return { state: "disabled", title: translateText("规则已停用") };
  const rt = String(input.runtimeStatus || "").toLowerCase();
  if (rt === "disabled") return { state: "disabled", title: translateText("托管规则已停用") };
  const at = timestampMillis(input.latestLatencyAt), recent = at > 0 && at <= now + LINK_PROBE_MAX_FUTURE_SKEW_MS && now - at <= LINK_PROBE_FRESH_MS;
  if (recent && input.latestLatencyIsTimeout) return { state: "error", title: translateText("最近一次端到端探测超时") };
  if (input.groupConfigStatus === "error" || input.groupConfigStatus === "unavailable") return { state: "error", title: translateText("转发资源配置不可用") };
  const ms = Number(input.latestLatencyMs);
  if (recent && input.latestLatencyMs != null && !input.latestLatencyIsTimeout && Number.isFinite(ms) && ms >= 0) return { state: "running", title: translateText("最近一次端到端探测可达（{0}ms）", [Math.round(ms)]) };
  const running = Math.max(0, Number(input.runningCount) || 0), expected = Math.max(0, Number(input.expectedCount) || 0);
  if (rt === "running") return { state: "running", title: translateText("全部 {0} 个托管监听均已确认运行", [running || expected]) };
  if (rt === "degraded") return { state: "pending", title: translateText("已有 {0} / {1} 个托管监听确认运行，其余状态待确认", [running, expected]) };
  if (rt === "pending") return { state: "pending", title: translateText("等待 Agent 确认托管监听（{0} / {1}）", [running, expected]) };
  if (input.groupConfigStatus === "pending") return { state: "pending", title: translateText("等待转发资源完成检测") };
  if (input.ruleRunning) return { state: "running", title: translateText("Agent 已确认规则运行") };
  if (input.groupConfigStatus === "available") return { state: "pending", title: translateText("转发资源可用，等待 Agent 确认规则监听") };
  return { state: "pending", title: translateText("等待 Agent 上报运行状态") };
}
