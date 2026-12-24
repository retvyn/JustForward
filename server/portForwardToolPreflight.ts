import { FORWARD_TYPE_LABELS, type ForwardType } from "../shared/forwardTypes";
import { getAgentToolAvailability } from "./agentToolInventory";
import { hostPolicyBool } from "../shared/hostTrafficPolicy";

export class MissingPortForwardToolError extends Error { override name = "MissingPortForwardToolError"; }

export const portForwardToolPreflight = (hosts: any[], forwardType: ForwardType) => hosts.map((h) => ({
  hostId: Number(h.id), hostName: String(h.name || ""), forwardType,
  ...(hostPolicyBool(h.isOnline) ? getAgentToolAvailability(Number(h.id), forwardType) : { status: "unknown" as const, checkedAt: null, reason: undefined as string | undefined }),
}));

export function missingPortForwardToolMessage(rows: ReturnType<typeof portForwardToolPreflight>, type: ForwardType) {
  const missing = rows.filter((r) => r.status === "missing");
  if (!missing.length) return null;
  const label = FORWARD_TYPE_LABELS[type] || type;
  const detail = missing.map((r) => `${r.hostName || `#${r.hostId}`}${r.reason ? `（${r.reason}）` : ""}`).join("、");
  return type === "justforward"
    ? `所选入口不支持 ${label} 转发引擎：${detail}`
    : `所选入口缺少转发工具 ${label}：${detail}`;
}
