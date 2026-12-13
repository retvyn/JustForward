import { type ForwardType } from "../shared/forwardTypes";
import { getAgentToolAvailability } from "./agentToolInventory";
import { hostPolicyBool } from "../shared/hostTrafficPolicy";

export class MissingPortForwardToolError extends Error { override name = "MissingPortForwardToolError"; }

export const portForwardToolPreflight = (hosts: any[], forwardType: ForwardType) => hosts.map((h) => ({
  hostId: Number(h.id), hostName: String(h.name || ""), forwardType,
  ...(hostPolicyBool(h.isOnline) ? getAgentToolAvailability(Number(h.id), forwardType) : { status: "unknown" as const, checkedAt: null }),
}));

export function missingPortForwardToolMessage(rows: ReturnType<typeof portForwardToolPreflight>, type: ForwardType) {
  const missing = rows.filter((r) => r.status === "missing");
  return missing.length ? `所选入口缺少转发工具 ${type}：${missing.map((r) => r.hostName || `#${r.hostId}`).join("、")}` : null;
}
