import { normalizeForwardRuleProtocol } from "./forwardTypes";

export type LinkProbeMethod = "tcp" | "connect" | "ping" | "ping_tcp";
export type RuleLatencyProbeMethod = "tcping" | "connect" | "ping";

export const isUdpOnlyProtocol = (protocol: unknown) => normalizeForwardRuleProtocol(protocol) === "udp";
export const linkProbeMethodForProtocol = (protocol: unknown): LinkProbeMethod => (isUdpOnlyProtocol(protocol) ? "connect" : "tcp");
export const ruleLatencyProbeMethodForProtocol = (protocol: unknown): RuleLatencyProbeMethod => (isUdpOnlyProtocol(protocol) ? "connect" : "tcping");
export const linkProbeMethodForRule = (rule: any): LinkProbeMethod => linkProbeMethodForProtocol(rule?.protocol);
export const ruleLatencyProbeMethodForRule = (rule: any): RuleLatencyProbeMethod => ruleLatencyProbeMethodForProtocol(rule?.protocol);

export function isRuleLatencyReportMethodCompatible(protocol: unknown, method: unknown) {
  const actual = String(method || "").trim().toLowerCase();
  return isUdpOnlyProtocol(protocol)
    ? actual === "connect" || actual === "udp" || actual === "ping"
    : !actual || actual === "tcping" || actual === "tcp" || actual === "connect" || actual === "ping";
}

export function normalizeLinkProbeMethod(method: unknown): LinkProbeMethod {
  const n = String(method || "").trim().toLowerCase();
  if (n === "ping_tcp" || n === "icmp_tcp" || n === "icmp") return "ping_tcp";
  return n === "ping" ? "ping" : n === "connect" || n === "udp" ? "connect" : "tcp";
}

export function normalizeRuleLatencyProbeMethod(method: unknown): RuleLatencyProbeMethod {
  const n = String(method || "").trim().toLowerCase();
  return n === "ping" ? "ping" : n === "connect" || n === "udp" ? "connect" : "tcping";
}
