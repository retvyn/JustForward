export type RuleTrafficMode = "outbound" | "both" | "max";

export const isAdminManagedRule = (rule: any): boolean =>
  rule?.adminManaged === true || rule?.adminManaged === 1 || Number(rule?.rateLimitMbps) > 0 || Number(rule?.trafficLimit) > 0 || !!rule?.expiresAt;

export function assertRuleWritable(actor: { id: number; role: string }, rule: any) {
  if (actor.role === "admin") return;
  if (Number(rule?.userId) !== actor.id) throw new Error("无权操作此规则");
  if (isAdminManagedRule(rule)) throw new Error("管理员自定义规则仅可查看，请联系管理员修改");
}

export function ruleTrafficUsed(mode: unknown, bytesIn: number, bytesOut: number): number {
  const i = Math.max(0, Number(bytesIn) || 0), o = Math.max(0, Number(bytesOut) || 0);
  return mode === "outbound" ? o : mode === "max" ? Math.max(i, o) : i + o;
}

export function ruleLimitReason(
  rule: { expiresAt?: unknown; trafficLimit?: unknown; trafficMode?: unknown },
  traffic: { bytesIn: number; bytesOut: number } = { bytesIn: 0, bytesOut: 0 },
  now = Date.now(),
): "expired" | "traffic_limit" | null {
  if (rule.expiresAt && new Date(rule.expiresAt as string).getTime() <= now) return "expired";
  const limit = Number(rule.trafficLimit || 0);
  return limit > 0 && ruleTrafficUsed(rule.trafficMode, traffic.bytesIn, traffic.bytesOut) >= limit ? "traffic_limit" : null;
}
