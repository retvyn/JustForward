import { isForwardRuleProtocolTcpEnabled } from "@shared/forwardTypes";

export type PortAccessLimitSpec = { userId: number; maxIPs: number; ports: number[] };

export function onlyPortAccessLimitChanged(before: any, after: any) {
  return !!before && !!after && Number(before.maxIPs || 0) !== Number(after.maxIPs || 0)
    && ["maxConnections", "gostRateLimitIn", "gostRateLimitOut"].every((k) => Number(before[k] || 0) === Number(after[k] || 0));
}

export function portAccessLimitSpecs(rules: any[], limitsForUser: (userId: number) => { maxIPs?: number; maxConnections?: number }): PortAccessLimitSpec[] {
  const users = new Map<number, PortAccessLimitSpec>();
  for (const r of rules) {
    if (r.tunnelId || !isForwardRuleProtocolTcpEnabled(r.protocol)) continue;
    const userId = Number(r.userId), port = Number(r.sourcePort);
    if (!Number.isSafeInteger(userId) || userId <= 0 || !Number.isInteger(port) || port < 1 || port > 65535) continue;
    const maxIPs = Math.max(0, Math.floor(Number(limitsForUser(userId).maxIPs) || 0));
    if (!maxIPs) continue;
    const spec = users.get(userId) || { userId, maxIPs, ports: [] };
    spec.ports.push(port); users.set(userId, spec);
  }
  return [...users.values()].sort((a, b) => a.userId - b.userId).map((s) => ({ ...s, ports: [...new Set(s.ports)].sort((a, b) => a - b) }));
}

export function portAccessLimitAction(specs: PortAccessLimitSpec[], supported: boolean) {
  if (!supported && !specs.length) return null;
  return {
    statusType: "runtime", op: "apply", forwardType: "port-access-limit-sync", sourcePort: 0, targetIp: "", targetPort: 0, protocol: "tcp",
    reportStatus: true, portAccessLimits: specs, knownRunning: supported,
    commands: supported ? [] : ["echo 'TCP port access limits require an updated JustForward Agent; forwarding remains active' >&2; exit 1"],
  };
}
