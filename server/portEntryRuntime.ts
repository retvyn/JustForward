import { hostPolicyBool as enabled } from "../shared/hostTrafficPolicy";
import { parsePortEntrySyncDiagnostic, parseRuleRuntimeDiagnostic, type PortEntryNodeRuntime, type PortEntryRuntimeSummary } from "../shared/portEntryDiagnostics";

export function summarizePortEntryRuntime(input: { group: any; members: any[]; templates: any[]; children: any[]; dependencyEnabled?: boolean }): PortEntryRuntimeSummary {
  const disabled = !enabled(input.group?.isEnabled) || input.dependencyEnabled === false;
  const templates = input.templates.filter((r) => enabled(r.isEnabled) && !enabled(r.pendingDelete)), templateIds = new Set(templates.map((r) => Number(r.id)));
  const childrenByMember = new Map<string, any[]>();
  for (const c of input.children) {
    if (enabled(c.pendingDelete) || !templateIds.has(Number(c.forwardGroupRuleId))) continue;
    const k = `${Number(c.forwardGroupMemberId)}:${Number(c.hostId)}`;
    (childrenByMember.get(k) || (childrenByMember.set(k, []), childrenByMember.get(k)!)).push(c);
  }
  const nodes = input.members.filter((m) => m.memberType === "host" && Number(m.hostId) > 0).map((m) => {
    const hostId = Number(m.hostId), nodeDisabled = disabled || !enabled(m.isEnabled), expectedRuleCount = nodeDisabled ? 0 : templateIds.size;
    const children = childrenByMember.get(`${Number(m.id)}:${hostId}`) || [];
    const running = new Set(children.filter((c) => enabled(c.isEnabled) && enabled(c.isRunning)).map((c) => Number(c.forwardGroupRuleId)));
    const runningRuleCount = nodeDisabled ? 0 : running.size, configured = new Set(children.map((c) => Number(c.forwardGroupRuleId)));
    const syncDiagnostic = nodeDisabled ? null : parsePortEntrySyncDiagnostic(m.syncDiagnostic);
    const runtimeErrors = children.filter((c) => !enabled(c.isRunning) && enabled(c.isEnabled))
      .map((c) => ({ ruleId: Number(c.forwardGroupRuleId), runtimeRuleId: Number(c.id), ...parseRuleRuntimeDiagnostic(c.runtimeDiagnostic) }))
      .filter((e) => !!e.message).sort((a, b) => Number(b.reportedAt || 0) - Number(a.reportedAt || 0)).slice(0, 3);
    const unconfirmedRules = nodeDisabled ? [] : templates.filter((t) => !running.has(Number(t.id))).slice(0, 3).map((t) => {
      const c = children.find((x) => Number(x.forwardGroupRuleId) === Number(t.id));
      return { ruleId: Number(t.id), name: String(t.name || ""), sourcePort: Number(t.sourcePort || 0), state: !c ? "not-synced" as const : !enabled(c.isEnabled) ? "disabled" as const : "unconfirmed" as const };
    });
    const online = enabled(m.host?.isOnline);
    const status: PortEntryNodeRuntime["status"] = nodeDisabled ? "disabled" : expectedRuleCount === 0 ? "idle" : !online ? "offline" : runningRuleCount === expectedRuleCount && !syncDiagnostic ? "running" : runningRuleCount > 0 ? "degraded" : "pending";
    return { memberId: Number(m.id), hostId, hostName: String(m.host?.name || ""), status, online, expectedRuleCount, runningRuleCount, configuredRuleCount: configured.size, syncDiagnostic, runtimeErrors, unconfirmedRules };
  });
  return { expectedHostCount: nodes.filter((n) => n.status !== "disabled").length, runningHostCount: nodes.filter((n) => n.status === "running").length, nodes };
}
