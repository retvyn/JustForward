export type ForwardGroupRuntimeStatus = "disabled" | "idle" | "pending" | "degraded" | "running";
export type ForwardGroupRuleRuntimeStatus = { templateRuleId: number; status: ForwardGroupRuntimeStatus; expectedRuleCount: number; configuredRuleCount: number; runningRuleCount: number; failedRuleCount: number };
export type ForwardGroupRuntimeSummary = { status: ForwardGroupRuntimeStatus; expectedRuleCount: number; configuredRuleCount: number; runningRuleCount: number; failedRuleCount: number; ruleStatuses: ForwardGroupRuleRuntimeStatus[] };

const enabled = (v: unknown) => v === true || v === 1 || v === "1" || String(v).toLowerCase() === "true";
const posId = (v: unknown) => { const id = Number(v || 0); return Number.isInteger(id) && id > 0 ? id : 0; };
const normMode = (g: any) => { const m = String(g?.groupMode || "").toLowerCase(); return m === "port" || m === "chain" || m === "entry" || m === "exit" ? m : "failover"; };
const statusFor = (disabled: boolean, exp: number, run: number): ForwardGroupRuntimeStatus => disabled ? "disabled" : exp <= 0 ? "pending" : run >= exp ? "running" : run > 0 ? "degraded" : "pending";

function expectedIdentities(group: any, members: any[], entryMembers: any[]) {
  const mode = normMode(group), active = members.filter((m) => enabled(m?.isEnabled) && posId(m?.id) > 0);
  if (mode === "entry" || mode === "exit") return new Set<string>();
  if (mode !== "chain") return new Set(active.map((m) => `member:${posId(m.id)}`));
  const ids = new Set(active.map((m) => `member:${posId(m.id)}:host:${posId(m.hostId)}`));
  const firstId = posId(active[0]?.id);
  if (posId(group?.entryGroupId) > 0 && firstId > 0) {
    for (const em of entryMembers) { const hid = enabled(em?.isEnabled) ? posId(em?.hostId) : 0; if (hid > 0) ids.add(`member:${firstId}:host:${hid}`); }
  }
  return ids;
}
const childIdentity = (group: any, child: any) => {
  const mid = posId(child?.forwardGroupMemberId);
  return mid <= 0 ? "" : normMode(group) === "chain" ? `member:${mid}:host:${posId(child?.hostId)}` : `member:${mid}`;
};

export function summarizeForwardGroupRuntime(input: { group: any; members?: any[]; entryMembers?: any[]; templateRules?: any[]; childRules?: any[] }): ForwardGroupRuntimeSummary {
  const group = input.group || {}, templates = (input.templateRules || []).filter((r) => !enabled(r?.pendingDelete)), children = (input.childRules || []).filter((r) => !enabled(r?.pendingDelete));
  const groupDisabled = !enabled(group?.isEnabled), expected = expectedIdentities(group, input.members || [], input.entryMembers || []);
  const ruleStatuses = templates.map((t): ForwardGroupRuleRuntimeStatus => {
    const tid = posId(t?.id), disabled = groupDisabled || !enabled(t?.isEnabled), exp = disabled ? 0 : expected.size;
    const matching = children.filter((r) => posId(r?.forwardGroupRuleId) === tid);
    const configured = new Set(matching.map((r) => childIdentity(group, r)).filter((id) => expected.has(id)));
    const running = new Set(matching.filter((r) => enabled(r?.isEnabled) && enabled(r?.isRunning)).map((r) => childIdentity(group, r)).filter((id) => expected.has(id)));
    return { templateRuleId: tid, status: statusFor(disabled, exp, running.size), expectedRuleCount: exp, configuredRuleCount: configured.size, runningRuleCount: running.size, failedRuleCount: Math.max(0, exp - running.size) };
  });
  if (groupDisabled) return { status: "disabled", expectedRuleCount: 0, configuredRuleCount: children.length, runningRuleCount: 0, failedRuleCount: 0, ruleStatuses };
  const active = ruleStatuses.filter((s) => s.status !== "disabled");
  if (!active.length) return { status: "idle", expectedRuleCount: 0, configuredRuleCount: children.length, runningRuleCount: 0, failedRuleCount: 0, ruleStatuses };
  const expectedRuleCount = active.reduce((s, x) => s + x.expectedRuleCount, 0), configuredRuleCount = active.reduce((s, x) => s + x.configuredRuleCount, 0), runningRuleCount = active.reduce((s, x) => s + x.runningRuleCount, 0);
  const status = expectedRuleCount > 0 && active.every((x) => x.status === "running") ? "running" : runningRuleCount > 0 ? "degraded" : "pending";
  return { status, expectedRuleCount, configuredRuleCount, runningRuleCount, failedRuleCount: Math.max(0, expectedRuleCount - runningRuleCount), ruleStatuses };
}
