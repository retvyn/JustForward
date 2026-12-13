export type PortEntrySyncDiagnostic = {
  attempts: number; failedRuleCount: number; firstFailedAt: number; lastFailedAt: number; nextRetryAt: number;
  errors: Array<{ ruleId: number; message: string }>;
};
export type RuleRuntimeDiagnostic = { message: string; reportedAt: number; consecutiveFailures: number | null; retryNotBefore: number | null };
export type PortEntryNodeRuntime = {
  memberId: number; hostId: number; hostName: string;
  status: "disabled" | "idle" | "excluded" | "offline" | "running" | "degraded" | "pending";
  online: boolean; expectedRuleCount: number; runningRuleCount: number; configuredRuleCount: number;
  syncDiagnostic: PortEntrySyncDiagnostic | null;
  runtimeErrors: Array<Partial<RuleRuntimeDiagnostic> & { ruleId: number; runtimeRuleId: number }>;
  unconfirmedRules?: Array<{ ruleId: number; name: string; sourcePort: number; state: "not-synced" | "unconfirmed" | "disabled" }>;
};
export type PortEntryRuntimeSummary = { expectedHostCount: number; runningHostCount: number; nodes: PortEntryNodeRuntime[] };

function asObject(value: unknown): any {
  try { const i = typeof value === "string" ? JSON.parse(value) : value; return i && typeof i === "object" && !Array.isArray(i) ? i : null; }
  catch { return null; }
}

export function parsePortEntrySyncDiagnostic(value: unknown): PortEntrySyncDiagnostic | null {
  const i = asObject(value);
  if (!i || !Number.isSafeInteger(i.attempts) || i.attempts < 1 || !Number.isSafeInteger(i.failedRuleCount) || i.failedRuleCount < 1
    || !Number.isFinite(i.firstFailedAt) || !Number.isFinite(i.lastFailedAt) || !Number.isFinite(i.nextRetryAt)) return null;
  return {
    attempts: Math.min(i.attempts, 1_000_000), failedRuleCount: i.failedRuleCount,
    firstFailedAt: i.firstFailedAt, lastFailedAt: i.lastFailedAt, nextRetryAt: i.nextRetryAt,
    errors: Array.isArray(i.errors) ? i.errors.slice(0, 3).map((e: any) => ({ ruleId: Number(e?.ruleId) || 0, message: String(e?.message || "").slice(0, 500) })) : [],
  };
}

export function nextPortEntrySyncDiagnostic(previous: unknown, errors: Array<{ ruleId: number; message: string }>, now: number): PortEntrySyncDiagnostic | null {
  if (!errors.length) return null;
  const before = parsePortEntrySyncDiagnostic(previous);
  return {
    attempts: Math.min(1_000_000, (before?.attempts || 0) + 1), failedRuleCount: errors.length,
    firstFailedAt: before?.firstFailedAt || now, lastFailedAt: now, nextRetryAt: now + 60_000,
    errors: errors.slice(0, 3).map((e) => ({ ruleId: e.ruleId, message: e.message.slice(0, 500) })),
  };
}

export function parseRuleRuntimeDiagnostic(value: unknown): RuleRuntimeDiagnostic | null {
  const i = asObject(value);
  if (!i || typeof i.message !== "string" || !Number.isFinite(i.reportedAt)) return null;
  return {
    message: i.message.slice(0, 500), reportedAt: i.reportedAt,
    consecutiveFailures: Number.isSafeInteger(i.consecutiveFailures) && i.consecutiveFailures > 0 ? Math.min(i.consecutiveFailures, 1_000_000) : null,
    retryNotBefore: Number.isFinite(i.retryNotBefore) && i.retryNotBefore > 0 ? i.retryNotBefore : null,
  };
}
