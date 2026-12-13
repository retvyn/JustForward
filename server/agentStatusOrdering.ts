import { pruneMapEntries, setBoundedMapValue } from "./boundedCache";

const MAX_FUTURE_SKEW_MS = 5 * 60 * 1000;
const STATUS_ORDER_CACHE_MAX_SIZE = 20_000;
const STATUS_ORDER_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const STATUS_ORDER_PRUNE_INTERVAL_MS = 60 * 1000;

export function normalizeAgentStatusIssuedAt(value: unknown, now = Date.now()) {
  const issuedAt = Number(value || 0);
  if (!Number.isFinite(issuedAt) || issuedAt <= 0 || issuedAt > now + MAX_FUTURE_SKEW_MS) return 0;
  return Math.floor(issuedAt);
}

export function agentStatusOrderingKey(hostIdValue: unknown, payload: Record<string, any>) {
  const hostId = Number(hostIdValue || 0);
  const rawType = String(payload?.statusType || (Number(payload?.ruleId) > 0 ? "rule" : "tunnel"));
  const statusType = rawType === "runtime" || rawType === "tunnel" || rawType === "rule" ? rawType : "rule";
  const resourceId = statusType === "runtime"
    ? String(payload?.forwardType || "runtime").trim().slice(0, 64)
    : statusType === "tunnel"
      ? Number(payload?.tunnelId || 0)
      : Number(payload?.ruleId || 0);
  return `agent-status:${hostId}:${statusType}:${resourceId}`;
}

export class AgentStatusOrderGuard {
  private readonly latest = new Map<string, { issuedAt: number; seenAt: number }>();
  private lastPrunedAt = 0;

  constructor(
    private readonly maxSize = STATUS_ORDER_CACHE_MAX_SIZE,
    private readonly ttlMs = STATUS_ORDER_CACHE_TTL_MS,
  ) {}

  accept(key: string, value: unknown, now = Date.now()) {
    const issuedAt = normalizeAgentStatusIssuedAt(value, now);
    if (!key || issuedAt <= 0) return true;
    const current = this.latest.get(key);
    if (current && issuedAt < current.issuedAt) return false;
    this.expect(key, issuedAt, now);
    return true;
  }

  expect(key: string, value: unknown, now = Date.now()) {
    const issuedAt = normalizeAgentStatusIssuedAt(value, now);
    if (!key || issuedAt <= 0) return;
    if (now - this.lastPrunedAt >= STATUS_ORDER_PRUNE_INTERVAL_MS && this.latest.size > 0) {
      this.prune(now);
    }
    const current = this.latest.get(key);
    setBoundedMapValue(
      this.latest,
      key,
      { issuedAt: Math.max(issuedAt, current?.issuedAt || 0), seenAt: now },
      this.maxSize,
    );
  }

  size() {
    return this.latest.size;
  }

  clear() {
    this.latest.clear();
    this.lastPrunedAt = 0;
  }

  private prune(now: number) {
    this.lastPrunedAt = now;
    pruneMapEntries(this.latest, (value) => now - value.seenAt > this.ttlMs);
  }
}

export const agentStatusOrderGuard = new AgentStatusOrderGuard();
