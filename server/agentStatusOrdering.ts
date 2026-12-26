import { pruneMapEntries, setBoundedMapValue } from "./boundedCache";

export type AgentStatusOrderMeta = { bootId?: string | null; signature?: string | null };
export type AgentStatusOrderVerdict = "accept" | "duplicate" | "stale";
export const normalizeAgentStatusIssuedAt = (v: unknown, now = Date.now()) => { const n = Number(v || 0); return Number.isFinite(n) && n > 0 && n <= now + 300_000 ? Math.floor(n) : 0; };
export function agentStatusOrderingKey(hostIdValue: unknown, payload: Record<string, any>) {
  const rawType = String(payload?.statusType || (Number(payload?.ruleId) > 0 ? "rule" : "tunnel")), statusType = rawType === "runtime" || rawType === "tunnel" || rawType === "rule" ? rawType : "rule";
  const resourceId = statusType === "runtime" ? String(payload?.forwardType || "runtime").trim().slice(0, 64) : statusType === "tunnel" ? Number(payload?.tunnelId || 0) : Number(payload?.ruleId || 0);
  return `agent-status:${Number(hostIdValue || 0)}:${statusType}:${resourceId}`;
}
type StoredEntry = { issuedAt: number; seenAt: number; bootId: string; signature: string };
const normMeta = (v: unknown) => String(v ?? "").trim().slice(0, 128);
export class AgentStatusOrderGuard {
  private readonly latest = new Map<string, StoredEntry>(); private lastPrunedAt = 0;
  constructor(private readonly maxSize = 20_000, private readonly ttlMs = 86_400_000) {}
  // inv_04: track bootId + signature so restart/NTP step-back resets watermark, exact retries are duplicates.
  classify(key: string, value: unknown, now = Date.now(), meta?: AgentStatusOrderMeta): AgentStatusOrderVerdict {
    const issuedAt = normalizeAgentStatusIssuedAt(value, now); if (!key || issuedAt <= 0) return "accept";
    const bootId = normMeta(meta?.bootId), signature = normMeta(meta?.signature), cur = this.latest.get(key), bootChanged = Boolean(cur && bootId && cur.bootId && bootId !== cur.bootId);
    if (cur && !bootChanged) { if (issuedAt < cur.issuedAt) return "stale"; if (issuedAt === cur.issuedAt && signature && cur.signature === signature) { cur.seenAt = now; return "duplicate"; } }
    this.store(key, issuedAt, now, bootId, signature, bootChanged); return "accept";
  }
  accept = (key: string, value: unknown, now = Date.now(), meta?: AgentStatusOrderMeta) => this.classify(key, value, now, meta) === "accept";
  expect(key: string, value: unknown, now = Date.now(), meta?: AgentStatusOrderMeta) {
    const issuedAt = normalizeAgentStatusIssuedAt(value, now); if (!key || issuedAt <= 0) return;
    const bootId = normMeta(meta?.bootId), signature = normMeta(meta?.signature), cur = this.latest.get(key);
    this.store(key, issuedAt, now, bootId || cur?.bootId || "", signature || cur?.signature || "", Boolean(cur && bootId && cur.bootId && bootId !== cur.bootId));
  }
  resetHost(hostIdValue: unknown) { const id = Number(hostIdValue || 0); if (Number.isInteger(id) && id > 0) for (const k of this.latest.keys()) if (k.startsWith(`agent-status:${id}:`)) this.latest.delete(k); }
  size = () => this.latest.size;
  clear() { this.latest.clear(); this.lastPrunedAt = 0; }
  private store(key: string, issuedAt: number, now: number, bootId: string, signature: string, resetWatermark: boolean) {
    if (now - this.lastPrunedAt >= 60_000 && this.latest.size > 0) { this.lastPrunedAt = now; pruneMapEntries(this.latest, (v) => now - v.seenAt > this.ttlMs); }
    const cur = this.latest.get(key);
    setBoundedMapValue(this.latest, key, { issuedAt: resetWatermark ? issuedAt : Math.max(issuedAt, cur?.issuedAt || 0), seenAt: now, bootId: bootId || (resetWatermark ? "" : cur?.bootId || ""), signature }, this.maxSize);
  }
}
export const agentStatusOrderGuard = new AgentStatusOrderGuard();
