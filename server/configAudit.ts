import { AsyncLocalStorage } from "node:async_hooks";
import { createHash, randomUUID } from "node:crypto";
import { and, desc, eq } from "drizzle-orm";
import { configAuditEvents } from "../drizzle/schema";
import { afterDatabaseCommit, executeRaw, getDatabaseKind, getDb, insertAndGetId, isDatabaseTransactionActive } from "./dbRuntime";
import { invalidateAgentStableHeartbeatPlan } from "./agentHeartbeatGate";

export type ConfigAuditContext = { actorUserId?: number | null; actorName?: string | null; source: string; requestId?: string | null; requestPath?: string | null };
type AuditResourceType = "host" | "tunnel" | "forward_rule" | "runtime";
type AuditAction = "create" | "update" | "delete" | "dispatch";
type SecretMode = "redact" | "hash" | "plain";

const auditContext = new AsyncLocalStorage<ConfigAuditContext>();
const SECRET_KEY = /(password|passwd|secret|token|private.?key|certificate|authorization|cookie|credential)/i;
const VOLATILE_KEYS = new Set([
  "createdAt", "updatedAt", "lastHeartbeat", "isOnline", "isRunning", "lastLatencyMs", "lastTestAt", "lastTestStatus",
  "lastTestMessage", "lastError", "trafficUsed", "lastDdnsValue", "lastDdnsAt", "lastDdnsError", "geoUpdatedAt",
  "mimicCheckedAt", "mimicMessage", "mimicStatus", "mimicRuntimeStatus", "mimicRuntimeMessage", "mimicRuntimeCheckedAt",
  "agentRecoveryStartedAt", "agentRecoveryCompletedAt", "agentRecoveryExpected", "agentRecoveryReady",
  "agentLastReceivedRevision", "agentLastAppliedRevision", "agentLastReceivedHash", "agentLastAppliedHash",
]);

function normalize(value: any, omitVolatile = false, secretMode: SecretMode = "redact"): any {
  if (value === null || value === undefined) return value ?? null;
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "bigint") return value.toString();
  if (Array.isArray(value)) return value.map((i) => normalize(i, omitVolatile, secretMode));
  if (typeof value !== "object") return value;
  const out: Record<string, any> = {};
  for (const k of Object.keys(value).sort()) {
    if (omitVolatile && VOLATILE_KEYS.has(k)) continue;
    out[k] = SECRET_KEY.test(k) && secretMode !== "plain"
      ? (secretMode === "redact" ? "[REDACTED]" : `sha256:${createHash("sha256").update(JSON.stringify(normalize(value[k], false, "plain")) ?? "null").digest("hex")}`)
      : normalize(value[k], omitVolatile, secretMode);
  }
  return out;
}

export const hashConfig = (value: any) => createHash("sha256").update(JSON.stringify(normalize(value, true, "hash"))).digest("hex");
export const shouldAuditConfigPatch = (v: Record<string, any> | null | undefined) => !!v && Object.keys(v).some((k) => !VOLATILE_KEYS.has(k));

function buildDiff(before: any, after: any) {
  const l = normalize(before || {}, true, "plain") as Record<string, any>, r = normalize(after || {}, true, "plain") as Record<string, any>;
  const diff: Record<string, { before: any; after: any }> = {};
  for (const k of Array.from(new Set([...Object.keys(l), ...Object.keys(r)])).sort()) {
    if (JSON.stringify(normalize({ [k]: l[k] }, false, "hash")) !== JSON.stringify(normalize({ [k]: r[k] }, false, "hash"))) {
      diff[k] = { before: normalize({ [k]: l[k] }, false, "redact")[k] ?? null, after: normalize({ [k]: r[k] }, false, "redact")[k] ?? null };
    }
  }
  return diff;
}

export const runWithConfigAuditContext = <T>(ctx: Partial<ConfigAuditContext>, cb: () => T): T =>
  auditContext.run({ source: ctx.source || "system", actorUserId: ctx.actorUserId || null, actorName: ctx.actorName || null, requestId: ctx.requestId || randomUUID(), requestPath: ctx.requestPath || null }, cb);
export const currentConfigAuditContext = () => auditContext.getStore();

export async function recordConfigAuditEvent(input: { resourceType: AuditResourceType; resourceId: number; hostId?: number | null; action: AuditAction; before?: any; after?: any; source?: string }) {
  const resourceId = Math.floor(Number(input.resourceId || 0));
  if (resourceId <= 0) return 0;
  const before = normalize(input.before ?? null, true, "redact"), after = normalize(input.after ?? null, true, "redact"), diff = buildDiff(input.before, input.after);
  if (input.action === "update" && !Object.keys(diff).length) return 0;
  const ctx = currentConfigAuditContext(), useSp = getDatabaseKind() === "postgresql" && isDatabaseTransactionActive();
  const sp = useSp ? `jf_audit_${randomUUID().replace(/-/g, "")}` : "";
  try {
    if (useSp) await executeRaw(`SAVEPOINT ${sp}`);
    const rev = await insertAndGetId("config_audit_events", {
      resourceType: input.resourceType, resourceId, hostId: Number(input.hostId || 0) > 0 ? Number(input.hostId) : null, action: input.action,
      source: input.source || ctx?.source || "system", actorUserId: ctx?.actorUserId || null, actorName: ctx?.actorName || null,
      requestId: ctx?.requestId || null, requestPath: ctx?.requestPath || null,
      beforeJson: input.before === undefined ? null : JSON.stringify(normalize(before)), afterJson: input.after === undefined ? null : JSON.stringify(normalize(after)),
      diffJson: JSON.stringify(normalize(diff)), configHash: hashConfig(input.after),
    });
    if (useSp) await executeRaw(`RELEASE SAVEPOINT ${sp}`);
    if (input.action !== "dispatch") { const hid = Number(input.hostId || 0); await afterDatabaseCommit(() => invalidateAgentStableHeartbeatPlan(hid > 0 ? hid : undefined)); }
    return rev;
  } catch (e) {
    if (useSp) { await executeRaw(`ROLLBACK TO SAVEPOINT ${sp}`).catch(() => undefined); await executeRaw(`RELEASE SAVEPOINT ${sp}`).catch(() => undefined); }
    console.warn(`[ConfigAudit] write failed resource=${input.resourceType}:${resourceId}: ${e instanceof Error ? e.message : String(e)}`);
    return 0;
  }
}

export async function getResourceConfigRevision(resourceType: string, resourceId: number) {
  const db = await getDb();
  if (!db) return 0;
  const rows = await db.select({ id: configAuditEvents.id }).from(configAuditEvents).where(and(eq(configAuditEvents.resourceType, resourceType as any), eq(configAuditEvents.resourceId, resourceId))).orderBy(desc(configAuditEvents.id)).limit(1);
  return Number(rows[0]?.id || 0);
}
