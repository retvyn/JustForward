import { z } from "zod";

/**
 * Zod boundary schemas for Express `/api/agent/*` JSON payloads.
 * Uses `.passthrough()` and `.nullish()` to preserve 100% compatibility with
 * Go Agent structs (including `[]dnsChangeReport` objects, `null` slices, and
 * raw upstream error bodies truncated downstream) while rejecting malformed
 * non-object / primitive bodies cleanly at the HTTP edge.
 */

const dnsChangeItemSchema = z.union([
  z.string().max(512),
  z.object({ host: z.string().max(512).nullish() }).passthrough(),
]);

export const agentPresenceBodySchema = z.object({
  agentBootId: z.string().max(256).nullish(),
  networkSample: z.unknown().optional(),
}).passthrough();

export const agentHeartbeatBodySchema = z.object({
  version: z.string().max(128).nullish(),
  agentVersion: z.string().max(128).nullish(),
  agentBootId: z.string().max(256).nullish(),
  busy: z.union([z.boolean(), z.number(), z.string()]).nullish(),
  forceReconcile: z.union([z.boolean(), z.number(), z.string()]).nullish(),
  dnsChanged: z.array(dnsChangeItemSchema).max(1024).nullish(),
  m: z.array(z.unknown()).max(64).nullish(),
}).passthrough();

export const agentRuleStatusBodySchema = z.object({
  ruleId: z.union([z.number(), z.string()]).nullish(),
  tunnelId: z.union([z.number(), z.string()]).nullish(),
  isRunning: z.union([z.boolean(), z.number(), z.string()]).nullish(),
  status: z.string().max(128).nullish(),
  message: z.string().nullish(),
  issuedAt: z.union([z.number(), z.string()]).nullish(),
}).passthrough();

export const agentPanelUrlStatusBodySchema = z.object({
  rolloutId: z.string().max(256).nullish(),
  status: z.string().max(64).nullish(),
  targetPanelUrl: z.string().max(4096).nullish(),
  currentPanelUrl: z.string().max(4096).nullish(),
  error: z.string().nullish(),
}).passthrough();

export function parseAgentBody<T extends z.ZodTypeAny>(
  schema: T,
  body: unknown,
): { ok: true; data: z.infer<T> } | { ok: false; error: string } {
  const normalized = body === undefined || body === null ? {} : body;
  const parsed = schema.safeParse(normalized);
  if (parsed.success) return { ok: true, data: parsed.data };
  const issue = parsed.error.issues[0];
  const loc = issue?.path?.length ? `${issue.path.join(".")}: ` : "";
  return { ok: false, error: `Invalid agent payload (${loc}${issue?.message || "schema mismatch"})` };
}
