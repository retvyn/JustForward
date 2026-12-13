import { and, eq, inArray, isNotNull, isNull, or, gt } from "drizzle-orm";
import { forwardRules } from "../drizzle/schema";
import * as db from "./db";
import { ruleLimitReason, isAdminManagedRule } from "../shared/ruleLimits";
import { pushAgentRefresh } from "./agentEvents";
import { withKeyedTaskLock } from "./keyedTaskLock";
import { executeRaw, withDatabaseTransaction } from "./dbRuntime";
import { quoteIdentifier as q } from "./dbCompat";

const rootId = (r: any) => Number(r.forwardGroupRuleId || r.id);
async function loadTotals(ruleIds: number[]) {
  const totals = new Map<number, { bytesIn: number; bytesOut: number }>();
  if (!ruleIds.length) return totals;
  for (const r of await db.getTrafficCounterSummaryByRule({ ruleIds, includeLatency: false })) {
    const t = totals.get(r.ruleId) || { bytesIn: 0, bytesOut: 0 };
    t.bytesIn += Number(r.bytesIn) || 0; t.bytesOut += Number(r.bytesOut) || 0; totals.set(r.ruleId, t);
  }
  return totals;
}
export async function getRuleLimitPolicies(ids?: number[]): Promise<any[]> {
  const conn = await db.getDb(); if (!conn || (ids && !ids.length)) return [];
  const base = and(eq(forwardRules.pendingDelete, false), or(isNull(forwardRules.forwardGroupRuleId), eq(forwardRules.forwardGroupRuleId, 0)));
  if (!ids) return conn.select().from(forwardRules).where(and(base, or(gt(forwardRules.trafficLimit, 0), isNotNull(forwardRules.expiresAt), isNotNull(forwardRules.ruleLimitReason))));
  const uniq = [...new Set(ids)], rows: any[] = [];
  for (let i = 0; i < uniq.length; i += 400) rows.push(...await conn.select().from(forwardRules).where(and(base, inArray(forwardRules.id, uniq.slice(i, i + 400)))));
  return rows;
}
async function reasonsForPolicies(policies: any[]) {
  const qIds = policies.filter((r) => isAdminManagedRule(r) && r.quotaUsedIn == null).map((r) => Number(r.id)), totals = await loadTotals(qIds);
  if (qIds.length) {
    const conn = await db.getDb();
    if (conn) for (const id of qIds) { const t = totals.get(id) || { bytesIn: 0, bytesOut: 0 }; await conn.update(forwardRules).set({ quotaUsedIn: t.bytesIn, quotaUsedOut: t.bytesOut }).where(and(eq(forwardRules.id, id), isNull(forwardRules.quotaUsedIn))); }
    for (const p of await getRuleLimitPolicies(qIds)) totals.set(Number(p.id), { bytesIn: Number(p.quotaUsedIn) || 0, bytesOut: Number(p.quotaUsedOut) || 0 });
  }
  return new Map(policies.map((r) => [Number(r.id), ruleLimitReason(r, totals.get(Number(r.id)) || { bytesIn: Number(r.quotaUsedIn) || 0, bytesOut: Number(r.quotaUsedOut) || 0 })]));
}
export async function recordRuleQuotaTraffic(items: db.TrafficStatBatchItem[], contexts: Map<number, any>) {
  const deltas = new Map<number, { bytesIn: number; bytesOut: number }>();
  for (const item of items) {
    const r = contexts.get(Number(item.stat.ruleId))?.rule;
    if (!r || (!Number(r.forwardGroupRuleId) && !isAdminManagedRule(r) && r.quotaUsedIn == null)) continue;
    const id = rootId(r), d = deltas.get(id) || { bytesIn: 0, bytesOut: 0 };
    d.bytesIn += Math.max(0, Number(item.stat.bytesIn) || 0); d.bytesOut += Math.max(0, Number(item.stat.bytesOut) || 0); deltas.set(id, d);
  }
  if (!deltas.size) return;
  const policies = (await getRuleLimitPolicies([...deltas.keys()])).filter((r) => isAdminManagedRule(r) || r.quotaUsedIn != null);
  const totals = await loadTotals(policies.filter((r) => r.quotaUsedIn == null).map((r) => Number(r.id)));
  for (const p of policies) {
    const id = Number(p.id), d = deltas.get(id)!, t = totals.get(id) || d;
    await executeRaw(`UPDATE ${q("forward_rules")} SET ${q("quotaUsedIn")} = COALESCE(${q("quotaUsedIn")}, ?) + ?, ${q("quotaUsedOut")} = COALESCE(${q("quotaUsedOut")}, ?) + ? WHERE ${q("id")} = ?`, [Math.max(0, t.bytesIn - d.bytesIn), d.bytesIn, Math.max(0, t.bytesOut - d.bytesOut), d.bytesOut, id]);
  }
}
export async function resetRuleQuotaCounters(ids: number[]) {
  const conn = await db.getDb(); if (!conn || !ids.length) return;
  const uniq = [...new Set(ids)];
  for (let i = 0; i < uniq.length; i += 400) await conn.update(forwardRules).set({ quotaUsedIn: 0, quotaUsedOut: 0 }).where(and(inArray(forwardRules.id, uniq.slice(i, i + 400)), or(isNotNull(forwardRules.quotaUsedIn), gt(forwardRules.trafficLimit, 0))));
}
export async function applyRuleLimitsForRuntime<T extends Record<string, any>>(rules: T[]): Promise<T[]> {
  if (!rules.length) return rules;
  const parentIds = [...new Set(rules.filter((r) => Number(r.forwardGroupRuleId) > 0).map(rootId))];
  const policies = [...rules.filter((r) => !Number(r.forwardGroupRuleId)), ...await getRuleLimitPolicies(parentIds)];
  const byId = new Map<number, any>(policies.map((r) => [Number(r.id), r])), reasons = await reasonsForPolicies(policies);
  return rules.map((r) => {
    const p = byId.get(rootId(r)); if (!p) return r;
    const reason = reasons.get(Number(p.id));
    if (!reason && !Number(r.forwardGroupRuleId) && !r.ruleLimitReason) return r;
    return { ...r, rateLimitMbps: p.rateLimitMbps, expiresAt: p.expiresAt, trafficLimit: p.trafficLimit, trafficMode: p.trafficMode, ruleLimitReason: reason, ...(reason ? { isEnabled: false, resourceAccessDenied: true } : {}) };
  });
}
export async function refreshRuleLimitAgents(policy: any) {
  const rows = [policy, ...await db.getForwardGroupChildRulesForTemplate(Number(policy.id))], hosts = new Set<number>(rows.map((r) => Number(r.hostId)).filter((id) => id > 0));
  for (const tid of new Set(rows.map((r) => Number(r.tunnelId)).filter((id) => id > 0))) {
    const t = await db.getTunnelById(tid); if (!t) continue;
    hosts.add(Number(t.entryHostId)); hosts.add(Number(t.exitHostId));
    for (const h of await db.getTunnelHops(tid)) hosts.add(Number(h.hostId));
    for (const ex of await db.getTunnelExitNodes(tid)) hosts.add(Number(ex.hostId));
    for (const gid of [t.entryGroupId, t.exitGroupId].filter(Boolean)) for (const m of (await db.getForwardGroupById(Number(gid)))?.members || []) if (m.hostId) hosts.add(Number(m.hostId));
  }
  for (const id of hosts) if (id > 0) pushAgentRefresh(id, "rule-limits-changed", { urgent: true });
}
export async function reconcileRuleLimitsWithStrictIds(ids?: number[], forceRefresh = false): Promise<Set<number>> {
  if (ids?.length === 0) return new Set();
  return withKeyedTaskLock("rule-limits-reconcile", async () => {
    const candidates = await getRuleLimitPolicies(ids);
    if (!forceRefresh && !candidates.some((r) => Number(r.trafficLimit) > 0 || r.expiresAt || r.ruleLimitReason)) return new Set();
    const changed = await withDatabaseTransaction(async () => {
      const policies = await getRuleLimitPolicies(ids), reasons = await reasonsForPolicies(policies), conn = await db.getDb();
      const refresh: any[] = [], transitions: Array<{ id: number; reason: string | null }> = [];
      if (!conn) return { policies, refresh, transitions };
      for (const p of policies) {
        const reason = reasons.get(Number(p.id)) || null, diff = (p.ruleLimitReason || null) !== reason;
        if (diff) { await conn.update(forwardRules).set({ ruleLimitReason: reason }).where(eq(forwardRules.id, p.id)); transitions.push({ id: Number(p.id), reason }); }
        if (diff || forceRefresh) refresh.push(p);
      }
      return { policies, refresh, transitions };
    });
    for (const t of changed.transitions) console.info(`[RuleLimits] rule=${t.id} state=${t.reason || "available"}`);
    for (const p of changed.refresh) await refreshRuleLimitAgents(p);
    return new Set(changed.policies.filter((p) => Number(p.trafficLimit) > 0).map((p) => Number(p.id)));
  });
}
export const reconcileRuleLimits = async (ids?: number[], forceRefresh = false) => (await reconcileRuleLimitsWithStrictIds(ids, forceRefresh)).size > 0;
