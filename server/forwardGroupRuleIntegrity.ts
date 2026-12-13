import { eq } from "drizzle-orm";
import { forwardRuleTunnelExits, tunnels } from "../drizzle/schema";
import { boolValue, quoteIdentifier as q } from "./dbCompat";
import { executeRaw, getDb, nowDate, queryRaw, rawAffectedRows, withDatabaseTransaction } from "./dbRuntime";
import { recordConfigAuditEvent } from "./configAudit";
import { withKeyedTaskLock } from "./keyedTaskLock";
import { getForwardRuleById, markOrphanedForwardGroupTemplatesPendingDelete, settlePendingForwardGroupTemplates } from "./repositories/forwardRuleRepository";
import { rowBool, uniquePositiveIds } from "./repositories/repositoryUtils";

const REPAIR_BATCH_SIZE = 200;
const cols = (t: string, list: Array<[string, string?]>) => list.map(([c, a]) => `${t}.${q(c)} AS ${q(a ?? c)}`).join(", ");
const posId = (v: unknown) => { const id = Math.floor(Number(v || 0)); return Number.isInteger(id) && id > 0 ? id : 0; };
const norm = (v: unknown) => String(v ?? "").trim();
type Row = Record<string, unknown>;
export type ForwardGroupRuleIntegrityRepair = { orphanRules: number; legacyRules: number; legacyPointers: number; orphanTemplates: number };

const isActiveChild = (r: Row | undefined): r is Row => !!r && !rowBool(r.pendingDelete) && !rowBool(r.isTemplate) && (r.parentRuleId != null || r.memberId != null);
function isValidChild(r: Row | undefined) {
  if (!isActiveChild(r)) return false;
  const gid = posId(r.groupId), pid = posId(r.parentRuleId), mid = posId(r.memberId);
  return gid > 0 && posId(r.groupExists) === gid && pid > 0 && posId(r.parentExists) === pid && rowBool(r.parentIsTemplate) && !rowBool(r.parentPendingDelete) && posId(r.parentGroupId) === gid && mid > 0 && posId(r.memberExists) === mid && posId(r.memberGroupId) === gid && rowBool(r.topologyHostMatches);
}
function isDefiniteLegacy(r: Row | undefined) {
  if (!r) return false;
  const gid = posId(r.memberGroupId), rid = posId(r.ruleId);
  if (gid <= 0 || posId(r.groupExists) !== gid || rid <= 0 || posId(r.ruleExists) !== rid || rowBool(r.rulePendingDelete) || rowBool(r.ruleIsTemplate) || posId(r.ruleGroupId) > 0 || posId(r.ruleParentId) > 0 || posId(r.ruleMemberId) > 0 || posId(r.groupUserId) !== posId(r.ruleUserId) || norm(r.ruleName) !== `[组] ${norm(r.groupName)}` || norm(r.ruleProtocol).toLowerCase() !== norm(r.groupProtocol).toLowerCase() || Number(r.ruleSourcePort) !== Number(r.groupSourcePort) || norm(r.ruleTargetIp) !== norm(r.groupTargetIp) || Number(r.ruleTargetPort) !== Number(r.groupTargetPort) || norm(r.ruleGostMode).toLowerCase() !== "direct") return false;
  const mt = norm(r.memberType).toLowerCase();
  if (mt === "host") return posId(r.memberHostId) > 0 && posId(r.ruleHostId) === posId(r.memberHostId) && posId(r.ruleTunnelId) === 0 && norm(r.ruleForwardType).toLowerCase() === norm(r.groupForwardType).toLowerCase();
  if (mt === "tunnel") { const tid = posId(r.memberTunnelId); return tid > 0 && posId(r.tunnelExists) === tid && posId(r.ruleTunnelId) === tid && posId(r.ruleHostId) === posId(r.tunnelEntryHostId) && norm(r.ruleForwardType).toLowerCase() === "gost"; }
  return false;
}
function withGroupLocks<T>(groupIds: unknown[], work: () => Promise<T>): Promise<T> {
  const ids = uniquePositiveIds(groupIds).sort((a, b) => a - b);
  const run = (i: number): Promise<T> => (i >= ids.length ? work() : withKeyedTaskLock(`forward-group-sync:${ids[i]}`, () => run(i + 1)));
  return run(0);
}
async function managedChildIntegrity(ruleId: number) {
  const sel = [
    cols("r", [["id", "ruleId"], ["hostId"], ["userId"], ["tunnelId"], ["forwardGroupId", "groupId"], ["forwardGroupRuleId", "parentRuleId"], ["forwardGroupMemberId", "memberId"], ["pendingDelete"], ["isForwardGroupTemplate", "isTemplate"]]),
    cols("g", [["id", "groupExists"]]), cols("p", [["id", "parentExists"], ["forwardGroupId", "parentGroupId"], ["isForwardGroupTemplate", "parentIsTemplate"], ["pendingDelete", "parentPendingDelete"]]), cols("m", [["id", "memberExists"], ["groupId", "memberGroupId"]]),
  ].join(", ");
  return (await queryRaw<Row>(
    `SELECT ${sel}, CASE WHEN g.${q("groupMode")} IN ('entry', 'exit') THEN 0 WHEN m.${q("memberType")} = 'host' AND m.${q("hostId")} = r.${q("hostId")} AND (g.${q("groupMode")} <> 'chain' OR m.${q("isEnabled")} = ?) AND COALESCE(r.${q("tunnelId")}, 0) = 0 THEN 1 WHEN g.${q("groupMode")} <> 'chain' AND m.${q("memberType")} = 'tunnel' AND m.${q("tunnelId")} = r.${q("tunnelId")} AND EXISTS (SELECT 1 FROM ${q("tunnels")} t WHERE t.${q("id")} = m.${q("tunnelId")} AND t.${q("entryHostId")} = r.${q("hostId")}) THEN 1 WHEN g.${q("groupMode")} = 'chain' AND COALESCE(r.${q("tunnelId")}, 0) = 0 AND m.${q("id")} = (SELECT fm.${q("id")} FROM ${q("forward_group_members")} fm WHERE fm.${q("groupId")} = g.${q("id")} AND fm.${q("isEnabled")} = ? ORDER BY fm.${q("priority")}, fm.${q("id")} LIMIT 1) AND EXISTS (SELECT 1 FROM ${q("forward_groups")} eg INNER JOIN ${q("forward_group_members")} em ON em.${q("groupId")} = eg.${q("id")} WHERE eg.${q("id")} = g.${q("entryGroupId")} AND eg.${q("groupMode")} = 'entry' AND em.${q("memberType")} = 'host' AND em.${q("hostId")} = r.${q("hostId")} AND em.${q("isEnabled")} = ?) THEN 1 ELSE 0 END AS ${q("topologyHostMatches")} FROM ${q("forward_rules")} r LEFT JOIN ${q("forward_groups")} g ON g.${q("id")} = r.${q("forwardGroupId")} LEFT JOIN ${q("forward_rules")} p ON p.${q("id")} = r.${q("forwardGroupRuleId")} LEFT JOIN ${q("forward_group_members")} m ON m.${q("id")} = r.${q("forwardGroupMemberId")} WHERE r.${q("id")} = ? LIMIT 1`,
    [boolValue(true), boolValue(true), boolValue(true), ruleId],
  ))[0];
}
async function refreshRetired(rule: any, reason: string) {
  const { pushAgentRefresh } = await import("./agentEvents"), hid = posId(rule?.hostId), tid = posId(rule?.tunnelId);
  if (hid > 0) pushAgentRefresh(hid, reason, { urgent: true });
  const db = tid > 0 ? await getDb() : null; if (!db) return;
  const [tunnel] = await db.select({ entryHostId: tunnels.entryHostId, exitHostId: tunnels.exitHostId }).from(tunnels).where(eq(tunnels.id, tid)).limit(1);
  for (const id of uniquePositiveIds([tunnel?.entryHostId, tunnel?.exitHostId])) pushAgentRefresh(id, `${reason}-tunnel`, { urgent: true });
}
async function retireRuleIf(ruleId: number, invalid: () => Promise<boolean>, source: string) {
  return withKeyedTaskLock(`rule:${ruleId}`, async () => {
    const preview = await getForwardRuleById(ruleId);
    if (!preview || rowBool((preview as any).pendingDelete) || !(await invalid())) return false;
    let before: any = null, claimed = false;
    await withDatabaseTransaction(async () => {
      const cur = await getForwardRuleById(ruleId); if (!cur || rowBool((cur as any).pendingDelete) || !(await invalid())) return;
      before = cur;
      if (rawAffectedRows(await executeRaw(`UPDATE ${q("forward_rules")} SET ${q("isEnabled")} = ?, ${q("isRunning")} = ?, ${q("pendingDelete")} = ?, ${q("updatedAt")} = ? WHERE ${q("id")} = ? AND ${q("pendingDelete")} = ? AND ${q("updatedAt")} = ?`, [boolValue(false), boolValue(true), boolValue(true), nowDate(), ruleId, boolValue(false), (cur as any).updatedAt])) <= 0) return;
      const db = await getDb(); if (!db) return;
      await db.delete(forwardRuleTunnelExits).where(eq(forwardRuleTunnelExits.ruleId, ruleId)); claimed = true;
    });
    if (!claimed || !before) return false;
    await recordConfigAuditEvent({ resourceType: "forward_rule", resourceId: ruleId, hostId: posId(before.hostId) || null, action: "delete", before, source });
    await refreshRetired(before, source); return true;
  });
}
async function repairOrphanChildren(hostId?: number) {
  const scoped = posId(hostId), hostSql = scoped > 0 ? ` AND (r.${q("hostId")} = ? OR p.${q("hostId")} = ?)` : "";
  const sel = `${cols("r", [["id", "ruleId"], ["hostId"], ["forwardGroupId", "groupId"], ["forwardGroupRuleId", "parentRuleId"], ["forwardGroupMemberId", "memberId"]])}, ${cols("p", [["forwardGroupId", "parentGroupId"]])}`;
  let repaired = 0, afterId = 0;
  while (true) {
    const rows = await queryRaw<Row>(`SELECT ${sel} FROM ${q("forward_rules")} r LEFT JOIN ${q("forward_rules")} p ON p.${q("id")} = r.${q("forwardGroupRuleId")} WHERE r.${q("id")} > ? AND r.${q("pendingDelete")} = ? AND r.${q("isForwardGroupTemplate")} = ? AND (r.${q("forwardGroupRuleId")} IS NOT NULL OR r.${q("forwardGroupMemberId")} IS NOT NULL)${hostSql} ORDER BY r.${q("id")} ASC LIMIT ${REPAIR_BATCH_SIZE}`, [afterId, boolValue(false), boolValue(false), ...(scoped > 0 ? [scoped, scoped] : [])]);
    if (!rows.length) break;
    for (const row of rows) {
      const rid = posId(row.ruleId); afterId = Math.max(afterId, rid); if (rid <= 0) continue;
      if (await withGroupLocks([row.groupId, row.parentGroupId], () => retireRuleIf(rid, async () => { const c = await managedChildIntegrity(rid); return isActiveChild(c) && !isValidChild(c); }, "forward-group-integrity-repair"))) repaired += 1;
    }
    if (rows.length < REPAIR_BATCH_SIZE) break;
  }
  return repaired;
}
async function legacyCandidates(afterId: number, hostId?: number) {
  const scoped = posId(hostId), hostSql = scoped > 0 ? ` AND (m.${q("hostId")} = ? OR r.${q("hostId")} = ?)` : "", params = [afterId, ...(scoped > 0 ? [scoped, scoped] : [])];
  if (!(await queryRaw(`SELECT m.${q("id")} AS ${q("memberId")} FROM ${q("forward_group_members")} m LEFT JOIN ${q("forward_rules")} r ON r.${q("id")} = m.${q("ruleId")} WHERE m.${q("id")} > ? AND m.${q("ruleId")} IS NOT NULL${hostSql} ORDER BY m.${q("id")} ASC LIMIT 1`, params)).length) return [];
  const sel = [
    cols("m", [["id", "memberId"], ["groupId", "memberGroupId"], ["hostId", "memberHostId"], ["memberType"], ["tunnelId", "memberTunnelId"], ["ruleId"]]),
    cols("g", [["id", "groupExists"], ["name", "groupName"], ["userId", "groupUserId"], ["forwardType", "groupForwardType"], ["protocol", "groupProtocol"], ["sourcePort", "groupSourcePort"], ["targetIp", "groupTargetIp"], ["targetPort", "groupTargetPort"]]),
    cols("t", [["id", "tunnelExists"], ["entryHostId", "tunnelEntryHostId"]]),
    cols("r", [["id", "ruleExists"], ["hostId", "ruleHostId"], ["name", "ruleName"], ["userId", "ruleUserId"], ["forwardType", "ruleForwardType"], ["protocol", "ruleProtocol"], ["gostMode", "ruleGostMode"], ["tunnelId", "ruleTunnelId"], ["sourcePort", "ruleSourcePort"], ["targetIp", "ruleTargetIp"], ["targetPort", "ruleTargetPort"], ["pendingDelete", "rulePendingDelete"], ["isForwardGroupTemplate", "ruleIsTemplate"], ["forwardGroupId", "ruleGroupId"], ["forwardGroupRuleId", "ruleParentId"], ["forwardGroupMemberId", "ruleMemberId"]]),
  ].join(", ");
  return queryRaw<Row>(`SELECT ${sel} FROM ${q("forward_group_members")} m LEFT JOIN ${q("forward_groups")} g ON g.${q("id")} = m.${q("groupId")} LEFT JOIN ${q("tunnels")} t ON t.${q("id")} = m.${q("tunnelId")} LEFT JOIN ${q("forward_rules")} r ON r.${q("id")} = m.${q("ruleId")} WHERE m.${q("id")} > ? AND m.${q("ruleId")} IS NOT NULL${hostSql} ORDER BY m.${q("id")} ASC LIMIT ${REPAIR_BATCH_SIZE}`, params);
}
const legacyIntegrity = async (mid: number, rid: number) => (await legacyCandidates(Math.max(0, mid - 1))).find((r) => posId(r.memberId) === mid && Number(r.ruleId) === rid);
async function repairLegacyRefs(hostId?: number) {
  let rules = 0, pointers = 0, afterId = 0;
  while (true) {
    const rows = await legacyCandidates(afterId, hostId); if (!rows.length) break;
    for (const row of rows) {
      const mid = posId(row.memberId), stored = Math.trunc(Number(row.ruleId)), rid = posId(stored);
      afterId = Math.max(afterId, mid); if (mid <= 0 || !Number.isFinite(stored)) continue;
      if (rid > 0 && isDefiniteLegacy(await legacyIntegrity(mid, stored)) && await retireRuleIf(rid, async () => isDefiniteLegacy(await legacyIntegrity(mid, stored)), "legacy-forward-group-member-repair")) rules += 1;
      if (rawAffectedRows(await executeRaw(`UPDATE ${q("forward_group_members")} SET ${q("ruleId")} = NULL, ${q("updatedAt")} = ? WHERE ${q("id")} = ? AND ${q("ruleId")} = ?`, [nowDate(), mid, stored])) > 0) pointers += 1;
    }
    if (rows.length < REPAIR_BATCH_SIZE) break;
  }
  return { rules, pointers };
}
export async function repairForwardGroupRuleIntegrity(hostId?: number): Promise<ForwardGroupRuleIntegrityRepair> {
  const orphanRules = await repairOrphanChildren(hostId), legacy = await repairLegacyRefs(hostId), scoped = posId(hostId) || undefined;
  const orphanTemplates = await markOrphanedForwardGroupTemplatesPendingDelete(scoped);
  await settlePendingForwardGroupTemplates(scoped);
  return { orphanRules, legacyRules: legacy.rules, legacyPointers: legacy.pointers, orphanTemplates };
}
