import { boolLiteral, quoteIdentifier as q } from "../dbCompat";

export function trafficOwnerRuleIdsSql(userId: number) {
  return {
    sql: `SELECT own.${q("id")} FROM ${q("forward_rules")} own
      LEFT JOIN ${q("forward_rules")} op ON op.${q("id")} = own.${q("forwardGroupRuleId")}
        AND op.${q("forwardGroupId")} = own.${q("forwardGroupId")} AND op.${q("isForwardGroupTemplate")} = ${boolLiteral(true)}
      WHERE own.${q("userId")} = ? AND (op.${q("id")} IS NULL OR op.${q("userId")} = ?)
      UNION
      SELECT ch.${q("id")} FROM ${q("forward_rules")} rt CROSS JOIN ${q("forward_rules")} ch
      WHERE rt.${q("userId")} = ? AND ch.${q("forwardGroupRuleId")} = rt.${q("id")}
        AND ch.${q("forwardGroupId")} = rt.${q("forwardGroupId")} AND ch.${q("forwardGroupRuleId")} IS NOT NULL
        AND rt.${q("isForwardGroupTemplate")} = ${boolLiteral(true)}`,
    params: [userId, userId, userId],
  };
}

export function scopedTrafficSource(table: string, alias: string, userId?: number, storedOwner = false) {
  if (!userId) return { sql: `${q(table)} ${alias}`, params: [] as number[] };
  const owned = trafficOwnerRuleIdsSql(userId);
  const hist = storedOwner
    ? ` UNION ALL SELECT h.* FROM ${q(table)} h WHERE h.${q("userId")} = ? AND NOT EXISTS (SELECT 1 FROM ${q("forward_rules")} cr WHERE cr.${q("id")} = h.${q("ruleId")})`
    : "";
  return {
    sql: `(SELECT sc.* FROM ${q(table)} sc WHERE sc.${q("ruleId")} IN (${owned.sql})${hist}) ${alias}`,
    params: [...owned.params, ...(storedOwner ? [userId] : [])],
  };
}
