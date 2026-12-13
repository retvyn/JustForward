import { afterDatabaseCommit, executeRaw, queryRaw, rawAffectedRows } from "./dbRuntime";
import { boolLiteral, quoteIdentifier as q } from "./dbCompat";
import { appendPanelLog } from "./_core/panelLogger";
import { hostTrafficExcluded } from "../shared/hostTrafficPolicy";
import { touchTopology } from "./repositories/repositoryUtils";

export async function getTrafficExcludedHostIds() {
  const rows = await queryRaw<any>(`SELECT ${q("id")}, ${q("trafficLimit")}, ${q("trafficFailoverEnabled")}, ${q("trafficFailoverExcluded")} FROM ${q("hosts")} WHERE ${q("trafficFailoverExcluded")} = ${boolLiteral(true)}`);
  return new Set(rows.filter(hostTrafficExcluded).map((h) => Number(h.id)));
}

export async function reconcileHostTrafficPolicy(hostId: number) {
  const rows = await queryRaw<any>(`SELECT h.${q("id")} FROM ${q("hosts")} h WHERE h.${q("id")} = ? AND (h.${q("trafficFailoverEnabled")} = ${boolLiteral(true)} OR h.${q("trafficFailoverExcluded")} = ${boolLiteral(true)})`, [hostId]);
  if (!rows[0]) return false;
  const h = (n: string) => `${q("hosts")}.${q(n)}`, ti = `t.${q("bytesIn")}`, to = `t.${q("bytesOut")}`;
  const usage = `COALESCE((SELECT CASE WHEN ${h("trafficMeasureMode")} = 'outbound' THEN ${to} WHEN ${h("trafficMeasureMode")} = 'max' THEN CASE WHEN ${ti} > ${to} THEN ${ti} ELSE ${to} END ELSE ${ti} + ${to} END FROM ${q("host_traffic_counters")} t WHERE t.${q("hostId")} = ${h("id")}), 0)`;
  const reached = `CASE WHEN ${h("trafficFailoverThresholdPercent")} >= 100 THEN (${usage} >= ${h("trafficLimit")}) ELSE (${usage} >= ${h("trafficLimit")} * 1.0 * ${h("trafficFailoverThresholdPercent")} / 100) END`;
  const decision = `CASE WHEN ${h("trafficFailoverEnabled")} = ${boolLiteral(true)} AND ${h("trafficLimit")} > 0 AND ${reached} THEN ${boolLiteral(true)} ELSE ${boolLiteral(false)} END`;
  const res = await executeRaw(`UPDATE ${q("hosts")} SET ${q("trafficFailoverExcluded")} = ${decision} WHERE ${q("id")} = ? AND ${q("trafficFailoverExcluded")} <> (${decision})`, [hostId]);
  if (!rawAffectedRows(res)) return false;
  touchTopology(hostId);
  await afterDatabaseCommit(async () => {
    try {
      const cur = await queryRaw<any>(`SELECT * FROM ${q("hosts")} WHERE ${q("id")} = ?`, [hostId]);
      appendPanelLog("info", `[HostTrafficPolicy] host=${hostId} tunnelParticipation=${hostTrafficExcluded(cur[0]) ? "excluded" : "restored"} threshold=${cur[0]?.trafficFailoverThresholdPercent ?? 100}%`);
      const { refreshHostTrafficPolicyRuntime } = await import("./hostTrafficPolicyRuntime");
      await refreshHostTrafficPolicyRuntime(hostId);
    } catch (err) {
      appendPanelLog("warn", `[HostTrafficPolicy] runtime refresh failed host=${hostId}: ${err instanceof Error ? err.message : String(err)}`);
    }
  });
  return true;
}
