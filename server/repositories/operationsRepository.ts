import net from "node:net";
import { getDatabaseKind, queryRaw } from "../dbRuntime";
import { quoteIdentifier as q } from "../dbCompat";
import { deleteExpiredHistoryRows } from "./historyRetention";
import { operationsDay } from "../../shared/operations";
import { nowSec, sqlPlaceholders, upsertCounterRows } from "./repositoryUtils";

export async function sourceAnalyticsEnabled() { return false; }
export const isOperationsSourceAnalyticsEnabled = sourceAnalyticsEnabled;

const upsertOps = (table: string, columns: string[], rows: any[][], keys: string[], add: string[]) =>
  upsertCounterRows({ table, columns, rows, keys, add, replace: columns.filter((c) => !keys.includes(c) && !add.includes(c)), batchSize: 50 });

export async function recordOperationsTrafficMultiHost(entries: Array<{ stat: any; userId: number; host: any }>, contexts: Map<number, any>) {
  if (!entries.length) return;
  const dayStart = operationsDay(Date.now() / 1000);
  const merged = new Map<string, any[]>();
  for (const { stat, userId, host } of entries) {
    const ctx = contexts.get(Number(stat.ruleId)), rule = ctx?.rule;
    const logicalRuleId = Number(rule?.forwardGroupRuleId || stat.ruleId);
    const resourceKey = rule?.forwardGroupId ? `group:${rule.forwardGroupId}` : rule?.tunnelId ? `tunnel:${rule.tunnelId}` : `host:${host.id}`;
    const row = [
      dayStart, Number(stat.ruleId), Number(host.id), userId, logicalRuleId, resourceKey,
      String(ctx?.logicalRuleName || rule?.name || "").trim().slice(0, 255), String(host.name || host.id).slice(0, 255),
      String(ctx?.group?.name || ctx?.tunnel?.name || host.name || resourceKey).slice(0, 255),
      Number(stat.bytesIn) || 0, Number(stat.bytesOut) || 0, Number(stat.connections) || 0,
    ];
    const key = `${row[1]}:${row[2]}:${row[3]}:${row[5]}`, prev = merged.get(key);
    if (prev) { prev[9] += row[9]; prev[10] += row[10]; prev[11] += row[11]; } else merged.set(key, row);
  }
  await upsertOps("operations_traffic_daily",
    ["dayStart", "ruleId", "hostId", "userId", "logicalRuleId", "resourceKey", "ruleName", "hostName", "resourceName", "bytesIn", "bytesOut", "connections"],
    [...merged.values()], ["dayStart", "ruleId", "hostId", "userId", "resourceKey"], ["bytesIn", "bytesOut", "connections"]);
}

export const recordOperationsTraffic = (items: any[], contexts: Map<number, any>, host: any) =>
  recordOperationsTrafficMultiHost(items.map(({ stat, userId }) => ({ stat, userId, host })), contexts);

export type SourceObservation = { ruleId: number; ip: string; bytesIn: number; bytesOut: number; accounting: boolean };

export function parseSourceObservations(value: unknown): SourceObservation[] {
  if (!Array.isArray(value)) return [];
  const merged = new Map<string, SourceObservation>();
  for (const r of value.slice(0, 1000)) {
    const ip = String(r?.ip || "").replace(/^::ffff:/i, "").toLowerCase();
    if (!net.isIP(ip) || !Number.isSafeInteger(r?.ruleId) || r.ruleId <= 0
      || !Number.isSafeInteger(r.bytesIn) || r.bytesIn < 0 || !Number.isSafeInteger(r.bytesOut) || r.bytesOut < 0 || typeof r.accounting !== "boolean") continue;
    const key = `${r.ruleId}:${ip}`, prev = merged.get(key);
    if (prev) {
      prev.bytesIn = Math.min(Number.MAX_SAFE_INTEGER, prev.bytesIn + r.bytesIn);
      prev.bytesOut = Math.min(Number.MAX_SAFE_INTEGER, prev.bytesOut + r.bytesOut);
      prev.accounting &&= r.accounting;
    } else merged.set(key, { ruleId: r.ruleId, ip, bytesIn: r.bytesIn, bytesOut: r.bytesOut, accounting: r.accounting });
  }
  return [...merged.values()];
}

export async function recordOperationsSources(host: any, value: unknown, contexts: Map<number, any>, entryHosts: Map<number, Set<number>>, status: unknown, sampledAt?: unknown) {
  if (!await sourceAnalyticsEnabled()) return;
  const recv = nowSec(), now = Number(sampledAt);
  if (!Number.isSafeInteger(now) || now < operationsDay(recv) - 29 * 86400 || now > recv + 300) return;
  const dayStart = operationsDay(now);
  let rows = parseSourceObservations(value).filter((r) => {
    const rule = contexts.get(r.ruleId)?.rule;
    return rule && rule.isEnabled && !rule.pendingDelete && !rule.isForwardGroupTemplate
      && (rule.tunnelId ? entryHosts.get(Number(rule.tunnelId))?.has(Number(host.id)) : Number(rule.hostId) === Number(host.id));
  }).map((r) => {
    const rule = contexts.get(r.ruleId).rule;
    return [dayStart, r.ruleId, Number(host.id), r.ip, Number(rule.userId), Number(rule.forwardGroupRuleId || r.ruleId),
      r.accounting ? r.bytesIn : 0, r.accounting ? r.bytesOut : 0, r.accounting ? 0 : 1, r.accounting ? 1 : 0, now];
  });
  const count = rows.length ? await queryRaw<any>(`SELECT COUNT(*) AS ${q("count")} FROM ${q("operations_source_daily")} WHERE ${q("hostId")} = ? AND ${q("dayStart")} = ?`, [host.id, dayStart]) : [];
  let avail = Math.max(0, 5000 - Number(count[0]?.count || 0)), capped = false;
  if (rows.length > avail) {
    const ex = new Set((await queryRaw<any>(`SELECT ${q("ruleId")}, ${q("ip")} FROM ${q("operations_source_daily")} WHERE ${q("hostId")} = ? AND ${q("dayStart")} = ? LIMIT 5000`, [host.id, dayStart])).map((r) => `${r.ruleId}:${r.ip}`));
    rows = rows.filter((r) => ex.has(`${r[1]}:${r[3]}`) || (avail > 0 ? (avail--, true) : (capped = true, false)));
  }
  await upsertOps("operations_source_daily", ["dayStart", "ruleId", "hostId", "ip", "userId", "logicalRuleId", "bytesIn", "bytesOut", "unknownSamples", "knownSamples", "lastSeen"], rows, ["dayStart", "ruleId", "hostId", "ip"], ["bytesIn", "bytesOut", "unknownSamples", "knownSamples"]);
  if (typeof status === "string" && ["sampled", "unavailable", "limited", "disabled", "no_rules"].includes(status)) {
    await upsertOps("operations_source_status", ["hostId", "status", "lastSeen"], [[host.id, capped ? "limited" : status, now]], ["hostId"], []);
  }
}

export async function getOperationsOverview(start: number, end: number, userId?: number) {
  const scoped = userId !== undefined, uWhere = scoped ? ` AND ${q("userId")} = ?` : "";
  const where = `${q("dayStart")} >= ? AND ${q("dayStart")} < ?${uWhere}`, params = scoped ? [start, end, userId] : [start, end];
  const hostScopeSql = scoped
    ? `SELECT ${q("hostId")} FROM ${q("forward_rules")} WHERE ${q("userId")} = ? UNION SELECT ${q("hostId")} FROM ${q("operations_traffic_daily")} WHERE ${q("userId")} = ? AND ${q("dayStart")} >= ? AND ${q("dayStart")} < ? UNION SELECT ${q("hostId")} FROM ${q("operations_source_daily")} WHERE ${q("userId")} = ? AND ${q("dayStart")} >= ? AND ${q("dayStart")} < ?`
    : "";
  const isMysql = getDatabaseKind() === "mysql";
  const gKey = isMysql ? `CONCAT('group:', e.${q("groupId")})` : `('group:' || CAST(e.${q("groupId")} AS TEXT))`;
  const evScope = scoped
    ? ` AND (EXISTS (SELECT 1 FROM ${q("forward_rules")} r WHERE r.${q("forwardGroupId")} = e.${q("groupId")} AND r.${q("userId")} = ?) OR EXISTS (SELECT 1 FROM ${q("operations_traffic_daily")} d WHERE d.${q("resourceKey")} = ${gKey} AND d.${q("userId")} = ? AND d.${q("dayStart")} >= ? AND d.${q("dayStart")} < ?))`
    : "";
  const sums = `SUM(${q("bytesIn")}) AS ${q("bytesIn")}, SUM(${q("bytesOut")}) AS ${q("bytesOut")}, SUM(${q("connections")}) AS ${q("connections")}`;
  const ranks = (id: string, name: string) => queryRaw<any>(`SELECT ${q(id)} AS ${q("id")}, MAX(${q(name)}) AS ${q("name")}, ${sums} FROM ${q("operations_traffic_daily")} WHERE ${where} GROUP BY ${q(id)} ORDER BY SUM(${q("bytesIn")} + ${q("bytesOut")}) DESC LIMIT 20`, params);
  const [trend, rules, hosts, resources, users, current, coverage, events] = await Promise.all([
    queryRaw<any>(`SELECT ${q("dayStart")}, ${sums} FROM ${q("operations_traffic_daily")} WHERE ${where} GROUP BY ${q("dayStart")} ORDER BY ${q("dayStart")}`, params),
    queryRaw<any>(`SELECT ${q("logicalRuleId")} AS ${q("id")}, MAX(CASE WHEN TRIM(${q("ruleName")}) = CAST(${q("ruleId")} AS ${isMysql ? "CHAR" : "TEXT"}) THEN '' ELSE ${q("ruleName")} END) AS ${q("name")}, ${sums} FROM ${q("operations_traffic_daily")} WHERE ${where} GROUP BY ${q("logicalRuleId")} ORDER BY SUM(${q("bytesIn")} + ${q("bytesOut")}) DESC LIMIT 20`, params),
    ranks("hostId", "hostName"), ranks("resourceKey", "resourceName"),
    queryRaw<any>(`SELECT d.${q("userId")} AS ${q("id")}, MAX(u.${q("username")}) AS ${q("name")}, SUM(d.${q("bytesIn")}) AS ${q("bytesIn")}, SUM(d.${q("bytesOut")}) AS ${q("bytesOut")} FROM ${q("operations_traffic_daily")} d LEFT JOIN ${q("users")} u ON u.${q("id")} = d.${q("userId")} WHERE d.${q("dayStart")} >= ? AND d.${q("dayStart")} < ?${scoped ? ` AND d.${q("userId")} = ?` : ""} GROUP BY d.${q("userId")} ORDER BY SUM(d.${q("bytesIn")} + d.${q("bytesOut")}) DESC LIMIT 20`, params),
    queryRaw<any>(`SELECT ${q("isOnline")}, COUNT(*) AS ${q("count")} FROM ${q("hosts")}${scoped ? ` WHERE ${q("id")} IN (${hostScopeSql})` : ""} GROUP BY ${q("isOnline")}`, scoped ? [userId, userId, start, end, userId, start, end] : []),
    queryRaw<any>(`SELECT MIN(${q("dayStart")}) AS ${q("since")} FROM ${q("operations_traffic_daily")}${scoped ? ` WHERE ${q("userId")} = ?` : ""}`, scoped ? [userId] : []),
    queryRaw<any>(`SELECT e.${q("id")}, e.${q("groupId")}, e.${q("type")}, e.${q("message")}, e.${q("createdAt")} FROM ${q("forward_group_events")} e WHERE e.${q("createdAt")} >= ? AND e.${q("createdAt")} < ?${evScope} ORDER BY e.${q("createdAt")} DESC LIMIT 50`, scoped ? [start, end, userId, userId, start, end] : [start, end]),
  ]);
  if (rules.length) {
    const names = await queryRaw<any>(`SELECT ${q("id")}, ${q("name")} FROM ${q("forward_rules")} WHERE ${q("id")} IN (${sqlPlaceholders(rules.length)})${uWhere}`, [...rules.map((r) => r.id), ...(scoped ? [userId] : [])]);
    const byId = new Map(names.map((r) => [Number(r.id), String(r.name || "").trim()]));
    for (const r of rules) r.name = byId.get(Number(r.id)) || r.name || "";
  }
  if (resources.length) {
    const groupIds = resources.map((r) => /^group:(\d+)$/.exec(String(r.id || ""))?.[1]).filter(Boolean).map(Number);
    const tunnelIds = resources.map((r) => /^tunnel:(\d+)$/.exec(String(r.id || ""))?.[1]).filter(Boolean).map(Number);
    const [gRows, tRows] = await Promise.all([
      groupIds.length ? queryRaw<any>(`SELECT ${q("id")}, ${q("name")} FROM ${q("forward_groups")} WHERE ${q("id")} IN (${sqlPlaceholders(groupIds.length)})`, groupIds) : [],
      tunnelIds.length ? queryRaw<any>(`SELECT ${q("id")}, ${q("name")} FROM ${q("tunnels")} WHERE ${q("id")} IN (${sqlPlaceholders(tunnelIds.length)})`, tunnelIds) : [],
    ]);
    const gMap = new Map(gRows.map((g) => [`group:${Number(g.id)}`, String(g.name || "").trim()]));
    const tMap = new Map(tRows.map((t) => [`tunnel:${Number(t.id)}`, String(t.name || "").trim()]));
    for (const r of resources) {
      const k = String(r.id || "");
      r.name = gMap.get(k) || tMap.get(k) || r.name || "";
    }
  }
  return { trend, rules, hosts, resources, users, current, since: coverage[0]?.since ?? null, events, availability: [] as any[] };
}

export async function cleanOperationsHistory() {
  const cutoff = operationsDay(Date.now() / 1000) - 29 * 86400;
  await deleteExpiredHistoryRows("operations_traffic_daily", "dayStart", cutoff);
  await deleteExpiredHistoryRows("operations_source_daily", "dayStart", cutoff);
  await deleteExpiredHistoryRows("operations_source_status", "lastSeen", cutoff);
  await deleteExpiredHistoryRows("operations_ip_geo", "expiresAt", nowSec());
}
