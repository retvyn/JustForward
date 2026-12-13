import { and, eq, inArray, sql } from "drizzle-orm";
import { forwardGroups, forwardRules, hosts, tunnels } from "../../drizzle/schema";
import { getDb } from "../dbRuntime";
import { sqlCountAll } from "../dbCompat";
import { getTotalTraffic, getTrafficSummaryByRule } from "./metricsRepository";
import { chunkedQuery, clampPositiveInt, epochSeconds, sqlBool, uniquePositiveIds } from "./repositoryUtils";
import { resolveDashboardTrafficRuleIdentity } from "../dashboardTrafficIdentity";
import { HOST_ONLINE_TTL_MS } from "../hostHeartbeatPolicy";

type BreakdownItem = { id: number; name: string; bytesIn: number; bytesOut: number; totalBytes: number };
type Bucket = "tunnelRules" | "portRules" | "forwardGroupRules";

const hostOnlineSelect = () => ({
  totalHosts: sqlCountAll(),
  onlineHosts: sql<number>`COALESCE(SUM(CASE WHEN ${hosts.isOnline} = ${sqlBool(true)} AND ${hosts.lastHeartbeat} >= ${epochSeconds(new Date(Date.now() - HOST_ONLINE_TTL_MS))} THEN 1 ELSE 0 END), 0)`,
});

export async function getDashboardStats(userId?: number, opts: { includeTraffic?: boolean } = {}) {
  const db = await getDb();
  if (!db) return { totalHosts: 0, onlineHosts: 0, totalRules: 0, activeRules: 0, totalTrafficIn: 0, totalTrafficOut: 0 };
  const ruleConds = [eq(forwardRules.pendingDelete, false), sql`${forwardRules.forwardGroupRuleId} IS NULL`, ...(userId ? [eq(forwardRules.userId, userId)] : [])];
  const [hostRows, ruleRows, traffic] = await Promise.all([
    db.select(hostOnlineSelect()).from(hosts).where((userId ? eq(hosts.userId, userId) : undefined) as any),
    db.select({ totalRules: sqlCountAll(), activeRules: sql<number>`SUM(CASE WHEN ${forwardRules.isEnabled} = ${sqlBool(true)} THEN 1 ELSE 0 END)` }).from(forwardRules).where(and(...ruleConds)),
    opts.includeTraffic === false ? Promise.resolve({ totalIn: 0, totalOut: 0 }) : getTotalTraffic(userId),
  ]);
  return {
    totalHosts: Number(hostRows[0]?.totalHosts) || 0, onlineHosts: Number(hostRows[0]?.onlineHosts) || 0,
    totalRules: Number(ruleRows[0]?.totalRules) || 0, activeRules: Number(ruleRows[0]?.activeRules) || 0,
    totalTrafficIn: traffic.totalIn, totalTrafficOut: traffic.totalOut,
  };
}

export async function getAdminQuickStartStats() {
  const db = await getDb();
  if (!db) return { totalHosts: 0, onlineHosts: 0, totalTunnels: 0, totalForwardGroups: 0, totalRules: 0 };
  const [hostRows, tunnelRows, groupRows, ruleRows] = await Promise.all([
    db.select(hostOnlineSelect()).from(hosts),
    db.select({ n: sqlCountAll() }).from(tunnels),
    db.select({ n: sqlCountAll() }).from(forwardGroups),
    db.select({ n: sqlCountAll() }).from(forwardRules).where(and(eq(forwardRules.pendingDelete, false), sql`${forwardRules.forwardGroupRuleId} IS NULL`)),
  ]);
  return {
    totalHosts: Number(hostRows[0]?.totalHosts) || 0, onlineHosts: Number(hostRows[0]?.onlineHosts) || 0,
    totalTunnels: Number(tunnelRows[0]?.n) || 0, totalForwardGroups: Number(groupRows[0]?.n) || 0, totalRules: Number(ruleRows[0]?.n) || 0,
  };
}

export async function getDashboardTrafficBreakdown(opts: { userId?: number; since?: Date; limit?: number } = {}) {
  const empty = () => ({ tunnelRules: [] as BreakdownItem[], portRules: [] as BreakdownItem[], forwardGroupRules: [] as BreakdownItem[] });
  const db = await getDb();
  if (!db) return empty();
  const limit = clampPositiveInt(opts.limit, 30, 100);
  const since = opts.since ?? new Date(Date.now() - 86_400_000);
  const summaries = await getTrafficSummaryByRule({ userId: opts.userId, since, includeLatency: false }) as Array<{ ruleId: number; hostId: number; bytesIn: number; bytesOut: number }>;
  if (!summaries.length) return empty();

  const ruleRows = await chunkedQuery(uniquePositiveIds(summaries.map((s) => s.ruleId)), (chunk) => db.select({
    id: forwardRules.id, name: forwardRules.name, forwardType: forwardRules.forwardType, tunnelId: forwardRules.tunnelId,
    forwardGroupId: forwardRules.forwardGroupId, forwardGroupRuleId: forwardRules.forwardGroupRuleId,
    forwardGroupMemberId: forwardRules.forwardGroupMemberId, forwardGroupMode: forwardGroups.groupMode,
    isForwardGroupTemplate: forwardRules.isForwardGroupTemplate,
  }).from(forwardRules).leftJoin(forwardGroups, eq(forwardGroups.id, forwardRules.forwardGroupId)).where(inArray(forwardRules.id, chunk)));

  const tplRows = await chunkedQuery(uniquePositiveIds(ruleRows.map((r: any) => r.forwardGroupRuleId)), (chunk) =>
    db.select({ id: forwardRules.id, name: forwardRules.name }).from(forwardRules).where(inArray(forwardRules.id, chunk)));
  const tplNames = new Map<number, string>(tplRows.map((r: any) => [Number(r.id), String(r.name || "").trim()]));
  const meta = new Map<number, { trafficId: number; name: string; bucket: Bucket }>();
  for (const r of ruleRows as any[]) {
    const id = resolveDashboardTrafficRuleIdentity(r.id, r, tplNames);
    const isGrp = !!r.isForwardGroupTemplate || !!r.forwardGroupId || !!r.forwardGroupRuleId || !!r.forwardGroupMemberId;
    const bucket: Bucket = isGrp ? (String(r.forwardGroupMode || "") === "port" ? "portRules" : "forwardGroupRules") : (r.tunnelId ? "tunnelRules" : "portRules");
    meta.set(Number(r.id), { trafficId: id.id, name: id.name, bucket });
  }

  const buckets: Record<Bucket, Map<number, BreakdownItem>> = { tunnelRules: new Map(), portRules: new Map(), forwardGroupRules: new Map() };
  for (const s of summaries) {
    const ruleId = Number(s.ruleId), m = meta.get(ruleId), bIn = Number(s.bytesIn) || 0, bOut = Number(s.bytesOut) || 0, tot = bIn + bOut;
    const id = m?.trafficId || ruleId;
    if (!id || tot <= 0) continue;
    const map = buckets[m?.bucket || "portRules"], prev = map.get(id);
    if (prev) { prev.bytesIn += bIn; prev.bytesOut += bOut; prev.totalBytes += tot; }
    else map.set(id, { id, name: m?.name || `规则 #${ruleId}`, bytesIn: bIn, bytesOut: bOut, totalBytes: tot });
  }
  const top = (m: Map<number, BreakdownItem>) => Array.from(m.values()).sort((a, b) => b.totalBytes - a.totalBytes).slice(0, limit);
  return { tunnelRules: top(buckets.tunnelRules), portRules: top(buckets.portRules), forwardGroupRules: top(buckets.forwardGroupRules) };
}
