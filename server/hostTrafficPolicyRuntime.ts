import { getForwardGroups, scheduleForwardGroupFailover } from "./repositories/forwardGroupRepository";
import { getTunnels, getTunnelHopsByTunnelIds, getTunnelExitNodesByTunnelIds } from "./repositories/tunnelRepository";
import { getForwardGroupChildRules } from "./repositories/forwardRuleRepository";
import { pushAgentRefresh } from "./agentEvents";
import { invalidateAgentDesiredStateCache } from "./agentHeartbeatRoute";
import { clearTunnelRuntimeStatus } from "./tunnelRuntimeStatus";
import { displayQueries } from "./displayQueryCache";

export async function refreshHostTrafficPolicyRuntime(hostId: number) {
  const [groups, tunnels] = await Promise.all([getForwardGroups(), getTunnels()]);
  const affectedHosts = new Set<number>([hostId]), affectedTunnels = new Set<number>(), affectedGroups = new Set<number>();
  const tunnelIds = (tunnels as any[]).map((t) => Number(t.id));
  const [hops, exits] = await Promise.all([getTunnelHopsByTunnelIds(tunnelIds), getTunnelExitNodesByTunnelIds(tunnelIds)]);
  const groupByTunnel = (rows: any[]) => {
    const map = new Map<number, any[]>();
    for (const r of rows) { const id = Number(r.tunnelId); (map.get(id) || (map.set(id, []), map.get(id)!)).push(r); }
    return map;
  };
  const hopsByTunnel = groupByTunnel(hops as any[]), exitsByTunnel = groupByTunnel(exits as any[]);
  const topology = (tunnels as any[]).map((t) => {
    const th = hopsByTunnel.get(Number(t.id)) || [], te = exitsByTunnel.get(Number(t.id)) || [];
    return { tunnel: t, hostIds: [t.entryHostId, t.exitHostId, ...th.map((h: any) => h.hostId), ...te.map((e: any) => e.hostId)].map(Number) };
  });
  for (const { tunnel, hostIds } of topology) if (hostIds.includes(hostId)) affectedTunnels.add(Number(tunnel.id));
  for (const g of groups as any[]) {
    if (String(g?.groupMode || "") === "port") continue;
    if ((g.members || []).some((m: any) => Number(m.hostId) === hostId || affectedTunnels.has(Number(m.tunnelId)))) affectedGroups.add(Number(g.id));
  }
  for (const g of groups as any[]) if (String(g?.groupMode || "") !== "port" && affectedGroups.has(Number(g.entryGroupId))) affectedGroups.add(Number(g.id));
  for (const { tunnel, hostIds } of topology) {
    if (affectedTunnels.has(Number(tunnel.id)) || affectedGroups.has(Number(tunnel.entryGroupId)) || affectedGroups.has(Number(tunnel.exitGroupId))) {
      affectedTunnels.add(Number(tunnel.id));
      hostIds.forEach((id) => affectedHosts.add(id));
    }
  }
  for (const g of groups as any[]) {
    if (!affectedGroups.has(Number(g.id))) continue;
    for (const m of g.members || []) affectedHosts.add(Number(m.hostId));
    for (const r of await getForwardGroupChildRules(Number(g.id))) affectedHosts.add(Number(r.hostId));
  }
  for (const tid of affectedTunnels) if (tid > 0) clearTunnelRuntimeStatus(tid);
  displayQueries.invalidate();
  scheduleForwardGroupFailover([...affectedGroups]);
  for (const id of affectedHosts) if (id > 0) { invalidateAgentDesiredStateCache(id); pushAgentRefresh(id, "host-traffic-policy-changed", { urgent: true }); }
}
