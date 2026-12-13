import { buildLinkAvailabilityIndex, type LinkAvailabilityResult, type LinkAvailabilitySource, type LinkAvailabilityStatus } from "../shared/linkAvailability";
import { getForwardProtocolSettings, isTunnelProtocolEnabled } from "./forwardProtocolSettings";
import { getForwardGroups } from "./repositories/forwardGroupRepository";
import { getHostStatusRows } from "./repositories/hostRepository";
import { getLatestTunnelLatencies } from "./repositories/metricsRepository";
import { getTunnelExitNodesByTunnelIds, getTunnelHopsByTunnelIds, getTunnelsByIds } from "./repositories/tunnelRepository";

export type PublicLinkAvailabilitySummary = { status: LinkAvailabilityStatus; available: boolean; source: LinkAvailabilitySource; message: string; usableMemberIds?: number[] };
export type LinkAvailabilitySummaryIndex = { tunnelAvailabilityById: Map<number, LinkAvailabilityResult>; groupAvailabilityById: Map<number, LinkAvailabilityResult> };
const positiveIds = (vals: Iterable<unknown>) => Array.from(new Set(Array.from(vals).map(Number).filter((v) => Number.isInteger(v) && v > 0)));

export function publicLinkAvailabilitySummary(state: LinkAvailabilityResult | null | undefined, visibleMemberIds?: Iterable<number>): PublicLinkAvailabilitySummary | null {
  if (!state) return null;
  const vis = visibleMemberIds === undefined ? null : new Set(positiveIds(visibleMemberIds));
  const usableMemberIds = positiveIds(state.usableMemberIds).filter((id) => !vis || vis.has(id));
  return { status: state.status, available: state.available, source: state.source, message: state.message, ...(usableMemberIds.length ? { usableMemberIds } : {}) };
}
export const buildLinkAvailabilitySummaryIndex = (i: { hosts?: any[]; tunnels?: any[]; groups?: any[]; isTunnelSupported?: (tunnel: any) => boolean }): LinkAvailabilitySummaryIndex =>
  buildLinkAvailabilityIndex({ hosts: i.hosts || [], tunnels: i.tunnels || [], groups: i.groups || [], isTunnelSupported: i.isTunnelSupported });

export async function buildForwardGroupAvailabilitySummaryIndex(groups: any[], supportingGroups: any[] = []): Promise<LinkAvailabilitySummaryIndex> {
  let allGroups = Array.from(new Map([...groups, ...supportingGroups].map((g) => [Number(g.id), g])).values());
  const tunnelIds = positiveIds(allGroups.flatMap((g) => (g.members || []).filter((m: any) => m?.memberType === "tunnel").map((m: any) => m?.tunnelId)));
  if (!tunnelIds.length) return buildLinkAvailabilitySummaryIndex({ groups: allGroups });
  const tunnels = await getTunnelsByIds(tunnelIds) as any[];
  const [hops, exits, latestByTunnel, protocolSettings] = await Promise.all([getTunnelHopsByTunnelIds(tunnelIds), getTunnelExitNodesByTunnelIds(tunnelIds), getLatestTunnelLatencies(tunnelIds), getForwardProtocolSettings()]);
  const knownIds = new Set(allGroups.map((g) => Number(g.id))), epIds = positiveIds(tunnels.flatMap((t) => [t.entryGroupId, t.exitGroupId])).filter((id) => !knownIds.has(id));
  if (epIds.length) allGroups = Array.from(new Map([...allGroups, ...((await getForwardGroups(undefined, { includeRuntime: false, ids: epIds })) as any[])].map((g) => [Number(g.id), g])).values());
  const hopIdsByT = new Map<number, number[]>(), exitsByT = new Map<number, any[]>();
  for (const h of hops as any[]) { const id = Number(h.tunnelId); (hopIdsByT.get(id) || (hopIdsByT.set(id, []), hopIdsByT.get(id)!)).push(Number(h.hostId)); }
  for (const ex of exits as any[]) { const id = Number(ex.tunnelId); (exitsByT.get(id) || (exitsByT.set(id, []), exitsByT.get(id)!)).push(ex); }
  const hostIds = positiveIds([...tunnels.flatMap((t) => [t.entryHostId, t.exitHostId]), ...(hops as any[]).map((h) => h.hostId), ...(exits as any[]).map((e) => e.hostId), ...allGroups.flatMap((g) => (g.members || []).map((m: any) => m?.host?.id || m?.hostId))]);
  const hosts = await getHostStatusRows({ hostIds });
  const availabilityTunnels = tunnels.map((t) => {
    const latest = latestByTunnel.get(Number(t.id)), fb = typeof t.lastLatencyMs === "number" && Number.isFinite(t.lastLatencyMs) ? Number(t.lastLatencyMs) : null;
    return { ...t, hopHostIds: hopIdsByT.get(Number(t.id)) || [], loadBalanceExits: exitsByT.get(Number(t.id)) || [], latestLatencyMs: latest ? (latest.isTimeout ? null : latest.latencyMs) : fb, latestLatencyIsTimeout: latest ? latest.isTimeout : t.lastTestStatus === "failed" && fb === null, latestLatencyAt: latest?.recordedAt ?? t.lastTestAt ?? null };
  });
  return buildLinkAvailabilitySummaryIndex({ hosts, tunnels: availabilityTunnels, groups: allGroups, isTunnelSupported: (t) => isTunnelProtocolEnabled(protocolSettings, t) });
}
