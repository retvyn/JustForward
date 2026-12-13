import * as db from "./db";
import { pushAgentRefresh } from "./agentEvents";
import * as hopRepo from "./repositories/tunnelRepository";
import { clearTunnelRuntimeStatusForHost } from "./tunnelRuntimeStatus";

export const hostUsesAutomaticIngress = (hostLike: any) => !String(hostLike?.entryIp || "").trim();

export async function refreshAgentsAffectedByHostAddress(hostId: number, reason: string) {
  const affected = new Set<number>(), id = Number(hostId);
  const add = (v: unknown) => { const n = Number(v || 0); if (Number.isFinite(n) && n > 0) affected.add(n); };
  add(id);
  const tunnels = await db.getTunnelsByHost(id);
  await Promise.all((tunnels as any[]).map(async (t: any) => {
    add(t?.entryHostId); add(t?.exitHostId);
    if (Number(t.entryGroupId) > 0) {
      const g = await db.getForwardGroupById(Number(t.entryGroupId));
      for (const m of (g as any)?.members || []) if (m.isEnabled === true || Number(m.isEnabled) === 1) add(m.hostId);
    }
    const [hops, exits] = await Promise.all([hopRepo.getTunnelHops(Number(t?.id || 0)), hopRepo.getTunnelExitNodes(Number(t?.id || 0))]);
    for (const h of hops || []) add((h as any)?.hostId);
    for (const ex of exits || []) add((ex as any)?.hostId);
  }));
  for (const hid of affected) pushAgentRefresh(hid, reason, { urgent: true });
}

export async function refreshHostAddressRuntime(hostId: number, previousHost: any, reason: string) {
  await db.syncForwardChainsForHost(hostId, previousHost);
  await db.syncTunnelsForHostAddress(hostId, previousHost);
  await db.resetAgentRuntimeStateForHost(hostId);
  clearTunnelRuntimeStatusForHost(hostId);
  await refreshAgentsAffectedByHostAddress(hostId, reason);
}

export async function handleHostAddressChanged(hostId: number, _currentHost: any, previousHost: any, reason: string, options: { forceRuntimeRefresh?: boolean; retryDdnsFailures?: boolean } = {}) {
  if (options.forceRuntimeRefresh || hostUsesAutomaticIngress(previousHost)) await refreshHostAddressRuntime(hostId, previousHost, reason);
}
