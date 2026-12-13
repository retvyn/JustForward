import * as db from "./db";
import { afterDatabaseCommit } from "./dbRuntime";
import { pushAgentRefresh } from "./agentEvents";
import { invalidateAgentDesiredStateCache } from "./agentHeartbeatRoute";
import { clearTunnelRuntimeStatus } from "./tunnelRuntimeStatus";

export async function resolveEnabledTunnelEntryHostIds(tunnel: any): Promise<Set<number>> {
  const ids = new Set<number>(), primary = Number(tunnel?.entryHostId || 0), egId = Number(tunnel?.entryGroupId || 0);
  if (Number.isFinite(primary) && primary > 0) ids.add(primary);
  if (egId > 0) {
    const group = await db.getForwardGroupById(egId) as any;
    if (group?.isEnabled && String(group.groupMode || "") === "entry") {
      for (const m of group.members || []) if (m?.isEnabled !== false && m?.memberType === "host" && Number(m.hostId || 0) > 0) ids.add(Number(m.hostId));
    }
  }
  return ids;
}

export async function refreshUserRuleAgents(userId: number, reason: string) {
  const rules = await db.getForwardRulesForUserSync(userId), hostIds = new Set<number>(), tunnelIds = new Set<number>();
  for (const r of rules as any[]) { if (r.hostId) hostIds.add(Number(r.hostId)); if (r.tunnelId) tunnelIds.add(Number(r.tunnelId)); }
  for (const tid of tunnelIds) {
    const t = await db.getTunnelById(tid);
    if (!t) continue;
    await db.updateTunnel(tid, { isRunning: false } as any);
    for (const hid of await resolveEnabledTunnelEntryHostIds(t)) hostIds.add(hid);
    if (Number(t.exitHostId) > 0) hostIds.add(Number(t.exitHostId));
    for (const row of [...(await db.getTunnelHops(tid)), ...(await db.getTunnelExitNodes(tid))]) if (Number((row as any)?.hostId) > 0) hostIds.add(Number((row as any).hostId));
  }
  await afterDatabaseCommit(() => {
    for (const tid of tunnelIds) clearTunnelRuntimeStatus(tid);
    for (const hid of hostIds) if (hid > 0) { invalidateAgentDesiredStateCache(hid); pushAgentRefresh(hid, reason, { urgent: true }); }
  });
}
