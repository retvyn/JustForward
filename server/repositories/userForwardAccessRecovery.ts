import { and, eq, inArray } from "drizzle-orm";
import { forwardGroupMembers, forwardGroups, forwardRules } from "../../drizzle/schema";
import { pushAgentRefresh } from "../agentEvents";
import { afterDatabaseCommit, getDb, nowDate } from "../dbRuntime";
import { keyedTaskDepth, trafficBillingUserLockKey, withKeyedTaskLock } from "../keyedTaskLock";
import { getForwardRulesForUserSync } from "./forwardRuleRepository";
import { runForwardGroupFailover, syncForwardGroupRules } from "./forwardGroupRepository";
import { getTunnelById, getTunnelExitNodes, getTunnelHops, updateTunnel } from "./tunnelRepository";
import { getUserById, type ForwardAccessPauseReason } from "./userRepository";
import { inChunks, rowBool, touchTopology, uniquePositiveIds } from "./repositoryUtils";

type GroupState = { isEnabled: boolean; groupMode: string; entryGroupId: number | null };
export type UserForwardRuleRecoveryResult = { clearedRuleIds: number[]; enabledRuleIds: number[]; refreshedHostIds: number[] };

const queuedUsers = new Set<number>();
const allowsRecovery = (u: any) => !!u && rowBool(u.accountEnabled) && rowBool(u.canAddRules) && !(String(u.forwardAccessPauseReason || "").trim() as ForwardAccessPauseReason);
const addPos = (set: Set<number>, v: unknown) => { const n = Number(v || 0); if (n > 0) set.add(n); };

async function groupState(groupId: number, cache: Map<number, GroupState | null>) {
  if (cache.has(groupId)) return cache.get(groupId) ?? null;
  const db = groupId > 0 ? await getDb() : null;
  if (!db) return null;
  const row = (await db.select({ isEnabled: forwardGroups.isEnabled, groupMode: forwardGroups.groupMode, entryGroupId: forwardGroups.entryGroupId }).from(forwardGroups).where(eq(forwardGroups.id, groupId)).limit(1))[0] as any;
  const state = row ? { isEnabled: rowBool(row.isEnabled), groupMode: String(row.groupMode || "").toLowerCase(), entryGroupId: Number(row.entryGroupId || 0) || null } : null;
  cache.set(groupId, state);
  return state;
}

async function groupAllows(groupId: number, cache: Map<number, GroupState | null>, expected?: "entry" | "exit"): Promise<boolean> {
  const g = await groupState(groupId, cache);
  if (!g?.isEnabled || (expected && g.groupMode !== expected)) return false;
  return g.groupMode !== "chain" || !g.entryGroupId ? true : groupAllows(g.entryGroupId, cache, "entry");
}

async function ruleControlState(rule: any, cache: Map<number, GroupState | null>) {
  let blockedByGroup = rowBool(rule.disabledByGroup), blockedByTunnel = rowBool(rule.disabledByTunnel);
  const gid = Number(rule.forwardGroupId || 0), tid = Number(rule.tunnelId || 0);
  if (gid > 0 && !(await groupAllows(gid, cache))) blockedByGroup = true;
  if (tid > 0) {
    const t = await getTunnelById(tid) as any;
    if (!t || !rowBool(t.isEnabled) || rowBool(t.disabledByGroup)
      || (Number(t.entryGroupId || 0) > 0 && !(await groupAllows(Number(t.entryGroupId), cache, "entry")))
      || (Number(t.exitGroupId || 0) > 0 && !(await groupAllows(Number(t.exitGroupId), cache, "exit")))) blockedByTunnel = true;
  }
  return { blockedByGroup, blockedByTunnel, canEnable: !blockedByGroup && !blockedByTunnel && !String(rule.protocolBlockReason || "").trim() };
}

export async function getUserForwardRuleIdsDisabledByAccess(userId: number) {
  const db = userId > 0 ? await getDb() : null;
  if (!db) return [];
  const rows = await db.select({ id: forwardRules.id }).from(forwardRules).where(and(eq(forwardRules.userId, userId), eq(forwardRules.disabledByUser, true), eq(forwardRules.pendingDelete, false)));
  return uniquePositiveIds((rows as any[]).map((r) => r.id));
}

export async function restoreUserForwardRulesAfterAccessRecovery(userId: number): Promise<UserForwardRuleRecoveryResult> {
  const empty: UserForwardRuleRecoveryResult = { clearedRuleIds: [], enabledRuleIds: [], refreshedHostIds: [] };
  const db = userId > 0 ? await getDb() : null;
  if (!db || !allowsRecovery(await getUserById(userId))) return empty;
  const pausedFilter = and(eq(forwardRules.userId, userId), eq(forwardRules.disabledByUser, true), eq(forwardRules.pendingDelete, false));
  const pausedRules = await db.select().from(forwardRules).where(pausedFilter) as any[];
  if (!pausedRules.length) return empty;
  const clearedRuleIds = uniquePositiveIds(pausedRules.map((r) => r.id));
  const rollbackIfRevoked = async () => {
    if (allowsRecovery(await getUserById(userId))) return false;
    const now = nowDate();
    for (const chunk of inChunks(clearedRuleIds, 400)) {
      await db.update(forwardRules).set({ isEnabled: false, isRunning: false, disabledByUser: true, updatedAt: now } as any).where(inArray(forwardRules.id, chunk));
    }
    touchTopology();
    return true;
  };
  await db.update(forwardRules).set({ disabledByUser: false, isRunning: false, updatedAt: nowDate() } as any).where(pausedFilter);
  const groupCache = new Map<number, GroupState | null>(), enabledRuleIds: number[] = [], affectedGroups = new Set<number>();
  for (const r of pausedRules) {
    addPos(affectedGroups, r.forwardGroupId);
    const ctrl = await ruleControlState(r, groupCache);
    if (ctrl.blockedByGroup || ctrl.blockedByTunnel) {
      await db.update(forwardRules).set({ isEnabled: false, isRunning: false, disabledByGroup: ctrl.blockedByGroup, disabledByTunnel: ctrl.blockedByTunnel, updatedAt: nowDate() } as any).where(eq(forwardRules.id, Number(r.id)));
    }
    if (Number(r.forwardGroupRuleId || 0) > 0 || !ctrl.canEnable) continue;
    await db.update(forwardRules).set({ isEnabled: true, isRunning: false, updatedAt: nowDate() } as any).where(and(eq(forwardRules.id, Number(r.id)), eq(forwardRules.pendingDelete, false), eq(forwardRules.disabledByUser, false)));
    enabledRuleIds.push(Number(r.id));
  }
  touchTopology();
  if (await rollbackIfRevoked()) return empty;
  for (const gid of affectedGroups) {
    try { await syncForwardGroupRules(gid); await runForwardGroupFailover(gid); }
    catch (e) { console.warn(`[ForwardAccess] group restore sync failed user=${userId} group=${gid}:`, e instanceof Error ? e.message : String(e)); }
  }
  if (await rollbackIfRevoked()) return empty;

  const affectedSet = new Set(clearedRuleIds), hostIds = new Set<number>(), tunnelIds = new Set<number>();
  for (const r of (await getForwardRulesForUserSync(userId) as any[]).filter((x) => rowBool(x.isEnabled) && (affectedSet.has(Number(x.id)) || affectedGroups.has(Number(x.forwardGroupId || 0))))) {
    addPos(hostIds, r.hostId); addPos(tunnelIds, r.tunnelId);
  }
  for (const tid of tunnelIds) {
    const t = await getTunnelById(tid) as any;
    if (!t) continue;
    await updateTunnel(tid, { isRunning: false } as any);
    addPos(hostIds, t.entryHostId); addPos(hostIds, t.exitHostId);
    for (const h of [...await getTunnelHops(tid), ...await getTunnelExitNodes(tid)] as any[]) addPos(hostIds, h.hostId);
    for (const [egid, mode] of [[Number(t.entryGroupId || 0), "entry"], [Number(t.exitGroupId || 0), "exit"]] as const) {
      const g = await groupState(egid, groupCache);
      if (g?.isEnabled && g.groupMode === mode) {
        const ms = await db.select({ hostId: forwardGroupMembers.hostId }).from(forwardGroupMembers).where(and(eq(forwardGroupMembers.groupId, egid), eq(forwardGroupMembers.memberType, "host"), eq(forwardGroupMembers.isEnabled, true)));
        for (const m of ms as any[]) addPos(hostIds, m.hostId);
      }
    }
  }
  for (const hid of hostIds) pushAgentRefresh(hid, "user-forward-access-restored", { urgent: true });
  return { clearedRuleIds, enabledRuleIds, refreshedHostIds: Array.from(hostIds) };
}

export async function scheduleUserForwardRulesAfterAccessRecovery(userId: number): Promise<UserForwardRuleRecoveryResult | null> {
  let result: UserForwardRuleRecoveryResult | null = null;
  const run = () => restoreUserForwardRulesAfterAccessRecovery(userId).catch((e) => { console.warn(`[ForwardAccess] rule restore failed user=${userId}:`, e instanceof Error ? e.message : String(e)); return null; });
  await afterDatabaseCommit(async () => {
    const key = trafficBillingUserLockKey(userId);
    if (keyedTaskDepth(key) === 0) { result = await run(); return; }
    if (queuedUsers.has(userId)) return;
    queuedUsers.add(userId);
    void withKeyedTaskLock(key, run).finally(() => queuedUsers.delete(userId));
  });
  return result;
}
