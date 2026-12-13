import { and, eq, inArray, sql } from "drizzle-orm";
import { forwardGroups, forwardRules, hosts, userForwardGroupPermissions, userHostPermissions, userTunnelPermissions } from "../../drizzle/schema";
import { afterDatabaseCommit, getDb, withDatabaseTransaction } from "../dbRuntime";
import { sqlCountAll, sqlCountDistinct } from "../dbCompat";
import { clearLinkAccessScopeCache } from "../linkAccessView";
import { chunkedQuery, inChunks, touchTopology, uniquePositiveIds } from "./repositoryUtils";

let lastWarnAt = 0;
const warnLookup = (e: unknown) => {
  const now = Date.now();
  if (now - lastWarnAt < 60_000) return;
  lastWarnAt = now;
  console.warn("[Permissions] optional resource lookup failed; direct user-owned resources remain available:", e instanceof Error ? e.message : String(e));
};

async function listIds(table: any, uCol: any, rCol: any, userId: number): Promise<number[]> {
  const db = await getDb();
  return db ? uniquePositiveIds((await db.select({ resourceId: rCol }).from(table).where(eq(uCol, userId))).map((r: any) => r.resourceId)) : [];
}

async function replacePerms(table: any, uCol: any, rKey: string, userId: number, ids: number[]) {
  const uniqueIds = uniquePositiveIds(ids);
  await withDatabaseTransaction(async () => {
    const db = await getDb();
    if (!db) return;
    await db.delete(table).where(eq(uCol, userId));
    for (const chunk of inChunks(uniqueIds, 400)) await db.insert(table).values(chunk.map((id) => ({ userId, [rKey]: id })));
    touchTopology();
    await afterDatabaseCommit(() => clearLinkAccessScopeCache());
  });
}

async function hasPerm(table: any, uCol: any, rCol: any, userId: number, resourceId: number): Promise<boolean> {
  const db = await getDb();
  return db ? (await db.select().from(table).where(and(eq(uCol, userId), eq(rCol, resourceId))).limit(1)).length > 0 : false;
}

export const getUserAllowedHostIds = (userId: number) => listIds(userHostPermissions, userHostPermissions.userId, userHostPermissions.hostId, userId);
export const getUserEffectiveAllowedHostIds = (userId: number) => getUserAllowedHostIds(userId);
export const setUserHostPermissions = (userId: number, hostIds: number[]) => replacePerms(userHostPermissions, userHostPermissions.userId, "hostId", userId, hostIds);
export const checkUserHostPermission = (userId: number, hostId: number) => hasPerm(userHostPermissions, userHostPermissions.userId, userHostPermissions.hostId, userId, hostId);

export async function getUserAllowedHosts(userId: number) {
  const db = await getDb(), ids = db ? await getUserEffectiveAllowedHostIds(userId) : [];
  return db && ids.length ? chunkedQuery(ids, (c) => db.select().from(hosts).where(inArray(hosts.id, c)), 500) : [];
}

export async function deleteUserPermissions(userId: number) {
  await withDatabaseTransaction(async () => {
    const db = await getDb();
    if (!db) return;
    await db.delete(userHostPermissions).where(eq(userHostPermissions.userId, userId));
    await db.delete(userTunnelPermissions).where(eq(userTunnelPermissions.userId, userId));
    await db.delete(userForwardGroupPermissions).where(eq(userForwardGroupPermissions.userId, userId));
    touchTopology();
    await afterDatabaseCommit(() => clearLinkAccessScopeCache());
  });
}

async function countUserDirectRules(userId: number, countExpr: any): Promise<number> {
  const db = await getDb();
  if (!db) return 0;
  const r = await db.select({ count: countExpr }).from(forwardRules).where(and(eq(forwardRules.userId, userId), eq(forwardRules.pendingDelete, false), sql`${forwardRules.forwardGroupRuleId} IS NULL`));
  return Number(r[0]?.count) || 0;
}

export const getUserRuleCount = (userId: number) => countUserDirectRules(userId, sqlCountAll());
export const getUserPortCount = (userId: number) => countUserDirectRules(userId, sqlCountDistinct(forwardRules.sourcePort));

export async function getAllUserHostPermissions(): Promise<Array<{ userId: number; hostId: number }>> {
  const db = await getDb();
  return db ? db.select({ userId: userHostPermissions.userId, hostId: userHostPermissions.hostId }).from(userHostPermissions) : [];
}

export async function getAllUserTunnelPermissions(): Promise<Array<{ userId: number; tunnelId: number }>> {
  const db = await getDb();
  return db ? db.select({ userId: userTunnelPermissions.userId, tunnelId: userTunnelPermissions.tunnelId }).from(userTunnelPermissions) : [];
}

export const getUserAllowedTunnelIds = (userId: number) => listIds(userTunnelPermissions, userTunnelPermissions.userId, userTunnelPermissions.tunnelId, userId);
export const getUserEffectiveAllowedTunnelIds = (userId: number) => getUserAllowedTunnelIds(userId);
export const setUserTunnelPermissions = (userId: number, tunnelIds: number[]) => replacePerms(userTunnelPermissions, userTunnelPermissions.userId, "tunnelId", userId, tunnelIds);
export const checkUserTunnelPermission = (userId: number, tunnelId: number) => hasPerm(userTunnelPermissions, userTunnelPermissions.userId, userTunnelPermissions.tunnelId, userId, tunnelId);
export const getUserManualAllowedForwardGroupIds = (userId: number) => listIds(userForwardGroupPermissions, userForwardGroupPermissions.userId, userForwardGroupPermissions.forwardGroupId, userId);
export const setUserForwardGroupPermissions = (userId: number, forwardGroupIds: number[]) => replacePerms(userForwardGroupPermissions, userForwardGroupPermissions.userId, "forwardGroupId", userId, forwardGroupIds);

export async function getUserAllowedForwardGroupIds(userId: number): Promise<number[]> {
  const db = await getDb();
  if (!db) return [];
  const [owned, manual] = await Promise.all([
    db.select({ id: forwardGroups.id }).from(forwardGroups).where(eq(forwardGroups.userId, userId)).catch((e: unknown) => { warnLookup(e); return []; }),
    getUserManualAllowedForwardGroupIds(userId).catch((e) => { warnLookup(e); return []; }),
  ]);
  return Array.from(new Set([...owned.map((r: any) => Number(r.id)), ...manual]));
}

export async function checkUserForwardGroupPermission(userId: number, forwardGroupId: number): Promise<boolean> {
  return (await getUserAllowedForwardGroupIds(userId)).includes(Number(forwardGroupId));
}
