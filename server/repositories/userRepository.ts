import { and, asc, desc, eq, inArray, lt, ne, or, sql } from "drizzle-orm";
import {
  authSessions, forwardGroupEvents, forwardGroupLatencyStats, forwardGroupMembers, forwardGroups,
  forwardRuleTrafficCounters, forwardRuleTunnelExits, forwardRules, forwardTests, hosts,
  tunnelExitNodes, tunnelHops, tunnels, userForwardGroupPermissions, userHostPermissions,
  userTrafficCounters, userTunnelPermissions, users,
} from "../../drizzle/schema";
import { afterDatabaseCommit, executeRaw, getDatabaseKind, getDb, insertAndGetId, isDatabaseTransactionActive, nowDate, queryRaw, quoteDbIdentifier as q, rawAffectedRows, withDatabaseTransaction } from "../dbRuntime";
import { pushAgentRefresh } from "../agentEvents";
import { dashboardSummaries, operationsSummaries } from "../backgroundSummaryCache";
import { displayQueries } from "../displayQueryCache";
import { clearLinkAccessScopeCache } from "../linkAccessView";
import { clearTunnelRuntimeStatus } from "../tunnelRuntimeStatus";
import { hashPassword, verifyPassword, verifyPasswordAgainstDummy } from "../password";
import { getSessionKindField, type SessionKind } from "../session";
import { revokeUserAuthSessions } from "./sessionRepository";
import { setBoundedMapValue } from "../boundedCache";
import { invalidateAgentAuthTokenCandidates } from "./tokenRepository";
import { getSetting, setSetting } from "./settingsRepository";
import { trafficBillingUserLockKey, withKeyedTaskLock } from "../keyedTaskLock";
import { restoreUserForwardRulesAfterAccessRecovery, scheduleUserForwardRulesAfterAccessRecovery } from "./userForwardAccessRecovery";
import { AVATAR_DAILY_CHANGE_LIMIT, AVATAR_RANDOM_WINDOW_LIMIT, AVATAR_RANDOM_WINDOW_MS, builtinAvatarForSeed, migrateLegacyAvatarValue, normalizeAvatarValue, randomBuiltinAvatarValue } from "../../shared/avatar";
import { pageResult, pageWindowForTotal, type PageRequest } from "../../shared/pagination";
import { billingCalendarParts, billingMonthStart } from "../../shared/billingTime";
import { deleteForwardRulesCascade } from "./forwardRuleRepository";
import { inChunks, likeExpr, likePattern, nowSec, posInt, touchTopology, validInt32Token } from "./repositoryUtils";

export { restoreUserForwardRulesAfterAccessRecovery, scheduleUserForwardRulesAfterAccessRecovery } from "./userForwardAccessRecovery";
export type ForwardAccessPauseReason = "manual" | "traffic_limit" | "expired" | null;
export type ForwardAccessCheckResult = { allowed: boolean; restored: boolean; user: any | null; restoredRuleIds?: number[]; reason?: ForwardAccessPauseReason | "not_found" | "no_access" | "account_disabled"; message?: string };
type UserTrafficPatch = {
  trafficLimit?: number; gostRateLimitIn?: number; gostRateLimitOut?: number; expiresAt?: Date | null; trafficAutoReset?: boolean; trafficResetDay?: number;
  canAddRules?: boolean; forwardAccessPauseReason?: ForwardAccessPauseReason; maxRules?: number; maxPorts?: number; maxConnections?: number; maxIPs?: number;
  manualCanAddRules?: boolean; manualMaxRules?: number; manualMaxPorts?: number; manualMaxConnections?: number; manualMaxIPs?: number;
  manualGostRateLimitIn?: number; manualGostRateLimitOut?: number; manualTrafficLimit?: number; manualExpiresAt?: Date | null; allowedForwardTypes?: string | null; displayRemark?: string | null;
};
type UserSelectOption = Pick<typeof users.$inferSelect, "id" | "username" | "name" | "email" | "displayRemark">;

const normPause = (v: unknown): ForwardAccessPauseReason => { const t = String(v || "").trim(); return t === "manual" || t === "traffic_limit" || t === "expired" ? t : null; };
const isOverTraffic = (used: unknown, limit: unknown) => { const l = posInt(limit); return l > 0 && Math.max(0, Number(used) || 0) >= l; };
const isExpiredAt = (v: unknown, nowMs = Date.now()) => { if (!v) return false; const ts = v instanceof Date ? v.getTime() : new Date(v as any).getTime(); return Number.isFinite(ts) && ts <= nowMs; };
const withEntLock = <T>(uid: number, work: () => Promise<T>) => withKeyedTaskLock(trafficBillingUserLockKey(uid), work);
const avatarDay = (d = new Date()) => d.toISOString().slice(0, 10);
const lockUserRow = async (userId: number) => { if (getDatabaseKind() !== "sqlite") await queryRaw(`SELECT ${q("id")} FROM ${q("users")} WHERE ${q("id")} = ? FOR UPDATE`, [userId]); };

const manualLimitsFrom = (u: any) => {
  const exp = u?.manualExpiresAt ? new Date(u.manualExpiresAt) : null;
  return {
    canAddRules: Boolean(u?.manualCanAddRules), maxRules: posInt(u?.manualMaxRules), maxPorts: posInt(u?.manualMaxPorts),
    maxConnections: posInt(u?.manualMaxConnections), maxIPs: posInt(u?.manualMaxIPs), gostRateLimitIn: posInt(u?.manualGostRateLimitIn),
    gostRateLimitOut: posInt(u?.manualGostRateLimitOut), trafficLimit: posInt(u?.manualTrafficLimit), expiresAt: exp && Number.isFinite(exp.getTime()) ? exp : null,
  };
};

function userSearchCond(raw?: string) {
  const s = (raw || "").trim().slice(0, 128).toLowerCase();
  if (!s) return undefined;
  const pat = likePattern(s), num = validInt32Token(s.replace(/^#/, ""));
  return or(...[users.username, users.name, users.email, users.displayRemark].map((c) => likeExpr(c, pat)), num ? eq(users.id, num) : undefined);
}

const disableActiveRules = (db: any, userId: number, now = nowDate()) =>
  db.update(forwardRules).set({ isEnabled: false, disabledByUser: true, updatedAt: now }).where(and(eq(forwardRules.userId, userId), eq(forwardRules.isEnabled, true), eq(forwardRules.pendingDelete, false)));

const stopTunnelsRunning = async (db: any, tunnelIds: number[]) => {
  for (const c of inChunks(tunnelIds, 400)) await db.update(tunnels).set({ isRunning: false, updatedAt: nowDate() } as any).where(inArray(tunnels.id, c));
};

async function scheduleRefresh(hostIds: number[], tunnelIds: number[], reason: string, opts: { clearAllCaches?: boolean; dashboardUserIds?: number[] } = {}) {
  await afterDatabaseCommit(async () => {
    if (opts.clearAllCaches) { clearLinkAccessScopeCache(); operationsSummaries.clear(); }
    displayQueries.invalidate();
    if (opts.dashboardUserIds) dashboardSummaries.clear(opts.dashboardUserIds); else dashboardSummaries.clear();
    for (const tid of tunnelIds) clearTunnelRuntimeStatus(tid);
    if (hostIds.length) {
      const { invalidateAgentDesiredStateCache } = await import("../agentHeartbeatRoute");
      for (const hid of hostIds) { invalidateAgentDesiredStateCache(hid); pushAgentRefresh(hid, reason, { urgent: true }); }
    }
  });
}

export async function getUserByUsername(username: string) {
  const db = await getDb(); if (!db) return undefined;
  const r = await db.select().from(users).where(eq(users.username, username)).limit(1);
  if (r[0]) return r[0];
  const norm = username.trim().toLowerCase();
  if (!norm.includes("@")) return undefined;
  const m = await db.select().from(users).where(sql`LOWER(${users.username}) = ${norm} OR LOWER(${users.email}) = ${norm}`).limit(2);
  return m.length === 1 ? m[0] : undefined;
}
export const getUserById = async (id: number) => { const db = await getDb(); return db ? (await db.select().from(users).where(eq(users.id, id)).limit(1))[0] : undefined; };
export async function getUsersRuntimeLimitsByIds(ids: number[]) {
  const unique = [...new Set(ids.map((v) => Math.floor(Number(v))).filter((n) => Number.isInteger(n) && n > 0))];
  const db = unique.length ? await getDb() : null;
  if (!db) return [];
  const rows: Array<{ id: number; gostRateLimitIn: number; gostRateLimitOut: number; maxIPs: number; maxConnections: number }> = [];
  const sel = { id: users.id, gostRateLimitIn: users.gostRateLimitIn, gostRateLimitOut: users.gostRateLimitOut, maxIPs: users.maxIPs, maxConnections: users.maxConnections };
  for (const chunk of inChunks(unique, 400)) rows.push(...await db.select(sel).from(users).where(inArray(users.id, chunk)));
  return rows;
}
export async function setUserSessionToken(userId: number, sessionKind: SessionKind, sessionToken: string | null, options: { touchUserUpdatedAt?: boolean } = {}) {
  const db = await getDb();
  if (db) await db.update(users).set({ [getSessionKindField(sessionKind)]: sessionToken || null, ...(options.touchUserUpdatedAt !== false ? { updatedAt: nowDate() } : {}) } as any).where(eq(users.id, userId));
}
export const clearUserSessionToken = (userId: number, sessionKind: SessionKind) => setUserSessionToken(userId, sessionKind, null);
export async function authenticateUser(username: string, password: string) {
  const user = await getUserByUsername(username);
  if (!user) { verifyPasswordAgainstDummy(password); return null; }
  if (!verifyPassword(password, user.password)) return null;
  const db = await getDb();
  if (db && (user as any).accountEnabled !== false) { const now = nowDate(); await db.update(users).set({ lastSignedIn: now, updatedAt: now }).where(eq(users.id, user.id)); }
  return user;
}
export async function changeUserPassword(userId: number, oldPassword: string, newPassword: string): Promise<boolean> {
  const user = await getUserById(userId);
  if (!user || !verifyPassword(oldPassword, user.password)) return false;
  const password = hashPassword(newPassword);
  return withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) return false;
    await revokeUserAuthSessions(userId, { reason: "password_changed" });
    await db.update(users).set({ password, mustChangePassword: false, updatedAt: nowDate() }).where(eq(users.id, userId));
    return true;
  });
}
export async function completeInitialPasswordChange(userId: number, input: { username?: string; newPassword: string }) {
  if (!await getDb()) throw new Error("Database not available");
  return withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) throw new Error("Database not available");
    await lockUserRow(userId);
    const cur = await getUserById(userId);
    if (!cur) throw new Error("用户不存在");
    if (!cur.mustChangePassword) throw new Error("当前账号无需执行首次修改默认密码");
    const pw = String(input.newPassword || "");
    if (pw.length < 8) throw new Error("新密码至少 8 个字符");
    if (pw.length > 128) throw new Error("新密码最多 128 个字符");
    if (!pw.trim()) throw new Error("新密码不能为空白字符");
    if (pw === "JustForward" || verifyPassword(pw, cur.password)) throw new Error("新密码不能与初始默认密码相同");
    const nextUser = String(input.username ?? "").trim() || cur.username;
    if (nextUser.length < 1 || nextUser.length > 64) throw new Error("账号名长度应为 1-64 个字符");
    if (/\s/.test(nextUser)) throw new Error("账号名不能包含空白字符");
    if (nextUser !== cur.username && (await queryRaw<{ id: number }>(`SELECT ${q("id")} AS ${q("id")} FROM ${q("users")} WHERE LOWER(${q("username")}) = LOWER(?) AND ${q("id")} <> ? LIMIT 1`, [nextUser, userId])).length) throw new Error("用户名已存在");
    await revokeUserAuthSessions(userId, { reason: "initial_password_changed" });
    await db.update(users).set({ username: nextUser, name: !cur.name || cur.name === cur.username ? nextUser : cur.name, email: nextUser.includes("@") ? nextUser : cur.email === cur.username ? null : cur.email, password: hashPassword(pw), mustChangePassword: false, updatedAt: nowDate() }).where(eq(users.id, userId));
    const updated = await getUserById(userId); if (!updated) throw new Error("用户不存在");
    return updated;
  });
}
export async function updateUserProfile(userId: number, data: { name?: string; email?: string; displayRemark?: string | null; avatar?: string | null; ruleTableLayout?: string; hostTableLayout?: string }) {
  const db = await getDb(); if (!db) return;
  if (data.email === undefined) { await db.update(users).set({ ...data, updatedAt: nowDate() }).where(eq(users.id, userId)); return; }
  await withDatabaseTransaction(async () => { await lockUserRow(userId); if (await getUserById(userId)) await (await getDb())!.update(users).set({ ...data, email: data.email!.trim().toLowerCase(), updatedAt: nowDate() }).where(eq(users.id, userId)); });
}
export async function createUser(data: { username: string; password: string; name?: string; email?: string; role?: "user" | "admin"; canAddRules?: boolean }) {
  if (!await getDb()) throw new Error("Database not available");
  const canAdd = Boolean(data.canAddRules);
  return insertAndGetId("users", { username: data.username, password: hashPassword(data.password), name: data.name ?? data.username, email: data.email ?? null, avatar: randomBuiltinAvatarValue(), role: data.role ?? "user", accountEnabled: true, canAddRules: canAdd, manualCanAddRules: canAdd });
}
export async function updateUserAccount(userId: number, data: { username?: string; name?: string | null; password?: string; avatar?: string | null }) {
  const pw = data.password?.trim(), hash = pw ? hashPassword(pw) : null;
  await withDatabaseTransaction(async () => {
    const db = await getDb(), cur = db ? await getUserById(userId) : undefined;
    if (!db) return; if (!cur) throw new Error("用户不存在");
    const patch: Record<string, unknown> = { updatedAt: nowDate() }, uname = data.username?.trim();
    if (uname && uname !== cur.username) { patch.username = uname; if (!cur.email || cur.email === cur.username) patch.email = uname; }
    if (data.name !== undefined) patch.name = String(data.name || "").trim() || uname || cur.username;
    if (hash) { await revokeUserAuthSessions(userId, { reason: "password_reset" }); patch.password = hash; patch.mustChangePassword = false; }
    if (data.avatar !== undefined) patch.avatar = normalizeAvatarValue(data.avatar) || builtinAvatarForSeed(`user-${userId}`);
    if (Object.keys(patch).length > 1) await db.update(users).set(patch).where(eq(users.id, userId));
  });
}
export async function getUserAvatarQuota(userId: number) {
  const u = await getUserById(userId), today = avatarDay(), isAdmin = u?.role === "admin", used = !isAdmin && u?.avatarChangeDay === today ? Number(u?.avatarChangeCount || 0) : 0;
  return { limit: AVATAR_DAILY_CHANGE_LIMIT, used, remaining: isAdmin ? AVATAR_DAILY_CHANGE_LIMIT : Math.max(0, AVATAR_DAILY_CHANGE_LIMIT - used), day: today, unlimited: isAdmin };
}
export async function updateUserAvatarWithQuota(userId: number, avatar: string, options: { actorRole?: string; countQuota?: boolean } = {}) {
  const db = await getDb(); if (!db) return getUserAvatarQuota(userId);
  const norm = normalizeAvatarValue(avatar) || builtinAvatarForSeed(`user-${userId}`), cur = await getUserById(userId);
  if (!cur) throw new Error("用户不存在");
  const patch: Record<string, unknown> = { avatar: norm, updatedAt: nowDate() };
  if (options.countQuota && options.actorRole !== "admin" && cur.role !== "admin" && norm !== cur.avatar) {
    const today = avatarDay(), used = cur.avatarChangeDay === today ? Number(cur.avatarChangeCount || 0) : 0;
    if (used >= AVATAR_DAILY_CHANGE_LIMIT) throw new Error(`头像每天最多修改 ${AVATAR_DAILY_CHANGE_LIMIT} 次`);
    patch.avatarChangeDay = today; patch.avatarChangeCount = used + 1;
  }
  await db.update(users).set(patch).where(eq(users.id, userId));
  return getUserAvatarQuota(userId);
}
const randWindows = new Map<number, { windowStart: number; count: number }>();
export function checkAvatarRandomRateLimit(userId: number) {
  const now = Date.now(), cur = randWindows.get(userId);
  if (!cur || now - cur.windowStart >= AVATAR_RANDOM_WINDOW_MS) {
    setBoundedMapValue(randWindows, userId, { windowStart: now, count: 1 }, 10_000);
    return { limit: AVATAR_RANDOM_WINDOW_LIMIT, remaining: AVATAR_RANDOM_WINDOW_LIMIT - 1, resetAt: new Date(now + AVATAR_RANDOM_WINDOW_MS) };
  }
  if (cur.count >= AVATAR_RANDOM_WINDOW_LIMIT) throw new Error(`随机头像生成过于频繁，请 ${Math.max(1, Math.ceil((AVATAR_RANDOM_WINDOW_MS - (now - cur.windowStart)) / 1000))} 秒后再试`);
  cur.count += 1; setBoundedMapValue(randWindows, userId, cur, 10_000);
  return { limit: AVATAR_RANDOM_WINDOW_LIMIT, remaining: Math.max(0, AVATAR_RANDOM_WINDOW_LIMIT - cur.count), resetAt: new Date(cur.windowStart + AVATAR_RANDOM_WINDOW_MS) };
}
export async function updateUserAvatarRandomWithQuota(userId: number, options: { actorRole?: string; countQuota?: boolean } = {}) {
  const rateLimit = checkAvatarRandomRateLimit(userId), avatar = randomBuiltinAvatarValue(migrateLegacyAvatarValue((await getUserById(userId))?.avatar, `user-${userId}`));
  return { avatar, quota: await updateUserAvatarWithQuota(userId, avatar, options), rateLimit };
}
export async function migrateLegacyUserAvatars() {
  const db = await getDb(); if (!db) return 0;
  let n = 0;
  for (const r of await db.select({ id: users.id, avatar: users.avatar }).from(users)) if (String(r.avatar || "").startsWith("preset:")) { await db.update(users).set({ avatar: migrateLegacyAvatarValue(r.avatar, `user-${r.id}`), updatedAt: nowDate() }).where(eq(users.id, r.id)); n++; }
  return n;
}

const userListFields = {
  id: users.id, username: users.username, name: users.name, email: users.email, displayRemark: users.displayRemark, avatar: users.avatar,
  avatarChangeDay: users.avatarChangeDay, avatarChangeCount: users.avatarChangeCount, role: users.role, accountEnabled: users.accountEnabled,
  canAddRules: users.canAddRules, forwardAccessPauseReason: users.forwardAccessPauseReason, maxRules: users.maxRules, maxPorts: users.maxPorts,
  maxConnections: users.maxConnections, maxIPs: users.maxIPs, manualCanAddRules: users.manualCanAddRules, manualMaxRules: users.manualMaxRules,
  manualMaxPorts: users.manualMaxPorts, manualMaxConnections: users.manualMaxConnections, manualMaxIPs: users.manualMaxIPs,
  manualGostRateLimitIn: users.manualGostRateLimitIn, manualGostRateLimitOut: users.manualGostRateLimitOut, manualTrafficLimit: users.manualTrafficLimit,
  manualExpiresAt: users.manualExpiresAt, allowedForwardTypes: users.allowedForwardTypes, trafficLimit: users.trafficLimit, trafficUsed: users.trafficUsed,
  gostRateLimitIn: users.gostRateLimitIn, gostRateLimitOut: users.gostRateLimitOut, expiresAt: users.expiresAt, trafficAutoReset: users.trafficAutoReset,
  trafficResetDay: users.trafficResetDay, lastTrafficReset: users.lastTrafficReset, createdAt: users.createdAt, lastSignedIn: users.lastSignedIn,
};
const optFields = { id: users.id, username: users.username, name: users.name, email: users.email, displayRemark: users.displayRemark };

export const getAllUsers = async () => { const db = await getDb(); return db ? db.select(userListFields).from(users).orderBy(desc(users.createdAt)) : []; };
export const getUserOptions = async () => { const db = await getDb(); return db ? db.select({ id: users.id, username: users.username, name: users.name, email: users.email, avatar: users.avatar, role: users.role, accountEnabled: users.accountEnabled }).from(users).orderBy(desc(users.createdAt)) : []; };
export const getUserOptionsByIds = async (ids: number[]): Promise<UserSelectOption[]> => { const db = await getDb(), u = [...new Set(ids)].slice(0, 100); return db && u.length ? db.select(optFields).from(users).where(inArray(users.id, u)) : []; };
export async function getUserOptionsPage(input: { search?: string; cursor?: number; limit?: number; excludeUserId?: number }): Promise<{ items: UserSelectOption[]; nextCursor?: number }> {
  const db = await getDb(); if (!db) return { items: [], nextCursor: undefined };
  const limit = Math.min(50, Math.max(1, Math.floor(input.limit || 20)));
  const rows = await db.select(optFields).from(users).where(and(...[input.cursor ? lt(users.id, input.cursor) : undefined, input.excludeUserId ? ne(users.id, input.excludeUserId) : undefined, userSearchCond(input.search)].filter(Boolean) as any[])).orderBy(desc(users.id)).limit(limit + 1);
  const items = rows.slice(0, limit);
  return { items, nextCursor: rows.length > limit ? items[items.length - 1].id : undefined };
}
export async function getUserManagementCounts() {
  const db = await getDb(); if (!db) return { totalUsers: 0, adminUsers: 0 };
  const [r] = await db.select({ totalUsers: sql<number>`COUNT(*)`, adminUsers: sql<number>`COALESCE(SUM(CASE WHEN ${users.role} = 'admin' THEN 1 ELSE 0 END), 0)` }).from(users);
  return { totalUsers: Number(r?.totalUsers || 0), adminUsers: Number(r?.adminUsers || 0) };
}
export async function getUsersPage(input: PageRequest & { search?: string }) {
  const db = await getDb(); if (!db) return { ...pageResult([], 0, input), adminItems: 0 };
  const sc = userSearchCond(input.search);
  const [cnt] = await db.select({ totalItems: sql<number>`COUNT(*)`, adminItems: sql<number>`COALESCE(SUM(CASE WHEN ${users.role} = 'admin' THEN 1 ELSE 0 END), 0)` }).from(users).where(sc);
  const totalItems = Number(cnt?.totalItems || 0), window = pageWindowForTotal(input, totalItems);
  return { ...pageResult(await db.select(userListFields).from(users).where(sc).orderBy(desc(users.createdAt)).limit(window.pageSize).offset(window.offset), totalItems, window), adminItems: Number(cnt?.adminItems || 0) };
}
export async function updateUserRole(userId: number, role: "user" | "admin") {
  const db = await getDb(); if (!db) return;
  await db.update(users).set({ role, updatedAt: nowDate() }).where(eq(users.id, userId));
  invalidateAgentAuthTokenCandidates(); touchTopology();
}
async function collectRefreshEndpoints(userId: number) {
  const db = await getDb(); if (!db) return { ruleIds: [] as number[], hostIds: [] as number[], tunnelIds: [] as number[] };
  const add = (s: Set<number>, v: unknown) => { const n = Number(v || 0); if (n > 0) s.add(n); };
  const rIds = new Set<number>(), hIds = new Set<number>(), tIds = new Set<number>(), gIds = new Set<number>(), egIds = new Set<number>();
  const rCols = { id: forwardRules.id, hostId: forwardRules.hostId, tunnelId: forwardRules.tunnelId, forwardGroupId: forwardRules.forwardGroupId };
  const addRule = (r: any) => { add(rIds, r.id); add(hIds, r.hostId); add(tIds, r.tunnelId); add(gIds, r.forwardGroupId); };
  for (const r of await db.select(rCols).from(forwardRules).where(eq(forwardRules.userId, userId))) addRule(r);
  for (const c of inChunks(Array.from(rIds), 400)) for (const ch of await db.select(rCols).from(forwardRules).where(inArray(forwardRules.forwardGroupRuleId, c))) addRule(ch);
  const allRuleIds = Array.from(rIds);
  for (const c of inChunks(allRuleIds, 400)) for (const r of await db.select({ exitHostId: forwardRuleTunnelExits.exitHostId, tunnelId: forwardRuleTunnelExits.tunnelId }).from(forwardRuleTunnelExits).where(inArray(forwardRuleTunnelExits.ruleId, c))) { add(hIds, r.exitHostId); add(tIds, r.tunnelId); }
  for (const g of await db.select({ id: forwardGroups.id, entryGroupId: forwardGroups.entryGroupId }).from(forwardGroups).where(eq(forwardGroups.userId, userId))) { add(gIds, g.id); add(gIds, g.entryGroupId); }
  for (const c of inChunks(Array.from(gIds), 400)) for (const g of await db.select({ entryGroupId: forwardGroups.entryGroupId }).from(forwardGroups).where(inArray(forwardGroups.id, c))) add(gIds, g.entryGroupId);
  for (const c of inChunks(Array.from(gIds), 400)) for (const m of await db.select({ hostId: forwardGroupMembers.hostId, tunnelId: forwardGroupMembers.tunnelId }).from(forwardGroupMembers).where(inArray(forwardGroupMembers.groupId, c))) { add(hIds, m.hostId); add(tIds, m.tunnelId); }
  const allTunnelIds = Array.from(tIds);
  for (const c of inChunks(allTunnelIds, 400)) {
    const [ts, hs, xs] = await Promise.all([
      db.select({ entryHostId: tunnels.entryHostId, exitHostId: tunnels.exitHostId, entryGroupId: tunnels.entryGroupId, exitGroupId: tunnels.exitGroupId }).from(tunnels).where(inArray(tunnels.id, c)),
      db.select({ hostId: tunnelHops.hostId }).from(tunnelHops).where(inArray(tunnelHops.tunnelId, c)),
      db.select({ hostId: tunnelExitNodes.hostId }).from(tunnelExitNodes).where(inArray(tunnelExitNodes.tunnelId, c)),
    ]);
    for (const t of ts) { add(hIds, t.entryHostId); add(hIds, t.exitHostId); add(egIds, t.entryGroupId); add(egIds, t.exitGroupId); }
    for (const r of [...hs, ...xs]) add(hIds, r.hostId);
  }
  for (const c of inChunks(Array.from(egIds), 400)) for (const m of await db.select({ hostId: forwardGroupMembers.hostId }).from(forwardGroupMembers).where(and(inArray(forwardGroupMembers.groupId, c), eq(forwardGroupMembers.memberType, "host")))) add(hIds, m.hostId);
  return { ruleIds: allRuleIds, hostIds: Array.from(hIds), tunnelIds: allTunnelIds };
}
export async function deleteUser(userId: number) {
  try {
    return await withDatabaseTransaction(async () => {
      const db = await getDb(); if (!db) return { deletedRuleCount: 0, refreshedHostIds: [] as number[] };
      const { ruleIds, hostIds, tunnelIds } = await collectRefreshEndpoints(userId);
      const fallbackAdminId = Number((await db.select({ id: users.id }).from(users).where(and(eq(users.role, "admin"), ne(users.id, userId))).orderBy(asc(users.id)).limit(1))[0]?.id || 0) || null;
      for (const [tbl, col] of [[authSessions, authSessions.userId], [userHostPermissions, userHostPermissions.userId], [userTunnelPermissions, userTunnelPermissions.userId], [userForwardGroupPermissions, userForwardGroupPermissions.userId]] as const) await db.delete(tbl).where(eq(col, userId));
      await deleteForwardRulesCascade(db, ruleIds);
      for (const [tbl, col] of [[forwardTests, forwardTests.userId], [forwardRuleTrafficCounters, forwardRuleTrafficCounters.userId], [userTrafficCounters, userTrafficCounters.userId]] as const) await db.delete(tbl).where(eq(col, userId));
      for (const g of await db.select({ id: forwardGroups.id }).from(forwardGroups).where(eq(forwardGroups.userId, userId))) {
        const gid = Number(g.id || 0); if (gid <= 0) continue;
        const [rRef, tRef, gRef] = await Promise.all([
          db.select({ id: forwardRules.id }).from(forwardRules).where(eq(forwardRules.forwardGroupId, gid)).limit(1),
          db.select({ id: tunnels.id }).from(tunnels).where(or(eq(tunnels.entryGroupId, gid), eq(tunnels.exitGroupId, gid))).limit(1),
          db.select({ id: forwardGroups.id }).from(forwardGroups).where(and(eq(forwardGroups.entryGroupId, gid), ne(forwardGroups.id, gid))).limit(1),
        ]);
        if (rRef.length || tRef.length || gRef.length) {
          if (fallbackAdminId) await db.update(forwardGroups).set({ userId: fallbackAdminId, updatedAt: nowDate() } as any).where(eq(forwardGroups.id, gid));
        } else {
          for (const [tbl, col] of [[forwardGroupEvents, forwardGroupEvents.groupId], [forwardGroupMembers, forwardGroupMembers.groupId], [userForwardGroupPermissions, userForwardGroupPermissions.forwardGroupId], [forwardGroupLatencyStats, forwardGroupLatencyStats.groupId]] as const) await db.delete(tbl).where(eq(col, gid));
          await executeRaw(`DELETE FROM ${q("resource_traffic_baselines")} WHERE ${q("groupId")} = ?`, [gid]);
          await db.delete(forwardGroups).where(eq(forwardGroups.id, gid));
        }
      }
      if (fallbackAdminId) {
        await db.update(hosts).set({ userId: fallbackAdminId, updatedAt: nowDate() } as any).where(eq(hosts.userId, userId));
        await db.update(tunnels).set({ userId: fallbackAdminId, updatedAt: nowDate() } as any).where(eq(tunnels.userId, userId));
      }
      await stopTunnelsRunning(db, tunnelIds); await db.delete(users).where(eq(users.id, userId)); touchTopology();
      await scheduleRefresh(hostIds, tunnelIds, "user-deleted", { clearAllCaches: true });
      return { deletedRuleCount: ruleIds.length, refreshedHostIds: hostIds };
    });
  } finally { invalidateAgentAuthTokenCandidates(); }
}

export async function updateUserTrafficSettings(userId: number, data: UserTrafficPatch) {
  const db = await getDb(); if (!db) return;
  await db.update(users).set({ ...data, updatedAt: nowDate() } as any).where(eq(users.id, userId));
  touchTopology();
}
export async function setUserForwardAccess(userId: number, enabled: boolean, reason?: ForwardAccessPauseReason) {
  const db = await getDb(); if (!db) return;
  const now = nowDate();
  await db.update(users).set({ canAddRules: enabled, forwardAccessPauseReason: enabled ? null : (reason ?? "manual"), updatedAt: now }).where(eq(users.id, userId));
  if (!enabled) await disableActiveRules(db, userId, now);
  touchTopology();
}
async function syncManualUnlocked(userId: number, options: { deferRuleRecovery?: boolean } = {}) {
  const user = await getUserById(userId) as any;
  if (!user) return { canAddRules: false, maxRules: 0, maxPorts: 0, maxConnections: 0, maxIPs: 0, gostRateLimitIn: 0, gostRateLimitOut: 0, trafficLimit: 0, expiresAt: null as Date | null, forwardAccessPauseReason: null as ForwardAccessPauseReason, restoredRuleIds: [] as number[], disabledRuleCount: 0, refreshedHostIds: [] as number[] };
  const wasCan = Boolean(user.canAddRules), manual = manualLimitsFrom(user), pause = normPause(user.forwardAccessPauseReason);
  const manualPaused = pause === "manual", expired = manual.canAddRules && isExpiredAt(manual.expiresAt), over = manual.canAddRules && isOverTraffic(user.trafficUsed, manual.trafficLimit);
  const effective = manual.canAddRules && !manualPaused && !expired && !over;
  const nextLimits = { ...manual, canAddRules: effective, forwardAccessPauseReason: (effective ? null : manualPaused ? "manual" : expired ? "expired" : over ? "traffic_limit" : pause) as ForwardAccessPauseReason };
  await updateUserTrafficSettings(userId, nextLimits);
  let restoredRuleIds: number[] = [], disabledRuleCount = 0, refreshedHostIds: number[] = [];
  if (!effective) {
    disabledRuleCount = await disableAllUserRules(userId);
    if (wasCan || disabledRuleCount > 0) {
      const { hostIds, tunnelIds } = await collectRefreshEndpoints(userId); refreshedHostIds = hostIds;
      const db = await getDb(); if (db && tunnelIds.length) await stopTunnelsRunning(db, tunnelIds);
      await scheduleRefresh(hostIds, tunnelIds, "user-forward-access-disabled", { dashboardUserIds: [userId] });
    }
  } else if (!options.deferRuleRecovery && user.accountEnabled !== false) {
    const rec = await scheduleUserForwardRulesAfterAccessRecovery(userId);
    restoredRuleIds = rec?.enabledRuleIds ?? []; refreshedHostIds = rec?.refreshedHostIds ?? [];
  }
  return { ...nextLimits, restoredRuleIds, disabledRuleCount, refreshedHostIds };
}
export const updateUserManualEntitlements = (userId: number, data: UserTrafficPatch) =>
  withEntLock(userId, () => withDatabaseTransaction(async () => { await updateUserTrafficSettings(userId, data); return syncManualUnlocked(userId); }));
async function recoverAccessUnlocked(userId: number): Promise<ForwardAccessCheckResult> {
  const u = await getUserById(userId) as any;
  if (!u) return { allowed: false, restored: false, user: null, reason: "not_found", message: "用户不存在" };
  if (u.role === "admin") return { allowed: true, restored: false, user: u };
  if (u.accountEnabled === false) return { allowed: false, restored: false, user: u, reason: "account_disabled", message: "账户已禁用，无法启用规则" };
  const pause = normPause(u.forwardAccessPauseReason);
  if (pause === "manual") return { allowed: false, restored: false, user: u, reason: "manual", message: "转发权限已由管理员暂停，请联系管理员开启" };
  const manual = manualLimitsFrom(u);
  const deny = async (shouldPause: boolean, pArg: ForwardAccessPauseReason, reason: NonNullable<ForwardAccessCheckResult["reason"]>, message: string): Promise<ForwardAccessCheckResult> => {
    if (shouldPause) await setUserForwardAccess(userId, false, pArg);
    return { allowed: false, restored: false, user: await getUserById(userId) ?? u, reason, message };
  };
  if (!manual.canAddRules) return deny(Boolean(u.canAddRules), pause ?? "manual", "no_access", "当前账户没有转发权限，请联系管理员开启");
  if (isExpiredAt(manual.expiresAt)) return deny(Boolean(u.canAddRules) || pause !== "expired", "expired", "expired", "账户已到期，请联系管理员续期后再启用规则");
  if (isOverTraffic(u.trafficUsed, manual.trafficLimit)) return deny(Boolean(u.canAddRules) || pause !== "traffic_limit", "traffic_limit", "traffic_limit", "流量配额已用完，请等待下个周期重置或联系管理员调整配额");
  const restored = !u.canAddRules || !!pause;
  await updateUserTrafficSettings(userId, { ...manual, canAddRules: true, forwardAccessPauseReason: null });
  const restoredRuleIds = (await scheduleUserForwardRulesAfterAccessRecovery(userId))?.enabledRuleIds ?? [];
  return { allowed: true, restored: restored || restoredRuleIds.length > 0, restoredRuleIds, user: await getUserById(userId) ?? u };
}
export async function recoverUserForwardAccessIfEligible(userId: number, _options?: Record<string, unknown>): Promise<ForwardAccessCheckResult> {
  const res = await withEntLock(userId, () => withDatabaseTransaction(() => recoverAccessUnlocked(userId)));
  if (!isDatabaseTransactionActive() && res.allowed) {
    const rec = await withEntLock(userId, () => restoreUserForwardRulesAfterAccessRecovery(userId));
    if (rec.enabledRuleIds.length) return { ...res, restored: true, restoredRuleIds: Array.from(new Set([...(res.restoredRuleIds || []), ...rec.enabledRuleIds])) };
  }
  return res;
}
export const ensureUserForwardAccessReady = (userId: number, options?: Record<string, unknown>) => recoverUserForwardAccessIfEligible(userId, options);
export async function backfillManualEntitlementsFromEffectiveUsers() {
  const marker = "manual-entitlements-backfill-v1";
  if (await getSetting(marker)) return;
  for (const u of await getAllUsers() as any[]) {
    if (u.role === "admin") continue;
    await updateUserTrafficSettings(Number(u.id), {
      manualCanAddRules: Boolean(u.manualCanAddRules || u.canAddRules), manualMaxRules: posInt(u.manualMaxRules || u.maxRules), manualMaxPorts: posInt(u.manualMaxPorts || u.maxPorts),
      manualMaxConnections: posInt(u.manualMaxConnections || u.maxConnections), manualMaxIPs: posInt(u.manualMaxIPs || u.maxIPs),
      manualGostRateLimitIn: posInt(u.manualGostRateLimitIn || u.gostRateLimitIn), manualGostRateLimitOut: posInt(u.manualGostRateLimitOut || u.gostRateLimitOut),
      manualTrafficLimit: posInt(u.manualTrafficLimit || u.trafficLimit), manualExpiresAt: u.manualExpiresAt ? new Date(u.manualExpiresAt) : (u.expiresAt ? new Date(u.expiresAt) : null),
    });
  }
  await setSetting(marker, String(nowSec()));
}
export async function setUserAccountEnabled(userId: number, enabled: boolean) {
  try {
    return await withDatabaseTransaction(async () => {
      const db = await getDb(); if (!db) return;
      const now = nowDate();
      if (!enabled) await revokeUserAuthSessions(userId, { reason: "account_disabled" });
      await db.update(users).set({ accountEnabled: enabled, updatedAt: now }).where(eq(users.id, userId));
      if (!enabled) await disableActiveRules(db, userId, now);
      touchTopology();
    });
  } finally { invalidateAgentAuthTokenCandidates(); }
}
export async function resetUserTraffic(userId: number) {
  const db = await getDb(); if (!db) return;
  const now = nowDate(); await db.update(users).set({ trafficUsed: 0, lastTrafficReset: now, updatedAt: now }).where(eq(users.id, userId)); touchTopology();
}
export async function resetUserTrafficForCycle(userId: number, boundary: Date, resetAt = nowDate()) {
  const bSec = Math.floor(boundary.getTime() / 1000), rSec = Math.floor(resetAt.getTime() / 1000);
  if (!Number.isFinite(bSec) || !Number.isFinite(rSec)) return false;
  const changed = rawAffectedRows(await executeRaw(`UPDATE ${q("users")} SET ${q("trafficUsed")} = 0, ${q("lastTrafficReset")} = ?, ${q("lastAutoTrafficReset")} = ?, ${q("updatedAt")} = ? WHERE ${q("id")} = ? AND (${q("lastAutoTrafficReset")} IS NULL OR ${q("lastAutoTrafficReset")} < ?)`, [rSec, rSec, rSec, userId, bSec])) > 0;
  if (changed) touchTopology(); return changed;
}
export async function resetUserTrafficAndBillingUsage(userId: number) {
  return withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) return;
    if (!(await db.select({ id: users.id }).from(users).where(eq(users.id, userId)).limit(1))[0]) throw new Error("用户不存在");
    const now = nowDate(); await db.update(users).set({ trafficUsed: 0, lastTrafficReset: now, updatedAt: now }).where(eq(users.id, userId)); touchTopology();
  });
}
export async function addUserTraffic(userId: number, bytes: number) {
  const db = await getDb(); if (!db) return undefined;
  const upd = db.update(users).set({ trafficUsed: sql`${users.trafficUsed} + ${bytes}`, updatedAt: nowDate() }).where(eq(users.id, userId));
  if (getDatabaseKind() === "mysql") { await upd; return getUserById(userId); }
  return (await upd.returning())[0];
}
export async function addUsersTrafficBatch(entries: Iterable<readonly [number, number]>) {
  const deltas = new Map<number, number>();
  for (const [id, b] of entries) if (Number.isSafeInteger(id) && id > 0 && Number.isFinite(b) && b > 0) deltas.set(id, (deltas.get(id) || 0) + b);
  const sel = { id: users.id, trafficLimit: users.trafficLimit, trafficUsed: users.trafficUsed, expiresAt: users.expiresAt }, result: Array<{ id: number; trafficLimit: number; trafficUsed: number; expiresAt: Date | null }> = [], values = [...deltas].sort((a, b) => a[0] - b[0]);
  if (!values.length) return result;
  return withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) return result;
    const isPg = getDatabaseKind() === "postgresql", isMysql = getDatabaseKind() === "mysql";
    for (const batch of inChunks(values, 64)) {
      const ids = batch.map(([id]) => id), cases = sql.join(batch.map(([id, b]) => isPg ? sql`WHEN ${id} THEN CAST(${b} AS bigint)` : sql`WHEN ${id} THEN ${b}`), sql` `);
      const upd = db.update(users).set({ trafficUsed: sql`${users.trafficUsed} + CASE ${users.id} ${cases} ELSE 0 END`, updatedAt: nowDate() }).where(inArray(users.id, ids));
      if (isMysql) { await upd; result.push(...await db.select(sel).from(users).where(inArray(users.id, ids))); }
      else result.push(...await upd.returning(sel));
    }
    return result;
  });
}
export async function getUsersForAutoReset(reference = nowDate()) {
  const db = await getDb(); if (!db) return [];
  const { day } = billingCalendarParts(reference), monthStartSec = Math.floor(billingMonthStart(reference).getTime() / 1000);
  return db.select().from(users).where(and(eq(users.trafficAutoReset, true), sql`${users.trafficResetDay} <= ${day}`, sql`(${users.lastAutoTrafficReset} IS NULL OR ${users.lastAutoTrafficReset} < ${monthStartSec})`));
}
export const getExpiredUsers = async () => { const db = await getDb(); return db ? db.select().from(users).where(and(sql`${users.expiresAt} IS NOT NULL`, sql`${users.expiresAt} <= ${nowSec()}`, eq(users.canAddRules, true))) : []; };
export async function disableAllUserRules(userId: number) {
  const db = await getDb(); if (!db) return 0;
  const rows = await db.select({ id: forwardRules.id }).from(forwardRules).where(and(eq(forwardRules.userId, userId), eq(forwardRules.isEnabled, true), eq(forwardRules.pendingDelete, false)));
  if (!rows.length) return 0;
  await disableActiveRules(db, userId); touchTopology(); return rows.length;
}
