import { and, eq, gt, isNull, ne } from "drizzle-orm";
import { authSessions, users } from "../../drizzle/schema";
import { getDb, nowDate, quoteIdentifier as q, withDatabaseTransaction } from "../dbRuntime";
import { withKeyedTaskLock } from "../boundedCache";
import { getSessionKindField, SESSION_TOUCH_INTERVAL_MS, type SessionKind } from "../session";
import { deleteExpiredHistoryRows, nowSec, requireDb } from "./repositoryUtils";

const activeWhere = (userId: number, sid: string, kind: SessionKind, now = nowDate()) => and(eq(authSessions.userId, userId), eq(authSessions.sid, sid), eq(authSessions.kind, kind), isNull(authSessions.revokedAt), gt(authSessions.expiresAt, now));
export async function createAuthSession(input: { userId: number; sid: string; kind: SessionKind; expiresAt: Date }) { const db = await requireDb(), now = nowDate(); await db.insert(authSessions).values({ ...input, createdAt: now, lastSeenAt: now } as any); }
export const getActiveAuthSession = async (userId: number, sid: string, kind: SessionKind) => { const db = await getDb(); return db ? (await db.select().from(authSessions).where(activeWhere(userId, sid, kind)).limit(1))[0] : undefined; };
export const getAuthSessionIdentity = async (userId: number, sid: string, kind: SessionKind) => (await (await requireDb()).select({ user: users, session: authSessions }).from(users).leftJoin(authSessions, activeWhere(userId, sid, kind)).where(eq(users.id, userId)).limit(1))[0];
export async function touchAuthSession(userId: number, sid: string, kind: SessionKind, known?: { userId: number; sid: string; kind: string; lastSeenAt: unknown }) {
  const db = await getDb(); if (!db) return; const session = known?.userId === userId && known.sid === sid && known.kind === kind ? known : await getActiveAuthSession(userId, sid, kind);
  if (!session) return;
  const lastSeen = new Date((session as any).lastSeenAt || 0).getTime();
  if (!Number.isFinite(lastSeen) || Date.now() - lastSeen >= SESSION_TOUCH_INTERVAL_MS) await db.update(authSessions).set({ lastSeenAt: nowDate() } as any).where(activeWhere(userId, sid, kind));
}
export const revokeAuthSession = async (userId: number, sid: string, kind: SessionKind, reason = "logout") => { const db = await getDb(); if (db) await db.update(authSessions).set({ revokedAt: nowDate(), revokeReason: reason } as any).where(and(eq(authSessions.userId, userId), eq(authSessions.sid, sid), eq(authSessions.kind, kind), isNull(authSessions.revokedAt))); };
export const revokeOtherUserAuthSessions = async (userId: number, keepSid: string, reason = "replaced_by_login") => { const db = await getDb(); if (db) await db.update(authSessions).set({ revokedAt: nowDate(), revokeReason: reason } as any).where(and(eq(authSessions.userId, userId), ne(authSessions.sid, keepSid), isNull(authSessions.revokedAt))); };
export async function revokeUserAuthSessions(userId: number, options: { kind?: SessionKind; reason?: string } = {}) {
  if (!await getDb()) return;
  await withKeyedTaskLock(`auth-session-lease:${userId}`, () => withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) return;
    await db.update(authSessions).set({ revokedAt: nowDate(), revokeReason: options.reason || "revoked" } as any).where(and(eq(authSessions.userId, userId), isNull(authSessions.revokedAt), ...(options.kind ? [eq(authSessions.kind, options.kind)] : [])));
    await db.update(users).set((options.kind ? { [getSessionKindField(options.kind)]: null } : { browserSessionToken: null, mobileSessionToken: null, telegramSessionToken: null }) as any).where(eq(users.id, userId));
  }));
}
export async function cleanOldAuthSessions(revokedRetainHours = 24 * 7) {
  if (!await getDb()) return 0;
  const now = nowSec(), cutoff = now - Math.max(1, Math.floor(revokedRetainHours)) * 3600;
  return (await deleteExpiredHistoryRows("auth_sessions", "expiresAt", now)) + (await deleteExpiredHistoryRows("auth_sessions", "revokedAt", cutoff, { whereSql: `${q("revokedAt")} IS NOT NULL` }));
}
