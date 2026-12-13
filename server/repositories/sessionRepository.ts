import { and, eq, gt, isNull, ne } from "drizzle-orm";
import { authSessions, users } from "../../drizzle/schema";
import { quoteIdentifier as q } from "../dbCompat";
import { getDb, nowDate } from "../dbRuntime";
import { getSessionKindField, SESSION_TOUCH_INTERVAL_MS, type SessionKind } from "../session";
import { deleteExpiredHistoryRows } from "./historyRetention";
import { nowSec } from "./repositoryUtils";

const AUTH_SESSION_REVOKED_RETENTION_HOURS = 24 * 7;

const activeWhere = (userId: number, sid: string, kind: SessionKind, now = nowDate()) =>
  and(eq(authSessions.userId, userId), eq(authSessions.sid, sid), eq(authSessions.kind, kind), isNull(authSessions.revokedAt), gt(authSessions.expiresAt, now));

export async function createAuthSession(input: { userId: number; sid: string; kind: SessionKind; expiresAt: Date }) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");
  const now = nowDate();
  await db.insert(authSessions).values({ ...input, createdAt: now, lastSeenAt: now } as any);
}

export async function getActiveAuthSession(userId: number, sid: string, kind: SessionKind) {
  const db = await getDb();
  return db ? (await db.select().from(authSessions).where(activeWhere(userId, sid, kind)).limit(1))[0] : undefined;
}

export async function getAuthSessionIdentity(userId: number, sid: string, kind: SessionKind) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");
  return (await db.select({ user: users, session: authSessions }).from(users)
    .leftJoin(authSessions, activeWhere(userId, sid, kind)).where(eq(users.id, userId)).limit(1))[0];
}

export async function touchAuthSession(userId: number, sid: string, kind: SessionKind, known?: { userId: number; sid: string; kind: string; lastSeenAt: unknown }) {
  const db = await getDb();
  if (!db) return;
  const session = known?.userId === userId && known.sid === sid && known.kind === kind ? known : await getActiveAuthSession(userId, sid, kind);
  if (!session) return;
  const lastSeen = new Date((session as any).lastSeenAt || 0).getTime();
  if (Number.isFinite(lastSeen) && Date.now() - lastSeen < SESSION_TOUCH_INTERVAL_MS) return;
  await db.update(authSessions).set({ lastSeenAt: nowDate() } as any).where(activeWhere(userId, sid, kind));
}

export async function revokeAuthSession(userId: number, sid: string, kind: SessionKind, reason = "logout") {
  const db = await getDb();
  if (db) await db.update(authSessions).set({ revokedAt: nowDate(), revokeReason: reason } as any)
    .where(and(eq(authSessions.userId, userId), eq(authSessions.sid, sid), eq(authSessions.kind, kind), isNull(authSessions.revokedAt)));
}

export async function revokeOtherUserAuthSessions(userId: number, keepSid: string, reason = "replaced_by_login") {
  const db = await getDb();
  if (db) await db.update(authSessions).set({ revokedAt: nowDate(), revokeReason: reason } as any)
    .where(and(eq(authSessions.userId, userId), ne(authSessions.sid, keepSid), isNull(authSessions.revokedAt)));
}

export async function revokeUserAuthSessions(userId: number, options: { kind?: SessionKind; reason?: string } = {}) {
  const db = await getDb();
  if (!db) return;
  const conds = [eq(authSessions.userId, userId), isNull(authSessions.revokedAt), ...(options.kind ? [eq(authSessions.kind, options.kind)] : [])];
  await db.update(authSessions).set({ revokedAt: nowDate(), revokeReason: options.reason || "revoked" } as any).where(and(...conds));
  const patch = options.kind
    ? { [getSessionKindField(options.kind)]: null }
    : { browserSessionToken: null, mobileSessionToken: null, telegramSessionToken: null };
  await db.update(users).set(patch as any).where(eq(users.id, userId));
}

export async function cleanOldAuthSessions(revokedRetainHours = AUTH_SESSION_REVOKED_RETENTION_HOURS) {
  if (!await getDb()) return 0;
  const now = nowSec(), cutoff = now - Math.max(1, Math.floor(revokedRetainHours)) * 3600;
  return (await deleteExpiredHistoryRows("auth_sessions", "expiresAt", now))
    + (await deleteExpiredHistoryRows("auth_sessions", "revokedAt", cutoff, { whereSql: `${q("revokedAt")} IS NOT NULL` }));
}
