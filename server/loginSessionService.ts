import * as db from "./db";
import { withKeyedTaskLock } from "./keyedTaskLock";
import { ALL_SESSION_KINDS, encodeSessionLease, getSessionKindField, type SessionKind } from "./session";
import { createAuthSession, revokeAuthSession, revokeOtherUserAuthSessions } from "./repositories/sessionRepository";

export async function createLoginAuthSession(input: { userId: number; sid: string; kind: SessionKind; expiresAt: Date }) {
  await withKeyedTaskLock(`auth-session-lease:${input.userId}`, async () => {
    const user = await db.getUserById(input.userId);
    if (!user) throw new Error("Login user no longer exists");
    await createAuthSession(input);
    try {
      await db.setUserSessionToken(input.userId, input.kind, encodeSessionLease(input.sid), { touchUserUpdatedAt: false });
      for (const kind of ALL_SESSION_KINDS) {
        if (kind !== input.kind && (user as any)[getSessionKindField(kind)]) await db.setUserSessionToken(input.userId, kind, null, { touchUserUpdatedAt: false });
      }
      await revokeOtherUserAuthSessions(input.userId, input.sid, "replaced_by_login").catch((e) => console.warn(`[Auth] replaced session cleanup failed userId=${input.userId} kind=${input.kind}: ${e instanceof Error ? e.message : String(e)}`));
    } catch (e) {
      await revokeAuthSession(input.userId, input.sid, input.kind, "login_activation_failed").catch(() => undefined);
      throw e;
    }
  });
}
