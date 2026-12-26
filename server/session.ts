import crypto from "node:crypto";

export type SessionKind = "browser" | "mobile" | "telegram";
export interface SessionLease { sid: string; activeAt: number }
export const SESSION_ACTIVE_LEASE_REFRESH_MS = 30_000, SESSION_TOKEN_TTL_MS = 10 * 86_400_000, SESSION_TOKEN_TTL_SECONDS = Math.floor(SESSION_TOKEN_TTL_MS / 1000), SESSION_TOUCH_INTERVAL_MS = 30_000;
export const ALL_SESSION_KINDS: readonly SessionKind[] = ["browser", "mobile", "telegram"];
export const SESSION_KIND_FIELDS = { browser: "browserSessionToken", mobile: "mobileSessionToken", telegram: "telegramSessionToken" } as const;
const HS256_HEADER = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
export const randomId = (length = 24) => crypto.randomBytes(Math.ceil((Math.max(1, Math.floor(length)) * 3) / 4)).toString("base64url").slice(0, Math.max(1, Math.floor(length)));
export function signHs256Jwt(payload: Record<string, unknown>, secret: string, expiresInSeconds: number): string {
  const iat = Math.floor(Date.now() / 1000), input = `${HS256_HEADER}.${Buffer.from(JSON.stringify({ ...payload, iat, exp: iat + Math.floor(expiresInSeconds) })).toString("base64url")}`;
  return `${input}.${crypto.createHmac("sha256", secret).update(input).digest("base64url")}`;
}
export function verifyHs256Jwt(token: string, secret: string): Record<string, unknown> {
  const parts = String(token || "").split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) throw new Error("jwt malformed");
  let hdr: unknown, body: unknown;
  try { hdr = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")); } catch { throw new Error("jwt malformed"); }
  if (!hdr || typeof hdr !== "object" || (hdr as any).alg !== "HS256") throw new Error("invalid algorithm");
  const expected = crypto.createHmac("sha256", secret).update(`${parts[0]}.${parts[1]}`).digest(), actual = Buffer.from(parts[2], "base64url");
  if (actual.length !== expected.length || actual.toString("base64url") !== parts[2] || !crypto.timingSafeEqual(actual, expected)) throw new Error("invalid signature");
  try { body = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")); } catch { throw new Error("jwt malformed"); }
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("jwt malformed");
  const claims = body as Record<string, unknown>, nowSec = Math.floor(Date.now() / 1000);
  if (typeof claims.exp === "number" && Number.isFinite(claims.exp) && nowSec >= claims.exp) throw new Error("jwt expired");
  if (typeof claims.nbf === "number" && Number.isFinite(claims.nbf) && nowSec < claims.nbf) throw new Error("jwt not active");
  return claims;
}
export const normalizeSessionKind = (v: unknown, fb: SessionKind = "browser"): SessionKind => { const t = String(v || "").trim().toLowerCase(); return t === "mobile" || t === "telegram" || t === "browser" ? t : fb; };
export const resolveRequestedSessionKind = (req: { headers?: Record<string, any> }, mobile?: boolean): SessionKind => { if (mobile) return "mobile"; const h = String(req?.headers?.["x-justforward-mobile"] || "").trim().toLowerCase(); return h && h !== "0" && h !== "false" ? "mobile" : "browser"; };
export const getSessionKindField = (kind: SessionKind) => SESSION_KIND_FIELDS[kind];
export const encodeSessionLease = (sid: string, activeAt = Date.now()) => JSON.stringify({ sid, activeAt });
export function parseSessionLease(value?: string | null): SessionLease | null {
  const t = String(value || "").trim(); if (!t) return null;
  try { const d = JSON.parse(t) as any, sid = String(d.sid || "").trim(), activeAt = Number(d.activeAt); return sid && Number.isFinite(activeAt) && activeAt > 0 ? { sid, activeAt } : null; } catch { return null; }
}
export const hasOtherUserSessionLease = (u: Record<string, any> | null | undefined, sid: string) => !!u && !!sid && ALL_SESSION_KINDS.some((k) => { const l = parseSessionLease(String(u[SESSION_KIND_FIELDS[k]] || "")); return !!l?.sid && l.sid !== sid; });
export const shouldRefreshSessionLease = (l: SessionLease | null, sid: string, now = Date.now()) => !l || l.sid !== sid || l.activeAt <= 0 || now - l.activeAt >= SESSION_ACTIVE_LEASE_REFRESH_MS;
export type SessionSensitiveField = "password" | "googleSubject" | "browserSessionToken" | "mobileSessionToken" | "telegramSessionToken" | "discordBindCode" | "discordBindCodeExpiresAt" | "discordLoginCode" | "discordLoginCodeExpiresAt" | "telegramBindCode" | "telegramBindCodeExpiresAt" | "telegramLoginCode" | "telegramLoginCodeExpiresAt";
export type SafeUser<T> = Omit<T, SessionSensitiveField>;
export function stripSessionSensitiveFields<T extends Record<string, unknown>>(user: T): SafeUser<T>;
export function stripSessionSensitiveFields<T extends Record<string, unknown>>(user: T | null | undefined): SafeUser<T> | null | undefined;
export function stripSessionSensitiveFields<T extends Record<string, unknown>>(user: T | null | undefined): SafeUser<T> | null | undefined {
  if (!user) return user;
  const { password: _p, googleSubject: _g, browserSessionToken: _b, mobileSessionToken: _m, telegramSessionToken: _t, discordBindCode: _db, discordBindCodeExpiresAt: _dbe, discordLoginCode: _dl, discordLoginCodeExpiresAt: _dle, telegramBindCode: _tb, telegramBindCodeExpiresAt: _tbe, telegramLoginCode: _tl, telegramLoginCodeExpiresAt: _tle, ...safe } = user;
  return safe as SafeUser<T>;
}
export async function createLoginAuthSession(input: { userId: number; sid: string; kind: SessionKind; expiresAt: Date }) {
  const [{ withKeyedTaskLock }, db, { createAuthSession, revokeAuthSession, revokeOtherUserAuthSessions }] = await Promise.all([import("./boundedCache"), import("./db"), import("./repositories/sessionRepository")]);
  await withKeyedTaskLock(`auth-session-lease:${input.userId}`, async () => {
    const user = await db.getUserById(input.userId); if (!user) throw new Error("Login user no longer exists");
    await createAuthSession(input);
    try {
      await db.setUserSessionToken(input.userId, input.kind, encodeSessionLease(input.sid), { touchUserUpdatedAt: false });
      for (const kind of ALL_SESSION_KINDS) if (kind !== input.kind && (user as any)[getSessionKindField(kind)]) await db.setUserSessionToken(input.userId, kind, null, { touchUserUpdatedAt: false });
      await revokeOtherUserAuthSessions(input.userId, input.sid, "replaced_by_login").catch((e) => console.warn(`[Auth] replaced session cleanup failed userId=${input.userId} kind=${input.kind}: ${e instanceof Error ? e.message : String(e)}`));
    } catch (e) { await revokeAuthSession(input.userId, input.sid, input.kind, "login_activation_failed").catch(() => undefined); throw e; }
  });
}
