export type SessionKind = "browser" | "mobile" | "telegram";
export interface SessionLease { sid: string; activeAt: number }

export const SESSION_ACTIVE_LEASE_TTL_MS = 120_000, SESSION_ACTIVE_LEASE_REFRESH_MS = 30_000;
export const SESSION_TOKEN_TTL_MS = 10 * 24 * 60 * 60 * 1000, SESSION_TOKEN_TTL_SECONDS = Math.floor(SESSION_TOKEN_TTL_MS / 1000);
export const SESSION_TOUCH_INTERVAL_MS = 30_000;
export const ALL_SESSION_KINDS: readonly SessionKind[] = ["browser", "mobile", "telegram"];
export const SESSION_KIND_FIELDS = { browser: "browserSessionToken", mobile: "mobileSessionToken", telegram: "telegramSessionToken" } as const;

export const normalizeSessionKind = (v: unknown, fb: SessionKind = "browser"): SessionKind => { const t = String(v || "").trim().toLowerCase(); return t === "mobile" || t === "telegram" || t === "browser" ? t : fb; };
export function resolveRequestedSessionKind(req: { headers?: Record<string, any> }, mobile?: boolean): SessionKind {
  if (mobile) return "mobile";
  const h = String(req?.headers?.["x-justforward-mobile"] || "").trim().toLowerCase();
  return h && h !== "0" && h !== "false" ? "mobile" : "browser";
}
export const getSessionKindField = (kind: SessionKind) => SESSION_KIND_FIELDS[kind];
export const encodeSessionLease = (sid: string, activeAt = Date.now()) => JSON.stringify({ sid, activeAt });

export function parseSessionLease(value?: string | null): SessionLease | null {
  const t = String(value || "").trim();
  if (!t) return null;
  try {
    const d = JSON.parse(t) as Record<string, unknown>, sid = String(d.sid || "").trim(), activeAt = Number(d.activeAt);
    return sid && Number.isFinite(activeAt) && activeAt > 0 ? { sid, activeAt } : null;
  } catch { return null; }
}

export const isSessionLeaseActive = (lease: SessionLease | null, now = Date.now()) => !!lease?.sid && lease.activeAt > 0 && now - lease.activeAt <= SESSION_ACTIVE_LEASE_TTL_MS;
export const isSessionLeaseOwnedByAnother = (lease: SessionLease | null, sid: string, now = Date.now()) => isSessionLeaseActive(lease, now) && lease?.sid !== sid;
export const hasOtherUserSessionLease = (user: Record<string, any> | null | undefined, sid: string) => !!user && !!sid && ALL_SESSION_KINDS.some((k) => { const l = parseSessionLease(String(user[SESSION_KIND_FIELDS[k]] || "")); return !!l?.sid && l.sid !== sid; });
export const getReplacedSessionSidForLogin = (lease: SessionLease | null, sid: string, now = Date.now()) => (isSessionLeaseOwnedByAnother(lease, sid, now) ? lease!.sid : null);
export const shouldRefreshSessionLease = (lease: SessionLease | null, sid: string, now = Date.now()) => !lease || lease.sid !== sid || lease.activeAt <= 0 || now - lease.activeAt >= SESSION_ACTIVE_LEASE_REFRESH_MS;

export function stripSessionSensitiveFields<T extends Record<string, any>>(user: T | null | undefined) {
  if (!user) return user as T | null | undefined;
  const { password: _p, googleSubject: _g, browserSessionToken: _b, mobileSessionToken: _m, telegramSessionToken: _t, discordBindCode: _db, discordBindCodeExpiresAt: _dbe, discordLoginCode: _dl, discordLoginCodeExpiresAt: _dle, telegramBindCode: _tb, telegramBindCodeExpiresAt: _tbe, telegramLoginCode: _tl, telegramLoginCodeExpiresAt: _tle, ...safeUser } = user as Record<string, any>;
  return safeUser as T;
}
