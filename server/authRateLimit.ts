import { createHash } from "node:crypto";
import { pruneMapEntries, setBoundedMapValue } from "./boundedCache";
import { registerDatabaseCloseHook } from "./dbRuntime";
import { normalizeClientIp } from "./trustProxy";

export type AuthRateLimitState = { limited: boolean; retryAfterSeconds: number };
type FailureEntry = { count: number; lastFailAt: number };

export const LOGIN_FAIL_WINDOW_MS = 30 * 60 * 1000, LOGIN_BLOCK_MS = 15 * 60 * 1000;
export const LOGIN_BLOCK_THRESHOLD_PER_ACCOUNT = 8, LOGIN_BLOCK_THRESHOLD_PER_IP = 40;

const pairStore = new Map<string, FailureEntry>(), accountStore = new Map<string, FailureEntry>(), ipStore = new Map<string, FailureEntry>(), MAX_KEYS = 50_000;
let pruneTimer: ReturnType<typeof setInterval> | null = null;
const stopPruneTimer = () => { if (pruneTimer) { clearInterval(pruneTimer); pruneTimer = null; } };
const ensurePruneTimer = () => {
  if (pruneTimer) return;
  pruneTimer = setInterval(() => pruneAuthRateLimitState(), 5 * 60 * 1000);
  pruneTimer.unref?.();
};
const normUser = (u: string) => {
  const s = String(u || "").trim().toLowerCase();
  return s.length > 128 ? `sha256:${createHash("sha256").update(s).digest("hex")}` : s;
};
export const getAuthAttemptKey = (ip: string, user: string) => `${normalizeClientIp(ip)}:${normUser(user)}`;

function activeEntry(store: Map<string, FailureEntry>, key: string, now = Date.now()) {
  const e = store.get(key);
  if (!e) return null;
  if (now - e.lastFailAt < LOGIN_FAIL_WINDOW_MS) return e;
  store.delete(key);
  return null;
}
function record(store: Map<string, FailureEntry>, key: string, now = Date.now()) {
  const e = activeEntry(store, key, now);
  setBoundedMapValue(store, key, e ? (e.count += 1, e.lastFailAt = now, e) : { count: 1, lastFailAt: now }, MAX_KEYS);
  ensurePruneTimer();
}

export function recordAuthFailure(ip: string, user: string, now = Date.now()) {
  record(pairStore, getAuthAttemptKey(ip, user), now);
  record(accountStore, normUser(user), now);
  record(ipStore, normalizeClientIp(ip), now);
}
export function recordPasswordFailure(ip: string, user: string, now = Date.now()) {
  record(pairStore, getAuthAttemptKey(ip, user), now);
  record(ipStore, normalizeClientIp(ip), now);
}

export function authRateLimitState(ip: string, user: string, now = Date.now()): AuthRateLimitState {
  for (const [store, key, threshold] of [[pairStore, getAuthAttemptKey(ip, user), LOGIN_BLOCK_THRESHOLD_PER_ACCOUNT], [accountStore, normUser(user), LOGIN_BLOCK_THRESHOLD_PER_ACCOUNT], [ipStore, normalizeClientIp(ip), LOGIN_BLOCK_THRESHOLD_PER_IP]] as const) {
    const e = activeEntry(store, key, now);
    if (e && e.count >= threshold && e.lastFailAt + LOGIN_BLOCK_MS > now) return { limited: true, retryAfterSeconds: Math.max(1, Math.ceil((e.lastFailAt + LOGIN_BLOCK_MS - now) / 1000)) };
  }
  return { limited: false, retryAfterSeconds: 0 };
}

export function clearAuthAccountFailures(ip: string, user: string) {
  pairStore.delete(getAuthAttemptKey(ip, user)); accountStore.delete(normUser(user));
  if (pairStore.size === 0 && accountStore.size === 0 && ipStore.size === 0) stopPruneTimer();
}
export function pruneAuthRateLimitState(now = Date.now()) {
  const exp = (e: FailureEntry) => now - e.lastFailAt >= LOGIN_FAIL_WINDOW_MS;
  pruneMapEntries(pairStore, exp); pruneMapEntries(accountStore, exp); pruneMapEntries(ipStore, exp);
  if (pairStore.size === 0 && accountStore.size === 0 && ipStore.size === 0) stopPruneTimer();
}
export function clearAuthRateLimitState() { pairStore.clear(); accountStore.clear(); ipStore.clear(); stopPruneTimer(); }
export function clearAuthRateLimitStateForTests() { clearAuthRateLimitState(); }
export const authRateLimitStoreSizesForTests = () => ({ failures: pairStore.size + accountStore.size + ipStore.size });
export const hasAuthRateLimitPruneTimerForTests = () => pruneTimer !== null;

registerDatabaseCloseHook(clearAuthRateLimitState);
