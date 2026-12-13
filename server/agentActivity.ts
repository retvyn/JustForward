import { HOST_ONLINE_TTL_MS } from "./hostHeartbeatPolicy";

const seenAtMap = new Map<number, number>();

export function recordAuthenticatedAgentActivity(hostIdVal: unknown, seenAt = Date.now()) {
  const id = Number(hostIdVal);
  if (Number.isInteger(id) && id > 0 && Number.isFinite(seenAt)) seenAtMap.set(id, Math.max(seenAtMap.get(id) || 0, seenAt));
}
export const getLastAuthenticatedAgentActivity = (hostIdVal: unknown) => { const id = Number(hostIdVal); return Number.isInteger(id) && id > 0 ? (seenAtMap.get(id) ?? null) : null; };
export function hasRecentAuthenticatedAgentActivity(hostIdVal: unknown, now = Date.now(), ttlMs = HOST_ONLINE_TTL_MS) {
  const id = Number(hostIdVal), seen = seenAtMap.get(id);
  if (seen === undefined) return false;
  if (now - seen <= ttlMs) return true;
  seenAtMap.delete(id);
  return false;
}
export function partitionHostsByRecentAgentActivity<T extends { id?: unknown }>(hosts: T[], now = Date.now(), ttlMs = HOST_ONLINE_TTL_MS) {
  const active: T[] = [], stale: T[] = [];
  for (const h of hosts) (hasRecentAuthenticatedAgentActivity(h?.id, now, ttlMs) ? active : stale).push(h);
  return { active, stale };
}
export const clearAuthenticatedAgentActivity = (hostIdVal?: unknown) => { if (hostIdVal === undefined) seenAtMap.clear(); else seenAtMap.delete(Number(hostIdVal)); };
