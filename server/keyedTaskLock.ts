import { AsyncLocalStorage } from "node:async_hooks";

const pendingTasks = new Map<string, { tail: Promise<void>; depth: number }>();
const trafficBillingLockContext = new AsyncLocalStorage<Map<string, { active: boolean }>>();

export const trafficBillingUserLockKey = (userId: unknown) => { const id = Number(userId || 0); return `traffic-billing-user:${Number.isFinite(id) && id > 0 ? Math.floor(id) : 0}`; };

export async function withKeyedTaskLock<T>(keyValue: unknown, task: () => Promise<T>): Promise<T> {
  const key = String(keyValue || "").trim();
  if (!key) return task();
  const prev = pendingTasks.get(key);
  let release!: () => void;
  const cur = { tail: new Promise<void>((r) => { release = r; }), depth: (prev?.depth || 0) + 1 };
  pendingTasks.set(key, cur);
  if (prev) await prev.tail;
  try { return await task(); }
  finally { release(); if (pendingTasks.get(key) === cur) pendingTasks.delete(key); }
}

export async function withTrafficBillingUserLock<T>(userId: unknown, task: () => Promise<T>): Promise<T> {
  const key = trafficBillingUserLockKey(userId), inherited = trafficBillingLockContext.getStore();
  if (inherited?.get(key)?.active) return task();
  return withKeyedTaskLock(key, () => {
    const token = { active: true }, held = new Map(inherited);
    held.set(key, token);
    return trafficBillingLockContext.run(held, async () => { try { return await task(); } finally { token.active = false; } });
  });
}

export const keyedTaskDepth = (keyValue: unknown) => pendingTasks.get(String(keyValue || "").trim())?.depth || 0;
export const clearKeyedTaskLocksForTest = () => { pendingTasks.clear(); };
