import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";

const pendingTasks = new Map<string, { tail: Promise<void>; depth: number }>();
const trafficBillingLockContext = new AsyncLocalStorage<Map<string, { active: boolean }>>();

const normKey = (keyValue: unknown) => {
  const s = String(keyValue || "").trim();
  return s.length > 256 ? `sha256:${createHash("sha256").update(s).digest("hex")}` : s;
};

export const trafficBillingUserLockKey = (userId: unknown) => { const id = Number(userId || 0); return `traffic-billing-user:${Number.isFinite(id) && id > 0 ? Math.floor(id) : 0}`; };

export async function withKeyedTaskLock<T>(keyValue: unknown, task: () => Promise<T>): Promise<T> {
  const key = normKey(keyValue);
  if (!key) return task();
  let bucket = pendingTasks.get(key);
  if (!bucket) {
    bucket = { tail: Promise.resolve(), depth: 0 };
    pendingTasks.set(key, bucket);
  }
  const prevTail = bucket.tail;
  let release!: () => void;
  const nextTail = new Promise<void>((r) => { release = r; });
  bucket.tail = nextTail;
  bucket.depth += 1;
  if (bucket.depth > 1) await prevTail;
  try { return await task(); }
  finally {
    bucket.depth = Math.max(0, bucket.depth - 1);
    release();
    if (bucket.depth === 0 && pendingTasks.get(key) === bucket) pendingTasks.delete(key);
  }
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

export const keyedTaskDepth = (keyValue: unknown) => pendingTasks.get(normKey(keyValue))?.depth || 0;
export const keyedTaskMapSize = () => pendingTasks.size;
export const clearKeyedTaskLocksForTest = () => { pendingTasks.clear(); };
