import type { RuleTaskAction, RuleTaskSnapshot } from "@shared/ruleTaskQueue";
import { t } from "@/i18n";

export type TrackedRuleTask = { ownerId: number; scope: string; instanceId: string; task: RuleTaskSnapshot; lost?: boolean };
let tasks: TrackedRuleTask[] = [], scope = "";
const listeners = new Set<() => void>();
const boundedTasks = (rows: TrackedRuleTask[]) => {
  const p = rows.filter((r) => !r.task.finishedAt && !r.lost).slice(0, 20);
  const rem = Math.max(0, 20 - p.length);
  return rem > 0 ? [...p, ...rows.filter((r) => r.task.finishedAt || r.lost).slice(-rem)] : p;
};
export const ruleTaskTracker = { subscribe(fn: () => void) { listeners.add(fn); return () => { listeners.delete(fn); }; }, snapshot: () => tasks };
export const ruleTaskScope = (userId: number) => `${typeof window === "undefined" ? "" : window.location.origin}:${userId}`;
function publish() {
  try { sessionStorage.setItem(`justforward.ruleTasks:${scope}`, JSON.stringify(tasks.filter((r) => !r.task.finishedAt && !r.lost).map((r) => ({ ...r, task: { ...r.task, results: undefined } })))); } catch {}
  for (const fn of listeners) fn();
}
export function configureRuleTasks(userId: number) {
  const next = ruleTaskScope(userId);
  if (next === scope) return;
  scope = next; tasks = [];
  try {
    const saved = JSON.parse(sessionStorage.getItem(`justforward.ruleTasks:${scope}`) || "[]");
    if (Array.isArray(saved)) tasks = saved.filter((r) => r?.scope === scope && r.ownerId === userId && typeof r.instanceId === "string"
      && /^[\da-f]{8}-[\da-f]{4}-[1-8][\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/i.test(r.task?.id)
      && typeof r.task.title === "string" && r.task.title.length <= 80 && ["queued", "running"].includes(r.task.state)
      && !r.task.finishedAt && r.task.total > 0 && r.task.total <= 5000 && r.task.completed <= r.task.total
      && ["total", "completed", "succeeded", "failed", "skipped", "cancelled"].every((k) => Number.isSafeInteger(r.task[k]) && r.task[k] >= 0)
      && r.task.completed === r.task.succeeded + r.task.failed + r.task.skipped + r.task.cancelled).slice(0, 20);
  } catch {}
  publish();
}
export function registerRuleTask(userId: number, instanceId: string, task: RuleTaskSnapshot) {
  configureRuleTasks(userId);
  tasks = boundedTasks([...tasks.filter((r) => r.task.id !== task.id), { ownerId: userId, scope, instanceId, task }]);
  publish();
}
export function updateRuleTasks(userId: number, instanceId: string, ids: string[], snapshots: Array<RuleTaskSnapshot | null>) {
  const exp = ruleTaskScope(userId);
  if (scope !== exp) return;
  const byId = new Map(ids.map((id, i) => [id, snapshots[i]]));
  tasks = tasks.map((r) => {
    if (!byId.has(r.task.id) || r.scope !== exp || r.task.finishedAt || r.lost) return r;
    const task = byId.get(r.task.id);
    return r.instanceId !== instanceId || !task ? { ...r, lost: true } : { ...r, task };
  });
  publish();
}
export function dismissRuleTask(id: string) { tasks = tasks.filter((r) => r.task.id !== id || (!r.task.finishedAt && !r.lost)); publish(); }
export function waitForRuleTask(userId: number, id: string): Promise<RuleTaskSnapshot> {
  const exp = ruleTaskScope(userId);
  return new Promise((resolve, reject) => {
    const check = () => {
      const row = tasks.find((r) => r.task.id === id && r.scope === exp);
      if (!row || row.lost) { unsub(); reject(Error(t("任务记录已丢失或过期，请核对规则后再操作，不要重复提交"))); }
      else if (row.task.finishedAt) { unsub(); resolve(row.task); }
    };
    const unsub = ruleTaskTracker.subscribe(check);
    check();
  });
}

type SubmissionApi = {
  enqueue(input: { requestId: string; title: string; actions: RuleTaskAction[] }): Promise<{ instanceId: string; task: RuleTaskSnapshot }>;
  lookup(input: { requestId: string }): Promise<{ instanceId: string; task: RuleTaskSnapshot | null }>;
};
export async function submitRuleTask(api: SubmissionApi, userId: number, title: string, actions: RuleTaskAction[], onAccepted?: () => void) {
  configureRuleTasks(userId);
  const exp = ruleTaskScope(userId), requestId = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
  let accepted;
  try { accepted = await api.enqueue({ requestId, title, actions }); }
  catch (error) {
    const existing = await api.lookup({ requestId }).catch(() => null);
    if (!existing?.task) {
      const code = (error as any)?.data?.code;
      if (code && !["INTERNAL_SERVER_ERROR", "SERVICE_UNAVAILABLE", "TIMEOUT"].includes(code)) throw error;
      throw Error(t("任务提交结果暂无法确认，请核对规则后再操作，不要重复提交"));
    }
    accepted = { instanceId: existing.instanceId, task: existing.task };
  }
  if (scope !== exp) {
    try {
      const key = `justforward.ruleTasks:${exp}`, saved = JSON.parse(sessionStorage.getItem(key) || "[]");
      const own = Array.isArray(saved) ? saved.filter((r) => r?.ownerId === userId && r.scope === exp && r.task?.id !== accepted.task.id) : [];
      sessionStorage.setItem(key, JSON.stringify(boundedTasks([...own, { ownerId: userId, scope: exp, instanceId: accepted.instanceId, task: accepted.task }])));
    } catch {}
    throw Error(t("任务已提交，请使用原账号查看执行情况"));
  }
  registerRuleTask(userId, accepted.instanceId, accepted.task);
  onAccepted?.();
  return waitForRuleTask(userId, accepted.task.id);
}
