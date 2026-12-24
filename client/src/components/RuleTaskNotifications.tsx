import { useEffect, useRef, useSyncExternalStore } from "react";
import { toast } from "@/lib/localizedToast";
import { CheckCircleIcon, SpinnerGapIcon, WarningCircleIcon, XIcon } from "@phosphor-icons/react";
import { IconMorph } from "@/components/ui/icon-switch";
import { Progress } from "@/components/ui/progress";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useAuth } from "@/_core/hooks/useAuth";
import { trpc } from "@/lib/trpc";
import { t, useLanguage } from "@/i18n";
import { configureRuleTasks, dismissRuleTask, ruleTaskScope, ruleTaskTracker, updateRuleTasks, type TrackedRuleTask } from "@/lib/ruleTaskTracker";
import type { RuleTaskSnapshot } from "@shared/ruleTaskQueue";

function summarizeTaskFailures(results: RuleTaskSnapshot["results"]) {
  if (!Array.isArray(results) || results.length === 0) return { items: [] as Array<{ message: string; count: number }>, remaining: 0 };
  const counts = new Map<string, number>();
  for (const row of results) { if (row.status === "failed") { const msg = String(row.error || "").trim() || t("执行失败"); counts.set(msg, (counts.get(msg) || 0) + 1); } }
  const entries = Array.from(counts.entries()).map(([message, count]) => ({ message, count }));
  return { items: entries.slice(0, 3), remaining: entries.slice(3).reduce((s, e) => s + e.count, 0) };
}

export function RuleTaskProgress({ task, lost, onStop, onDismiss }: { task: RuleTaskSnapshot; lost?: boolean; onStop?: () => void; onDismiss?: () => void }) {
  useLanguage();
  const done = !!task.finishedAt || lost, processed = task.completed - task.cancelled, percent = task.total ? Math.min(100, Math.floor((processed * 100) / task.total)) : 0;
  const failed = lost || task.failed > 0 || task.cancelled > 0, iconState = done ? (failed ? "failed" : "success") : "running";
  const status = lost ? t("任务状态待核对") : task.state === "cancelled" ? t("已停止") : done ? (task.failed ? t(task.failed === task.total ? "执行失败" : "部分执行失败") : task.skipped === task.total ? t("处理完成") : t("执行成功")) : task.state === "queued" ? t("排队中") : t("执行中");
  const failureSummary = done && task.failed > 0 ? summarizeTaskFailures(task.results) : null;
  return <div className="geist-card w-[min(356px,calc(100vw-2rem))] p-4 text-card-foreground" role="status">
    <div className="flex items-start gap-2">
      <IconMorph className="mt-0.5 shrink-0" activeKey={iconState} items={[{ key: "running", icon: <SpinnerGapIcon className={`size-4 text-foreground ${iconState === "running" ? "justforward-icon-spin" : ""}`} /> }, { key: "success", icon: <CheckCircleIcon className="size-4 text-[var(--ink-terminal)]" /> }, { key: "failed", icon: <WarningCircleIcon className="size-4 text-destructive" /> }]} />
      <div className="min-w-0 flex-1">
        <div className="truncate text-[13px] font-medium">{t(task.title)}</div>
        <div className="mt-1 flex items-center justify-between gap-3 font-mono text-[11px] tabular-nums text-muted-foreground"><span>{status} {processed} / {task.total}</span><span>{percent}%</span></div>
      </div>
      {done && <button type="button" data-icon-button="true" className="pearl-button -mr-2 -mt-2 inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-[4px] text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30" aria-label={t("关闭")} onClick={onDismiss}><XIcon className="size-3.5" /></button>}
    </div>
    {!lost && <Progress value={processed} max={task.total} aria-label={status} className="mt-3 h-1" indicatorClassName={failed ? "bg-destructive" : undefined} />}
    {lost ? <p className="mt-2 text-xs leading-5 text-muted-foreground">{t("面板可能已重启或任务已过期，请核对规则后再操作，不要重复提交")}</p>
      : <div className="mt-2 flex items-center justify-between gap-2 font-mono text-[11px] tabular-nums text-muted-foreground">
        <span>{t("成功 {0} · 失败 {1} · 跳过 {2}", [task.succeeded, task.failed, task.skipped])}{task.cancelled ? t(" · 未执行 {0}", [task.cancelled]) : ""}</span>
        {!done && onStop && <Tooltip><TooltipTrigger asChild><button type="button" className="pearl-button inline-flex min-h-8 shrink-0 items-center rounded-[4px] px-2 text-foreground underline-offset-2 hover:bg-muted hover:underline" onClick={onStop}>{t("停止排队")}</button></TooltipTrigger><TooltipContent>{t("当前项执行完后停止，不撤销已完成操作")}</TooltipContent></Tooltip>}
      </div>}
    {failureSummary && failureSummary.items.length > 0 && <ul className="mt-2 space-y-1 border-t border-border pt-2 text-xs tabular-nums text-muted-foreground">
      {failureSummary.items.map((e) => <li key={e.message} className="line-clamp-2 break-words">{e.message}{e.count > 1 ? ` (×${e.count})` : ""}</li>)}
      {failureSummary.remaining > 0 && <li className="text-[11px] text-muted-foreground/80">{t("其余 {0} 项失败原因未展开", [failureSummary.remaining])}</li>}
    </ul>}
  </div>;
}

export default function RuleTaskNotifications() {
  const { user } = useAuth(), utils = trpc.useUtils();
  const all = useSyncExternalStore(ruleTaskTracker.subscribe, ruleTaskTracker.snapshot, ruleTaskTracker.snapshot);
  const scope = user ? ruleTaskScope(user.id) : "", tracked = all.filter((r) => r.ownerId === user?.id && r.scope === scope);
  const ids = tracked.filter((r) => !r.task.finishedAt && !r.lost).map((r) => r.task.id);
  const query = trpc.rules.taskStatus.useQuery({ ids }, { enabled: !!user && !(user as any).mustChangePassword && ids.length > 0, retry: false, staleTime: 0, refetchInterval: (q) => Math.min(10_000, 1500 * 2 ** Math.min(q.state.fetchFailureCount, 3)), refetchIntervalInBackground: false, refetchOnWindowFocus: true });
  const cancel = trpc.rules.cancelTask.useMutation({ onSuccess: () => { void query.refetch(); }, onError: (e) => toast.error(e.message) });
  const finished = useRef(new Set<string>()), shown = useRef(new Map<string, TrackedRuleTask>());
  useEffect(() => { if (user) configureRuleTasks(user.id); }, [user?.id, scope]);
  useEffect(() => { if (user && query.data) updateRuleTasks(user.id, query.data.instanceId, ids, query.data.tasks); }, [query.data, user?.id]);
  useEffect(() => {
    const visible = new Set(tracked.map((r) => r.task.id));
    for (const id of finished.current) if (!visible.has(id)) finished.current.delete(id);
    for (const id of shown.current.keys()) if (!visible.has(id)) { toast.dismiss(`rule-task:${id}`); shown.current.delete(id); }
    for (const row of tracked) {
      if (shown.current.get(row.task.id) === row) continue;
      shown.current.set(row.task.id, row);
      const done = !!row.task.finishedAt || row.lost, onDoneDismiss = () => { if (done) dismissRuleTask(row.task.id); };
      toast.custom(() => <RuleTaskProgress task={row.task} lost={row.lost} onStop={() => cancel.mutate({ id: row.task.id })} onDismiss={() => { toast.dismiss(`rule-task:${row.task.id}`); dismissRuleTask(row.task.id); }} />, { id: `rule-task:${row.task.id}`, dismissible: !!done, onAutoClose: onDoneDismiss, onDismiss: onDoneDismiss, duration: done ? (row.lost || row.task.failed || row.task.cancelled ? 30_000 : 8_000) : Infinity });
      if (done && !finished.current.has(row.task.id)) { finished.current.add(row.task.id); void Promise.all([utils.rules.invalidate(), utils.auth.me.invalidate()]); }
    }
  }, [all, user?.id, scope]);
  return null;
}
