import { performance } from "node:perf_hooks";
import { dashboardSummaries, operationsSummaries } from "./backgroundSummaryCache";
import { databaseHealth } from "./databaseHealthState";
import { createNonOverlappingScheduledTask } from "./scheduler";

let stop: (() => void) | undefined, activeTimer: ReturnType<typeof setTimeout> | undefined;
export const isDashboardSummaryRefreshTimerArmed = () => activeTimer !== undefined;
export function startDashboardSummaryRefresh() {
  if (stop) return stop;
  let lastWarning = -Infinity, stopped = false, running = false, scheduledAt = Infinity;
  const clearTimer = () => { if (activeTimer !== undefined) { clearTimeout(activeTimer); activeTimer = undefined; } scheduledAt = Infinity; };
  const run = createNonOverlappingScheduledTask("user dashboard summaries", async () => {
    const failed = (await dashboardSummaries.refreshDue(100)).failed + (await operationsSummaries.refreshDue(25)).failed, now = performance.now();
    if (failed && now - lastWarning > 60_000) { lastWarning = now; console.warn(`[DashboardSummary] ${failed} refreshes failed; previous summaries retained`); }
  }, { shouldRun: () => databaseHealth.snapshot().state === "healthy" });
  const schedule = () => {
    if (stopped || running) return;
    const a = dashboardSummaries.nextWakeDelayMs(), b = operationsSummaries.nextWakeDelayMs(), min = a === null ? b : b === null ? a : Math.min(a, b);
    if (min === null) { clearTimer(); return; }
    const delay = Math.min(2_147_483_647, Math.max(1, Math.ceil(databaseHealth.snapshot().state === "healthy" ? min : Math.max(min, 5_000)))), now = performance.now(), targetAt = now + delay;
    if (activeTimer !== undefined && scheduledAt >= now && scheduledAt <= targetAt + 50) return;
    clearTimer(); scheduledAt = targetAt;
    activeTimer = setTimeout(() => { activeTimer = undefined; scheduledAt = Infinity; if (stopped) return; running = true; void run().finally(() => { running = false; if (!stopped) schedule(); }); }, delay);
    activeTimer.unref?.();
  };
  const unsubDash = dashboardSummaries.onActivity(schedule), unsubOps = operationsSummaries.onActivity(schedule);
  schedule();
  return (stop = () => { stopped = true; unsubDash(); unsubOps(); clearTimer(); stop = undefined; });
}
