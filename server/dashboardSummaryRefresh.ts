import { performance } from "node:perf_hooks";
import { dashboardSummaries, operationsSummaries } from "./backgroundSummaryCache";
import { databaseHealth } from "./databaseHealthState";
import { createNonOverlappingScheduledTask } from "./scheduledTask";

const UNHEALTHY_RETRY_MS = 5_000;
const MAX_TIMER_DELAY_MS = 2_147_483_647;
let stop: (() => void) | undefined;
let activeTimer: ReturnType<typeof setTimeout> | undefined;

export const isDashboardSummaryRefreshTimerArmed = () => activeTimer !== undefined;

export function startDashboardSummaryRefresh() {
  if (stop) return stop;
  let lastWarning = -Infinity, stopped = false, running = false, scheduledAt = Infinity;
  const clearTimer = () => {
    if (activeTimer !== undefined) { clearTimeout(activeTimer); activeTimer = undefined; }
    scheduledAt = Infinity;
  };
  const nextDelayMs = (): number | null => {
    const a = dashboardSummaries.nextWakeDelayMs();
    const b = operationsSummaries.nextWakeDelayMs();
    const min = a === null ? b : b === null ? a : Math.min(a, b);
    if (min === null) return null;
    const raw = databaseHealth.snapshot().state === "healthy" ? min : Math.max(min, UNHEALTHY_RETRY_MS);
    return Math.min(MAX_TIMER_DELAY_MS, Math.max(1, Math.ceil(raw)));
  };
  const run = createNonOverlappingScheduledTask("user dashboard summaries", async () => {
    const result = await dashboardSummaries.refreshDue(100);
    const operations = await operationsSummaries.refreshDue(25);
    const monoNow = performance.now();
    if ((result.failed + operations.failed) && monoNow - lastWarning > 60_000) {
      lastWarning = monoNow;
      console.warn(`[DashboardSummary] ${result.failed + operations.failed} refreshes failed; previous summaries retained`);
    }
  }, { shouldRun: () => databaseHealth.snapshot().state === "healthy" });

  // Demand-driven scheduling: zero timer wakeups while both caches are empty;
  // arms one-shot timers using monotonic performance.now() for the earliest due
  // refresh or idle eviction, immune to wall-clock adjustments.
  const schedule = () => {
    if (stopped || running) return;
    const delay = nextDelayMs();
    if (delay === null) { clearTimer(); return; }
    const monoNow = performance.now();
    const targetAt = monoNow + delay;
    if (activeTimer !== undefined && scheduledAt >= monoNow && scheduledAt <= targetAt + 50) return;
    clearTimer();
    scheduledAt = targetAt;
    activeTimer = setTimeout(() => {
      activeTimer = undefined;
      scheduledAt = Infinity;
      if (stopped) return;
      running = true;
      void run().finally(() => {
        running = false;
        if (!stopped) schedule();
      });
    }, delay);
    activeTimer.unref?.();
  };

  const unsubDash = dashboardSummaries.onActivity(schedule);
  const unsubOps = operationsSummaries.onActivity(schedule);
  schedule();
  stop = () => {
    stopped = true;
    unsubDash();
    unsubOps();
    clearTimer();
    stop = undefined;
  };
  return stop;
}
