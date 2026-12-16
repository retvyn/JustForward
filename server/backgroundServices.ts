import { startScheduler } from "./scheduler";
import { isDevPanelMode } from "./devPanel";
import { startDashboardSummaryRefresh } from "./dashboardSummaryRefresh";

let backgroundServicesStarted = false;
let stopSummaryRefresh: (() => void) | null = null;
let stopSchedulerHandle: (() => void) | null = null;

export function startBackgroundServices() {
  if (backgroundServicesStarted) return false;
  // Safe local summary work is also needed in dev mode.
  stopSummaryRefresh = startDashboardSummaryRefresh();
  if (isDevPanelMode()) {
    backgroundServicesStarted = true;
    console.info("[DevPanel] Background scheduler is disabled in local development panel mode");
    return true;
  }
  backgroundServicesStarted = true;
  stopSchedulerHandle = startScheduler();
  return true;
}

export function stopBackgroundServices() {
  backgroundServicesStarted = false;
  stopSchedulerHandle?.();
  stopSchedulerHandle = null;
  stopSummaryRefresh?.();
  stopSummaryRefresh = null;
}
