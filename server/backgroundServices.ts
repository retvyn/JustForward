import { startScheduler } from "./scheduler";
import { isDevPanelMode } from "./devPanel";
import { startDashboardSummaryRefresh } from "./dashboardSummaryRefresh";

let backgroundServicesStarted = false;

export function startBackgroundServices() {
  if (backgroundServicesStarted) return false;
  // Safe local summary work is also needed in dev mode.
  startDashboardSummaryRefresh();
  if (isDevPanelMode()) {
    backgroundServicesStarted = true;
    console.info("[DevPanel] Background scheduler is disabled in local development panel mode");
    return true;
  }
  backgroundServicesStarted = true;
  startScheduler();
  return true;
}
