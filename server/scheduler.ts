import * as db from "./db";
import { LATENCY_HISTORY_HOURS } from "../shared/latencyHistory";
import { reconcileRuleLimits } from "./ruleLimits";
import { refreshUserRuleAgents } from "./userAgentRefresh";
import { appendPanelLog } from "./_core/panelLogger";
import { parseSelfTestMeta } from "./agentRouteUtils";
import { recordTunnelHopTestResult } from "./tunnelHopTestState";
import { recoverManualTunnelProbeBatches, settleManualTunnelProbeBatch } from "./tunnelManualProbe";
import { recoverRuleTunnelProbeBatches, settleRuleTunnelProbeBatch } from "./ruleTunnelManualProbe";
import { recoverForwardChainProbeBatches, settleForwardChainProbeBatch } from "./forwardChainManualProbe";
import { clearRuleLatencyQueryCaches } from "./ruleLatencyQueryCache";
import { structuredLinkTestMessage, tunnelHopLatencyMode, tunnelHopModeText } from "./linkTestMessages";
import { cleanOldAddressGeoCache } from "./hostGeo";
import { cleanOperationsHistory } from "./repositories/operationsRepository";
import { cleanOldAuthSessions } from "./repositories/sessionRepository";
import { runHistoryMaintenance } from "./historyMaintenance";
import { createNonOverlappingScheduledTask as createScheduledTask } from "./scheduledTask";
import { databaseHealth } from "./databaseHealthState";
import { SELF_TEST_TIMEOUT_SECONDS, selfTestTimeoutSeconds, selfTestSweepActivity, startSelfTestSweepTimer } from "./selfTestTiming";
import { billingMonthlyBoundary, billingStartOfCalendarDay } from "@shared/billingTime";
import { AGENT_UPGRADE_REQUEST_TTL_MS } from "./agentUpgradeRollout";

type TimedOutForwardTest = { id: number; ruleId: number; hostId: number; message: string | null; requestMessage?: string | null; batchId?: string | null; timeoutSeconds?: number };

const BATCH_SETTLERS: ReadonlyArray<readonly [string, (batchId: string) => Promise<unknown>]> = [
  ["rt-", settleRuleTunnelProbeBatch], ["tp-", settleManualTunnelProbeBatch], ["fc-", settleForwardChainProbeBatch],
];
const recoverAllProbeBatches = async () => { await recoverManualTunnelProbeBatches(); await recoverRuleTunnelProbeBatches(); await recoverForwardChainProbeBatches(); };

async function runMonthlyTrafficReset() {
  try {
    const now = new Date(), users = await db.getUsersForAutoReset(now);
    for (const u of users) {
      const day = Math.min(28, Math.max(1, Math.floor(Number(u.trafficResetDay) || 1)));
      if (!await db.resetUserTrafficForCycle(u.id, billingMonthlyBoundary(now, day), now)) continue;
      if ((await db.recoverUserForwardAccessIfEligible(u.id)).restored) await refreshUserRuleAgents(u.id, "traffic-reset-forward-restored");
      console.log(`[Scheduler] Auto-reset traffic for user ${u.id} (${u.username})`);
    }
    if (users.length > 0) console.log(`[Scheduler] Monthly traffic reset: ${users.length} user(s) reset`);

    const resetHosts = await db.getHostsForTrafficAutoReset(now);
    let hostResetCount = 0;
    for (const h of resetHosts) {
      const day = Math.min(28, Math.max(1, Math.floor(Number(h.trafficResetDay) || 1)));
      if (!await db.resetHostTrafficForCycle(Number(h.id), billingMonthlyBoundary(now, day), now)) continue;
      hostResetCount += 1;
      console.log(`[Scheduler] Auto-reset monthly traffic for host ${h.id} (${h.name})`);
    }
    if (hostResetCount > 0) console.log(`[Scheduler] Monthly traffic reset: ${hostResetCount} host(s) reset`);
  } catch (e) { console.error("[Scheduler] Monthly traffic reset error:", e); }
}

async function runExpirationCheck() {
  try {
    const expired = await db.getExpiredUsers();
    for (const u of expired) {
      await db.setUserForwardAccess(u.id, false, "expired");
      await refreshUserRuleAgents(u.id, "user-expired");
      console.log(`[Scheduler] User ${u.id} (${u.username}) expired, disabled all rules`);
    }
    if (expired.length > 0) console.log(`[Scheduler] Expiration check: ${expired.length} user(s) expired`);
  } catch (e) { console.error("[Scheduler] Expiration check error:", e); }
}

async function settleTimedOutTunnelTests(timedOutTests: TimedOutForwardTest[], defaultSec: number) {
  const settledTunnels = new Set<number>(), settledBatches = new Set<string>();
  const commit = async (tunnelId: number, success: boolean, latencyMs: number | null, message: string, level: "info" | "warn", logLine: string) => {
    if (!Number.isFinite(tunnelId) || tunnelId <= 0 || settledTunnels.has(tunnelId)) return;
    settledTunnels.add(tunnelId);
    if (success) await db.updateTunnelRunningStatus(tunnelId, true);
    await db.updateTunnelTestResult(tunnelId, { status: success ? "success" : "failed", latencyMs: success ? latencyMs : null, message });
    await db.insertTunnelLatencyStat({ tunnelId, latencyMs: success ? latencyMs : null, isTimeout: !success }, { message });
    appendPanelLog(level, logLine);
  };
  for (const t of timedOutTests) {
    const sec = Number(t.timeoutSeconds) > 0 ? Number(t.timeoutSeconds) : defaultSec, meta = parseSelfTestMeta(t.requestMessage ?? t.message);
    if (!meta) continue;
    if (t.batchId) {
      if (settledBatches.has(t.batchId)) continue;
      const entry = BATCH_SETTLERS.find(([p]) => t.batchId!.startsWith(p));
      if (entry) { settledBatches.add(t.batchId); await entry[1](t.batchId); continue; }
    }
    if (meta.kind === "tunnel") { await commit(meta.tunnelId, false, null, `隧道链路自测超时：Agent 未在 ${sec} 秒内上报结果`, "warn", `[TunnelTest] tunnel=${meta.tunnelId} timeout after ${sec}s test=${t.id} host=${t.hostId}`); continue; }
    if (meta.kind === "tunnel-hop") {
      const m = meta as any, hopLabel = String(m.hopLabel || "hop"), mode = tunnelHopLatencyMode(m), mt = tunnelHopModeText(mode);
      const agg = recordTunnelHopTestResult(Number(t.id), { success: false, latencyMs: null, message: `${mt.label}超时：${hopLabel} 未在 ${sec} 秒内上报结果`, hopLabel, routeLabel: typeof m.routeLabel === "string" ? m.routeLabel : null, groupKey: typeof m.groupKey === "string" ? m.groupKey : null, groupLabel: typeof m.groupLabel === "string" ? m.groupLabel : null }, { latencyMode: mode, successPrefix: mt.successPrefix, failurePrefix: mt.failurePrefix, totalLabel: mt.totalLabel });
      if (agg) await commit(Number(agg.tunnelId), agg.success, agg.latencyMs, structuredLinkTestMessage({ kind: mt.kind, tunnelId: Number(agg.tunnelId), message: agg.message, details: agg.details, totalLatencyMs: agg.latencyMs }), agg.success ? "info" : "warn", `[TunnelTest] tunnel=${agg.tunnelId} timeout aggregation success=${agg.success} test=${t.id} aggregate=true`);
      else appendPanelLog("warn", `[TunnelTest] tunnel=${meta.tunnelId} branch timeout test=${t.id} host=${t.hostId} hop=${hopLabel}`);
    }
  }
}

async function runSelfTestTimeoutSweep() {
  if (!selfTestSweepActivity.shouldSweep()) return;
  try {
    const timedOut = await db.timeoutStaleForwardTests(SELF_TEST_TIMEOUT_SECONDS, (t) => selfTestTimeoutSeconds(parseSelfTestMeta(t.requestMessage ?? t.message)));
    if (timedOut.length > 0) {
      await settleTimedOutTunnelTests(timedOut, SELF_TEST_TIMEOUT_SECONDS);
      for (const t of timedOut) {
        const meta = parseSelfTestMeta(t.requestMessage ?? t.message);
        if ((t.batchId && BATCH_SETTLERS.some(([p]) => t.batchId!.startsWith(p))) || meta?.kind === "tunnel" || meta?.kind === "tunnel-hop") continue;
        if (!meta || meta.kind === "forward-via-tunnel") { await db.insertTcpingStat({ ruleId: Number(t.ruleId), hostId: Number(t.hostId), latencyMs: null, isTimeout: true }); clearRuleLatencyQueryCaches(); }
        const tp = meta && "tunnelId" in meta && typeof meta.tunnelId === "number" ? ` tunnel=${meta.tunnelId}` : "";
        appendPanelLog("warn", `[SelfTest] rule=${t.ruleId}${tp} host=${t.hostId} timeout after ${Number(t.timeoutSeconds) > 0 ? Number(t.timeoutSeconds) : SELF_TEST_TIMEOUT_SECONDS}s test=${t.id}`);
      }
      console.log(`[Scheduler] Self-test timeout sweep: ${timedOut.length} test(s) marked as timeout`);
    }
    await recoverAllProbeBatches();
  } catch (e) { console.error("[Scheduler] Self-test timeout sweep error:", e); }
}

async function runTcpingCleanup() {
  await runHistoryMaintenance([
    ["host-metrics", () => db.cleanOldHostMetrics(72)], ["traffic-stats", () => db.cleanOldTrafficStats(72)],
    ["traffic-buckets", () => db.cleanOldTrafficStatBuckets(72)], ["tcping", () => db.cleanOldTcpingStats(LATENCY_HISTORY_HOURS)],
    ["tunnel-latency", () => db.cleanOldTunnelLatencyStats(LATENCY_HISTORY_HOURS)], ["forward-tests", () => db.cleanOldForwardTests(72)],
    ["forward-group-events", () => db.cleanOldForwardGroupEvents(72)], ["address-geo", cleanOldAddressGeoCache],
    ["operations", cleanOperationsHistory], ["auth-sessions", () => cleanOldAuthSessions()], ["reminder-markers", () => db.cleanOldReminderMarkers()],
  ], { shouldContinue: () => databaseHealth.snapshot().state !== "unavailable" });
}

let activeStopScheduler: (() => void) | null = null;
export const isSchedulerRunning = () => activeStopScheduler !== null;
export function stopScheduler() { activeStopScheduler?.(); }

const MAX_MIDNIGHT_DELAY_MS = 86_460_000;

export function computeNextMidnightDelayMs(nowMs = Date.now()) {
  const safeNow = Number.isFinite(nowMs) ? nowMs : Date.now();
  const target = billingStartOfCalendarDay(safeNow).getTime() + 86_401_000;
  return Math.min(MAX_MIDNIGHT_DELAY_MS, Math.max(1_000, target - safeNow));
}

export function startScheduler() {
  if (activeStopScheduler) return activeStopScheduler;
  let stopped = false;
  const timeouts = new Set<ReturnType<typeof setTimeout>>();
  const intervals = new Set<ReturnType<typeof setInterval>>();
  const cleanups: Array<() => void> = [];

  const trackTimeout = (cb: () => void, ms: number) => {
    const h = setTimeout(() => { timeouts.delete(h); if (!stopped) cb(); }, Math.min(2_147_483_647, Math.max(1, Math.floor(ms))));
    h.unref?.();
    timeouts.add(h);
    return h;
  };
  const trackInterval = (cb: () => void, ms: number) => {
    const h = setInterval(() => { if (!stopped) cb(); }, Math.min(2_147_483_647, Math.max(10, Math.floor(ms))));
    h.unref?.();
    intervals.add(h);
    return h;
  };

  const sched = (name: string, task: () => Promise<unknown>, opts: Parameters<typeof createScheduledTask>[2] = {}) =>
    createScheduledTask(name, async () => { if (!stopped) await task(); }, { ...opts, shouldRun: () => !stopped && databaseHealth.snapshot().state !== "unavailable" });
  const monthlyReset = sched("monthly traffic reset", runMonthlyTrafficReset);
  const selfTestSweep = sched("self-test timeout sweep", runSelfTestTimeoutSweep);
  const repeatAfter = (task: () => Promise<boolean>, intervalMs: number, delayMs: number) => {
    trackTimeout(() => {
      void task();
      if (!stopped) trackInterval(() => { void task(); }, intervalMs);
    }, delayMs);
  };
  const runAtMidnight = (task: () => Promise<boolean>) => {
    const next = () => {
      if (stopped) return;
      const delay = computeNextMidnightDelayMs();
      trackTimeout(() => {
        void (async () => {
          try { if (!stopped) await task(); } finally { if (!stopped) next(); }
        })();
      }, delay);
    };
    next();
  };

  repeatAfter(sched("rule quota and expiration", reconcileRuleLimits), 30_000, 7_000);
  cleanups.push(startSelfTestSweepTimer(async () => { await selfTestSweep(); }));
  void (async () => { try { if (stopped) return; await recoverAllProbeBatches(); if (!stopped && await db.hasActiveForwardTests()) selfTestSweepActivity.markActive(); } catch (e) { if (!stopped) { console.error("[Scheduler] Self-test recovery check error:", e); selfTestSweepActivity.markActive(); } } })();
  repeatAfter(sched("account expiration", runExpirationCheck), 3_600_000, 16_000);
  repeatAfter(monthlyReset, 3_600_000, 20_000);
  runAtMidnight(monthlyReset);
  repeatAfter(sched("database pool sizing", () => db.refreshDatabasePoolSettings()), 300_000, 25_000);
  repeatAfter(sched("stale agent upgrade cleanup", () => db.clearStaleHostAgentUpgradeRequests(AGENT_UPGRADE_REQUEST_TTL_MS)), 60_000, 35_000);
  repeatAfter(sched("history cleanup", runTcpingCleanup, { slowTaskMs: 15_000 }), 300_000, 120_000);
  console.log("[Scheduler] Scheduled tasks started with overlap guards and staggered startup");

  const stop = () => {
    if (stopped) return;
    stopped = true;
    for (const h of timeouts) clearTimeout(h);
    timeouts.clear();
    for (const h of intervals) clearInterval(h);
    intervals.clear();
    for (const fn of cleanups) try { fn(); } catch {}
    cleanups.length = 0;
    if (activeStopScheduler === stop) activeStopScheduler = null;
  };
  activeStopScheduler = stop;
  return stop;
}
