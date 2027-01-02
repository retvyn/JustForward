import * as db from "./db";
import { LATENCY_HISTORY_HOURS } from "../shared/diagnostics";
import { appendPanelLog } from "./_core/panelLogger";
import { parseSelfTestMeta } from "./agentRoutes";
import { pushAgentRefresh } from "./agentEvents";
import { invalidateAgentDesiredStateCache } from "./agentHeartbeatRoute";
import { refreshAgentsAffectedByHostAddress } from "./agentRuntimeState";
import { afterDatabaseCommit } from "./dbRuntime";
import { clearRuleLatencyQueryCaches, clearTunnelRuntimeStatus, clearTunnelRuntimeStatusForHost, recoverForwardChainProbeBatches, recoverManualTunnelProbeBatches, recoverRuleTunnelProbeBatches, settleForwardChainProbeBatch, settleManualTunnelProbeBatch, settleRuleTunnelProbeBatch } from "./linkLatencyState";
import { cleanOldAddressGeoCache } from "./hostGeo";
import { cleanOldAuthSessions } from "./repositories/sessionRepository";
import { uniquePositiveIds } from "./repositories/repositoryUtils";
import { cleanExpiredApiIdempotencyKeys } from "./routers/helpers";
import { databaseHealth } from "./databaseHealthState";
import { isDevPanelMode } from "./env";
import { startDashboardSummaryRefresh } from "./dashboardSummaryRefresh";
import { billingMonthlyBoundary, billingStartOfCalendarDay } from "@shared/billingTime";
import { AGENT_UPGRADE_REQUEST_TTL_MS } from "./agentUpgradeRollout";

export function createNonOverlappingScheduledTask(name: string, task: () => Promise<void>, opts: { logger?: Pick<typeof console, "warn" | "error">; now?: () => number; slowTaskMs?: number; skipLogIntervalMs?: number; shouldRun?: () => boolean } = {}) {
  const logger = opts.logger ?? console, now = opts.now ?? Date.now, slowMs = Math.max(0, Number(opts.slowTaskMs ?? 5_000)), skipMs = Math.max(1_000, Number(opts.skipLogIntervalMs ?? 300_000));
  let running = false, lastSkipAt = -Infinity;
  return async () => {
    if (opts.shouldRun && !opts.shouldRun()) return false;
    if (running) { const t = now(); if (t - lastSkipAt >= skipMs) { lastSkipAt = t; logger.warn(`[Scheduler] ${name} is still running; skipped overlapping execution`); } return false; }
    running = true; const startedAt = now();
    try { await task(); } catch (err) { logger.error(`[Scheduler] ${name} failed: ${err instanceof Error ? err.message : String(err)}`); }
    finally { const elapsed = Math.max(0, now() - startedAt); running = false; if (slowMs > 0 && elapsed >= slowMs) logger.warn(`[Scheduler] ${name} completed slowly duration=${elapsed}ms`); }
    return true;
  };
}
export const resolveEnabledTunnelEntryHostIds = async (tunnel: any): Promise<Set<number>> => new Set(await db.resolveTunnelEntryHostIds(tunnel));
export async function refreshUserRuleAgents(userId: number, reason: string) {
  const rules = await db.getForwardRulesForUserSync(userId) as any[], hostIds = new Set<number>(uniquePositiveIds(rules.map((r) => r.hostId))), tunnelIds = uniquePositiveIds(rules.map((r) => r.tunnelId));
  for (const tid of tunnelIds) { const t = await db.getTunnelById(tid); if (!t) continue; await db.updateTunnel(tid, { isRunning: false } as any); for (const hid of await db.resolveTunnelAffectedHostIds(t)) hostIds.add(hid); }
  await afterDatabaseCommit(() => { for (const tid of tunnelIds) clearTunnelRuntimeStatus(tid); for (const hid of hostIds) { invalidateAgentDesiredStateCache(hid); pushAgentRefresh(hid, reason, { urgent: true }); } });
}
let bgStarted = false, stopSummary: (() => void) | null = null, stopSched: (() => void) | null = null, activeStopScheduler: (() => void) | null = null;
export function startBackgroundServices() {
  if (bgStarted) return false;
  stopSummary = startDashboardSummaryRefresh(); bgStarted = true;
  if (isDevPanelMode()) { console.info("[DevPanel] Background scheduler is disabled in local development panel mode"); return true; }
  stopSched = startScheduler(); return true;
}
export const stopBackgroundServices = () => { bgStarted = false; stopSched?.(); stopSched = null; stopSummary?.(); stopSummary = null; };
export const isSchedulerRunning = () => activeStopScheduler !== null;
export const stopScheduler = () => { activeStopScheduler?.(); };
export const computeNextMidnightDelayMs = (nowMs = Date.now()) => { const safe = Number.isFinite(nowMs) ? nowMs : Date.now(); return Math.min(86_460_000, Math.max(1_000, billingStartOfCalendarDay(safe).getTime() + 86_401_000 - safe)); };
const BATCH_SETTLERS: ReadonlyArray<readonly [string, (batchId: string) => Promise<unknown>]> = [["rt-", settleRuleTunnelProbeBatch], ["tp-", settleManualTunnelProbeBatch], ["fc-", settleForwardChainProbeBatch]];
const recoverAllProbeBatches = async () => { await recoverManualTunnelProbeBatches(); await recoverRuleTunnelProbeBatches(); await recoverForwardChainProbeBatches(); };
const resetCycleBoundary = (now: Date, resetDay: unknown) => billingMonthlyBoundary(now, Math.min(28, Math.max(1, Math.floor(Number(resetDay) || 1))));
async function runMonthlyTrafficReset() {
  try {
    const now = new Date(), users = await db.getUsersForAutoReset(now);
    for (const u of users) {
      if (!await db.resetUserTrafficForCycle(u.id, resetCycleBoundary(now, u.trafficResetDay), now)) continue;
      if ((await db.recoverUserForwardAccessIfEligible(u.id)).restored) await refreshUserRuleAgents(u.id, "traffic-reset-forward-restored");
      console.log(`[Scheduler] Auto-reset traffic for user ${u.id} (${u.username})`);
    }
    if (users.length) console.log(`[Scheduler] Monthly traffic reset: ${users.length} user(s) reset`);
    let hostResets = 0;
    for (const h of await db.getHostsForTrafficAutoReset(now)) if (await db.resetHostTrafficForCycle(Number(h.id), resetCycleBoundary(now, h.trafficResetDay), now)) { hostResets++; console.log(`[Scheduler] Auto-reset monthly traffic for host ${h.id} (${h.name})`); }
    if (hostResets) console.log(`[Scheduler] Monthly traffic reset: ${hostResets} host(s) reset`);
  } catch (e) { console.error("[Scheduler] Monthly traffic reset error:", e); }
}
async function runExpirationCheck() {
  try {
    const expired = await db.getExpiredUsers();
    for (const u of expired) { await db.setUserForwardAccess(u.id, false, "expired"); await refreshUserRuleAgents(u.id, "user-expired"); console.log(`[Scheduler] User ${u.id} (${u.username}) expired, disabled all rules`); }
    if (expired.length) console.log(`[Scheduler] Expiration check: ${expired.length} user(s) expired`);
  } catch (e) { console.error("[Scheduler] Expiration check error:", e); }
}
async function runSelfTestTimeoutSweep() {
  if (!db.selfTestSweepActivity.shouldSweep()) return;
  try {
    const timedOut = await db.timeoutStaleForwardTests(db.SELF_TEST_TIMEOUT_SECONDS, (t) => db.selfTestTimeoutSeconds(parseSelfTestMeta(t.requestMessage ?? t.message)));
    if (timedOut.length) {
      const settledTunnels = new Set<number>(), settledBatches = new Set<string>();
      for (const t of timedOut) {
        const sec = Number(t.timeoutSeconds) > 0 ? Number(t.timeoutSeconds) : db.SELF_TEST_TIMEOUT_SECONDS, meta = parseSelfTestMeta(t.requestMessage ?? t.message);
        if (t.batchId && !settledBatches.has(t.batchId)) { const e = BATCH_SETTLERS.find(([p]) => t.batchId!.startsWith(p)); if (e) { settledBatches.add(t.batchId); await e[1](t.batchId); continue; } }
        if (meta?.kind === "tunnel") {
          const tid = meta.tunnelId;
          if (Number.isFinite(tid) && tid > 0 && !settledTunnels.has(tid)) {
            settledTunnels.add(tid); const msg = `隧道链路自测超时：Agent 未在 ${sec} 秒内上报结果`;
            await db.updateTunnelTestResult(tid, { status: "failed", latencyMs: null, message: msg }); await db.insertTunnelLatencyStat({ tunnelId: tid, latencyMs: null, isTimeout: true }, { message: msg });
            appendPanelLog("warn", `[TunnelTest] tunnel=${tid} timeout after ${sec}s test=${t.id} host=${t.hostId}`);
          }
          continue;
        }
        if ((t.batchId && BATCH_SETTLERS.some(([p]) => t.batchId!.startsWith(p))) || meta?.kind === "tunnel-hop") continue;
        if (!meta || meta.kind === "forward-via-tunnel") { await db.insertTcpingStat({ ruleId: Number(t.ruleId), hostId: Number(t.hostId), latencyMs: null, isTimeout: true }); clearRuleLatencyQueryCaches(); }
        appendPanelLog("warn", `[SelfTest] rule=${t.ruleId}${meta && "tunnelId" in meta && typeof meta.tunnelId === "number" ? ` tunnel=${meta.tunnelId}` : ""} host=${t.hostId} timeout after ${sec}s test=${t.id}`);
      }
      console.log(`[Scheduler] Self-test timeout sweep: ${timedOut.length} test(s) marked as timeout`);
    }
    await recoverAllProbeBatches();
  } catch (e) { console.error("[Scheduler] Self-test timeout sweep error:", e); }
}
export async function runHostOfflineFailoverSweep() {
  const staleHostIds = await db.markStaleHostsOffline();
  for (const hostId of staleHostIds) {
    clearTunnelRuntimeStatusForHost(hostId);
    invalidateAgentDesiredStateCache(hostId);
    await refreshAgentsAffectedByHostAddress(hostId, "host-offline-failover");
    appendPanelLog("warn", `[HostLiveness] host=${hostId} marked offline; refreshed affected tunnel agents`);
  }
  return staleHostIds;
}
async function runTcpingCleanup() {
  const jobs: ReadonlyArray<readonly [string, () => Promise<unknown>]> = [["host-metrics", () => db.cleanOldHostMetrics(72)], ["traffic-stats", () => db.cleanOldTrafficStats(72)], ["traffic-buckets", () => db.cleanOldTrafficStatBuckets(72)], ["tcping", () => db.cleanOldTcpingStats(LATENCY_HISTORY_HOURS)], ["tunnel-latency", () => db.cleanOldTunnelLatencyStats(LATENCY_HISTORY_HOURS)], ["forward-tests", () => db.cleanOldForwardTests(72)], ["forward-group-events", () => db.cleanOldForwardGroupEvents(72)], ["address-geo", cleanOldAddressGeoCache], ["operations", db.cleanOperationsHistory], ["auth-sessions", () => cleanOldAuthSessions()], ["api-idempotency-keys", () => cleanExpiredApiIdempotencyKeys()], ["reminder-markers", () => db.cleanOldReminderMarkers()]];
  for (const [name, run] of jobs) {
    if (databaseHealth.snapshot().state === "unavailable") return;
    try { await run(); } catch (err) { console.error(`[HistoryCleanup] failed task=${name}: ${err instanceof Error ? err.message : String(err)}`); }
    await new Promise<void>((r) => setImmediate(r));
  }
}
export function startScheduler() {
  if (activeStopScheduler) return activeStopScheduler;
  let stopped = false;
  const timeouts = new Set<ReturnType<typeof setTimeout>>(), intervals = new Set<ReturnType<typeof setInterval>>(), cleanups: Array<() => void> = [];
  const trackTo = (cb: () => void, ms: number) => { const h = setTimeout(() => { timeouts.delete(h); if (!stopped) cb(); }, Math.min(2_147_483_647, Math.max(1, Math.floor(ms)))); h.unref?.(); timeouts.add(h); return h; };
  const trackIv = (cb: () => void, ms: number) => { const h = setInterval(() => { if (!stopped) cb(); }, Math.min(2_147_483_647, Math.max(10, Math.floor(ms)))); h.unref?.(); intervals.add(h); return h; };
  const sched = (name: string, task: () => Promise<unknown>, opts: Parameters<typeof createNonOverlappingScheduledTask>[2] = {}) => createNonOverlappingScheduledTask(name, async () => { if (!stopped) await task(); }, { ...opts, shouldRun: () => !stopped && databaseHealth.snapshot().state !== "unavailable" });
  const repeat = (task: () => Promise<boolean>, ivMs: number, delayMs: number) => { trackTo(() => { void task(); if (!stopped) trackIv(() => { void task(); }, ivMs); }, delayMs); };
  const monthlyReset = sched("monthly traffic reset", runMonthlyTrafficReset), selfTestSweep = sched("self-test timeout sweep", runSelfTestTimeoutSweep);
  const runAtMidnight = () => { if (!stopped) trackTo(() => { void (async () => { try { if (!stopped) await monthlyReset(); } finally { runAtMidnight(); } })(); }, computeNextMidnightDelayMs()); };
  repeat(sched("rule quota and expiration", db.reconcileRuleLimits), 30_000, 7_000);
  repeat(sched("host offline failover", runHostOfflineFailoverSweep), 15_000, 5_000);
  cleanups.push(db.startSelfTestSweepTimer(async () => { await selfTestSweep(); }));
  void (async () => { try { if (stopped) return; await recoverAllProbeBatches(); if (!stopped && await db.hasActiveForwardTests()) db.selfTestSweepActivity.markActive(); } catch (e) { if (!stopped) { console.error("[Scheduler] Self-test recovery check error:", e); db.selfTestSweepActivity.markActive(); } } })();
  repeat(sched("account expiration", runExpirationCheck), 3_600_000, 16_000);
  repeat(monthlyReset, 3_600_000, 20_000); runAtMidnight();
  repeat(sched("database pool sizing", () => db.refreshDatabasePoolSettings()), 300_000, 25_000);
  repeat(sched("stale agent upgrade cleanup", () => db.clearStaleHostAgentUpgradeRequests(AGENT_UPGRADE_REQUEST_TTL_MS)), 60_000, 35_000);
  repeat(sched("history cleanup", runTcpingCleanup, { slowTaskMs: 15_000 }), 300_000, 120_000);
  console.log("[Scheduler] Scheduled tasks started with overlap guards and staggered startup");
  return (activeStopScheduler = () => {
    if (stopped) return; stopped = true;
    for (const h of timeouts) clearTimeout(h); timeouts.clear(); for (const h of intervals) clearInterval(h); intervals.clear();
    for (const fn of cleanups) try { fn(); } catch {} cleanups.length = 0; activeStopScheduler = null;
  });
}
