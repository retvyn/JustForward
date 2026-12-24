import * as db from "./db";
import { applyTrafficMultiplier, normalizeTrafficMultiplier } from "../shared/trafficMultiplier";
import type { AgentHostTrafficStat, AgentTrafficStat } from "../shared/agentDtos";
import { DatabaseNotConfiguredError, registerDatabaseCloseHook } from "./dbRuntime";
import { trafficBillingUserLockKey, withKeyedTaskLock } from "./keyedTaskLock";
import { recordOperationsSources, recordOperationsTrafficMultiHost, type SourceObservation } from "./repositories/operationsRepository";
import { reconcileRuleLimitsWithStrictIds, recordRuleQuotaTraffic } from "./ruleLimits";
import { refreshUserRuleAgents, resolveEnabledTunnelEntryHostIds } from "./userAgentRefresh";
import { tunnelRuntimeFamily } from "./tunnelRuntimePlan";
import { uniquePositiveIds } from "./repositories/repositoryUtils";
import { getTopologyEpoch } from "./topologyEpoch";

const MAX_TRAFFIC_GROUP_COMMIT_HOSTS = 64;
const RULE_CONTEXT_CACHE_MAX = 16_384;
const RULE_CONTEXT_NEGATIVE_MAX = 4_096;

export type TrafficIngestLogSampleFn = (key: string, label: string, bytesIn: number, bytesOut: number, connections: number) => void;
export type TrafficIngestRequest = {
  host: any; analyticsEnabled: boolean; sourceSamples: SourceObservation[]; reportedRuleIds: number[];
  sourceStatus: unknown; sourceSampledAt: unknown; trafficReportId: string; trafficReportProducerId: string;
  stats: AgentTrafficStat[]; hostTraffic: AgentHostTrafficStat | null; logSample: TrafficIngestLogSampleFn;
};
export type TrafficIngestResult = {
  duplicate: boolean; hasRuleOrSourceWork: boolean; acceptedStatCount: number; routedAwayStatCount: number;
  ignoredStatCount: number; acceptedBytesIn: number; acceptedBytesOut: number; strictTrafficAccounting: boolean;
};
export type TrafficIngestPipelineStats = {
  batchesCommitted: number; requestsCommitted: number; coalescedRequests: number; maxBatchSizeSeen: number; fallbackSplits: number;
  contextCacheHits: number; contextCacheMisses: number;
};

export type CachedRuleContext = {
  raw: any;
  rule: any;
  tunnel: any | null;
  group: any | null;
  userId: number;
  multiplier: number;
  accountingHostIds: Set<number>;
  entryHostIds: Set<number> | undefined;
  accountable: boolean;
  hasRuleLimit: boolean;
  logicalRuleId: number;
};

type QueueItem = { req: TrafficIngestRequest; resolve: (r: TrafficIngestResult) => void; reject: (e: unknown) => void };
type ExecutionState = TrafficIngestResult & { item: QueueItem; ruleIds: number[]; touchedUserIds: Set<number>; candidateLogicalRuleIds: Set<number> };

const pendingQueue: QueueItem[] = [];
let flushScheduled = false;
let flushing = false;
let cachedRuleEpoch = -1;
let cacheGeneration = 0;
let ruleContextCache = new Map<number, CachedRuleContext | null>();
let ruleContextNegativeKeys = new Set<number>();

const pipelineStats: TrafficIngestPipelineStats = {
  batchesCommitted: 0, requestsCommitted: 0, coalescedRequests: 0, maxBatchSizeSeen: 0, fallbackSplits: 0,
  contextCacheHits: 0, contextCacheMisses: 0,
};

export const getTrafficIngestPipelineStats = (): TrafficIngestPipelineStats => ({ ...pipelineStats });
export const getTrafficRuleContextCacheStats = () => ({ size: ruleContextCache.size, negative: ruleContextNegativeKeys.size });
export function resetTrafficIngestPipelineStats() {
  Object.assign(pipelineStats, { batchesCommitted: 0, requestsCommitted: 0, coalescedRequests: 0, maxBatchSizeSeen: 0, fallbackSplits: 0, contextCacheHits: 0, contextCacheMisses: 0 });
}
export function invalidateTrafficRuleContextCache() {
  cachedRuleEpoch = -1;
  cacheGeneration += 1;
  ruleContextCache = new Map<number, CachedRuleContext | null>();
  ruleContextNegativeKeys = new Set<number>();
}

registerDatabaseCloseHook(() => {
  flushScheduled = false;
  invalidateTrafficRuleContextCache();
  const dropped = pendingQueue.splice(0);
  if (dropped.length > 0) {
    const err = new DatabaseNotConfiguredError("Database closed during traffic ingest");
    for (const item of dropped) item.reject(err);
  }
});

const isJustForwardTunnel = (tunnel: any) => String(tunnel?.mode || "").toLowerCase() === "justforward";
const tunnelUsesExtraExitHosts = (tunnel: any) => !!tunnel?.loadBalanceEnabled && String(tunnel?.loadBalanceStrategy || "").trim().toLowerCase() !== "none";

async function withTrafficAccountingUserLocks<T>(userIds: number[], task: () => Promise<T>): Promise<T> {
  if (userIds.length === 0) return task();
  const keys = uniquePositiveIds(userIds).sort((a, b) => a - b).map(trafficBillingUserLockKey);
  const run = (i: number): Promise<T> => (i >= keys.length ? task() : withKeyedTaskLock(keys[i], () => run(i + 1)));
  return run(0);
}

export function trafficAccountingHostIds(rule: any, tunnel: any | null, entryHostIds: Set<number> | undefined, extraExitHostIds: Set<number> | undefined) {
  if (!tunnel) return new Set([Number(rule.hostId || 0)]);
  const family = tunnelRuntimeFamily(tunnel);
  if (isJustForwardTunnel(tunnel) || family === "justforward" || family === "gost" || family === "realm") {
    return entryHostIds && entryHostIds.size > 0 ? new Set(entryHostIds) : new Set([Number(tunnel.entryHostId || 0)]);
  }
  const ids = new Set<number>([Number(tunnel.exitHostId || 0)]);
  if (tunnelUsesExtraExitHosts(tunnel)) for (const hid of extraExitHostIds || []) ids.add(Number(hid));
  return ids;
}

export function shouldAccountForwardRuleTraffic(rule: any, group: any | null) {
  if (!Number(rule?.forwardGroupId || 0) || !Number(rule?.forwardGroupRuleId || 0) || !Number(rule?.forwardGroupMemberId || 0)) return true;
  if (String(group?.groupMode || "failover") !== "chain") return true;
  const first = [...(group.members || [])]
    .filter((m: any) => m && ![false, 0, "0", "false"].includes(m.isEnabled))
    .sort((a: any, b: any) => (Number(a.priority || 0) - Number(b.priority || 0)) || (Number(a.id || 0) - Number(b.id || 0)))[0] as any;
  if (Number(first?.id || 0) !== Number(rule.forwardGroupMemberId)) return false;
  const firstHostId = Number(first?.hostId || 0);
  return !firstHostId || Number(rule?.hostId || 0) === firstHostId;
}

function quotaMultiplierForRule(rule: any, tunnel: any | null, group: any | null) {
  if (Number(rule?.forwardGroupId || 0) > 0 && group && ["port", "chain", "failover"].includes(String(group?.groupMode || "failover"))) {
    return normalizeTrafficMultiplier(group?.trafficMultiplier);
  }
  return tunnel ? normalizeTrafficMultiplier((tunnel as any).trafficMultiplier) : 100;
}

function ensureEpochFresh() {
  const epoch = getTopologyEpoch();
  if (cachedRuleEpoch !== epoch) {
    cachedRuleEpoch = epoch;
    cacheGeneration += 1;
    ruleContextCache = new Map<number, CachedRuleContext | null>();
    ruleContextNegativeKeys = new Set<number>();
  }
  return epoch;
}

function setRuleContextCache(id: number, value: CachedRuleContext | null) {
  if (value === null) {
    if (ruleContextNegativeKeys.has(id)) {
      ruleContextNegativeKeys.delete(id);
      ruleContextNegativeKeys.add(id);
      ruleContextCache.delete(id);
      ruleContextCache.set(id, null);
      return;
    }
    while (ruleContextNegativeKeys.size >= RULE_CONTEXT_NEGATIVE_MAX) {
      const oldestNeg = ruleContextNegativeKeys.values().next().value;
      if (oldestNeg === undefined) break;
      ruleContextNegativeKeys.delete(oldestNeg);
      if (ruleContextCache.get(oldestNeg) === null) ruleContextCache.delete(oldestNeg);
    }
    if (ruleContextCache.size >= RULE_CONTEXT_CACHE_MAX) {
      const oldestNeg = ruleContextNegativeKeys.values().next().value;
      if (oldestNeg === undefined) return;
      ruleContextNegativeKeys.delete(oldestNeg);
      if (ruleContextCache.get(oldestNeg) === null) ruleContextCache.delete(oldestNeg);
    }
    ruleContextCache.delete(id);
    ruleContextCache.set(id, null);
    ruleContextNegativeKeys.add(id);
    return;
  }
  ruleContextNegativeKeys.delete(id);
  ruleContextCache.delete(id);
  ruleContextCache.set(id, value);
  while (ruleContextCache.size > RULE_CONTEXT_CACHE_MAX) {
    const oldestNeg = ruleContextNegativeKeys.values().next().value;
    if (oldestNeg !== undefined) {
      ruleContextNegativeKeys.delete(oldestNeg);
      if (ruleContextCache.get(oldestNeg) === null) { ruleContextCache.delete(oldestNeg); continue; }
    }
    const oldest = ruleContextCache.keys().next().value;
    if (oldest === undefined) break;
    ruleContextCache.delete(oldest);
    ruleContextNegativeKeys.delete(oldest);
  }
}

export function getCachedTrafficRuleContext(ruleId: number): CachedRuleContext | null | undefined {
  ensureEpochFresh();
  return ruleContextCache.get(ruleId);
}

export function tryResolveTrafficRuleContextsSync(ruleIds: number[]): ReadonlyMap<number, CachedRuleContext | null> | null {
  ensureEpochFresh();
  if (ruleIds.length === 0) return ruleContextCache;
  for (let i = 0; i < ruleIds.length; i++) {
    if (!ruleContextCache.has(ruleIds[i])) return null;
  }
  pipelineStats.contextCacheHits += ruleIds.length;
  return ruleContextCache;
}

export async function resolveTrafficRuleContextsCached(ruleIds: number[]): Promise<Map<number, CachedRuleContext>> {
  return resolveRuleContextsCached(ruleIds);
}

async function resolveRuleContextsCached(ruleIds: number[]): Promise<Map<number, CachedRuleContext>> {
  const result = new Map<number, CachedRuleContext>();
  if (ruleIds.length === 0) return result;
  const epoch = ensureEpochFresh();
  const gen = cacheGeneration;
  let missing: number[] | null = null;
  for (let i = 0; i < ruleIds.length; i += 1) {
    const id = ruleIds[i];
    const hit = ruleContextCache.get(id);
    if (hit !== undefined) {
      pipelineStats.contextCacheHits += 1;
      if (hit !== null) result.set(id, hit);
    } else {
      (missing ||= []).push(id);
    }
  }
  if (!missing) return result;
  pipelineStats.contextCacheMisses += missing.length;
  const loaded = await db.getForwardRuleTrafficContextsByIds(missing) as any[];
  const tunnelById = new Map<number, any>();
  for (const ctx of loaded) {
    const tid = Number(ctx?.tunnel?.id || 0);
    if (tid > 0 && !tunnelById.has(tid)) tunnelById.set(tid, ctx.tunnel);
  }
  const entryHostsByTid = new Map<number, Set<number>>();
  const extraExitsByTid = new Map<number, Set<number>>();
  if (tunnelById.size > 0) {
    const tids = Array.from(tunnelById.keys());
    const [entryPairs, exitNodes] = await Promise.all([
      Promise.all(Array.from(tunnelById.values(), async (t) => [Number(t.id), await resolveEnabledTunnelEntryHostIds(t)] as const)),
      db.getTunnelExitNodesByTunnelIds(tids),
    ]);
    for (const [tid, hostIds] of entryPairs) entryHostsByTid.set(tid, hostIds);
    for (const node of exitNodes as any[]) {
      const tid = Number(node?.tunnelId || 0), hid = Number(node?.hostId || 0);
      if (tid <= 0 || hid <= 0 || node?.isEnabled === false) continue;
      let set = extraExitsByTid.get(tid);
      if (!set) { set = new Set<number>(); extraExitsByTid.set(tid, set); }
      set.add(hid);
    }
  }
  const canStore = gen === cacheGeneration && getTopologyEpoch() === epoch;
  const foundIds = new Set<number>();
  for (const ctx of loaded) {
    const rule = ctx.rule, ruleId = Number(rule.id);
    foundIds.add(ruleId);
    const tidKey = Number(ctx.tunnel?.id || rule.tunnelId || 0);
    const entryIds = entryHostsByTid.get(tidKey);
    const compiled: CachedRuleContext = {
      raw: ctx, rule, tunnel: ctx.tunnel ?? null, group: ctx.group ?? null,
      userId: Number(rule.userId || 0),
      multiplier: quotaMultiplierForRule(rule, ctx.tunnel ?? null, ctx.group ?? null),
      accountingHostIds: trafficAccountingHostIds(rule, ctx.tunnel ?? null, entryIds, extraExitsByTid.get(tidKey)),
      entryHostIds: entryIds,
      accountable: !rule.pendingDelete && !!rule.isEnabled && shouldAccountForwardRuleTraffic(rule, ctx.group ?? null),
      hasRuleLimit: Number(rule.forwardGroupRuleId) > 0 || Number(rule.trafficLimit) > 0 || !!rule.expiresAt || !!rule.ruleLimitReason,
      logicalRuleId: Number(rule.forwardGroupRuleId || rule.id),
    };
    result.set(ruleId, compiled);
    if (canStore) setRuleContextCache(ruleId, compiled);
  }
  if (canStore) for (const id of missing) if (!foundIds.has(id)) setRuleContextCache(id, null);
  return result;
}

function createExecutionState(item: QueueItem): ExecutionState {
  const hasWork = item.req.stats.length > 0 || item.req.sourceSamples.length > 0;
  let ruleIds: number[] = [];
  if (hasWork) {
    const rawIds: number[] = [];
    for (let i = 0; i < item.req.reportedRuleIds.length; i += 1) rawIds.push(item.req.reportedRuleIds[i]);
    for (let i = 0; i < item.req.stats.length; i += 1) rawIds.push(item.req.stats[i].ruleId);
    ruleIds = uniquePositiveIds(rawIds);
  }
  return {
    item, hasRuleOrSourceWork: hasWork, ruleIds,
    duplicate: false, acceptedStatCount: 0, routedAwayStatCount: 0, ignoredStatCount: 0,
    acceptedBytesIn: 0, acceptedBytesOut: 0, strictTrafficAccounting: false,
    touchedUserIds: new Set<number>(), candidateLogicalRuleIds: new Set<number>(),
  };
}

function resetStateForAttempt(s: ExecutionState) {
  s.duplicate = false; s.acceptedStatCount = 0; s.routedAwayStatCount = 0; s.ignoredStatCount = 0;
  s.acceptedBytesIn = 0; s.acceptedBytesOut = 0; s.strictTrafficAccounting = false;
  s.touchedUserIds.clear(); s.candidateLogicalRuleIds.clear();
}

const toResult = (s: ExecutionState): TrafficIngestResult => ({
  duplicate: s.duplicate, hasRuleOrSourceWork: s.hasRuleOrSourceWork,
  acceptedStatCount: s.acceptedStatCount, routedAwayStatCount: s.routedAwayStatCount, ignoredStatCount: s.ignoredStatCount,
  acceptedBytesIn: s.acceptedBytesIn, acceptedBytesOut: s.acceptedBytesOut, strictTrafficAccounting: s.strictTrafficAccounting,
});

async function claimAndRecordHostTraffic(state: ExecutionState) {
  const { req } = state.item;
  if (req.trafficReportId && !(await db.claimAgentTrafficReport(req.host.id, req.trafficReportId, req.trafficReportProducerId))) {
    state.duplicate = true;
    return false;
  }
  if (req.hostTraffic) {
    await db.recordHostTrafficSample(req.host.id, { bytesIn: Number(req.hostTraffic.bytesIn) || 0, bytesOut: Number(req.hostTraffic.bytesOut) || 0 });
  }
  return true;
}

async function executeTrafficBatch(batch: QueueItem[]): Promise<TrafficIngestResult[]> {
  const states = batch.map(createExecutionState);
  if (!states.some((s) => s.hasRuleOrSourceWork)) {
    await db.withDatabaseTransaction(async () => {
      for (const state of states) {
        resetStateForAttempt(state);
        if (!await claimAndRecordHostTraffic(state)) continue;
        const { req } = state.item;
        if (req.analyticsEnabled && req.trafficReportId) await recordOperationsSources(req.host, [], new Map(), new Map(), req.sourceStatus, req.sourceSampledAt);
      }
    }, { retryConflicts: true });
    return states.map(toResult);
  }

  const allIds = uniquePositiveIds(states.flatMap((s) => s.ruleIds));
  const cachedContexts = tryResolveTrafficRuleContextsSync(allIds) ?? await resolveRuleContextsCached(allIds);
  const accountingUserIds: number[] = [];
  for (const id of allIds) {
    const ctx = cachedContexts.get(id);
    if (ctx && ctx.userId > 0) accountingUserIds.push(ctx.userId);
  }

  await withTrafficAccountingUserLocks(accountingUserIds, () => db.withDatabaseTransaction(async () => {
    const activeStates: ExecutionState[] = [];
    for (const state of states) {
      resetStateForAttempt(state);
      if (await claimAndRecordHostTraffic(state)) activeStates.push(state);
    }

    const ruleStates = activeStates.filter((s) => s.hasRuleOrSourceWork);
    const activeIds = activeStates.length === states.length ? allIds : uniquePositiveIds(ruleStates.flatMap((s) => s.ruleIds));
    // Re-check epoch inside tx: if unchanged (steady-state), ZERO DB SELECTs & ZERO allocations!
    const ctxMap = tryResolveTrafficRuleContextsSync(activeIds) ?? await resolveRuleContextsCached(activeIds);

    const mergedQuotaByUser = new Map<number, number>();
    const mergedTrafficBatch: db.TrafficStatBatchItem[] = [];
    const mergedOpsEntries: Array<{ stat: any; userId: number; host: any }> = [];
    let anyHasRuleLimit = false;

    for (const state of activeStates) {
      const { req } = state.item;
      if (!state.hasRuleOrSourceWork) {
        if (req.analyticsEnabled && req.trafficReportId) await recordOperationsSources(req.host, [], new Map(), new Map(), req.sourceStatus, req.sourceSampledAt);
        continue;
      }
      for (const ruleId of state.ruleIds) {
        const c = ctxMap.get(ruleId) || cachedContexts.get(ruleId);
        if (c?.hasRuleLimit) { state.candidateLogicalRuleIds.add(c.logicalRuleId); anyHasRuleLimit = true; }
      }
      const reqHostId = Number(req.host.id);
      for (let i = 0; i < req.stats.length; i += 1) {
        const stat = req.stats[i];
        const bytesIn = Number(stat.bytesIn) || 0, bytesOut = Number(stat.bytesOut) || 0;
        const c = ctxMap.get(Number(stat.ruleId));
        if (!c || !c.accountable) { state.ignoredStatCount += 1; continue; }
        const ruleBytes = bytesIn + bytesOut;
        if (!c.accountingHostIds.has(reqHostId)) {
          state.routedAwayStatCount += 1;
          if (ruleBytes > 0 && c.tunnel && !isJustForwardTunnel(c.tunnel)) {
            req.logSample(`tunnel:${reqHostId}:${Number(c.rule.tunnelId || 0)}:${c.rule.id}`, `[TunnelTraffic] host=${reqHostId} tunnel=${Number(c.rule.tunnelId || 0)} rule=${c.rule.id}`, bytesIn, bytesOut, stat.connections || 0);
          }
          continue;
        }
        const statRow = { ruleId: stat.ruleId, hostId: reqHostId, bytesIn, bytesOut, connections: stat.connections || 0 };
        mergedTrafficBatch.push({ stat: statRow, userId: c.userId });
        mergedOpsEntries.push({ stat: statRow, userId: c.userId, host: req.host });
        state.acceptedStatCount += 1; state.acceptedBytesIn += bytesIn; state.acceptedBytesOut += bytesOut;
        if (ruleBytes > 0) {
          req.logSample(`rule:${reqHostId}:${c.rule.id}`, `[Traffic] host=${reqHostId} rule=${c.rule.id}`, bytesIn, bytesOut, stat.connections || 0);
          const quotaBytes = applyTrafficMultiplier(ruleBytes, c.multiplier);
          if (quotaBytes > 0) {
            state.touchedUserIds.add(c.userId);
            mergedQuotaByUser.set(c.userId, (mergedQuotaByUser.get(c.userId) || 0) + quotaBytes);
          }
        }
      }
    }

    let sharedRawCtxByRuleId: Map<number, any> | null = null;
    const getSharedRawCtxByRuleId = () => {
      if (!sharedRawCtxByRuleId) {
        sharedRawCtxByRuleId = new Map<number, any>();
        for (let i = 0; i < activeIds.length; i += 1) {
          const id = activeIds[i], c = ctxMap.get(id);
          if (c) sharedRawCtxByRuleId.set(id, c.raw);
        }
      }
      return sharedRawCtxByRuleId;
    };

    if (mergedTrafficBatch.length > 0) {
      await db.insertTrafficStatsBatch(mergedTrafficBatch);
      const rawCtxByRuleId = getSharedRawCtxByRuleId();
      await recordOperationsTrafficMultiHost(mergedOpsEntries, rawCtxByRuleId);
      if (anyHasRuleLimit) await recordRuleQuotaTraffic(mergedTrafficBatch, rawCtxByRuleId);
    }

    let sharedEntryHostsByTid: Map<number, Set<number>> | null = null;
    for (const { item: { req } } of ruleStates) {
      if (req.analyticsEnabled && req.trafficReportId) {
        const rawCtxByRuleId = getSharedRawCtxByRuleId();
        if (!sharedEntryHostsByTid) {
          sharedEntryHostsByTid = new Map<number, Set<number>>();
          for (let i = 0; i < activeIds.length; i += 1) {
            const c = ctxMap.get(activeIds[i]);
            if (!c) continue;
            const tid = Number(c.tunnel?.id || 0);
            if (tid > 0 && c.entryHostIds) sharedEntryHostsByTid.set(tid, c.entryHostIds);
          }
        }
        await recordOperationsSources(req.host, req.sourceSamples, rawCtxByRuleId, sharedEntryHostsByTid, req.sourceStatus, req.sourceSampledAt);
      }
    }

    if (mergedQuotaByUser.size > 0) {
      const strictUserIds = new Set<number>();
      const nowMs = Date.now();
      for (const user of await db.addUsersTrafficBatch(mergedQuotaByUser)) {
        if (!user) continue;
        if (Number(user.trafficLimit || 0) > 0) strictUserIds.add(Number(user.id));
        if (user.trafficLimit > 0 && user.trafficUsed >= user.trafficLimit) {
          console.log(`[Traffic] User ${user.id} traffic exceeded limit, disabling rules`);
          await db.setUserForwardAccess(user.id, false, "traffic_limit");
          await refreshUserRuleAgents(user.id, "traffic-limit-exceeded");
        }
        if (user.expiresAt && new Date(user.expiresAt).getTime() <= nowMs) {
          console.log(`[Traffic] User ${user.id} account expired, disabling rules`);
          await db.setUserForwardAccess(user.id, false, "expired");
          await refreshUserRuleAgents(user.id, "user-expired");
        }
      }
      if (strictUserIds.size > 0) {
        for (const state of ruleStates) {
          for (const uid of state.touchedUserIds) {
            if (strictUserIds.has(uid)) { state.strictTrafficAccounting = true; break; }
          }
        }
      }
    }
  }, { retryConflicts: true }));

  const allLogicalIds = new Set<number>();
  for (const state of states) if (!state.duplicate && state.hasRuleOrSourceWork) for (const id of state.candidateLogicalRuleIds) allLogicalIds.add(id);
  if (allLogicalIds.size > 0) {
    try {
      const strictIds = await reconcileRuleLimitsWithStrictIds(Array.from(allLogicalIds));
      if (strictIds.size > 0) {
        for (const state of states) {
          if (state.duplicate || !state.hasRuleOrSourceWork) continue;
          for (const id of state.candidateLogicalRuleIds) {
            if (strictIds.has(id)) { state.strictTrafficAccounting = true; break; }
          }
        }
      }
    } catch (err) {
      console.warn(`[TrafficIngest] post-commit rule limit reconciliation failed rules=${allLogicalIds.size}:`, err instanceof Error ? err.message : String(err));
      for (const state of states) if (!state.duplicate && state.hasRuleOrSourceWork && state.candidateLogicalRuleIds.size > 0) state.strictTrafficAccounting = true;
    }
  }
  return states.map(toResult);
}

function takeDistinctHostBatch(): QueueItem[] {
  const batch: QueueItem[] = [], seen = new Set<number>(), remaining: QueueItem[] = [];
  let i = 0;
  for (; i < pendingQueue.length && batch.length < MAX_TRAFFIC_GROUP_COMMIT_HOSTS; i += 1) {
    const next = pendingQueue[i], hostId = Number(next.req.host?.id || 0);
    if (hostId > 0 && seen.has(hostId)) { remaining.push(next); continue; }
    if (hostId > 0) seen.add(hostId);
    batch.push(next);
  }
  for (; i < pendingQueue.length; i += 1) remaining.push(pendingQueue[i]);
  pendingQueue.length = 0;
  if (remaining.length > 0) pendingQueue.push(...remaining);
  return batch;
}

async function flushQueueLoop() {
  if (flushing) return;
  flushing = true;
  try {
    while (pendingQueue.length > 0) {
      const batch = takeDistinctHostBatch();
      if (batch.length === 0) break;
      try {
        const results = await executeTrafficBatch(batch);
        pipelineStats.batchesCommitted += 1;
        pipelineStats.requestsCommitted += batch.length;
        if (batch.length > 1) pipelineStats.coalescedRequests += batch.length;
        pipelineStats.maxBatchSizeSeen = Math.max(pipelineStats.maxBatchSizeSeen, batch.length);
        for (let i = 0; i < batch.length; i += 1) batch[i].resolve(results[i]);
      } catch (batchErr) {
        if (batch.length === 1) batch[0].reject(batchErr);
        else {
          pipelineStats.fallbackSplits += 1;
          for (const single of batch) {
            try {
              const [res] = await executeTrafficBatch([single]);
              pipelineStats.batchesCommitted += 1; pipelineStats.requestsCommitted += 1;
              single.resolve(res);
            } catch (singleErr) { single.reject(singleErr); }
          }
        }
      }
    }
  } finally {
    flushing = false;
    if (pendingQueue.length > 0) scheduleFlush();
  }
}

function scheduleFlush() {
  if (flushing || flushScheduled) return;
  flushScheduled = true;
  queueMicrotask(() => { flushScheduled = false; void flushQueueLoop(); });
}

export function enqueueTrafficIngest(req: TrafficIngestRequest): Promise<TrafficIngestResult> {
  return new Promise<TrafficIngestResult>((resolve, reject) => {
    pendingQueue.push({ req, resolve, reject });
    scheduleFlush();
  });
}
