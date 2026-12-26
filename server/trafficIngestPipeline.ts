import * as db from "./db";
import { applyTrafficMultiplier, normalizeTrafficMultiplier } from "../shared/trafficMultiplier";
import type { AgentHostTrafficStat, AgentTrafficStat } from "../shared/agentDtos";
import { isJustForwardTunnelProtocol } from "../shared/forwardTypes";
import { DatabaseNotConfiguredError, registerDatabaseCloseHook } from "./dbRuntime";
import { trafficBillingUserLockKey, withKeyedTaskLock } from "./boundedCache";
import { uniquePositiveIds } from "./repositories/repositoryUtils";
import { refreshUserRuleAgents, resolveEnabledTunnelEntryHostIds } from "./scheduler";
import { getGlobalTopologyEpoch, getHostTopologyEpoch } from "./agentHeartbeatGate";

const GOST_MODES = new Set(["tls", "wss", "tcp", "mtls", "mwss", "mtcp"]), REALM_MODES = new Set(["realm_tls", "realm_wss", "realm_ws", "realm_tcp"]);
const tunnelFamily = (t: any) => { const m = String(t?.mode || "").trim().toLowerCase(); return m === "justforward" || isJustForwardTunnelProtocol(m) ? "justforward" : m === "nginx_stream" ? "nginx" : REALM_MODES.has(m) ? "realm" : GOST_MODES.has(m) ? "gost" : null; };
const MAX_GROUP_COMMIT_HOSTS = 64, CTX_CACHE_MAX = 16_384, CTX_NEG_MAX = 4_096;
export type TrafficIngestLogSampleFn = (key: string, label: string, bytesIn: number, bytesOut: number, connections: number) => void;
export type TrafficIngestRequest = { host: any; trafficReportId: string; trafficReportProducerId: string; agentBootId?: string | null; stats: AgentTrafficStat[]; hostTraffic: AgentHostTrafficStat | null; logSample: TrafficIngestLogSampleFn };
export type TrafficIngestResult = { duplicate: boolean; hasRuleOrSourceWork: boolean; acceptedStatCount: number; routedAwayStatCount: number; ignoredStatCount: number; acceptedBytesIn: number; acceptedBytesOut: number; strictTrafficAccounting: boolean };
export type CachedRuleContext = { raw: any; rule: any; tunnel: any | null; group: any | null; userId: number; multiplier: number; accountingHostIds: Set<number>; entryHostIds: Set<number> | undefined; accountable: boolean; hasRuleLimit: boolean; logicalRuleId: number; watchedHostIds: number[]; watchedHostEpochs: number[] };
type QueueItem = { req: TrafficIngestRequest; resolve: (r: TrafficIngestResult) => void; reject: (e: unknown) => void };
type ExecState = TrafficIngestResult & { item: QueueItem; ruleIds: number[]; touchedUserIds: Set<number>; candidateLogicalRuleIds: Set<number> };
const pendingQueue: QueueItem[] = [];
let flushScheduled = false, flushing = false, cachedGlobalEpoch = -1, cacheGeneration = 0;
let ruleContextCache = new Map<number, CachedRuleContext | null>(), ruleContextNegativeKeys = new Set<number>();
const pipelineStats = { batchesCommitted: 0, requestsCommitted: 0, coalescedRequests: 0, maxBatchSizeSeen: 0, fallbackSplits: 0, contextCacheHits: 0, contextCacheMisses: 0 };
export const getTrafficIngestPipelineStats = () => ({ ...pipelineStats });
export const getTrafficRuleContextCacheStats = () => ({ size: ruleContextCache.size, negative: ruleContextNegativeKeys.size });
export const resetTrafficIngestPipelineStats = () => { Object.assign(pipelineStats, { batchesCommitted: 0, requestsCommitted: 0, coalescedRequests: 0, maxBatchSizeSeen: 0, fallbackSplits: 0, contextCacheHits: 0, contextCacheMisses: 0 }); };
export const invalidateTrafficRuleContextCache = () => { cachedGlobalEpoch = -1; cacheGeneration++; ruleContextCache = new Map(); ruleContextNegativeKeys = new Set(); };
registerDatabaseCloseHook(() => {
  flushScheduled = false; invalidateTrafficRuleContextCache();
  const dropped = pendingQueue.splice(0);
  if (dropped.length) { const err = new DatabaseNotConfiguredError("Database closed during traffic ingest"); for (const item of dropped) item.reject(err); }
});
const isJustForwardTunnel = (t: any) => isJustForwardTunnelProtocol(t?.mode);
function withUserLocks<T>(userIds: number[], task: () => Promise<T>): Promise<T> {
  const keys = uniquePositiveIds(userIds).sort((a, b) => a - b).map(trafficBillingUserLockKey);
  const run = (i: number): Promise<T> => (i >= keys.length ? task() : withKeyedTaskLock(keys[i], () => run(i + 1)));
  return run(0);
}
export function trafficAccountingHostIds(rule: any, tunnel: any | null, entryHostIds: Set<number> | undefined, extraExitHostIds: Set<number> | undefined) {
  if (!tunnel) return new Set([Number(rule.hostId || 0)]);
  const fam = tunnelFamily(tunnel);
  if (isJustForwardTunnel(tunnel) || fam === "justforward" || fam === "gost" || fam === "realm") return entryHostIds?.size ? new Set(entryHostIds) : new Set([Number(tunnel.entryHostId || 0)]);
  const ids = new Set<number>([Number(tunnel.exitHostId || 0)]);
  if (tunnel?.loadBalanceEnabled && String(tunnel?.loadBalanceStrategy || "").trim().toLowerCase() !== "none") for (const hid of extraExitHostIds || []) ids.add(Number(hid));
  return ids;
}
export function shouldAccountForwardRuleTraffic(rule: any, group: any | null) {
  if (!Number(rule?.forwardGroupId || 0) || !Number(rule?.forwardGroupRuleId || 0) || !Number(rule?.forwardGroupMemberId || 0) || String(group?.groupMode || "failover") !== "chain") return true;
  const first = [...(group.members || [])].filter((m: any) => m && ![false, 0, "0", "false"].includes(m.isEnabled)).sort((a: any, b: any) => (Number(a.priority || 0) - Number(b.priority || 0)) || (Number(a.id || 0) - Number(b.id || 0)))[0] as any;
  if (Number(first?.id || 0) !== Number(rule.forwardGroupMemberId)) return false;
  const firstHid = Number(first?.hostId || 0); return !firstHid || Number(rule?.hostId || 0) === firstHid;
}
const quotaMultiplier = (rule: any, tunnel: any | null, group: any | null) => Number(rule?.forwardGroupId || 0) > 0 && group && ["port", "chain", "failover"].includes(String(group?.groupMode || "failover")) ? normalizeTrafficMultiplier(group?.trafficMultiplier) : tunnel ? normalizeTrafficMultiplier((tunnel as any).trafficMultiplier) : 100;
function ensureEpochFresh() {
  const g = getGlobalTopologyEpoch();
  if (cachedGlobalEpoch !== g) { cachedGlobalEpoch = g; cacheGeneration++; ruleContextCache = new Map(); ruleContextNegativeKeys = new Set(); }
  return g;
}
const isCtxFresh = (ctx: CachedRuleContext | null) => ctx === null || ctx.watchedHostIds.every((hid, i) => getHostTopologyEpoch(hid) === ctx.watchedHostEpochs[i]);
function setRuleContextCache(id: number, value: CachedRuleContext | null) {
  const dropNeg = () => { const o = ruleContextNegativeKeys.values().next().value; if (o === undefined) return false; ruleContextNegativeKeys.delete(o); if (ruleContextCache.get(o) === null) ruleContextCache.delete(o); return true; };
  if (value === null) {
    if (ruleContextNegativeKeys.has(id)) { ruleContextNegativeKeys.delete(id); ruleContextNegativeKeys.add(id); ruleContextCache.delete(id); ruleContextCache.set(id, null); return; }
    while (ruleContextNegativeKeys.size >= CTX_NEG_MAX && dropNeg()) {}
    if (ruleContextCache.size >= CTX_CACHE_MAX && !dropNeg()) return;
    ruleContextCache.delete(id); ruleContextCache.set(id, null); ruleContextNegativeKeys.add(id); return;
  }
  ruleContextNegativeKeys.delete(id); ruleContextCache.delete(id); ruleContextCache.set(id, value);
  while (ruleContextCache.size > CTX_CACHE_MAX) { if (dropNeg()) continue; const old = ruleContextCache.keys().next().value; if (old === undefined) break; ruleContextCache.delete(old); ruleContextNegativeKeys.delete(old); }
}
export function getCachedTrafficRuleContext(ruleId: number): CachedRuleContext | null | undefined {
  ensureEpochFresh(); const hit = ruleContextCache.get(ruleId);
  return hit === undefined ? undefined : isCtxFresh(hit) ? hit : (ruleContextCache.delete(ruleId), undefined);
}
export function tryResolveTrafficRuleContextsSync(ruleIds: number[]): ReadonlyMap<number, CachedRuleContext | null> | null {
  ensureEpochFresh();
  if (!ruleIds.length) return ruleContextCache;
  for (let i = 0; i < ruleIds.length; i++) { const id = ruleIds[i], hit = ruleContextCache.get(id); if (hit === undefined || !isCtxFresh(hit)) { if (hit !== undefined) ruleContextCache.delete(id); return null; } }
  pipelineStats.contextCacheHits += ruleIds.length;
  return ruleContextCache;
}
export async function resolveTrafficRuleContextsCached(ruleIds: number[]): Promise<Map<number, CachedRuleContext>> {
  const result = new Map<number, CachedRuleContext>(); if (!ruleIds.length) return result; const gEpoch = ensureEpochFresh(), gen = cacheGeneration; let missing: number[] | null = null;
  for (const id of ruleIds) {
    const hit = ruleContextCache.get(id);
    if (hit !== undefined && isCtxFresh(hit)) { pipelineStats.contextCacheHits++; if (hit !== null) result.set(id, hit); }
    else { if (hit !== undefined) ruleContextCache.delete(id); (missing ||= []).push(id); }
  }
  if (!missing) return result;
  pipelineStats.contextCacheMisses += missing.length;
  const loaded = await db.getForwardRuleTrafficContextsByIds(missing) as any[], tunnelById = new Map<number, any>();
  for (const ctx of loaded) { const tid = Number(ctx?.tunnel?.id || 0); if (tid > 0 && !tunnelById.has(tid)) tunnelById.set(tid, ctx.tunnel); }
  const entryHostsByTid = new Map<number, Set<number>>(), extraExitsByTid = new Map<number, Set<number>>();
  if (tunnelById.size) {
    const [entryPairs, exitNodes] = await Promise.all([Promise.all(Array.from(tunnelById.values(), async (t) => [Number(t.id), await resolveEnabledTunnelEntryHostIds(t)] as const)), db.getTunnelExitNodesByTunnelIds([...tunnelById.keys()])]);
    for (const [tid, hostIds] of entryPairs) entryHostsByTid.set(tid, hostIds);
    for (const n of exitNodes as any[]) { const tid = Number(n?.tunnelId || 0), hid = Number(n?.hostId || 0); if (tid > 0 && hid > 0 && n?.isEnabled !== false) (extraExitsByTid.get(tid) || (extraExitsByTid.set(tid, new Set()), extraExitsByTid.get(tid)!)).add(hid); }
  }
  const canStore = gen === cacheGeneration && getGlobalTopologyEpoch() === gEpoch, found = new Set<number>();
  for (const ctx of loaded) {
    const rule = ctx.rule, ruleId = Number(rule.id); found.add(ruleId);
    const tidKey = Number(ctx.tunnel?.id || rule.tunnelId || 0), entryIds = entryHostsByTid.get(tidKey), accountingHostIds = trafficAccountingHostIds(rule, ctx.tunnel ?? null, entryIds, extraExitsByTid.get(tidKey));
    const watchedHostIds = uniquePositiveIds([rule.hostId, ...accountingHostIds, ...(entryIds || [])]);
    const compiled: CachedRuleContext = { raw: ctx, rule, tunnel: ctx.tunnel ?? null, group: ctx.group ?? null, userId: Number(rule.userId || 0), multiplier: quotaMultiplier(rule, ctx.tunnel ?? null, ctx.group ?? null), accountingHostIds, entryHostIds: entryIds, accountable: !rule.pendingDelete && !!rule.isEnabled && shouldAccountForwardRuleTraffic(rule, ctx.group ?? null), hasRuleLimit: Number(rule.forwardGroupRuleId) > 0 || Number(rule.trafficLimit) > 0 || !!rule.expiresAt || !!rule.ruleLimitReason, logicalRuleId: Number(rule.forwardGroupRuleId || rule.id), watchedHostIds, watchedHostEpochs: watchedHostIds.map(getHostTopologyEpoch) };
    result.set(ruleId, compiled); if (canStore) setRuleContextCache(ruleId, compiled);
  }
  if (canStore) for (const id of missing) if (!found.has(id)) setRuleContextCache(id, null);
  return result;
}
const toResult = ({ duplicate, hasRuleOrSourceWork, acceptedStatCount, routedAwayStatCount, ignoredStatCount, acceptedBytesIn, acceptedBytesOut, strictTrafficAccounting }: ExecState): TrafficIngestResult => ({ duplicate, hasRuleOrSourceWork, acceptedStatCount, routedAwayStatCount, ignoredStatCount, acceptedBytesIn, acceptedBytesOut, strictTrafficAccounting });
async function claimAndRecordHostTrafficBatch(states: ExecState[]): Promise<ExecState[]> {
  const toClaim: Array<{ idx: number; hostId: number; reportId: string; producerId: string }> = [];
  states.forEach((s, i) => {
    Object.assign(s, { duplicate: false, acceptedStatCount: 0, routedAwayStatCount: 0, ignoredStatCount: 0, acceptedBytesIn: 0, acceptedBytesOut: 0, strictTrafficAccounting: false }); s.touchedUserIds.clear(); s.candidateLogicalRuleIds.clear();
    if (s.item.req.trafficReportId) toClaim.push({ idx: i, hostId: s.item.req.host.id, reportId: s.item.req.trafficReportId, producerId: s.item.req.trafficReportProducerId });
  });
  const acceptedMask = new Array<boolean>(states.length).fill(true);
  if (toClaim.length) { const claimed = await db.claimAgentTrafficReportsBatch(toClaim); toClaim.forEach((c, i) => { if (!claimed[i]) { acceptedMask[c.idx] = false; states[c.idx].duplicate = true; } }); }
  const active: ExecState[] = [], hostSamples: db.HostTrafficSampleInput[] = [];
  states.forEach((s, i) => {
    if (!acceptedMask[i]) return; active.push(s); const req = s.item.req;
    if (req.hostTraffic) hostSamples.push({ hostId: req.host.id, bytesIn: Number(req.hostTraffic.bytesIn) || 0, bytesOut: Number(req.hostTraffic.bytesOut) || 0, agentBootId: req.agentBootId ?? req.host?.agentBootId ?? null });
  });
  if (hostSamples.length) await db.recordHostTrafficSamplesBatch(hostSamples);
  return active;
}
async function executeTrafficBatch(batch: QueueItem[]): Promise<TrafficIngestResult[]> {
  const states: ExecState[] = batch.map((item) => { const hasWork = item.req.stats.length > 0; return { item, hasRuleOrSourceWork: hasWork, ruleIds: hasWork ? uniquePositiveIds(item.req.stats.map((s) => s.ruleId)) : [], duplicate: false, acceptedStatCount: 0, routedAwayStatCount: 0, ignoredStatCount: 0, acceptedBytesIn: 0, acceptedBytesOut: 0, strictTrafficAccounting: false, touchedUserIds: new Set(), candidateLogicalRuleIds: new Set() }; });
  if (!states.some((s) => s.hasRuleOrSourceWork)) { await db.withDatabaseTransaction(async () => { await claimAndRecordHostTrafficBatch(states); }, { retryConflicts: true }); return states.map(toResult); }
  const allIds = uniquePositiveIds(states.flatMap((s) => s.ruleIds)), cachedContexts = tryResolveTrafficRuleContextsSync(allIds) ?? await resolveTrafficRuleContextsCached(allIds);
  const accountingUserIds = allIds.map((id) => cachedContexts.get(id)?.userId || 0).filter((u) => u > 0);
  await withUserLocks(accountingUserIds, () => db.withDatabaseTransaction(async () => {
    const activeStates = await claimAndRecordHostTrafficBatch(states), ruleStates = activeStates.filter((s) => s.hasRuleOrSourceWork);
    const activeIds = activeStates.length === states.length ? allIds : uniquePositiveIds(ruleStates.flatMap((s) => s.ruleIds));
    const ctxMap = tryResolveTrafficRuleContextsSync(activeIds) ?? await resolveTrafficRuleContextsCached(activeIds);
    const mergedQuotaByUser = new Map<number, number>(), mergedTrafficBatch: db.TrafficStatBatchItem[] = [], mergedOpsEntries: Array<{ stat: any; userId: number; host: any }> = [];
    let anyHasRuleLimit = false;
    for (const state of ruleStates) {
      const { req } = state.item, reqHostId = Number(req.host.id);
      for (const rid of state.ruleIds) { const c = ctxMap.get(rid) || cachedContexts.get(rid); if (c?.hasRuleLimit) { state.candidateLogicalRuleIds.add(c.logicalRuleId); anyHasRuleLimit = true; } }
      for (const stat of req.stats) {
        const bytesIn = Number(stat.bytesIn) || 0, bytesOut = Number(stat.bytesOut) || 0, c = ctxMap.get(Number(stat.ruleId));
        if (!c || !c.accountable) { state.ignoredStatCount++; continue; }
        const ruleBytes = bytesIn + bytesOut;
        if (!c.accountingHostIds.has(reqHostId)) { state.routedAwayStatCount++; if (ruleBytes > 0 && c.tunnel && !isJustForwardTunnel(c.tunnel)) req.logSample(`tunnel:${reqHostId}:${Number(c.rule.tunnelId || 0)}:${c.rule.id}`, `[TunnelTraffic] host=${reqHostId} tunnel=${Number(c.rule.tunnelId || 0)} rule=${c.rule.id}`, bytesIn, bytesOut, stat.connections || 0); continue; }
        const statRow = { ruleId: stat.ruleId, hostId: reqHostId, bytesIn, bytesOut, connections: stat.connections || 0 };
        mergedTrafficBatch.push({ stat: statRow, userId: c.userId }); mergedOpsEntries.push({ stat: statRow, userId: c.userId, host: req.host });
        state.acceptedStatCount++; state.acceptedBytesIn += bytesIn; state.acceptedBytesOut += bytesOut;
        if (ruleBytes > 0) {
          req.logSample(`rule:${reqHostId}:${c.rule.id}`, `[Traffic] host=${reqHostId} rule=${c.rule.id}`, bytesIn, bytesOut, stat.connections || 0);
          const qBytes = applyTrafficMultiplier(ruleBytes, c.multiplier);
          if (qBytes > 0) { state.touchedUserIds.add(c.userId); mergedQuotaByUser.set(c.userId, (mergedQuotaByUser.get(c.userId) || 0) + qBytes); }
        }
      }
    }
    if (mergedTrafficBatch.length) {
      await db.insertTrafficStatsBatch(mergedTrafficBatch);
      const rawByRule = new Map<number, any>(); for (const id of activeIds) { const c = ctxMap.get(id); if (c) rawByRule.set(id, c.raw); }
      await db.recordOperationsTrafficMultiHost(mergedOpsEntries, rawByRule);
      if (anyHasRuleLimit) await db.recordRuleQuotaTraffic(mergedTrafficBatch, rawByRule);
    }
    if (mergedQuotaByUser.size) {
      const strictUsers = new Set<number>(), nowMs = Date.now();
      for (const user of await db.addUsersTrafficBatch(mergedQuotaByUser)) {
        if (!user) continue;
        if (Number(user.trafficLimit || 0) > 0) strictUsers.add(Number(user.id));
        if (user.trafficLimit > 0 && user.trafficUsed >= user.trafficLimit) { console.log(`[Traffic] User ${user.id} traffic exceeded limit, disabling rules`); await db.setUserForwardAccess(user.id, false, "traffic_limit"); await refreshUserRuleAgents(user.id, "traffic-limit-exceeded"); }
        if (user.expiresAt && new Date(user.expiresAt).getTime() <= nowMs) { console.log(`[Traffic] User ${user.id} account expired, disabling rules`); await db.setUserForwardAccess(user.id, false, "expired"); await refreshUserRuleAgents(user.id, "user-expired"); }
      }
      if (strictUsers.size) for (const s of ruleStates) if ([...s.touchedUserIds].some((u) => strictUsers.has(u))) s.strictTrafficAccounting = true;
    }
  }, { retryConflicts: true }));
  const allLogicalIds = new Set<number>(states.filter((s) => !s.duplicate && s.hasRuleOrSourceWork).flatMap((s) => [...s.candidateLogicalRuleIds]));
  if (allLogicalIds.size) {
    try {
      const strictIds = await db.reconcileRuleLimitsWithStrictIds([...allLogicalIds]);
      if (strictIds.size) for (const s of states) if (!s.duplicate && s.hasRuleOrSourceWork && [...s.candidateLogicalRuleIds].some((id) => strictIds.has(id))) s.strictTrafficAccounting = true;
    } catch (err) {
      console.warn(`[TrafficIngest] post-commit rule limit reconciliation failed rules=${allLogicalIds.size}:`, err instanceof Error ? err.message : String(err));
      for (const s of states) if (!s.duplicate && s.hasRuleOrSourceWork && s.candidateLogicalRuleIds.size) s.strictTrafficAccounting = true;
    }
  }
  return states.map(toResult);
}
function takeDistinctHostBatch(): QueueItem[] {
  const batch: QueueItem[] = [], seen = new Set<number>(), rem: QueueItem[] = [];
  for (const next of pendingQueue) {
    const hid = Number(next.req.host?.id || 0);
    if (batch.length < MAX_GROUP_COMMIT_HOSTS && !(hid > 0 && seen.has(hid))) { if (hid > 0) seen.add(hid); batch.push(next); } else rem.push(next);
  }
  pendingQueue.length = 0; if (rem.length) pendingQueue.push(...rem);
  return batch;
}
async function flushQueueLoop() {
  if (flushing) return; flushing = true;
  try {
    while (pendingQueue.length) {
      const batch = takeDistinctHostBatch(); if (!batch.length) break;
      try {
        const results = await executeTrafficBatch(batch);
        pipelineStats.batchesCommitted++; pipelineStats.requestsCommitted += batch.length;
        if (batch.length > 1) pipelineStats.coalescedRequests += batch.length;
        pipelineStats.maxBatchSizeSeen = Math.max(pipelineStats.maxBatchSizeSeen, batch.length);
        batch.forEach((b, i) => b.resolve(results[i]));
      } catch (batchErr) {
        if (batch.length === 1) batch[0].reject(batchErr);
        else { pipelineStats.fallbackSplits++; for (const single of batch) try { const [res] = await executeTrafficBatch([single]); pipelineStats.batchesCommitted++; pipelineStats.requestsCommitted++; single.resolve(res); } catch (e) { single.reject(e); } }
      }
    }
  } finally { flushing = false; if (pendingQueue.length) scheduleFlush(); }
}
const scheduleFlush = () => { if (!flushing && !flushScheduled) { flushScheduled = true; queueMicrotask(() => { flushScheduled = false; void flushQueueLoop(); }); } };
export const enqueueTrafficIngest = (req: TrafficIngestRequest) => new Promise<TrafficIngestResult>((resolve, reject) => { pendingQueue.push({ req, resolve, reject }); scheduleFlush(); });
