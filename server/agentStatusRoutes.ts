import { Router, type Request, type Response } from "express";
import * as db from "./db";
import { appendPanelLog } from "./_core/panelLogger";
import { pushAgentRefresh, requestHostTcping } from "./agentEvents";
import { getTunnelExitReadyPorts, getTunnelRuleEntryRunning, getTunnelRuntimeHostStatus, getTunnelRuntimeTopologyStatus, recordTunnelExitReadyPorts, recordTunnelRuleEntryRunning, recordTunnelRuntimeHostStatus } from "./linkLatencyState";
import { agentPanelUrlStatusBodySchema, agentRuleStatusBodySchema, getAgentHostFromRequest, parseAgentBody } from "./agentRoutes";
import { createLogThrottle, mapWithConcurrency, withKeyedTaskLock } from "./boundedCache";
import { agentStatusOrderGuard, agentStatusOrderingKey } from "./agentStatusOrdering";
import { exitGroupUsesMultipleExits, getTunnelEngineByMode, isJustForwardTunnelProtocol, isLoadBalanceStrategySupported, isRealmTunnelProtocol, isReverseTunnel } from "../shared/forwardTypes";
import { hostTrafficExcluded } from "../shared/hostMeta";
import { getForwardProtocolSettings, isTunnelProtocolEnabled, realmTunnelSupportsUdp } from "./forwardProtocols";
import { recordPanelUrlStatus, recordPanelUrlVerification } from "./agentPanelUrlRollout";
import { groupByNum, posInt, uniquePositiveIds } from "./repositories/repositoryUtils";
import { respondIfDatabaseUnavailable } from "./databaseHealthRoutes";
import { registerDatabaseCloseHook } from "./dbRuntime";

const statusLogs = createLogThrottle(5000, 300_000);
registerDatabaseCloseHook(() => statusLogs.clear());
export const unmaskJustForwardRuleId = (rawRuleId: unknown): number => { const n = Number(rawRuleId); return Number.isInteger(n) && n > 0 && n <= 0x007f_ffff ? (n & ~0x0040_0000) : 0; };
const safeLog = (v: unknown, lim = 96) => String(v ?? "").replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s{2,}/g, " ").trim().slice(0, lim) || "-";
const shouldLogStatus = (k: string, val: string, important = false, minMs = 300_000) => statusLogs.allowValue(k, val, important, minMs);
const hostBlocks = (h: any, p: string) => !!h && (p === "http" ? !!h.blockHttp : p === "socks" ? !!h.blockSocks : p === "tls" ? !!h.blockTls : false);
const extraExitIds = (rows: any[]) => uniquePositiveIds((rows || []).filter((r: any) => r?.isEnabled !== false).map((r: any) => r.hostId));
const reqTcpingRefresh = (ids: number[], reason: string) => { for (const id of uniquePositiveIds(ids)) { requestHostTcping(id); pushAgentRefresh(id, reason); } };
const resolveTunnelEntries = (t: any, egMap?: Map<number, any>) => db.resolveTunnelEntryHostIds(t, 0, egMap);
async function updateDirectTunnel(t: any, running: boolean) { const tid = Number(t.id), exId = Number(t.exitHostId); if (tid > 0 && exId > 0) recordTunnelRuntimeHostStatus(tid, exId, !!running); await db.updateTunnelRunningStatus(tid, !!running); return !!running; }
function listenerPortsForHost(t: any, hops: any[], extraExits: any[], hid: number) {
  const ports = new Set<number>();
  for (const x of [...(hops || []), ...(extraExits || []).filter((n) => n?.isEnabled !== false)]) if (Number(x?.hostId) === hid && Number(x?.listenPort || 0) > 0) ports.add(Number(x.listenPort));
  if (Number(t?.exitHostId) === hid && Number(t?.listenPort || 0) > 0) ports.add(Number(t.listenPort));
  return [...ports].sort((a, b) => a - b);
}
function isRuleExitPortReady(t: any, rule: any, ruleExits: any[], extraExits: any[]): boolean | null {
  const endpoints: Array<{ hostId: number; port: number }> = [];
  const pHid = Number(t?.exitHostId || 0), pPort = Number(rule?.tunnelExitPort || 0), pProbe = Number(t?.listenPort || 0);
  if (pHid > 0 && pPort > 0 && pPort !== pProbe) endpoints.push({ hostId: pHid, port: pPort });
  const multi = !!t?.loadBalanceEnabled && exitGroupUsesMultipleExits(t?.loadBalanceStrategy);
  if (multi) {
    const exitPortByHost = new Map<number, number>((ruleExits || []).map((m: any) => [Number(m?.exitHostId || 0), Number(m?.tunnelExitPort || 0)]));
    for (const n of (extraExits || []).filter((x: any) => x?.isEnabled !== false)) {
      const hid = Number(n?.hostId || 0), port = Number(exitPortByHost.get(hid) || 0), probe = Number(n?.listenPort || 0);
      if (hid > 0 && port > 0 && port !== probe) endpoints.push({ hostId: hid, port });
    }
  }
  if (!endpoints.length) return false;
  let known = 0, ready = 0;
  for (const ep of endpoints) {
    const set = getTunnelExitReadyPorts(isJustForwardTunnelProtocol(t.mode) ? "justforward" : "realm", ep.hostId);
    if (set === undefined) continue;
    known++;
    if (set.has(ep.port)) ready++;
  }
  return ready > 0 ? true : known > 0 ? false : null;
}
async function syncAggTunnel(t: any, hid: number, running: boolean, entryIds: number[], hopIds: number[], extraIds: number[]) {
  const tid = Number(t.id);
  return withKeyedTaskLock(`tunnel-runtime-status:${tid}`, async () => {
    recordTunnelRuntimeHostStatus(tid, hid, !!running);
    const topology = getTunnelRuntimeTopologyStatus(tid, { entryHostIds: entryIds, hopHostIds: hopIds, primaryExitHostId: Number(t.exitHostId), extraExitHostIds: extraIds, relayMode: String(t.relayMode || "chain"), loadBalanceEnabled: !!t.loadBalanceEnabled, loadBalanceStrategy: String(t.loadBalanceStrategy || "none") });
    await db.updateTunnelRunningStatus(tid, topology.running); return { topology, nextRunning: topology.running };
  });
}
type ApplyRes = { status: number; body: Record<string, any> };
type BatchPrefetch = { rulesById: Map<number, any>; tunnelsById: Map<number, any>; exitsByTid: Map<number, any[]>; hopsByTid: Map<number, any[]>; entryGroupById: Map<number, any>; ruleExitsByRid: Map<number, any[]>; pendingRuleUpdates: Array<{ ruleId: number; isRunning: boolean; diagnostic?: string | null }> };
const seedGroup = (rows: any[], key: string, seeds: number[] = []) => { const m = groupByNum(rows, (r: any) => posInt(r?.[key])); for (const id of seeds) if (!m.has(id)) m.set(id, []); return m; };
async function applyStatus(host: any, payload: any, prefetch?: BatchPrefetch): Promise<ApplyRes> {
  const { ruleId, tunnelId, statusType, isRunning } = payload || {}, hostId = Number(host.id);
  const rawMsg = typeof payload?.message === "string" ? payload.message.trim() : "", message = rawMsg.length > 300 ? `${rawMsg.slice(0, 300)}...` : rawMsg;
  const logMsg = safeLog(message, 300), msgSuf = logMsg !== "-" ? ` message=${logMsg}` : "", hLog = `host=${hostId} name=${safeLog(host.name)}`, orderKey = agentStatusOrderingKey(hostId, payload || {});
  if (!agentStatusOrderGuard.accept(orderKey, payload?.issuedAt)) { if (shouldLogStatus(`${orderKey}:stale-epoch`, `issuedAt=${Number(payload?.issuedAt || 0)}`)) appendPanelLog("info", `[AgentStatus] ignored stale result ${hLog} key=${orderKey} issuedAt=${Number(payload?.issuedAt || 0)}`); return { status: 200, body: { success: true, ignored: true, stale: true } }; }
  if (statusType === "runtime") {
    const rt = String(payload?.forwardType || "runtime").trim() || "runtime";
    if (shouldLogStatus(`runtime:${rt}:${hostId}`, `running=${!!isRunning}`, !isRunning || !!message)) appendPanelLog(!!isRunning ? "info" : "warn", `[Runtime] status type=${safeLog(rt, 64)} ${hLog} running=${!!isRunning}${msgSuf}`);
    if (rt === "gost-runtime-sync" || rt === "realm-tunnel-sync" || rt === "justforward-tunnel-sync") try {
      const isRealm = rt === "realm-tunnel-sync", isJf = rt === "justforward-tunnel-sync";
      const protoSettings = await getForwardProtocolSettings();
      const localExcluded = hostTrafficExcluded(host);
      const hasReadyPorts = Array.isArray(payload?.readyPorts);
      const readyPortSet = hasReadyPorts ? new Set<number>((payload.readyPorts as unknown[]).map((p) => Math.floor(Number(p))).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)) : null;
      const perRuleExit = isRealm || isJf;
      if (perRuleExit) recordTunnelExitReadyPorts(isJf ? "justforward" : "realm", hostId, hasReadyPorts || isRunning ? readyPortSet : new Set<number>());
      const matching = ((await db.getTunnelsByHost(hostId)) as any[]).filter((t) => t?.isEnabled && (isJf ? isJustForwardTunnelProtocol(t?.mode) : isRealm ? isRealmTunnelProtocol(t?.mode) : (!isRealmTunnelProtocol(t?.mode) && !isJustForwardTunnelProtocol(t?.mode))));
      if (matching.length) {
        const exitsByTid = seedGroup(await db.getTunnelExitNodesByTunnelIds(uniquePositiveIds(matching.map((t) => t.id))) as any[], "tunnelId");
        const localExits = matching.flatMap((t) => {
          const tid = Number(t.id), exIds = extraExitIds(exitsByTid.get(tid) || []);
          const multi = !!t.loadBalanceEnabled && exitGroupUsesMultipleExits(t.loadBalanceStrategy) && exIds.length > 0;
          const isLocalExit = Number(t?.exitHostId || 0) === hostId || (multi && exIds.includes(hostId));
          return isLocalExit ? [{ t, tid, exIds, multi }] : [];
        });
        if (localExits.length) {
          const egIds = uniquePositiveIds(localExits.map(({ t }) => t?.entryGroupId)), allLocalTids = localExits.map((x) => x.tid);
          const [entryGroups, allHops, allExitRules] = await Promise.all([
            !isJf && egIds.length ? db.getForwardGroups(undefined, { includeRuntime: false, full: false, ids: egIds }) as Promise<any[]> : Promise.resolve([] as any[]),
            !isJf && allLocalTids.length ? db.getTunnelHopsByTunnelIds(allLocalTids) as Promise<any[]> : Promise.resolve([] as any[]),
            perRuleExit && allLocalTids.length ? db.getForwardRulesByTunnelIds(allLocalTids) as Promise<any[]> : Promise.resolve([] as any[]),
          ]);
          const activeExitRules = allExitRules.filter((r: any) => r && !r.isForwardGroupTemplate && r.isEnabled && !r.pendingDelete);
          const rulesByTid = seedGroup(activeExitRules, "tunnelId", allLocalTids);
          const ruleExitsByRid = perRuleExit && activeExitRules.length ? seedGroup(await db.getForwardRuleTunnelExitsByRuleIds(uniquePositiveIds(activeExitRules.map((r: any) => r.id))) as any[], "ruleId") : new Map<number, any[]>();
          const egMap = new Map<number, any>(entryGroups.map((g) => [Number(g.id), g])), hopsByTid = seedGroup(allHops, "tunnelId");
          for (const { t, tid, exIds, multi } of localExits) {
            const hops = hopsByTid.get(tid) || [], exitNodes = exitsByTid.get(tid) || [];
            const engine = getTunnelEngineByMode(t.mode);
            const activeExitCount = multi ? uniquePositiveIds([Number(t.exitHostId || 0), ...exIds]).length : 1;
            const strategyActive = activeExitCount <= 1 || isLoadBalanceStrategySupported(engine, t.loadBalanceStrategy || "round_robin");
            const eligible = !isReverseTunnel(t) && isTunnelProtocolEnabled(protoSettings, t) && !localExcluded && strategyActive;
            // JustForward reports its tunnel probe independently of the business ports.
            if (!isJf) {
              let hostRunning = false;
              if (eligible) {
                if (readyPortSet) {
                  const ports = listenerPortsForHost(t, hops, exitNodes, hostId);
                  hostRunning = ports.length > 0 && ports.every((p) => readyPortSet.has(p));
                } else {
                  hostRunning = !!isRunning;
                }
              }
              const eIds = await resolveTunnelEntries(t, egMap), next = multi ? (await syncAggTunnel(t, hostId, hostRunning, eIds, uniquePositiveIds(hops.map((h: any) => h.hostId)), exIds)).nextRunning : await updateDirectTunnel(t, hostRunning);
              if (next || hostRunning) reqTcpingRefresh(eIds, next ? "tunnel-tcping-refresh" : "tunnel-runtime-probe-refresh");
            }
            if (perRuleExit) {
              const tRules = rulesByTid.get(tid) || [];
              if (tRules.length) {
                await withKeyedTaskLock(`tunnel-rule-status:${tid}`, async () => {
                  const freshRules = await db.getForwardRulesByIds(uniquePositiveIds(tRules.map((r: any) => r.id))) as any[];
                  for (const r of freshRules) {
                    if (!r || r.isForwardGroupTemplate || !r.isEnabled || r.pendingDelete || Number(r.tunnelId || 0) !== tid) continue;
                    const portReady = eligible ? isRuleExitPortReady(t, r, ruleExitsByRid.get(Number(r.id)) || [], exitNodes) : false;
                    const exitReady = portReady !== null ? portReady : (!readyPortSet && !!isRunning ? true : null);
                    if (exitReady === false && r.isRunning) {
                      if (getTunnelRuleEntryRunning(Number(r.id)) === undefined) recordTunnelRuleEntryRunning(Number(r.id), true, Number(r.hostId || 0));
                      await db.updateRuleRunningStatus(Number(r.id), false);
                      if (shouldLogStatus(`exit-port-missing:${r.id}:${hostId}`, `${r.tunnelExitPort || 0}`, true)) {
                        appendPanelLog("warn", `[Rule] marked not running because tunnel exit port is not ready rule=${r.id} tunnel=${tid} ${hLog} exitPort=${Number(r.tunnelExitPort || 0) || "-"}`);
                      }
                    } else if (exitReady === true && !r.isRunning && getTunnelRuleEntryRunning(Number(r.id)) === true) {
                      await db.updateRuleRunningStatus(Number(r.id), true);
                    }
                  }
                });
              }
            }
          }
        }
      }
    } catch (e: any) { appendPanelLog("warn", `[Runtime] failed to sync tunnel running status type=${rt} ${hLog}: ${safeLog(e?.message || e, 200)}`); }
    if (rt.startsWith("plugin-") && rt.endsWith("-sync")) pushAgentRefresh(hostId, `${rt}-${isRunning ? "complete" : "failed"}`, { urgent: true });
    return { status: 200, body: { success: true } };
  }
  if (statusType === "tunnel") {
    if (typeof tunnelId !== "number") return { status: 400, body: { error: "tunnelId is required" } };
    const t = prefetch?.tunnelsById.has(tunnelId) ? prefetch.tunnelsById.get(tunnelId) : await db.getTunnelById(tunnelId);
    const [hops, exNodes, eIds] = t ? await Promise.all([prefetch?.hopsByTid.has(Number(t.id)) ? prefetch.hopsByTid.get(Number(t.id))! : db.getTunnelHops(Number(t.id)), prefetch?.exitsByTid.has(Number(t.id)) ? prefetch.exitsByTid.get(Number(t.id))! : db.getTunnelExitNodes(Number(t.id)), resolveTunnelEntries(t, prefetch?.entryGroupById)]) : [[], [], []];
    const exIds = extraExitIds(exNodes || []), hopIds = uniquePositiveIds((hops || []).map((h: any) => h.hostId)), isEx = exIds.includes(hostId);
    if (!t || (!eIds.includes(hostId) && Number(t.exitHostId) !== hostId && !hopIds.includes(hostId) && !isEx)) return { status: 404, body: { error: "tunnel not found" } };
    const repPort = Number(payload?.sourcePort || 0), expPorts = listenerPortsForHost(t, hops || [], exNodes || [], hostId);
    if (repPort > 0 && expPorts.length && !expPorts.includes(repPort)) { if (shouldLogStatus(`tunnel:${tunnelId}:stale-port:${hostId}`, `r=${repPort}:e=${expPorts.join(",")}`)) appendPanelLog("info", `[Tunnel] status ignored stale listener tunnel=${tunnelId} name=${safeLog((t as any).name)} ${hLog} reportedPort=${repPort} expectedPorts=${expPorts.join(",")}`); return { status: 200, body: { success: true, ignored: true, stale: true } }; }
    const protoSettings = await getForwardProtocolSettings();
    const effectiveTunnelRunning = !!isRunning && !isReverseTunnel(t) && isTunnelProtocolEnabled(protoSettings, t) && !hostTrafficExcluded(host);
    const multiEx = !!(t as any).loadBalanceEnabled && String((t as any).loadBalanceStrategy || "").toLowerCase() !== "none";
    if (hopIds.length >= 3 || isEx || (multiEx && Number(t.exitHostId) === hostId)) {
      const { topology, nextRunning } = await syncAggTunnel(t, hostId, effectiveTunnelRunning, eIds, hopIds, exIds);
      if (effectiveTunnelRunning) reqTcpingRefresh(eIds, nextRunning ? "tunnel-tcping-refresh" : "tunnel-runtime-probe-refresh");
      if (!nextRunning && effectiveTunnelRunning) for (const hid of topology.missingHostIds) if (Number(hid) !== hostId && getTunnelRuntimeHostStatus(tunnelId, hid) !== true) pushAgentRefresh(hid, "tunnel-runtime-sync");
      if (shouldLogStatus(`tunnel:${tunnelId}:host:${hostId}`, `${effectiveTunnelRunning}:${nextRunning}:${topology.readyCount}/${topology.hostCount}`, !nextRunning || !!message)) appendPanelLog(nextRunning ? "info" : "warn", `[Tunnel] status tunnel=${tunnelId} name=${safeLog((t as any).name)} ${isEx ? "extraExit=" : ""}${hLog} running=${effectiveTunnelRunning} effective=${nextRunning} ready=${topology.readyCount}/${topology.hostCount}${msgSuf}`);
      return { status: 200, body: { success: true } };
    }
    if (isJustForwardTunnelProtocol(t?.mode) && Number(t.exitHostId) !== hostId && !isEx) { if (shouldLogStatus(`tunnel:${tunnelId}:ignored:${hostId}`, `running=${effectiveTunnelRunning}`, !!message)) appendPanelLog("info", `[Tunnel] status ignored non-exit JustForward tunnel=${tunnelId} name=${safeLog((t as any).name)} ${hLog} running=${effectiveTunnelRunning}${msgSuf}`); return { status: 200, body: { success: true, ignored: true } }; }
    const next = await updateDirectTunnel(t, effectiveTunnelRunning);
    if (next) reqTcpingRefresh(eIds, "tunnel-tcping-refresh");
    if (shouldLogStatus(`tunnel:${tunnelId}:direct:${hostId}`, `${effectiveTunnelRunning}:${next}`, !next || !!message)) appendPanelLog(next ? "info" : "warn", `[Tunnel] status tunnel=${tunnelId} name=${safeLog((t as any).name)} ${hLog} running=${effectiveTunnelRunning} effective=${next}${msgSuf}`);
    return { status: 200, body: { success: true } };
  }
  if (typeof ruleId !== "number") return { status: 400, body: { error: "ruleId is required" } };
  const rule = (prefetch?.rulesById.has(ruleId) ? prefetch.rulesById.get(ruleId) : await db.getForwardRuleById(ruleId)) as any;
  if (!rule) return { status: 404, body: { error: "rule not found" } };
  let rTun: any = null, rTunEntries: number[] = [], rTunExits: any[] = [], allowed = Number(rule.hostId) === hostId;
  if (rule.tunnelId) {
    const rTid = Number(rule.tunnelId); rTun = prefetch?.tunnelsById.has(rTid) ? prefetch.tunnelsById.get(rTid) : await db.getTunnelById(rTid);
    if (rTun) { rTunEntries = await resolveTunnelEntries(rTun, prefetch?.entryGroupById); rTunExits = prefetch?.exitsByTid.has(rTid) ? prefetch.exitsByTid.get(rTid)! : await db.getTunnelExitNodes(rTid); allowed = allowed || rTunEntries.includes(hostId) || Number(rTun.exitHostId) === hostId || extraExitIds(rTunExits).includes(hostId); }
  }
  if (!allowed) return { status: 403, body: { error: "forbidden" } };
  const rName = safeLog(rule.name), curTid = Number(rule.tunnelId || 0), repTid = Number(tunnelId || 0);
  if (curTid !== repTid && (curTid > 0 || repTid > 0)) { if (shouldLogStatus(`rule:${ruleId}:stale-tunnel:${hostId}`, `${repTid}:${curTid}`, true)) appendPanelLog("info", `[Rule] status ignored stale tunnel rule=${ruleId} name=${rName} reportedTunnel=${repTid || "-"} currentTunnel=${curTid || "-"} ${hLog} running=${!!isRunning}${msgSuf}`); return { status: 200, body: { success: true, ignored: true } }; }
  const stale = (k: string, sig: string, line: string): ApplyRes => { if (shouldLogStatus(`rule:${ruleId}:${k}:${hostId}`, sig)) appendPanelLog("info", line); return { status: 200, body: { success: true, ignored: true, stale: true } }; };
  const repPort = Number(payload?.sourcePort || 0), curPort = Number(rule.sourcePort || 0);
  if (repPort > 0 && curPort > 0 && repPort !== curPort) return stale("stale-port", `${repPort}:${curPort}`, `[Rule] status ignored stale listener rule=${ruleId} name=${rName} ${hLog} reportedPort=${repPort} currentPort=${curPort}`);
  const isRealm = !!rTun && isRealmTunnelProtocol(rTun.mode), isJfTun = !!rTun && isJustForwardTunnelProtocol(rTun.mode), repProto = String(payload?.protocol || "").trim().toLowerCase(), curProto = String(rule.protocol || "").trim().toLowerCase();
  const expProto = isRealm && !realmTunnelSupportsUdp(rTun.mode) && curProto === "both" ? "tcp" : curProto;
  if (repProto && curProto && repProto !== curProto && repProto !== expProto) return stale("stale-protocol", `${repProto}:${curProto}`, `[Rule] status ignored stale protocol rule=${ruleId} name=${rName} ${hLog} reportedProtocol=${repProto} currentProtocol=${curProto}`);
  const repTport = Number(payload?.targetPort || 0), curTport = Number(rule.targetPort || 0);
  const rRuleExits = (isRealm || isJfTun) ? (prefetch?.ruleExitsByRid.has(ruleId) ? prefetch.ruleExitsByRid.get(ruleId)! : await db.getForwardRuleTunnelExitsByRuleIds([ruleId]) as any[]) : [];
  let tPortOk = !repTport || !curTport || repTport === curTport;
  if (!tPortOk && (isRealm || isJfTun)) { tPortOk = (Number(rule.tunnelExitPort || 0) === repTport && repTport > 0) || rRuleExits.some((m) => Number(m?.tunnelExitPort || 0) === repTport); }
  if (!tPortOk) return stale("stale-target-port", `${repTport}:${curTport}`, `[Rule] status ignored stale target rule=${ruleId} name=${rName} ${hLog} reportedTargetPort=${repTport} currentTargetPort=${curTport}`);
  const wasRun = !!rule.isRunning, now = Date.now(), f = Number(payload?.consecutiveFailures), rAt = Number(payload?.retryNotBefore), consFail = Number.isSafeInteger(f) && f > 0 ? Math.min(f, 1_000_000) : null, retryAt = Number.isSafeInteger(rAt) && rAt > now - 86_400_000 && rAt <= now + 300_000 ? rAt : null;
  const diag = Number(rule.forwardGroupRuleId) > 0 && !curTid ? (isRunning ? null : JSON.stringify({ message: message || "Agent did not report an error reason", reportedAt: now, consecutiveFailures: consFail, retryNotBefore: retryAt })) : undefined;
  let effectiveRuleRunning = !!isRunning;
  if ((isRealm || isJfTun) && rTun) {
    await withKeyedTaskLock(`tunnel-rule-status:${Number(rTun.id)}`, async () => {
      if (rTunEntries.includes(hostId)) {
        recordTunnelRuleEntryRunning(ruleId, !!isRunning, hostId);
        effectiveRuleRunning = getTunnelRuleEntryRunning(ruleId) === true;
      }
      if (effectiveRuleRunning && isRuleExitPortReady(rTun, rule, rRuleExits, rTunExits) === false) {
        effectiveRuleRunning = false;
        if (shouldLogStatus(`exit-port-pending:${ruleId}:${hostId}`, `${rule.tunnelExitPort || 0}`, true)) {
          appendPanelLog("warn", `[Rule] kept not running because tunnel exit port is not ready rule=${ruleId} tunnel=${Number(rTun.id)} ${hLog} exitPort=${Number(rule.tunnelExitPort || 0) || "-"}`);
        }
      }
      await db.updateRuleRunningStatus(ruleId, effectiveRuleRunning, diag);
    });
  } else if (prefetch) {
    prefetch.pendingRuleUpdates.push({ ruleId, isRunning: effectiveRuleRunning, diagnostic: diag });
  } else {
    await db.updateRuleRunningStatus(ruleId, effectiveRuleRunning, diag);
  }
  if (rTun && rTunEntries.includes(hostId)) recordTunnelRuntimeHostStatus(Number(rTun.id), hostId, !!isRunning);
  if (shouldLogStatus(`rule:${ruleId}:host:${hostId}`, `running=${effectiveRuleRunning}`, !effectiveRuleRunning || !!message)) {
    const rLog = !effectiveRuleRunning ? `${consFail ? ` consecutiveFailures=${consFail}` : ""}${retryAt ? ` retryNotBefore=${new Date(retryAt).toISOString()}` : ""}` : (wasRun ? "" : " transition=recovered-or-started");
    appendPanelLog(effectiveRuleRunning ? "info" : "warn", `[Rule] status rule=${ruleId} name=${rName} tunnel=${Number(rule.tunnelId || tunnelId || 0) || "-"} ${hLog} port=${curPort || "-"} type=${safeLog(rule.forwardType, 32)} proto=${safeLog(rule.protocol, 32)} target=${safeLog(rule.targetIp)}:${curTport || "-"} running=${effectiveRuleRunning}${rLog}${msgSuf}`);
  }
  return { status: 200, body: { success: true } };
}
function hostPost(r: Router, path: string, label: string, fn: (host: any, req: Request, res: Response) => Promise<void>) {
  r.post(path, async (req, res) => {
    try { const host = await getAgentHostFromRequest(req); if (!host) { res.status(401).json({ error: "Invalid token" }); return; } await fn(host, req, res); }
    catch (err) { if (respondIfDatabaseUnavailable(err, res)) return; console.error(`[${label}] Error:`, err); res.status(500).json({ error: "Internal server error" }); }
  });
}
export function registerAgentStatusRoutes(agentRouter: Router) {
  hostPost(agentRouter, "/api/agent/protocol-block", "Agent Protocol Block", async (host, req, res) => {
    const rawRid = Number(req.body?.ruleId), rid = unmaskJustForwardRuleId(rawRid), tid = Number(req.body?.tunnelId || 0), proto = String(req.body?.protocol || "").toLowerCase(), sp = Number(req.body?.sourcePort || 0);
    if (!rid || !["http", "socks", "tls"].includes(proto)) { res.status(400).json({ error: "ruleId and protocol are required" }); return; }
    const rule = await db.getForwardRuleById(rid) as any;
    if (!rule) { appendPanelLog("info", `[ProtocolBlock] ignored missing rule=${rid} rawRuleId=${rawRid} tunnel=${tid || "-"} host=${host.id} protocol=${proto}`); res.json({ success: true, ignored: true }); return; }
    const tun = tid ? await db.getTunnelById(tid) : (rule.tunnelId ? await db.getTunnelById(rule.tunnelId) : null) as any;
    const isEntry = tun ? (await resolveTunnelEntries(tun)).includes(Number(host.id)) : false, isExit = !!tun && (Number(tun.exitHostId) === Number(host.id) || extraExitIds(await db.getTunnelExitNodes(Number(tun.id))).includes(Number(host.id)));
    const eHid = tun ? (isEntry ? Number(host.id) : Number(tun.entryHostId)) : Number(rule.hostId), eHost = eHid === Number(host.id) ? host : await db.getHostById(eHid);
    if (!((hostBlocks(eHost, proto) || (isExit && hostBlocks(host, proto)) || hostBlocks(tun, proto)) && (tun ? Number(rule.tunnelId) === Number(tun.id) && (isEntry || isExit) : Number(rule.hostId) === Number(host.id)))) { res.status(403).json({ error: "forbidden" }); return; }
    const port = sp || rule.sourcePort;
    if (shouldLogStatus(`protocol-block:${rid}:${host.id}:${proto}`, `port=${port}`, true, 1_800_000)) appendPanelLog("warn", `[ProtocolBlock] connection rejected rule=${rid} tunnel=${tun ? tun.id : "-"} host=${host.id} port=${port} protocol=${proto} ruleKeptEnabled=true`);
    res.json({ success: true, connectionRejected: true, ruleKeptEnabled: true });
  });
  hostPost(agentRouter, "/api/agent/rule-status-batch", "Agent Rule Status Batch", async (host, req, res) => {
    const started = Date.now(), list = Array.isArray(req.body?.statuses) ? req.body.statuses : [];
    if (!list.length || list.length > 200) { res.status(400).json({ error: "statuses must contain 1-200 items" }); return; }
    const batchRuleIds = uniquePositiveIds(list.map((p: any) => p?.statusType !== "runtime" && p?.statusType !== "tunnel" ? p?.ruleId : 0)), prefetchedRules = batchRuleIds.length ? await db.getForwardRulesByIds(batchRuleIds) as any[] : [];
    const allTids = uniquePositiveIds([...list.map((p: any) => p?.tunnelId), ...prefetchedRules.map((r) => r?.tunnelId)]);
    const [prefetchedTunnels, prefetchedExits, prefetchedHops, prefetchedRuleExits] = allTids.length ? await Promise.all([db.getTunnelsByIds(allTids) as Promise<any[]>, db.getTunnelExitNodesByTunnelIds(allTids) as Promise<any[]>, db.getTunnelHopsByTunnelIds(allTids) as Promise<any[]>, batchRuleIds.length ? db.getForwardRuleTunnelExitsByRuleIds(batchRuleIds) as Promise<any[]> : Promise.resolve([] as any[])]) : [[] as any[], [] as any[], [] as any[], [] as any[]];
    const egIds = uniquePositiveIds(prefetchedTunnels.map((t) => t?.entryGroupId)), entryGroupRows = egIds.length ? await db.getForwardGroups(undefined, { includeRuntime: false, full: false, ids: egIds }) as any[] : [];
    const prefetch: BatchPrefetch = { rulesById: new Map(prefetchedRules.map((r) => [Number(r.id), r])), tunnelsById: new Map(prefetchedTunnels.map((t) => [Number(t.id), t])), exitsByTid: seedGroup(prefetchedExits, "tunnelId", allTids), hopsByTid: seedGroup(prefetchedHops, "tunnelId", allTids), ruleExitsByRid: seedGroup(prefetchedRuleExits, "ruleId", batchRuleIds), entryGroupById: new Map(entryGroupRows.map((g) => [Number(g.id), g])), pendingRuleUpdates: [] };
    const outcomes = await mapWithConcurrency(list, 16, async (p, index) => !p || typeof p !== "object" || Array.isArray(p) ? { index, result: { status: 400, body: { error: "invalid status payload" } } as ApplyRes } : { index, result: await withKeyedTaskLock(agentStatusOrderingKey(host.id, p as any), () => applyStatus(host, p, prefetch)) });
    if (prefetch.pendingRuleUpdates.length) {
      const updates = [...new Map(prefetch.pendingRuleUpdates.map((u) => [u.ruleId, u])).values()], plainOn = updates.filter((u) => u.diagnostic === undefined && u.isRunning).map((u) => u.ruleId), plainOff = updates.filter((u) => u.diagnostic === undefined && !u.isRunning).map((u) => u.ruleId), withDiag = updates.filter((u) => u.diagnostic !== undefined);
      await db.withDatabaseTransaction(async () => { if (plainOn.length) await db.updateRulesRunningStatusBatch(plainOn, true); if (plainOff.length) await db.updateRulesRunningStatusBatch(plainOff, false); for (const u of withDiag) await db.updateRuleRunningStatus(u.ruleId, u.isRunning, u.diagnostic); });
    }
    let accepted = 0, ignored = 0; const rejected: Array<{ index: number; status: number; error: string }> = [];
    for (const { index, result } of outcomes) { if (result.status >= 400) rejected.push({ index, status: result.status, error: String(result.body?.error || "status rejected") }); else { accepted++; if (result.body?.ignored) ignored++; } }
    if ((ignored || rejected.length) && shouldLogStatus(`batch:${host.id}`, "ignored-or-rejected", true, 300_000)) appendPanelLog(rejected.length ? "warn" : "info", `[AgentStatusBatch] host=${host.id} received=${list.length} accepted=${accepted} ignored=${ignored} rejected=${rejected.length} duration=${Math.max(0, Date.now() - started)}ms`);
    res.json({ success: true, accepted, ignored, rejected });
  });
  hostPost(agentRouter, "/api/agent/rule-status", "Agent Rule Status", async (host, req, res) => {
    const check = parseAgentBody(agentRuleStatusBodySchema, req.body); if (!check.ok) { res.status(400).json({ error: check.error }); return; }
    const p = check.data as Record<string, any>, result = await withKeyedTaskLock(agentStatusOrderingKey(host.id, p), () => applyStatus(host, p));
    res.status(result.status).json(result.body);
  });
  hostPost(agentRouter, "/api/agent/panel-url-verify", "Agent Panel URL Verify", async (host, req, res) => {
    res.json(recordPanelUrlVerification({ host, rolloutId: typeof req.body?.rolloutId === "string" ? req.body.rolloutId : "", targetPanelUrl: typeof req.body?.targetPanelUrl === "string" ? req.body.targetPanelUrl : "", previousPanelUrl: typeof req.body?.previousPanelUrl === "string" ? req.body.previousPanelUrl : "" }));
  });
  hostPost(agentRouter, "/api/agent/panel-url-status", "Agent Panel URL Status", async (host, req, res) => {
    const check = parseAgentBody(agentPanelUrlStatusBodySchema, req.body); if (!check.ok) { res.status(400).json({ error: check.error }); return; }
    const status = String(check.data.status || "").trim().toLowerCase(); if (status !== "applied" && status !== "failed") { res.status(400).json({ error: "status must be applied or failed" }); return; }
    res.json(recordPanelUrlStatus({ host, status, rolloutId: check.data.rolloutId || "", targetPanelUrl: check.data.targetPanelUrl || "", currentPanelUrl: check.data.currentPanelUrl || "", error: check.data.error || "" }));
  });
}
