import { Router, type Request, type Response } from "express";
import * as db from "./db";
import { appendPanelLog } from "./_core/panelLogger";
import { pushAgentRefresh, requestHostTcping } from "./agentEvents";
import * as hopRepo from "./repositories/tunnelRepository";
import { getTunnelRuntimeHostStatus, getTunnelRuntimeTopologyStatus, recordTunnelRuntimeHostStatus } from "./tunnelRuntimeStatus";
import { getAgentHostFromRequest } from "./agentAuth";
import { mapWithConcurrency } from "./asyncPool";
import { withKeyedTaskLock } from "./keyedTaskLock";
import { agentStatusOrderGuard, agentStatusOrderingKey } from "./agentStatusOrdering";
import { pruneMapEntries, setBoundedMapValue } from "./boundedCache";
import { isJustForwardTunnelProtocol, isRealmTunnelProtocol } from "../shared/forwardTypes";
import { realmTunnelSupportsUdp } from "./realmTunnelProtocol";
import { recordPanelUrlStatus, recordPanelUrlVerification } from "./agentPanelUrlRollout";
import { agentPanelUrlStatusBodySchema, agentRuleStatusBodySchema, parseAgentBody } from "./agentSchemas";
import { uniquePositiveIds } from "./repositories/repositoryUtils";
import { respondIfDatabaseUnavailable } from "./databaseHealthRoutes";
import { registerDatabaseCloseHook } from "./dbRuntime";

const statusLogCache = new Map<string, { value: string; loggedAt: number }>();
registerDatabaseCloseHook(() => statusLogCache.clear());
setInterval(() => pruneMapEntries(statusLogCache, (c) => !Number.isFinite(c.loggedAt) || Date.now() - c.loggedAt >= 3_600_000), 600_000).unref?.();

const isJustForward = (t: any) => String(t?.mode || "").toLowerCase() === "justforward";
const safeLog = (v: unknown, lim = 96) => String(v ?? "").replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s{2,}/g, " ").trim().slice(0, lim) || "-";

function shouldLogStatus(key: string, value: string, important = false, minMs = 300_000) {
  const now = Date.now(), c = statusLogCache.get(key);
  if (!c || c.value !== value) { setBoundedMapValue(statusLogCache, key, { value, loggedAt: now }, 5000); return true; }
  if (important && now - c.loggedAt >= minMs) { c.loggedAt = now; return true; }
  return false;
}

const hostBlocks = (h: any, p: string) => !!h && (p === "http" ? !!h.blockHttp : p === "socks" ? !!h.blockSocks : p === "tls" ? !!h.blockTls : false);
const extraExitIds = (rows: any[]) => uniquePositiveIds((rows || []).filter((r: any) => r?.isEnabled !== false).map((r: any) => r.hostId));
const reqTcpingRefresh = (ids: number[], reason: string) => { for (const id of uniquePositiveIds(ids)) { requestHostTcping(id); pushAgentRefresh(id, reason); } };

async function updateDirectTunnel(t: any, running: boolean) {
  const tid = Number(t.id), exId = Number(t.exitHostId);
  if (tid > 0 && exId > 0) recordTunnelRuntimeHostStatus(tid, exId, !!running);
  await db.updateTunnelRunningStatus(tid, !!running);
  return !!running;
}

function listenerPortsForHost(t: any, hops: any[], extraExits: any[], hid: number) {
  const ports = new Set<number>();
  for (const x of [...(hops || []), ...(extraExits || []).filter((n) => n?.isEnabled !== false)]) if (Number(x?.hostId) === hid && Number(x?.listenPort || 0) > 0) ports.add(Number(x.listenPort));
  if (Number(t?.exitHostId) === hid && Number(t?.listenPort || 0) > 0) ports.add(Number(t.listenPort));
  return Array.from(ports).sort((a, b) => a - b);
}

async function tunnelEntryIds(t: any) {
  const ids = [t?.entryHostId], egId = Number(t?.entryGroupId || 0);
  if (egId > 0) {
    const eg = await db.getForwardGroupById(egId) as any;
    if (eg?.isEnabled && String(eg.groupMode || "") === "entry") for (const m of eg.members || []) if (m && m.isEnabled !== false && m.memberType === "host") ids.push(m.hostId);
  }
  return uniquePositiveIds(ids);
}

async function syncAggTunnel(t: any, hid: number, running: boolean, entryIds: number[], hopIds: number[], extraIds: number[]) {
  const tid = Number(t.id);
  return withKeyedTaskLock(`tunnel-runtime-status:${tid}`, async () => {
    recordTunnelRuntimeHostStatus(tid, hid, !!running);
    const topology = getTunnelRuntimeTopologyStatus(tid, { entryHostIds: entryIds, hopHostIds: hopIds, primaryExitHostId: Number(t.exitHostId), extraExitHostIds: extraIds, relayMode: String(t.relayMode || "chain"), loadBalanceEnabled: !!t.loadBalanceEnabled, loadBalanceStrategy: String(t.loadBalanceStrategy || "none") });
    await db.updateTunnelRunningStatus(tid, topology.running);
    return { topology, nextRunning: topology.running };
  });
}

type ApplyRes = { status: number; body: Record<string, any> };

async function applyStatus(host: any, payload: any): Promise<ApplyRes> {
  const { ruleId, tunnelId, statusType, isRunning } = payload || {};
  const rawMsg = typeof payload?.message === "string" ? payload.message.trim() : "";
  const message = rawMsg.length > 300 ? `${rawMsg.slice(0, 300)}...` : rawMsg;
  const logMsg = safeLog(message, 300), msgSuf = logMsg !== "-" ? ` message=${logMsg}` : "", hLog = `host=${host.id} name=${safeLog(host.name)}`;
  const orderKey = agentStatusOrderingKey(host.id, payload || {});
  if (!agentStatusOrderGuard.accept(orderKey, payload?.issuedAt)) {
    if (shouldLogStatus(`${orderKey}:stale-epoch`, `issuedAt=${Number(payload?.issuedAt || 0)}`)) appendPanelLog("info", `[AgentStatus] ignored stale result ${hLog} key=${orderKey} issuedAt=${Number(payload?.issuedAt || 0)}`);
    return { status: 200, body: { success: true, ignored: true, stale: true } };
  }

  if (statusType === "runtime") {
    const rt = String(payload?.forwardType || "runtime").trim() || "runtime";
    if (shouldLogStatus(`runtime:${rt}:${host.id}`, `running=${!!isRunning}`, !isRunning || !!message)) appendPanelLog(!!isRunning ? "info" : "warn", `[Runtime] status type=${safeLog(rt, 64)} ${hLog} running=${!!isRunning}${msgSuf}`);
    if (rt === "gost-runtime-sync" || rt === "realm-tunnel-sync" || rt === "justforward-tunnel-sync") {
      try {
        const isRealm = rt === "realm-tunnel-sync", isJf = rt === "justforward-tunnel-sync", hostId = Number(host.id);
        const matchingTunnels = ((await db.getTunnelsByHost(hostId)) as any[]).filter((t) => t?.isEnabled && (isJf ? isJustForwardTunnelProtocol(t?.mode) : isRealm ? isRealmTunnelProtocol(t?.mode) : (!isRealmTunnelProtocol(t?.mode) && !isJustForwardTunnelProtocol(t?.mode))));
        if (matchingTunnels.length > 0) {
          const matchingTids = matchingTunnels.map((t) => Number(t.id)).filter((id) => id > 0);
          const exitsByTid = new Map<number, any[]>();
          for (const row of await hopRepo.getTunnelExitNodesByTunnelIds(matchingTids) as any[]) {
            const tid = Number(row?.tunnelId || 0);
            if (tid <= 0) continue;
            const list = exitsByTid.get(tid);
            if (list) list.push(row); else exitsByTid.set(tid, [row]);
          }
          const localExitTunnels = matchingTunnels.flatMap((t) => {
            const tid = Number(t.id), exIds = extraExitIds(exitsByTid.get(tid) || []);
            if (Number(t?.exitHostId || 0) !== hostId && !exIds.includes(hostId)) return [];
            const multi = !!t.loadBalanceEnabled && String(t.loadBalanceStrategy || "").toLowerCase() !== "none" && exIds.length > 0;
            return [{ t, tid, exIds, multi }];
          });
          if (localExitTunnels.length > 0) {
            const egIds = uniquePositiveIds(localExitTunnels.map(({ t }) => t?.entryGroupId));
            const multiTids = localExitTunnels.filter((x) => x.multi).map((x) => x.tid);
            const [entryGroups, allHops] = await Promise.all([
              egIds.length > 0 ? db.getForwardGroups(undefined, { includeRuntime: false, full: false, ids: egIds }) as Promise<any[]> : Promise.resolve([] as any[]),
              multiTids.length > 0 ? hopRepo.getTunnelHopsByTunnelIds(multiTids) as Promise<any[]> : Promise.resolve([] as any[]),
            ]);
            const entryGroupById = new Map<number, any>(entryGroups.map((g) => [Number(g.id), g]));
            const hopsByTid = new Map<number, any[]>();
            for (const row of allHops) {
              const tid = Number(row?.tunnelId || 0);
              if (tid <= 0) continue;
              const list = hopsByTid.get(tid);
              if (list) list.push(row); else hopsByTid.set(tid, [row]);
            }
            for (const { t, tid, exIds, multi } of localExitTunnels) {
              const ids = [t?.entryHostId], eg = Number(t?.entryGroupId || 0) > 0 ? entryGroupById.get(Number(t.entryGroupId)) : null;
              if (eg?.isEnabled && String(eg.groupMode || "") === "entry") {
                for (const m of eg.members || []) if (m && m.isEnabled !== false && m.memberType === "host") ids.push(m.hostId);
              }
              const eIds = uniquePositiveIds(ids);
              const next = multi
                ? (await syncAggTunnel(t, hostId, !!isRunning, eIds, uniquePositiveIds((hopsByTid.get(tid) || []).map((h: any) => h.hostId)), exIds)).nextRunning
                : await updateDirectTunnel(t, !!isRunning);
              if (next || isRunning) reqTcpingRefresh(eIds, next ? "tunnel-tcping-refresh" : "tunnel-runtime-probe-refresh");
            }
          }
        }
      } catch (e: any) { appendPanelLog("warn", `[Runtime] failed to sync tunnel running status type=${rt} ${hLog}: ${safeLog(e?.message || e, 200)}`); }
    }
    if (rt.startsWith("plugin-") && rt.endsWith("-sync")) pushAgentRefresh(Number(host.id), `${rt}-${isRunning ? "complete" : "failed"}`, { urgent: true });
    return { status: 200, body: { success: true } };
  }

  if (statusType === "tunnel") {
    if (typeof tunnelId !== "number") return { status: 400, body: { error: "tunnelId is required" } };
    const t = await db.getTunnelById(tunnelId);
    const [hops, exNodes, eIds] = t ? await Promise.all([hopRepo.getTunnelHops(Number(t.id)), hopRepo.getTunnelExitNodes(Number(t.id)), tunnelEntryIds(t)]) : [[], [], []];
    const exIds = extraExitIds(exNodes || []), hopIds = uniquePositiveIds((hops || []).map((h: any) => h.hostId)), isEx = exIds.includes(Number(host.id));
    if (!t || (!eIds.includes(Number(host.id)) && Number(t.exitHostId) !== Number(host.id) && !hopIds.includes(Number(host.id)) && !isEx)) return { status: 404, body: { error: "tunnel not found" } };
    const repPort = Number(payload?.sourcePort || 0), expPorts = listenerPortsForHost(t, hops || [], exNodes || [], Number(host.id));
    if (repPort > 0 && expPorts.length && !expPorts.includes(repPort)) {
      if (shouldLogStatus(`tunnel:${tunnelId}:stale-port:${host.id}`, `r=${repPort}:e=${expPorts.join(",")}`)) appendPanelLog("info", `[Tunnel] status ignored stale listener tunnel=${tunnelId} name=${safeLog((t as any).name)} ${hLog} reportedPort=${repPort} expectedPorts=${expPorts.join(",")}`);
      return { status: 200, body: { success: true, ignored: true, stale: true } };
    }
    const multiEx = !!(t as any).loadBalanceEnabled && String((t as any).loadBalanceStrategy || "").toLowerCase() !== "none";
    if (hopIds.length >= 3 || isEx || (multiEx && Number(t.exitHostId) === Number(host.id))) {
      const { topology, nextRunning } = await syncAggTunnel(t, host.id, !!isRunning, eIds, hopIds, exIds);
      if (isRunning) reqTcpingRefresh(eIds, nextRunning ? "tunnel-tcping-refresh" : "tunnel-runtime-probe-refresh");
      if (!nextRunning && isRunning) for (const hid of topology.missingHostIds) if (Number(hid) !== Number(host.id) && getTunnelRuntimeHostStatus(tunnelId, hid) !== true) pushAgentRefresh(hid, "tunnel-runtime-sync");
      if (shouldLogStatus(`tunnel:${tunnelId}:host:${host.id}`, `${!!isRunning}:${nextRunning}:${topology.readyCount}/${topology.hostCount}`, !nextRunning || !!message)) appendPanelLog(nextRunning ? "info" : "warn", `[Tunnel] status tunnel=${tunnelId} name=${safeLog((t as any).name)} ${isEx ? "extraExit=" : ""}${hLog} running=${!!isRunning} effective=${nextRunning} ready=${topology.readyCount}/${topology.hostCount}${msgSuf}`);
      return { status: 200, body: { success: true } };
    }
    if (isJustForward(t) && Number(t.exitHostId) !== Number(host.id) && !isEx) {
      if (shouldLogStatus(`tunnel:${tunnelId}:ignored:${host.id}`, `running=${!!isRunning}`, !!message)) appendPanelLog("info", `[Tunnel] status ignored non-exit JustForward tunnel=${tunnelId} name=${safeLog((t as any).name)} ${hLog} running=${!!isRunning}${msgSuf}`);
      return { status: 200, body: { success: true, ignored: true } };
    }
    const next = await updateDirectTunnel(t, !!isRunning);
    if (next) reqTcpingRefresh(eIds, "tunnel-tcping-refresh");
    if (shouldLogStatus(`tunnel:${tunnelId}:direct:${host.id}`, `${!!isRunning}:${next}`, !next || !!message)) appendPanelLog(next ? "info" : "warn", `[Tunnel] status tunnel=${tunnelId} name=${safeLog((t as any).name)} ${hLog} running=${!!isRunning} effective=${next}${msgSuf}`);
    return { status: 200, body: { success: true } };
  }

  if (typeof ruleId !== "number") return { status: 400, body: { error: "ruleId is required" } };
  const rule = await db.getForwardRuleById(ruleId) as any;
  if (!rule) return { status: 404, body: { error: "rule not found" } };
  let rTun: any = null, rTunEntries: number[] = [], allowed = Number(rule.hostId) === Number(host.id);
  if (rule.tunnelId) {
    rTun = await db.getTunnelById(Number(rule.tunnelId));
    if (rTun) {
      rTunEntries = await tunnelEntryIds(rTun);
      const exIds = extraExitIds(await hopRepo.getTunnelExitNodes(Number(rTun.id)));
      allowed = allowed || rTunEntries.includes(Number(host.id)) || Number(rTun.exitHostId) === Number(host.id) || exIds.includes(Number(host.id));
    }
  }
  if (!allowed) return { status: 403, body: { error: "forbidden" } };

  const rName = safeLog(rule.name), curTid = Number(rule.tunnelId || 0), repTid = Number(tunnelId || 0);
  if (curTid !== repTid && (curTid > 0 || repTid > 0)) {
    if (shouldLogStatus(`rule:${ruleId}:stale-tunnel:${host.id}`, `${repTid}:${curTid}`, true)) appendPanelLog("info", `[Rule] status ignored stale tunnel rule=${ruleId} name=${rName} reportedTunnel=${repTid || "-"} currentTunnel=${curTid || "-"} ${hLog} running=${!!isRunning}${msgSuf}`);
    return { status: 200, body: { success: true, ignored: true } };
  }
  const stale = (k: string, sig: string, line: string): ApplyRes => { if (shouldLogStatus(`rule:${ruleId}:${k}:${host.id}`, sig)) appendPanelLog("info", line); return { status: 200, body: { success: true, ignored: true, stale: true } }; };
  const repPort = Number(payload?.sourcePort || 0), curPort = Number(rule.sourcePort || 0);
  if (repPort > 0 && curPort > 0 && repPort !== curPort) return stale("stale-port", `${repPort}:${curPort}`, `[Rule] status ignored stale listener rule=${ruleId} name=${rName} ${hLog} reportedPort=${repPort} currentPort=${curPort}`);
  const isRealm = !!rTun && isRealmTunnelProtocol(rTun.mode), isJfTun = !!rTun && isJustForwardTunnelProtocol(rTun.mode), repProto = String(payload?.protocol || "").trim().toLowerCase(), curProto = String(rule.protocol || "").trim().toLowerCase();
  const expProto = isRealm && !realmTunnelSupportsUdp(rTun.mode) && curProto === "both" ? "tcp" : curProto;
  if (repProto && curProto && repProto !== curProto && repProto !== expProto) return stale("stale-protocol", `${repProto}:${curProto}`, `[Rule] status ignored stale protocol rule=${ruleId} name=${rName} ${hLog} reportedProtocol=${repProto} currentProtocol=${curProto}`);
  const repTport = Number(payload?.targetPort || 0), curTport = Number(rule.targetPort || 0);
  let tPortOk = !repTport || !curTport || repTport === curTport;
  if (!tPortOk && (isRealm || isJfTun)) tPortOk = (Number(rule.tunnelExitPort || 0) === repTport && repTport > 0) || (await db.getForwardRuleTunnelExitsByRuleIds([ruleId]) as any[]).some((m) => Number(m?.tunnelExitPort || 0) === repTport);
  if (!tPortOk) return stale("stale-target-port", `${repTport}:${curTport}`, `[Rule] status ignored stale target rule=${ruleId} name=${rName} ${hLog} reportedTargetPort=${repTport} currentTargetPort=${curTport}`);

  const wasRun = !!rule.isRunning, now = Date.now(), f = Number(payload?.consecutiveFailures), rAt = Number(payload?.retryNotBefore);
  const consFail = Number.isSafeInteger(f) && f > 0 ? Math.min(f, 1_000_000) : null;
  const retryAt = Number.isSafeInteger(rAt) && rAt > now - 86_400_000 && rAt <= now + 300_000 ? rAt : null;
  const diag = Number(rule.forwardGroupRuleId) > 0 && !curTid ? (isRunning ? null : JSON.stringify({ message: message || "Agent did not report an error reason", reportedAt: now, consecutiveFailures: consFail, retryNotBefore: retryAt })) : undefined;
  await db.updateRuleRunningStatus(ruleId, !!isRunning, diag);
  if (rTun && rTunEntries.includes(Number(host.id))) recordTunnelRuntimeHostStatus(Number(rTun.id), Number(host.id), !!isRunning);
  if (!!isRunning && rTun && isJustForward(rTun) && Number(rule.tunnelId) > 0) { const hops = await hopRepo.getTunnelHops(Number(rTun.id)); if (!Array.isArray(hops) || hops.length < 3) await db.updateTunnelRunningStatus(Number(rTun.id), true); }
  if (shouldLogStatus(`rule:${ruleId}:host:${host.id}`, `running=${!!isRunning}`, !isRunning || !!message)) {
    const rLog = !isRunning ? `${consFail ? ` consecutiveFailures=${consFail}` : ""}${retryAt ? ` retryNotBefore=${new Date(retryAt).toISOString()}` : ""}` : (wasRun ? "" : " transition=recovered-or-started");
    appendPanelLog(!!isRunning ? "info" : "warn", `[Rule] status rule=${ruleId} name=${rName} tunnel=${Number(rule.tunnelId || tunnelId || 0) || "-"} ${hLog} port=${curPort || "-"} type=${safeLog(rule.forwardType, 32)} proto=${safeLog(rule.protocol, 32)} target=${safeLog(rule.targetIp)}:${curTport || "-"} running=${!!isRunning}${rLog}${msgSuf}`);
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
    const rid = Number(req.body?.ruleId), tid = Number(req.body?.tunnelId || 0), proto = String(req.body?.protocol || "").toLowerCase(), sp = Number(req.body?.sourcePort || 0);
    if (!rid || !["http", "socks", "tls"].includes(proto)) { res.status(400).json({ error: "ruleId and protocol are required" }); return; }
    const rule = await db.getForwardRuleById(rid) as any;
    if (!rule) { appendPanelLog("info", `[ProtocolBlock] ignored missing rule=${rid} tunnel=${tid || "-"} host=${host.id} protocol=${proto}`); res.json({ success: true, ignored: true }); return; }
    const tun = tid ? await db.getTunnelById(tid) : (rule.tunnelId ? await db.getTunnelById(rule.tunnelId) : null) as any;
    const isEntry = tun ? (await tunnelEntryIds(tun)).includes(Number(host.id)) : false;
    const eHid = tun ? (isEntry ? Number(host.id) : Number(tun.entryHostId)) : Number(rule.hostId);
    const eHost = eHid === Number(host.id) ? host : await db.getHostById(eHid);
    const allowed = (hostBlocks(eHost, proto) || hostBlocks(tun, proto)) && (tun ? Number(rule.tunnelId) === Number(tun.id) && (isEntry || Number(tun.exitHostId) === Number(host.id)) : Number(rule.hostId) === Number(host.id));
    if (!allowed) { res.status(403).json({ error: "forbidden" }); return; }
    const port = sp || rule.sourcePort;
    if (shouldLogStatus(`protocol-block:${rid}:${host.id}:${proto}`, `port=${port}`, true, 1_800_000)) appendPanelLog("warn", `[ProtocolBlock] connection rejected rule=${rid} tunnel=${tun ? tun.id : "-"} host=${host.id} port=${port} protocol=${proto} ruleKeptEnabled=true`);
    res.json({ success: true, connectionRejected: true, ruleKeptEnabled: true });
  });

  hostPost(agentRouter, "/api/agent/rule-status-batch", "Agent Rule Status Batch", async (host, req, res) => {
    const started = Date.now(), list = Array.isArray(req.body?.statuses) ? req.body.statuses : [];
    if (!list.length || list.length > 200) { res.status(400).json({ error: "statuses must contain 1-200 items" }); return; }
    const outcomes = await mapWithConcurrency(list, 16, async (p, index) => !p || typeof p !== "object" || Array.isArray(p)
      ? { index, result: { status: 400, body: { error: "invalid status payload" } } as ApplyRes }
      : { index, result: await withKeyedTaskLock(agentStatusOrderingKey(host.id, p as any), () => applyStatus(host, p)) });
    let accepted = 0, ignored = 0; const rejected: Array<{ index: number; status: number; error: string }> = [];
    for (const { index, result } of outcomes) { if (result.status >= 400) rejected.push({ index, status: result.status, error: String(result.body?.error || "status rejected") }); else { accepted++; if (result.body?.ignored) ignored++; } }
    if ((ignored || rejected.length) && shouldLogStatus(`batch:${host.id}`, "ignored-or-rejected", true, 300_000)) appendPanelLog(rejected.length ? "warn" : "info", `[AgentStatusBatch] host=${host.id} received=${list.length} accepted=${accepted} ignored=${ignored} rejected=${rejected.length} duration=${Math.max(0, Date.now() - started)}ms`);
    res.json({ success: true, accepted, ignored, rejected });
  });

  hostPost(agentRouter, "/api/agent/rule-status", "Agent Rule Status", async (host, req, res) => {
    const check = parseAgentBody(agentRuleStatusBodySchema, req.body);
    if (!check.ok) { res.status(400).json({ error: check.error }); return; }
    const p = check.data as Record<string, any>;
    const result = await withKeyedTaskLock(agentStatusOrderingKey(host.id, p), () => applyStatus(host, p));
    res.status(result.status).json(result.body);
  });

  hostPost(agentRouter, "/api/agent/panel-url-verify", "Agent Panel URL Verify", async (host, req, res) => {
    res.json(recordPanelUrlVerification({ host, rolloutId: typeof req.body?.rolloutId === "string" ? req.body.rolloutId : "", targetPanelUrl: typeof req.body?.targetPanelUrl === "string" ? req.body.targetPanelUrl : "", previousPanelUrl: typeof req.body?.previousPanelUrl === "string" ? req.body.previousPanelUrl : "" }));
  });

  hostPost(agentRouter, "/api/agent/panel-url-status", "Agent Panel URL Status", async (host, req, res) => {
    const check = parseAgentBody(agentPanelUrlStatusBodySchema, req.body);
    if (!check.ok) { res.status(400).json({ error: check.error }); return; }
    const status = String(check.data.status || "").trim().toLowerCase();
    if (status !== "applied" && status !== "failed") { res.status(400).json({ error: "status must be applied or failed" }); return; }
    res.json(recordPanelUrlStatus({ host, status, rolloutId: check.data.rolloutId || "", targetPanelUrl: check.data.targetPanelUrl || "", currentPanelUrl: check.data.currentPanelUrl || "", error: check.data.error || "" }));
  });
}
