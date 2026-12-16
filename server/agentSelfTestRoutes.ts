import { Router, type Request, type Response } from "express";
import * as db from "./db";
import { claimPendingSelfTestsForAgent, parseSelfTestMeta } from "./agentRouteUtils";
import { recordTunnelHopTestResult } from "./tunnelHopTestState";
import { recordHopTestResult } from "./hopTestState";
import { appendPanelLog } from "./_core/panelLogger";
import { getAgentHostIdentityFromRequest } from "./agentAuth";
import { normalizeLinkProbeMethod } from "@shared/latencyProbe";
import { cleanTunnelSeriesLabel, resolveSegmentProbeMethod, structuredLinkTestMessage, tunnelHopLatencyMode, tunnelHopModeText, tunnelProbeMethod } from "./linkTestMessages";
import { canReuseRecentTunnelLatencySample, combineTunnelRuleLatencySample, tunnelRuleLatencySampleSucceeded } from "./ruleLatency";
import { clearRuleLatencyQueryCaches } from "./ruleLatencyQueryCache";
import { waitForTunnelLatencyRefresh } from "./tunnelLatencyRefresh";
import { getTunnelAutoHopDetails } from "./tunnelAutoLatencyState";
import { getTunnelMultiEntryHopDetails } from "./tunnelMultiEntryLatencyState";
import { tunnelProbeTopologyKey } from "./probeTopology";
import { isTunnelRelayFailover } from "../shared/tunnelRelay";
import { selectTunnelLatencyDetailPathKey, structuredTunnelMessageMatchesLatency, timestampMs, tunnelDetailsMatchTopology, tunnelLatencySampleIsAfterBaseline } from "./tunnelLatencyDetails";
import { FORWARD_TUNNEL_LATENCY_WAIT_MS } from "./selfTestTiming";
import { settleManualTunnelProbeBatch } from "./tunnelManualProbe";
import { settleRuleTunnelProbeBatch } from "./ruleTunnelManualProbe";
import { settleForwardChainProbeBatch } from "./forwardChainManualProbe";
import { resolveEnabledTunnelEntryHostIds } from "./userAgentRefresh";
import { respondIfDatabaseUnavailable } from "./databaseHealthRoutes";

async function loadTunnelTopology(tunnel: any) {
  const tunnelId = Number(tunnel?.id || 0);
  if (!tunnelId) return null;
  const [hops, exitNodes, entryHostIdSet] = await Promise.all([
    db.getTunnelHops(tunnelId).catch(() => []) as Promise<any[]>,
    db.getTunnelExitNodes(tunnelId).catch(() => []) as Promise<any[]>,
    resolveEnabledTunnelEntryHostIds(tunnel).catch(() => new Set(Number(tunnel?.entryHostId || 0) > 0 ? [Number(tunnel.entryHostId)] : [])),
  ]);
  return { tunnelId, hops, exitNodes, entryHostIds: Array.from(entryHostIdSet).sort((a, b) => a - b) };
}

async function loadFreshTunnelAutoDetails(tunnel: any, latestLatency: any) {
  const topo = await loadTunnelTopology(tunnel);
  if (!topo) return [];
  const { tunnelId, hops, exitNodes, entryHostIds } = topo;
  const topologyKey = tunnelProbeTopologyKey(tunnel, hops, exitNodes);
  const hopCount = isTunnelRelayFailover(tunnel, hops) ? 2 : (Array.isArray(hops) && hops.length >= 2 ? hops.length - 1 : 1);
  const referenceAt = timestampMs(latestLatency?.recordedAt);
  const pathKey = selectTunnelLatencyDetailPathKey(latestLatency, await db.getTunnelLatencyBranchSeriesForTotal(tunnelId, Number(latestLatency?.id || 0)).catch(() => []) as any[]);
  const raw = entryHostIds.length > 1
    ? getTunnelMultiEntryHopDetails({ tunnelId, expectedEntryHostIds: entryHostIds, hopCount, generation: `${topologyKey}:entries:${entryHostIds.join(",")}`, pathKey, referenceAt })
    : getTunnelAutoHopDetails({ tunnelId, hopCount, generation: topologyKey, pathKey, referenceAt });
  if (!raw?.length) return [];
  const hostIds = Array.from(new Set(raw.flatMap((d) => [d.fromHostId, d.toHostId].map((v) => Number(v || 0)).filter((v) => v > 0))));
  const hostRows = await Promise.all(hostIds.map((hid) => db.getHostById(hid).catch(() => null)));
  const hostNames = new Map(hostIds.map((hid, idx) => [hid, String((hostRows[idx] as any)?.name || `主机${hid}`)]));
  return raw.map((d, i) => {
    const fId = Number(d.fromHostId || 0) || 0, tId = Number(d.toHostId || 0) || 0;
    const fName = hostNames.get(fId) || (fId > 0 ? `主机${fId}` : `节点 ${i + 1}`), tName = hostNames.get(tId) || (tId > 0 ? `主机${tId}` : `节点 ${i + 2}`);
    const ok = !d.isTimeout && typeof d.latencyMs === "number" && d.latencyMs > 0;
    return { success: ok, latencyMs: ok ? d.latencyMs : null, message: ok ? null : "隧道跳探测超时", fromHostId: fId || null, toHostId: tId || null, hopIndex: d.hopIndex, hopCount: d.hopCount, hopLabel: `${d.hopIndex + 1}/${d.hopCount} ${fId || fName}->${tId || tName}`, routeLabel: `${fName} -> ${tName}`, method: tunnelProbeMethod(tunnel), pending: false };
  });
}

export function registerAgentSelfTestRoutes(agentRouter: Router) {
  agentRouter.post("/api/agent/selftest-result", async (req: Request, res: Response) => {
    try {
      const host = await getAgentHostIdentityFromRequest(req);
      if (!host) { res.status(401).json({ error: "Invalid token" }); return; }
      const { testId, targetReachable, latencyMs, message, resolvedTargetIp } = req.body || {};
      if (!Number.isInteger(testId) || testId <= 0) { res.status(400).json({ error: "testId is required" }); return; }
      const t = await db.getForwardTestById(testId);
      if (!t || t.hostId !== host.id) { res.status(404).json({ error: "test not found" }); return; }
      const meta = parseSelfTestMeta((t as any).requestMessage ?? (t as any).message);
      const success = !!targetReachable;
      const cleanLatency = typeof latencyMs === "number" && Number.isFinite(latencyMs) && latencyMs >= 0 ? Math.max(1, Math.round(latencyMs)) : null;
      const cleanMessage = typeof message === "string" ? message.slice(0, 4000) : null;
      const cleanResolvedIp = typeof resolvedTargetIp === "string" ? resolvedTargetIp.trim().slice(0, 255) : "";
      if (typeof targetReachable !== "boolean" || (targetReachable && cleanLatency === null)) { res.status(400).json({ error: "Invalid probe result: successful probes require a finite latency" }); return; }

      const batchId = String((t as any).batchId || "");
      if (/^(?:tp|fc|rt|pe)-/.test(batchId)) {
        const accepted = await db.completeForwardTestIfActive(testId, { status: success ? "success" : "failed", listenOk: true, targetReachable: success, forwardOk: success, latencyMs: success ? cleanLatency : null, message: cleanMessage });
        if (batchId.startsWith("tp-")) await settleManualTunnelProbeBatch(batchId);
        else if (batchId.startsWith("rt-")) await settleRuleTunnelProbeBatch(batchId);
        else if (batchId.startsWith("fc-")) await settleForwardChainProbeBatch(batchId);
        res.json({ success: true, ignored: !accepted }); return;
      }

      const isViaTunnel = meta?.kind === "forward-via-tunnel" && typeof meta.tunnelId === "number";
      const baselineId = isViaTunnel ? Number((meta as any).tunnelLatencyBaselineId || 0) : 0;
      const refreshedTunnelLat = isViaTunnel ? await waitForTunnelLatencyRefresh({ tunnelId: meta.tunnelId, baselineId, loadLatest: db.getLatestTunnelLatency, waitMs: FORWARD_TUNNEL_LATENCY_WAIT_MS }) : null;
      if (!isViaTunnel && !(await db.completeForwardTestIfActive(testId, { status: success ? "success" : "failed", listenOk: true, targetReachable: !!targetReachable, forwardOk: success, latencyMs: cleanLatency, message: cleanMessage }))) {
        res.json({ success: true, ignored: true }); return;
      }

      if (meta?.kind === "tunnel" && typeof meta.tunnelId === "number") {
        if (success) await db.updateTunnelRunningStatus(meta.tunnelId, true);
        await db.updateTunnelTestResult(meta.tunnelId, { status: success ? "success" : "failed", latencyMs: success ? cleanLatency : null, message: cleanMessage });
        await db.insertTunnelLatencyStat({ tunnelId: meta.tunnelId, latencyMs: success ? cleanLatency : null, isTimeout: !success }, { message: cleanMessage });
        (success ? console.log : console.warn)(`[TunnelTest] tunnel=${meta.tunnelId} entry-agent tcping ${success ? `success latency=${cleanLatency}ms` : `failed: ${cleanMessage || "unknown"}`}`);
      }

      if (meta?.kind === "tunnel-hop" && typeof meta.tunnelId === "number") {
        const hopLabel = String((meta as any).hopLabel || "hop"), latencyMode = tunnelHopLatencyMode(meta as any), modeText = tunnelHopModeText(latencyMode);
        const agg = recordTunnelHopTestResult(testId, { success, latencyMs: success ? cleanLatency : null, message: cleanMessage, hopLabel, routeLabel: typeof (meta as any).routeLabel === "string" ? (meta as any).routeLabel : null, groupKey: typeof (meta as any).groupKey === "string" ? (meta as any).groupKey : null, groupLabel: typeof (meta as any).groupLabel === "string" ? (meta as any).groupLabel : null }, { latencyMode, successPrefix: modeText.successPrefix, failurePrefix: modeText.failurePrefix, totalLabel: modeText.totalLabel });
        (success ? console.log : console.warn)(`[TunnelTest] tunnel=${meta.tunnelId} ${hopLabel} ${success ? `success latency=${cleanLatency ?? "-"}ms` : `failed: ${cleanMessage || "unknown"}`}`);
        if (agg) {
          const aggMsg = structuredLinkTestMessage({ kind: modeText.kind, tunnelId: agg.tunnelId, message: agg.message, details: agg.details, totalLatencyMs: agg.latencyMs });
          if (agg.success) await db.updateTunnelRunningStatus(agg.tunnelId, true);
          await db.updateTunnelTestResult(agg.tunnelId, { status: agg.success ? "success" : "failed", latencyMs: agg.success ? agg.latencyMs : null, message: aggMsg });
          const recordedAt = new Date();
          if (latencyMode === "max") {
            let idx = 0;
            for (const d of agg.details || []) {
              idx += 1;
              const bl = typeof (d as any).latencyMs === "number" && (d as any).latencyMs > 0 ? Number((d as any).latencyMs) : null;
              await db.insertTunnelLatencyStat({ tunnelId: agg.tunnelId, latencyMs: (d as any).success ? bl : null, isTimeout: !(d as any).success, seriesKey: idx === 1 ? "primary" : `exit-${idx}`, seriesLabel: cleanTunnelSeriesLabel((d as any).routeLabel || (d as any).hopLabel, `出口 ${idx}`), recordedAt }, { preserveMessage: true, updateTunnel: false });
            }
          }
          await db.insertTunnelLatencyStat({ tunnelId: agg.tunnelId, latencyMs: agg.success ? agg.latencyMs : null, isTimeout: !agg.success, seriesKey: "total", seriesLabel: modeText.seriesLabel, recordedAt }, { message: aggMsg });
          (agg.success ? console.log : console.warn)(`[TunnelTest] tunnel=${agg.tunnelId} multi-hop ${agg.success ? `total latency=${agg.latencyMs}ms` : `failed: ${agg.message}`}`);
        }
      }

      if (isViaTunnel) {
        const tunnel = await db.getTunnelById(meta.tunnelId);
        const refreshed = tunnelLatencySampleIsAfterBaseline(refreshedTunnelLat, baselineId);
        const reused = !refreshed && canReuseRecentTunnelLatencySample({ sample: refreshedTunnelLat, tunnel });
        const tunnelLat = refreshed || reused ? refreshedTunnelLat : null;
        const combined = combineTunnelRuleLatencySample({ targetLatencyMs: cleanLatency, targetIsTimeout: !success, tunnelLatencyMs: (tunnelLat as any)?.latencyMs, tunnelIsTimeout: !!(tunnelLat as any)?.isTimeout, tunnelRecordedAt: (tunnelLat as any)?.recordedAt });
        const tunnelLatMs = combined && !combined.isTimeout && typeof (tunnelLat as any)?.latencyMs === "number" ? Number((tunnelLat as any).latencyMs) : 0;
        let details: any[] = tunnelLat ? await loadFreshTunnelAutoDetails(tunnel, tunnelLat) : [];
        const tMsg = typeof (tunnel as any)?.lastTestMessage === "string" ? String((tunnel as any).lastTestMessage).trim() : "", tStatus = String((tunnel as any)?.lastTestStatus || "");
        if (tunnelLat && !details.length && tMsg.startsWith("{") && tStatus !== "pending" && tStatus !== "running") {
          try {
            const p = JSON.parse(tMsg);
            if (Array.isArray(p?.details) && structuredTunnelMessageMatchesLatency(p?.generatedAt, (tunnelLat as any)?.recordedAt)) {
              details = p.details.filter((d: any) => !d?.pending && (d?.success || d?.message || typeof d?.latencyMs === "number")).map((d: any) => ({
                success: !!d.success, latencyMs: typeof d.latencyMs === "number" ? d.latencyMs : null, message: typeof d.message === "string" ? d.message : null,
                fromHostId: Number(d.fromHostId || 0) || null, toHostId: Number(d.toHostId || 0) || null,
                hopIndex: typeof d.hopIndex === "number" && Number.isInteger(d.hopIndex) && d.hopIndex >= 0 ? d.hopIndex : null,
                hopCount: typeof d.hopCount === "number" && Number.isInteger(d.hopCount) && d.hopCount > 0 ? d.hopCount : null,
                hopLabel: typeof d.hopLabel === "string" ? d.hopLabel : null, routeLabel: typeof d.routeLabel === "string" ? d.routeLabel : null,
                method: resolveSegmentProbeMethod(d.method, tunnelProbeMethod(tunnel)), pending: d.pending === true,
                groupKey: typeof d.groupKey === "string" ? d.groupKey : null, groupLabel: typeof d.groupLabel === "string" ? d.groupLabel : null,
              }));
              const topo = await loadTunnelTopology(tunnel);
              if (!topo || !tunnelDetailsMatchTopology({ tunnel, hops: topo.hops, exitNodes: topo.exitNodes, entryHostIds: topo.entryHostIds, details })) details = [];
            }
          } catch { details = []; }
        }
        const overallOk = tunnelRuleLatencySampleSucceeded(success, combined), tunnelTimedOut = !tunnelLat || !!(tunnelLat as any).isTimeout, overallTimedOut = success && (!combined || combined.isTimeout);
        const totalLat = combined && !combined.isTimeout ? combined.latencyMs : null, target = `${meta.targetIp || "-"}:${meta.targetPort || "-"}`;
        const resolvedText = cleanResolvedIp && cleanResolvedIp !== String(meta.targetIp || "").trim() ? `解析到 ${cleanResolvedIp}` : "";
        const parts = [`隧道整体链路测试 ${overallOk ? "成功" : overallTimedOut ? "超时" : "失败"}`, `出口到目标 ${target}${success ? ` ${cleanLatency}ms` : ""}${resolvedText ? `，${resolvedText}` : ""}`];
        if (tunnelLatMs > 0) parts.push(`隧道段 ${tunnelLatMs}ms`);
        if (tunnelTimedOut) parts.push("隧道段探测超时");
        if (reused) parts.push("隧道探测未刷新，沿用最近成功样本");
        if (cleanMessage && !success) parts.push(cleanMessage);
        const sMsg = structuredLinkTestMessage({ kind: "forward-via-tunnel", tunnelId: meta.tunnelId, message: parts.join("; "), totalLatencyMs: totalLat, tunnelProbeTimedOut: tunnelTimedOut, details: [...details, { success, latencyMs: success ? cleanLatency : null, message: success && resolvedText ? resolvedText : success ? null : (cleanMessage || parts.join("; ")), fromHostId: Number(host.id) || null, hopLabel: `出口 -> 目标 ${target}`, routeLabel: `出口 -> 目标 ${target}`, method: normalizeLinkProbeMethod(meta.method) }] });
        if (!(await db.completeForwardTestIfActive(testId, { status: overallOk ? "success" : overallTimedOut ? "timeout" : "failed", listenOk: true, targetReachable: success, forwardOk: overallOk, latencyMs: totalLat, message: sMsg }))) { res.json({ success: true, ignored: true }); return; }
        if (combined) { await db.insertTcpingStat({ ruleId: Number(t.ruleId), hostId: Number(host.id), latencyMs: combined.isTimeout ? null : combined.latencyMs, isTimeout: combined.isTimeout }); clearRuleLatencyQueryCaches(); }
        console.log(`[SelfTest] tunnel rule overall test=${testId} tunnel=${meta.tunnelId} success=${overallOk} targetLatency=${cleanLatency ?? "-"}ms tunnelLatency=${tunnelLatMs || "-"}ms total=${totalLat ?? "-"}ms`);
      }

      if (meta?.kind === "forward-via-tunnel-entry" && typeof meta.tunnelId === "number") {
        const entry = `${meta.entryIp || "-"}:${meta.entrySourcePort || "-"}`, target = `${meta.targetIp || "-"}:${meta.targetPort || "-"}`;
        const parts = [`隧道入口端口检测 ${success ? "成功" : "失败"}`, `入口 ${entry}${success && cleanLatency !== null ? ` ${cleanLatency}ms` : ""}`, `最终目标 ${target}`, ...(cleanMessage && !success ? [cleanMessage] : [])];
        await db.updateForwardTestResult(testId, { status: success ? "success" : "failed", listenOk: success, targetReachable: success, forwardOk: success, latencyMs: success ? cleanLatency : null, message: parts.join("; ") });
        (success ? console.log : console.warn)(`[SelfTest] tunnel rule entry-port test=${testId} tunnel=${meta.tunnelId} ${success ? `success latency=${cleanLatency ?? "-"}ms` : "failed"} entry=${entry} target=${target}${!success ? `: ${cleanMessage || "unknown"}` : ""}`);
      }

      if (meta?.kind === "forward-chain" && typeof meta.groupId === "number") {
        const entry = `${meta.entryIp || "-"}:${meta.entrySourcePort || "-"}`, target = `${meta.targetIp || "-"}:${meta.targetPort || "-"}`, hopLabel = String((meta as any).hopLabel || "");
        const latencyMode = (meta as any).latencyMode === "multi-source-remaining-path" ? "multi-source-remaining-path" : (meta as any).latencyMode === "remaining-path" ? "remaining-path" : "sum";
        if (hopLabel) {
          const agg = recordHopTestResult(testId, { success, latencyMs: success ? cleanLatency : null, message: cleanMessage, hopLabel, routeLabel: typeof (meta as any).routeLabel === "string" ? (meta as any).routeLabel : null, method: normalizeLinkProbeMethod((meta as any).method) }, { successPrefix: "转发链逐跳测试成功", failurePrefix: "转发链逐跳测试失败", latencyMode });
          if (agg) {
            const aggMsg = structuredLinkTestMessage({ kind: "forward-chain-hop-summary", groupId: meta.groupId, message: agg.message, details: agg.details, totalLatencyMs: agg.latencyMs });
            await db.updateForwardTestResult(testId, { status: agg.success ? "success" : "failed", listenOk: agg.success, targetReachable: agg.success, forwardOk: agg.success, latencyMs: agg.success ? agg.latencyMs : null, message: aggMsg });
            await db.insertForwardGroupLatencyStat({ groupId: meta.groupId, latencyMs: agg.success ? agg.latencyMs : null, isTimeout: !agg.success });
            appendPanelLog(agg.success ? "info" : "warn", `[SelfTest] forward-chain group=${meta.groupId} aggregate success=${agg.success} latency=${agg.success && agg.latencyMs !== null ? `${agg.latencyMs}ms` : "-"} message=${agg.message}`);
          }
          res.json({ success: true }); return;
        }
        const parts = [`转发链检测 ${success ? "成功" : "失败"}`, `入口 ${entry}${success && cleanLatency !== null ? ` ${cleanLatency}ms` : ""}`, `最终目标 ${target}`, ...(cleanMessage && !success ? [cleanMessage] : [])];
        await db.updateForwardTestResult(testId, { status: success ? "success" : "failed", listenOk: success, targetReachable: success, forwardOk: success, latencyMs: success ? cleanLatency : null, message: parts.join("; ") });
        appendPanelLog(success ? "info" : "warn", `[SelfTest] forward-chain test=${testId} group=${meta.groupId} success=${success} latency=${success && cleanLatency !== null ? `${cleanLatency}ms` : "-"} entry=${entry} target=${target}${cleanMessage && !success ? ` message=${cleanMessage}` : ""}`);
      }

      if (!meta || meta.kind === "forward-group") {
        await db.insertTcpingStat({ ruleId: Number(t.ruleId), hostId: Number(host.id), latencyMs: success && cleanLatency !== null ? cleanLatency : null, isTimeout: !success || cleanLatency === null });
        clearRuleLatencyQueryCaches();
        appendPanelLog(success ? "info" : "warn", `[SelfTest] rule=${t.ruleId} direct test=${testId} host=${host.id} success=${success} latency=${success && cleanLatency !== null ? `${cleanLatency}ms` : "-"}${cleanMessage ? ` message=${cleanMessage}` : ""}`);
      }
      res.json({ success: true });
    } catch (e) { if (respondIfDatabaseUnavailable(e, res)) return; console.error("[Agent SelfTest] Error:", e); res.status(500).json({ error: "Internal server error" }); }
  });

  agentRouter.post("/api/agent/selftest-pull", async (req: Request, res: Response) => {
    try {
      const host = await getAgentHostIdentityFromRequest(req);
      if (!host) { res.status(401).json({ error: "Invalid token" }); return; }
      const selfTests = await claimPendingSelfTestsForAgent({ pendingTests: await db.getPendingForwardTestsByHost(host.id), markRunning: (id) => db.markForwardTestRunning(id), resolveRule: (id) => db.getForwardRuleById(id) });
      res.json({ success: true, selfTests });
    } catch (e) { if (respondIfDatabaseUnavailable(e, res)) return; console.error("[Agent SelfTest Pull] Error:", e); res.status(500).json({ error: "Internal server error" }); }
  });
}
