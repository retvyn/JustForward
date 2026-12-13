import { and, asc, desc, eq, isNull, notInArray, or } from "drizzle-orm";
import { forwardGroupMembers, forwardGroups } from "../../drizzle/schema";
import { normalizeForwardGroupRecordType, splitForwardGroupDdnsValues, type ForwardGroupRecordType } from "../../shared/forwardGroupDdns";
import { getDb, nowDate } from "../dbRuntime";
import { getForwardGroupChildRules, getForwardGroupTemplateRules } from "./forwardRuleRepository";
import { ForwardGroupEvaluationBatchError, FORWARD_GROUP_AGENT_HEALTH_FRESHNESS_TTL_MS, FORWARD_GROUP_CHINA_HEALTH_FRESHNESS_TTL_MS, forwardGroupAgentHealthStateAt, forwardGroupChinaHealthStateAt, nextForwardGroupChinaHealthExpiryAt, nextForwardGroupHealthRecheckAt } from "../forwardGroupHealthRecheck";
import { withKeyedTaskLock } from "../keyedTaskLock";
import { queryLatestHistoryRows } from "./latencyHistoryRepository";
import { getTrafficExcludedHostIds } from "../hostTrafficPolicy";
import { agentHealthSampleIsCurrent, dbBool, describeDdnsTarget, failoverAgentSelectionStillCurrent, firstAvailableResolvableMember, forwardGroupDdnsSelectionStillCurrent, forwardGroupFailoverDelayMs, forwardGroupRecoverDelayMs, freshForwardGroupRuleProbe, getForwardGroupById, getForwardGroupFailoverRuntime, groupModeOf, insertForwardGroupEvent, memberDdnsValue, recordTypeRequirementLabel, resolveMemberAgentLiveness, scheduleForwardGroupFailover, sortedMembers, syncForwardGroupRules, toDate, updateForwardGroupRuntimeIfChanged, type ForwardGroupFailoverOptions, type MemberAgentLiveness } from "./forwardGroupRepository";
import { uniquePositiveIds } from "./repositoryUtils";

const PROBE_FRESH_MS = FORWARD_GROUP_AGENT_HEALTH_FRESHNESS_TTL_MS;
type HealthSnap = { children: any[]; enabledTemplateIds: Set<number>; probes: Map<number, any> };
const sameTime = (a: unknown, b: Date | null) => (toDate(a)?.getTime() ?? null) === (b?.getTime() ?? null);
const earliestFuture = (nowMs: number, ...vals: Array<number | null | undefined>) => vals.filter((v): v is number => typeof v === "number" && v > nowMs).sort((a, b) => a - b)[0] ?? null;

async function evaluateMemberHealth(member: any, group: any, snap: HealthSnap) {
  const db = await getDb(), now = nowDate(), nowMs = now.getTime(), live = await resolveMemberAgentLiveness(member, nowMs);
  const childRules = snap.children.filter((r) => Number(r.forwardGroupMemberId) === Number(member.id) && !dbBool(r.pendingDelete));
  let healthy = false, chinaPending = false, latencyMs: number | null = null, message = "", obsFail: Date | null = null;
  let agentPending = false, agentFailFinal = false, allAgentFinal = false, nextExpiry: number | null = null, ruleFail = false;
  const trackExp = (ts: number) => { nextExpiry = nextExpiry === null ? ts : Math.min(nextExpiry, ts); };

  if (live.trafficExcluded) { message = "主机流量达到故障转移阈值，已暂停组调度"; agentFailFinal = true; obsFail = now; }
  else if (!dbBool(member?.isEnabled)) message = "Member disabled";
  else if (!childRules.length) message = "No forwarding rule is using this group yet";
  else {
    const active = childRules.filter((r) => snap.enabledTemplateIds.has(Number(r.forwardGroupRuleId || 0)));
    if (!active.length) message = "No enabled forwarding rule is using this group member";
    else if (!live.available) { obsFail = live.failureSince || now; message = "Member Agent offline"; }
    else {
      healthy = true; allAgentFinal = true;
      const lats: number[] = [], pendingSync = getForwardGroupFailoverRuntime().pendingRuleSync;
      for (const rule of active) {
        if (!dbBool(rule.isEnabled) || dbBool(rule.pendingDelete)) { healthy = false; ruleFail = true; message = "Member rule disabled"; break; }
        const rid = Number(rule.id), latest = snap.probes.get(rid), syncSince = pendingSync.get(rid);
        if (syncSince !== undefined) {
          const isNew = (toDate(latest?.recordedAt)?.getTime() ?? 0) >= syncSince;
          if ((!dbBool(rule.isRunning) || !isNew) && !(!!rule.runtimeDiagnostic || (isNew && String(latest?.healthStatus) === "unhealthy"))) {
            healthy = false; allAgentFinal = false;
            const exp = syncSince + PROBE_FRESH_MS;
            if (nowMs < exp) { agentPending = true; trackExp(exp); message = "Waiting for Agent rule sync and health result"; continue; }
            ruleFail = true; obsFail = new Date(exp); message = "Agent rule sync confirmation expired"; break;
          }
          pendingSync.delete(rid);
        }
        if (!dbBool(rule.isRunning)) { healthy = false; ruleFail = true; message = "Member rule not running yet"; break; }
        if (!agentHealthSampleIsCurrent(live, latest?.recordedAt)) { healthy = false; allAgentFinal = false; agentPending = true; message = "Waiting for Agent health result after reconnect"; continue; }
        const stat = freshForwardGroupRuleProbe(latest, now);
        if (!stat) {
          healthy = false; allAgentFinal = false;
          const recAt = toDate(latest?.recordedAt);
          if (recAt) { agentFailFinal = true; ruleFail = true; obsFail = new Date(recAt.getTime() + PROBE_FRESH_MS); message = "Agent health result expired"; break; }
          const exp = (toDate(member.lastCheckedAt) || toDate(group.updatedAt) || toDate(group.createdAt) || now).getTime() + PROBE_FRESH_MS;
          if (nowMs >= exp) { agentFailFinal = true; ruleFail = true; obsFail = new Date(exp); message = "Agent health result missing for 5 minutes"; break; }
          agentPending = true; trackExp(exp); message = "Waiting for Agent health result"; continue;
        }
        const recAt = toDate(stat.recordedAt); if (recAt) trackExp(recAt.getTime() + PROBE_FRESH_MS);
        const st = String(stat.healthStatus || "").trim().toLowerCase();
        if (st === "unknown") { healthy = false; allAgentFinal = false; agentPending = true; message = "Waiting for Agent health decision"; continue; }
        if (st === "unhealthy") { healthy = false; agentFailFinal = true; ruleFail = true; message = "Agent health check failed"; break; }
        if (st !== "healthy") { allAgentFinal = false; if (dbBool(stat.isTimeout)) { healthy = false; ruleFail = true; message = "Latency probe timeout"; break; } }
        if (stat.latencyMs != null) lats.push(Number(stat.latencyMs));
      }
      if (healthy && dbBool(group.chinaHealthCheckEnabled)) {
        const cs = agentHealthSampleIsCurrent(live, member.chinaHealthCheckedAt) ? forwardGroupChinaHealthStateAt(member, nowMs) : "pending";
        if (cs === "unhealthy") { healthy = false; message = "国内健康度检测超时"; }
        else if (cs === "stale") { healthy = false; message = "国内健康度检测数据已过期"; const ca = toDate(member.chinaHealthCheckedAt); if (ca) obsFail = new Date(ca.getTime() + FORWARD_GROUP_CHINA_HEALTH_FRESHNESS_TTL_MS); }
        else if (cs !== "healthy") { healthy = false; chinaPending = true; message = "等待国内健康度检测数据"; }
        else if (typeof member.chinaHealthLatencyMs === "number") lats.push(Number(member.chinaHealthLatencyMs));
      }
      if (healthy) { latencyMs = lats.length ? Math.round(lats.reduce((s, v) => s + v, 0) / lats.length) : null; message = lats.length ? "Latency probe normal" : "Rule is running, waiting for latency probe data"; }
    }
  }
  const healthPending = !ruleFail && (agentPending || chinaPending);
  let failureSince = healthy || healthPending ? null : (toDate(member.failureSince) || obsFail || now);
  if (failureSince && obsFail && obsFail.getTime() < failureSince.getTime()) failureSince = obsFail;
  const healthySince = healthy ? (toDate(member.healthySince) || now) : null, nextStatus = healthy ? "healthy" : healthPending ? "unknown" : "unhealthy";
  const lastChecked = toDate(member.lastCheckedAt);
  if (String(member.healthStatus || "unknown") !== nextStatus || !sameTime(member.failureSince, failureSince) || !sameTime(member.healthySince, healthySince) || (live.available && (!lastChecked || nowMs - lastChecked.getTime() >= 300_000))) {
    await db.update(forwardGroupMembers).set({ healthStatus: nextStatus, lastLatencyMs: latencyMs, failureSince, healthySince, ...(live.available ? { lastCheckedAt: now } : {}), updatedAt: now } as any).where(eq(forwardGroupMembers.id, member.id));
  }
  return {
    ...member, healthy, healthPending, chinaHealthPending: chinaPending, latencyMs, message, failureSince, healthySince,
    failedLongEnough: agentFailFinal || (!!failureSince && Date.now() - failureSince.getTime() >= forwardGroupFailoverDelayMs(group)),
    recoveredLongEnough: (healthy && allAgentFinal) || (!!healthySince && Date.now() - healthySince.getTime() >= forwardGroupRecoverDelayMs(group)),
    nextProbeExpiryAt: nextExpiry, agentLivenessSignature: live.signature,
  };
}

async function ddnsFallbackValue(group: any, recordType: ForwardGroupRecordType) {
  const prev = new Set(splitForwardGroupDdnsValues(String(group?.lastDdnsValue || ""))), cands: Array<{ value: string; available: boolean }> = [];
  for (const m of sortedMembers(group, true) as any[]) {
    const value = await memberDdnsValue(m, recordType).catch(() => ""); if (!value) continue;
    const live = await resolveMemberAgentLiveness(m); if (live.trafficExcluded) continue;
    if (splitForwardGroupDdnsValues(value).some((a) => prev.has(a))) return value;
    cands.push({ value, available: live.available });
  }
  return cands.find((c) => c.available)?.value || cands[0]?.value || "";
}

async function preserveDdns(group: any, reason: string) {
  const db = await getDb(), gid = Number(group.id), rt = normalizeForwardGroupRecordType(group.recordType);
  const stillCur = async () => (await forwardGroupDdnsSelectionStillCurrent(group)) || (scheduleForwardGroupFailover([gid]), false);
  if (!await stillCur()) return;
  const quotaExcl = await getTrafficExcludedHostIds(), enabled = sortedMembers(group, true);
  const blocked = await Promise.all(enabled.map(async (m: any) => (await resolveMemberAgentLiveness(m)).trafficExcluded));
  if (quotaExcl.size > 0 && blocked.some(Boolean)) {
    const allowed = new Set<string>();
    for (const [i, m] of enabled.entries()) if (!blocked[i]) for (const v of splitForwardGroupDdnsValues(await memberDdnsValue(m, rt))) allowed.add(v);
    const kept = String(group.lastDdnsValue || "").split(",").map((v) => v.trim()).filter((v) => v && allowed.has(v));
    if (!await stillCur()) return;
    await updateForwardGroupRuntimeIfChanged(db, group, { activeMemberId: null, lastDdnsValue: kept.join(",") || null, lastStatus: "down", lastMessage: kept.length ? `${reason}；保留未超量入口，等待恢复` : "没有可用成员，超量主机已暂停参与；等待流量重置或关闭流量故障转移" });
    return;
  }
  const retained = await ddnsFallbackValue(group, rt);
  if (!await stillCur()) return;
  await updateForwardGroupRuntimeIfChanged(db, group, { lastDdnsValue: retained || null, lastStatus: "down", lastMessage: retained ? `${reason}；保留最后一条解析 ${retained}，系统 DDNS 未启用` : `${reason}；无法确定保底地址，未修改解析` });
}

async function syncEntryGroupDdns(group: any) {
  const db = await getDb(), members = sortedMembers(group, true) as any[], rt = normalizeForwardGroupRecordType(group.recordType);
  const prevVal = String(group.lastDdnsValue || "").trim(), prevSet = new Set(prevVal.split(",").map((v) => v.trim()).filter(Boolean));
  const values: string[] = [], excluded: string[] = [], windows: any[] = [], initHealth = new Map<number, string>(), initLive = new Map<number, string>(), liveMap = new Map<number, MemberAgentLiveness>(), pendingExps: number[] = [];
  const chinaOn = dbBool(group.chinaHealthCheckEnabled), nowMs = Date.now(), now = new Date(nowMs), failMs = forwardGroupFailoverDelayMs(group), recMs = forwardGroupRecoverDelayMs(group);
  let activeMemberId: number | null = null, pendingAgent = false, trafficExclCount = 0;
  const includeMem = (m: any, val: string) => { for (const a of splitForwardGroupDdnsValues(val)) if (!values.includes(a)) values.push(a); if (!activeMemberId) activeMemberId = Number(m.id || 0) || null; };

  for (const m of members) {
    if (m.memberType !== "host") continue;
    const val = await memberDdnsValue(m, rt).catch(() => ""); if (!val) continue;
    const prevInc = splitForwardGroupDdnsValues(val).some((a) => prevSet.has(a)), live = await resolveMemberAgentLiveness(m, nowMs), mid = Number(m.id);
    initLive.set(mid, live.signature); liveMap.set(mid, live);
    if (live.trafficExcluded) { trafficExclCount++; if (!excluded.includes(val)) excluded.push(val); continue; }
    const checkedAt = chinaOn ? m.chinaHealthCheckedAt : m.lastCheckedAt, storedSt = chinaOn ? m.chinaHealthStatus : m.healthStatus;
    initHealth.set(mid, `${String(storedSt || "unknown")}:${toDate(checkedAt)?.getTime() || 0}`);
    let obsFail: Date | null = live.available ? null : (live.failureSince || now);
    let st = !live.available ? "offline" : !agentHealthSampleIsCurrent(live, checkedAt) ? "pending" : chinaOn ? forwardGroupChinaHealthStateAt(m, nowMs) : forwardGroupAgentHealthStateAt(m, nowMs);
    if (st === "pending" && (!toDate(checkedAt) || !agentHealthSampleIsCurrent(live, checkedAt))) {
      const waitSince = live.lastOfflineAt ? new Date(live.lastOfflineAt) : toDate(m.updatedAt) || toDate(m.createdAt) || toDate(group.updatedAt) || toDate(group.createdAt) || now;
      const exp = waitSince.getTime() + PROBE_FRESH_MS;
      if (nowMs >= exp) { st = "stale"; obsFail = new Date(exp); } else pendingExps.push(exp);
    }
    if (st === "pending") { pendingAgent = true; if (prevInc) includeMem(m, val); if (rt === "CNAME" && prevInc) break; continue; }
    const healthy = st === "healthy";
    if (!healthy && !obsFail) { const oa = toDate(checkedAt); if (oa) obsFail = new Date(Math.min(nowMs, oa.getTime() + (st === "stale" ? PROBE_FRESH_MS : 0))); }
    const pFail = toDate(m.failureSince), pHeal = toDate(m.healthySince), wasBad = String(m.healthStatus || "unknown") === "unhealthy" || !!pFail;
    let failureSince: Date | null = null, healthySince: Date | null = null, failedLongEnough = false, recoveredLongEnough = false, inc = false;
    if (healthy) { healthySince = pHeal || now; recoveredLongEnough = nowMs - healthySince.getTime() >= recMs; inc = prevInc || !wasBad || recoveredLongEnough; }
    else { failureSince = pFail || obsFail || now; if (obsFail && obsFail.getTime() < failureSince.getTime()) failureSince = obsFail; failedLongEnough = nowMs - failureSince.getTime() >= failMs; inc = prevInc && !failedLongEnough; }
    const nextSt = healthy ? "healthy" : "unhealthy";
    if (String(m.healthStatus || "unknown") !== nextSt || !sameTime(m.failureSince, failureSince) || !sameTime(m.healthySince, healthySince)) {
      await db.update(forwardGroupMembers).set({ healthStatus: nextSt, failureSince, healthySince, updatedAt: now } as any).where(eq(forwardGroupMembers.id, m.id));
    }
    if (inc) includeMem(m, val); else if (!excluded.includes(val)) excluded.push(val);
    windows.push({ healthy, failureSince, healthySince, failedLongEnough, recoveredLongEnough });
    if (rt === "CNAME" && inc) break;
  }

  const elig = members.filter((m: any) => { const l = liveMap.get(Number(m.id)); return !!l?.available && agentHealthSampleIsCurrent(l, chinaOn ? m.chinaHealthCheckedAt : m.lastCheckedAt); });
  const expAt = chinaOn ? nextForwardGroupChinaHealthExpiryAt({ enabled: true, members: elig, now: nowMs }) : earliestFuture(nowMs, ...elig.filter((m: any) => forwardGroupAgentHealthStateAt(m, nowMs) === "healthy").map((m: any) => (toDate(m.lastCheckedAt)?.getTime() || 0) + PROBE_FRESH_MS));
  getForwardGroupFailoverRuntime().forwardGroupHealthRechecks.replace(Number(group.id), earliestFuture(nowMs, nextForwardGroupHealthRecheckAt({ members: windows, failoverMs: failMs, recoverMs: recMs, now: nowMs }), expAt, ...pendingExps));

  const joined = values.join(","), exclSfx = excluded.length ? `；已临时剔除 ${excluded.length} 个不健康入口` : "";
  if (trafficExclCount === 0 && pendingAgent && (!values.length || joined === prevVal)) { await updateForwardGroupRuntimeIfChanged(db, group, { lastStatus: "unknown", lastMessage: "等待 Agent 健康度检测结果；暂不变更现有 DDNS 解析" }); return; }
  if (!String(group.domain || "").trim()) { await updateForwardGroupRuntimeIfChanged(db, group, { lastStatus: "error", lastMessage: "入口组需要指定入口域名。" }); return; }

  let stillCur = true;
  for (const m of members) { const i = initLive.get(Number(m.id)); if (i !== undefined && (await resolveMemberAgentLiveness(m)).signature !== i) { stillCur = false; break; } }
  if (stillCur && initHealth.size) {
    const curRows = await db.select({ id: forwardGroupMembers.id, healthStatus: forwardGroupMembers.healthStatus, lastCheckedAt: forwardGroupMembers.lastCheckedAt, chinaHealthStatus: forwardGroupMembers.chinaHealthStatus, chinaHealthCheckedAt: forwardGroupMembers.chinaHealthCheckedAt }).from(forwardGroupMembers).where(eq(forwardGroupMembers.groupId, Number(group.id)));
    let seen = 0;
    for (const m of curRows as any[]) { const i = initHealth.get(Number(m.id)); if (i === undefined) continue; seen++; if (`${String((chinaOn ? m.chinaHealthStatus : m.healthStatus) || "unknown")}:${toDate(chinaOn ? m.chinaHealthCheckedAt : m.lastCheckedAt)?.getTime() || 0}` !== i) { stillCur = false; break; } }
    if (seen !== initHealth.size) stillCur = false;
  }
  if (!stillCur) { scheduleForwardGroupFailover([Number(group.id)]); return; }
  if (!values.length) {
    const req = recordTypeRequirementLabel(rt), reason = excluded.length ? `入口组没有健康的${req}` : `入口组没有可用${req}`;
    if (group.ddnsAutoResolveEnabled === false) await updateForwardGroupRuntimeIfChanged(db, group, { activeMemberId: null, lastStatus: "down", lastMessage: `${reason}；自动解析已关闭，请手动清理解析` });
    else await preserveDdns(group, reason);
    return;
  }
  const off = group.ddnsAutoResolveEnabled === false;
  if (await updateForwardGroupRuntimeIfChanged(db, group, { activeMemberId, lastDdnsValue: joined, lastStatus: "healthy", lastMessage: off ? `自动解析已关闭；请手动将 ${String(group.domain || "-")} 解析到 ${values.join(", ")}${exclSfx}` : `系统 DDNS 未启用；建议入口 ${values.join(", ")}${exclSfx}` })) {
    await insertForwardGroupEvent(group.id, null, "ddns-skip", `${off ? "入口组自动解析已关闭" : "入口组 DDNS 未启用"}；domain=${String(group.domain || "-")} values=${joined}${exclSfx}`);
  }
}

async function syncSingleDdns(group: any, member: any, value: string, beforeCommit?: () => boolean | Promise<boolean>) {
  if (beforeCommit && !await beforeCommit()) return false;
  const mid = Number(member?.id || 0) || null;
  if (await updateForwardGroupRuntimeIfChanged(await getDb(), group, { activeMemberId: mid, lastDdnsValue: value, lastStatus: "healthy", lastMessage: `系统 DDNS 未启用；建议入口 ${value}` })) {
    await insertForwardGroupEvent(group.id, mid, "ddns-skip", `系统 DDNS 未启用，解析记录未更新；${describeDdnsTarget(group, value, "disabled")}`);
  }
}

async function runFailoverForGroup(group: any, options: ForwardGroupFailoverOptions = {}) {
  if (!dbBool(group?.isEnabled)) return;
  const mode = groupModeOf(group);
  if (mode === "chain" || mode === "port") return;
  if (mode === "entry") { await syncEntryGroupDdns(group); return; }
  if (mode === "exit") {
    const excl = await getTrafficExcludedHostIds(), ms = (sortedMembers(group, true) as any[]).filter((m) => !excl.has(Number(m.hostId)));
    await updateForwardGroupRuntimeIfChanged(await getDb(), group, { activeMemberId: Number(ms[0]?.id || 0) || null, lastStatus: ms.length ? "healthy" : "down", lastMessage: ms.length ? "出口组已保存，可在隧道中作为出口组选择。" : "出口组没有可用主机，超量成员已暂停参与。" });
    return;
  }
  const db = await getDb(), gid = Number(group.id), rt = normalizeForwardGroupRecordType(group.recordType), members = sortedMembers(group) as any[];
  if (!members.length) return;
  const chinaExp = nextForwardGroupChinaHealthExpiryAt({ enabled: dbBool(group.chinaHealthCheckEnabled), members });
  const templates = await getForwardGroupTemplateRules(gid);
  if (!templates.length) {
    const { member: fm, value: fv, pendingChinaHealth: pCh, agentFailurePending: aFailP, agentLivenessRecheckAt: aRec } = await firstAvailableResolvableMember(members, group, rt);
    getForwardGroupFailoverRuntime().forwardGroupHealthRechecks.replace(gid, earliestFuture(Date.now(), chinaExp, aRec));
    if (group.domain) {
      if (fm && fv && !aFailP) { if (await syncSingleDdns(group, fm, fv, () => failoverAgentSelectionStillCurrent(group, null, fm)) === false) scheduleForwardGroupFailover([gid]); }
      else if (aFailP) await updateForwardGroupRuntimeIfChanged(db, group, { lastStatus: "unknown", lastMessage: "活动 Agent 已离线，等待故障转移观察时间" });
      else if (pCh) await updateForwardGroupRuntimeIfChanged(db, group, { lastStatus: "unknown", lastMessage: "等待国内健康度检测结果；暂不变更现有 DDNS 解析" });
      else await preserveDdns(group, `没有在线且具备${recordTypeRequirementLabel(rt)}的成员`);
      return;
    }
    await updateForwardGroupRuntimeIfChanged(db, group, { activeMemberId: Number(fm?.id || 0) || null, lastDdnsValue: fv || null, lastStatus: aFailP ? "unknown" : fv ? "healthy" : "unknown", lastMessage: "当前还没有转发规则使用这个组。" });
    return;
  }
  if (!options.skipRuleSync) await syncForwardGroupRules(gid, { preserveRuntime: true });
  const evaluated = await withKeyedTaskLock(`forward-group-sync:${gid}`, async () => {
    const curTpls = await getForwardGroupTemplateRules(gid), children = (await getForwardGroupChildRules(gid) as any[]).filter((r) => !dbBool(r.pendingDelete));
    const enabledTpls = new Set((curTpls as any[]).filter((r) => dbBool(r.isEnabled)).map((r) => Number(r.id)));
    const probes = new Map((await queryLatestHistoryRows("tcping_stats", "ruleId", children.filter((r) => enabledTpls.has(Number(r.forwardGroupRuleId))).map((r) => Number(r.id)), { orderByTime: true })).map((r) => [Number(r.ruleId), r]));
    const out = []; for (const m of members) out.push(await evaluateMemberHealth(m, group, { children, enabledTemplateIds: enabledTpls, probes })); return out;
  });
  const winRec = nextForwardGroupHealthRecheckAt({ members: evaluated, failoverMs: forwardGroupFailoverDelayMs(group), recoverMs: forwardGroupRecoverDelayMs(group) });
  const probeExp = earliestFuture(Date.now(), ...evaluated.map((m: any) => Number(m.nextProbeExpiryAt || 0)));
  const cands = [winRec, chinaExp, probeExp].filter((v): v is number => typeof v === "number" && Number.isFinite(v) && v > 0);
  getForwardGroupFailoverRuntime().forwardGroupHealthRechecks.replace(gid, cands.length ? Math.min(...cands) : null);
  const anyPending = evaluated.some((m) => m.healthPending);
  if (!group.domain) {
    await updateForwardGroupRuntimeIfChanged(db, group, { lastStatus: evaluated.some((m) => m.healthy) ? "healthy" : anyPending ? "unknown" : "down", lastMessage: anyPending ? "等待国内健康度检测结果；未配置 DDNS 域名，仅更新成员健康状态。" : "未配置 DDNS 域名，仅更新成员健康状态。" });
    return;
  }
  const active = evaluated.find((m) => Number(m.id) === Number(group.activeMemberId));
  const healthy = evaluated.filter((m) => m.healthy).sort((a, b) => (Number(a.priority) - Number(b.priority)) || (Number(a.id) - Number(b.id)));
  const firstHealthy = healthy[0], pub = String(group.lastDdnsValue || "").trim();
  if ((active?.healthPending && pub) || (!active && !firstHealthy && anyPending)) {
    if (pub && await ddnsFallbackValue(group, rt) !== pub) { await preserveDdns(group, "等待成员健康确认，旧解析地址已失效"); return; }
    await updateForwardGroupRuntimeIfChanged(db, group, { lastStatus: "unknown", lastMessage: "等待国内健康度检测结果；暂不变更现有 DDNS 解析" }); return;
  }
  const fbCand = healthy.find((m) => m.recoveredLongEnough);
  const next = options.forcePriority ? firstHealthy : (dbBool(group.autoFailback) && !!active && !!fbCand && Number(fbCand.priority) < Number(active.priority)) ? fbCand : (!active || (!active.healthy && active.failedLongEnough)) ? firstHealthy : active;
  if (!next) {
    if (!await failoverAgentSelectionStillCurrent(group, active, next)) { scheduleForwardGroupFailover([gid]); return; }
    await preserveDdns(group, "没有可用于 DDNS 故障转移的健康成员"); return;
  }
  const val = await memberDdnsValue(next, rt);
  if (!val) { await insertForwardGroupEvent(gid, next.id, "ddns-error", `健康成员没有可用${recordTypeRequirementLabel(rt)}。`); return; }
  if (await syncSingleDdns(group, next, val, () => failoverAgentSelectionStillCurrent(group, active, next)) === false) scheduleForwardGroupFailover([gid]);
}

export async function runForwardGroupFailoverByIds(groupIds: number[], options: ForwardGroupFailoverOptions = {}) {
  const ids = uniquePositiveIds(groupIds); if (!ids.length) return;
  const failures: Array<{ groupId: number; error: unknown }> = [];
  for (const gid of ids) {
    try { await withKeyedTaskLock(`forward-group-failover:${gid}`, async () => { const g = await getForwardGroupById(gid); if (g) await runFailoverForGroup(g, options); }); }
    catch (error) { failures.push({ groupId: gid, error }); }
  }
  if (failures.length) throw new ForwardGroupEvaluationBatchError(failures);
}
export const runForwardGroupFailover = (groupId: number, options: ForwardGroupFailoverOptions = {}) => runForwardGroupFailoverByIds([groupId], options);
export async function runForwardGroupFailoverSweep(options: ForwardGroupFailoverOptions = {}) {
  const db = await getDb(); if (!db) return;
  const groups = await db.select({ id: forwardGroups.id }).from(forwardGroups).where(and(eq(forwardGroups.isEnabled, true), or(isNull(forwardGroups.groupMode), notInArray(forwardGroups.groupMode, ["port", "chain", "exit"])))).orderBy(asc(forwardGroups.sortOrder), desc(forwardGroups.createdAt), desc(forwardGroups.id));
  await runForwardGroupFailoverByIds((groups as any[]).map((g) => Number(g.id || 0)), options);
}
