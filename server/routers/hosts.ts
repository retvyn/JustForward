import { isIP } from "net";
import { adminProcedure, protectedProcedure, router } from "../_core/context";
import { TRPCError } from "@trpc/server";
import { z } from "zod";
import { randomId } from "../session";
import * as db from "../db";
import { boolLiteral, executeRaw, getDb, queryRaw, quoteIdentifier as q, rawAffectedRows, registerDatabaseCloseHook, withDatabaseTransaction } from "../dbRuntime";
import { withKeyedTaskLock } from "../boundedCache";
import { hostAddressOptions, hostNetworkSampleAgeMs, hostNetworkSpeed, normalizeHostCountryOverride, normalizeHostIp, normalizeHostTrafficMeasureMode, normalizeHostTrafficResetDay } from "../../shared/hostMeta";
import { clearHostOccupiedPorts, getAgentConnectionStats, getAgentToolInventory, getAgentToolReasons, hostNetworkLive, mergeAgentReportedAddress, refreshHostAddressRuntime } from "../agentRuntimeState";
import { appendPanelLog } from "../_core/panelLogger";
import { clearAgentUninstallTombstone, evictAgentEventClient, markHostMetricsWatching, pushAgentRefresh, pushAgentUninstall, pushAgentUpgrade, registerAgentUninstallTombstone } from "../agentEvents";
import { invalidateAgentDesiredStateCache } from "../agentHeartbeatRoute";
import { AGENT_ASSET_NAMES, AGENT_OPTIONAL_ASSET_NAMES, AGENT_RELEASE_CHECKSUM_ASSET, AGENT_RELEASE_REQUIRED_ASSETS, getConfiguredPanelUrl, isAgentVersionAtLeast, isHostUpgradeSatisfied, missingRequiredChecksumEntries, normalizeVersion, NULL_GEO_PATCH, resolvePanelUrl, resolveRequiredReleaseAssets } from "../agentRoutes";
import { clientRequestIdSchema, pageInputShape, pushTunnelEndpointRefresh, reorderInputShape, requireHostAccess, requireHostsAccess, withApiIdempotency } from "./helpers";
import { AGENT_VERSION, APP_VERSION, githubRepoParts, noCacheHeaders, probeGithubAssetExists, readBoundedResponseText, readGithubAccelerator, REPO_URL } from "../_core/systemRouter";
import { isReleaseSemver } from "../../shared/versions";
import { hostGeoForDisplay, scheduleHostGeoRefresh } from "../hostGeo";
import { clearTunnelRuntimeStatusForHost } from "../linkLatencyState";
import { displayQueries } from "../displayQueryCache";
import { clearLinkAccessScopeCache } from "../linkAccessView";
import { describePortPolicy, normalizePortAllowlist, portPolicyFrom, portPolicyHasRestriction } from "../portReservations";
import { AGENT_UPGRADE_REQUEST_TTL_MS, agentUpgradeRolloutManager, planAgentUpgradeWaves } from "../agentUpgradeRollout";
import { uniquePositiveIds } from "../repositories/repositoryUtils";
import { buildAgentInstallerCommand, githubDownloadCandidates, type GithubAcceleratorConfig } from "../../shared/githubAccelerator";

const DEV_AGENT_UPGRADE_MSG = "当前面板为开发构建（dev），未绑定正式发布版本，请指定目标 Agent 版本或使用正式发布包";
registerDatabaseCloseHook(() => agentUpgradeRolloutManager.clearAll());
function isValidHostOrIp(value: unknown) {
  const text = String(value || "").trim(); if (!text || text.length > 253) return false; const unwrapped = text.startsWith("[") && text.endsWith("]") ? text.slice(1, -1).trim() : text;
  return Boolean(isIP(unwrapped)) || /^[a-fA-F0-9:.]+$/.test(text) || /^[a-zA-Z0-9]([a-zA-Z0-9\-_.]*[a-zA-Z0-9])?$/.test(text);
}
type HostDelRef = { id: number; name: string; groupMode?: string | null };
const hostDelRefList = (rows: HostDelRef[]) => ({ count: rows.length, items: rows.slice(0, 50).map((r) => ({ id: Number(r.id), name: String(r.name || `#${r.id}`), ...(r.groupMode !== undefined ? { groupMode: ["port", "chain", "entry", "exit"].includes(String(r.groupMode)) ? String(r.groupMode) : "failover" } : {}) })) });
async function getHostDeletionImpact(hostId: number) {
  if (!(await getDb())) throw new Error("Database unavailable");
  const host = await requireHost(hostId);
  const [rules, groups, tunnels, pending] = await Promise.all([
    queryRaw<HostDelRef>(`SELECT DISTINCT r.${q("id")} AS ${q("id")}, r.${q("name")} AS ${q("name")} FROM ${q("forward_rules")} r WHERE r.${q("pendingDelete")} = ${boolLiteral(false)} AND r.${q("isForwardGroupTemplate")} = ${boolLiteral(false)} AND (r.${q("hostId")} = ? OR EXISTS (SELECT 1 FROM ${q("forward_rule_tunnel_exits")} e WHERE e.${q("ruleId")} = r.${q("id")} AND e.${q("exitHostId")} = ?)) ORDER BY r.${q("id")}`, [hostId, hostId]),
    queryRaw<HostDelRef>(`SELECT DISTINCT g.${q("id")} AS ${q("id")}, g.${q("name")} AS ${q("name")}, g.${q("groupMode")} AS ${q("groupMode")} FROM ${q("forward_groups")} g INNER JOIN ${q("forward_group_members")} m ON m.${q("groupId")} = g.${q("id")} WHERE m.${q("memberType")} = 'host' AND m.${q("hostId")} = ? ORDER BY g.${q("id")}`, [hostId]),
    queryRaw<HostDelRef>(`SELECT DISTINCT t.${q("id")} AS ${q("id")}, t.${q("name")} AS ${q("name")} FROM ${q("tunnels")} t WHERE t.${q("entryHostId")} = ? OR t.${q("exitHostId")} = ? OR EXISTS (SELECT 1 FROM ${q("tunnel_hops")} h WHERE h.${q("tunnelId")} = t.${q("id")} AND h.${q("hostId")} = ?) OR EXISTS (SELECT 1 FROM ${q("tunnel_exit_nodes")} e WHERE e.${q("tunnelId")} = t.${q("id")} AND e.${q("hostId")} = ?) ORDER BY t.${q("id")}`, [hostId, hostId, hostId, hostId]),
    queryRaw<{ count: number }>(`SELECT COUNT(*) AS ${q("count")} FROM ${q("forward_rules")} WHERE ${q("hostId")} = ? AND ${q("pendingDelete")} = ${boolLiteral(true)} AND ${q("isRunning")} = ${boolLiteral(true)} AND ${q("isForwardGroupTemplate")} = ${boolLiteral(false)}`, [hostId]),
  ]);
  const r = hostDelRefList(rules), g = hostDelRefList(groups), t = hostDelRefList(tunnels);
  return { hostId, hostName: host.name, online: !!host.isOnline, rules: r, groups: g, tunnels: t, blocked: r.count + g.count + t.count > 0, pendingCleanupCount: Number(pending[0]?.count || 0) };
}
async function prepareHostDeletion(hostId: number) {
  await db.repairForwardGroupRuleIntegrity(hostId);
  await db.repairForwardGroupTemplateHostReferencesForHost(hostId);
  await db.repairTunnelRuleEntryHostsForHost(hostId);
  const impact = await getHostDeletionImpact(hostId);
  if (impact.online && impact.pendingCleanupCount > 0) pushAgentRefresh(hostId, "host-delete-pending-cleanup", { urgent: true });
  return impact;
}
async function refreshHostPolicyRuntime(hostId: number, reason: string) {
  const id = Number(hostId); if (!Number.isFinite(id) || id <= 0) return; const host = await db.getHostById(id).catch(() => null);
  await db.resetAgentRuntimeStateForHost(id); clearTunnelRuntimeStatusForHost(id);
  const tunnels = await db.getTunnelsByHost(id);
  appendPanelLog("info", `[Host] refresh runtime host=${id} name=${String(host?.name || `主机 #${id}`)} reason=${reason} tunnelCount=${tunnels.length}`);
  for (const t of tunnels as any[]) await pushTunnelEndpointRefresh(t, reason);
  pushAgentRefresh(id, reason);
}
const posId = z.number().int().positive(), idIn = z.object({ id: posId }), hostIdIn = z.object({ hostId: posId });
const hostAddressSchema = z.string().trim().min(1).max(253).refine(isValidHostOrIp, "Invalid host or IP");
const optionalHostAddressSchema = z.string().trim().max(253).nullable().optional().refine((v) => !v || isValidHostOrIp(v), "Invalid host or IP");
const hostFilterSchema = z.object({ search: z.string().trim().max(200).optional().default(""), category: z.enum(["online", "offline"]).optional() });
const hostSharedFields = {
  geoCountryCodeOverride: z.string().max(32).transform(normalizeHostCountryOverride).refine((v): v is string => v !== null, "请输入有效的两位国家或地区代码").nullable().optional(), networkInterface: z.string().trim().max(32).nullable().optional().refine((v) => !v || /^[a-zA-Z0-9_.:@-]+$/.test(v), "Invalid network interface"),
  sortOrder: z.number().int().min(0).max(200).optional(), entryIp: optionalHostAddressSchema, tunnelEntryIp: optionalHostAddressSchema, portRangeStart: z.number().int().min(1).max(65535).nullable().optional(), portRangeEnd: z.number().int().min(1).max(65535).nullable().optional(), portAllowlist: z.string().max(2000).nullable().optional(),
  blockHttp: z.boolean().optional(), blockSocks: z.boolean().optional(), blockTls: z.boolean().optional(), trafficLimit: z.number().min(0).max(Number.MAX_SAFE_INTEGER).optional(), trafficMeasureMode: z.enum(["both", "outbound", "max"]).optional(), trafficAutoReset: z.boolean().optional(), trafficResetDay: z.number().int().min(1).max(28).optional(), trafficFailoverEnabled: z.boolean().optional(),
};
const cancelBody = async (res: Response | null | undefined) => { try { await res?.body?.cancel(); } catch {} };
const releaseDlUrl = (tag: string, name: string) => { const { owner, repo } = githubRepoParts(REPO_URL); return `https://github.com/${owner}/${repo}/releases/download/${encodeURIComponent(tag)}/${encodeURIComponent(name)}`; };
async function fetchReleaseSha256Sums(tag: string, accelerator?: GithubAcceleratorConfig | null, downloadUrl?: string | null, fetchImpl: typeof fetch = fetch): Promise<string | null> {
  for (const url of githubDownloadCandidates(String(downloadUrl || "").trim() || releaseDlUrl(tag, AGENT_RELEASE_CHECKSUM_ASSET), accelerator)) {
    try { const res = await fetchImpl(url, { cache: "no-store", method: "GET", redirect: "follow", headers: noCacheHeaders(), signal: AbortSignal.timeout(12_000) }); if (!res.ok) { await cancelBody(res); continue; } return await readBoundedResponseText(res, 1_048_576); } catch {}
  }
  return null;
}
export async function assertAgentReleaseAssetsReady(agentVersion: string, releaseVersion = APP_VERSION, opts?: { fetchImpl?: typeof fetch; accelerator?: GithubAcceleratorConfig | null }) {
  const normAgent = normalizeVersion(agentVersion), effRel = isReleaseSemver(releaseVersion) ? normalizeVersion(releaseVersion) : normAgent;
  if (!isReleaseSemver(effRel)) throw new TRPCError({ code: "PRECONDITION_FAILED", message: DEV_AGENT_UPGRADE_MSG });
  const fetchImpl = opts?.fetchImpl ?? fetch, tag = `v${effRel}`, { owner, repo } = githubRepoParts(REPO_URL), accelerator = opts?.accelerator !== undefined ? opts.accelerator : await readGithubAccelerator(), directApiUrl = `https://api.github.com/repos/${owner}/${repo}/releases/tags/${encodeURIComponent(tag)}`;
  let lastRes: Response | null = null, apiErr: unknown = null, incomplete: string[] | null = null, sawRateLimit = false, sawApiErr = false, firstErr = "", all404 = true, saw404 = false;
  for (const apiBase of githubDownloadCandidates(directApiUrl, accelerator)) {
    try {
      const res = await fetchImpl(apiBase === directApiUrl ? `${apiBase}?_=${Date.now()}` : apiBase, { cache: "no-store", headers: noCacheHeaders({ Accept: "application/vnd.github+json" }), signal: AbortSignal.timeout(10_000) });
      lastRes = res;
      if (res.ok) {
        try {
          const parsed = JSON.parse(await readBoundedResponseText(res, 2 * 1024 * 1024)) as any;
          if (parsed && typeof parsed === "object" && Array.isArray(parsed.assets)) {
            all404 = false; if (parsed.draft === true) { incomplete ??= ["draft-release"]; continue; }
            const byName = new Map<string, any>(parsed.assets.map((a: any) => [a.name || "", a])), isUploaded = (n: string) => { const a = byName.get(n); return Boolean(a && (!a.state || a.state === "uploaded") && Number(a.size || 0) > 0); };
            const baseMissing = AGENT_RELEASE_REQUIRED_ASSETS.filter((n) => !isUploaded(n)); if (baseMissing.length) { incomplete ??= baseMissing; continue; }
            const sumsText = await fetchReleaseSha256Sums(tag, accelerator, byName.get(AGENT_RELEASE_CHECKSUM_ASSET)?.browser_download_url, fetchImpl);
            if (sumsText !== null) {
              const missCs = missingRequiredChecksumEntries(sumsText); if (missCs.length) { incomplete ??= missCs.map((n) => `${AGENT_RELEASE_CHECKSUM_ASSET}:${n}`); continue; }
              const declMiss = resolveRequiredReleaseAssets(sumsText).filter((n) => !isUploaded(n)); if (declMiss.length) { incomplete ??= declMiss; continue; }
              return;
            }
            const optMiss = AGENT_OPTIONAL_ASSET_NAMES.some((n) => byName.has(n)) ? AGENT_OPTIONAL_ASSET_NAMES.filter((n) => !isUploaded(n)) : [];
            if (optMiss.length) { incomplete ??= optMiss; continue; }
            return;
          }
        } catch {}
        all404 = false; sawApiErr = true; firstErr ||= `${res.status} ${res.statusText}`; continue;
      }
      await cancelBody(res);
      if (res.status === 404) saw404 = true;
      else { all404 = false; if (res.status === 403 || res.status === 429) sawRateLimit = true; else sawApiErr = true; firstErr ||= `${res.status} ${res.statusText}`; }
    } catch (err) { apiErr = err; all404 = false; sawApiErr = true; if (!firstErr && err instanceof Error) firstErr = err.message; }
  }
  if (all404 && saw404) throw new Error(`Agent v${normAgent} 所需的 Release ${tag} 尚未生成，可能仍在构建中，请稍后再试`);
  if (sawRateLimit || sawApiErr || !lastRes) {
    const missingByUrl: string[] = [], sumsText = await fetchReleaseSha256Sums(tag, accelerator, null, fetchImpl);
    const reqAssets = sumsText === null ? (missingByUrl.push(AGENT_RELEASE_CHECKSUM_ASSET), [...AGENT_ASSET_NAMES]) : (missingByUrl.push(...missingRequiredChecksumEntries(sumsText).map((n) => `${AGENT_RELEASE_CHECKSUM_ASSET}:${n}`)), resolveRequiredReleaseAssets(sumsText).filter((n) => n !== AGENT_RELEASE_CHECKSUM_ASSET));
    const existsList = await Promise.all(reqAssets.map((n) => probeGithubAssetExists(releaseDlUrl(tag, n), accelerator, { redirect: "follow", timeoutMs: 12_000, fetchImpl })));
    reqAssets.forEach((n, i) => { if (!existsList[i]) missingByUrl.push(n); });
    if (!missingByUrl.length) return;
    if (incomplete) throw new Error(`Agent v${normAgent} 所需的 Release ${tag} 资产还未构建完成，请稍后再试：${incomplete.join(", ")}`);
    throw new Error(sawRateLimit ? `GitHub API 已限流，且无法通过下载直链确认 Release ${tag} 的 Agent 资产，请稍后再试：${missingByUrl.join(", ")}` : `无法验证 Release ${tag} 的 Agent 资产（${firstErr || (apiErr instanceof Error ? apiErr.message : (lastRes ? `${lastRes.status} ${lastRes.statusText}` : "GitHub API 不可达"))}），且无法通过下载直链确认：${missingByUrl.join(", ")}`);
  }
  throw new Error(incomplete ? `Agent v${normAgent} 所需的 Release ${tag} 资产还未构建完成，请稍后再试：${incomplete.join(", ")}` : `无法验证 Release ${tag} 的 Agent 资产：${firstErr || (lastRes ? `${lastRes.status} ${lastRes.statusText}` : "GitHub API 不可达")}`);
}
async function clearCompletedUpgrades<T extends any[]>(rows: T): Promise<T> {
  const doneIds: number[] = [];
  const cleaned = rows.map((h: any) => isHostUpgradeSatisfied(h, h.agentVersion) ? (doneIds.push(Number(h.id)), { ...h, agentUpgradeRequested: false, agentUpgradeTargetVersion: null, agentUpgradeReleaseVersion: null }) : h) as T;
  await Promise.all(doneIds.map((id) => db.clearHostAgentUpgradeRequest(id)));
  return cleaned;
}
const visibleHostScope = async (user: { id: number; role: string }) => user.role === "admin" ? ({} as { ownerUserId?: number; allowedHostIds?: number[]; sortUserId?: number }) : { ownerUserId: user.id, allowedHostIds: await db.getUserEffectiveAllowedHostIds(user.id), sortUserId: user.id };
async function getVisibleHostsForUser(user: { id: number; role: string }, scheduleGeo = true): Promise<any[]> {
  const rows = await clearCompletedUpgrades(user.role === "admin" ? await db.getHosts() : await db.getHosts(user.id, await db.getUserEffectiveAllowedHostIds(user.id)));
  if (scheduleGeo) scheduleHostGeoRefresh(rows);
  return user.role === "admin" ? rows : db.orderVisibleHostsForUser(rows, user.id);
}
const compactHost = (h: any, isAdmin = false) => { const { agentToken, geoCountryCodeOverride, ...rest } = hostGeoForDisplay(h || {}); return { ...rest, ...(isAdmin ? { geoCountryCodeOverride } : {}), connectionStats: getAgentConnectionStats(Number(h?.id)), forwardTools: getAgentToolInventory(Number(h?.id)), forwardToolReasons: getAgentToolReasons(Number(h?.id)) }; };
const compactStatus = (h: any) => ({ id: Number(h?.id || 0), isOnline: !!h?.isOnline, lastHeartbeat: h?.lastHeartbeat || null, connectionStats: getAgentConnectionStats(Number(h?.id)), forwardTools: getAgentToolInventory(Number(h?.id)), forwardToolReasons: getAgentToolReasons(Number(h?.id)), agentVersion: h?.agentVersion || null, agentUpgradeRequested: !!h?.agentUpgradeRequested, agentUpgradeTargetVersion: h?.agentUpgradeTargetVersion || null, agentUpgradeRequestedAt: h?.agentUpgradeRequestedAt || null, trafficLimit: Number(h?.trafficLimit || 0), trafficMeasureMode: String(h?.trafficMeasureMode || "both"), trafficFailoverEnabled: !!h?.trafficFailoverEnabled, trafficFailoverExcluded: !!h?.trafficFailoverExcluded, trafficAutoReset: !!h?.trafficAutoReset, trafficResetDay: Number(h?.trafficResetDay || 1), updatedAt: h?.updatedAt || null });
const compactMetric = (row: any, isOnline = true) => { const sp = hostNetworkSpeed(row, undefined, { isOnline }); return { hostId: Number(row?.hostId || 0), cpuUsage: row?.cpuUsage ?? null, memoryUsage: row?.memoryUsage ?? null, memoryUsed: row?.memoryUsed ?? null, networkSpeedIn: sp.in == null ? null : Math.round(sp.in), networkSpeedOut: sp.out == null ? null : Math.round(sp.out), networkIn: row?.networkIn == null ? null : Math.max(0, Number(row.networkIn) || 0), networkOut: row?.networkOut == null ? null : Math.max(0, Number(row.networkOut) || 0), networkSampleAgeMs: hostNetworkSampleAgeMs(row), networkRecordedAt: row?.networkRecordedAt || null, uptime: row?.uptime ?? null, recordedAt: row?.recordedAt || null }; };
const requireHost = async (id: number) => { const h = await db.getHostById(id); if (!h) throw new Error("主机不存在"); return h; };
const resolveUpgradeVersions = (targetIn?: string | null) => { const targetVersion = normalizeVersion(targetIn || AGENT_VERSION); if (!isReleaseSemver(targetVersion)) throw new TRPCError({ code: "PRECONDITION_FAILED", message: DEV_AGENT_UPGRADE_MSG }); return { targetVersion, releaseVersion: targetIn ? targetVersion : (isReleaseSemver(APP_VERSION) ? normalizeVersion(APP_VERSION) : targetVersion) }; };
const validatePortRangePair = (s: number | null | undefined, e: number | null | undefined) => { if ((s != null) !== (e != null)) throw new Error("请同时填写端口区间的起始和结束值，或同时留空"); if (s != null && e != null && s > e) throw new Error("端口区间起始值不能大于结束值"); };
export const hostsRouter = router({
  managementCounts: adminProcedure.query(() => db.getHostManagementCounts()),
  list: protectedProcedure.query(async ({ ctx }) => (await getVisibleHostsForUser(ctx.user)).map((h) => compactHost(h, ctx.user.role === "admin"))),
  options: protectedProcedure.query(async ({ ctx }) => { const scope = await visibleHostScope(ctx.user), hosts = await db.getHostOptions(scope.ownerUserId, scope.allowedHostIds, scope.sortUserId) as any[]; scheduleHostGeoRefresh(hosts); return hosts.map((h) => { const { geoCountryCodeOverride, ...display } = hostGeoForDisplay(h); return { ...display, forwardTools: getAgentToolInventory(Number(h?.id)), forwardToolReasons: getAgentToolReasons(Number(h?.id)) }; }); }),
  listPage: protectedProcedure.input(z.object(pageInputShape).merge(hostFilterSchema)).query(async ({ input, ctx }) => {
    const pageQuery = { ...input, ...(await visibleHostScope(ctx.user)) }, pageData = await displayQueries.get(ctx.user, "hosts.page", pageQuery, () => db.getHostsPage(pageQuery), { ttlMs: 2000, staleMs: 0 });
    const items = await clearCompletedUpgrades(pageData.items as any[]); scheduleHostGeoRefresh(items);
    let outdatedItems = 0, onlineOutdatedItems = 0, offlineUpgradeableItems = 0;
    if (isReleaseSemver(AGENT_VERSION)) for (const row of pageData.versionCounts as any[]) {
      if (!row?.agentVersion || isAgentVersionAtLeast(row.agentVersion, AGENT_VERSION)) continue;
      const c = Math.max(0, Number(row.count || 0)); outdatedItems += c; if (row.online) onlineOutdatedItems += c; else offlineUpgradeableItems += c;
    }
    return { ...pageData, items: items.map((h) => compactHost(h, ctx.user.role === "admin")), versionCounts: undefined, outdatedItems, onlineOutdatedItems, offlineUpgradeableItems };
  }),
  upgradeCandidates: adminProcedure.input(hostFilterSchema).query(async ({ input }) => {
    if (!isReleaseSemver(AGENT_VERSION)) return { ids: [], totalItems: 0, offlineItems: 0 };
    const outdated = (await db.getHostUpgradeCandidates(input) as any[]).filter((h) => !!h.agentVersion && !isAgentVersionAtLeast(h.agentVersion, AGENT_VERSION));
    const candidates = outdated.filter((h) => h.isOnline && (!h.agentUpgradeRequested || (h.agentUpgradeRequestedAt && Date.now() - new Date(h.agentUpgradeRequestedAt).getTime() > AGENT_UPGRADE_REQUEST_TTL_MS)));
    return { ids: candidates.map((h) => Number(h.id)), totalItems: candidates.length, offlineItems: outdated.filter((h) => !h.isOnline).length };
  }),
  statusSummary: protectedProcedure.input(z.object({ hostIds: z.array(posId).max(100).optional() }).optional()).query(async ({ input, ctx }) => { const requestedIds = uniquePositiveIds(input?.hostIds || []).sort((a, b) => a - b); if (!requestedIds.length) return []; const query = { ...(await visibleHostScope(ctx.user)), hostIds: requestedIds }; return (await displayQueries.get(ctx.user, "hosts.status", query, () => db.getHostStatusRows(query))).map(compactStatus).filter((h) => h.id > 0); }),
  summary: protectedProcedure.input(hostFilterSchema.optional()).query(({ input, ctx }) => displayQueries.get(ctx.user, "hosts.summary", input, async () => {
    const scope = await db.getHostSummaryScope({ ...(await visibleHostScope(ctx.user)), ...input }), [snaps, trafficRows] = await Promise.all([db.getLatestHostMetricSnapshots(scope.onlineHostIds), db.getHostTrafficSummary(scope.hostIds)]);
    const instant = db.summarizeHostInstantTraffic(snaps);
    let totalTrafficIn = 0, totalTrafficOut = 0;
    for (const r of trafficRows as any[]) { totalTrafficIn += Math.max(0, Number(r?.bytesIn) || 0); totalTrafficOut += Math.max(0, Number(r?.bytesOut) || 0); }
    return { totalHosts: scope.totalHosts, onlineHosts: scope.onlineHosts, currentTrafficIn: instant.currentTrafficIn, currentTrafficOut: instant.currentTrafficOut, currentTrafficTotal: instant.currentTrafficTotal, measuredHosts: instant.measuredHosts, totalTrafficIn, totalTrafficOut, totalTraffic: totalTrafficIn + totalTrafficOut };
  })),
  listAll: adminProcedure.query(async () => { const hosts = await clearCompletedUpgrades(await db.getHosts()); scheduleHostGeoRefresh(hosts); return hosts.map((h: any) => compactHost(h, true)); }),
  getById: protectedProcedure.input(z.object({ id: z.number() })).query(async ({ input, ctx }) => { const host = await db.getHostById(input.id); return !host || (ctx.user.role !== "admin" && host.userId !== ctx.user.id && !(await db.checkUserHostPermission(ctx.user.id, host.id))) ? null : compactHost(host, ctx.user.role === "admin"); }),
  getInstallCommand: adminProcedure.input(hostIdIn).query(async ({ input, ctx }) => {
    const token = await withKeyedTaskLock(`host-agent-token:${input.hostId}`, async () => {
      const host = await db.getHostById(input.hostId); if (!host) throw new TRPCError({ code: "NOT_FOUND", message: "主机不存在" });
      const existing = String((host as any).agentToken || "").trim(); if (existing) return existing; const candidate = randomId(32);
      if (rawAffectedRows(await executeRaw(`UPDATE ${q("hosts")} SET ${q("agentToken")} = ?, ${q("updatedAt")} = ? WHERE ${q("id")} = ? AND (${q("agentToken")} IS NULL OR ${q("agentToken")} = '')`, [candidate, Math.floor(Date.now() / 1000), input.hostId])) > 0) { db.invalidateAgentAuthTokenCandidates(); return candidate; }
      const persisted = String(((await db.getHostById(input.hostId)) as any)?.agentToken || "").trim();
      if (persisted) return persisted;
      await db.updateHost(input.hostId, { agentToken: candidate } as any); return candidate;
    });
    const panelBackendUrl = (ctx.req ? await resolvePanelUrl(ctx.req) : await getConfiguredPanelUrl()).replace(/\/+$/, "");
    if (!panelBackendUrl) throw new TRPCError({ code: "PRECONDITION_FAILED", message: "无法解析面板地址，请先在系统设置中配置面板后端地址" });
    const accelerator = await readGithubAccelerator();
    return { installCommand: buildAgentInstallerCommand({ action: "install", panelUrl: panelBackendUrl, token, accelerator }), uninstallCommand: buildAgentInstallerCommand({ action: "uninstall", panelUrl: panelBackendUrl, accelerator }), panelBackendUrl };
  }),
  create: adminProcedure.input(z.object({ clientRequestId: clientRequestIdSchema, name: z.string().min(1).max(128), ip: hostAddressSchema, hostType: z.enum(["master", "slave"]).default("slave"), ...hostSharedFields })).mutation(({ input: rawInput, ctx }) => {
    const { clientRequestId, ...input } = rawInput;
    return withApiIdempotency({ scope: `hosts.create:${ctx.user.id}`, userId: ctx.user.id, clientRequestId, payload: input, execute: async () => {
      validatePortRangePair(input.portRangeStart, input.portRangeEnd);
      const trafficLimit = Math.max(0, Math.floor(Number(input.trafficLimit) || 0)), agentToken = randomId(32);
      const id = await db.createHost({ name: input.name, ip: input.ip, geoCountryCodeOverride: input.geoCountryCodeOverride ?? null, hostType: input.hostType, agentToken, networkInterface: input.networkInterface || null, sortOrder: input.sortOrder ?? 0, entryIp: input.entryIp || null, tunnelEntryIp: input.tunnelEntryIp || null, portRangeStart: input.portRangeStart ?? null, portRangeEnd: input.portRangeEnd ?? null, portAllowlist: normalizePortAllowlist(input.portAllowlist) || null, blockHttp: !!input.blockHttp, blockSocks: !!input.blockSocks, blockTls: !!input.blockTls, trafficLimit, trafficMeasureMode: normalizeHostTrafficMeasureMode(input.trafficMeasureMode ?? "both"), trafficAutoReset: input.trafficAutoReset !== undefined ? !!input.trafficAutoReset : trafficLimit > 0, trafficResetDay: normalizeHostTrafficResetDay(input.trafficResetDay ?? 1), trafficFailoverEnabled: trafficLimit > 0 ? input.trafficFailoverEnabled !== false : false, trafficFailoverThresholdPercent: 100, trafficFailoverExcluded: false, userId: ctx.user.id } as any);
      return { id, agentToken };
    } });
  }),
  reorder: protectedProcedure.input(z.object(reorderInputShape)).mutation(async ({ input, ctx }) => { if (ctx.user.role === "admin") await db.reorderHosts(input.ids, undefined, input.startIndex); else await db.reorderVisibleHostsForUser(input.ids, ctx.user.id, (await visibleHostScope(ctx.user)).allowedHostIds, input.startIndex); return { success: true }; }),
  update: adminProcedure.input(z.object({ id: z.number(), name: z.string().min(1).max(128).optional(), ip: hostAddressSchema.optional(), preferredIpv4: z.string().trim().max(45).nullable().optional(), preferredIpv6: z.string().trim().max(45).nullable().optional(), hostType: z.enum(["master", "slave"]).optional(), ...hostSharedFields })).mutation(async ({ input, ctx }) => {
    const host = await requireHost(input.id), pStart = input.portRangeStart !== undefined ? input.portRangeStart : (host as any).portRangeStart, pEnd = input.portRangeEnd !== undefined ? input.portRangeEnd : (host as any).portRangeEnd;
    if (input.portRangeStart !== undefined || input.portRangeEnd !== undefined) validatePortRangePair(pStart, pEnd); else if (pStart != null && pEnd != null && pStart > pEnd) throw new Error("端口区间起始值不能大于结束值");
    const nextAllow = input.portAllowlist !== undefined ? normalizePortAllowlist(input.portAllowlist) : String((host as any).portAllowlist || ""), { id, ...data } = input;
    if (data.preferredIpv4 !== undefined || data.preferredIpv6 !== undefined) {
      for (const [f, fam] of [["preferredIpv4", "ipv4"], ["preferredIpv6", "ipv6"]] as const) {
        if (data[f] === undefined) continue;
        const val = data[f] ? normalizeHostIp(data[f], fam) : null;
        if (data[f] && (!val || (!hostAddressOptions(host, fam).includes(val) && val !== (host as any)[f]))) throw new Error("主 IP 必须从该主机已检测到的对应地址中选择");
        data[f] = val;
      }
      Object.assign(data, mergeAgentReportedAddress({ ipv4: host.ipv4, ipv6: host.ipv6 }, { ...host, ...data }));
    }
    if (data.networkInterface !== undefined) data.networkInterface = data.networkInterface || null;
    if (data.sortOrder !== undefined) data.sortOrder = Math.min(200, Math.max(0, Math.floor(Number(data.sortOrder) || 0)));
    if (data.entryIp !== undefined) data.entryIp = data.entryIp || null; if (data.tunnelEntryIp !== undefined) data.tunnelEntryIp = data.tunnelEntryIp || null; if (data.portAllowlist !== undefined) data.portAllowlist = nextAllow || null;
    const prevTrafficLimit = Math.max(0, Math.floor(Number((host as any).trafficLimit) || 0));
    if (data.trafficLimit !== undefined) {
      const nextLimit = Math.max(0, Math.floor(Number(data.trafficLimit) || 0)); data.trafficLimit = nextLimit;
      if (nextLimit <= 0) data.trafficFailoverEnabled = false;
      else { if (data.trafficFailoverEnabled === undefined) data.trafficFailoverEnabled = true; if (data.trafficAutoReset === undefined && prevTrafficLimit <= 0) data.trafficAutoReset = true; if (Number((host as any).trafficFailoverThresholdPercent || 0) <= 0) (data as any).trafficFailoverThresholdPercent = 100; }
    }
    if (data.trafficMeasureMode !== undefined) data.trafficMeasureMode = normalizeHostTrafficMeasureMode(data.trafficMeasureMode);
    if (data.trafficResetDay !== undefined) data.trafficResetDay = normalizeHostTrafficResetDay(data.trafficResetDay);
    const trafficPolicyChanged = (data.trafficLimit !== undefined && data.trafficLimit !== prevTrafficLimit) || (data.trafficMeasureMode !== undefined && data.trafficMeasureMode !== String((host as any).trafficMeasureMode || "both")) || (data.trafficAutoReset !== undefined && !!data.trafficAutoReset !== !!(host as any).trafficAutoReset) || (data.trafficResetDay !== undefined && data.trafficResetDay !== Number((host as any).trafficResetDay || 1)) || (data.trafficFailoverEnabled !== undefined && !!data.trafficFailoverEnabled !== !!(host as any).trafficFailoverEnabled);
    const protoChanged = (["blockHttp", "blockSocks", "blockTls"] as const).some((k) => (data as any)[k] !== undefined && !!(data as any)[k] !== !!(host as any)[k]);
    const portChanged = (["portRangeStart", "portRangeEnd"] as const).some((k) => (data as any)[k] !== undefined && Number((data as any)[k] ?? 0) !== Number((host as any)[k] ?? 0)) || (data.portAllowlist !== undefined && nextAllow !== String((host as any).portAllowlist || ""));
    const entryChanged = ["entryIp", "tunnelEntryIp", "ip", "ipv4", "ipv6"].some((k) => (data as any)[k] !== undefined && String((data as any)[k] || "") !== String((host as any)[k] || ""));
    if (entryChanged) Object.assign(data as any, NULL_GEO_PATCH);
    await db.updateHost(id, data as any);
    if (data.geoCountryCodeOverride !== undefined && data.geoCountryCodeOverride !== host.geoCountryCodeOverride) displayQueries.invalidate(ctx.user);
    if (trafficPolicyChanged) { await db.reconcileHostTrafficPolicy(id); invalidateAgentDesiredStateCache(id); pushAgentRefresh(id, "host-traffic-policy-updated", { urgent: true }); displayQueries.invalidate(); }
    if (entryChanged) { await refreshHostAddressRuntime(id, host, "host-address-updated"); await db.runForwardGroupsForHostAddressChange(id, "host-address-updated"); }
    if (portChanged) {
      const src = { portRangeStart: pStart, portRangeEnd: pEnd, portAllowlist: nextAllow }, policy = portPolicyFrom(src);
      const disabled = await db.disableForwardRulesOutsideHostPortRange(id, src, portPolicyHasRestriction(policy) ? `入口端口不在当前主机允许范围 ${describePortPolicy(policy)} 内，请修改端口后再启用。` : "主机端口限制已变更，请确认端口后再启用。");
      if (disabled > 0) console.info(`[HostPolicy] disabled out-of-range rules host=${id} count=${disabled} range=${pStart ?? "-"}-${pEnd ?? "-"}`);
      await refreshHostPolicyRuntime(id, "host-port-policy-updated");
    }
    if (protoChanged) await refreshHostPolicyRuntime(id, "host-protocol-policy-updated");
    return { success: true };
  }),
  prepareDelete: adminProcedure.input(idIn).mutation(async ({ input }) => { await requireHost(input.id); return prepareHostDeletion(input.id); }),
  deleteImpact: adminProcedure.input(idIn).query(async ({ input }) => { await requireHost(input.id); return getHostDeletionImpact(input.id); }),
  delete: adminProcedure.input(z.object({ id: posId, confirmOfflineCleanup: z.boolean().optional(), uninstallAgent: z.boolean().optional().default(true) })).mutation(async ({ input }) => {
    await requireHost(input.id); agentUpgradeRolloutManager.cancelHosts([input.id]);
    await prepareHostDeletion(input.id);
    const committed = await withDatabaseTransaction(async () => {
      const host = await requireHost(input.id), impact = await getHostDeletionImpact(input.id);
      if (impact.blocked) throw new Error(`主机仍有关联配置，请先移除引用：${[...impact.rules.items, ...impact.groups.items, ...impact.tunnels.items].slice(0, 5).map((x) => `${x.name} (#${x.id})`).join("、")}`);
      if (impact.pendingCleanupCount > 0) {
        if (impact.online) throw new Error("主机正在清理已移除的规则，请稍后重试，不需要重新保存规则");
        if (!input.confirmOfflineCleanup) throw new Error("主机离线，无法确认规则已停止，请确认离线移除风险后重试");
        await db.releaseHostPendingRuleCleanup(input.id);
      }
      const agentToken = String((host as any).agentToken || "").trim();
      await db.deleteHost(input.id);
      appendPanelLog("info", `[Host] deleted host=${input.id} offlineCleanup=${impact.pendingCleanupCount > 0} pending=${impact.pendingCleanupCount} uninstallAgent=${!!input.uninstallAgent}`);
      return { agentToken };
    });
    clearHostOccupiedPorts(input.id); db.invalidateAgentAuthTokenCandidates(); clearLinkAccessScopeCache(); displayQueries.invalidate();
    let agentUninstallPushed = false;
    if (input.uninstallAgent) { if (committed.agentToken) registerAgentUninstallTombstone(input.id, committed.agentToken, "host-deleted"); agentUninstallPushed = pushAgentUninstall(input.id, "host-deleted"); }
    else if (committed.agentToken) clearAgentUninstallTombstone(committed.agentToken);
    evictAgentEventClient(input.id);
    return { success: true, uninstallAgent: !!input.uninstallAgent, agentUninstallPushed };
  }),
  metrics: protectedProcedure.input(z.object({ hostId: z.number(), limit: z.number().int().min(1).max(1440).default(60), live: z.boolean().optional() })).query(async ({ input, ctx }) => { await requireHostAccess(ctx, input.hostId); const rows = input.live ? await db.getLatestHostMetrics(input.hostId, input.limit) : await displayQueries.get(ctx.user, "hosts.metrics.hist", [input.hostId, input.limit], () => db.getLatestHostMetrics(input.hostId, input.limit), { ttlMs: 10_000, staleMs: 60_000 }); return rows.map((row: any, idx: number) => { const m = idx === 0 && input.limit <= 2 ? hostNetworkLive.merge(row) : row; return { ...m, networkSampleAgeMs: hostNetworkSampleAgeMs(m) }; }); }),
  latestMetricsSummary: protectedProcedure.input(z.object({ hostIds: z.array(z.number()).max(500).optional() }).optional()).query(async ({ input, ctx }) => {
    const hostIds = uniquePositiveIds(input?.hostIds || []); if (!hostIds.length) return [];
    await requireHostsAccess(ctx, hostIds);
    const [rows, statuses] = await Promise.all([displayQueries.metrics("hosts.metrics", hostIds, () => db.getLatestHostMetricRows(hostIds)), db.getHostStatusRows({ hostIds })]);
    const onlineIds = new Set(statuses.filter((h: { isOnline?: boolean }) => h.isOnline).map((h: { id: number }) => Number(h.id)));
    return (rows as any[]).map((r) => compactMetric(r, onlineIds.has(Number(r.hostId)))).filter((r) => r.hostId > 0);
  }),
  traffic: protectedProcedure.input(z.object({ hostId: z.number() })).query(async ({ input, ctx }) => { await requireHostAccess(ctx, input.hostId); return db.getHostTraffic(input.hostId); }),
  resetTraffic: adminProcedure.input(hostIdIn).mutation(async ({ input }) => { await requireHost(input.hostId); const traffic = await db.resetHostTraffic(input.hostId); invalidateAgentDesiredStateCache(input.hostId); pushAgentRefresh(input.hostId, "host-traffic-reset", { urgent: true }); displayQueries.invalidate(); return { success: true, traffic }; }),
  trafficSummary: protectedProcedure.input(z.object({ hostIds: z.array(z.number()).max(500).optional() }).optional()).query(async ({ input, ctx }) => { const hostIds = uniquePositiveIds(input?.hostIds || []); if (ctx.user.role !== "admin" && !hostIds.length) return []; const scopeIds = ctx.user.role !== "admin" || hostIds.length > 0 ? hostIds : undefined; if (scopeIds) await requireHostsAccess(ctx, scopeIds); return ((await displayQueries.metrics("hosts.traffic", scopeIds, () => db.getHostTrafficSummary(scopeIds))) as any[]).map((r) => ({ hostId: Number(r?.hostId || 0), bytesIn: Math.max(0, Number(r?.bytesIn) || 0), bytesOut: Math.max(0, Number(r?.bytesOut) || 0) })).filter((r) => r.hostId > 0); }),
  watchMetrics: protectedProcedure.input(z.object({ hostIds: z.array(z.number()).max(200) })).mutation(async ({ input, ctx }) => { await requireHostsAccess(ctx, input.hostIds); const allowed = Array.from(new Set(input.hostIds)); for (const hid of markHostMetricsWatching(allowed)) pushAgentRefresh(hid, "metrics-watch"); return { success: true, count: allowed.length }; }),
  requestAgentUpgrade: adminProcedure.input(z.object({ hostId: z.number(), targetVersion: z.string().max(64).nullable().optional() })).mutation(async ({ input }) => {
    const host = await requireHost(input.hostId), { targetVersion, releaseVersion } = resolveUpgradeVersions(input.targetVersion), cur = normalizeVersion((host as any).agentVersion);
    if (!(host as any).isOnline) return { success: true, pushed: false, alreadyLatest: false, skippedOffline: true };
    if (cur && isAgentVersionAtLeast(cur, targetVersion)) return { success: true, pushed: false, alreadyLatest: true };
    appendPanelLog("info", `[AgentUpgrade] request host=${host.id} name=${host.name} current=${cur || "-"} target=${targetVersion}`);
    await assertAgentReleaseAssetsReady(targetVersion, releaseVersion);
    agentUpgradeRolloutManager.cancelHosts([input.hostId]);
    await db.requestHostAgentUpgrade(input.hostId, targetVersion, releaseVersion);
    const accel = await readGithubAccelerator();
    return { success: true, pushed: pushAgentUpgrade(input.hostId, targetVersion, releaseVersion, accel.enabled ? accel.url : undefined) };
  }),
  requestAgentUpgradeMany: adminProcedure.input(z.object({ hostIds: z.array(z.number()).min(1).max(500), targetVersion: z.string().max(64).nullable().optional() })).mutation(({ input }) => withKeyedTaskLock("agent-upgrade-rollout", async () => {
    const { targetVersion, releaseVersion } = resolveUpgradeVersions(input.targetVersion), missing: number[] = [], onlineHosts: any[] = [], requestedIds = uniquePositiveIds(input.hostIds);
    let skippedLatest = 0, skippedOffline = 0;
    const hostById = new Map<number, any>((requestedIds.length ? await db.getHostsByIds(requestedIds) as any[] : []).map((h) => [Number(h.id), h]));
    for (const hid of requestedIds) { const h = hostById.get(hid); if (!h) missing.push(hid); else if (!(h as any).isOnline) skippedOffline += 1; else onlineHosts.push(h); }
    if (onlineHosts.length > 0) await assertAgentReleaseAssetsReady(targetVersion, releaseVersion);
    const upgradeHosts = onlineHosts.filter((h) => { const cur = normalizeVersion((h as any).agentVersion); if (cur && isAgentVersionAtLeast(cur, targetVersion)) { skippedLatest += 1; return false; } return true; });
    const { requested, pushed, scheduled } = await agentUpgradeRolloutManager.startRollout({
      planned: planAgentUpgradeWaves(upgradeHosts), targetVersion, releaseVersion,
      deps: { getHostById: (id) => db.getHostById(id) as Promise<any>, requestHostAgentUpgrade: (id, tv, rv, at) => db.requestHostAgentUpgrade(id, tv, rv, at), clearHostAgentUpgradeRequest: (id) => db.clearHostAgentUpgradeRequest(id), pushAgentUpgrade: (id, tv, rv, accelUrl) => pushAgentUpgrade(id, tv, rv, accelUrl), readGithubAccelerator, log: (level, msg) => appendPanelLog(level, msg) },
    });
    return { success: true, requested, pushed, scheduled, missing, skippedLatest, skippedOffline };
  })),
});
