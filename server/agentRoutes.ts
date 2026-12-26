import crypto from "node:crypto";
import fs from "node:fs";
import { Router, type Request, type Response, type NextFunction } from "express";
import { z } from "zod";
import * as db from "./db";
import { AGENT_VERSION, isReleaseSemver } from "../shared/versions";
import { JUSTFORWARD_REALM_VERSION, JUSTFORWARD_RUNTIME_VERSION } from "../shared/runtimeBuild";
import { effectiveGithubAccelerator, type GithubAcceleratorConfig } from "../shared/githubAccelerator";
import type { SelfTestMeta } from "../shared/agentDtos";
import { isUdpOnlyProtocol, linkProbeMethodForRule, normalizeLinkProbeMethod } from "../shared/diagnostics";
import { isTunnelRelayFailover } from "../shared/forwardTypes";
import { appendPanelLog } from "./_core/panelLogger";
import { clearAgentUninstallTombstone, getAgentUninstallTombstoneTokens, hasAgentUninstallTombstones, registerAgentEventClient, resolveAgentUninstallTombstoneByFingerprint, resolveAgentUninstallTombstoneByToken, supersedeAgentEventClient, type AgentUninstallTombstoneInfo } from "./agentEvents";
import { AGENT_TUNNEL_PATHS, agentEncryptionMiddleware, getAgentTunneledPath } from "./agentEncryptionMiddleware";
import { AGENT_PANEL_MIGRATION_VERSION, AGENT_PLUGIN_TASK_VERSION, JUSTFORWARD_BASE_AGENT_VERSION, compareVersions, handleHostAddressChanged, hasAgentVersionChanged, isAgentUpgradeTargetSatisfied, isAgentVersionAtLeast, isAgentVersionBehind, mergeAgentReportedAddress, normalizeAgentText, normalizeVersion, observePresenceCapableHostActivity, recordAuthenticatedAgentActivity, supportsAgentFeature, updateHostOccupiedPorts } from "./agentRuntimeState";
import { decryptPayload, decryptPayloadWithCandidates, encryptPayload, findTokenByFingerprint, isEncryptedEnvelope, panelCryptoNowMs, parseAgentAuthProof, rememberEncryptedEnvelope, verifyAgentAuthProofDetails, type EncryptedEnvelope } from "./agentCrypto";
import { registerAgentStatusRoutes } from "./agentStatusRoutes";
import { registerAgentReportRoutes } from "./agentReportRoutes";
import { invalidateAgentDesiredStateCache, registerAgentHeartbeatRoute, resetAgentRuntimeStateForRecovery } from "./agentHeartbeatRoute";
import { issueAgentAuthChallenges } from "./agentAuthChallenge";
import { bumpTopologyEpoch } from "./agentHeartbeatGate";
import { createLogThrottle } from "./boundedCache";
import { databaseHealth, isDatabaseBusyError } from "./databaseHealthState";
import { respondIfDatabaseUnavailable } from "./databaseHealthRoutes";
import { parseSha256SumsEntries } from "./dockerSelfUpgrade";
import { getPublicBackendPort, getPublicWebPort, normalizeRoutePath } from "./backendListener";
import { executeRaw, getDatabaseKind, insertAndGetId, queryRaw, quoteIdentifier as q, registerDatabaseCloseHook, withDatabaseTransaction } from "./dbRuntime";
import { ENV } from "./env";
import { canReuseRecentTunnelLatencySample, clearRuleLatencyQueryCaches, combineTunnelRuleLatencySample, getTunnelAutoHopDetails, getTunnelMultiEntryHopDetails, parseSelfTestMeta, resolveSegmentProbeMethod, selectTunnelLatencyDetailPathKey, settleForwardChainProbeBatch, settleManualTunnelProbeBatch, settleRuleTunnelProbeBatch, structuredLinkTestMessage, structuredTunnelMessageMatchesLatency, timestampMs, tunnelDetailsMatchTopology, tunnelLatencySampleIsAfterBaseline, tunnelProbeMethod, tunnelProbeTopologyKey, tunnelRuleLatencySampleSucceeded } from "./linkLatencyState";
import { waitForTunnelLatencyRefresh } from "./repositories/metricsRepository";
import { FORWARD_TUNNEL_LATENCY_WAIT_MS } from "./repositories/forwardRuleRepository";
import { invalidateAgentAuthTokenCandidates } from "./repositories/settingsRepository";
import { resolveEnabledTunnelEntryHostIds } from "./scheduler";

export { AGENT_PANEL_MIGRATION_VERSION, AGENT_PLUGIN_TASK_VERSION, JUSTFORWARD_BASE_AGENT_VERSION, compareVersions, hasAgentVersionChanged, isAgentUpgradeTargetSatisfied, isAgentVersionAtLeast, isAgentVersionBehind, normalizeVersion, parseSelfTestMeta, supportsAgentFeature };
export const AGENT_ASSET_NAMES = ["justforward-agent-linux-amd64", "justforward-agent-linux-arm64", "gost-amd64", "gost-arm64", "realm-amd64", "realm-arm64"] as const;
export const AGENT_OPTIONAL_ASSET_NAMES = ["justforward-dataplane-linux-amd64", "justforward-dataplane-linux-arm64"] as const;
export const AGENT_RELEASE_CHECKSUM_ASSET = "SHA256SUMS" as const;
export const AGENT_RELEASE_REQUIRED_ASSETS = [...AGENT_ASSET_NAMES, AGENT_RELEASE_CHECKSUM_ASSET] as const;
const AGENT_ASSET_SET = new Set<string>([...AGENT_ASSET_NAMES, ...AGENT_OPTIONAL_ASSET_NAMES]);
export const parseReleaseSha256SumsAssetNames = (content: string) => [...parseSha256SumsEntries(content).keys()];
export const missingRequiredChecksumEntries = (content: string) => { const d = new Set(parseReleaseSha256SumsAssetNames(content)); return (["justforward-agent-linux-amd64", "justforward-agent-linux-arm64"] as const).filter((n) => !d.has(n)); };
export function resolveRequiredReleaseAssets(content?: string | null): string[] { const req = new Set<string>(AGENT_RELEASE_REQUIRED_ASSETS); if (content) for (const n of parseReleaseSha256SumsAssetNames(content)) if (AGENT_ASSET_SET.has(n)) req.add(n); return [...req]; }
declare const __JUSTFORWARD_INSTALL_AGENT_SH__: string | undefined;
const START_MARKER = "# --- BEGIN JUSTFORWARD PANEL DEFAULTS ---", END_MARKER = "# --- END JUSTFORWARD PANEL DEFAULTS ---";
const MANAGED_KEYS = new Set(["PANEL_URL_DEFAULT", "TOKEN_DEFAULT", "RELEASE_VERSION", "FALLBACK_RELEASE_VERSION", "GITHUB_ACCELERATOR_DEFAULT_ENABLED", "GITHUB_ACCELERATOR_DEFAULT_URL", "RUNTIME_VERSION", "REALM_VERSION"]);
let cachedTemplate: string | null = null;
const shellQuote = (v: string) => `'${String(v).replace(/'/g, "'\\''")}'`;
export function generateInstallScript(defaultPanelUrl: string, options: { defaultToken?: string | null; releaseVersion?: string | null; githubAccelerator?: GithubAcceleratorConfig | null } = {}): string {
  const cand = String((options.releaseVersion ?? AGENT_VERSION) || "").trim().replace(/^v/i, "").trim();
  const rel = isReleaseSemver(cand) ? cand : "", m = rel.match(/^(\d+)\.(\d+)\.(\d+)$/), patch = m ? Number(m[3]) : 0, fallback = m && Number.isSafeInteger(patch) && patch > 0 ? `${m[1]}.${m[2]}.${patch - 1}` : "", accel = effectiveGithubAccelerator(options.githubAccelerator);
  const tpl = typeof __JUSTFORWARD_INSTALL_AGENT_SH__ === "string" && __JUSTFORWARD_INSTALL_AGENT_SH__.length > 0 ? __JUSTFORWARD_INSTALL_AGENT_SH__ : (cachedTemplate ??= fs.readFileSync(new URL("../scripts/install-agent.sh", import.meta.url), "utf8").replace(/\r\n/g, "\n"));
  const sIdx = tpl.indexOf(START_MARKER), eIdx = sIdx >= 0 ? tpl.indexOf(END_MARKER, sIdx) : -1;
  if (sIdx < 0 || eIdx < 0) throw new Error("Canonical scripts/install-agent.sh is missing panel defaults markers");
  const extra = tpl.slice(sIdx + START_MARKER.length, eIdx).split("\n").map((l) => l.trim()).filter((l) => l && !MANAGED_KEYS.has(l.match(/^([A-Za-z_][A-Za-z0-9_]*)=/)?.[1] || ""));
  return tpl.slice(0, sIdx) + [
    START_MARKER, `PANEL_URL_DEFAULT=${shellQuote(defaultPanelUrl)}`, `TOKEN_DEFAULT=${shellQuote(String(options.defaultToken || "").trim())}`,
    `RELEASE_VERSION="\${JUSTFORWARD_AGENT_RELEASE_VERSION:-${rel}}"`, `FALLBACK_RELEASE_VERSION="\${FALLBACK_RELEASE_VERSION:-${fallback}}"`,
    `GITHUB_ACCELERATOR_DEFAULT_ENABLED="\${GITHUB_ACCELERATOR_DEFAULT_ENABLED:-${accel.enabled ? "true" : "false"}}"`,
    `GITHUB_ACCELERATOR_DEFAULT_URL=${accel.enabled ? `\${GITHUB_ACCELERATOR_DEFAULT_URL:-${shellQuote(accel.url)}}` : '"\${GITHUB_ACCELERATOR_DEFAULT_URL:-}"'}`,
    `RUNTIME_VERSION="\${JUSTFORWARD_RUNTIME_VERSION:-${JUSTFORWARD_RUNTIME_VERSION}}"`, `REALM_VERSION="\${JUSTFORWARD_REALM_VERSION:-${JUSTFORWARD_REALM_VERSION}}"`,
    ...extra, END_MARKER,
  ].join("\n") + tpl.slice(eIdx + END_MARKER.length);
}

const firstHdr = (v: unknown) => String((Array.isArray(v) ? v[0] : v) || "").split(",")[0].trim();
export function normalizePanelUrl(value: string) {
  const raw = String(value || "").trim(); if (!raw) return "";
  try { const u = new URL(raw); if ((u.protocol !== "http:" && u.protocol !== "https:") || u.username || u.password || u.search || u.hash) return ""; u.pathname = u.pathname.replace(/\/+$/, "") || "/"; return u.toString().replace(/\/$/, ""); } catch { return ""; }
}
export const getConfiguredPanelUrl = async () => { const c = normalizePanelUrl((await db.getSetting("panelPublicUrl")) || ""); return /^https?:\/\//i.test(c) ? c : ""; };
export function resolvePanelUrlFromRequest(req: Request, configuredPanelUrl = ""): string {
  const cfg = normalizePanelUrl(configuredPanelUrl); if (cfg) return cfg;
  const fp0 = firstHdr(req.headers["x-forwarded-proto"]).toLowerCase(), proto = fp0 === "http" || fp0 === "https" ? fp0 : req.protocol === "https" ? "https" : "http";
  const rawHost = firstHdr(req.headers["x-forwarded-host"]) || req.get("host") || "", host = !rawHost || /[\s/?#\\@]/.test(rawHost) ? "" : rawHost; if (!host) return "";
  const fp = firstHdr(req.headers["x-forwarded-port"]), validFp = /^\d{1,5}$/.test(fp) && +fp > 0 && +fp <= 65535 ? fp : "";
  const hasPort = /^\[[^\]]+\]:\d+$/.test(host) || /^[^:]+:\d+$/.test(host), defPort = (proto === "https" && validFp === "443") || (proto === "http" && validFp === "80");
  const rawPre = firstHdr(req.headers["x-forwarded-prefix"]); let prefix = "";
  if (rawPre && rawPre !== "/" && rawPre.startsWith("/") && !/[?#\\\s]/.test(rawPre)) try { if (!decodeURIComponent(rawPre).split("/").some((s) => s === "." || s === "..")) prefix = rawPre.replace(/\/+$/, ""); } catch {}
  const pubB = getPublicBackendPort(), pubW = getPublicWebPort(req), proxied = proto === "https" || Boolean(firstHdr(req.headers["x-forwarded-proto"]) || firstHdr(req.headers["x-forwarded-host"]) || firstHdr(req.headers["x-forwarded-port"]));
  const bPort = (!proxied || ENV.publicBackendPort > 0) && pubB > 0 && pubB !== pubW ? pubB : 0;
  try {
    const u = new URL(`${proto}://${!hasPort && validFp && !defPort ? `${host}:${validFp}` : host}`); u.pathname = prefix || "/";
    if (bPort >= 1 && bPort <= 65535) u.port = (u.protocol === "http:" && bPort === 80) || (u.protocol === "https:" && bPort === 443) ? "" : String(bPort);
    return normalizePanelUrl(u.toString());
  } catch { return ""; }
}
export const resolvePanelUrl = async (req: Request, _host?: unknown) => resolvePanelUrlFromRequest(req, await getConfiguredPanelUrl());

export const normalizeAgentInstallationId = (v: unknown) => (typeof v === "string" && /^[a-f0-9]{64}$/.test(v) ? v : "");
export const agentSupersededResponse = { success: true, agentSuperseded: true, message: "此 Token 已由新的 Agent 安装实例接管；保留本机转发，停止面板同步。", actions: [], heartbeatInterval: 300, nextInterval: 300, presence: true, presenceSupported: true, nextPresenceInterval: 300 };
class AgentInstallationGate {
  private states = new Map<string, { active: number; exclusive: boolean; queue: Array<{ exclusive: boolean; resolve: (release: () => void) => void }> }>();
  acquire(key: string, exclusive = false): Promise<() => void> {
    const cur = this.states.get(key) || (this.states.set(key, { active: 0, exclusive: false, queue: [] }), this.states.get(key)!);
    const drain = () => {
      if (cur.exclusive) return;
      while (cur.queue.length) {
        if (cur.queue[0].exclusive && cur.active > 0) return;
        const next = cur.queue.shift()!; cur.active++; cur.exclusive = next.exclusive; let released = false;
        next.resolve(() => { if (released) return; released = true; cur.active--; if (next.exclusive) cur.exclusive = false; drain(); if (!cur.active && !cur.queue.length && this.states.get(key) === cur) this.states.delete(key); });
        if (next.exclusive) return;
      }
    };
    return new Promise((resolve) => { cur.queue.push({ exclusive, resolve }); drain(); });
  }
}
const agentInstallationGate = new AgentInstallationGate();
export async function claimAgentInstallation(hostId: number, installationId: string) {
  const result = await withDatabaseTransaction(async () => {
    const host = (await queryRaw(`SELECT ${q("agentInstallationId")} FROM ${q("hosts")} WHERE ${q("id")} = ?${getDatabaseKind() === "sqlite" ? "" : " FOR UPDATE"}`, [hostId]))[0];
    if (!host) throw new Error("Agent host not found");
    const prev = String(host.agentInstallationId || "");
    if (!installationId) return { accepted: !prev, changed: false, replaced: false };
    if (installationId === prev) return { accepted: true, changed: false, replaced: false };
    const hasInst = async (iid: string) => (await queryRaw(`SELECT ${q("id")} FROM ${q("agent_installations")} WHERE ${q("hostId")} = ? AND ${q("installationId")} = ?`, [hostId, iid])).length > 0;
    if (await hasInst(installationId)) return { accepted: false, changed: false, replaced: false };
    if (prev && !(await hasInst(prev))) await insertAndGetId("agent_installations", { hostId, installationId: prev, createdAt: new Date() });
    await insertAndGetId("agent_installations", { hostId, installationId, createdAt: new Date() });
    await executeRaw(`UPDATE ${q("hosts")} SET ${q("agentInstallationId")} = ? WHERE ${q("id")} = ?`, [installationId, hostId]);
    return { accepted: true, changed: true, replaced: !!prev };
  });
  if (result.changed) { invalidateAgentAuthTokenCandidates(); bumpTopologyEpoch(hostId); }
  return result;
}

const boolNumStr = z.union([z.boolean(), z.number(), z.string()]).nullish();
export const agentPresenceBodySchema = z.object({ agentBootId: z.string().max(256).nullish(), networkSample: z.unknown().optional() }).passthrough();
export const agentHeartbeatBodySchema = z.object({ version: z.string().max(128).nullish(), agentVersion: z.string().max(128).nullish(), agentBootId: z.string().max(256).nullish(), busy: boolNumStr, forceReconcile: boolNumStr, dnsChanged: z.array(z.union([z.string().max(512), z.object({ host: z.string().max(512).nullish() }).passthrough()])).max(1024).nullish(), ackedTaskIds: z.array(z.string().max(128)).max(64).nullish(), m: z.array(z.unknown()).max(64).nullish() }).passthrough();
export const agentRuleStatusBodySchema = z.object({ ruleId: z.union([z.number(), z.string()]).nullish(), tunnelId: z.union([z.number(), z.string()]).nullish(), isRunning: boolNumStr, status: z.string().max(128).nullish(), message: z.string().nullish(), issuedAt: z.union([z.number(), z.string()]).nullish() }).passthrough();
export const agentPanelUrlStatusBodySchema = z.object({ rolloutId: z.string().max(256).nullish(), status: z.string().max(64).nullish(), targetPanelUrl: z.string().max(4096).nullish(), currentPanelUrl: z.string().max(4096).nullish(), error: z.string().nullish() }).passthrough();
export function parseAgentBody<T extends z.ZodTypeAny>(schema: T, body: unknown): { ok: true; data: z.infer<T> } | { ok: false; error: string } {
  const p = schema.safeParse(body ?? {}); if (p.success) return { ok: true, data: p.data };
  const issue = p.error.issues[0]; return { ok: false, error: `Invalid agent payload (${issue?.path?.length ? `${issue.path.join(".")}: ` : ""}${issue?.message || "schema mismatch"})` };
}

export const AGENT_AUTH_RESULT_HEADER = "X-JustForward-Agent-Auth-Result", AGENT_AUTH_RESULT_ACCEPTED = "accepted", AGENT_AUTH_RESULT_REJECTED = "rejected";
const installationIdFrom = (req: Request) => normalizeAgentInstallationId((req as any).agentInstallationId) || undefined;
export const getResolvedAgentToken = (req: Request): string | undefined => (req as any).agentToken || undefined;
export const hasClocklessAgentAuth = (req: Request) => (req as any).agentAuthVersion === "v2";
export const hasVerifiedAgentAuthProof = (req: Request) => (req as any).agentAuthVersion === "v1" || (req as any).agentAuthVersion === "v2";
export const hasSignedAgentAuthAttempt = (req: Request) => (req as any).agentSignedAuthAttempted === true;
export const getAgentAuthRequestPath = (req: Request) => { const base = String(req.baseUrl || "").replace(/\/+$/, ""), p = String(req.path || ""); return !base ? (p || "/") : p ? `${base}${p.startsWith("/") ? p : `/${p}`}` : base; };
export async function getAgentHostFromRequest(req: Request, options: { recordActivity?: boolean } = {}) {
  const token = getResolvedAgentToken(req), host = token ? await db.getHostByAgentToken(token, installationIdFrom(req)) : null;
  if (host && options.recordActivity !== false) recordAuthenticatedAgentActivity((host as any).id);
  return host;
}
export async function getAgentHostIdentityFromRequest(req: Request) {
  const token = getResolvedAgentToken(req), host = token ? await db.getAgentAuthHostIdentity(token, { installationId: installationIdFrom(req) }) : null;
  if (host) recordAuthenticatedAgentActivity((host as any).id);
  return host;
}
export async function getAgentPresenceHostFromRequest(req: Request) {
  const token = getResolvedAgentToken(req), id = token ? await db.getAgentAuthHostIdentity(token, { installationId: installationIdFrom(req) }) : null;
  return id ? db.getHostAgentPresenceById(id.id) : null;
}
export const getCandidateAgentTokens = () => db.getAgentAuthTokenCandidates();
export async function resolveAgentTokenFromAuthorization(req: Request, bodyText: string | Buffer = "", nowMs?: number, challengeBodyText: string | Buffer = bodyText) {
  const auth = req.headers.authorization; if (!auth?.startsWith("Bearer ")) return null;
  const cred = auth.substring(7).trim(); if (!cred) return null;
  if (!cred.startsWith("v1.") && !cred.startsWith("v2.")) {
    if (cred.length <= 256 && (await db.isKnownAgentAuthToken(cred) || await db.isKnownAgentAuthToken(cred, { force: true }))) return cred;
    throw new Error("Invalid Agent auth proof");
  }
  (req as any).agentSignedAuthAttempted = true;
  const proof = cred.length <= 512 ? parseAgentAuthProof(cred) : null; if (!proof) return null;
  const candidate = findTokenByFingerprint(await getCandidateAgentTokens(), proof.fingerprint) || findTokenByFingerprint(await db.getAgentAuthTokenCandidates({ force: true }), proof.fingerprint);
  if (!candidate) return null;
  const verified = verifyAgentAuthProofDetails({ raw: cred, candidateTokens: [candidate], method: req.method, path: getAgentAuthRequestPath(req), bodyText: cred.startsWith("v2.") ? challengeBodyText : bodyText, nowMs });
  if (verified) (req as any).agentAuthVersion = verified.version;
  return verified?.token || null;
}

export const tunnelSecretSeed = (t: any) => (t?.secret ? String(t.secret) : crypto.createHash("sha256").update(`justforward-tunnel:${t?.id}:${t?.entryHostId}:${t?.exitHostId}`).digest("hex"));
const stInt = (v: unknown, fb = 0) => (Number.isSafeInteger(Number(v)) ? Number(v) : fb);
export function buildTunnelAgentSelfTestPayload(test: { id?: unknown }, meta: SelfTestMeta | null) {
  if (meta?.kind !== "tunnel" && meta?.kind !== "tunnel-hop") return null;
  const method = normalizeLinkProbeMethod(meta.method || "ping_tcp");
  return { testId: stInt(test?.id), kind: meta.kind, tunnelId: stInt(meta.tunnelId), ruleId: 0, forwardType: "gost-tunnel", protocol: method, method, sourcePort: 0, targetIp: meta.targetIp, targetPort: stInt(meta.targetPort), wireGuardPeerId: meta.wireGuardPeerId };
}
function buildMetaSelfTestPayload(test: { id?: unknown; ruleId?: unknown }, meta: SelfTestMeta | null) {
  const tp = buildTunnelAgentSelfTestPayload(test, meta); if (tp || !meta) return tp;
  const method = normalizeLinkProbeMethod(meta.method);
  if (meta.kind === "forward-group") return { testId: stInt(test.id), ruleId: stInt(meta.runtimeRuleId), forwardType: meta.forwardType, protocol: method, method, sourcePort: stInt(meta.sourcePort), targetIp: meta.targetIp, targetPort: stInt(meta.targetPort) };
  if (meta.kind === "forward-via-tunnel" || meta.kind === "forward-via-tunnel-entry") {
    const entry = meta.kind === "forward-via-tunnel-entry";
    return { testId: stInt(test?.id), kind: meta.kind, tunnelId: stInt(meta.tunnelId), ruleId: stInt(test?.ruleId), forwardType: "gost-tunnel", protocol: method, method, sourcePort: entry ? stInt(meta.entrySourcePort) : 0, targetIp: entry ? meta.entryIp : meta.targetIp, targetPort: stInt(entry ? meta.entrySourcePort : meta.targetPort) };
  }
  return meta.kind === "forward-chain" ? { testId: stInt(test?.id), kind: meta.runtimeDependent === false ? "forward-chain-target" : "forward-chain", groupId: stInt(meta.groupId), ruleId: stInt(test?.ruleId), forwardType: "forward-chain", protocol: method, method, sourcePort: stInt(meta.entrySourcePort), targetIp: meta.targetIp || meta.entryIp, targetPort: stInt(meta.targetPort || meta.entrySourcePort) } : null;
}
export function buildRuleAgentSelfTestPayload(test: { id?: unknown; ruleId?: unknown }, rule: any, targetIp = rule?.targetIp) {
  const method = linkProbeMethodForRule(rule);
  return { testId: stInt(test?.id), ruleId: stInt(rule?.id ?? test?.ruleId), forwardType: String(rule?.forwardType || ""), protocol: isUdpOnlyProtocol(rule?.protocol) ? "udp" : method, method, sourcePort: stInt(rule?.sourcePort), targetIp: String(targetIp || ""), targetPort: stInt(rule?.targetPort) };
}
export async function claimPendingSelfTestsForAgent(input: { pendingTests: any[]; markRunning: (id: number) => Promise<boolean>; resolveRule: (id: number) => Promise<any>; resolveTargetIp?: (rule: any) => Promise<unknown> }) {
  const out: any[] = [];
  for (const test of input.pendingTests || []) {
    const testId = Number(test?.id); if (!Number.isInteger(testId) || testId <= 0) continue;
    let payload: any = buildMetaSelfTestPayload(test, parseSelfTestMeta(test?.requestMessage ?? test?.message));
    if (!payload) { const rid = Number(test?.ruleId), rule = Number.isInteger(rid) && rid > 0 ? await input.resolveRule(rid) : null; if (!rule) continue; payload = buildRuleAgentSelfTestPayload(test, rule, input.resolveTargetIp ? await input.resolveTargetIp(rule) : rule.targetIp); }
    if (payload && await input.markRunning(testId)) out.push(payload);
  }
  return out;
}

const agentRouter = Router(), agentApiRouter = Router(), VERBOSE_EVENTS = /^(1|true|yes|on)$/i.test(String(process.env.JUSTFORWARD_VERBOSE_AGENT_EVENTS || "")), streamAuthLogs = createLogThrottle(2048, 300_000);
registerDatabaseCloseHook(() => streamAuthLogs.clear());
agentRouter.use((_req, res, next) => { res.setHeader("X-JustForward-Agent-Auth", "challenge-v2"); next(); });
agentRouter.get("/api/agent/auth-challenge", (req, res) => { res.setHeader("Cache-Control", "no-store, max-age=0"); res.json({ v: 2, challenges: issueAgentAuthChallenges(req.query.count) }); });

export const githubAcceleratorSettingsFromRecord = (all: Record<string, string | null | undefined>) => ({ enabled: all.githubAcceleratorEnabled === "true", url: all.githubAcceleratorUrl ?? "", panelUpdateEnabled: all.githubAcceleratorPanelUpdateEnabled !== "false" });
export const effectiveGithubAcceleratorFromRecord = (all: Record<string, string | null | undefined>) => effectiveGithubAccelerator(githubAcceleratorSettingsFromRecord(all));
export const readGithubAccelerator = async () => effectiveGithubAcceleratorFromRecord(await db.getAllSettings());

export const NULL_GEO_PATCH = { geoCountryCode: null, geoCountryName: null, geoRegion: null, geoEmoji: null, geoLatitudeMicro: null, geoLongitudeMicro: null, geoUpdatedAt: null } as const;
export const isHostUpgradeSatisfied = (host: any, version?: string | null) => { const defT = isReleaseSemver(AGENT_VERSION) ? AGENT_VERSION : "", reqT = host?.agentUpgradeTargetVersion || defT, ver = version ?? host?.agentVersion; return Boolean(host?.agentUpgradeRequested && ver && reqT && isAgentUpgradeTargetSatisfied(ver, reqT, defT || undefined)); };
const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e || "Unknown error"));
const handleRouteErr = (label: string, err: unknown, res: Response, next?: NextFunction) => {
  if (next ? (isDatabaseBusyError(err) || databaseHealth.unavailable(err)) : respondIfDatabaseUnavailable(err, res)) { next?.(err); return; }
  console.error(`[${label}] Error:`, err); res.status(500).json({ error: "Internal server error" });
};
const isAuthErr = (e: unknown, msg = errMsg(e)) => e instanceof SyntaxError || /invalid agent auth proof|mac verification failed|request timestamp out of window|encrypted request replay detected|no token candidates available|invalid iv (?:length|format)|invalid mac format|invalid ciphertext format/i.test(msg);
const setSseHeaders = (res: Response, conn: "keep-alive" | "close") => { res.setHeader("Content-Type", "text/event-stream; charset=utf-8"); res.setHeader("Cache-Control", "no-cache, no-transform"); res.setHeader("X-Accel-Buffering", "no"); res.setHeader("Connection", conn); res.setHeader("X-JustForward-Panel-Time", String(panelCryptoNowMs())); };
const closeSseWithEvent = (res: Response, token: string, payload: Record<string, unknown>, authAccepted = false) => { if (res.destroyed || res.writableEnded) return; if (authAccepted) res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_ACCEPTED); res.status(200); setSseHeaders(res, "close"); res.end(`event: message\ndata: ${JSON.stringify(encryptPayload(payload, token))}\n\n`); };
const writeUninstallStream = (res: Response, token: string, reason = "host-deleted") => closeSseWithEvent(res, token, { type: "agent-uninstall", data: { requested: true, reason } }, true);
const tombstoneResp = (p: string, t: AgentUninstallTombstoneInfo) => p === "/api/agent/register" ? { success: true, hostId: t.hostId, message: "Host registered" } : p === "/api/agent/presence" ? { success: true, presence: false, presenceSupported: false, agentUninstall: { requested: true, reason: t.reason } } : { success: true, actions: [], selfTests: [], nextInterval: 300, requestLocalState: false, compactReports: true, presenceSupported: false, agentUninstall: { requested: true, reason: t.reason } };
const rejectIfHostExists = async (token: string) => (await db.getHostAgentIdentityByToken(token) ? (clearAgentUninstallTombstone(token), true) : false);

async function authTombstone(req: Request, opts: { bodyText?: string; challengeBodyText?: string; envelope?: EncryptedEnvelope | null; nowMs?: number } = {}) {
  const nowMs = opts.nowMs ?? panelCryptoNowMs(); if (!hasAgentUninstallTombstones(nowMs)) return null;
  const auth = String(req.headers.authorization || "");
  if (auth.startsWith("Bearer ")) {
    const cred = auth.substring(7).trim(); if (!cred) return null;
    if (cred.startsWith("v1.") || cred.startsWith("v2.")) {
      const proof = parseAgentAuthProof(cred), tomb = proof ? resolveAgentUninstallTombstoneByFingerprint(proof.fingerprint, nowMs) : null;
      if (!tomb || await rejectIfHostExists(tomb.token)) return null;
      const v = verifyAgentAuthProofDetails({ raw: cred, candidateTokens: [tomb.token], method: req.method, path: getAgentAuthRequestPath(req), bodyText: proof!.version === "v2" ? (opts.challengeBodyText ?? opts.bodyText ?? "") : (opts.bodyText ?? ""), nowMs });
      if (!v) return null;
      (req as any).agentAuthVersion = v.version;
      return { tombstone: tomb, payload: opts.envelope ? decryptPayload(opts.envelope, tomb.token, { validateTimestamp: v.version !== "v2", nowMs }) : null };
    }
    const tomb = resolveAgentUninstallTombstoneByToken(cred, nowMs);
    return !tomb || await rejectIfHostExists(tomb.token) ? null : { tombstone: tomb, payload: opts.envelope ? decryptPayload(opts.envelope, tomb.token, { validateTimestamp: true, nowMs }) : null };
  }
  if (!opts.envelope) return null;
  const tokens = getAgentUninstallTombstoneTokens(nowMs); if (!tokens.length) return null;
  const res = decryptPayloadWithCandidates(opts.envelope, tokens, { nowMs });
  if (await rejectIfHostExists(res.token)) return null;
  const tomb = resolveAgentUninstallTombstoneByToken(res.token, nowMs); if (!tomb) return null;
  rememberEncryptedEnvelope(opts.envelope); return { tombstone: tomb, payload: res.payload };
}
async function encryptWithTombstone(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).agentToken && isEncryptedEnvelope(req.body) && hasAgentUninstallTombstones()) try {
    const raw = JSON.stringify(req.body), matched = await authTombstone(req, { bodyText: raw, challengeBodyText: raw, envelope: req.body, nowMs: panelCryptoNowMs() });
    if (matched) {
      const rp = getAgentAuthRequestPath(req), isSync = rp === "/api/sync", lp = isSync ? String(matched.payload?.path || "").trim() : rp;
      if (isSync && !AGENT_TUNNEL_PATHS.has(lp)) { res.status(400).json({ error: "Invalid encrypted request" }); return; }
      res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_ACCEPTED); res.setHeader("X-JustForward-Panel-Time", String(panelCryptoNowMs()));
      res.setHeader("Content-Type", "application/json; charset=utf-8").json(encryptPayload(tombstoneResp(lp, matched.tombstone), matched.tombstone.token)); return;
    }
  } catch {}
  return agentEncryptionMiddleware(req, res, next);
}

async function openEventStream(input: { res: Response; token: string; agentVersion?: string | null; installationId?: unknown }) {
  const release = await agentInstallationGate.acquire(input.token);
  try {
    const { res, token } = input, installId = normalizeAgentInstallationId(input.installationId), host = await db.getHostByAgentToken(token, installId || undefined);
    if (!host) { const tomb = resolveAgentUninstallTombstoneByToken(token); if (tomb) writeUninstallStream(res, tomb.token, tomb.reason); else res.status(401).json({ error: "Invalid token" }); return; }
    if ((host as any).agentInstallationId && (host as any).agentInstallationId !== installId) { closeSseWithEvent(res, token, { type: "agent-superseded", data: agentSupersededResponse }); return; }
    const ver = normalizeAgentText(input.agentVersion, 64), wasOnline = !!host.isOnline && db.isFreshHostHeartbeat(host.lastHeartbeat);
    recordAuthenticatedAgentActivity(host.id); observePresenceCapableHostActivity(host.id);
    if (ver) {
      const prev = (host as any).agentVersion; await db.updateHostHeartbeat(host.id, { agentVersion: ver } as any);
      if (hasAgentVersionChanged(prev, ver)) { invalidateAgentDesiredStateCache(host.id); appendPanelLog("info", `[AgentUpgrade] host=${host.id} version=${String(prev || "-")} -> ${ver}; desired state marked for resync`); }
      for (const [minV, reason] of [["2.2.178", "agent-firewall-counter-upgrade"], ["2.2.127", "agent-protocol-guard-backend-upgrade"]] as const) if (supportsAgentFeature(ver, minV) && !supportsAgentFeature(prev, minV)) await resetAgentRuntimeStateForRecovery(host.id, reason);
      if (isHostUpgradeSatisfied(host, ver)) await db.clearHostAgentUpgradeRequest(host.id);
      if (!wasOnline) await resetAgentRuntimeStateForRecovery(host.id, "agent-reconnected");
    }
    if (res.destroyed || res.writableEnded) return;
    res.status(200); setSseHeaders(res, "keep-alive"); res.flushHeaders?.(); res.socket?.setKeepAlive?.(true, 30_000); res.socket?.setNoDelay?.(true);
    const stream = registerAgentEventClient(host.id, token, res, { heartbeatIntervalMs: 25_000 });
    if (VERBOSE_EVENTS) { console.info(`[AgentEvent] host=${host.id} connected${ver ? ` version=${ver}` : ""}`); stream.onClose(() => console.info(`[AgentEvent] host=${host.id} disconnected`)); }
    stream.writeEvent("ready", { success: true });
  } finally { release(); }
}

agentRouter.use("/api/agent", (req, res, next) => (req.method === "POST" ? encryptWithTombstone(req, res, next) : next()));
agentRouter.post("/api/sync", encryptWithTombstone, (req, res, next) => { const tp = getAgentTunneledPath(req); if (!tp) { res.status(400).json({ error: "Invalid encrypted request" }); return; } req.url = tp; (agentApiRouter as any).handle(req, res, next); });
agentApiRouter.use(async (req, res, next) => {
  const token = getResolvedAgentToken(req); if (!token) { next(); return; }
  const reg = normalizeRoutePath(req.path) === "/api/agent/register", release = await agentInstallationGate.acquire(token, reg);
  if (res.destroyed || res.writableEnded) { release(); return; }
  res.once("finish", release); res.once("close", release);
  try {
    if (!reg) { const iid = normalizeAgentInstallationId((req as any).agentInstallationId), host = await db.getAgentAuthHostIdentity(token, { installationId: iid || undefined }); if (host?.agentInstallationId && host.agentInstallationId !== iid) { res.json(agentSupersededResponse); return; } }
    next();
  } catch (err) { release(); next(err); }
});

agentRouter.get("/api/stream", async (req, res, next) => {
  try {
    const nowMs = panelCryptoNowMs(), rawEnv = String(req.query.e || ""), env = rawEnv ? JSON.parse(rawEnv) : null;
    if (!isEncryptedEnvelope(env)) { res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_REJECTED).status(401).json({ error: "Unauthorized" }); return; }
    let proofToken: string | null = null, proofErr: unknown = null;
    try { proofToken = await resolveAgentTokenFromAuthorization(req, "", nowMs, rawEnv); } catch (e) { proofErr = e; }
    const tryTomb = async () => { const m = await authTombstone(req, { bodyText: "", challengeBodyText: rawEnv, envelope: env, nowMs }); return m ? (writeUninstallStream(res, m.tombstone.token, m.tombstone.reason), true) : false; };
    let token: string, payload: any;
    if (proofToken) {
      token = proofToken; if (hasVerifiedAgentAuthProof(req)) res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_ACCEPTED);
      payload = decryptPayload(env, token, { validateTimestamp: !hasClocklessAgentAuth(req), nowMs });
    } else if (proofErr || hasSignedAgentAuthAttempt(req)) { if (await tryTomb()) return; throw proofErr || new Error("Invalid Agent auth proof"); }
    else {
      let resolved: { token: string; payload: any } | null = null, lastErr: unknown = null;
      for (const force of [false, true]) { try { resolved = decryptPayloadWithCandidates(env, await db.getAgentAuthTokenCandidates(force ? { force: true } : undefined), { nowMs }); break; } catch (e) { lastErr = e; } }
      if (!resolved) { if (await tryTomb()) return; throw lastErr || new Error("No token candidates available"); }
      ({ token, payload } = resolved); rememberEncryptedEnvelope(env);
    }
    res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_ACCEPTED);
    await openEventStream({ res, token, agentVersion: payload?.agentVersion, installationId: payload?.installationId });
  } catch (err) {
    const msg = errMsg(err);
    if (isAuthErr(err, msg)) {
      const ok = hasVerifiedAgentAuthProof(req);
      if (streamAuthLogs.allow(msg.toLowerCase())) appendPanelLog("warn", `${ok ? "[Agent Stream] rejected stream envelope after verified Agent proof: " : "[Agent Stream] rejected encrypted stream request: "}${msg}`);
      res.setHeader(AGENT_AUTH_RESULT_HEADER, ok ? AGENT_AUTH_RESULT_ACCEPTED : AGENT_AUTH_RESULT_REJECTED).status(401).json({ error: "Unauthorized", message: msg }); return;
    }
    handleRouteErr("Agent Stream", err, res, next);
  }
});

agentRouter.get("/api/agent/events", async (req, res, next) => {
  try {
    const nowMs = panelCryptoNowMs(), token = await resolveAgentTokenFromAuthorization(req, "", nowMs).catch(() => null);
    if (!token) { const m = await authTombstone(req, { bodyText: "", challengeBodyText: "", nowMs }); if (m) writeUninstallStream(res, m.tombstone.token, m.tombstone.reason); else res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_REJECTED).status(401).json({ error: "Unauthorized" }); return; }
    res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_ACCEPTED);
    await openEventStream({ res, token, agentVersion: req.header("X-Agent-Version"), installationId: req.header("X-Agent-Installation") });
  } catch (err) { handleRouteErr("Agent Events", err, res, next); }
});

agentApiRouter.post("/api/agent/register", async (req, res, next) => {
  try {
    const { token, osInfo, cpuInfo, memoryTotal, agentVersion } = req.body;
    if (!token) { res.status(400).json({ error: "Token is required" }); return; }
    if (token !== getResolvedAgentToken(req)) { res.status(403).json({ error: "Registration token does not match authenticated token" }); return; }
    const rawIid = (req as any).agentInstallationId ?? req.body.installationId, iid = normalizeAgentInstallationId(rawIid);
    if (rawIid && !iid) { res.status(400).json({ error: "Invalid Agent installation identity" }); return; }
    const host = await db.getHostByAgentToken(token);
    if (!host) { const tomb = resolveAgentUninstallTombstoneByToken(token); if (tomb) res.json({ success: true, hostId: tomb.hostId, message: "Host registered" }); else res.status(401).json({ error: "Invalid token" }); return; }
    clearAgentUninstallTombstone(token); const claim = await claimAgentInstallation(host.id, iid);
    if (!claim.accepted) { res.json(agentSupersededResponse); return; }
    if (claim.changed) supersedeAgentEventClient(host.id);
    if (req.body?.occupiedPorts !== undefined) updateHostOccupiedPorts(host.id, req.body.occupiedPorts);
    const addr = mergeAgentReportedAddress(req.body, host), entryChanged = (["ip", "ipv4", "ipv6"] as const).some((k) => String(addr[k] || "") !== String((host as any)[k] || ""));
    const reportedVer = normalizeAgentText(agentVersion, 64) || (host as any).agentVersion, reportedBootId = normalizeAgentText(req.body?.agentBootId, 128) || "";
    const sameBootRetry = Boolean(!claim.changed && !!host.isOnline && db.isFreshHostHeartbeat((host as any).lastHeartbeat) && !entryChanged && reportedBootId && String((host as any).agentBootId || "").trim() === reportedBootId && !hasAgentVersionChanged((host as any).agentVersion, reportedVer));
    await db.updateHost(host.id, { ...addr, ...(entryChanged ? NULL_GEO_PATCH : {}), osInfo: normalizeAgentText(osInfo, 256) || host.osInfo, cpuInfo: normalizeAgentText(cpuInfo, 256) || host.cpuInfo, memoryTotal: memoryTotal || host.memoryTotal, agentVersion: reportedVer, ...(reportedBootId ? { agentBootId: reportedBootId } : {}), ...(isHostUpgradeSatisfied(host, reportedVer) ? { agentUpgradeRequested: false, agentUpgradeTargetVersion: null, agentUpgradeReleaseVersion: null } : {}), isOnline: true, lastHeartbeat: new Date() });
    if (entryChanged) await handleHostAddressChanged(host.id, { ...host, ...addr }, host, "agent-address-changed");
    if (!sameBootRetry) { await resetAgentRuntimeStateForRecovery(host.id, claim.changed ? "agent-installation-replaced" : "agent-registered", true); invalidateAgentDesiredStateCache(host.id); }
    res.json({ success: true, hostId: host.id, message: "Host registered", ...(sameBootRetry ? { duplicate: true } : {}) });
  } catch (err) { handleRouteErr("Agent Register", err, res, next); }
});

async function loadSelfTestTunnelTopology(tunnel: any) {
  const tid = Number(tunnel?.id || 0); if (!tid) return null;
  const [hops, exitNodes, entrySet] = await Promise.all([db.getTunnelHops(tid).catch(() => []) as Promise<any[]>, db.getTunnelExitNodes(tid).catch(() => []) as Promise<any[]>, resolveEnabledTunnelEntryHostIds(tunnel).catch(() => new Set(Number(tunnel?.entryHostId || 0) > 0 ? [Number(tunnel.entryHostId)] : []))]);
  return { tunnelId: tid, hops, exitNodes, entryHostIds: [...entrySet].sort((a, b) => a - b) };
}
async function loadFreshTunnelAutoDetails(tunnel: any, latestLatency: any) {
  const topo = await loadSelfTestTunnelTopology(tunnel); if (!topo) return [];
  const { tunnelId, hops, exitNodes, entryHostIds } = topo, topoKey = tunnelProbeTopologyKey(tunnel, hops, exitNodes);
  const hopCount = isTunnelRelayFailover(tunnel, hops) ? 2 : (Array.isArray(hops) && hops.length >= 2 ? hops.length - 1 : 1);
  const refAt = timestampMs(latestLatency?.recordedAt), pathKey = selectTunnelLatencyDetailPathKey(latestLatency, await db.getTunnelLatencyBranchSeriesForTotal(tunnelId, Number(latestLatency?.id || 0)).catch(() => []) as any[]);
  const raw = entryHostIds.length > 1 ? getTunnelMultiEntryHopDetails({ tunnelId, expectedEntryHostIds: entryHostIds, hopCount, generation: `${topoKey}:entries:${entryHostIds.join(",")}`, pathKey, referenceAt: refAt }) : getTunnelAutoHopDetails({ tunnelId, hopCount, generation: topoKey, pathKey, referenceAt: refAt });
  if (!raw?.length) return [];
  const hids = [...new Set(raw.flatMap((d) => [d.fromHostId, d.toHostId].map((v) => Number(v || 0)).filter(Boolean)))];
  const names = new Map((hids.length ? await db.getHostsByIds(hids).catch(() => [] as any[]) : []).map((h: any) => [Number(h.id), String(h?.name || `主机${h.id}`)]));
  return raw.map((d, i) => {
    const fId = Number(d.fromHostId || 0), tId = Number(d.toHostId || 0), fName = names.get(fId) || (fId ? `主机${fId}` : `节点 ${i + 1}`), tName = names.get(tId) || (tId ? `主机${tId}` : `节点 ${i + 2}`), ok = !d.isTimeout && typeof d.latencyMs === "number" && d.latencyMs > 0;
    return { success: ok, latencyMs: ok ? d.latencyMs : null, message: ok ? null : "隧道跳探测超时", fromHostId: fId || null, toHostId: tId || null, hopIndex: d.hopIndex, hopCount: d.hopCount, hopLabel: `${d.hopIndex + 1}/${d.hopCount} ${fId || fName}->${tId || tName}`, routeLabel: `${fName} -> ${tName}`, method: tunnelProbeMethod(tunnel), pending: false };
  });
}

agentApiRouter.post("/api/agent/selftest-result", async (req: Request, res: Response) => {
  try {
    const host = await getAgentHostIdentityFromRequest(req); if (!host) { res.status(401).json({ error: "Invalid token" }); return; }
    const { testId, targetReachable, latencyMs, message, resolvedTargetIp } = req.body || {};
    if (!Number.isInteger(testId) || testId <= 0) { res.status(400).json({ error: "testId is required" }); return; }
    const t = await db.getForwardTestById(testId); if (!t || t.hostId !== host.id) { res.status(404).json({ error: "test not found" }); return; }
    const meta = parseSelfTestMeta((t as any).requestMessage ?? (t as any).message), success = !!targetReachable;
    const cleanLat = typeof latencyMs === "number" && Number.isFinite(latencyMs) && latencyMs >= 0 ? Math.max(1, Math.round(latencyMs)) : null;
    const cleanMsg = typeof message === "string" ? message.slice(0, 4000) : null, cleanResIp = typeof resolvedTargetIp === "string" ? resolvedTargetIp.trim().slice(0, 255) : "";
    if (typeof targetReachable !== "boolean" || (targetReachable && cleanLat === null)) { res.status(400).json({ error: "Invalid probe result: successful probes require a finite latency" }); return; }
    const batchId = String((t as any).batchId || "");
    if (/^(?:tp|fc|rt|pe)-/.test(batchId)) {
      const accepted = await db.completeForwardTestIfActive(testId, { status: success ? "success" : "failed", listenOk: true, targetReachable: success, forwardOk: success, latencyMs: success ? cleanLat : null, message: cleanMsg });
      if (batchId.startsWith("tp-")) await settleManualTunnelProbeBatch(batchId); else if (batchId.startsWith("rt-")) await settleRuleTunnelProbeBatch(batchId); else if (batchId.startsWith("fc-")) await settleForwardChainProbeBatch(batchId);
      res.json({ success: true, ignored: !accepted }); return;
    }
    const isViaTunnel = meta?.kind === "forward-via-tunnel" && typeof meta.tunnelId === "number", baseId = isViaTunnel ? Number((meta as any).tunnelLatencyBaselineId || 0) : 0;
    const refreshedLat = isViaTunnel ? await waitForTunnelLatencyRefresh({ tunnelId: meta.tunnelId, baselineId: baseId, loadLatest: db.getLatestTunnelLatency, waitMs: FORWARD_TUNNEL_LATENCY_WAIT_MS }) : null;
    if (!isViaTunnel && !(await db.completeForwardTestIfActive(testId, { status: success ? "success" : "failed", listenOk: true, targetReachable: !!targetReachable, forwardOk: success, latencyMs: cleanLat, message: cleanMsg }))) { res.json({ success: true, ignored: true }); return; }
    if (meta?.kind === "tunnel" && typeof meta.tunnelId === "number") {
      if (success) await db.updateTunnelRunningStatus(meta.tunnelId, true);
      await db.updateTunnelTestResult(meta.tunnelId, { status: success ? "success" : "failed", latencyMs: success ? cleanLat : null, message: cleanMsg });
      await db.insertTunnelLatencyStat({ tunnelId: meta.tunnelId, latencyMs: success ? cleanLat : null, isTimeout: !success }, { message: cleanMsg });
    }
    if (isViaTunnel) {
      const tunnel = await db.getTunnelById(meta.tunnelId), refreshed = tunnelLatencySampleIsAfterBaseline(refreshedLat, baseId), reused = !refreshed && canReuseRecentTunnelLatencySample({ sample: refreshedLat, tunnel });
      const tLat = refreshed || reused ? refreshedLat : null, comb = combineTunnelRuleLatencySample({ targetLatencyMs: cleanLat, targetIsTimeout: !success, tunnelLatencyMs: (tLat as any)?.latencyMs, tunnelIsTimeout: !!(tLat as any)?.isTimeout, tunnelRecordedAt: (tLat as any)?.recordedAt });
      const tLatMs = comb && !comb.isTimeout && typeof (tLat as any)?.latencyMs === "number" ? Number((tLat as any).latencyMs) : 0;
      let details: any[] = tLat ? await loadFreshTunnelAutoDetails(tunnel, tLat) : [];
      const tMsg = typeof (tunnel as any)?.lastTestMessage === "string" ? String((tunnel as any).lastTestMessage).trim() : "", tStatus = String((tunnel as any)?.lastTestStatus || "");
      if (tLat && !details.length && tMsg.startsWith("{") && tStatus !== "pending" && tStatus !== "running") try {
        const p = JSON.parse(tMsg);
        if (Array.isArray(p?.details) && structuredTunnelMessageMatchesLatency(p?.generatedAt, (tLat as any)?.recordedAt)) {
          details = p.details.filter((d: any) => !d?.pending && (d?.success || d?.message || typeof d?.latencyMs === "number")).map((d: any) => ({ success: !!d.success, latencyMs: typeof d.latencyMs === "number" ? d.latencyMs : null, message: typeof d.message === "string" ? d.message : null, fromHostId: Number(d.fromHostId || 0) || null, toHostId: Number(d.toHostId || 0) || null, hopIndex: Number.isInteger(d.hopIndex) && d.hopIndex >= 0 ? d.hopIndex : null, hopCount: Number.isInteger(d.hopCount) && d.hopCount > 0 ? d.hopCount : null, hopLabel: typeof d.hopLabel === "string" ? d.hopLabel : null, routeLabel: typeof d.routeLabel === "string" ? d.routeLabel : null, method: resolveSegmentProbeMethod(d.method, tunnelProbeMethod(tunnel)), pending: d.pending === true, groupKey: typeof d.groupKey === "string" ? d.groupKey : null, groupLabel: typeof d.groupLabel === "string" ? d.groupLabel : null }));
          const topo = await loadSelfTestTunnelTopology(tunnel);
          if (!topo || !tunnelDetailsMatchTopology({ tunnel, hops: topo.hops, exitNodes: topo.exitNodes, entryHostIds: topo.entryHostIds, details })) details = [];
        }
      } catch { details = []; }
      const okAll = tunnelRuleLatencySampleSucceeded(success, comb), tunTo = !tLat || !!(tLat as any).isTimeout, allTo = success && (!comb || comb.isTimeout), totLat = comb && !comb.isTimeout ? comb.latencyMs : null, target = `${meta.targetIp || "-"}:${meta.targetPort || "-"}`;
      const resTxt = cleanResIp && cleanResIp !== String(meta.targetIp || "").trim() ? `解析到 ${cleanResIp}` : "";
      const parts = [`隧道整体链路测试 ${okAll ? "成功" : allTo ? "超时" : "失败"}`, `出口到目标 ${target}${success ? ` ${cleanLat}ms` : ""}${resTxt ? `，${resTxt}` : ""}`, ...(tLatMs > 0 ? [`隧道段 ${tLatMs}ms`] : []), ...(tunTo ? ["隧道段探测超时"] : []), ...(reused ? ["隧道探测未刷新，沿用最近成功样本"] : []), ...(cleanMsg && !success ? [cleanMsg] : [])];
      const sMsg = structuredLinkTestMessage({ kind: "forward-via-tunnel", tunnelId: meta.tunnelId, message: parts.join("; "), totalLatencyMs: totLat, tunnelProbeTimedOut: tunTo, details: [...details, { success, latencyMs: success ? cleanLat : null, message: success && resTxt ? resTxt : success ? null : (cleanMsg || parts.join("; ")), fromHostId: Number(host.id) || null, hopLabel: `出口 -> 目标 ${target}`, routeLabel: `出口 -> 目标 ${target}`, method: normalizeLinkProbeMethod(meta.method) }] });
      if (!(await db.completeForwardTestIfActive(testId, { status: okAll ? "success" : allTo ? "timeout" : "failed", listenOk: true, targetReachable: success, forwardOk: okAll, latencyMs: totLat, message: sMsg }))) { res.json({ success: true, ignored: true }); return; }
      if (comb) { await db.insertTcpingStat({ ruleId: Number(t.ruleId), hostId: Number(host.id), latencyMs: comb.isTimeout ? null : comb.latencyMs, isTimeout: comb.isTimeout }); clearRuleLatencyQueryCaches(); }
    }
    if ((meta?.kind === "forward-via-tunnel-entry" && typeof meta.tunnelId === "number") || (meta?.kind === "forward-chain" && typeof meta.groupId === "number")) {
      const entry = `${meta.entryIp || "-"}:${meta.entrySourcePort || "-"}`, target = `${meta.targetIp || "-"}:${meta.targetPort || "-"}`, label = meta.kind === "forward-chain" ? "转发链检测" : "隧道入口端口检测";
      const parts = [`${label} ${success ? "成功" : "失败"}`, `入口 ${entry}${success && cleanLat !== null ? ` ${cleanLat}ms` : ""}`, `最终目标 ${target}`, ...(cleanMsg && !success ? [cleanMsg] : [])];
      await db.updateForwardTestResult(testId, { status: success ? "success" : "failed", listenOk: success, targetReachable: success, forwardOk: success, latencyMs: success ? cleanLat : null, message: parts.join("; ") });
      if (meta.kind === "forward-chain") appendPanelLog(success ? "info" : "warn", `[SelfTest] forward-chain test=${testId} group=${meta.groupId} success=${success} latency=${success && cleanLat !== null ? `${cleanLat}ms` : "-"} entry=${entry} target=${target}${cleanMsg && !success ? ` message=${cleanMsg}` : ""}`);
    }
    if (!meta || meta.kind === "forward-group") {
      await db.insertTcpingStat({ ruleId: Number(t.ruleId), hostId: Number(host.id), latencyMs: success && cleanLat !== null ? cleanLat : null, isTimeout: !success || cleanLat === null }); clearRuleLatencyQueryCaches();
      appendPanelLog(success ? "info" : "warn", `[SelfTest] rule=${t.ruleId} direct test=${testId} host=${host.id} success=${success} latency=${success && cleanLat !== null ? `${cleanLat}ms` : "-"}${cleanMsg ? ` message=${cleanMsg}` : ""}`);
    }
    res.json({ success: true });
  } catch (e) { handleRouteErr("Agent SelfTest", e, res); }
});

agentApiRouter.post("/api/agent/selftest-pull", async (req: Request, res: Response) => {
  try {
    const host = await getAgentHostIdentityFromRequest(req); if (!host) { res.status(401).json({ error: "Invalid token" }); return; }
    res.json({ success: true, selfTests: await claimPendingSelfTestsForAgent({ pendingTests: await db.getPendingForwardTestsByHost(host.id), markRunning: (id) => db.markForwardTestRunning(id), resolveRule: (id) => db.getForwardRuleById(id) }) });
  } catch (e) { handleRouteErr("Agent SelfTest Pull", e, res); }
});

registerAgentHeartbeatRoute(agentApiRouter);
registerAgentStatusRoutes(agentApiRouter);
registerAgentReportRoutes(agentApiRouter);
agentRouter.use(agentApiRouter);

agentRouter.get("/api/agent/install.sh", async (req, res) => {
  try {
    if (String(process.env.JUSTFORWARD_ALLOW_PANEL_AGENT_INSTALL || "").trim().toLowerCase() !== "true") { res.status(403).setHeader("Content-Type", "text/plain; charset=utf-8").setHeader("Cache-Control", "no-store").send("Agent installation from panel is disabled by default.\n"); return; }
    const auth = String(req.header("authorization") || "").trim(), token = auth.match(/^Bearer\s+(.+)$/i)?.[1]?.trim() || (typeof req.query.token === "string" ? req.query.token.trim() : "");
    if (!token || token.length > 256 || !await db.getHostByAgentToken(token)) { res.status(401).setHeader("Content-Type", "text/plain; charset=utf-8").send("Unauthorized\n"); return; }
    res.setHeader("Content-Type", "text/plain; charset=utf-8").setHeader("Cache-Control", "no-store").send(generateInstallScript(await resolvePanelUrl(req), { defaultToken: token, githubAccelerator: await readGithubAccelerator().catch(() => null) }));
  } catch (err) {
    console.warn(`[Agent] install script unavailable: ${errMsg(err)}`);
    if (!res.headersSent) res.status(503).setHeader("Content-Type", "text/plain; charset=utf-8").setHeader("Retry-After", "10").send("echo 'JustForward panel is temporarily unavailable. Please retry in a moment.' >&2\nexit 1\n"); else res.end();
  }
});

export { agentRouter };
