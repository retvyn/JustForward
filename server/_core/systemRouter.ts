import type { Request } from "express";
import { TRPCError } from "@trpc/server";
import { router, publicProcedure, protectedProcedure, adminProcedure } from "./trpc";
import { z } from "zod";
import { spawn } from "child_process";
import crypto from "crypto";
import fs from "fs";
import net from "net";
import path from "path";
import { performance } from "node:perf_hooks";
import * as db from "../db";
import { ENV } from "../env";
import { ADMIN_VISIT_CHECK_INTERVAL_MS } from "../../shared/visitChecks";
import { AUTH_CAPTCHA_PROVIDERS } from "../../shared/authCaptcha";
import { FORWARD_TYPES, TUNNEL_PROTOCOLS, normalizeForwardProtocolSettings } from "../../shared/forwardTypes";
import { isValidBrandLogoValue } from "../../shared/avatar";
import { AGENT_VERSION, APP_VERSION, isReleaseSemver } from "../../shared/versions";
import { buildDockerComposePanelCommand, dockerImageCandidatesForVersion, effectiveGithubAccelerator, GITHUB_REPO_URL, githubDownloadCandidates, normalizeGithubAcceleratorUrl, PANEL_OVERLAY_ASSET_NAME, panelUpdateGithubAccelerator, type GithubAcceleratorConfig } from "../../shared/githubAccelerator";
import { compareVersions, normalizeVersion } from "../agentRouteUtils";
import { clearPanelLogs, formatPanelLogsForExport, getPanelLogPage } from "./panelLogger";
import { createPanelBackupEnvelope, decryptMigrationSnapshotBackup, exportMigrationSnapshot, getPanelDataSummary, importMigrationSnapshot, pruneMigrationSnapshotForPanelBackup, summarizeMigrationSnapshot } from "../migration";
import { resolveAuthCaptchaConfig, toPublicAuthCaptchaConfig } from "../authCaptchaConfig";
import { pushAgentRefresh, requestHostTcping } from "../agentEvents";
import { getConfiguredPanelUrl, normalizePanelUrl } from "../agentPanelUrl";
import { clearPanelUrlRollout, dismissPanelUrlRolloutAlert, getPanelUrlRolloutStatus, startPanelUrlRollout, type PanelUrlRolloutSummary } from "../agentPanelUrlRollout";
import { invalidateAgentDesiredStateCache } from "../agentHeartbeatRoute";
import { dashboardSummaries, operationsSummaries } from "../backgroundSummaryCache";
import { displayQueries } from "../displayQueryCache";
import { clearLinkAccessScopeCache } from "../linkAccessView";
import { clearAllHostOccupiedPorts } from "../hostOccupiedPorts";
import { invalidateAgentAuthTokenCandidates } from "../repositories/tokenRepository";
import { canManageListenPorts, getActiveDedicatedBackendPort, getBackendPortManagement, getPublicBackendPort, getPublicWebPort, getWebPortManagement, isDockerRuntime, syncBackendListener } from "../backendListener";
import { withKeyedTaskLock } from "../keyedTaskLock";
import { canRunDockerSelfUpgrade, installDockerPanelOverlayFromRegistry, parseSha256SumsAssetHash } from "../dockerSelfUpgrade";
import { defaultSqlitePath, type DatabaseConfig } from "../dbRuntime";
import { getDatabaseSwitchJob, getDatabaseSwitchStatus, startDatabaseSwitch, testDatabaseSwitchTarget } from "../databaseSwitch";

export { AGENT_VERSION, APP_VERSION } from "../../shared/versions";
export const REPO_URL = GITHUB_REPO_URL;

const DEFAULT_DOCKER_IMAGE = "ghcr.io/retvyn/justforward:latest";
const MAX_UPDATE_JSON_BYTES = 2 * 1024 * 1024;
const MAX_UPDATE_HTML_BYTES = 2 * 1024 * 1024;
const MAX_SHA256SUMS_BYTES = 1024 * 1024;
const forwardProtocolSettingsSchema = z.object(Object.fromEntries([...FORWARD_TYPES, ...TUNNEL_PROTOCOLS].map((k) => [k, z.boolean().optional()])) as Record<typeof FORWARD_TYPES[number] | typeof TUNNEL_PROTOCOLS[number], z.ZodOptional<z.ZodBoolean>>);
const panelLogLevelSchema = z.enum(["all", "log", "info", "warn", "error"]);
const logPageInputSchema = z.object({ level: panelLogLevelSchema.default("all"), limit: z.number().int().min(1).max(500).default(200), offset: z.number().int().min(0).default(0), all: z.boolean().optional() });
const sqlDbInput = (label: string, port: number) => z.object({ host: z.string().trim().min(1, `请输入 ${label} 地址`), port: z.coerce.number().int().min(1).max(65535).default(port), user: z.string().trim().min(1, `请输入 ${label} 用户名`), password: z.string().default(""), database: z.string().trim().min(1, "请输入数据库名"), ssl: z.boolean().default(false) });
const databaseConfigInput = z.discriminatedUnion("type", [
  z.object({ type: z.literal("sqlite"), sqlite: z.object({ path: z.string().trim().min(1).default(defaultSqlitePath()) }) }),
  z.object({ type: z.literal("mysql"), mysql: sqlDbInput("MySQL", 3306) }),
  z.object({ type: z.literal("postgresql"), postgresql: sqlDbInput("PostgreSQL", 5432) }),
]);

type UpdateInfo = { currentVersion: string; latestVersion: string | null; hasUpdate: boolean; currentAgentVersion: string; latestAgentVersion: string | null; hasAgentUpdate: boolean; releaseUrl: string | null; source: "release" | "tag" | "main" | null; publishedAt: string | null; checkedAt: string; deployable?: boolean; artifactVersion?: string | null; pendingReason?: string | null; error?: string };
type GithubReleaseInfo = { tag_name?: string; html_url?: string; published_at?: string; prerelease?: boolean; draft?: boolean; assets?: Array<{ name?: string; state?: string; size?: number }> };
type UpgradeJob = { status: "idle" | "running" | "success" | "error" | "waiting_assets"; mode: "upgrade" | null; startedAt: string | null; finishedAt: string | null; targetVersion: string | null; logs: string[]; error: string | null };

let lastUpdateInfo: UpdateInfo | null = null;
let lastUpdateCheckedAtMono = Number.NEGATIVE_INFINITY;
let updateCheckInFlight: Promise<UpdateInfo> | null = null;
let upgradeJob: UpgradeJob = { status: "idle", mode: null, startedAt: null, finishedAt: null, targetVersion: null, logs: [], error: null };

export const noCacheHeaders = (extra?: Record<string, string>) => ({ "Cache-Control": "no-cache", "Pragma": "no-cache", "User-Agent": `JustForward/${APP_VERSION}`, ...extra });
export function githubRepoParts(repoUrl: string) {
  const m = repoUrl.match(/github\.com\/([^/]+)\/([^/#?]+)/i);
  if (!m) throw new Error("GitHub 仓库地址格式不正确");
  return { owner: m[1], repo: m[2].replace(/\.git$/i, "") };
}
const isAutoCheckOn = (all: Record<string, string | null | undefined>) => all.updateAutoCheckEnabled !== "false";
const cancelBody = (res: Response) => { void res.body?.cancel?.().catch(() => {}); };
export async function readBoundedResponseText(res: Response, maxBytes: number): Promise<string> {
  const limit = Math.max(1, Math.floor(maxBytes));
  const contentLen = Number(res.headers?.get?.("content-length") || 0);
  if (Number.isFinite(contentLen) && contentLen > limit) {
    cancelBody(res);
    throw new Error(`响应体超过大小上限（${limit} 字节）`);
  }
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks: Buffer[] = [];
    let received = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          received += value.byteLength;
          if (received > limit) {
            await reader.cancel().catch(() => {});
            throw new Error(`响应体超过大小上限（${limit} 字节）`);
          }
          chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
        }
      }
    } finally {
      reader.releaseLock();
    }
    return Buffer.concat(chunks, received).toString("utf8");
  }
  const text = await res.text();
  if (Buffer.byteLength(text, "utf8") > limit) throw new Error(`响应体超过大小上限（${limit} 字节）`);
  return text;
}
async function readBoundedResponseJson<T>(res: Response, maxBytes = MAX_UPDATE_JSON_BYTES): Promise<T> {
  return JSON.parse(await readBoundedResponseText(res, maxBytes)) as T;
}
const decodeTag = (raw: string) => { try { return decodeURIComponent(raw).trim(); } catch { return raw.trim(); } };
const tagFromUrl = (v: string | null | undefined) => { const m = String(v || "").trim().match(/\/releases\/tag\/([^/?#"'<\s]+)/i); return m?.[1] ? decodeTag(m[1]) : ""; };
const releaseSemver = (r: GithubReleaseInfo) => { const v = normalizeVersion(r.tag_name || ""); return isReleaseSemver(v) ? v : ""; };
const hasAgentAssets = (r?: GithubReleaseInfo | null) => Boolean(Array.isArray(r?.assets) && r!.assets!.some((a) => ["justforward-agent-linux-amd64", "justforward-agent-linux-arm64"].includes(String(a?.name || "").trim())));
const maskSecret = (v: string | null | undefined) => { const s = String(v || "").trim(); return !s ? "" : s.length <= 8 ? `${s.slice(0, 2)}${"*".repeat(Math.max(4, s.length - 2))}` : `${s.slice(0, 4)}${"*".repeat(Math.min(12, Math.max(4, s.length - 8)))}${s.slice(-4)}`; };
const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function githubAcceleratorSettingsFromRecord(all: Record<string, string | null | undefined>) {
  return {
    enabled: all.githubAcceleratorEnabled === "true",
    url: all.githubAcceleratorUrl ?? "",
    panelUpdateEnabled: all.githubAcceleratorPanelUpdateEnabled !== "false",
  };
}
export const effectiveGithubAcceleratorFromRecord = (all: Record<string, string | null | undefined>) => effectiveGithubAccelerator(githubAcceleratorSettingsFromRecord(all));
export const readGithubAccelerator = async () => effectiveGithubAcceleratorFromRecord(await db.getAllSettings());
export const readPanelUpdateAccelerator = async () => panelUpdateGithubAccelerator(githubAcceleratorSettingsFromRecord(await db.getAllSettings()));

async function fetchNoCache(url: string, opts?: { timeoutMs?: number; accept?: string; appendNoCache?: boolean }) {
  const res = await fetch(opts?.appendNoCache === false ? url : `${url}${url.includes("?") ? "&" : "?"}_=${Date.now()}`, { cache: "no-store", signal: AbortSignal.timeout(opts?.timeoutMs ?? 10_000), headers: noCacheHeaders(opts?.accept ? { Accept: opts.accept } : undefined) });
  if (!res.ok) { cancelBody(res); throw new Error(`HTTP 请求失败：${res.status} ${res.statusText}`); }
  return res;
}
async function fetchGithubJson<T>(url: string, accelerator?: GithubAcceleratorConfig | null, accept = "application/vnd.github+json"): Promise<T> {
  let lastError: unknown = null;
  for (const candidate of githubDownloadCandidates(url, accelerator)) {
    const isDirect = candidate === url;
    try {
      return await fetchNoCache(candidate, { timeoutMs: 10_000, accept, appendNoCache: isDirect }).then((r) => readBoundedResponseJson<T>(r, MAX_UPDATE_JSON_BYTES));
    } catch (err) {
      lastError = err;
    }
  }
  throw lastError instanceof Error ? lastError : new Error("GitHub API 请求失败");
}
async function fetchGithubWebRelease(repoUrl: string, accelerator?: GithubAcceleratorConfig | null): Promise<GithubReleaseInfo | null> {
  const { owner, repo } = githubRepoParts(repoUrl), base = `https://github.com/${owner}/${repo}`;
  const mk = (tag: string, published_at?: string, prerelease?: boolean): GithubReleaseInfo => ({ tag_name: tag, html_url: `${base}/releases/tag/${encodeURIComponent(tag)}`, ...(published_at ? { published_at } : {}), ...(prerelease !== undefined ? { prerelease } : {}), draft: false });
  let lastError: unknown = null;
  for (const candidate of githubDownloadCandidates(`${base}/releases/latest`, accelerator)) {
    try {
      const res = await fetch(candidate, { redirect: "manual", cache: "no-store", signal: AbortSignal.timeout(10_000), headers: noCacheHeaders({ Accept: "text/html,application/xhtml+xml" }) });
      const directTag = tagFromUrl(res.headers.get("location")) || (res.ok ? tagFromUrl(res.url) : "");
      if (isReleaseSemver(directTag)) { cancelBody(res); return mk(directTag); }
      if (res.ok) {
        const html = await readBoundedResponseText(res, MAX_UPDATE_HTML_BYTES), esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const canon = html.match(/<link\b[^>]*\brel=["']canonical["'][^>]*\bhref=["']([^"']+)["']/i) || html.match(/<link\b[^>]*\bhref=["']([^"']+)["'][^>]*\brel=["']canonical["']/i);
        if (isReleaseSemver(tagFromUrl(canon?.[1]))) return mk(tagFromUrl(canon?.[1]));
        for (const m of html.matchAll(new RegExp(`/${esc(owner)}/${esc(repo)}/releases/tag/([^"'?#<\\s]+)`, "gi"))) { const t = decodeTag(m[1] || ""); if (isReleaseSemver(t)) return mk(t); }
      } else { cancelBody(res); lastError = new Error(`GitHub Web Release 请求失败：${res.status} ${res.statusText}`); }
    } catch (err) { lastError = err; }
  }
  for (const candidate of githubDownloadCandidates(`${base}/releases.atom`, accelerator)) {
    try {
      const xml = await readBoundedResponseText(await fetchNoCache(candidate, { timeoutMs: 10_000, accept: "application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.8", appendNoCache: false }), MAX_UPDATE_HTML_BYTES);
      if (!/<entry\b/i.test(xml)) throw new Error("返回内容格式不正确");
      let firstPre: GithubReleaseInfo | null = null;
      for (const m of xml.matchAll(/<entry\b[^>]*>([\s\S]*?)<\/entry>/gi)) {
        const body = m[1] || "", tag = tagFromUrl(body.match(/<link\b[^>]*\bhref=["']([^"']*\/releases\/tag\/[^"']+)["']/i)?.[1]) || decodeTag(body.match(/<id>\s*tag:github\.com,\d+:Repository\/\d+\/([^<\s]+)\s*<\/id>/i)?.[1] || "");
        if (!isReleaseSemver(tag)) continue;
        const norm = normalizeVersion(tag), rel = mk(tag, body.match(/<(?:updated|published)>([^<]+)<\/(?:updated|published)>/i)?.[1]?.trim(), norm.includes("-"));
        if (!norm.includes("-")) return rel;
        firstPre ??= rel;
      }
      if (firstPre) return firstPre;
    } catch (err) { lastError = err; }
  }
  if (lastError) throw lastError instanceof Error ? lastError : new Error("GitHub Web Release 请求失败");
  return null;
}
async function fetchReleaseAgentVersion(panelVersion: string, accelerator?: GithubAcceleratorConfig | null, release?: GithubReleaseInfo | null) {
  const norm = normalizeVersion(panelVersion);
  if (!isReleaseSemver(norm) || (release && Array.isArray(release.assets) && !hasAgentAssets(release))) return "";
  if (hasAgentAssets(release)) return norm;
  for (const url of githubDownloadCandidates(`${REPO_URL}/releases/download/v${norm}/justforward-agent-linux-amd64`, accelerator)) {
    let headStatus = 0;
    for (const [method, extra] of [["HEAD", undefined], ["GET", { Range: "bytes=0-0" }]] as const) {
      if (method === "GET" && headStatus === 404) break;
      try { const r = await fetch(url, { method, redirect: "manual", cache: "no-store", signal: AbortSignal.timeout(10_000), headers: noCacheHeaders(extra) }); if (method === "HEAD") headStatus = r.status; cancelBody(r); if (r.status === 200 || r.status === 206 || r.status === 302) return norm; } catch {}
    }
  }
  return "";
}
async function hasGithubReleasePanelOverlay(version: string, accelerator?: GithubAcceleratorConfig | null): Promise<boolean> {
  const norm = normalizeVersion(version);
  if (!isReleaseSemver(norm)) return false;
  const direct = `${REPO_URL}/releases/download/${encodeURIComponent(`v${norm}`)}/SHA256SUMS`;
  for (const candidate of githubDownloadCandidates(direct, accelerator)) {
    try {
      const res = await fetch(candidate, { cache: "no-store", redirect: "follow", signal: AbortSignal.timeout(10_000), headers: noCacheHeaders() });
      if (!res.ok) { cancelBody(res); continue; }
      const text = await readBoundedResponseText(res, MAX_SHA256SUMS_BYTES);
      if (parseSha256SumsAssetHash(text, PANEL_OVERLAY_ASSET_NAME)) return true;
    } catch {}
  }
  return false;
}
export function dockerImageReferenceForVersion(version: string) {
  const clean = (String(process.env.JUSTFORWARD_IMAGE || "").trim() || DEFAULT_DOCKER_IMAGE).replace(/^https?:\/\//i, "").trim().split("@")[0], colon = clean.lastIndexOf(":");
  return `${colon > clean.lastIndexOf("/") ? clean.slice(0, colon) : clean}:v${normalizeVersion(version)}`;
}
async function fetchRegistryJson<T>(url: string, accept: string, scope: string, accelerator?: GithubAcceleratorConfig | null): Promise<T> {
  const headers = noCacheHeaders({ Accept: accept }), opts = (h: Record<string, string>, redirect: RequestRedirect = "manual") => ({ cache: "no-store" as const, redirect, signal: AbortSignal.timeout(15_000), headers: h });
  let authHeader: string | undefined;
  let res = await fetch(url, opts(headers, "manual"));
  if (res.status === 401) {
    const auth = res.headers.get("www-authenticate"), p: Record<string, string> = {};
    if (auth && /^Bearer\s+/i.test(auth)) for (const m of auth.matchAll(/(\w+)="([^"]*)"/g)) p[m[1]] = m[2];
    if (p.realm) {
      cancelBody(res);
      const tokenUrl = new URL(p.realm);
      if (p.service) tokenUrl.searchParams.set("service", p.service);
      tokenUrl.searchParams.set("scope", p.scope || scope);
      const tRes = await fetch(tokenUrl, opts({ "User-Agent": `JustForward/${APP_VERSION}` }, "follow"));
      if (!tRes.ok) { cancelBody(tRes); throw new Error(`Docker 镜像令牌请求失败：${tRes.status} ${tRes.statusText}`); }
      const tData = await readBoundedResponseJson<{ token?: string; access_token?: string }>(tRes, MAX_UPDATE_JSON_BYTES), token = tData.token || tData.access_token;
      if (!token) throw new Error("Docker 镜像令牌为空");
      authHeader = `Bearer ${token}`;
      res = await fetch(url, opts({ ...headers, Authorization: authHeader }, "manual"));
    }
  }
  if (res.status >= 300 && res.status < 400) {
    const loc = res.headers.get("location");
    cancelBody(res);
    if (loc) {
      const prevParsed = new URL(url);
      const nextParsed = new URL(loc, url);
      if (prevParsed.protocol === "https:" && nextParsed.protocol !== "https:") throw new Error(`拒绝从 HTTPS 降级跳转至 ${nextParsed.protocol}`);
      const nextUrl = nextParsed.toString();
      const sameOrigin = nextParsed.origin === prevParsed.origin;
      const redirHeaders = sameOrigin && authHeader ? { ...headers, Authorization: authHeader } : headers;
      const candidates = sameOrigin ? [nextUrl] : githubDownloadCandidates(nextUrl, accelerator);
      let lastErr: unknown = null;
      for (const cand of candidates) {
        try {
          const r = await fetch(cand, opts(redirHeaders, "follow"));
          if (!r.ok) { cancelBody(r); lastErr = new Error(`Docker 镜像信息请求失败：${r.status} ${r.statusText}`); continue; }
          return await readBoundedResponseJson<T>(r, MAX_UPDATE_JSON_BYTES);
        } catch (err) { lastErr = err; }
      }
      throw lastErr instanceof Error ? lastErr : new Error("Docker 镜像跳转信息请求失败");
    }
  }
  if (!res.ok) { cancelBody(res); throw new Error(`Docker 镜像信息请求失败：${res.status} ${res.statusText}`); }
  return readBoundedResponseJson<T>(res, MAX_UPDATE_JSON_BYTES);
}
async function probeDockerImages(expectedVersion: string, accelerator?: GithubAcceleratorConfig | null) {
  const expected = normalizeVersion(expectedVersion), manifestAccept = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
  const candidates = dockerImageCandidatesForVersion(expected, process.env.JUSTFORWARD_IMAGE);
  const usesDefaultGhcr = candidates.some((ref) => ref.toLowerCase().startsWith("ghcr.io/"));
  const effAccel = effectiveGithubAccelerator(accelerator);
  if (usesDefaultGhcr && effAccel.enabled && await hasGithubReleasePanelOverlay(expected, effAccel)) {
    return { ready: true as const, artifactVersion: `v${expected}`, expected };
  }
  let lastMismatch: { imageRef: string; artifactVersion: string | null } | null = null, lastError: any = null;
  for (const imageRef of candidates) {
    try {
      const val = imageRef.replace(/^https?:\/\//i, "").split("@")[0], slash = val.indexOf("/"), registry = slash > 0 ? val.slice(0, slash) : "ghcr.io", rest = slash > 0 ? val.slice(slash + 1) : val;
      const colon = rest.lastIndexOf(":"), hasTag = colon > rest.lastIndexOf("/"), repo = hasTag ? rest.slice(0, colon) : rest, tag = hasTag ? rest.slice(colon + 1) : "latest";
      const scope = `repository:${repo}:pull`, base = `https://${registry}/v2/${repo}`;
      let manifest = await fetchRegistryJson<any>(`${base}/manifests/${encodeURIComponent(tag)}`, manifestAccept, scope, effAccel);
      if (Array.isArray(manifest.manifests)) {
        const pick = manifest.manifests.find((i: any) => i?.platform?.os === "linux" && i?.platform?.architecture === "amd64") || manifest.manifests.find((i: any) => i?.platform?.os === "linux") || manifest.manifests[0];
        if (!pick?.digest) throw new Error("Docker manifest list 中未找到可用镜像 digest");
        manifest = await fetchRegistryJson<any>(`${base}/manifests/${pick.digest}`, manifestAccept, scope, effAccel);
      }
      if (!manifest?.config?.digest) throw new Error("Docker 镜像配置 digest 为空");
      const cfg = await fetchRegistryJson<any>(`${base}/blobs/${manifest.config.digest}`, "application/vnd.oci.image.config.v1+json, application/vnd.docker.container.image.v1+json, application/json", scope, effAccel);
      const labels = cfg?.config?.Labels || cfg?.container_config?.Labels || {}, envVer = (Array.isArray(cfg?.config?.Env) ? cfg.config.Env as string[] : []).find((i) => i.startsWith("JUSTFORWARD_IMAGE_VERSION="))?.split("=").slice(1).join("=");
      const ver = normalizeVersion(labels["org.opencontainers.image.version"] || labels["org.justforward.version"] || labels["io.justforward.version"] || envVer || "") || null, artifactVersion = ver ? `v${ver}` : null;
      if (ver && compareVersions(ver, expected) >= 0) return { ready: true as const, artifactVersion, expected };
      lastMismatch ??= { imageRef, artifactVersion };
    } catch (error: any) { lastError = error; }
  }
  if (usesDefaultGhcr && !effAccel.enabled && await hasGithubReleasePanelOverlay(expected, effAccel)) {
    return { ready: true as const, artifactVersion: `v${expected}`, expected };
  }
  return { ready: false as const, expected, lastMismatch, lastError };
}

const formatImagePending = (p: Extract<Awaited<ReturnType<typeof probeDockerImages>>, { ready: false }>, mode: "check" | "upgrade") => {
  const m = p.lastMismatch, suffix = m ? (m.artifactVersion ? ` 当前仍是 ${m.artifactVersion}` : " 尚未构建完成") : (p.lastError?.message || "未知错误");
  return mode === "check"
    ? (m ? `已发现新版本 v${p.expected}，但 Docker 镜像 ${m.imageRef}${suffix}。` : `已发现新版本 v${p.expected}，但暂时无法确认 Docker 镜像是否构建完成：${suffix}`)
    : (m ? `目标升级版本 v${p.expected} 的 Docker 镜像 ${m.imageRef}${suffix}，请稍后重试。` : `暂时无法确认目标升级版本 v${p.expected} 的 Docker 镜像是否构建完成：${suffix}`);
};

function makeUpdateInfo(latestVersion: string | null | undefined, source: UpdateInfo["source"], checkedAt: string, releaseUrl?: string | null, publishedAt?: string | null, latestAgentVersion?: string | null): UpdateInfo {
  const nLatest = normalizeVersion(latestVersion || ""), nAgent = normalizeVersion(latestAgentVersion || ""), validAgent = isReleaseSemver(nAgent);
  return {
    currentVersion: APP_VERSION, latestVersion: latestVersion || null, hasUpdate: isReleaseSemver(nLatest) && isReleaseSemver(APP_VERSION) && compareVersions(nLatest, APP_VERSION) > 0,
    currentAgentVersion: AGENT_VERSION, latestAgentVersion: validAgent ? nAgent : null, hasAgentUpdate: validAgent && isReleaseSemver(AGENT_VERSION) && compareVersions(nAgent, AGENT_VERSION) > 0,
    releaseUrl: releaseUrl || (latestVersion ? `${REPO_URL}/releases/tag/${latestVersion}` : null), source, publishedAt: publishedAt || null, checkedAt,
  };
}

async function fetchLatestUpdateInfo(): Promise<UpdateInfo> {
  const checkedAt = new Date().toISOString(), { owner, repo } = githubRepoParts(REPO_URL), api = `https://api.github.com/repos/${owner}/${repo}`;
  const accelerator = await readPanelUpdateAccelerator(), errors: string[] = [];
  const finalize = async (info: UpdateInfo, release?: GithubReleaseInfo | null): Promise<UpdateInfo> => {
    let out = info;
    if (!out.latestAgentVersion && out.latestVersion) {
      try {
        const norm = normalizeVersion(await fetchReleaseAgentVersion(out.latestVersion, accelerator, release) || ""), valid = isReleaseSemver(norm);
        out = { ...out, latestAgentVersion: valid ? norm : null, hasAgentUpdate: valid && isReleaseSemver(AGENT_VERSION) && compareVersions(norm, AGENT_VERSION) > 0 };
      } catch {}
    }
    if (!out.latestVersion || !out.hasUpdate) return { ...out, deployable: out.hasUpdate || undefined };
    const probe = await probeDockerImages(out.latestVersion, accelerator);
    return probe.ready ? { ...out, deployable: true, artifactVersion: probe.artifactVersion, pendingReason: null }
      : { ...out, deployable: false, artifactVersion: probe.lastMismatch?.artifactVersion ?? null, pendingReason: formatImagePending(probe, "check") };
  };
  const tryRel = async (fn: () => Promise<GithubReleaseInfo | null | undefined>, fallbackErr: string) => {
    try {
      const rel = await fn(), semver = rel && !rel.draft ? releaseSemver(rel) : "";
      if (!rel || !semver) return null;
      const tag = rel.tag_name || `v${semver}`, defUrl = `${REPO_URL}/releases/tag/${encodeURIComponent(tag)}`;
      return { info: makeUpdateInfo(tag, "release", checkedAt, rel.html_url || defUrl, rel.published_at || null, hasAgentAssets(rel) ? semver : null), rel };
    } catch (err: any) { errors.push(err?.message || fallbackErr); return null; }
  };
  const attempts = [
    () => tryRel(() => fetchGithubJson<GithubReleaseInfo>(`${api}/releases/latest`, accelerator), "GitHub Release 检查失败"),
    () => tryRel(() => fetchGithubWebRelease(REPO_URL, accelerator), "GitHub Web Release 检查失败"),
    () => tryRel(async () => { const l = await fetchGithubJson<GithubReleaseInfo[]>(`${api}/releases?per_page=15`, accelerator); return Array.isArray(l) ? l.find((i) => !i?.draft && !!releaseSemver(i)) : null; }, "GitHub Releases 列表检查失败"),
  ];
  for (const attempt of attempts) { const c = await attempt(); if (c) return finalize(c.info, c.rel); }
  try {
    const tags = await fetchGithubJson<Array<{ name?: string }>>(`${api}/tags?per_page=50`, accelerator);
    const tagVer = (Array.isArray(tags) ? tags.map((t) => t.name).filter((n): n is string => !!n && isReleaseSemver(n)).sort((a, b) => compareVersions(b, a)) : [])[0] || null;
    if (tagVer) return finalize(makeUpdateInfo(tagVer, "tag", checkedAt, null, null, null), null);
  } catch (err: any) { errors.push(err?.message || "GitHub Tag 检查失败"); }
  return { ...makeUpdateInfo(null, null, checkedAt), error: errors[0] || "检查更新失败" };
}

export async function checkPanelUpdateTask(force = false): Promise<UpdateInfo> {
  if (!force && !isAutoCheckOn({ updateAutoCheckEnabled: await db.getSetting("updateAutoCheckEnabled") })) return lastUpdateInfo || makeUpdateInfo(null, null, new Date().toISOString());
  if (!force && lastUpdateInfo && performance.now() - lastUpdateCheckedAtMono < ADMIN_VISIT_CHECK_INTERVAL_MS) return lastUpdateInfo;
  if (!force && updateCheckInFlight) return updateCheckInFlight;
  console.info(`[Update] Checking latest version${force ? " (force)" : ""}`);
  const tracked = fetchLatestUpdateInfo().then((info) => { lastUpdateInfo = info; lastUpdateCheckedAtMono = performance.now(); return info; }).finally(() => { if (updateCheckInFlight === tracked) updateCheckInFlight = null; });
  return (updateCheckInFlight = tracked);
}

const appendUpgradeLog = (line: string) => { const t = line.trimEnd(); if (!t) return; upgradeJob.logs.push(t); if (upgradeJob.logs.length > 300) upgradeJob.logs = upgradeJob.logs.slice(-300); };
const failUpgrade = (error: string, logLine: string) => {
  upgradeJob.status = "error"; upgradeJob.error = error; upgradeJob.finishedAt = new Date().toISOString();
  appendUpgradeLog(logLine); appendUpgradeLog("[JustForward] Automatic upgrade failed. Run the Docker Compose upgrade command in your deployment directory:"); appendUpgradeLog(`[JustForward] ${buildDockerComposePanelCommand({ targetVersion: upgradeJob.targetVersion })}`);
};
export function normalizeUpgradeCommand(command: string) {
  const t = command.trim();
  return !t || /^(?:bash|sh|\/bin\/bash|\/usr\/bin\/bash|\/bin\/sh|\/usr\/bin\/sh)\s+/i.test(t) ? t : /^(?:"[^"]+\.sh"|'[^']+\.sh'|\S+\.sh)(?:\s+.*)?$/i.test(t) ? `/bin/bash ${t}` : t;
}

export async function startPanelUpgradeTask(targetVersionInput?: string | null): Promise<{ success: boolean; targetVersion: string; pendingReason?: string }> {
  return withKeyedTaskLock("panel-upgrade-start", async () => {
    const command = normalizeUpgradeCommand(ENV.upgradeCommand), useDocker = !command && canRunDockerSelfUpgrade();
    if (!command && !useDocker) throw new Error("当前环境未启用自动升级能力，请手动拉取新版本后重启服务");
    if (upgradeJob.status === "running") throw new Error("已有升级任务正在执行");
    const reqVer = String(targetVersionInput || "").trim();
    let update = await fetchLatestUpdateInfo();
    if (update.error && lastUpdateInfo) update = lastUpdateInfo;
    else lastUpdateCheckedAtMono = performance.now();
    lastUpdateInfo = update;
    const targetVersion = update.latestVersion && (!reqVer || compareVersions(update.latestVersion, reqVer) >= 0) ? update.latestVersion : reqVer;
    if (!targetVersion) throw new Error("No upgrade target version found");
    if (isReleaseSemver(APP_VERSION) && compareVersions(targetVersion, APP_VERSION) <= 0) throw new Error("Already on the latest version");
    const waitAssets = (reason: string) => {
      const now = new Date().toISOString();
      upgradeJob = { status: "waiting_assets", mode: "upgrade", startedAt: now, finishedAt: now, targetVersion, error: reason, logs: [`[JustForward] Current version v${APP_VERSION}`, `[JustForward] Selected target ${targetVersion}`, "[JustForward] Release assets are still building.", `[JustForward] ${reason}`] };
      return { success: false, targetVersion, pendingReason: reason };
    };
    if (update.latestVersion && isReleaseSemver(APP_VERSION) && compareVersions(update.latestVersion, APP_VERSION) > 0 && !update.hasUpdate) return waitAssets(update.pendingReason || "新版本发布资产尚未构建完成，请稍后重试。");
    const accelerator = await readPanelUpdateAccelerator();
    const probe = await probeDockerImages(targetVersion, accelerator);
    if (!probe.ready) return waitAssets(formatImagePending(probe, "upgrade"));
    console.info(`[Upgrade] Starting panel upgrade current=v${APP_VERSION} target=${targetVersion} mode=${useDocker ? "docker-overlay" : "command"} accelerator=${accelerator.enabled}`);
    upgradeJob = { status: "running", mode: "upgrade", startedAt: new Date().toISOString(), finishedAt: null, targetVersion, error: null, logs: [`[JustForward] Current version v${APP_VERSION}`, `[JustForward] Selected upgrade target ${targetVersion}`, `[JustForward] Starting panel upgrade to ${targetVersion}`] };
    if (useDocker) {
      const candidates = dockerImageCandidatesForVersion(targetVersion, process.env.JUSTFORWARD_IMAGE);
      void (async () => {
        let lastErr: unknown = null;
        for (let i = 0; i < candidates.length; i++) {
          try { await installDockerPanelOverlayFromRegistry({ targetVersion, imageRef: candidates[i], repoUrl: REPO_URL, accelerator, onLog: appendUpgradeLog }); lastErr = null; break; }
          catch (err) { lastErr = err; if (i + 1 < candidates.length) appendUpgradeLog(`[JustForward] Pull from ${candidates[i]} failed (${errMsg(err)}); falling back to ${candidates[i + 1]}`); }
        }
        if (lastErr) throw lastErr;
      })().then(() => {
        upgradeJob.status = "success"; upgradeJob.finishedAt = new Date().toISOString();
        appendUpgradeLog("[JustForward] Panel upgrade completed. Restarting container into the new version.");
        setTimeout(() => { try { process.kill(process.pid, "SIGTERM"); } catch { process.exit(0); } }, 800).unref?.();
      }).catch((err) => failUpgrade(errMsg(err), `[JustForward] Upgrade failed: ${errMsg(err)}`));
      return { success: true, targetVersion };
    }
    const child = spawn(command, {
      shell: true, cwd: process.cwd(), windowsHide: true,
      env: { ...process.env, JUSTFORWARD_TARGET_VERSION: targetVersion, JUSTFORWARD_CURRENT_VERSION: APP_VERSION, JUSTFORWARD_REPO_URL: REPO_URL, ...(accelerator.enabled ? { JUSTFORWARD_GITHUB_ACCELERATOR_ENABLED: "true", JUSTFORWARD_GITHUB_ACCELERATOR_URL: accelerator.url } : {}) },
    });
    child.stdout?.on("data", (c) => appendUpgradeLog(String(c))); child.stderr?.on("data", (c) => appendUpgradeLog(String(c)));
    child.on("error", (err) => failUpgrade(`${err.message}. Please run 'docker compose pull && docker compose up -d' manually.`, `[JustForward] Upgrade command failed to start: ${err.message}`));
    child.on("close", (code) => {
      upgradeJob.finishedAt = new Date().toISOString();
      if (code === 0) { upgradeJob.status = "success"; appendUpgradeLog("[JustForward] Panel upgrade command completed. The service may be restarting."); }
      else if (code === 12) { const reason = `v${normalizeVersion(targetVersion)} 的发布资产仍在构建或上传中，请稍后重新检查更新。`; upgradeJob.status = "waiting_assets"; upgradeJob.error = reason; appendUpgradeLog(`[JustForward] ${reason}`); }
      else failUpgrade(`Upgrade command exited with code ${code}. Please run 'docker compose pull && docker compose up -d' manually.`, `[JustForward] Upgrade failed, exit code: ${code}`);
    });
    return { success: true, targetVersion };
  });
}

const getDeploymentInfo = () => ({ docker: isDockerRuntime(), dockerSocket: fs.existsSync("/var/run/docker.sock"), manualUpgradeCommand: buildDockerComposePanelCommand() });
const parseJsonObj = (v: string | null | undefined) => { if (!v) return null; try { return JSON.parse(v) as Record<string, unknown>; } catch { return null; } };
const normalizePort = (v: unknown) => { const p = Math.floor(Number(v)); if (!Number.isFinite(p) || p < 1 || p > 65535) throw new Error("端口必须是 1-65535 的数字"); return p; };
const webPortConfigPath = () => ENV.portConfigPath.trim() || path.resolve(process.cwd(), ".env");
const isTcpPortAvailable = (port: number) => new Promise<boolean>((resolve) => { const s = net.createServer(); s.once("error", () => resolve(false)); s.listen(port, "0.0.0.0", () => s.close(() => resolve(true))); });

async function updateEnvFileValue(filePath: string, key: string, value: string | null) {
  const lines = (await fs.promises.readFile(filePath, "utf8").catch(() => ""))?.split(/\r?\n/) || [];
  let replaced = false;
  const next = value === null ? lines.filter((l) => !l.startsWith(`${key}=`)) : lines.map((l) => (l.startsWith(`${key}=`) ? (replaced = true, `${key}=${value}`) : l));
  if (value !== null && !replaced) next.push(`${key}=${value}`);
  const content = next.filter((l, i) => l || i < next.length - 1).join("\n");
  await fs.promises.writeFile(filePath, content ? `${content}\n` : "", "utf8");
}
const buildMemberSettings = (all: Record<string, string | null>) => {
  const captcha = resolveAuthCaptchaConfig(all), siteName = all.siteTitle || "JustForward";
  return { repoUrl: REPO_URL, version: APP_VERSION, agentVersion: AGENT_VERSION, siteName, siteTitle: siteName, siteLogoDataUrl: all.siteLogoDataUrl || "", authCaptcha: toPublicAuthCaptchaConfig(captcha), authCaptchaEnabled: captcha.enabled, authCaptchaMode: captcha.mode, authCaptchaProvider: captcha.provider, authTurnstileSiteKey: captcha.turnstileSiteKey, forwardProtocols: normalizeForwardProtocolSettings(parseJsonObj(all.forwardProtocols)), agentEncryption: "aes-256-ctr+hmac-sha256" };
};
const buildAdminSettings = (all: Record<string, string | null>, req?: Request) => {
  const captcha = resolveAuthCaptchaConfig(all), deploy = getDeploymentInfo(), dbType = all.databaseType || (all.postgresqlConfigured === "true" ? "postgresql" : all.mysqlConfigured === "true" ? "mysql" : "sqlite");
  return {
    ...buildMemberSettings(all), panelPublicUrl: all.panelPublicUrl ?? "", webPort: getPublicWebPort(req), webPortManagement: getWebPortManagement({ req }),
    backendPort: getPublicBackendPort(), backendPortManagement: getBackendPortManagement({ req }), authTurnstileSecretKeyConfigured: Boolean(captcha.turnstileSecretKey),
    authTurnstileSecretKeyMasked: maskSecret(captcha.turnstileSecretKey), allowPrivateRuleTargets: all.allowPrivateRuleTargets === "true", sequentialPortAllocation: true, updateAutoCheckEnabled: isAutoCheckOn(all),
    githubAccelerator: githubAcceleratorSettingsFromRecord(all),
    database: { type: dbType, configured: all.databaseConfigured === "true" || all.mysqlConfigured === "true" || all.postgresqlConfigured === "true", mysqlHost: all.mysqlHost ?? "", mysqlDatabase: all.mysqlDatabase ?? "", postgresqlHost: all.postgresqlHost ?? "", postgresqlDatabase: all.postgresqlDatabase ?? "", sqlitePath: all.sqlitePath ?? "" },
    mysql: { configured: all.mysqlConfigured === "true", host: all.mysqlHost ?? "", database: all.mysqlDatabase ?? "" },
    postgresql: { configured: all.postgresqlConfigured === "true", host: all.postgresqlHost ?? "", database: all.postgresqlDatabase ?? "" },
    upgrade: { enabled: !!ENV.upgradeCommand.trim(), docker: deploy.docker, dockerSocket: deploy.dockerSocket, commandConfigured: !!ENV.upgradeCommand.trim(), manualUpgradeCommand: deploy.manualUpgradeCommand, autoCheckEnabled: isAutoCheckOn(all) },
  };
};
export const systemRouter = router({
  health: publicProcedure.query(() => ({ status: "ok", timestamp: new Date().toISOString() })),
  publicInfo: publicProcedure.query(async () => { const all = await db.getAllSettings(); return { siteName: all.siteTitle || "JustForward", siteLogoDataUrl: all.siteLogoDataUrl || "", authCaptcha: toPublicAuthCaptchaConfig(resolveAuthCaptchaConfig(all)) }; }),
  getSettings: protectedProcedure.query(async ({ ctx }) => { const all = await db.getAllSettings(); return ctx.user.role === "admin" ? buildAdminSettings(all, ctx.req) : buildMemberSettings(all); }),
  adminSettings: adminProcedure.query(async ({ ctx }) => buildAdminSettings(await db.getAllSettings(), ctx.req)),
  updateSettings: adminProcedure.input(z.object({
    panelPublicUrl: z.string().max(256).optional(), siteTitle: z.string().trim().max(64).optional(), siteLogoDataUrl: z.string().max(150 * 1024).optional(),
    authCaptchaEnabled: z.boolean().optional(), authCaptchaProvider: z.enum(AUTH_CAPTCHA_PROVIDERS).optional(), authTurnstileSiteKey: z.string().trim().max(256).optional(),
    authTurnstileSecretKey: z.string().trim().max(256).optional(), clearAuthTurnstileSecretKey: z.boolean().optional(), updateAutoCheckEnabled: z.boolean().optional(),
    allowPrivateRuleTargets: z.boolean().optional(), sequentialPortAllocation: z.boolean().optional(), forwardProtocols: forwardProtocolSettingsSchema.optional(),
    githubAccelerator: z.object({ enabled: z.boolean().optional(), url: z.string().trim().max(256).optional(), panelUpdateEnabled: z.boolean().optional() }).optional(),
  })).mutation(async ({ input }) => {
    let panelUrlRollout: PanelUrlRolloutSummary | undefined;
    if (input.panelPublicUrl !== undefined) {
      const v = input.panelPublicUrl.trim(), norm = v ? normalizePanelUrl(v) : "";
      if (v && !/^https?:\/\//i.test(v)) throw new Error("面板后端地址必须以 http:// 或 https:// 开头");
      if (v && !norm) throw new Error("Agent 连接地址格式无效，请填写不包含账号、查询参数或锚点的 http:// 或 https:// 地址");
      const prev = await getConfiguredPanelUrl();
      await db.setSetting("panelPublicUrl", norm || null);
      console.info(`[Settings] panelPublicUrl ${norm ? "updated" : "cleared"}`);
      if (norm && norm !== prev) panelUrlRollout = await startPanelUrlRollout({ targetPanelUrl: norm, previousPanelUrl: prev });
      else if (!norm) clearPanelUrlRollout();
    }
    if (input.siteLogoDataUrl !== undefined && !isValidBrandLogoValue(input.siteLogoDataUrl.trim())) throw new Error("Logo 格式不支持或超过 100KB");
    for (const [k, label] of [["siteTitle", "site title"], ["siteLogoDataUrl", "site logo"], ["authTurnstileSiteKey", "turnstile site key"]] as const) if (input[k] !== undefined) { const v = input[k]!.trim(); await db.setSetting(k, v || null); console.info(`[Settings] ${label} ${v ? "updated" : "cleared"}`); }
    for (const [k, label] of [["authCaptchaEnabled", "authentication captcha"], ["updateAutoCheckEnabled", "update auto check"], ["allowPrivateRuleTargets", "allowPrivateRuleTargets"]] as const) if (input[k] !== undefined) { await db.setSetting(k, input[k] ? "true" : "false"); console.info(`[Settings] ${label}${k === "allowPrivateRuleTargets" ? `=${input[k]}` : input[k] ? " enabled" : " disabled"}`); }
    if (input.authCaptchaProvider !== undefined) { await db.setSetting("authCaptchaProvider", input.authCaptchaProvider); console.info(`[Settings] authentication captcha provider=${input.authCaptchaProvider}`); }
    if (input.clearAuthTurnstileSecretKey) { await db.setSetting("authTurnstileSecretKey", null); console.info("[Settings] turnstile secret key cleared"); }
    else if (input.authTurnstileSecretKey?.trim()) { await db.setSetting("authTurnstileSecretKey", input.authTurnstileSecretKey.trim()); console.info("[Settings] turnstile secret key updated"); }
    if (input.forwardProtocols !== undefined) {
      await withKeyedTaskLock("system-settings:forwardProtocols", async () => db.setSetting("forwardProtocols", JSON.stringify(normalizeForwardProtocolSettings({ ...normalizeForwardProtocolSettings(parseJsonObj(await db.getSetting("forwardProtocols"))), ...Object.fromEntries(Object.entries(input.forwardProtocols!).filter(([, v]) => v !== undefined)) }))));
      for (const host of await db.getHosts() as any[]) pushAgentRefresh(host.id, "forward-protocol-settings-updated");
      console.info("[Settings] forward protocol switches updated");
    }
    if (input.githubAccelerator) {
      const next: Record<string, string | null> = {};
      if (input.githubAccelerator.enabled !== undefined) next.githubAcceleratorEnabled = input.githubAccelerator.enabled ? "true" : "false";
      if (input.githubAccelerator.url !== undefined) {
        const rawUrl = input.githubAccelerator.url.trim(), normalizedUrl = normalizeGithubAcceleratorUrl(rawUrl);
        if (rawUrl && /\/https?:\/?/i.test(rawUrl.replace(/^https?:\/\//i, ""))) {
          throw new Error("GitHub 加速地址请填写加速站根地址（例如 https://mirror.example.com），不要附带完整 GitHub 链接");
        }
        if (rawUrl && !normalizedUrl) throw new Error("GitHub 加速地址必须是 HTTP(S) 基础地址，且不能包含查询参数或锚点");
        next.githubAcceleratorUrl = normalizedUrl || null;
      }
      if (input.githubAccelerator.panelUpdateEnabled !== undefined) next.githubAcceleratorPanelUpdateEnabled = input.githubAccelerator.panelUpdateEnabled ? "true" : "false";
      await db.setSettings(next);
      lastUpdateInfo = null;
      updateCheckInFlight = null;
      console.info("[Settings] GitHub accelerator settings updated");
    }
    return { success: true, ...(panelUrlRollout ? { panelUrlRollout } : {}) };
  }),
  updateWebPort: adminProcedure.input(z.object({ port: z.number().int().min(1).max(65535), confirmed: z.literal(true) })).mutation(async ({ input }) => {
    if (!canManageListenPorts()) throw new Error(isDockerRuntime() ? "Docker 部署的 Web 端口由宿主机 docker-compose.yml 的 ports 映射管理（容器内固定 54321），面板内不支持修改。" : "当前环境不支持在后台修改 Web 端口，请在服务环境变量或启动脚本中修改。");
    const port = normalizePort(input.port), cur = normalizePort(ENV.port || 54321);
    if (port === cur) return { success: true, port, restartScheduled: false };
    if (getActiveDedicatedBackendPort() === port) throw new Error(`端口 ${port} 当前正作为独立面板后端监听端口运行，如需共用同一端口请先清空后端监听端口`);
    if (!(await isTcpPortAvailable(port))) throw new Error(`端口 ${port} 已被占用，请更换端口`);
    await updateEnvFileValue(webPortConfigPath(), "PORT", String(port)); await db.setSetting("webPort", String(port));
    console.info(`[Settings] web port updated ${cur} -> ${port}; scheduling service restart`);
    setTimeout(() => { console.info("[Settings] exiting process for service restart after web port change"); process.exit(0); }, 800).unref?.();
    return { success: true, port, restartScheduled: true };
  }),
  updateBackendPort: adminProcedure.input(z.object({ port: z.number().int().min(1).max(65535).nullable() })).mutation(async ({ input }) => {
    if (!canManageListenPorts()) throw new Error(isDockerRuntime() ? "Docker 部署的后端端口由宿主机 docker-compose.yml 的 ports 映射管理（容器内固定 Web 54321 / Agent 专用 54322），面板内不支持修改。" : "当前环境不支持在后台修改后端监听端口，请在服务环境变量或启动脚本中修改。");
    const nextPort = input.port === null ? null : normalizePort(input.port), result = await syncBackendListener(nextPort);
    await updateEnvFileValue(webPortConfigPath(), "BACKEND_PORT", nextPort ? String(nextPort) : null); await db.setSetting("backendPort", nextPort ? String(nextPort) : null);
    console.info(`[Settings] backend port updated -> ${nextPort ? String(nextPort) : "shared"} (sharedWithWebPort=${result.sharedWithWebPort})`);
    return { success: true, port: result.configuredPort, sharedWithWebPort: result.sharedWithWebPort };
  }),
  panelUrlRolloutStatus: adminProcedure.query(() => getPanelUrlRolloutStatus()),
  triggerPanelUrlRollout: adminProcedure.mutation(async () => {
    const configured = await getConfiguredPanelUrl();
    if (!configured) throw new TRPCError({ code: "BAD_REQUEST", message: "请先保存有效的 Agent 连接地址" });
    return startPanelUrlRollout({ targetPanelUrl: configured, previousPanelUrl: configured });
  }),
  dismissPanelUrlRolloutAlert: adminProcedure.input(z.object({ rolloutId: z.string().min(1).max(128).optional() }).optional()).mutation(({ input }) => dismissPanelUrlRolloutAlert(input?.rolloutId)),
  backupSummary: adminProcedure.query(() => getPanelDataSummary()),
  exportPanelBackup: adminProcedure.input(z.object({ password: z.string().max(256).optional().default("") }).optional().default({ password: "" })).mutation(async ({ input }) => {
    const password = String(input?.password || "");
    if (password && password.length < 8) throw new Error("备份密码至少需要 8 位");
    const snapshot = await exportMigrationSnapshot((await db.getAllSettings()).panelPublicUrl || undefined, { dataScope: "essential" });
    const pruned = pruneMigrationSnapshotForPanelBackup(snapshot), backup = createPanelBackupEnvelope(pruned, password), ts = new Date(snapshot.exportedAt).toISOString().slice(0, 19).replace(/[:T]/g, "-");
    console.info(`[Backup] Exported panel backup encrypted=${backup.encrypted} users=${pruned.tables.users?.length || 0} hosts=${pruned.tables.hosts?.length || 0}`);
    return { filename: `justforward-backup-v${APP_VERSION}-${ts}.jfbak`, mimeType: "application/json;charset=utf-8", content: JSON.stringify(backup, null, 2), encrypted: backup.encrypted, summary: summarizeMigrationSnapshot(pruned) };
  }),
  importPanelBackup: adminProcedure.input(z.object({ content: z.string().min(1, "请选择备份文件").max(50 * 1024 * 1024, "备份文件过大"), password: z.string().max(256).optional().default(""), targetPanelUrl: z.string().trim().max(256).optional(), confirmed: z.literal(true) })).mutation(({ input }) => withKeyedTaskLock("panel-backup-import", async () => {
    let snapshot;
    try { snapshot = decryptMigrationSnapshotBackup(input.content, input.password); } catch (err) { throw new TRPCError({ code: "BAD_REQUEST", message: err instanceof Error ? err.message : "备份文件解析失败" }); }
    const fp = crypto.createHash("sha256").update(input.content, "utf8").digest("hex");
    const [prevFp, prevRaw] = await Promise.all([db.getSetting("lastPanelBackupImportFingerprint"), db.getSetting("lastPanelBackupImportResult")]);
    if (prevFp === fp && prevRaw) { try { const prev = JSON.parse(prevRaw); if (prev?.success === true) { console.warn(`[Backup] Ignored duplicate backup import fingerprint=${fp.slice(0, 12)}`); return { ...prev, alreadyImported: true }; } } catch {} }
    const importedHostIds = new Set<number>();
    const result = await importMigrationSnapshot(snapshot, { targetPanelUrl: input.targetPanelUrl || undefined, onImportedIds: (ids) => Object.values(ids.hosts || {}).forEach((id) => { const n = Number(id); if (Number.isInteger(n) && n > 0) importedHostIds.add(n); }) });
    invalidateAgentAuthTokenCandidates(); clearAllHostOccupiedPorts(); clearLinkAccessScopeCache(); displayQueries.invalidate(); dashboardSummaries.clear(); operationsSummaries.clear();
    let reachedHosts = 0;
    for (const hid of importedHostIds) { invalidateAgentDesiredStateCache(hid); requestHostTcping(hid); if (pushAgentRefresh(hid, "backup-restored-validation", { urgent: true })) reachedHosts += 1; }
    result.agentValidation = { requestedHosts: importedHostIds.size, reachedHosts, pendingHosts: Math.max(0, importedHostIds.size - reachedHosts) };
    try { await db.setSetting("lastPanelBackupImportResult", JSON.stringify(result)); await db.setSetting("lastPanelBackupImportFingerprint", fp); }
    catch (err) { const msg = `备份防重复标记保存失败：${errMsg(err)}`; result.partial = true; result.warnings.push(msg); console.warn(`[Backup] ${msg}`); }
    console.info(`[Backup] Imported panel backup mode=${result.mode} hosts=${result.hostCount} inserted=${result.insertedRows} reused=${result.reusedRows} skipped=${result.skippedRows} partial=${result.partial}`);
    return result;
  })),
  databaseSwitchStatus: adminProcedure.query(() => getDatabaseSwitchStatus()),
  testDatabaseSwitchTarget: adminProcedure.input(databaseConfigInput).mutation(({ input }) => testDatabaseSwitchTarget(input as DatabaseConfig)),
  startDatabaseSwitch: adminProcedure.input(z.object({ target: databaseConfigInput, confirmed: z.literal(true) })).mutation(({ input }) => startDatabaseSwitch(input.target as DatabaseConfig)),
  databaseSwitchJob: adminProcedure.input(z.object({ jobId: z.string().min(1) })).query(({ input }) => getDatabaseSwitchJob(input.jobId)),
  checkUpdate: adminProcedure.input(z.object({ force: z.boolean().optional() }).optional()).query(({ input }) => checkPanelUpdateTask(!!input?.force)),
  upgradeStatus: adminProcedure.query(async () => {
    const all = await db.getAllSettings();
    return { currentVersion: APP_VERSION, currentAgentVersion: AGENT_VERSION, repoUrl: REPO_URL, update: lastUpdateInfo, job: upgradeJob, upgradeEnabled: Boolean(ENV.upgradeCommand.trim()) || canRunDockerSelfUpgrade(), autoCheckEnabled: isAutoCheckOn(all), githubAccelerator: githubAcceleratorSettingsFromRecord(all), ...getDeploymentInfo() };
  }),
  panelLogs: adminProcedure.input(logPageInputSchema.optional()).query(async ({ input }) => ({ ...(await getPanelLogPage({ level: input?.level || "all", limit: input?.limit, offset: input?.offset, all: input?.all })), checkedAt: new Date().toISOString() })),
  exportPanelLogs: adminProcedure.input(z.object({ level: panelLogLevelSchema.default("all") }).optional()).mutation(async ({ input }) => {
    const level = input?.level || "all", exp = await formatPanelLogsForExport(level, { "App Version": APP_VERSION, "Agent Version": AGENT_VERSION, "Repository": REPO_URL });
    console.info(`[PanelLogs] Exported panel logs level=${level} count=${exp.count}`);
    return { filename: `justforward-panel-logs-${level}-${exp.generatedAt.replace(/[:.]/g, "-")}.txt`, mimeType: "text/plain;charset=utf-8", content: exp.content, count: exp.count };
  }),
  clearPanelLogs: adminProcedure.mutation(async () => { await clearPanelLogs(); console.info("[PanelLogs] Cleared panel logs"); return { success: true }; }),
  startUpgrade: adminProcedure.input(z.object({ targetVersion: z.string().min(1).max(64).optional() }).optional()).mutation(({ input }) => startPanelUpgradeTask(input?.targetVersion)),
});
