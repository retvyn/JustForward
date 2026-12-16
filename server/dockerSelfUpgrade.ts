import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { APP_VERSION, isReleaseSemver } from "../shared/versions";
import {
  applyGithubAccelerator,
  effectiveGithubAccelerator,
  GITHUB_REPO_URL,
  githubDownloadCandidates,
  PANEL_OVERLAY_ASSET_NAME,
  type GithubAcceleratorConfig,
} from "../shared/githubAccelerator";
import { isDockerRuntime } from "./backendListener";

export const DEFAULT_PANEL_RUNTIME_ROOT = "/data/.panel-runtime";
const MAX_LAYER_BYTES = 40 * 1024 * 1024;
const MAX_TAR_ENTRIES = 10_000;
const MAX_TIMER_DELAY_MS = 2_147_483_647;
const MAX_SHA256SUMS_BYTES = 1_048_576;
const DEFAULT_CONNECT_TIMEOUT_MS = 30_000;
const DEFAULT_STALL_TIMEOUT_MS = 45_000;
const DEFAULT_MAX_TOTAL_MS = 10 * 60_000;
const REQUIRED_FILES = ["dist/index.js", "dist/reset-admin-password.js", "dist/migrate-legacy.js", "client/dist/index.html", "package.json"] as const;

export type OciManifestLayer = { mediaType?: string; size?: number; digest: string };
export type OciImageConfig = { config?: { Labels?: Record<string, string>; Env?: string[] }; container_config?: { Labels?: Record<string, string> }; history?: Array<{ created_by?: string; empty_layer?: boolean }> };
export type InstalledOverlayState = {
  version: string;
  agentVersion: string;
  releaseDir: string;
  imageRef: string;
  manifestDigest: string;
  installedAt: string;
  previousVersion?: string;
  previousAgentVersion?: string;
  previousReleaseDir?: string;
};

const cfgDir = () => String(process.env.JUSTFORWARD_PANEL_RUNTIME_DIR || "").trim();
export const getPanelRuntimeRoot = () => cfgDir() || DEFAULT_PANEL_RUNTIME_ROOT;
export const canRunDockerSelfUpgrade = () => isDockerRuntime() || Boolean(cfgDir());
const normVer = (v: string | null | undefined) => String(v || "").trim().replace(/^v/i, "");
const sha256 = (b: Buffer) => `sha256:${crypto.createHash("sha256").update(b).digest("hex")}`;

function parseRef(image: string) {
  const t = image.trim(), v = t.replace(/^https?:\/\//i, "").split("@")[0], slash = v.indexOf("/"), rest = slash > 0 ? v.slice(slash + 1) : v;
  const colon = rest.lastIndexOf(":"), hasTag = colon > rest.lastIndexOf("/");
  return { protocol: /^http:\/\//i.test(t) ? "http" : "https", registry: slash > 0 ? v.slice(0, slash) : "ghcr.io", repository: hasTag ? rest.slice(0, colon) : rest, tag: hasTag ? rest.slice(colon + 1) : "latest" };
}

const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e));

export async function fetchBufferWithStallTimeout(
  url: string | URL,
  opts: {
    headers?: Record<string, string>;
    redirect?: RequestRedirect;
    fetchImpl?: typeof fetch;
    connectTimeoutMs?: number;
    stallTimeoutMs?: number;
    maxTotalMs?: number;
    maxBytes?: number;
  } = {},
): Promise<{ status: number; statusText: string; headers: Headers; body: Buffer }> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const clampMs = (v: number | undefined, fb: number, min = 10) => {
    const n = Number(v);
    return Number.isFinite(n) ? Math.min(MAX_TIMER_DELAY_MS, Math.max(min, Math.floor(n))) : fb;
  };
  const connectTimeoutMs = clampMs(opts.connectTimeoutMs, DEFAULT_CONNECT_TIMEOUT_MS);
  const stallTimeoutMs = clampMs(opts.stallTimeoutMs, DEFAULT_STALL_TIMEOUT_MS);
  const maxTotalMs = Math.max(stallTimeoutMs, clampMs(opts.maxTotalMs, DEFAULT_MAX_TOTAL_MS, stallTimeoutMs));
  const rawMaxBytes = Number(opts.maxBytes);
  const maxBytes = Number.isFinite(rawMaxBytes) && rawMaxBytes >= 1 ? Math.floor(rawMaxBytes) : MAX_LAYER_BYTES;
  const controller = new AbortController();
  const abortState: { reason: "connect" | "stall" | "total" | "size" | null } = { reason: null };
  let finished = false;
  let connectTimer: ReturnType<typeof setTimeout> | null = null;
  let stallTimer: ReturnType<typeof setTimeout> | null = null;
  let totalTimer: ReturnType<typeof setTimeout> | null = null;
  let activeReader: ReadableStreamDefaultReader<Uint8Array> | null = null;

  const armStall = () => {
    if (stallTimer) clearTimeout(stallTimer);
    if (finished) return;
    stallTimer = setTimeout(() => {
      if (finished) return;
      abortState.reason = "stall";
      controller.abort();
      void activeReader?.cancel?.().catch(() => {});
    }, stallTimeoutMs);
    stallTimer.unref?.();
  };

  connectTimer = setTimeout(() => {
    if (finished) return;
    abortState.reason = "connect";
    controller.abort();
  }, connectTimeoutMs);
  connectTimer.unref?.();
  totalTimer = setTimeout(() => {
    if (finished) return;
    abortState.reason = "total";
    controller.abort();
    void activeReader?.cancel?.().catch(() => {});
  }, maxTotalMs);
  totalTimer.unref?.();

  try {
    const res = await fetchImpl(url, {
      cache: "no-store",
      redirect: opts.redirect ?? "follow",
      headers: opts.headers,
      signal: controller.signal,
    });
    if (connectTimer) {
      clearTimeout(connectTimer);
      connectTimer = null;
    }
    if ((res.status >= 300 && res.status < 400) || !res.ok) {
      await res.body?.cancel?.().catch(() => {});
      return { status: res.status, statusText: res.statusText, headers: res.headers, body: Buffer.alloc(0) };
    }
    const contentLen = Number(res.headers?.get?.("content-length") || 0);
    if (Number.isFinite(contentLen) && contentLen > maxBytes) {
      abortState.reason = "size";
      await res.body?.cancel?.().catch(() => {});
      throw new Error(`下载资源体积超限：${contentLen} 字节（上限 ${maxBytes} 字节）`);
    }
    if (res.body && typeof res.body.getReader === "function") {
      const reader = res.body.getReader();
      activeReader = reader;
      const chunks: Buffer[] = [];
      let received = 0;
      armStall();
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value && value.byteLength > 0) {
            armStall();
            received += value.byteLength;
            if (received > maxBytes) {
              abortState.reason = "size";
              await reader.cancel().catch(() => {});
              throw new Error(`下载资源体积超限：${received} 字节（上限 ${maxBytes} 字节）`);
            }
            chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
          }
        }
      } finally {
        activeReader = null;
        reader.releaseLock();
      }
      if (abortState.reason === "stall") throw new Error(`下载流停滞超时（超过 ${Math.max(1, Math.round(stallTimeoutMs / 1000))}s 无数据响应）`);
      if (abortState.reason === "total") throw new Error(`下载总时长超时（超过 ${Math.max(1, Math.round(maxTotalMs / 1000))}s）`);
      return { status: res.status, statusText: res.statusText, headers: res.headers, body: Buffer.concat(chunks, received) };
    }
    armStall();
    const buf = Buffer.from(await res.arrayBuffer());
    if (abortState.reason === "stall") throw new Error(`下载流停滞超时（超过 ${Math.max(1, Math.round(stallTimeoutMs / 1000))}s 无数据响应）`);
    if (abortState.reason === "total") throw new Error(`下载总时长超时（超过 ${Math.max(1, Math.round(maxTotalMs / 1000))}s）`);
    if (buf.length > maxBytes) {
      abortState.reason = "size";
      throw new Error(`下载资源体积超限：${buf.length} 字节（上限 ${maxBytes} 字节）`);
    }
    return { status: res.status, statusText: res.statusText, headers: res.headers, body: buf };
  } catch (err) {
    if (abortState.reason === "connect") throw new Error(`请求超时（${Math.max(1, Math.round(connectTimeoutMs / 1000))}s 内未收到响应头）`);
    if (abortState.reason === "stall") throw new Error(`下载流停滞超时（超过 ${Math.max(1, Math.round(stallTimeoutMs / 1000))}s 无数据响应）`);
    if (abortState.reason === "total") throw new Error(`下载总时长超时（超过 ${Math.max(1, Math.round(maxTotalMs / 1000))}s）`);
    throw err;
  } finally {
    finished = true;
    if (connectTimer) { clearTimeout(connectTimer); connectTimer = null; }
    if (stallTimer) { clearTimeout(stallTimer); stallTimer = null; }
    if (totalTimer) { clearTimeout(totalTimer); totalTimer = null; }
  }
}

async function withTransferRetry<T>(attempts: number, baseDelayMs: number, fn: () => Promise<T>): Promise<T> {
  const maxAttempts = Math.max(1, attempts);
  let lastErr: unknown = null;
  for (let i = 0; i < maxAttempts; i += 1) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      if (i + 1 >= maxAttempts) break;
      await new Promise<void>((resolve) => {
        const t = setTimeout(resolve, Math.min(MAX_TIMER_DELAY_MS, Math.max(1, Math.floor(baseDelayMs * (i + 1)))));
        t.unref?.();
      });
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error(errMsg(lastErr));
}

export function parseSha256SumsAssetHash(content: string, assetName: string): string | null {
  let found: string | null = null;
  for (const rawLine of String(content || "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const m = line.match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/);
    if (!m) continue;
    const base = m[2].trim().replace(/^\.\//, "").split("/").pop() || "";
    if (base !== assetName) continue;
    const hash = m[1].toLowerCase();
    if (found && found !== hash) return null;
    found = hash;
  }
  return found;
}

async function fetchRegBuf(
  url: string,
  accept: string,
  scope: string,
  fetchImpl: typeof fetch,
  opts: {
    accelerator?: GithubAcceleratorConfig | null;
    expectedDigest?: string;
    label?: string;
    maxBytes?: number;
    connectTimeoutMs?: number;
    stallTimeoutMs?: number;
    maxTotalMs?: number;
  } = {},
): Promise<Buffer> {
  const ua = `JustForward/${APP_VERSION}`, hdrs: Record<string, string> = { Accept: accept, "Cache-Control": "no-cache", Pragma: "no-cache", "User-Agent": ua };
  const connectTimeoutMs = opts.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
  const stallTimeoutMs = opts.stallTimeoutMs ?? DEFAULT_STALL_TIMEOUT_MS;
  const maxTotalMs = opts.maxTotalMs ?? DEFAULT_MAX_TOTAL_MS;
  const maxBytes = opts.maxBytes ?? MAX_LAYER_BYTES;
  const retryDelayMs = stallTimeoutMs < 1_000 ? 15 : 600;
  const doGet = (u: string | URL, h: Record<string, string>, redirect: RequestRedirect = "manual") =>
    fetchBufferWithStallTimeout(u, { headers: h, redirect, fetchImpl, connectTimeoutMs, stallTimeoutMs, maxTotalMs, maxBytes });

  const requestWithAuth = async (targetUrl: string): Promise<{ status: number; statusText: string; headers: Headers; body: Buffer; authHeader?: string }> => {
    let res = await withTransferRetry(2, retryDelayMs, () => doGet(targetUrl, hdrs, "manual"));
    let authHeader: string | undefined;
    if (res.status === 401) {
      const h = res.headers.get("www-authenticate"), ch: Record<string, string> = {};
      if (h && /^Bearer\s+/i.test(h)) for (const [, k, v] of h.matchAll(/(\w+)="([^"]*)"/g)) ch[k] = v;
      if (ch.realm) {
        const tu = new URL(ch.realm);
        if (tu.protocol !== "https:" && tu.protocol !== "http:") throw new Error(`Docker 镜像认证地址协议不受支持：${tu.protocol}`);
        if (ch.service) tu.searchParams.set("service", ch.service);
        tu.searchParams.set("scope", ch.scope || scope);
        const tr = await withTransferRetry(2, retryDelayMs, () => doGet(tu, { "User-Agent": ua }, "follow"));
        if (tr.status < 200 || tr.status >= 300) throw new Error(`Docker 镜像令牌请求失败：${tr.status} ${tr.statusText}`);
        const td = JSON.parse(tr.body.toString("utf8")) as { token?: string; access_token?: string }, tok = td.token || td.access_token;
        if (!tok) throw new Error("Docker 镜像令牌为空");
        authHeader = `Bearer ${tok}`;
        res = await withTransferRetry(2, retryDelayMs, () => doGet(targetUrl, { ...hdrs, Authorization: authHeader! }, "manual"));
      }
    }
    return { ...res, authHeader };
  };

  let curUrl = url;
  let res = await requestWithAuth(curUrl);
  for (let hop = 0; hop < 5 && res.status >= 300 && res.status < 400; hop += 1) {
    const loc = res.headers.get("location");
    if (!loc) break;
    const prevParsed = new URL(curUrl);
    const nextParsed = new URL(loc, curUrl);
    if (nextParsed.protocol !== "https:" && nextParsed.protocol !== "http:") {
      throw new Error(`Docker 镜像跳转协议不受支持：${nextParsed.protocol}`);
    }
    if (prevParsed.protocol === "https:" && nextParsed.protocol !== "https:") {
      throw new Error(`拒绝从 HTTPS 降级跳转至 ${nextParsed.protocol}`);
    }
    const nextUrl = nextParsed.toString();
    const sameOrigin = nextParsed.origin === prevParsed.origin;
    const redirHeaders: Record<string, string> = sameOrigin && res.authHeader
      ? { ...hdrs, Authorization: res.authHeader }
      : { Accept: accept, "Cache-Control": "no-cache", Pragma: "no-cache", "User-Agent": ua };

    // On cross-origin blob redirects (e.g., ghcr.io -> pkg-containers.githubusercontent.com),
    // try the configured GitHub accelerator first without leaking registry Authorization headers,
    // and fall back automatically to direct download if the mirror rejects or mismatches SHA-256.
    const candidates = sameOrigin ? [nextUrl] : githubDownloadCandidates(nextUrl, opts.accelerator);
    let downloaded: Buffer | null = null;
    let lastCandErr: unknown = null;
    for (let ci = 0; ci < candidates.length; ci += 1) {
      const cand = candidates[ci];
      const isDirectLast = ci === candidates.length - 1;
      try {
        const candRes = await withTransferRetry(isDirectLast ? 2 : 1, retryDelayMs, () =>
          fetchBufferWithStallTimeout(cand, {
            headers: redirHeaders,
            redirect: "follow",
            fetchImpl,
            connectTimeoutMs,
            stallTimeoutMs,
            maxTotalMs,
            maxBytes,
          }),
        );
        if (candRes.status < 200 || candRes.status >= 300) {
          throw new Error(`Docker 镜像资源拉取失败：${candRes.status} ${candRes.statusText}`);
        }
        if (opts.expectedDigest) {
          assertSha256(candRes.body, opts.expectedDigest, opts.label || "Docker 镜像资源");
        }
        downloaded = candRes.body;
        break;
      } catch (err) {
        lastCandErr = err;
      }
    }
    if (downloaded) return downloaded;
    throw lastCandErr instanceof Error ? lastCandErr : new Error("Docker 镜像跳转资源拉取失败");
  }
  if (res.status < 200 || res.status >= 300) throw new Error(`Docker 镜像资源拉取失败：${res.status} ${res.statusText}`);
  if (opts.expectedDigest) assertSha256(res.body, opts.expectedDigest, opts.label || "Docker 镜像资源");
  return res.body;
}

function assertSha256(buf: Buffer, expected: string, label: string) {
  const exp = String(expected || "").trim().toLowerCase();
  if (!exp.startsWith("sha256:")) throw new Error(`${label} 缺少受支持的 sha256 校验摘要：${expected || "empty"}`);
  const act = sha256(buf);
  if (act !== exp) throw new Error(`${label} SHA-256 校验失败：期望 ${exp}，实际 ${act}`);
}

export function selectOciAppLayers(layers: OciManifestLayer[], config: OciImageConfig): OciManifestLayer[] {
  const hist = Array.isArray(config.history) ? config.history.filter((e) => !e?.empty_layer) : [];
  if (hist.length === layers.length && layers.length > 0) {
    const sel = layers.filter((_, i) => /\bCOPY\b.*\s(?:\.\/|\/app(?:\/|$))/i.test(String(hist[i]?.created_by || "")) && !/docker-entrypoint\.sh/i.test(String(hist[i]?.created_by || "")));
    if (sel.length > 0) return sel;
  }
  let start = 0;
  for (let i = 0; i < layers.length; i += 1) if ((layers[i]?.size ?? 0) > MAX_LAYER_BYTES) start = i + 1;
  const fb = layers.slice(start).filter((l) => (l.size ?? 0) <= MAX_LAYER_BYTES);
  if (fb.length > 0) return fb;
  throw new Error("未能从目标镜像清单中识别面板应用层");
}

const tarStr = (b: Buffer, s: number, len: number) => { const sl = b.subarray(s, s + len), z = sl.indexOf(0); return sl.subarray(0, z >= 0 ? z : len).toString("utf8"); };
function tarOct(b: Buffer, s: number, len: number): number {
  if ((b[s] & 0x80) !== 0) { let v = 0; for (let i = s + 1; i < s + len; i += 1) v = v * 256 + b[i]; return v; }
  const t = tarStr(b, s, len).trim(); if (!t) return 0;
  const p = Number.parseInt(t, 8); if (!Number.isFinite(p) || p < 0) throw new Error(`Invalid tar octal number: ${t}`);
  return p;
}
function parsePax(data: Buffer) {
  const out: Record<string, string> = {};
  for (let off = 0; off < data.length; ) {
    const sp = data.indexOf(0x20, off); if (sp < 0) break;
    const len = Number.parseInt(data.subarray(off, sp).toString("ascii"), 10);
    if (!Number.isFinite(len) || len <= 0 || off + len > data.length) break;
    const rec = data.subarray(sp + 1, off + len).toString("utf8").replace(/\n$/, ""), eq = rec.indexOf("=");
    if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    off += len;
  }
  return out;
}
function normTarPath(raw: string): string | null {
  const unix = raw.replace(/\\/g, "/"); if (unix.includes("\0")) throw new Error(`Tar entry contains null byte: ${raw}`);
  const st = unix.replace(/^(?:\.\/)+/, "").replace(/^\/+/, "");
  if (!st || st === "app" || st === "app/" || !st.startsWith("app/")) return null;
  const rel = st.slice(4).replace(/\/+$/, ""); if (!rel) return null;
  const segs = rel.split("/");
  if (segs.some((s) => !s || s === "." || s === ".." || s.includes(":"))) throw new Error(`Unsafe tar entry path rejected: ${raw}`);
  return segs.join("/");
}

export function extractOciAppLayerTarGz(compressed: Buffer, destDir: string): number {
  const tar = zlib.gunzipSync(compressed, { maxOutputLength: MAX_LAYER_BYTES * 4 }), root = path.resolve(destDir);
  fs.mkdirSync(root, { recursive: true });
  let off = 0, files = 0, entries = 0, pax: Record<string, string> = {}, gnuLong: string | null = null;
  while (off + 512 <= tar.length) {
    const hdr = tar.subarray(off, off + 512); if (hdr.every((b) => b === 0)) break; off += 512;
    entries += 1;
    if (entries > MAX_TAR_ENTRIES) throw new Error(`Tar archive exceeds maximum entry count (${MAX_TAR_ENTRIES})`);
    const name = tarStr(hdr, 0, 100), prefix = tarStr(hdr, 345, 155), flag = String.fromCharCode(hdr[156]);
    const hSize = tarOct(hdr, 124, 12), pSize = pax.size ? Number.parseInt(pax.size, 10) : NaN;
    const size = Number.isFinite(pSize) && pSize >= 0 ? pSize : hSize, mode = tarOct(hdr, 100, 8) & 0o777;
    if (!Number.isSafeInteger(size) || size < 0 || size > tar.length - off) throw new Error("Truncated tar entry payload");
    const payload = tar.subarray(off, off + size); off += Math.ceil(size / 512) * 512;
    if (flag === "x") { pax = { ...pax, ...parsePax(payload) }; continue; }
    if (flag === "g") continue;
    if (flag === "L") { gnuLong = payload.toString("utf8").replace(/\0+$/, ""); continue; }
    const rawName = pax.path || gnuLong || (prefix ? `${prefix}/${name}` : name); pax = {}; gnuLong = null;
    const norm = normTarPath(rawName); if (!norm) continue;
    if (flag !== "0" && flag !== "\0" && flag !== "5") throw new Error(`Unsupported tar entry type (${flag}) for ${rawName}`);
    const target = path.resolve(root, norm);
    if (target !== root && !target.startsWith(`${root}${path.sep}`)) throw new Error(`Tar entry escapes destination directory: ${rawName}`);
    if (flag === "5") { fs.mkdirSync(target, { recursive: true }); continue; }
    fs.mkdirSync(path.dirname(target), { recursive: true }); fs.writeFileSync(target, payload, { mode: mode || 0o644 }); files += 1;
  }
  return files;
}

function activateExtractedOverlay(opts: {
  root: string;
  relRoot: string;
  staging: string;
  target: string;
  agentVersion: string;
  imageRef: string;
  manifestDigest: string;
  totalFiles: number;
  log: (m: string) => void;
}): InstalledOverlayState {
  const { root, relRoot, staging, target, agentVersion, imageRef, manifestDigest, totalFiles, log } = opts;
  for (const f of REQUIRED_FILES) {
    const fp = path.join(staging, f);
    if (!fs.existsSync(fp) || fs.statSync(fp).size <= 0) throw new Error(`升级包完整性校验失败，缺少文件：${f}`);
  }
  const releaseDir = path.join(relRoot, `v${target}`);
  const curPtr = path.join(root, "current.json");
  let prevVersion: string | undefined;
  let prevAgentVersion: string | undefined;
  let prevReleaseDir: string | undefined;
  try {
    if (fs.existsSync(curPtr)) {
      const prev = JSON.parse(fs.readFileSync(curPtr, "utf8")) as Partial<InstalledOverlayState>;
      if (prev.version && prev.version !== target && prev.releaseDir && fs.existsSync(prev.releaseDir)) {
        prevVersion = String(prev.version);
        prevAgentVersion = String(prev.agentVersion || prev.version);
        prevReleaseDir = String(prev.releaseDir);
      } else if (prev.version === target && prev.previousVersion && prev.previousReleaseDir && fs.existsSync(prev.previousReleaseDir)) {
        prevVersion = String(prev.previousVersion);
        prevAgentVersion = String(prev.previousAgentVersion || prev.previousVersion);
        prevReleaseDir = String(prev.previousReleaseDir);
      }
    }
  } catch { /* ignore malformed previous pointer */ }
  const state: InstalledOverlayState = {
    version: target,
    agentVersion,
    releaseDir,
    imageRef,
    manifestDigest,
    installedAt: new Date().toISOString(),
    ...(prevVersion && prevReleaseDir ? { previousVersion: prevVersion, previousAgentVersion: prevAgentVersion || prevVersion, previousReleaseDir: prevReleaseDir } : {}),
  };
  const json = `${JSON.stringify(state, null, 2)}\n`;
  fs.writeFileSync(path.join(staging, "release.json"), json, "utf8");
  fs.rmSync(releaseDir, { recursive: true, force: true });
  fs.renameSync(staging, releaseDir);
  const tmpPtr = `${curPtr}.tmp.${process.pid}.${Date.now()}`;
  try {
    fs.writeFileSync(tmpPtr, json, "utf8");
    fs.renameSync(tmpPtr, curPtr);
  } catch (err) {
    try { fs.rmSync(tmpPtr, { force: true }); } catch {}
    throw err;
  }
  const keepReleaseNames = new Set([`v${target}`, ...(prevReleaseDir ? [path.basename(prevReleaseDir)] : [])]);
  for (const e of fs.readdirSync(relRoot, { withFileTypes: true })) if (!keepReleaseNames.has(e.name)) fs.rmSync(path.join(relRoot, e.name), { recursive: true, force: true });
  for (const e of fs.readdirSync(root, { withFileTypes: true })) {
    if ((e.isDirectory() && e.name.startsWith("staging-")) || (e.isFile() && e.name.startsWith("current.json.tmp."))) {
      fs.rmSync(path.join(root, e.name), { recursive: true, force: true });
    }
  }
  log(`[JustForward] Downloaded newer image bundle (${totalFiles} files verified).`);
  log(`[JustForward] Container restarting into v${target}...`);
  return state;
}

async function tryInstallPanelOverlayFromGithubRelease(opts: {
  target: string;
  imageRef: string;
  root: string;
  repoUrl: string;
  accelerator?: GithubAcceleratorConfig | null;
  fetchImpl: typeof fetch;
  connectTimeoutMs: number;
  stallTimeoutMs: number;
  maxTotalMs: number;
  log: (m: string) => void;
}): Promise<InstalledOverlayState | null> {
  const { target, imageRef, root, fetchImpl, connectTimeoutMs, stallTimeoutMs, maxTotalMs, log } = opts;
  const repoBase = String(opts.repoUrl || GITHUB_REPO_URL).trim().replace(/\/+$/, "");
  const accel = effectiveGithubAccelerator(opts.accelerator);
  const hdrs = { "Cache-Control": "no-cache", Pragma: "no-cache", "User-Agent": `JustForward/${APP_VERSION}` };
  const directSumsUrl = `${repoBase}/releases/download/${encodeURIComponent(`v${target}`)}/SHA256SUMS`;
  let sumsText = "";
  if (accel.enabled) {
    // Prefer direct SHA256SUMS with a short probe when direct GitHub is reachable, then fall back to accelerator.
    const directProbeMs = Math.min(5_000, connectTimeoutMs);
    try {
      const dr = await fetchBufferWithStallTimeout(directSumsUrl, {
        headers: hdrs,
        redirect: "follow",
        fetchImpl,
        connectTimeoutMs: directProbeMs,
        stallTimeoutMs: directProbeMs,
        maxTotalMs: directProbeMs * 2,
        maxBytes: MAX_SHA256SUMS_BYTES,
      });
      if (dr.status >= 200 && dr.status < 300) sumsText = dr.body.toString("utf8");
    } catch {}
    if (!parseSha256SumsAssetHash(sumsText, PANEL_OVERLAY_ASSET_NAME)) {
      const accelSumsUrl = applyGithubAccelerator(directSumsUrl, accel);
      if (accelSumsUrl && accelSumsUrl !== directSumsUrl) {
        try {
          const ar = await fetchBufferWithStallTimeout(accelSumsUrl, {
            headers: hdrs,
            redirect: "follow",
            fetchImpl,
            connectTimeoutMs,
            stallTimeoutMs,
            maxTotalMs: Math.max(connectTimeoutMs * 2, stallTimeoutMs),
            maxBytes: MAX_SHA256SUMS_BYTES,
          });
          if (ar.status >= 200 && ar.status < 300) sumsText = ar.body.toString("utf8");
        } catch {}
      }
    }
  } else {
    try {
      const dr = await fetchBufferWithStallTimeout(directSumsUrl, {
        headers: hdrs,
        redirect: "follow",
        fetchImpl,
        connectTimeoutMs,
        stallTimeoutMs,
        maxTotalMs: Math.max(connectTimeoutMs * 2, stallTimeoutMs),
        maxBytes: MAX_SHA256SUMS_BYTES,
      });
      if (dr.status >= 200 && dr.status < 300) sumsText = dr.body.toString("utf8");
    } catch {}
  }

  const expectedHex = parseSha256SumsAssetHash(sumsText, PANEL_OVERLAY_ASSET_NAME);
  if (!expectedHex) return null;

  const expectedDigest = `sha256:${expectedHex}`;
  const directBundleUrl = `${repoBase}/releases/download/${encodeURIComponent(`v${target}`)}/${PANEL_OVERLAY_ASSET_NAME}`;
  const candidates = githubDownloadCandidates(directBundleUrl, accel);
  const retryDelayMs = stallTimeoutMs < 1_000 ? 15 : 600;
  log(`[JustForward] Pulling panel release bundle (${PANEL_OVERLAY_ASSET_NAME}${accel.enabled ? " via GitHub accelerator" : ""})...`);

  let bundleBuf: Buffer | null = null;
  for (let i = 0; i < candidates.length; i += 1) {
    const cand = candidates[i];
    const isDirectLast = i === candidates.length - 1;
    try {
      const res = await withTransferRetry(isDirectLast ? 2 : 1, retryDelayMs, () =>
        fetchBufferWithStallTimeout(cand, {
          headers: hdrs,
          redirect: "follow",
          fetchImpl,
          connectTimeoutMs,
          stallTimeoutMs,
          maxTotalMs,
          maxBytes: MAX_LAYER_BYTES,
        }),
      );
      if (res.status < 200 || res.status >= 300) {
        throw new Error(`HTTP ${res.status} ${res.statusText}`);
      }
      assertSha256(res.body, expectedDigest, PANEL_OVERLAY_ASSET_NAME);
      bundleBuf = res.body;
      break;
    } catch (err) {
      if (i + 1 < candidates.length) {
        log(`[JustForward] Accelerated release bundle failed (${errMsg(err)}); falling back to direct GitHub...`);
      } else {
        log(`[JustForward] Release bundle pull failed (${errMsg(err)}); falling back to OCI registry ${imageRef}...`);
      }
    }
  }
  if (!bundleBuf) return null;

  const relRoot = path.join(root, "releases"), staging = path.join(root, `staging-${target}-${crypto.randomBytes(6).toString("hex")}`);
  fs.mkdirSync(relRoot, { recursive: true });
  fs.mkdirSync(staging, { recursive: true });
  try {
    const totalFiles = extractOciAppLayerTarGz(bundleBuf, staging);
    let agentVersion = target;
    const metaPath = path.join(staging, ".justforward-overlay.json");
    if (fs.existsSync(metaPath)) {
      const meta = JSON.parse(fs.readFileSync(metaPath, "utf8")) as { version?: string; agentVersion?: string };
      const metaVer = normVer(meta?.version);
      if (metaVer && metaVer !== target) {
        throw new Error(`升级包版本校验不匹配：期望 v${target}，实际 v${metaVer}`);
      }
      agentVersion = normVer(meta?.agentVersion) || target;
      fs.rmSync(metaPath, { force: true });
    }
    return activateExtractedOverlay({
      root,
      relRoot,
      staging,
      target,
      agentVersion,
      imageRef,
      manifestDigest: expectedDigest,
      totalFiles,
      log,
    });
  } catch (err) {
    fs.rmSync(staging, { recursive: true, force: true });
    throw err;
  }
}

export async function installDockerPanelOverlayFromRegistry(opts: {
  targetVersion: string;
  imageRef: string;
  arch?: string;
  runtimeRoot?: string;
  repoUrl?: string;
  accelerator?: GithubAcceleratorConfig | null;
  fetchImpl?: typeof fetch;
  connectTimeoutMs?: number;
  stallTimeoutMs?: number;
  maxTotalMs?: number;
  onLog?: (m: string) => void;
}): Promise<InstalledOverlayState> {
  const fetchImpl = opts.fetchImpl ?? fetch, log = opts.onLog ?? (() => {}), target = normVer(opts.targetVersion);
  if (!isReleaseSemver(target)) throw new Error(`目标版本号格式无效：${opts.targetVersion}`);
  const root = path.resolve(opts.runtimeRoot || getPanelRuntimeRoot()), img = parseRef(opts.imageRef);
  const connectTimeoutMs = opts.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
  const stallTimeoutMs = opts.stallTimeoutMs ?? DEFAULT_STALL_TIMEOUT_MS;
  const maxTotalMs = opts.maxTotalMs ?? DEFAULT_MAX_TOTAL_MS;
  const accel = effectiveGithubAccelerator(opts.accelerator);

  if (img.registry.toLowerCase() === "ghcr.io" && (Boolean(opts.repoUrl) || accel.enabled)) {
    const releaseInstalled = await tryInstallPanelOverlayFromGithubRelease({
      target,
      imageRef: opts.imageRef,
      root,
      repoUrl: opts.repoUrl || GITHUB_REPO_URL,
      accelerator: accel,
      fetchImpl,
      connectTimeoutMs,
      stallTimeoutMs,
      maxTotalMs,
      log,
    });
    if (releaseInstalled) return releaseInstalled;
  }

  const scope = `repository:${img.repository}:pull`, base = `${img.protocol}://${img.registry}/v2/${img.repository}`;
  const accept = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
  const regOpts = { accelerator: accel, connectTimeoutMs, stallTimeoutMs, maxTotalMs };
  log(`[JustForward] Checking release assets for ${opts.imageRef}...`);
  const topBuf = await fetchRegBuf(`${base}/manifests/${encodeURIComponent(img.tag)}`, accept, scope, fetchImpl, regOpts);
  let manifest = JSON.parse(topBuf.toString("utf8")) as any, digest = sha256(topBuf);
  const arch = (opts.arch || process.arch) === "arm64" ? "arm64" : "amd64";
  if (Array.isArray(manifest.manifests)) {
    const sel = manifest.manifests.find((x: any) => x?.platform?.os === "linux" && x?.platform?.architecture === arch) || manifest.manifests.find((x: any) => x?.platform?.os === "linux" && x?.platform?.architecture === "amd64") || manifest.manifests.find((x: any) => x?.platform?.os === "linux") || manifest.manifests[0];
    if (!sel?.digest) throw new Error("Docker 镜像清单中未找到可用的 Linux 平台摘要");
    digest = String(sel.digest);
    const pb = await fetchRegBuf(`${base}/manifests/${encodeURIComponent(digest)}`, accept, scope, fetchImpl, { ...regOpts, expectedDigest: digest, label: "平台镜像清单" });
    manifest = JSON.parse(pb.toString("utf8"));
  }
  const cfgDigest = String(manifest?.config?.digest || ""); if (!cfgDigest) throw new Error("Docker 镜像缺少 config digest");
  const cfgBuf = await fetchRegBuf(`${base}/blobs/${encodeURIComponent(cfgDigest)}`, "application/vnd.oci.image.config.v1+json, application/vnd.docker.container.image.v1+json, application/json", scope, fetchImpl, { ...regOpts, expectedDigest: cfgDigest, label: "镜像配置" });
  const cfg = JSON.parse(cfgBuf.toString("utf8")) as OciImageConfig, labels = cfg.config?.Labels || cfg.container_config?.Labels || {}, envs = Array.isArray(cfg.config?.Env) ? cfg.config.Env : [];
  const envVal = (n: string) => envs.find((x) => x.startsWith(`${n}=`))?.slice(n.length + 1) ?? "";
  const imgVer = normVer(labels["org.opencontainers.image.version"] || labels["org.justforward.version"] || labels["io.justforward.version"] || envVal("JUSTFORWARD_IMAGE_VERSION") || envVal("JUSTFORWARD_VERSION"));
  if (!imgVer || imgVer !== target) throw new Error(`镜像版本校验不匹配：期望 v${target}，实际 ${imgVer ? `v${imgVer}` : "未知"}`);
  const agentVersion = normVer(envVal("JUSTFORWARD_AGENT_VERSION")) || target;
  const appLayers = selectOciAppLayers(Array.isArray(manifest?.layers) ? manifest.layers : [], cfg);
  log(`[JustForward] Pulling image layers (${appLayers.length} app layers)...`);
  const relRoot = path.join(root, "releases"), staging = path.join(root, `staging-${target}-${crypto.randomBytes(6).toString("hex")}`);
  fs.mkdirSync(relRoot, { recursive: true }); fs.mkdirSync(staging, { recursive: true });
  try {
    let totalFiles = 0;
    for (let idx = 0; idx < appLayers.length; idx += 1) {
      const l = appLayers[idx];
      const sizeHint = typeof l.size === "number" && l.size > 0 ? ` (${Math.max(1, Math.round(l.size / 1024))} KiB)` : "";
      log(`[JustForward] Pulling image layer ${idx + 1}/${appLayers.length}${sizeHint}...`);
      const lb = await fetchRegBuf(`${base}/blobs/${encodeURIComponent(l.digest)}`, "application/octet-stream", scope, fetchImpl, {
        ...regOpts,
        expectedDigest: l.digest,
        label: `镜像应用层 ${l.digest.slice(0, 19)}`,
        maxBytes: MAX_LAYER_BYTES,
      });
      totalFiles += extractOciAppLayerTarGz(lb, staging);
    }
    return activateExtractedOverlay({
      root,
      relRoot,
      staging,
      target,
      agentVersion,
      imageRef: opts.imageRef,
      manifestDigest: digest,
      totalFiles,
      log,
    });
  } catch (err) { fs.rmSync(staging, { recursive: true, force: true }); throw err; }
}
