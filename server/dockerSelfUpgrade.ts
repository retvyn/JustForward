import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { APP_VERSION, isReleaseSemver } from "../shared/versions";
import { applyGithubAccelerator, effectiveGithubAccelerator, GITHUB_REPO_URL, githubDownloadCandidates, PANEL_OVERLAY_ASSET_NAME, type GithubAcceleratorConfig } from "../shared/githubAccelerator";
import { isDockerRuntime } from "./backendListener";

export const DEFAULT_PANEL_RUNTIME_ROOT = "/data/.panel-runtime";
const MAX_LAYER_BYTES = 40 * 1024 * 1024, MAX_TAR_ENTRIES = 10_000, MAX_TIMER_DELAY_MS = 2_147_483_647, MAX_SHA256SUMS_BYTES = 1_048_576, DEFAULT_CONNECT_TIMEOUT_MS = 30_000, DEFAULT_STALL_TIMEOUT_MS = 45_000, DEFAULT_MAX_TOTAL_MS = 10 * 60_000;
const REQUIRED_FILES = ["dist/index.js", "dist/reset-admin-password.js", "dist/migrate-legacy.js", "client/dist/index.html", "package.json"] as const;
export type OciManifestLayer = { mediaType?: string; size?: number; digest: string };
export type OciImageConfig = { config?: { Labels?: Record<string, string>; Env?: string[] }; container_config?: { Labels?: Record<string, string> }; history?: Array<{ created_by?: string; empty_layer?: boolean }> };
export type InstalledOverlayState = { version: string; agentVersion: string; releaseDir: string; imageRef: string; manifestDigest: string; installedAt: string; previousVersion?: string; previousAgentVersion?: string; previousReleaseDir?: string };
const cfgDir = () => String(process.env.JUSTFORWARD_PANEL_RUNTIME_DIR || "").trim();
export const getPanelRuntimeRoot = () => cfgDir() || DEFAULT_PANEL_RUNTIME_ROOT, canRunDockerSelfUpgrade = () => isDockerRuntime() || Boolean(cfgDir());
const normVer = (v: string | null | undefined) => String(v || "").trim().replace(/^v/i, ""), sha256 = (b: Buffer) => `sha256:${crypto.createHash("sha256").update(b).digest("hex")}`, errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e));
export function parseOciImageRef(image: string) {
  const t = image.trim(), v = t.replace(/^https?:\/\//i, "").split("@")[0], slash = v.indexOf("/"), rest = slash > 0 ? v.slice(slash + 1) : v, colon = rest.lastIndexOf(":"), hasTag = colon > rest.lastIndexOf("/");
  return { protocol: /^http:\/\//i.test(t) ? "http" : "https", registry: slash > 0 ? v.slice(0, slash) : "ghcr.io", repository: hasTag ? rest.slice(0, colon) : rest, tag: hasTag ? rest.slice(colon + 1) : "latest" };
}
async function readBoundedBody(res: Response, limit: number, onChunk?: () => void, onReader?: (r: ReadableStreamDefaultReader<Uint8Array> | null) => void, onSizeExceed?: (n: number) => Error): Promise<Buffer> {
  const makeErr = onSizeExceed ?? (() => new Error(`响应体超过大小上限（${limit} 字节）`)), cl = Number(res.headers?.get?.("content-length") || 0);
  if (Number.isFinite(cl) && cl > limit) { await res.body?.cancel?.().catch(() => {}); throw makeErr(cl); }
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader(), chunks: Buffer[] = []; onReader?.(reader); let received = 0; onChunk?.();
    try {
      while (true) {
        const { done, value } = await reader.read(); if (done) break;
        if (value?.byteLength) { onChunk?.(); received += value.byteLength; if (received > limit) { await reader.cancel().catch(() => {}); throw makeErr(received); } chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength)); }
      }
    } finally { onReader?.(null); reader.releaseLock(); }
    return Buffer.concat(chunks, received);
  }
  onChunk?.(); const buf = Buffer.from(await res.arrayBuffer()); if (buf.length > limit) throw makeErr(buf.length); return buf;
}
export const readBoundedResponseText = async (res: Response, maxBytes: number): Promise<string> => (await readBoundedBody(res, Math.max(1, Math.floor(maxBytes)))).toString("utf8");
export async function fetchBufferWithStallTimeout(url: string | URL, opts: { headers?: Record<string, string>; redirect?: "follow" | "manual" | "error"; fetchImpl?: typeof fetch; connectTimeoutMs?: number; stallTimeoutMs?: number; maxTotalMs?: number; maxBytes?: number } = {}): Promise<{ status: number; statusText: string; headers: Headers; body: Buffer }> {
  const fetchImpl = opts.fetchImpl ?? fetch, clampMs = (v: number | undefined, fb: number, min = 10) => { const n = Number(v); return Number.isFinite(n) ? Math.min(MAX_TIMER_DELAY_MS, Math.max(min, Math.floor(n))) : fb; };
  const connectMs = clampMs(opts.connectTimeoutMs, DEFAULT_CONNECT_TIMEOUT_MS), stallMs = clampMs(opts.stallTimeoutMs, DEFAULT_STALL_TIMEOUT_MS), maxTotalMs = Math.max(stallMs, clampMs(opts.maxTotalMs, DEFAULT_MAX_TOTAL_MS, stallMs)), rawMax = Number(opts.maxBytes), maxBytes = Number.isFinite(rawMax) && rawMax >= 1 ? Math.floor(rawMax) : MAX_LAYER_BYTES;
  const controller = new AbortController(); let reason: "connect" | "stall" | "total" | "size" | null = null, finished = false, connectT: ReturnType<typeof setTimeout> | null = null, stallT: ReturnType<typeof setTimeout> | null = null, totalT: ReturnType<typeof setTimeout> | null = null, activeReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  const abortError = () => reason === "connect" ? new Error(`请求超时（${Math.max(1, Math.round(connectMs / 1000))}s 内未收到响应头）`) : reason === "stall" ? new Error(`下载流停滞超时（超过 ${Math.max(1, Math.round(stallMs / 1000))}s 无数据响应）`) : reason === "total" ? new Error(`下载总时长超时（超过 ${Math.max(1, Math.round(maxTotalMs / 1000))}s）`) : null;
  const trigger = (r: "connect" | "stall" | "total") => { if (!finished) { reason = r; controller.abort(); void activeReader?.cancel?.().catch(() => {}); } };
  const armStall = () => { if (stallT) clearTimeout(stallT); if (!finished) { stallT = setTimeout(() => trigger("stall"), stallMs); stallT.unref?.(); } };
  connectT = setTimeout(() => trigger("connect"), connectMs); connectT.unref?.(); totalT = setTimeout(() => trigger("total"), maxTotalMs); totalT.unref?.();
  try {
    const res = await fetchImpl(url, { cache: "no-store", redirect: opts.redirect ?? "follow", headers: opts.headers, signal: controller.signal });
    if (connectT) { clearTimeout(connectT); connectT = null; }
    if ((res.status >= 300 && res.status < 400) || !res.ok) { await res.body?.cancel?.().catch(() => {}); return { status: res.status, statusText: res.statusText, headers: res.headers, body: Buffer.alloc(0) }; }
    const body = await readBoundedBody(res, maxBytes, armStall, (r) => { activeReader = r; }, (n) => { reason = "size"; return new Error(`下载资源体积超限：${n} 字节（上限 ${maxBytes} 字节）`); });
    const ae = abortError(); if (ae) throw ae;
    return { status: res.status, statusText: res.statusText, headers: res.headers, body };
  } catch (err) { const ae = abortError(); if (ae) throw ae; throw err; }
  finally { finished = true; if (connectT) clearTimeout(connectT); if (stallT) clearTimeout(stallT); if (totalT) clearTimeout(totalT); }
}
async function withTransferRetry<T>(attempts: number, baseDelayMs: number, fn: () => Promise<T>): Promise<T> {
  let lastErr: unknown = null;
  for (let i = 0; i < Math.max(1, attempts); i++) { try { return await fn(); } catch (err) { lastErr = err; if (i + 1 >= Math.max(1, attempts)) break; await new Promise<void>((r) => { setTimeout(r, Math.min(MAX_TIMER_DELAY_MS, Math.max(1, Math.floor(baseDelayMs * (i + 1))))).unref?.(); }); } }
  throw lastErr instanceof Error ? lastErr : new Error(errMsg(lastErr));
}
export function parseSha256SumsEntries(content: string): Map<string, string | null> {
  const out = new Map<string, string | null>();
  for (const rawLine of String(content || "").split(/\r?\n/)) {
    const m = rawLine.trim().match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/); if (!m) continue;
    const base = m[2].trim().replace(/^\.\//, "").split("/").pop() || "", hash = m[1].toLowerCase();
    if (base) out.set(base, out.has(base) && out.get(base) !== hash ? null : hash);
  }
  return out;
}
export const parseSha256SumsAssetHash = (content: string, assetName: string) => parseSha256SumsEntries(content).get(assetName) ?? null;
function assertSha256(buf: Buffer, expected: string, label: string) {
  const exp = String(expected || "").trim().toLowerCase(); if (!exp.startsWith("sha256:")) throw new Error(`${label} 缺少受支持的 sha256 校验摘要：${expected || "empty"}`);
  const act = sha256(buf); if (act !== exp) throw new Error(`${label} SHA-256 校验失败：期望 ${exp}，实际 ${act}`);
}
export async function fetchOciRegistryBuffer(url: string, accept: string, scope: string, fetchImpl: typeof fetch = fetch, opts: { accelerator?: GithubAcceleratorConfig | null; expectedDigest?: string; label?: string; maxBytes?: number; connectTimeoutMs?: number; stallTimeoutMs?: number; maxTotalMs?: number } = {}): Promise<Buffer> {
  const ua = `JustForward/${APP_VERSION}`, hdrs: Record<string, string> = { Accept: accept, "Cache-Control": "no-cache", Pragma: "no-cache", "User-Agent": ua }, stallTimeoutMs = opts.stallTimeoutMs ?? DEFAULT_STALL_TIMEOUT_MS, retryDelayMs = stallTimeoutMs < 1_000 ? 15 : 600;
  const doGet = (u: string | URL, h: Record<string, string>, redirect: "follow" | "manual" = "manual") => fetchBufferWithStallTimeout(u, { headers: h, redirect, fetchImpl, connectTimeoutMs: opts.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS, stallTimeoutMs, maxTotalMs: opts.maxTotalMs ?? DEFAULT_MAX_TOTAL_MS, maxBytes: opts.maxBytes ?? MAX_LAYER_BYTES });
  const verify = (body: Buffer) => { if (opts.expectedDigest) assertSha256(body, opts.expectedDigest, opts.label || "Docker 镜像资源"); return body; };
  let res = await withTransferRetry(2, retryDelayMs, () => doGet(url, hdrs)), authHeader: string | undefined;
  if (res.status === 401) {
    const h = res.headers.get("www-authenticate"), ch: Record<string, string> = {};
    if (h && /^Bearer\s+/i.test(h)) for (const [, k, v] of h.matchAll(/(\w+)="([^"]*)"/g)) ch[k] = v;
    if (ch.realm) {
      const tu = new URL(ch.realm); if (tu.protocol !== "https:" && tu.protocol !== "http:") throw new Error(`Docker 镜像认证地址协议不受支持：${tu.protocol}`);
      if (ch.service) tu.searchParams.set("service", ch.service); tu.searchParams.set("scope", ch.scope || scope);
      const tr = await withTransferRetry(2, retryDelayMs, () => doGet(tu, { "User-Agent": ua }, "follow"));
      if (tr.status < 200 || tr.status >= 300) throw new Error(`Docker 镜像令牌请求失败：${tr.status} ${tr.statusText}`);
      const td = JSON.parse(tr.body.toString("utf8")) as { token?: string; access_token?: string }, tok = td.token || td.access_token;
      if (!tok) throw new Error("Docker 镜像令牌为空");
      authHeader = `Bearer ${tok}`; res = await withTransferRetry(2, retryDelayMs, () => doGet(url, { ...hdrs, Authorization: authHeader! }));
    }
  }
  for (let hop = 0; hop < 5 && res.status >= 300 && res.status < 400; hop++) {
    const loc = res.headers.get("location"); if (!loc) break; const prevParsed = new URL(url), nextParsed = new URL(loc, url);
    if (nextParsed.protocol !== "https:" && nextParsed.protocol !== "http:") throw new Error(`Docker 镜像跳转协议不受支持：${nextParsed.protocol}`);
    if (prevParsed.protocol === "https:" && nextParsed.protocol !== "https:") throw new Error(`拒绝从 HTTPS 降级跳转至 ${nextParsed.protocol}`);
    const sameOrigin = nextParsed.origin === prevParsed.origin, redirHeaders = sameOrigin && authHeader ? { ...hdrs, Authorization: authHeader } : hdrs, candidates = sameOrigin ? [nextParsed.toString()] : githubDownloadCandidates(nextParsed.toString(), opts.accelerator);
    let lastErr: unknown = null;
    for (let ci = 0; ci < candidates.length; ci++) { try { const cr = await withTransferRetry(ci === candidates.length - 1 ? 2 : 1, retryDelayMs, () => doGet(candidates[ci], redirHeaders, "follow")); if (cr.status < 200 || cr.status >= 300) throw new Error(`Docker 镜像资源拉取失败：${cr.status} ${cr.statusText}`); return verify(cr.body); } catch (err) { lastErr = err; } }
    throw lastErr instanceof Error ? lastErr : new Error("Docker 镜像跳转资源拉取失败");
  }
  if (res.status < 200 || res.status >= 300) throw new Error(`Docker 镜像资源拉取失败：${res.status} ${res.statusText}`);
  return verify(res.body);
}
export function selectOciAppLayers(layers: OciManifestLayer[], config: OciImageConfig): OciManifestLayer[] {
  const hist = Array.isArray(config.history) ? config.history.filter((e) => !e?.empty_layer) : [];
  if (hist.length === layers.length && layers.length > 0) { const sel = layers.filter((_, i) => /\bCOPY\b.*\s(?:\.\/|\/app(?:\/|$))/i.test(String(hist[i]?.created_by || "")) && !/docker-entrypoint\.sh/i.test(String(hist[i]?.created_by || ""))); if (sel.length) return sel; }
  let start = 0; for (let i = 0; i < layers.length; i++) if ((layers[i]?.size ?? 0) > MAX_LAYER_BYTES) start = i + 1;
  const fb = layers.slice(start).filter((l) => (l.size ?? 0) <= MAX_LAYER_BYTES); if (fb.length) return fb;
  throw new Error("未能从目标镜像清单中识别面板应用层");
}
const tarStr = (b: Buffer, s: number, len: number) => { const sl = b.subarray(s, s + len), z = sl.indexOf(0); return sl.subarray(0, z >= 0 ? z : len).toString("utf8"); };
function tarOct(b: Buffer, s: number, len: number): number {
  if ((b[s] & 0x80) !== 0) { let v = 0; for (let i = s + 1; i < s + len; i++) v = v * 256 + b[i]; return v; }
  const t = tarStr(b, s, len).trim(); if (!t) return 0; const p = Number.parseInt(t, 8); if (!Number.isFinite(p) || p < 0) throw new Error(`Invalid tar octal number: ${t}`); return p;
}
function parsePax(data: Buffer) {
  const out: Record<string, string> = {};
  for (let off = 0; off < data.length; ) {
    const sp = data.indexOf(0x20, off), len = sp >= 0 ? Number.parseInt(data.subarray(off, sp).toString("ascii"), 10) : 0; if (sp < 0 || !Number.isFinite(len) || len <= 0 || off + len > data.length) break;
    const rec = data.subarray(sp + 1, off + len).toString("utf8").replace(/\n$/, ""), eq = rec.indexOf("="); if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    off += len;
  }
  return out;
}
function normTarPath(raw: string): string | null {
  const unix = raw.replace(/\\/g, "/"); if (unix.includes("\0")) throw new Error(`Tar entry contains null byte: ${raw}`);
  const st = unix.replace(/^(?:\.\/)+/, "").replace(/^\/+/, ""); if (!st || st === "app" || st === "app/" || !st.startsWith("app/")) return null;
  const rel = st.slice(4).replace(/\/+$/, ""); if (!rel) return null;
  const segs = rel.split("/"); if (segs.some((s) => !s || s === "." || s === ".." || s.includes(":"))) throw new Error(`Unsafe tar entry path rejected: ${raw}`);
  return segs.join("/");
}
export function extractOciAppLayerTarGz(compressed: Buffer, destDir: string): number {
  const tar = zlib.gunzipSync(compressed, { maxOutputLength: MAX_LAYER_BYTES * 4 }), root = path.resolve(destDir);
  fs.mkdirSync(root, { recursive: true });
  let off = 0, files = 0, entries = 0, pax: Record<string, string> = {}, gnuLong: string | null = null;
  while (off + 512 <= tar.length) {
    const hdr = tar.subarray(off, off + 512); if (hdr.every((b) => b === 0)) break; off += 512;
    if (++entries > MAX_TAR_ENTRIES) throw new Error(`Tar archive exceeds maximum entry count (${MAX_TAR_ENTRIES})`);
    const name = tarStr(hdr, 0, 100), prefix = tarStr(hdr, 345, 155), flag = String.fromCharCode(hdr[156]), hSize = tarOct(hdr, 124, 12), pSize = pax.size ? Number.parseInt(pax.size, 10) : NaN, size = Number.isFinite(pSize) && pSize >= 0 ? pSize : hSize, mode = tarOct(hdr, 100, 8) & 0o777;
    if (!Number.isSafeInteger(size) || size < 0 || size > tar.length - off) throw new Error("Truncated tar entry payload");
    const payload = tar.subarray(off, off + size); off += Math.ceil(size / 512) * 512;
    if (flag === "x") { pax = { ...pax, ...parsePax(payload) }; continue; } if (flag === "g") continue; if (flag === "L") { gnuLong = payload.toString("utf8").replace(/\0+$/, ""); continue; }
    const rawName = pax.path || gnuLong || (prefix ? `${prefix}/${name}` : name); pax = {}; gnuLong = null; const norm = normTarPath(rawName); if (!norm) continue;
    if (flag !== "0" && flag !== "\0" && flag !== "5") throw new Error(`Unsupported tar entry type (${flag}) for ${rawName}`);
    const target = path.resolve(root, norm); if (target !== root && !target.startsWith(`${root}${path.sep}`)) throw new Error(`Tar entry escapes destination directory: ${rawName}`);
    if (flag === "5") { fs.mkdirSync(target, { recursive: true }); continue; }
    fs.mkdirSync(path.dirname(target), { recursive: true }); fs.writeFileSync(target, payload, { mode: mode || 0o644 }); files++;
  }
  return files;
}
function withStagingDir<T>(root: string, target: string, fn: (relRoot: string, staging: string) => T): T {
  const relRoot = path.join(root, "releases"), staging = path.join(root, `staging-${target}-${crypto.randomBytes(6).toString("hex")}`);
  fs.mkdirSync(relRoot, { recursive: true }); fs.mkdirSync(staging, { recursive: true });
  try { return fn(relRoot, staging); } catch (err) { fs.rmSync(staging, { recursive: true, force: true }); throw err; }
}
function activateExtractedOverlay(o: { root: string; relRoot: string; staging: string; target: string; agentVersion: string; imageRef: string; manifestDigest: string; totalFiles: number; log: (m: string) => void }): InstalledOverlayState {
  for (const f of REQUIRED_FILES) { const fp = path.join(o.staging, f); if (!fs.existsSync(fp) || fs.statSync(fp).size <= 0) throw new Error(`升级包完整性校验失败，缺少文件：${f}`); }
  const releaseDir = path.join(o.relRoot, `v${o.target}`), curPtr = path.join(o.root, "current.json");
  let prevVersion: string | undefined, prevAgentVersion: string | undefined, prevReleaseDir: string | undefined;
  try {
    if (fs.existsSync(curPtr)) {
      const prev = JSON.parse(fs.readFileSync(curPtr, "utf8")) as Partial<InstalledOverlayState>;
      const pick = prev.version && prev.version !== o.target && prev.releaseDir && fs.existsSync(prev.releaseDir) ? [prev.version, prev.agentVersion || prev.version, prev.releaseDir] : prev.version === o.target && prev.previousVersion && prev.previousReleaseDir && fs.existsSync(prev.previousReleaseDir) ? [prev.previousVersion, prev.previousAgentVersion || prev.previousVersion, prev.previousReleaseDir] : null;
      if (pick) [prevVersion, prevAgentVersion, prevReleaseDir] = pick.map(String);
    }
  } catch {}
  const state: InstalledOverlayState = { version: o.target, agentVersion: o.agentVersion, releaseDir, imageRef: o.imageRef, manifestDigest: o.manifestDigest, installedAt: new Date().toISOString(), ...(prevVersion && prevReleaseDir ? { previousVersion: prevVersion, previousAgentVersion: prevAgentVersion || prevVersion, previousReleaseDir: prevReleaseDir } : {}) };
  const json = `${JSON.stringify(state, null, 2)}\n`; fs.writeFileSync(path.join(o.staging, "release.json"), json, "utf8");
  fs.rmSync(releaseDir, { recursive: true, force: true }); fs.renameSync(o.staging, releaseDir);
  const tmpPtr = `${curPtr}.tmp.${process.pid}.${Date.now()}`;
  try { fs.writeFileSync(tmpPtr, json, "utf8"); fs.renameSync(tmpPtr, curPtr); } catch (err) { try { fs.rmSync(tmpPtr, { force: true }); } catch {} throw err; }
  const keep = new Set([`v${o.target}`, ...(prevReleaseDir ? [path.basename(prevReleaseDir)] : [])]);
  for (const e of fs.readdirSync(o.relRoot, { withFileTypes: true })) if (!keep.has(e.name)) fs.rmSync(path.join(o.relRoot, e.name), { recursive: true, force: true });
  for (const e of fs.readdirSync(o.root, { withFileTypes: true })) if ((e.isDirectory() && e.name.startsWith("staging-")) || (e.isFile() && e.name.startsWith("current.json.tmp."))) fs.rmSync(path.join(o.root, e.name), { recursive: true, force: true });
  o.log(`[JustForward] Downloaded newer image bundle (${o.totalFiles} files verified).`); o.log(`[JustForward] Container restarting into v${o.target}...`); return state;
}
async function tryInstallPanelOverlayFromGithubRelease(o: { target: string; imageRef: string; root: string; repoUrl: string; accelerator?: GithubAcceleratorConfig | null; fetchImpl: typeof fetch; connectTimeoutMs: number; stallTimeoutMs: number; maxTotalMs: number; log: (m: string) => void }): Promise<InstalledOverlayState | null> {
  const repoBase = String(o.repoUrl || GITHUB_REPO_URL).trim().replace(/\/+$/, ""), accel = effectiveGithubAccelerator(o.accelerator), hdrs = { "Cache-Control": "no-cache", Pragma: "no-cache", "User-Agent": `JustForward/${APP_VERSION}` }, directSumsUrl = `${repoBase}/releases/download/${encodeURIComponent(`v${o.target}`)}/SHA256SUMS`;
  const fetchSums = async (u: string, cMs: number, sMs: number, tMs: number) => { try { const r = await fetchBufferWithStallTimeout(u, { headers: hdrs, redirect: "follow", fetchImpl: o.fetchImpl, connectTimeoutMs: cMs, stallTimeoutMs: sMs, maxTotalMs: tMs, maxBytes: MAX_SHA256SUMS_BYTES }); return r.status >= 200 && r.status < 300 ? r.body.toString("utf8") : ""; } catch { return ""; } };
  let sumsText = "";
  if (accel.enabled) {
    const pMs = Math.min(5_000, o.connectTimeoutMs); sumsText = await fetchSums(directSumsUrl, pMs, pMs, pMs * 2);
    if (!parseSha256SumsAssetHash(sumsText, PANEL_OVERLAY_ASSET_NAME)) { const au = applyGithubAccelerator(directSumsUrl, accel); if (au && au !== directSumsUrl) sumsText = await fetchSums(au, o.connectTimeoutMs, o.stallTimeoutMs, Math.max(o.connectTimeoutMs * 2, o.stallTimeoutMs)); }
  } else sumsText = await fetchSums(directSumsUrl, o.connectTimeoutMs, o.stallTimeoutMs, Math.max(o.connectTimeoutMs * 2, o.stallTimeoutMs));
  const expectedHex = parseSha256SumsAssetHash(sumsText, PANEL_OVERLAY_ASSET_NAME); if (!expectedHex) return null;
  const expectedDigest = `sha256:${expectedHex}`, candidates = githubDownloadCandidates(`${repoBase}/releases/download/${encodeURIComponent(`v${o.target}`)}/${PANEL_OVERLAY_ASSET_NAME}`, accel), retryDelayMs = o.stallTimeoutMs < 1_000 ? 15 : 600;
  o.log(`[JustForward] Pulling panel release bundle (${PANEL_OVERLAY_ASSET_NAME}${accel.enabled ? " via GitHub accelerator" : ""})...`);
  let bundleBuf: Buffer | null = null;
  for (let i = 0; i < candidates.length; i++) try {
    const res = await withTransferRetry(i === candidates.length - 1 ? 2 : 1, retryDelayMs, () => fetchBufferWithStallTimeout(candidates[i], { headers: hdrs, redirect: "follow", fetchImpl: o.fetchImpl, connectTimeoutMs: o.connectTimeoutMs, stallTimeoutMs: o.stallTimeoutMs, maxTotalMs: o.maxTotalMs, maxBytes: MAX_LAYER_BYTES }));
    if (res.status < 200 || res.status >= 300) throw new Error(`HTTP ${res.status} ${res.statusText}`);
    assertSha256(res.body, expectedDigest, PANEL_OVERLAY_ASSET_NAME); bundleBuf = res.body; break;
  } catch (err) { o.log(i + 1 < candidates.length ? `[JustForward] Accelerated release bundle failed (${errMsg(err)}); falling back to direct GitHub...` : `[JustForward] Release bundle pull failed (${errMsg(err)}); falling back to OCI registry ${o.imageRef}...`); }
  if (!bundleBuf) return null;
  return withStagingDir(o.root, o.target, (relRoot, staging) => {
    const totalFiles = extractOciAppLayerTarGz(bundleBuf!, staging), metaPath = path.join(staging, ".justforward-overlay.json"); let agentVersion = o.target;
    if (fs.existsSync(metaPath)) { const meta = JSON.parse(fs.readFileSync(metaPath, "utf8")) as { version?: string; agentVersion?: string }, mv = normVer(meta?.version); if (mv && mv !== o.target) throw new Error(`升级包版本校验不匹配：期望 v${o.target}，实际 v${mv}`); agentVersion = normVer(meta?.agentVersion) || o.target; fs.rmSync(metaPath, { force: true }); }
    return activateExtractedOverlay({ root: o.root, relRoot, staging, target: o.target, agentVersion, imageRef: o.imageRef, manifestDigest: expectedDigest, totalFiles, log: o.log });
  });
}
export async function fetchOciManifestAndConfig(imageRef: string, opts: { arch?: string; accelerator?: GithubAcceleratorConfig | null; fetchImpl?: typeof fetch; connectTimeoutMs?: number; stallTimeoutMs?: number; maxTotalMs?: number; maxBytes?: number; verifyDigest?: boolean } = {}) {
  const img = parseOciImageRef(imageRef), scope = `repository:${img.repository}:pull`, base = `${img.protocol}://${img.registry}/v2/${img.repository}`, accept = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json", fetchImpl = opts.fetchImpl ?? fetch;
  const regOpts = { accelerator: opts.accelerator, connectTimeoutMs: opts.connectTimeoutMs, stallTimeoutMs: opts.stallTimeoutMs, maxTotalMs: opts.maxTotalMs, maxBytes: opts.maxBytes };
  const getJson = async <T>(url: string, acc: string, expectedDigest?: string, label?: string): Promise<{ data: T; buf: Buffer }> => { const buf = await fetchOciRegistryBuffer(url, acc, scope, fetchImpl, { ...regOpts, ...(opts.verifyDigest && expectedDigest ? { expectedDigest, label } : {}) }); return { data: JSON.parse(buf.toString("utf8")) as T, buf }; };
  const top = await getJson<any>(`${base}/manifests/${encodeURIComponent(img.tag)}`, accept), arch = (opts.arch || process.arch) === "arm64" ? "arm64" : "amd64";
  let manifest = top.data, digest = sha256(top.buf);
  if (Array.isArray(manifest.manifests)) {
    const sel = manifest.manifests.find((x: any) => x?.platform?.os === "linux" && x?.platform?.architecture === arch) || manifest.manifests.find((x: any) => x?.platform?.os === "linux" && x?.platform?.architecture === "amd64") || manifest.manifests.find((x: any) => x?.platform?.os === "linux") || manifest.manifests[0];
    if (!sel?.digest) throw new Error("Docker 镜像清单中未找到可用的 Linux 平台摘要");
    digest = String(sel.digest); manifest = (await getJson<any>(`${base}/manifests/${encodeURIComponent(digest)}`, accept, digest, "平台镜像清单")).data;
  }
  const cfgDigest = String(manifest?.config?.digest || ""); if (!cfgDigest) throw new Error("Docker 镜像缺少 config digest");
  const cfg = (await getJson<OciImageConfig>(`${base}/blobs/${encodeURIComponent(cfgDigest)}`, "application/vnd.oci.image.config.v1+json, application/vnd.docker.container.image.v1+json, application/json", cfgDigest, "镜像配置")).data;
  const labels = cfg.config?.Labels || cfg.container_config?.Labels || {}, envs = Array.isArray(cfg.config?.Env) ? cfg.config.Env : [], envVal = (n: string) => envs.find((x) => x.startsWith(`${n}=`))?.slice(n.length + 1) ?? "";
  return { img, scope, base, manifest, digest, cfg, version: normVer(labels["org.opencontainers.image.version"] || labels["org.justforward.version"] || labels["io.justforward.version"] || envVal("JUSTFORWARD_IMAGE_VERSION") || envVal("JUSTFORWARD_VERSION")), agentVersion: normVer(envVal("JUSTFORWARD_AGENT_VERSION")) };
}
export async function installDockerPanelOverlayFromRegistry(opts: { targetVersion: string; imageRef: string; arch?: string; runtimeRoot?: string; repoUrl?: string; accelerator?: GithubAcceleratorConfig | null; fetchImpl?: typeof fetch; connectTimeoutMs?: number; stallTimeoutMs?: number; maxTotalMs?: number; onLog?: (m: string) => void }): Promise<InstalledOverlayState> {
  const fetchImpl = opts.fetchImpl ?? fetch, log = opts.onLog ?? (() => {}), target = normVer(opts.targetVersion);
  if (!isReleaseSemver(target)) throw new Error(`目标版本号格式无效：${opts.targetVersion}`);
  const root = path.resolve(opts.runtimeRoot || getPanelRuntimeRoot()), img = parseOciImageRef(opts.imageRef), connectTimeoutMs = opts.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS, stallTimeoutMs = opts.stallTimeoutMs ?? DEFAULT_STALL_TIMEOUT_MS, maxTotalMs = opts.maxTotalMs ?? DEFAULT_MAX_TOTAL_MS, accel = effectiveGithubAccelerator(opts.accelerator);
  if (img.registry.toLowerCase() === "ghcr.io" && (Boolean(opts.repoUrl) || accel.enabled)) { const rel = await tryInstallPanelOverlayFromGithubRelease({ target, imageRef: opts.imageRef, root, repoUrl: opts.repoUrl || GITHUB_REPO_URL, accelerator: accel, fetchImpl, connectTimeoutMs, stallTimeoutMs, maxTotalMs, log }); if (rel) return rel; }
  log(`[JustForward] Checking release assets for ${opts.imageRef}...`);
  const regOpts = { accelerator: accel, connectTimeoutMs, stallTimeoutMs, maxTotalMs };
  const { scope, base, manifest, digest, cfg, version: imgVer, agentVersion: cfgAgentVer } = await fetchOciManifestAndConfig(opts.imageRef, { ...regOpts, arch: opts.arch, fetchImpl, verifyDigest: true });
  if (!imgVer || imgVer !== target) throw new Error(`镜像版本校验不匹配：期望 v${target}，实际 ${imgVer ? `v${imgVer}` : "未知"}`);
  const agentVersion = cfgAgentVer || target, appLayers = selectOciAppLayers(Array.isArray(manifest?.layers) ? manifest.layers : [], cfg);
  log(`[JustForward] Pulling image layers (${appLayers.length} app layers)...`);
  return withStagingDir(root, target, async (relRoot, staging) => {
    let totalFiles = 0;
    for (let idx = 0; idx < appLayers.length; idx++) {
      const l = appLayers[idx], sizeHint = typeof l.size === "number" && l.size > 0 ? ` (${Math.max(1, Math.round(l.size / 1024))} KiB)` : "";
      log(`[JustForward] Pulling image layer ${idx + 1}/${appLayers.length}${sizeHint}...`);
      totalFiles += extractOciAppLayerTarGz(await fetchOciRegistryBuffer(`${base}/blobs/${encodeURIComponent(l.digest)}`, "application/octet-stream", scope, fetchImpl, { ...regOpts, expectedDigest: l.digest, label: `镜像应用层 ${l.digest.slice(0, 19)}`, maxBytes: MAX_LAYER_BYTES }), staging);
    }
    return activateExtractedOverlay({ root, relRoot, staging, target, agentVersion, imageRef: opts.imageRef, manifestDigest: digest, totalFiles, log });
  });
}
