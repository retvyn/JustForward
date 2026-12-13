import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { APP_VERSION, isReleaseSemver } from "../shared/versions";
import { isDockerRuntime } from "./backendListener";

export const DEFAULT_PANEL_RUNTIME_ROOT = "/data/.panel-runtime";
const MAX_LAYER_BYTES = 40 * 1024 * 1024;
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

async function fetchRegBuf(url: string, accept: string, scope: string, fetchImpl: typeof fetch): Promise<Buffer> {
  const ua = `JustForward/${APP_VERSION}`, hdrs: Record<string, string> = { Accept: accept, "Cache-Control": "no-cache", Pragma: "no-cache", "User-Agent": ua };
  const get = (u: string | URL, h: Record<string, string>) => fetchImpl(u, { cache: "no-store", headers: h, signal: AbortSignal.timeout(60_000) });
  let res = await get(url, hdrs);
  if (res.status === 401) {
    const h = res.headers.get("www-authenticate"), ch: Record<string, string> = {};
    if (h && /^Bearer\s+/i.test(h)) for (const [, k, v] of h.matchAll(/(\w+)="([^"]*)"/g)) ch[k] = v;
    await res.body?.cancel?.().catch(() => {});
    if (ch.realm) {
      const tu = new URL(ch.realm);
      if (tu.protocol !== "https:" && tu.protocol !== "http:") throw new Error(`Docker 镜像认证地址协议不受支持：${tu.protocol}`);
      if (ch.service) tu.searchParams.set("service", ch.service);
      tu.searchParams.set("scope", ch.scope || scope);
      const tr = await get(tu, { "User-Agent": ua });
      if (!tr.ok) throw new Error(`Docker 镜像令牌请求失败：${tr.status} ${tr.statusText}`);
      const td = await tr.json() as { token?: string; access_token?: string }, tok = td.token || td.access_token;
      if (!tok) throw new Error("Docker 镜像令牌为空");
      res = await get(url, { ...hdrs, Authorization: `Bearer ${tok}` });
    }
  }
  if (!res.ok) throw new Error(`Docker 镜像资源拉取失败：${res.status} ${res.statusText}`);
  return Buffer.from(await res.arrayBuffer());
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
  let off = 0, files = 0, pax: Record<string, string> = {}, gnuLong: string | null = null;
  while (off + 512 <= tar.length) {
    const hdr = tar.subarray(off, off + 512); if (hdr.every((b) => b === 0)) break; off += 512;
    const name = tarStr(hdr, 0, 100), prefix = tarStr(hdr, 345, 155), flag = String.fromCharCode(hdr[156]);
    const hSize = tarOct(hdr, 124, 12), pSize = pax.size ? Number.parseInt(pax.size, 10) : NaN;
    const size = Number.isFinite(pSize) && pSize >= 0 ? pSize : hSize, mode = tarOct(hdr, 100, 8) & 0o777;
    if (off + size > tar.length) throw new Error("Truncated tar entry payload");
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

export async function installDockerPanelOverlayFromRegistry(opts: { targetVersion: string; imageRef: string; arch?: string; runtimeRoot?: string; fetchImpl?: typeof fetch; onLog?: (m: string) => void }): Promise<InstalledOverlayState> {
  const fetchImpl = opts.fetchImpl ?? fetch, log = opts.onLog ?? (() => {}), target = normVer(opts.targetVersion);
  if (!isReleaseSemver(target)) throw new Error(`目标版本号格式无效：${opts.targetVersion}`);
  const root = path.resolve(opts.runtimeRoot || getPanelRuntimeRoot()), img = parseRef(opts.imageRef);
  const scope = `repository:${img.repository}:pull`, base = `${img.protocol}://${img.registry}/v2/${img.repository}`;
  const accept = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
  log(`[JustForward] Checking release assets for ${opts.imageRef}...`);
  const topBuf = await fetchRegBuf(`${base}/manifests/${encodeURIComponent(img.tag)}`, accept, scope, fetchImpl);
  let manifest = JSON.parse(topBuf.toString("utf8")) as any, digest = sha256(topBuf);
  const arch = (opts.arch || process.arch) === "arm64" ? "arm64" : "amd64";
  if (Array.isArray(manifest.manifests)) {
    const sel = manifest.manifests.find((x: any) => x?.platform?.os === "linux" && x?.platform?.architecture === arch) || manifest.manifests.find((x: any) => x?.platform?.os === "linux" && x?.platform?.architecture === "amd64") || manifest.manifests.find((x: any) => x?.platform?.os === "linux") || manifest.manifests[0];
    if (!sel?.digest) throw new Error("Docker 镜像清单中未找到可用的 Linux 平台摘要");
    digest = String(sel.digest);
    const pb = await fetchRegBuf(`${base}/manifests/${encodeURIComponent(digest)}`, accept, scope, fetchImpl);
    assertSha256(pb, digest, "平台镜像清单"); manifest = JSON.parse(pb.toString("utf8"));
  }
  const cfgDigest = String(manifest?.config?.digest || ""); if (!cfgDigest) throw new Error("Docker 镜像缺少 config digest");
  const cfgBuf = await fetchRegBuf(`${base}/blobs/${encodeURIComponent(cfgDigest)}`, "application/vnd.oci.image.config.v1+json, application/vnd.docker.container.image.v1+json, application/json", scope, fetchImpl);
  assertSha256(cfgBuf, cfgDigest, "镜像配置");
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
    for (const l of appLayers) {
      const lb = await fetchRegBuf(`${base}/blobs/${encodeURIComponent(l.digest)}`, "application/octet-stream", scope, fetchImpl);
      if (lb.length > MAX_LAYER_BYTES) throw new Error(`镜像应用层体积超限：${lb.length} 字节（上限 ${MAX_LAYER_BYTES} 字节）`);
      assertSha256(lb, l.digest, `镜像应用层 ${l.digest.slice(0, 19)}`);
      totalFiles += extractOciAppLayerTarGz(lb, staging);
    }
    for (const f of REQUIRED_FILES) { const fp = path.join(staging, f); if (!fs.existsSync(fp) || fs.statSync(fp).size <= 0) throw new Error(`升级包完整性校验失败，缺少文件：${f}`); }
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
      imageRef: opts.imageRef,
      manifestDigest: digest,
      installedAt: new Date().toISOString(),
      ...(prevVersion && prevReleaseDir ? { previousVersion: prevVersion, previousAgentVersion: prevAgentVersion || prevVersion, previousReleaseDir: prevReleaseDir } : {}),
    };
    const json = `${JSON.stringify(state, null, 2)}\n`;
    fs.writeFileSync(path.join(staging, "release.json"), json, "utf8");
    fs.rmSync(releaseDir, { recursive: true, force: true }); fs.renameSync(staging, releaseDir);
    const tmpPtr = `${curPtr}.tmp.${process.pid}.${Date.now()}`;
    fs.writeFileSync(tmpPtr, json, "utf8"); fs.renameSync(tmpPtr, curPtr);
    const keepReleaseNames = new Set([`v${target}`, ...(prevReleaseDir ? [path.basename(prevReleaseDir)] : [])]);
    for (const e of fs.readdirSync(relRoot, { withFileTypes: true })) if (!keepReleaseNames.has(e.name)) fs.rmSync(path.join(relRoot, e.name), { recursive: true, force: true });
    for (const e of fs.readdirSync(root, { withFileTypes: true })) if (e.isDirectory() && e.name.startsWith("staging-")) fs.rmSync(path.join(root, e.name), { recursive: true, force: true });
    log(`[JustForward] Downloaded newer image bundle (${totalFiles} files verified).`);
    log(`[JustForward] Container restarting into v${target}...`);
    return state;
  } catch (err) { fs.rmSync(staging, { recursive: true, force: true }); throw err; }
}
