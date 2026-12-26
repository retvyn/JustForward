import { createHash, randomInt } from "node:crypto";
import { randomId } from "./session";
import { createLazySweep, pruneMapEntries, setBoundedMapValue } from "./boundedCache";
import { registerDatabaseCloseHook } from "./dbRuntime";
import { getSetting } from "./repositories/settingsRepository";
import { normalizeClientIp } from "./backendListener";
import { LOCAL_CAPTCHA_KINDS, normalizeAuthCaptchaProvider, type AuthCaptchaMode, type AuthCaptchaProvider, type LocalCaptchaKind, type PublicAuthCaptchaConfig } from "../shared/const";

const CAPTCHA_W = 300, CAPTCHA_H = 156, SLIDER_SIZE = 44, SLIDER_TOL = 8, WORD_TOL = 24, ROTATE_TOL = 14, CONCAT_TOL = 8;
const WORD_POOL = [..."春风山川星河云海明月清泉松竹梅兰归林晨光青岚白露长空微澜晴雪飞鸿孤帆远影翠霞秋水石桥江舟听雨落花烟波苍穹极光"];
type Plate = { bg: string; sub: string; surf: string; grid: string; ink: string; mid: string; acc: string; accSoft: string; cut: string; tok: string };
const PLATES: readonly Plate[] = [
  { bg: "#fafafa", sub: "#f0f0f0", surf: "#ffffff", grid: "#dcdcdc", ink: "#171717", mid: "#666666", acc: "#297a3a", accSoft: "rgba(41,122,58,0.15)", cut: "rgba(23,23,23,0.24)", tok: "rgba(255,255,255,0.95)" },
  { bg: "#101010", sub: "#1b1b1b", surf: "#222222", grid: "#2f2f2f", ink: "#f0f0f0", mid: "#9a9a9a", acc: "#3dd68c", accSoft: "rgba(61,214,140,0.16)", cut: "rgba(0,0,0,0.74)", tok: "rgba(18,18,18,0.95)" },
];
let plateFlip = randomInt(2);
const pickPlate = () => PLATES[(plateFlip = 1 - plateFlip)];
const svgDoc = (w: number, h: number, body: string) => `data:image/svg+xml;base64,${Buffer.from(`<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" shape-rendering="geometricPrecision">${body}</svg>`, "utf8").toString("base64")}`;
function renderBg(w: number, h: number, p: Plate): string {
  const step = randomInt(18, 28), cx = randomInt(70, w - 70), cy = randomInt(40, h - 40), ph = randomInt(0, 628) / 100, a = randomInt(16, 30), wave: string[] = [];
  for (let x = 8; x <= w - 8; x += 6) wave.push(`${x},${(h * 0.52 + Math.sin(x * 0.045 + ph) * a + Math.cos(x * 0.09 - ph) * 9).toFixed(1)}`);
  const rings = [20, 42, 68].map((r, i) => `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${i === 1 ? p.acc : p.grid}" stroke-width="${i === 1 ? 1.2 : 0.9}"${i === 2 ? ' stroke-dasharray="4 3"' : ""}/>`).join("");
  return `<defs><pattern id="jf_g" width="${step}" height="${step}" patternUnits="userSpaceOnUse"><path d="M ${step} 0 L 0 0 0 ${step}" fill="none" stroke="${p.grid}" stroke-width="0.8"/></pattern></defs><rect width="${w}" height="${h}" fill="${p.bg}"/><rect width="${w}" height="${h}" fill="url(#jf_g)"/>${rings}<line x1="10" y1="${cy}" x2="${w - 10}" y2="${cy}" stroke="${p.mid}" stroke-width="0.8" opacity="0.5"/><line x1="${cx}" y1="10" x2="${cx}" y2="${h - 10}" stroke="${p.mid}" stroke-width="0.8" opacity="0.5"/><polyline points="${wave.join(" ")}" fill="none" stroke="${p.ink}" stroke-width="1.7"/><circle cx="${cx}" cy="${cy}" r="3.5" fill="${p.acc}"/>`;
}
const jigsawPath = (x: number, y: number, s: number) => { const t = 7.5, m = s / 2; return `M ${x} ${y} L ${x + m - t} ${y} C ${x + m - t} ${y - t}, ${x + m + t} ${y - t}, ${x + m + t} ${y} L ${x + s} ${y} L ${x + s} ${y + m - t} C ${x + s + t} ${y + m - t}, ${x + s + t} ${y + m + t}, ${x + s} ${y + m + t} L ${x + s} ${y + s} L ${x} ${y + s} Z`; };
function generateSliderCaptcha() {
  const p = pickPlate(), pieceWidth = SLIDER_SIZE + 16, targetX = randomInt(84, CAPTCHA_W - SLIDER_SIZE - 24), targetY = randomInt(24, CAPTCHA_H - SLIDER_SIZE - 22), scene = renderBg(CAPTCHA_W, CAPTCHA_H, p), sp = jigsawPath(targetX, targetY, SLIDER_SIZE), pp = jigsawPath(6, targetY, SLIDER_SIZE);
  return { targetX, targetY, width: CAPTCHA_W, height: CAPTCHA_H, pieceWidth, maxSlideX: CAPTCHA_W - SLIDER_SIZE - 12, bgDataUrl: svgDoc(CAPTCHA_W, CAPTCHA_H, `${scene}<path d="${sp}" fill="${p.cut}" stroke="${p.ink}" stroke-width="1.2" stroke-dasharray="3 2.5"/>`), pieceDataUrl: svgDoc(pieceWidth, CAPTCHA_H, `<defs><clipPath id="jf_pc"><path d="${pp}"/></clipPath></defs><g clip-path="url(#jf_pc)"><g transform="translate(${6 - targetX}, 0)">${scene}</g></g><path d="${pp}" fill="none" stroke="${p.surf}" stroke-width="2.4" opacity="0.8"/><path d="${pp}" fill="none" stroke="${p.acc}" stroke-width="1.5"/>`) };
}
function generateWordClickCaptcha() {
  const p = pickPlate(), scene = renderBg(CAPTCHA_W, CAPTCHA_H, p), pool = [...WORD_POOL], items: Array<{ char: string; x: number; y: number; angle: number }> = [];
  for (const [minX, maxX] of [[34, 76], [98, 138], [160, 202], [224, 266]].sort(() => randomInt(3) - 1)) {
    let x = randomInt(minX, maxX + 1), y = randomInt(34, CAPTCHA_H - 33);
    for (let a = 0; a < 24; a++) { const cx = randomInt(minX, maxX + 1), cy = randomInt(34, CAPTCHA_H - 33); if (items.every((prev) => Math.hypot(prev.x - cx, prev.y - cy) >= 58)) { x = cx; y = cy; break; } }
    items.push({ char: pool.splice(randomInt(pool.length), 1)[0], x, y, angle: randomInt(-16, 17) });
  }
  const glyphs = items.map((it) => `<g transform="translate(${it.x}, ${it.y})"><circle cx="0" cy="0" r="20" fill="${p.tok}" stroke="${p.ink}" stroke-width="1.35"/><text x="0" y="7" text-anchor="middle" transform="rotate(${it.angle})" font-size="20" font-weight="600" font-family="system-ui,-apple-system,'PingFang SC','Noto Sans CJK SC',sans-serif" fill="${p.ink}">${it.char}</text></g>`).join(""), targets = items.slice(0, 3).map(({ char, x, y }) => ({ char, x, y }));
  return { width: CAPTCHA_W, height: CAPTCHA_H, promptChars: targets.map((t) => t.char), targets, bgDataUrl: svgDoc(CAPTCHA_W, CAPTCHA_H, `${scene}${glyphs}`) };
}
function generateRotateCaptcha() {
  const p = pickPlate(), size = 148, cx = 74, cy = 74, initialAngle = randomInt(55, 306), hy = cy + 16;
  const body = `<rect width="${size}" height="${size}" fill="${p.bg}"/><rect y="${hy}" width="${size}" height="${size - hy}" fill="${p.ink}"/><line x1="0" y1="${hy}" x2="${size}" y2="${hy}" stroke="${p.acc}" stroke-width="2"/><polygon points="${cx},18 ${cx + 12},${cy} ${cx},${cy - 6} ${cx - 12},${cy}" fill="${p.acc}"/><polygon points="${cx},24 ${cx + 5},${hy} ${cx - 5},${hy}" fill="${p.ink}"/><circle cx="${cx}" cy="${cy}" r="7" fill="${p.surf}" stroke="${p.ink}" stroke-width="2"/>`;
  return { size, initialAngle, targetAngle: (360 - initialAngle) % 360, imageDataUrl: svgDoc(size, size, `<defs><clipPath id="jf_rd"><circle cx="${cx}" cy="${cy}" r="70"/></clipPath></defs><g clip-path="url(#jf_rd)">${body}</g><circle cx="${cx}" cy="${cy}" r="70" fill="none" stroke="${p.mid}" stroke-width="1.3"/>`) };
}
function generateConcatCaptcha() {
  const p = pickPlate(), splitY = randomInt(64, 92), targetX = randomInt(54, CAPTCHA_W - 64), x1 = randomInt(44, 110), x2 = randomInt(160, 248);
  const full = `${renderBg(CAPTCHA_W, CAPTCHA_H, p)}<rect x="${x1 - 5}" y="18" width="10" height="${CAPTCHA_H - 36}" fill="${p.surf}" stroke="${p.ink}" stroke-width="1.3"/><polygon points="${x2},${splitY - 16} ${x2 + 10},${splitY} ${x2},${splitY + 16} ${x2 - 10},${splitY}" fill="${p.accSoft}" stroke="${p.acc}" stroke-width="1.8"/>`;
  return { width: CAPTCHA_W, height: CAPTCHA_H, splitY, targetX, maxSlideX: CAPTCHA_W, bgDataUrl: svgDoc(CAPTCHA_W, CAPTCHA_H, full), topDataUrl: svgDoc(CAPTCHA_W, splitY, `<g transform="translate(${-targetX}, 0)">${full}</g><g transform="translate(${CAPTCHA_W - targetX}, 0)">${full}</g><line x1="0" y1="${splitY - 0.75}" x2="${CAPTCHA_W}" y2="${splitY - 0.75}" stroke="${p.acc}" stroke-width="1.5"/>`) };
}
export type AuthCaptchaRuntimeConfig = { enabled: boolean; mode: AuthCaptchaMode; provider: AuthCaptchaProvider; turnstileSiteKey: string; turnstileSecretKey: string };
export function resolveAuthCaptchaConfig(s: { authCaptchaEnabled?: string | null; authCaptchaProvider?: string | null; authTurnstileSiteKey?: string | null; authTurnstileSecretKey?: string | null }): AuthCaptchaRuntimeConfig {
  const turnstileSiteKey = String(s.authTurnstileSiteKey ?? "").trim(), turnstileSecretKey = String(s.authTurnstileSecretKey ?? "").trim();
  return { enabled: s.authCaptchaEnabled !== "false", mode: turnstileSiteKey && turnstileSecretKey ? "turnstile" : "local", provider: normalizeAuthCaptchaProvider(s.authCaptchaProvider), turnstileSiteKey, turnstileSecretKey };
}
export const toPublicAuthCaptchaConfig = (c: AuthCaptchaRuntimeConfig): PublicAuthCaptchaConfig => ({ enabled: c.enabled, mode: c.mode, provider: c.provider, turnstileSiteKey: c.mode === "turnstile" ? c.turnstileSiteKey : "" });
export async function getAuthCaptchaConfig(): Promise<AuthCaptchaRuntimeConfig> {
  const [authCaptchaEnabled, authCaptchaProvider, authTurnstileSiteKey, authTurnstileSecretKey] = await Promise.all(["authCaptchaEnabled", "authCaptchaProvider", "authTurnstileSiteKey", "authTurnstileSecretKey"].map(getSetting));
  return resolveAuthCaptchaConfig({ authCaptchaEnabled, authCaptchaProvider, authTurnstileSiteKey, authTurnstileSecretKey });
}
export type { LocalCaptchaKind };
export const LOGIN_CAPTCHA_FAILURE_THRESHOLD = 0, LOGIN_CAPTCHA_REQUIREMENT_TTL_MS = 900_000, CAPTCHA_CHALLENGE_TTL_MS = 300_000, CAPTCHA_REFRESH_WINDOW_MS = 60_000, CAPTCHA_REFRESH_MAX_PER_WINDOW = 10, TURNSTILE_REPLAY_TTL_MS = 600_000, TURNSTILE_VERIFY_TIMEOUT_MS = 5_000, TURNSTILE_SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
export type CaptchaPurpose = "login" | "register";
export type ClickPoint = { x: number; y: number };
export type CaptchaVerifyInput = { turnstileToken?: string; captchaId?: string; captchaType?: LocalCaptchaKind; sliderValue?: number; clickPoints?: ClickPoint[] };
type TurnstileFetcher = (url: string, init: RequestInit) => Promise<{ ok: boolean; json(): Promise<unknown> }>;
type StoredChallenge = { expiresAt: number; ip: string; purpose: CaptchaPurpose; verified?: boolean } & ({ kind: "slider" | "concat"; targetX: number } | { kind: "word_click"; targets: Array<{ char: string; x: number; y: number }> } | { kind: "rotate"; targetAngle: number });
export class CaptchaRefreshRateLimitError extends Error { constructor(public readonly retryAfterSeconds: number) { super("CAPTCHA_REFRESH_RATE_LIMITED"); this.name = "CaptchaRefreshRateLimitError"; } }
const hashToken = (t: string) => createHash("sha256").update(t).digest("hex"), angularDelta = (a: number, b: number) => Math.abs((((a - b) % 360) + 540) % 360 - 180), boundUser = (u: string) => { const s = String(u || "").trim().toLowerCase(); return s.length > 128 ? `sha256:${hashToken(s)}` : s; };
export class AuthCaptchaService {
  private readonly challenges = new Map<string, StoredChallenge>(); private readonly turnstileReplay = new Map<string, number>(); private readonly loginFailures = new Map<string, { count: number; lastFailureAt: number }>(); private readonly refreshTimes = new Map<string, number[]>();
  private readonly ttlMs: number; private readonly reqTtlMs: number; private readonly failThresh: number; private readonly refreshWinMs: number; private readonly refreshMax: number; private readonly maxChallenges: number; private readonly maxRateKeys: number; private readonly replayTtlMs: number; private readonly maxReplayKeys: number; private readonly fetcher: TurnstileFetcher;
  private lastReplayPruneAt = 0;
  private readonly sweep = createLazySweep(300_000, () => !this.challenges.size && !this.turnstileReplay.size && !this.loginFailures.size && !this.refreshTimes.size, () => this.pruneExpired());
  constructor(opts: { challengeTtlMs?: number; requirementTtlMs?: number; failureThreshold?: number; refreshWindowMs?: number; refreshMaxPerWindow?: number; maxChallenges?: number; maxRateLimitKeys?: number; turnstileReplayTtlMs?: number; maxTurnstileReplayKeys?: number; turnstileFetcher?: TurnstileFetcher } = {}) {
    this.ttlMs = opts.challengeTtlMs ?? CAPTCHA_CHALLENGE_TTL_MS; this.reqTtlMs = opts.requirementTtlMs ?? LOGIN_CAPTCHA_REQUIREMENT_TTL_MS; this.failThresh = opts.failureThreshold ?? LOGIN_CAPTCHA_FAILURE_THRESHOLD; this.refreshWinMs = opts.refreshWindowMs ?? CAPTCHA_REFRESH_WINDOW_MS; this.refreshMax = opts.refreshMaxPerWindow ?? CAPTCHA_REFRESH_MAX_PER_WINDOW; this.maxChallenges = opts.maxChallenges ?? 5_000; this.maxRateKeys = opts.maxRateLimitKeys ?? 50_000; this.replayTtlMs = opts.turnstileReplayTtlMs ?? TURNSTILE_REPLAY_TTL_MS; this.maxReplayKeys = opts.maxTurnstileReplayKeys ?? 10_000; this.fetcher = opts.turnstileFetcher ?? ((u, i) => fetch(u, i));
  }
  private loginKey = (ip: string, u: string) => `${normalizeClientIp(ip)}:${boundUser(u)}`;
  pickRandomLocalKind = (): LocalCaptchaKind => LOCAL_CAPTCHA_KINDS[randomInt(LOCAL_CAPTCHA_KINDS.length)];
  createLocalChallenge(provider: AuthCaptchaProvider, ip: string, purpose: CaptchaPurpose, requestedType?: LocalCaptchaKind, now = Date.now()) {
    const kind: LocalCaptchaKind = provider === "random" ? (requestedType ?? this.pickRandomLocalKind()) : (() => { if (requestedType && requestedType !== provider) throw new Error("CAPTCHA_PROVIDER_MISMATCH"); return provider; })();
    const key = normalizeClientIp(ip), cutoff = now - this.refreshWinMs, active = (this.refreshTimes.get(key) || []).filter((ts) => ts > cutoff);
    if (active.length >= this.refreshMax) { setBoundedMapValue(this.refreshTimes, key, active, this.maxRateKeys); this.sweep.sync(); throw new CaptchaRefreshRateLimitError(Math.max(1, Math.ceil((active[0] + this.refreshWinMs - now) / 1000))); }
    active.push(now); setBoundedMapValue(this.refreshTimes, key, active, this.maxRateKeys);
    if (this.challenges.size >= this.maxChallenges) { pruneMapEntries(this.challenges, (c) => c.expiresAt <= now); while (this.challenges.size >= this.maxChallenges) { const k = this.challenges.keys().next().value; if (!k) break; this.challenges.delete(k); } }
    const captchaId = randomId(20), expiresInSeconds = Math.floor(this.ttlMs / 1000), meta = { expiresAt: now + this.ttlMs, ip: key, purpose };
    const store = <T extends Record<string, unknown>>(ch: StoredChallenge, pub: T) => { this.challenges.set(captchaId, ch); this.sweep.sync(); return { kind: ch.kind, captchaId, ...pub, expiresInSeconds }; };
    if (kind === "slider") { const { targetX, targetY: _, ...pub } = generateSliderCaptcha(); return store({ kind: "slider", targetX, ...meta }, pub) as { kind: "slider"; captchaId: string; expiresInSeconds: number } & typeof pub; }
    if (kind === "word_click") { const { targets, ...pub } = generateWordClickCaptcha(); return store({ kind: "word_click", targets, ...meta }, pub) as { kind: "word_click"; captchaId: string; expiresInSeconds: number } & typeof pub; }
    if (kind === "rotate") { const { targetAngle, ...pub } = generateRotateCaptcha(); return store({ kind: "rotate", targetAngle, ...meta }, pub) as { kind: "rotate"; captchaId: string; expiresInSeconds: number } & typeof pub; }
    const { targetX, ...pub } = generateConcatCaptcha(); return store({ kind: "concat", targetX, ...meta }, pub) as { kind: "concat"; captchaId: string; expiresInSeconds: number } & typeof pub;
  }
  private matchesLocalChallenge(ch: StoredChallenge, input: CaptchaVerifyInput): boolean {
    if (ch.kind !== "word_click") return typeof input.sliderValue === "number" && Number.isFinite(input.sliderValue) && (ch.kind === "rotate" ? angularDelta(input.sliderValue, ch.targetAngle) <= ROTATE_TOL : Math.abs(input.sliderValue - ch.targetX) <= (ch.kind === "slider" ? SLIDER_TOL : CONCAT_TOL));
    const pts = input.clickPoints; return Array.isArray(pts) && pts.length === ch.targets.length && ch.targets.every((t, i) => { const p = pts[i]; return p && typeof p.x === "number" && typeof p.y === "number" && Number.isFinite(p.x) && Number.isFinite(p.y) && Math.hypot(p.x - t.x, p.y - t.y) <= WORD_TOL; });
  }
  private checkMeta = (ch: StoredChallenge, provider: AuthCaptchaProvider, input: CaptchaVerifyInput, ip: string, purpose: CaptchaPurpose, now: number) => ch.expiresAt > now && ch.ip === normalizeClientIp(ip) && ch.purpose === purpose && (provider === "random" || ch.kind === provider) && (!input.captchaType || input.captchaType === ch.kind);
  preverifyLocalChallenge(provider: AuthCaptchaProvider, input: CaptchaVerifyInput, ip: string, purpose: CaptchaPurpose, now = Date.now()): boolean {
    const id = String(input.captchaId || "").trim(), ch = id ? this.challenges.get(id) : undefined; if (!ch) return false;
    if (!this.checkMeta(ch, provider, input, ip, purpose, now)) { this.challenges.delete(id); return false; }
    if (ch.verified) return true;
    if (!this.matchesLocalChallenge(ch, input)) { this.challenges.delete(id); return false; }
    ch.verified = true; return true;
  }
  verifyLocalChallenge(provider: AuthCaptchaProvider, input: CaptchaVerifyInput, ip: string, purpose: CaptchaPurpose, now = Date.now()): boolean {
    const id = String(input.captchaId || "").trim(), ch = id ? this.challenges.get(id) : undefined; if (!ch) return false;
    this.challenges.delete(id); return this.checkMeta(ch, provider, input, ip, purpose, now) && (ch.verified ? true : this.matchesLocalChallenge(ch, input));
  }
  async verifyTurnstileToken(secretKey: string, token: string, now = Date.now()): Promise<boolean> {
    const sec = String(secretKey || "").trim(), tok = String(token || "").trim(); if (!sec || !tok || tok.length > 2048) return false;
    if (this.turnstileReplay.size > 0 && (now - this.lastReplayPruneAt >= 10_000 || now < this.lastReplayPruneAt || this.turnstileReplay.size >= this.maxReplayKeys)) { this.lastReplayPruneAt = now; pruneMapEntries(this.turnstileReplay, (exp) => exp <= now); }
    const dig = hashToken(tok); if ((this.turnstileReplay.get(dig) || 0) > now) return false;
    setBoundedMapValue(this.turnstileReplay, dig, now + this.replayTtlMs, this.maxReplayKeys); this.sweep.sync();
    try { const res = await this.fetcher(TURNSTILE_SITEVERIFY_URL, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ secret: sec, response: tok }).toString(), signal: AbortSignal.timeout(TURNSTILE_VERIFY_TIMEOUT_MS) }); return res.ok && ((await res.json()) as { success?: unknown } | null)?.success === true; }
    catch (e) { console.warn(`[Auth] Turnstile verification failed: ${e instanceof Error ? e.message : String(e)}`); return false; }
  }
  hasAnyResponsePayload = (i: CaptchaVerifyInput) => Boolean(i.turnstileToken || i.captchaId || i.sliderValue !== undefined || (Array.isArray(i.clickPoints) && i.clickPoints.length > 0));
  verifyResponse(policy: AuthCaptchaProvider | Pick<AuthCaptchaRuntimeConfig, "mode" | "provider" | "turnstileSecretKey">, input: CaptchaVerifyInput, ip: string, purpose: CaptchaPurpose, now = Date.now()): Promise<boolean> {
    const mode = typeof policy === "string" ? "local" : policy.mode, provider = typeof policy === "string" ? policy : policy.provider, secret = typeof policy === "string" ? "" : policy.turnstileSecretKey;
    const hasTs = Boolean(input.turnstileToken), hasLocal = Boolean(input.captchaId || input.sliderValue !== undefined || (input.clickPoints && input.clickPoints.length > 0));
    return mode === "turnstile" ? (!hasTs || hasLocal ? Promise.resolve(false) : this.verifyTurnstileToken(secret, input.turnstileToken!, now)) : Promise.resolve(!hasTs && hasLocal && this.verifyLocalChallenge(provider, input, ip, purpose, now));
  }
  recordLoginFailure(ip: string, username: string, now = Date.now()) { const k = this.loginKey(ip, username), e = this.loginFailures.get(k); setBoundedMapValue(this.loginFailures, k, e && now - e.lastFailureAt < this.reqTtlMs ? { count: e.count + 1, lastFailureAt: now } : { count: 1, lastFailureAt: now }, this.maxRateKeys); this.sweep.sync(); }
  requiresLoginCaptcha(ip: string, username: string, now = Date.now()) { if (this.failThresh <= 0) return true; const k = this.loginKey(ip, username), e = this.loginFailures.get(k); if (!e) return false; if (now - e.lastFailureAt >= this.reqTtlMs) { this.loginFailures.delete(k); return false; } return e.count >= this.failThresh; }
  clearLoginCaptchaRequirement = (ip: string, username: string) => { this.loginFailures.delete(this.loginKey(ip, username)); };
  pruneExpired(now = Date.now()) {
    pruneMapEntries(this.challenges, (c) => c.expiresAt <= now); pruneMapEntries(this.turnstileReplay, (exp) => exp <= now); pruneMapEntries(this.loginFailures, (e) => now - e.lastFailureAt >= this.reqTtlMs);
    const cutoff = now - this.refreshWinMs; for (const [k, ts] of this.refreshTimes) { const a = ts.filter((t) => t > cutoff); if (a.length) this.refreshTimes.set(k, a); else this.refreshTimes.delete(k); }
    this.sweep.sync();
  }
  clear() { this.challenges.clear(); this.loginFailures.clear(); this.refreshTimes.clear(); this.turnstileReplay.clear(); this.lastReplayPruneAt = 0; this.sweep.stop(); }
  peekChallengeForTest = (id: string) => this.challenges.get(id);
  stateSizesForTest = () => ({ challenges: this.challenges.size, loginFailures: this.loginFailures.size, refreshTimestamps: this.refreshTimes.size, turnstileReplayCache: this.turnstileReplay.size });
  hasActivePruneTimerForTest = () => this.sweep.active();
  clearForTest = () => this.clear();
}
export const authCaptcha = new AuthCaptchaService();
registerDatabaseCloseHook(() => authCaptcha.clear());
export type AuthRateLimitState = { limited: boolean; retryAfterSeconds: number };
type FailureEntry = { count: number; lastFailAt: number };
export const LOGIN_FAIL_WINDOW_MS = 1_800_000, LOGIN_BLOCK_MS = 900_000, LOGIN_BLOCK_THRESHOLD_PER_ACCOUNT = 8, LOGIN_BLOCK_THRESHOLD_PER_IP = 40;
const pairStore = new Map<string, FailureEntry>(), accountStore = new Map<string, FailureEntry>(), ipStore = new Map<string, FailureEntry>(), MAX_RL_KEYS = 50_000;
const rlSweep = createLazySweep(300_000, () => !pairStore.size && !accountStore.size && !ipStore.size, () => pruneAuthRateLimitState());
export const getAuthAttemptKey = (ip: string, user: string) => `${normalizeClientIp(ip)}:${boundUser(user)}`;
const activeRlEntry = (store: Map<string, FailureEntry>, key: string, now = Date.now()) => { const e = store.get(key); return !e ? null : now - e.lastFailAt < LOGIN_FAIL_WINDOW_MS ? e : (store.delete(key), null); };
const recordRl = (store: Map<string, FailureEntry>, key: string, now = Date.now()) => { const e = activeRlEntry(store, key, now); setBoundedMapValue(store, key, e ? (e.count += 1, e.lastFailAt = now, e) : { count: 1, lastFailAt: now }, MAX_RL_KEYS); rlSweep.sync(); };
export const recordAuthFailure = (ip: string, user: string, now = Date.now()) => { recordRl(pairStore, getAuthAttemptKey(ip, user), now); recordRl(accountStore, boundUser(user), now); recordRl(ipStore, normalizeClientIp(ip), now); };
export const recordPasswordFailure = (ip: string, user: string, now = Date.now()) => { recordRl(pairStore, getAuthAttemptKey(ip, user), now); recordRl(ipStore, normalizeClientIp(ip), now); };
export function authRateLimitState(ip: string, user: string, now = Date.now()): AuthRateLimitState {
  for (const [store, key, threshold] of [[pairStore, getAuthAttemptKey(ip, user), LOGIN_BLOCK_THRESHOLD_PER_ACCOUNT], [accountStore, boundUser(user), LOGIN_BLOCK_THRESHOLD_PER_ACCOUNT], [ipStore, normalizeClientIp(ip), LOGIN_BLOCK_THRESHOLD_PER_IP]] as const) {
    const e = activeRlEntry(store, key, now); if (e && e.count >= threshold && e.lastFailAt + LOGIN_BLOCK_MS > now) return { limited: true, retryAfterSeconds: Math.max(1, Math.ceil((e.lastFailAt + LOGIN_BLOCK_MS - now) / 1000)) };
  }
  return { limited: false, retryAfterSeconds: 0 };
}
export const clearAuthAccountFailures = (ip: string, user: string) => { pairStore.delete(getAuthAttemptKey(ip, user)); accountStore.delete(boundUser(user)); rlSweep.sync(); };
export const pruneAuthRateLimitState = (now = Date.now()) => { const exp = (e: FailureEntry) => now - e.lastFailAt >= LOGIN_FAIL_WINDOW_MS; pruneMapEntries(pairStore, exp); pruneMapEntries(accountStore, exp); pruneMapEntries(ipStore, exp); rlSweep.sync(); };
export const clearAuthRateLimitState = () => { pairStore.clear(); accountStore.clear(); ipStore.clear(); rlSweep.stop(); }, clearAuthRateLimitStateForTests = clearAuthRateLimitState;
export const authRateLimitStoreSizesForTests = () => ({ failures: pairStore.size + accountStore.size + ipStore.size }), hasAuthRateLimitPruneTimerForTests = () => rlSweep.active();
registerDatabaseCloseHook(clearAuthRateLimitState);
