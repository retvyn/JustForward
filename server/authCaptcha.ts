import { createHash, randomInt } from "node:crypto";
import { nanoid } from "nanoid";
import { setBoundedMapValue } from "./boundedCache";
import { registerDatabaseCloseHook } from "./dbRuntime";
import { normalizeClientIp } from "./trustProxy";
import type { AuthCaptchaRuntimeConfig } from "./authCaptchaConfig";
import { LOCAL_CAPTCHA_KINDS, type AuthCaptchaProvider, type LocalCaptchaKind } from "../shared/authCaptcha";
import { LOCAL_CONCAT_TOLERANCE_PX, LOCAL_ROTATE_TOLERANCE_DEG, LOCAL_SLIDER_TOLERANCE_PX, LOCAL_WORD_CLICK_TOLERANCE_PX, generateConcatCaptcha, generateRotateCaptcha, generateSliderCaptcha, generateWordClickCaptcha } from "./localCaptchaGenerator";

export type { LocalCaptchaKind };
export const LOGIN_CAPTCHA_FAILURE_THRESHOLD = 0;
export const LOGIN_CAPTCHA_REQUIREMENT_TTL_MS = 15 * 60 * 1000;
export const CAPTCHA_CHALLENGE_TTL_MS = 5 * 60 * 1000;
export const CAPTCHA_REFRESH_WINDOW_MS = 60 * 1000;
export const CAPTCHA_REFRESH_MAX_PER_WINDOW = 10;
export const TURNSTILE_REPLAY_TTL_MS = 10 * 60 * 1000;
export const TURNSTILE_VERIFY_TIMEOUT_MS = 5_000;
export const TURNSTILE_SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

export type CaptchaPurpose = "login" | "register";
export type ClickPoint = { x: number; y: number };
export type CaptchaVerifyInput = { turnstileToken?: string; captchaId?: string; captchaType?: LocalCaptchaKind; sliderValue?: number; clickPoints?: ClickPoint[] };

type TurnstileFetcher = (url: string, init: RequestInit) => Promise<{ ok: boolean; json(): Promise<unknown> }>;
type StoredChallenge =
  | { kind: "slider" | "concat"; targetX: number; expiresAt: number; ip: string; purpose: CaptchaPurpose; verified?: boolean }
  | { kind: "word_click"; targets: Array<{ char: string; x: number; y: number }>; expiresAt: number; ip: string; purpose: CaptchaPurpose; verified?: boolean }
  | { kind: "rotate"; targetAngle: number; expiresAt: number; ip: string; purpose: CaptchaPurpose; verified?: boolean };

export class CaptchaRefreshRateLimitError extends Error {
  constructor(public readonly retryAfterSeconds: number) { super("CAPTCHA_REFRESH_RATE_LIMITED"); this.name = "CaptchaRefreshRateLimitError"; }
}

const hashToken = (t: string) => createHash("sha256").update(t).digest("hex");
const angularDelta = (a: number, b: number) => Math.abs((((a - b) % 360) + 540) % 360 - 180);
const boundUsernameKey = (u: string) => { const s = String(u || "").trim().toLowerCase(); return s.length > 128 ? `sha256:${hashToken(s)}` : s; };

export class AuthCaptchaService {
  private readonly challenges = new Map<string, StoredChallenge>();
  private readonly turnstileReplay = new Map<string, number>();
  private readonly loginFailures = new Map<string, { count: number; lastFailureAt: number }>();
  private readonly refreshTimes = new Map<string, number[]>();
  private readonly ttlMs: number; private readonly reqTtlMs: number; private readonly failThresh: number;
  private readonly refreshWinMs: number; private readonly refreshMax: number; private readonly maxChallenges: number;
  private readonly maxRateKeys: number; private readonly replayTtlMs: number; private readonly maxReplayKeys: number;
  private readonly fetcher: TurnstileFetcher;
  private lastReplayPruneAt = 0;
  private pruneTimer: ReturnType<typeof setInterval> | null = null;

  constructor(opts: { challengeTtlMs?: number; requirementTtlMs?: number; failureThreshold?: number; refreshWindowMs?: number; refreshMaxPerWindow?: number; maxChallenges?: number; maxRateLimitKeys?: number; turnstileReplayTtlMs?: number; maxTurnstileReplayKeys?: number; turnstileFetcher?: TurnstileFetcher } = {}) {
    this.ttlMs = opts.challengeTtlMs ?? CAPTCHA_CHALLENGE_TTL_MS;
    this.reqTtlMs = opts.requirementTtlMs ?? LOGIN_CAPTCHA_REQUIREMENT_TTL_MS;
    this.failThresh = opts.failureThreshold ?? LOGIN_CAPTCHA_FAILURE_THRESHOLD;
    this.refreshWinMs = opts.refreshWindowMs ?? CAPTCHA_REFRESH_WINDOW_MS;
    this.refreshMax = opts.refreshMaxPerWindow ?? CAPTCHA_REFRESH_MAX_PER_WINDOW;
    this.maxChallenges = opts.maxChallenges ?? 5_000;
    this.maxRateKeys = opts.maxRateLimitKeys ?? 50_000;
    this.replayTtlMs = opts.turnstileReplayTtlMs ?? TURNSTILE_REPLAY_TTL_MS;
    this.maxReplayKeys = opts.maxTurnstileReplayKeys ?? 10_000;
    this.fetcher = opts.turnstileFetcher ?? ((u, i) => fetch(u, i));
  }

  private loginKey = (ip: string, u: string) => `${normalizeClientIp(ip)}:${boundUsernameKey(u)}`;
  private stopPruneTimer() { if (this.pruneTimer) { clearInterval(this.pruneTimer); this.pruneTimer = null; } }
  private ensurePruneTimer() {
    if (this.pruneTimer) return;
    this.pruneTimer = setInterval(() => this.pruneExpired(), 300_000);
    this.pruneTimer.unref?.();
  }
  private isEmpty() { return this.challenges.size === 0 && this.turnstileReplay.size === 0 && this.loginFailures.size === 0 && this.refreshTimes.size === 0; }
  pickRandomLocalKind = (): LocalCaptchaKind => LOCAL_CAPTCHA_KINDS[randomInt(LOCAL_CAPTCHA_KINDS.length)];

  createLocalChallenge(provider: AuthCaptchaProvider, ip: string, purpose: CaptchaPurpose, requestedType?: LocalCaptchaKind, now = Date.now()) {
    const kind: LocalCaptchaKind = provider === "random" ? (requestedType ?? this.pickRandomLocalKind()) : (() => { if (requestedType && requestedType !== provider) throw new Error("CAPTCHA_PROVIDER_MISMATCH"); return provider; })();
    const key = normalizeClientIp(ip), cutoff = now - this.refreshWinMs;
    const active = (this.refreshTimes.get(key) || []).filter((ts) => ts > cutoff);
    if (active.length >= this.refreshMax) {
      setBoundedMapValue(this.refreshTimes, key, active, this.maxRateKeys);
      this.ensurePruneTimer();
      throw new CaptchaRefreshRateLimitError(Math.max(1, Math.ceil((active[0] + this.refreshWinMs - now) / 1000)));
    }
    active.push(now); setBoundedMapValue(this.refreshTimes, key, active, this.maxRateKeys);
    this.ensurePruneTimer();
    if (this.challenges.size >= this.maxChallenges) {
      for (const [id, c] of this.challenges) if (c.expiresAt <= now) this.challenges.delete(id);
      while (this.challenges.size >= this.maxChallenges) { const k = this.challenges.keys().next().value; if (!k) break; this.challenges.delete(k); }
    }
    const captchaId = nanoid(20), expiresInSeconds = Math.floor(this.ttlMs / 1000), meta = { expiresAt: now + this.ttlMs, ip: key, purpose };
    if (kind === "slider") { const { targetX, targetY: _, ...pub } = generateSliderCaptcha(); this.challenges.set(captchaId, { kind: "slider", targetX, ...meta }); return { kind: "slider" as const, captchaId, ...pub, expiresInSeconds }; }
    if (kind === "word_click") { const { targets, ...pub } = generateWordClickCaptcha(); this.challenges.set(captchaId, { kind: "word_click", targets, ...meta }); return { kind: "word_click" as const, captchaId, ...pub, expiresInSeconds }; }
    if (kind === "rotate") { const { targetAngle, ...pub } = generateRotateCaptcha(); this.challenges.set(captchaId, { kind: "rotate", targetAngle, ...meta }); return { kind: "rotate" as const, captchaId, ...pub, expiresInSeconds }; }
    const { targetX, ...pub } = generateConcatCaptcha(); this.challenges.set(captchaId, { kind: "concat", targetX, ...meta }); return { kind: "concat" as const, captchaId, ...pub, expiresInSeconds };
  }

  private matchesLocalChallenge(ch: StoredChallenge, input: CaptchaVerifyInput): boolean {
    if (ch.kind !== "word_click") {
      if (typeof input.sliderValue !== "number" || !Number.isFinite(input.sliderValue)) return false;
      if (ch.kind === "rotate") return angularDelta(input.sliderValue, ch.targetAngle) <= LOCAL_ROTATE_TOLERANCE_DEG;
      return Math.abs(input.sliderValue - ch.targetX) <= (ch.kind === "slider" ? LOCAL_SLIDER_TOLERANCE_PX : LOCAL_CONCAT_TOLERANCE_PX);
    }
    const pts = input.clickPoints;
    return Array.isArray(pts) && pts.length === ch.targets.length && ch.targets.every((t, i) => {
      const p = pts[i]; return p && typeof p.x === "number" && typeof p.y === "number" && Number.isFinite(p.x) && Number.isFinite(p.y) && Math.hypot(p.x - t.x, p.y - t.y) <= LOCAL_WORD_CLICK_TOLERANCE_PX;
    });
  }

  preverifyLocalChallenge(provider: AuthCaptchaProvider, input: CaptchaVerifyInput, ip: string, purpose: CaptchaPurpose, now = Date.now()): boolean {
    const id = String(input.captchaId || "").trim(), ch = id ? this.challenges.get(id) : undefined;
    if (!ch) return false;
    if (ch.expiresAt <= now || ch.ip !== normalizeClientIp(ip) || ch.purpose !== purpose || (provider !== "random" && ch.kind !== provider) || (input.captchaType && input.captchaType !== ch.kind)) {
      this.challenges.delete(id);
      return false;
    }
    if (ch.verified) return true;
    if (!this.matchesLocalChallenge(ch, input)) {
      this.challenges.delete(id);
      return false;
    }
    ch.verified = true;
    return true;
  }

  verifyLocalChallenge(provider: AuthCaptchaProvider, input: CaptchaVerifyInput, ip: string, purpose: CaptchaPurpose, now = Date.now()): boolean {
    const id = String(input.captchaId || "").trim(), ch = id ? this.challenges.get(id) : undefined;
    if (!ch) return false;
    this.challenges.delete(id);
    if (ch.expiresAt <= now || ch.ip !== normalizeClientIp(ip) || ch.purpose !== purpose) return false;
    if ((provider !== "random" && ch.kind !== provider) || (input.captchaType && input.captchaType !== ch.kind)) return false;
    if (ch.verified) return true;
    return this.matchesLocalChallenge(ch, input);
  }

  async verifyTurnstileToken(secretKey: string, token: string, now = Date.now()): Promise<boolean> {
    const sec = String(secretKey || "").trim(), tok = String(token || "").trim();
    if (!sec || !tok || tok.length > 2048) return false;
    if (this.turnstileReplay.size > 0 && (now - this.lastReplayPruneAt >= 10_000 || now < this.lastReplayPruneAt || this.turnstileReplay.size >= this.maxReplayKeys)) {
      this.lastReplayPruneAt = now;
      for (const [h, exp] of this.turnstileReplay) if (exp <= now) this.turnstileReplay.delete(h);
    }
    const dig = hashToken(tok);
    if ((this.turnstileReplay.get(dig) || 0) > now) return false;
    setBoundedMapValue(this.turnstileReplay, dig, now + this.replayTtlMs, this.maxReplayKeys);
    this.ensurePruneTimer();
    try {
      const res = await this.fetcher(TURNSTILE_SITEVERIFY_URL, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ secret: sec, response: tok }).toString(), signal: AbortSignal.timeout(TURNSTILE_VERIFY_TIMEOUT_MS) });
      return res.ok && ((await res.json()) as { success?: unknown } | null)?.success === true;
    } catch (e) { console.warn(`[Auth] Turnstile verification failed: ${e instanceof Error ? e.message : String(e)}`); return false; }
  }

  hasAnyResponsePayload = (i: CaptchaVerifyInput) => Boolean(i.turnstileToken || i.captchaId || i.sliderValue !== undefined || (Array.isArray(i.clickPoints) && i.clickPoints.length > 0));

  verifyResponse(policy: AuthCaptchaProvider | Pick<AuthCaptchaRuntimeConfig, "mode" | "provider" | "turnstileSecretKey">, input: CaptchaVerifyInput, ip: string, purpose: CaptchaPurpose, now = Date.now()): Promise<boolean> {
    const mode = typeof policy === "string" ? "local" : policy.mode, provider = typeof policy === "string" ? policy : policy.provider, secret = typeof policy === "string" ? "" : policy.turnstileSecretKey;
    const hasTs = Boolean(input.turnstileToken), hasLocal = Boolean(input.captchaId || input.sliderValue !== undefined || (input.clickPoints && input.clickPoints.length > 0));
    if (mode === "turnstile") return !hasTs || hasLocal ? Promise.resolve(false) : this.verifyTurnstileToken(secret, input.turnstileToken!, now);
    return hasTs || !hasLocal ? Promise.resolve(false) : Promise.resolve(this.verifyLocalChallenge(provider, input, ip, purpose, now));
  }

  recordLoginFailure(ip: string, username: string, now = Date.now()) {
    const k = this.loginKey(ip, username), e = this.loginFailures.get(k);
    if (!e || now - e.lastFailureAt >= this.reqTtlMs) { setBoundedMapValue(this.loginFailures, k, { count: 1, lastFailureAt: now }, this.maxRateKeys); this.ensurePruneTimer(); return; }
    e.count += 1; e.lastFailureAt = now; setBoundedMapValue(this.loginFailures, k, e, this.maxRateKeys); this.ensurePruneTimer();
  }
  requiresLoginCaptcha(ip: string, username: string, now = Date.now()) {
    if (this.failThresh <= 0) return true;
    const k = this.loginKey(ip, username), e = this.loginFailures.get(k);
    if (!e) return false;
    if (now - e.lastFailureAt >= this.reqTtlMs) { this.loginFailures.delete(k); return false; }
    return e.count >= this.failThresh;
  }
  clearLoginCaptchaRequirement(ip: string, username: string) { this.loginFailures.delete(this.loginKey(ip, username)); }

  pruneExpired(now = Date.now()) {
    for (const [id, c] of this.challenges) if (c.expiresAt <= now) this.challenges.delete(id);
    for (const [h, exp] of this.turnstileReplay) if (exp <= now) this.turnstileReplay.delete(h);
    for (const [k, e] of this.loginFailures) if (now - e.lastFailureAt >= this.reqTtlMs) this.loginFailures.delete(k);
    const cutoff = now - this.refreshWinMs;
    for (const [k, ts] of this.refreshTimes) { const a = ts.filter((t) => t > cutoff); if (a.length) this.refreshTimes.set(k, a); else this.refreshTimes.delete(k); }
    if (this.isEmpty()) this.stopPruneTimer();
  }
  clear() {
    this.challenges.clear(); this.loginFailures.clear(); this.refreshTimes.clear(); this.turnstileReplay.clear();
    this.lastReplayPruneAt = 0;
    this.stopPruneTimer();
  }
  peekChallengeForTest = (id: string) => this.challenges.get(id);
  stateSizesForTest = () => ({ challenges: this.challenges.size, loginFailures: this.loginFailures.size, refreshTimestamps: this.refreshTimes.size, turnstileReplayCache: this.turnstileReplay.size });
  hasActivePruneTimerForTest = () => this.pruneTimer !== null;
  clearForTest() { this.clear(); }
}

export const authCaptcha = new AuthCaptchaService();
registerDatabaseCloseHook(() => authCaptcha.clear());
