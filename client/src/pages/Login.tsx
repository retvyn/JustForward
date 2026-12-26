import { useCallback, useEffect, useRef, useState } from "react";
import { Redirect } from "wouter";
import { EyeIcon, EyeSlashIcon, SignInIcon, SpinnerGapIcon } from "@phosphor-icons/react";
import { t } from "@/i18n";
import { useAuth } from "@/_core/hooks/useAuth";
import LocalCaptchaField, { type LocalCaptchaAnswer, type LocalCaptchaChallenge, type LocalCaptchaStatus } from "@/components/LocalCaptchaField";
import { LoginLayout } from "@/components/LoginLayout";
import ThemeSwitcher, { LanguageSelector } from "@/components/ThemeSwitcher";
import { IconSwitch, Input, Label } from "@/components/ui";
import { useTheme } from "@/contexts/ThemeContext";
import { toast } from "@/lib/localizedToast";
import { SpinButton } from "@/lib/pagePrimitives";
import { LOGIN_NOTICE_EVENT, LOGIN_NOTICE_STORAGE_KEY } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { normalizeAuthCaptchaMode, normalizeAuthCaptchaProvider } from "@shared/const";
import { APP_VERSION } from "@shared/versions";

declare global { interface Window { turnstile?: { render: (el: HTMLElement, opts: { sitekey: string; theme?: "light" | "dark" | "auto"; callback?: (t: string) => void; "expired-callback"?: () => void; "error-callback"?: (c?: string) => void }) => string; reset: (id?: string) => void; remove: (id?: string) => void } } }

const WELCOME_KEY = "justforward.loginWelcome", TURNSTILE_SRC = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
let turnstilePromise: Promise<void> | null = null;
function loadTurnstile(): Promise<void> {
  if (typeof window === "undefined" || window.turnstile) return Promise.resolve();
  return (turnstilePromise ??= new Promise<void>((resolve, reject) => {
    const existing = document.querySelector<HTMLScriptElement>(`script[src^="${TURNSTILE_SRC}"]`);
    const onLoad = () => resolve(), onErr = (s: HTMLScriptElement) => () => { s.remove(); turnstilePromise = null; reject(new Error("Turnstile script failed to load")); };
    if (existing) { if (window.turnstile) return resolve(); existing.addEventListener("load", onLoad, { once: true }); existing.addEventListener("error", onErr(existing), { once: true }); return; }
    const s = Object.assign(document.createElement("script"), { src: TURNSTILE_SRC, async: true, defer: true, onload: onLoad });
    s.onerror = onErr(s); document.head.appendChild(s);
  }));
}

function TurnstileWidget(p: { siteKey: string; theme?: "light" | "dark" | "auto"; disabled?: boolean; resetKey: number; onToken: (tk: string) => void; onError?: (m: string) => void }) {
  const containerRef = useRef<HTMLDivElement | null>(null), widgetIdRef = useRef<string | null>(null), cbRef = useRef({ onToken: p.onToken, onError: p.onError });
  const [loading, setLoading] = useState(true), [loadFailed, setLoadFailed] = useState(false);
  cbRef.current = { onToken: p.onToken, onError: p.onError };
  useEffect(() => {
    const siteKey = p.siteKey.trim(); if (!siteKey || !containerRef.current) return;
    let cancelled = false;
    const remove = () => { if (!widgetIdRef.current || !window.turnstile) return; try { window.turnstile.remove(widgetIdRef.current); } catch {} widgetIdRef.current = null; };
    setLoading(true); setLoadFailed(false); cbRef.current.onToken("");
    loadTurnstile().then(() => {
      if (cancelled || !containerRef.current || !window.turnstile) return;
      remove(); containerRef.current.replaceChildren();
      widgetIdRef.current = window.turnstile.render(containerRef.current, { sitekey: siteKey, theme: p.theme || "dark", callback: (tk) => cbRef.current.onToken(tk), "expired-callback": () => cbRef.current.onToken(""), "error-callback": (c) => { cbRef.current.onToken(""); cbRef.current.onError?.(c || "TURNSTILE_ERROR"); } });
      setLoading(false);
    }).catch(() => { if (!cancelled) { setLoading(false); setLoadFailed(true); cbRef.current.onToken(""); cbRef.current.onError?.("TURNSTILE_LOAD_FAILED"); } });
    return () => { cancelled = true; remove(); };
  }, [p.siteKey, p.theme, p.resetKey]);
  return (
    <div className="space-y-2">
      <Label>{t("人机验证")}</Label>
      <div className="relative flex min-h-[84px] items-center justify-center rounded-[4px] border-0 bg-secondary/45 bg-clip-padding p-2 transition-opacity duration-150 ease-[cubic-bezier(0.2,0,0,1)] [box-shadow:var(--geist-shadow-subtle-2)] motion-reduce:transition-none" style={p.disabled ? { pointerEvents: "none", opacity: 0.65 } : undefined}>
        {loading && <div role="status" aria-live="polite" className="flex items-center gap-2 text-xs text-muted-foreground"><SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" aria-hidden="true" /><span className="[text-box:trim-both_cap_alphabetic]">{t("正在加载 Cloudflare Turnstile...")}</span></div>}
        {loadFailed && <span className="text-xs [text-wrap:pretty] text-destructive">{t("Cloudflare Turnstile 加载失败，请刷新页面重试")}</span>}
        <div ref={containerRef} className={loading || loadFailed ? "hidden" : "flex justify-center"} />
      </div>
    </div>
  );
}

function parseChallenge(d: any): LocalCaptchaChallenge {
  const captchaId = String(d?.captchaId || ""), expiresAt = Date.now() + Number(d?.expiresInSeconds || 180) * 1000, width = Number(d?.width || 300), height = Number(d?.height || 156);
  if (d?.kind === "slider") return { kind: "slider", captchaId, width, height, pieceWidth: Number(d.pieceWidth || 60), maxSlideX: Number(d.maxSlideX || 244), bgDataUrl: String(d.bgDataUrl || ""), pieceDataUrl: String(d.pieceDataUrl || ""), expiresAt };
  if (d?.kind === "word_click") return { kind: "word_click", captchaId, width, height, promptChars: Array.isArray(d.promptChars) ? d.promptChars.map(String) : [], bgDataUrl: String(d.bgDataUrl || ""), expiresAt };
  if (d?.kind === "rotate") return { kind: "rotate", captchaId, size: Number(d.size || 148), initialAngle: Number(d.initialAngle || 90), imageDataUrl: String(d.imageDataUrl || ""), expiresAt };
  return { kind: "concat", captchaId, width, height, splitY: Number(d?.splitY || 78), maxSlideX: Number(d?.maxSlideX || 300), bgDataUrl: String(d?.bgDataUrl || ""), topDataUrl: String(d?.topDataUrl || ""), expiresAt };
}

export default function Login() {
  const { user, loading: authLoading } = useAuth(), { resolvedTheme } = useTheme(), utils = trpc.useUtils();
  const [username, setUsername] = useState(""), [password, setPassword] = useState(""), [showPwd, setShowPwd] = useState(false);
  const [turnstileToken, setTurnstileToken] = useState(""), [localChallenge, setLocalChallenge] = useState<LocalCaptchaChallenge | null>(null), [localAnswer, setLocalAnswer] = useState<LocalCaptchaAnswer | null>(null);
  const [captchaStatus, setCaptchaStatus] = useState<LocalCaptchaStatus>("idle"), [resetKey, setResetKey] = useState(0), [cooldownUntil, setCooldownUntil] = useState(0);
  const reqRef = useRef({ id: 0, pending: false, autoKey: null as string | null }), verifyReqRef = useRef(0), retryTimerRef = useRef<number | null>(null);
  const clearRetryTimer = useCallback(() => { if (retryTimerRef.current !== null) { window.clearTimeout(retryTimerRef.current); retryTimerRef.current = null; } }, []);
  useEffect(() => clearRetryTimer, [clearRetryTimer]);
  useEffect(() => {
    if (typeof window === "undefined") return;
    const consume = () => { try { const msg = window.sessionStorage.getItem(LOGIN_NOTICE_STORAGE_KEY); if (msg) { window.sessionStorage.removeItem(LOGIN_NOTICE_STORAGE_KEY); toast.error(msg); } } catch {} };
    consume(); window.addEventListener(LOGIN_NOTICE_EVENT, consume); return () => window.removeEventListener(LOGIN_NOTICE_EVENT, consume);
  }, []);
  const { data: publicInfo } = trpc.system.publicInfo.useQuery(undefined, { retry: false, staleTime: 60_000, refetchOnWindowFocus: false });
  const siteTitle = String((publicInfo as any)?.siteName || (publicInfo as any)?.siteTitle || "").trim() || "JustForward", authCaptcha = (publicInfo as any)?.authCaptcha;
  const captchaOn = authCaptcha?.enabled !== false && Boolean(authCaptcha?.enabled), mode = normalizeAuthCaptchaMode(authCaptcha?.mode), provider = normalizeAuthCaptchaProvider(authCaptcha?.provider), siteKey = String(authCaptcha?.turnstileSiteKey || "").trim();
  const isTurnstile = captchaOn && mode === "turnstile" && Boolean(siteKey), isLocal = captchaOn && !isTurnstile;
  const refreshConfig = useCallback(() => { void utils.system.publicInfo.invalidate(); }, [utils]);
  const resetAnswers = useCallback(() => { clearRetryTimer(); verifyReqRef.current += 1; setTurnstileToken(""); setLocalAnswer(null); setCaptchaStatus("idle"); }, [clearRetryTimer]);
  useEffect(() => { reqRef.current = { id: reqRef.current.id + 1, pending: false, autoKey: null }; setLocalChallenge(null); resetAnswers(); }, [captchaOn, mode, provider, resetAnswers]);
  const createCaptcha = trpc.auth.createCaptcha.useMutation(), mutateRef = useRef(createCaptcha.mutate); mutateRef.current = createCaptcha.mutate;
  const verifyCaptcha = trpc.auth.verifyCaptcha.useMutation(), verifyRef = useRef(verifyCaptcha.mutate); verifyRef.current = verifyCaptcha.mutate;
  const requestCaptcha = useCallback(() => {
    if (!isLocal) return resetAnswers();
    if (Date.now() < cooldownUntil || reqRef.current.pending) return;
    const rid = ++reqRef.current.id; reqRef.current.pending = true; setLocalChallenge(null); resetAnswers();
    mutateRef.current({ purpose: "login" }, {
      onSuccess: (d: any) => { if (rid === reqRef.current.id) { reqRef.current.pending = false; setLocalChallenge(parseChallenge(d)); setCooldownUntil(0); } },
      onError: (e) => {
        if (rid !== reqRef.current.id) return;
        reqRef.current.pending = false;
        if (e.message === "验证码方式已更改，请刷新页面") refreshConfig();
        const m = /^CAPTCHA_REFRESH_RATE_LIMITED:(\d+)$/.exec(e.message || "");
        if (m) { const s = Math.max(1, Number(m[1])); setCooldownUntil(Date.now() + s * 1000); return void toast.error(t("验证码刷新过于频繁，请 {0} 秒后重试", [s])); }
        toast.error(e.message || t("验证码加载失败"));
      },
    });
  }, [cooldownUntil, isLocal, refreshConfig, resetAnswers]);
  const handleLocalCaptchaChange = useCallback((answer: LocalCaptchaAnswer | null) => {
    clearRetryTimer();
    if (!answer) { verifyReqRef.current += 1; setLocalAnswer(null); setCaptchaStatus("idle"); return; }
    const vid = ++verifyReqRef.current; setLocalAnswer(null); setCaptchaStatus("verifying");
    const onFail = (errMsg?: string) => {
      if (vid !== verifyReqRef.current) return;
      setLocalAnswer(null); setCaptchaStatus("failed");
      if (errMsg === "验证码方式已更改，请刷新页面") refreshConfig();
      if (errMsg !== undefined) toast.error(errMsg || t("人机验证失败或已过期，请重试"));
      retryTimerRef.current = window.setTimeout(() => { retryTimerRef.current = null; requestCaptcha(); }, 750);
    };
    verifyRef.current({ purpose: "login", ...answer }, {
      onSuccess: (res) => { if (vid !== verifyReqRef.current) return; if (res?.verified) { setLocalAnswer(answer); setCaptchaStatus("verified"); } else onFail(); },
      onError: (e) => onFail(e.message),
    });
  }, [clearRetryTimer, refreshConfig, requestCaptcha]);
  useEffect(() => {
    if (!isLocal) return;
    const key = `${provider}:${resetKey}`;
    if ((localChallenge && localChallenge.expiresAt > Date.now()) || reqRef.current.pending || Date.now() < cooldownUntil || reqRef.current.autoKey === key) return;
    reqRef.current.autoKey = key; requestCaptcha();
  }, [localChallenge, cooldownUntil, provider, isLocal, resetKey, requestCaptcha]);
  useEffect(() => { if (!localChallenge || !isLocal) return; const tm = window.setTimeout(() => { setLocalChallenge(null); resetAnswers(); setResetKey((v) => v + 1); }, Math.max(0, localChallenge.expiresAt - Date.now())); return () => window.clearTimeout(tm); }, [localChallenge, isLocal, resetAnswers]);
  useEffect(() => { if (cooldownUntil <= Date.now()) return; const tm = window.setTimeout(() => setCooldownUntil(0), cooldownUntil - Date.now() + 50); return () => window.clearTimeout(tm); }, [cooldownUntil]);
  const loginMut = trpc.auth.login.useMutation({
    onSuccess: (d: any) => { try { window.sessionStorage.setItem(WELCOME_KEY, String(d?.name || d?.username || t("用户")).trim() || t("用户")); } catch {} utils.auth.me.invalidate(); window.location.href = "/"; },
    onError: (e) => { const msg = e.message || ""; setLocalChallenge(null); resetAnswers(); setResetKey((v) => v + 1); refreshConfig(); toast.error(msg === "CAPTCHA_REQUIRED" || msg === "CAPTCHA_REQUIRED_AFTER_FAIL" ? t("请先完成人机验证") : msg === "CAPTCHA_INVALID" ? t("人机验证失败或已过期，请重试") : msg || t("登录失败")); },
  });
  const handleLogin = (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password.trim()) return void toast.error(t("请输入用户名和密码"));
    const payload: Record<string, unknown> = { username: username.trim(), password };
    if (isTurnstile) { if (!turnstileToken.trim()) return void toast.error(t("请先完成人机验证")); payload.turnstileToken = turnstileToken.trim(); }
    else if (isLocal) {
      if (captchaStatus === "verifying") return;
      if (!localChallenge || localChallenge.expiresAt <= Date.now() || !localAnswer || captchaStatus !== "verified") return void toast.error(t("请先完成人机验证"));
      Object.assign(payload, { captchaId: localAnswer.captchaId, captchaType: localAnswer.captchaType, ...(localAnswer.sliderValue !== undefined ? { sliderValue: localAnswer.sliderValue } : {}), ...(localAnswer.clickPoints ? { clickPoints: localAnswer.clickPoints } : {}) });
    }
    loginMut.mutate(payload as any);
  };
  const pending = loginMut.isPending, cdSec = Math.max(0, Math.ceil((cooldownUntil - Date.now()) / 1000));
  if (!authLoading && user) return <Redirect to="/" />;
  return (
    <LoginLayout siteTitle={siteTitle} logo={publicInfo?.siteLogoDataUrl} version={APP_VERSION} mode="login" toolbar={<><LanguageSelector /><ThemeSwitcher /></>}>
      <form onSubmit={handleLogin} className="space-y-4">
        <div className="space-y-2"><Label htmlFor="username">{t("用户名")}</Label><Input id="username" type="text" placeholder={t("请输入用户名")} value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoCapitalize="none" autoCorrect="off" spellCheck={false} autoFocus disabled={pending} /></div>
        <div className="space-y-2">
          <Label htmlFor="password">{t("密码")}</Label>
          <div className="relative">
            <Input id="password" type={showPwd ? "text" : "password"} placeholder={t("请输入密码")} value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" disabled={pending} className="pr-10 [@media(pointer:coarse)]:pr-12" />
            <button type="button" onClick={() => setShowPwd(!showPwd)} className="auth-password-toggle cursor-pointer !rounded-[4px] transition-[color,background-color,box-shadow,transform] duration-150 ease-[cubic-bezier(0.2,0,0,1)] focus-visible:outline-none focus-visible:[box-shadow:0_0_0_2px_var(--ring)] active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 [@media(pointer:coarse)]:right-0 [@media(pointer:coarse)]:h-11 [@media(pointer:coarse)]:w-11" aria-label={t(showPwd ? "隐藏密码" : "显示密码")} aria-pressed={showPwd} disabled={pending}><IconSwitch active={showPwd} className="h-4 w-4" activeIcon={<EyeSlashIcon className="h-4 w-4 shrink-0" />} inactiveIcon={<EyeIcon className="h-4 w-4 shrink-0" />} /></button>
          </div>
        </div>
        {isTurnstile && <TurnstileWidget siteKey={siteKey} theme={resolvedTheme} disabled={pending} resetKey={resetKey} onToken={setTurnstileToken} onError={() => toast.error(t("人机验证加载失败，请重试"))} />}
        {isLocal && <LocalCaptchaField challenge={localChallenge} answer={localAnswer} status={captchaStatus} loading={createCaptcha.isPending} refreshDisabled={createCaptcha.isPending || cdSec > 0} refreshTitle={cdSec > 0 ? t("{0} 秒后可刷新", [cdSec]) : t("刷新验证码")} disabled={pending} onChange={handleLocalCaptchaChange} onRefresh={requestCaptcha} />}
        <SpinButton type="submit" pending={pending} icon={<SignInIcon className="h-4 w-4 shrink-0" />} className="auth-login-submit w-full tabular-nums" size="lg" disabled={pending || captchaStatus === "verifying"}><span>{t(pending ? "登录中..." : "登录")}</span></SpinButton>
      </form>
    </LoginLayout>
  );
}
