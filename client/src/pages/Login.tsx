import { t as translateText } from "@/i18n";
import { useAuth } from "@/_core/hooks/useAuth";
import LanguageSelector from "@/components/LanguageSelector";
import LocalCaptchaField, { type LocalCaptchaAnswer, type LocalCaptchaChallenge, type LocalCaptchaStatus } from "@/components/LocalCaptchaField";
import { LoginLayout } from "@/components/LoginLayout";
import ThemeSwitcher from "@/components/ThemeSwitcher";
import TurnstileWidget from "@/components/TurnstileWidget";
import { Button } from "@/components/ui/button";
import { IconSwitch } from "@/components/ui/icon-switch";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useTheme } from "@/contexts/ThemeContext";
import { toast } from "@/lib/localizedToast";
import { LOGIN_NOTICE_EVENT, LOGIN_NOTICE_STORAGE_KEY } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { EyeIcon, EyeSlashIcon, SignInIcon, SpinnerGapIcon } from "@phosphor-icons/react";
import { normalizeAuthCaptchaMode, normalizeAuthCaptchaProvider } from "@shared/authCaptcha";
import { APP_VERSION } from "@shared/versions";
import { useCallback, useEffect, useRef, useState } from "react";
import { Redirect } from "wouter";

const WELCOME_KEY = "justforward.loginWelcome";

function parseChallenge(d: any): LocalCaptchaChallenge {
  const captchaId = String(d?.captchaId || ""), expiresAt = Date.now() + Number(d?.expiresInSeconds || 180) * 1000, width = Number(d?.width || 300), height = Number(d?.height || 156);
  if (d?.kind === "slider") return { kind: "slider", captchaId, width, height, pieceWidth: Number(d.pieceWidth || 60), maxSlideX: Number(d.maxSlideX || 244), bgDataUrl: String(d.bgDataUrl || ""), pieceDataUrl: String(d.pieceDataUrl || ""), expiresAt };
  if (d?.kind === "word_click") return { kind: "word_click", captchaId, width, height, promptChars: Array.isArray(d.promptChars) ? d.promptChars.map(String) : [], bgDataUrl: String(d.bgDataUrl || ""), expiresAt };
  if (d?.kind === "rotate") return { kind: "rotate", captchaId, size: Number(d.size || 148), initialAngle: Number(d.initialAngle || 90), imageDataUrl: String(d.imageDataUrl || ""), expiresAt };
  return { kind: "concat", captchaId, width, height, splitY: Number(d?.splitY || 78), maxSlideX: Number(d?.maxSlideX || 300), bgDataUrl: String(d?.bgDataUrl || ""), topDataUrl: String(d?.topDataUrl || ""), expiresAt };
}

export default function Login() {
  const { user, loading: authLoading } = useAuth();
  const [username, setUsername] = useState(""), [password, setPassword] = useState(""), [showPwd, setShowPwd] = useState(false);
  const [turnstileToken, setTurnstileToken] = useState(""), [localChallenge, setLocalChallenge] = useState<LocalCaptchaChallenge | null>(null), [localAnswer, setLocalAnswer] = useState<LocalCaptchaAnswer | null>(null);
  const [captchaStatus, setCaptchaStatus] = useState<LocalCaptchaStatus>("idle");
  const [resetKey, setResetKey] = useState(0), [cooldownUntil, setCooldownUntil] = useState(0);
  const reqRef = useRef({ id: 0, pending: false, autoKey: null as string | null });
  const verifyReqRef = useRef(0);
  const retryTimerRef = useRef<number | null>(null);
  const clearRetryTimer = useCallback(() => { if (retryTimerRef.current !== null) { window.clearTimeout(retryTimerRef.current); retryTimerRef.current = null; } }, []);
  useEffect(() => clearRetryTimer, [clearRetryTimer]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const consumeNotice = () => {
      try {
        const msg = window.sessionStorage.getItem(LOGIN_NOTICE_STORAGE_KEY);
        if (msg) { window.sessionStorage.removeItem(LOGIN_NOTICE_STORAGE_KEY); toast.error(msg); }
      } catch {}
    };
    consumeNotice();
    window.addEventListener(LOGIN_NOTICE_EVENT, consumeNotice);
    return () => window.removeEventListener(LOGIN_NOTICE_EVENT, consumeNotice);
  }, []);

  const { resolvedTheme } = useTheme(), utils = trpc.useUtils();
  const { data: publicInfo } = trpc.system.publicInfo.useQuery(undefined, { retry: false, staleTime: 60_000, refetchOnWindowFocus: false });
  const siteTitle = String((publicInfo as any)?.siteName || (publicInfo as any)?.siteTitle || "").trim() || "JustForward";
  const authCaptcha = (publicInfo as any)?.authCaptcha;
  const captchaOn = authCaptcha?.enabled !== false && Boolean(authCaptcha?.enabled);
  const mode = normalizeAuthCaptchaMode(authCaptcha?.mode), provider = normalizeAuthCaptchaProvider(authCaptcha?.provider), siteKey = String(authCaptcha?.turnstileSiteKey || "").trim();
  const isTurnstile = captchaOn && mode === "turnstile" && Boolean(siteKey), isLocal = captchaOn && !isTurnstile;
  const refreshConfig = useCallback(() => { void utils.system.publicInfo.invalidate(); }, [utils]);
  const resetAnswers = useCallback(() => { clearRetryTimer(); verifyReqRef.current += 1; setTurnstileToken(""); setLocalAnswer(null); setCaptchaStatus("idle"); }, [clearRetryTimer]);

  useEffect(() => { reqRef.current = { id: reqRef.current.id + 1, pending: false, autoKey: null }; setLocalChallenge(null); resetAnswers(); }, [captchaOn, mode, provider, resetAnswers]);

  const createCaptcha = trpc.auth.createCaptcha.useMutation(), mutateRef = useRef(createCaptcha.mutate);
  mutateRef.current = createCaptcha.mutate;
  const verifyCaptcha = trpc.auth.verifyCaptcha.useMutation(), verifyMutateRef = useRef(verifyCaptcha.mutate);
  verifyMutateRef.current = verifyCaptcha.mutate;
  const requestCaptcha = useCallback(() => {
    if (!isLocal) { resetAnswers(); return; }
    if (Date.now() < cooldownUntil || reqRef.current.pending) return;
    const rid = ++reqRef.current.id; reqRef.current.pending = true; setLocalChallenge(null); resetAnswers();
    mutateRef.current({ purpose: "login" }, {
      onSuccess: (d: any) => { if (rid === reqRef.current.id) { reqRef.current.pending = false; setLocalChallenge(parseChallenge(d)); setCooldownUntil(0); } },
      onError: (e) => {
        if (rid !== reqRef.current.id) return;
        reqRef.current.pending = false;
        if (e.message === "验证码方式已更改，请刷新页面") refreshConfig();
        const m = /^CAPTCHA_REFRESH_RATE_LIMITED:(\d+)$/.exec(e.message || "");
        if (m) { const s = Math.max(1, Number(m[1])); setCooldownUntil(Date.now() + s * 1000); toast.error(translateText("验证码刷新过于频繁，请 {0} 秒后重试", [s])); return; }
        toast.error(e.message || translateText("验证码加载失败"));
      },
    });
  }, [cooldownUntil, isLocal, refreshConfig, resetAnswers]);

  const handleLocalCaptchaChange = useCallback((answer: LocalCaptchaAnswer | null) => {
    clearRetryTimer();
    if (!answer) { verifyReqRef.current += 1; setLocalAnswer(null); setCaptchaStatus("idle"); return; }
    const vid = ++verifyReqRef.current;
    setLocalAnswer(null);
    setCaptchaStatus("verifying");
    verifyMutateRef.current(
      { purpose: "login", captchaId: answer.captchaId, captchaType: answer.captchaType, sliderValue: answer.sliderValue, clickPoints: answer.clickPoints },
      {
        onSuccess: (res) => {
          if (vid !== verifyReqRef.current) return;
          if (res?.verified) { setLocalAnswer(answer); setCaptchaStatus("verified"); return; }
          setLocalAnswer(null);
          setCaptchaStatus("failed");
          retryTimerRef.current = window.setTimeout(() => { retryTimerRef.current = null; requestCaptcha(); }, 750);
        },
        onError: (e) => {
          if (vid !== verifyReqRef.current) return;
          setLocalAnswer(null);
          setCaptchaStatus("failed");
          if (e.message === "验证码方式已更改，请刷新页面") refreshConfig();
          toast.error(e.message || translateText("人机验证失败或已过期，请重试"));
          retryTimerRef.current = window.setTimeout(() => { retryTimerRef.current = null; requestCaptcha(); }, 750);
        },
      },
    );
  }, [clearRetryTimer, refreshConfig, requestCaptcha]);

  useEffect(() => {
    if (!isLocal) return;
    const key = `${provider}:${resetKey}`;
    if ((localChallenge && localChallenge.expiresAt > Date.now()) || reqRef.current.pending || Date.now() < cooldownUntil || reqRef.current.autoKey === key) return;
    reqRef.current.autoKey = key; requestCaptcha();
  }, [localChallenge, cooldownUntil, provider, isLocal, resetKey, requestCaptcha]);
  useEffect(() => {
    if (!localChallenge || !isLocal) return;
    const t = window.setTimeout(() => { setLocalChallenge(null); resetAnswers(); setResetKey((v) => v + 1); }, Math.max(0, localChallenge.expiresAt - Date.now()));
    return () => window.clearTimeout(t);
  }, [localChallenge, isLocal, resetAnswers]);
  useEffect(() => {
    if (cooldownUntil <= Date.now()) return;
    const t = window.setTimeout(() => setCooldownUntil(0), cooldownUntil - Date.now() + 50);
    return () => window.clearTimeout(t);
  }, [cooldownUntil]);

  const loginMut = trpc.auth.login.useMutation({
    onSuccess: (d: any) => {
      if (typeof window !== "undefined") try { window.sessionStorage.setItem(WELCOME_KEY, String(d?.name || d?.username || translateText("用户")).trim() || translateText("用户")); } catch {}
      utils.auth.me.invalidate(); window.location.href = "/";
    },
    onError: (e) => {
      const msg = e.message || "";
      setLocalChallenge(null); resetAnswers(); setResetKey((v) => v + 1); refreshConfig();
      toast.error(msg === "CAPTCHA_REQUIRED" || msg === "CAPTCHA_REQUIRED_AFTER_FAIL" ? translateText("请先完成人机验证") : msg === "CAPTCHA_INVALID" ? translateText("人机验证失败或已过期，请重试") : msg || translateText("登录失败"));
    },
  });

  const handleLogin = (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password.trim()) { toast.error(translateText("请输入用户名和密码")); return; }
    const payload: Record<string, unknown> = { username: username.trim(), password };
    if (isTurnstile) { if (!turnstileToken.trim()) { toast.error(translateText("请先完成人机验证")); return; } payload.turnstileToken = turnstileToken.trim(); }
    else if (isLocal) {
      if (captchaStatus === "verifying") return;
      if (!localChallenge || localChallenge.expiresAt <= Date.now() || !localAnswer || captchaStatus !== "verified") { toast.error(translateText("请先完成人机验证")); return; }
      payload.captchaId = localAnswer.captchaId; payload.captchaType = localAnswer.captchaType;
      if (localAnswer.sliderValue !== undefined) payload.sliderValue = localAnswer.sliderValue;
      if (localAnswer.clickPoints) payload.clickPoints = localAnswer.clickPoints;
    }
    loginMut.mutate(payload as any);
  };

  const pending = loginMut.isPending, cdSec = Math.max(0, Math.ceil((cooldownUntil - Date.now()) / 1000));
  if (!authLoading && user) return <Redirect to="/" />;
  return (
    <LoginLayout siteTitle={siteTitle} logo={publicInfo?.siteLogoDataUrl} version={APP_VERSION} mode="login" toolbar={<><LanguageSelector /><ThemeSwitcher /></>}>
      <form onSubmit={handleLogin} className="space-y-4">
        <div className="space-y-2">
          <Label htmlFor="username">{translateText("用户名")}</Label>
          <Input id="username" type="text" placeholder={translateText("请输入用户名")} value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoCapitalize="none" autoCorrect="off" spellCheck={false} autoFocus disabled={pending} />
        </div>
        <div className="space-y-2">
          <Label htmlFor="password">{translateText("密码")}</Label>
          <div className="relative">
            <Input id="password" type={showPwd ? "text" : "password"} placeholder={translateText("请输入密码")} value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" disabled={pending} className="pr-10 [@media(pointer:coarse)]:pr-12" />
            <button
              type="button"
              onClick={() => setShowPwd(!showPwd)}
              className="auth-password-toggle cursor-pointer !rounded-[4px] transition-[color,background-color,box-shadow,transform] duration-150 ease-[cubic-bezier(0.2,0,0,1)] focus-visible:outline-none focus-visible:[box-shadow:0_0_0_2px_var(--ring)] active:scale-[0.95] motion-reduce:transition-none motion-reduce:active:scale-100 [@media(pointer:coarse)]:right-0 [@media(pointer:coarse)]:h-11 [@media(pointer:coarse)]:w-11"
              aria-label={translateText(showPwd ? "隐藏密码" : "显示密码")}
              aria-pressed={showPwd}
              disabled={pending}
            >
              <IconSwitch active={showPwd} activeIcon={<EyeSlashIcon className="h-4 w-4 shrink-0" />} inactiveIcon={<EyeIcon className="h-4 w-4 shrink-0" />} />
            </button>
          </div>
        </div>
        {isTurnstile && <TurnstileWidget siteKey={siteKey} theme={resolvedTheme} disabled={pending} resetKey={resetKey} onToken={setTurnstileToken} onError={() => toast.error(translateText("人机验证加载失败，请重试"))} />}
        {isLocal && <LocalCaptchaField challenge={localChallenge} answer={localAnswer} status={captchaStatus} loading={createCaptcha.isPending} refreshDisabled={createCaptcha.isPending || cdSec > 0} refreshTitle={cdSec > 0 ? translateText("{0} 秒后可刷新", [cdSec]) : translateText("刷新验证码")} disabled={pending} onChange={handleLocalCaptchaChange} onRefresh={requestCaptcha} />}
        <Button type="submit" className="auth-login-submit w-full gap-2 tabular-nums" size="lg" disabled={pending || captchaStatus === "verifying"}>
          {pending ? (
            <>
              <SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{translateText("登录中...")}</span>
            </>
          ) : (
            <>
              <SignInIcon className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{translateText("登录")}</span>
            </>
          )}
        </Button>
      </form>
    </LoginLayout>
  );
}
