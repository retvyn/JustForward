import { t } from "@/i18n";
import { IconSwitch } from "./ui/icon-switch";
import { OptimisticSwitch, Switch } from "./ui/switch";
import { Label } from "./ui/label";
import { Input } from "./ui/input";
import { Button } from "./ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "./ui/select";
import { CheckIcon, SpinnerGapIcon } from "@phosphor-icons/react";
import type { AuthCaptchaProvider } from "@shared/authCaptcha";

const LOCAL_CAPTCHA_PROVIDERS: Array<[AuthCaptchaProvider, string]> = [["random", "随机类型"], ["slider", "滑块验证码"], ["word_click", "文字点选验证码"], ["rotate", "旋转验证码"], ["concat", "拼图验证码"]];
const ROW_SECTION = "py-3 first:pt-0 last:pb-0";

export default function AuthCaptchaSettingsFields(props: {
  enabled: boolean; provider: AuthCaptchaProvider; turnstileSiteKey: string; turnstileSecretKey: string;
  turnstileSecretKeyConfigured?: boolean; turnstileSecretKeyMasked?: string; clearTurnstileSecretKey?: boolean;
  onEnabledChange: (enabled: boolean) => void; onEnabledChangeAsync?: (enabled: boolean) => Promise<unknown>;
  onEnabledSuccess?: (enabled: boolean) => void; onEnabledError?: (error: unknown) => void;
  onProviderChange: (provider: AuthCaptchaProvider) => void; onTurnstileSiteKeyChange: (value: string) => void;
  onTurnstileSecretKeyChange: (value: string) => void; onClearTurnstileSecretKey?: () => void;
  onSaveTurnstile?: () => void; savingTurnstile?: boolean;
}) {
  const keepSavedSecret = Boolean(props.turnstileSecretKeyConfigured && !props.clearTurnstileSecretKey);
  const hasTurnstileConfigured = Boolean(props.turnstileSiteKey.trim() && (props.turnstileSecretKey.trim() || keepSavedSecret));
  return <div className="divide-y divide-border">
    <div className={`flex min-w-0 items-center justify-between gap-3 ${ROW_SECTION}`}>
      <Label htmlFor="auth-captcha-enabled" className="min-w-0">{t("启用人机验证")}</Label>
      {props.onEnabledChangeAsync
        ? <OptimisticSwitch id="auth-captcha-enabled" aria-label={t("启用人机验证")} className="shrink-0" checked={props.enabled} onCheckedChangeAsync={props.onEnabledChangeAsync} onToggleSuccess={props.onEnabledSuccess} onToggleError={props.onEnabledError} />
        : <Switch id="auth-captcha-enabled" aria-label={t("启用人机验证")} className="shrink-0" checked={props.enabled} onCheckedChange={props.onEnabledChange} />}
    </div>
    <div className={`space-y-3 ${ROW_SECTION}`}>
      <div className="flex items-center justify-between gap-2">
        <Label className="text-sm font-medium">{t("Cloudflare Turnstile（可选）")}</Label>
        {props.onSaveTurnstile && (
          <Button type="button" size="sm" className="gap-2" onClick={props.onSaveTurnstile} disabled={props.savingTurnstile}>
            <IconSwitch
              active={Boolean(props.savingTurnstile)}
              className="h-4 w-4"
              activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />}
              inactiveIcon={<CheckIcon className="h-4 w-4 shrink-0" />}
            />
            <span>{t("保存")}</span>
          </Button>
        )}
      </div>
      <div className="grid min-w-0 items-start gap-3 md:grid-cols-2">
        <div className="space-y-2">
          <div className="flex min-h-8 items-center"><Label htmlFor="auth-turnstile-site-key">{t("Site Key")}</Label></div>
          <Input id="auth-turnstile-site-key" value={props.turnstileSiteKey} onChange={(e) => props.onTurnstileSiteKeyChange(e.target.value)} placeholder="0x4AAAAAAA..." autoComplete="off" spellCheck={false} className="font-mono" />
        </div>
        <div className="space-y-2">
          <div className="flex min-h-8 items-center justify-between gap-2">
            <Label htmlFor="auth-turnstile-secret-key">{t("Secret Key")}</Label>
            {keepSavedSecret && props.onClearTurnstileSecretKey && <Button type="button" variant="ghost" size="sm" className="h-8 px-2 text-xs text-muted-foreground hover:text-destructive" onClick={props.onClearTurnstileSecretKey}>{t("清除已保存密钥")}</Button>}
          </div>
          <Input id="auth-turnstile-secret-key" type="password" value={props.turnstileSecretKey} onChange={(e) => props.onTurnstileSecretKeyChange(e.target.value)} placeholder={keepSavedSecret ? (props.turnstileSecretKeyMasked || t("已配置（留空保持不变）")) : "0x4AAAAAAA..."} autoComplete="new-password" spellCheck={false} className="font-mono" />
        </div>
      </div>
    </div>
    {!hasTurnstileConfigured && <div className={`flex min-w-0 flex-wrap items-center justify-between gap-3 ${ROW_SECTION}`}>
      <Label htmlFor="auth-captcha-provider" className="min-w-0">{t("验证码类型")}</Label>
      <Select value={props.provider} onValueChange={(v) => props.onProviderChange(v as AuthCaptchaProvider)}>
        <SelectTrigger id="auth-captcha-provider" className="w-48 max-w-full shrink-0" aria-label={t("验证码类型")}><SelectValue /></SelectTrigger>
        <SelectContent>{LOCAL_CAPTCHA_PROVIDERS.map(([v, label]) => <SelectItem key={v} value={v}>{t(label)}</SelectItem>)}</SelectContent>
      </Select>
    </div>}
  </div>;
}
