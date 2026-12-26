import { t } from "@/i18n";
import { Button, Input, Label, OptimisticSwitch, Select, SelectContent, SelectItem, SelectTrigger, SelectValue, Switch } from "@/components/ui";
import { SpinButton } from "@/lib/pagePrimitives";
import { CheckIcon } from "@phosphor-icons/react";
import type { AuthCaptchaProvider } from "@shared/const";

const PROVIDERS: Array<[AuthCaptchaProvider, string]> = [["random", "随机类型"], ["slider", "滑块验证码"], ["word_click", "文字点选验证码"], ["rotate", "旋转验证码"], ["concat", "拼图验证码"]];

export default function AuthCaptchaSettingsFields(p: {
  enabled: boolean; provider: AuthCaptchaProvider; turnstileSiteKey: string; turnstileSecretKey: string;
  turnstileSecretKeyConfigured?: boolean; turnstileSecretKeyMasked?: string; clearTurnstileSecretKey?: boolean;
  onEnabledChange: (enabled: boolean) => void; onEnabledChangeAsync?: (enabled: boolean) => Promise<unknown>;
  onEnabledSuccess?: (enabled: boolean) => void; onEnabledError?: (error: unknown) => void;
  onProviderChange: (provider: AuthCaptchaProvider) => void; onTurnstileSiteKeyChange: (value: string) => void;
  onTurnstileSecretKeyChange: (value: string) => void; onClearTurnstileSecretKey?: () => void;
  onSaveTurnstile?: () => void; savingTurnstile?: boolean;
}) {
  const keepSaved = Boolean(p.turnstileSecretKeyConfigured && !p.clearTurnstileSecretKey);
  const hasTurnstile = Boolean(p.turnstileSiteKey.trim() && (p.turnstileSecretKey.trim() || keepSaved));
  return (
    <div className="divide-y divide-border">
      <div className="flex min-w-0 items-center justify-between gap-3 py-3 first:pt-0 last:pb-0">
        <Label htmlFor="auth-captcha-enabled" className="min-w-0">{t("启用人机验证")}</Label>
        {p.onEnabledChangeAsync
          ? <OptimisticSwitch id="auth-captcha-enabled" aria-label={t("启用人机验证")} className="shrink-0" checked={p.enabled} onCheckedChangeAsync={p.onEnabledChangeAsync} onToggleSuccess={p.onEnabledSuccess} onToggleError={p.onEnabledError} />
          : <Switch id="auth-captcha-enabled" aria-label={t("启用人机验证")} className="shrink-0" checked={p.enabled} onCheckedChange={p.onEnabledChange} />}
      </div>
      <div className="space-y-3 py-3 first:pt-0 last:pb-0">
        <div className="flex items-center justify-between gap-2">
          <Label className="text-sm font-medium">{t("Cloudflare Turnstile（可选）")}</Label>
          {p.onSaveTurnstile && <SpinButton type="button" size="sm" pending={Boolean(p.savingTurnstile)} icon={<CheckIcon className="h-4 w-4 shrink-0" />} onClick={p.onSaveTurnstile} disabled={p.savingTurnstile}><span>{t("保存")}</span></SpinButton>}
        </div>
        <div className="grid min-w-0 items-start gap-3 md:grid-cols-2">
          <div className="space-y-2"><div className="flex min-h-8 items-center"><Label htmlFor="auth-turnstile-site-key">{t("Site Key")}</Label></div><Input id="auth-turnstile-site-key" value={p.turnstileSiteKey} onChange={(e) => p.onTurnstileSiteKeyChange(e.target.value)} placeholder="0x4AAAAAAA..." autoComplete="off" spellCheck={false} className="font-mono" /></div>
          <div className="space-y-2">
            <div className="flex min-h-8 items-center justify-between gap-2"><Label htmlFor="auth-turnstile-secret-key">{t("Secret Key")}</Label>{keepSaved && p.onClearTurnstileSecretKey && <Button type="button" variant="ghost" size="sm" className="h-8 px-2 text-xs text-muted-foreground hover:text-destructive" onClick={p.onClearTurnstileSecretKey}>{t("清除已保存密钥")}</Button>}</div>
            <Input id="auth-turnstile-secret-key" type="password" value={p.turnstileSecretKey} onChange={(e) => p.onTurnstileSecretKeyChange(e.target.value)} placeholder={keepSaved ? (p.turnstileSecretKeyMasked || t("已配置（留空保持不变）")) : "0x4AAAAAAA..."} autoComplete="new-password" spellCheck={false} className="font-mono" />
          </div>
        </div>
      </div>
      {!hasTurnstile && (
        <div className="flex min-w-0 flex-wrap items-center justify-between gap-3 py-3 first:pt-0 last:pb-0">
          <Label htmlFor="auth-captcha-provider" className="min-w-0">{t("验证码类型")}</Label>
          <Select value={p.provider} onValueChange={(v) => p.onProviderChange(v as AuthCaptchaProvider)}><SelectTrigger id="auth-captcha-provider" className="w-48 max-w-full shrink-0" aria-label={t("验证码类型")}><SelectValue /></SelectTrigger><SelectContent>{PROVIDERS.map(([v, l]) => <SelectItem key={v} value={v}>{t(l)}</SelectItem>)}</SelectContent></Select>
        </div>
      )}
    </div>
  );
}
