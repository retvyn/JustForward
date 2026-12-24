import { t as translateText } from "@/i18n";
import { useEffect, useState } from "react";
import { useLocation } from "wouter";
import { useAuth } from "@/_core/hooks/useAuth";
import LanguageSelector from "@/components/LanguageSelector";
import ThemeSwitcher from "@/components/ThemeSwitcher";
import { LoginLayout } from "@/components/LoginLayout";
import { APP_VERSION } from "@shared/versions";
import { trpc } from "@/lib/trpc";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { EyeIcon, EyeSlashIcon, ShieldCheckIcon, SignOutIcon, SpinnerGapIcon } from "@phosphor-icons/react";
import { IconSwitch } from "@/components/ui/icon-switch";
import { toast } from "@/lib/localizedToast";

function PasswordField({ id, label, placeholder, value, onChange, show, onToggle, disabled, autoFocus }: {
  id: string; label: string; placeholder: string; value: string; onChange: (v: string) => void; show: boolean; onToggle: () => void; disabled: boolean; autoFocus?: boolean;
}) {
  return <div className="space-y-2">
    <Label htmlFor={id}>{label}</Label>
    <div className="relative">
      <Input id={id} type={show ? "text" : "password"} placeholder={placeholder} value={value} onChange={(e) => onChange(e.target.value)} autoComplete="new-password" autoFocus={autoFocus} disabled={disabled} className="pr-10 [@media(pointer:coarse)]:pr-12" />
      <button
        type="button"
        onClick={onToggle}
        className="auth-password-toggle cursor-pointer !rounded-[4px] transition-[color,background-color,box-shadow,transform] duration-150 ease-[cubic-bezier(0.2,0,0,1)] focus-visible:outline-none focus-visible:[box-shadow:0_0_0_2px_var(--ring)] active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 [@media(pointer:coarse)]:right-0 [@media(pointer:coarse)]:h-11 [@media(pointer:coarse)]:w-11"
        aria-label={translateText(show ? "隐藏密码" : "显示密码")}
        aria-pressed={show}
        disabled={disabled}
      >
        <IconSwitch active={show} className="h-4 w-4" activeIcon={<EyeSlashIcon className="h-4 w-4 shrink-0" />} inactiveIcon={<EyeIcon className="h-4 w-4 shrink-0" />} />
      </button>
    </div>
  </div>;
}

export default function ForcePasswordChange() {
  const { user, logout } = useAuth(), [, setLocation] = useLocation(), utils = trpc.useUtils();
  const [username, setUsername] = useState(() => String(user?.username || "JustForward")), [newPassword, setNewPassword] = useState(""), [confirmPassword, setConfirmPassword] = useState("");
  const [showNew, setShowNew] = useState(false), [showConfirm, setShowConfirm] = useState(false);
  useEffect(() => { if (user?.username) setUsername((cur) => cur || String(user.username)); }, [user?.username]);
  const { data: publicInfo } = trpc.system.publicInfo.useQuery(undefined, { retry: false, staleTime: 60_000, refetchOnWindowFocus: false });
  const siteTitle = String((publicInfo as any)?.siteName || (publicInfo as any)?.siteTitle || "").trim() || "JustForward";
  const complete = trpc.auth.completeInitialPassword.useMutation({
    onSuccess: async () => { toast.success(translateText("密码修改成功")); await utils.auth.me.invalidate(); setLocation("/"); },
    onError: (err) => toast.error(err.message || translateText("密码修改失败")),
  });
  const isPending = complete.isPending;
  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const u = username.trim();
    if (u && /\s/.test(u)) return void toast.error(translateText("账号名不能包含空白字符"));
    if (newPassword.length < 8) return void toast.error(translateText("新密码至少 8 个字符"));
    if (newPassword === "JustForward") return void toast.error(translateText("新密码不能与初始默认密码相同"));
    if (newPassword !== confirmPassword) return void toast.error(translateText("两次输入的密码不一致"));
    complete.mutate({ username: u || undefined, newPassword });
  };
  return <LoginLayout siteTitle={siteTitle} logo={publicInfo?.siteLogoDataUrl} version={APP_VERSION} mode="login" title={translateText("修改初始默认密码")}
    toolbar={<><LanguageSelector /><ThemeSwitcher /><Button type="button" variant="ghost" size="sm" className="gap-2" onClick={logout} disabled={isPending}><SignOutIcon className="h-4 w-4 shrink-0" /><span>{translateText("退出登录")}</span></Button></>}>
    <form onSubmit={handleSubmit} className="space-y-4">
      <div className="space-y-2">
        <Label htmlFor="initial-username">{translateText("管理员账号名")}</Label>
        <Input id="initial-username" type="text" placeholder={translateText("可保持默认不修改，或输入新的账号名")} value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoCapitalize="none" autoCorrect="off" spellCheck={false} disabled={isPending} />
      </div>
      <PasswordField id="initial-new-password" label={translateText("新密码")} placeholder={translateText("请输入新密码（至少 8 位）")} value={newPassword} onChange={setNewPassword} show={showNew} onToggle={() => setShowNew((v) => !v)} disabled={isPending} autoFocus />
      <PasswordField id="initial-confirm-password" label={translateText("确认新密码")} placeholder={translateText("请再次输入新密码")} value={confirmPassword} onChange={setConfirmPassword} show={showConfirm} onToggle={() => setShowConfirm((v) => !v)} disabled={isPending} />
      <Button type="submit" className="auth-login-submit w-full gap-2" size="lg" disabled={isPending}>
        <IconSwitch
          active={isPending}
          className="h-4 w-4"
          activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />}
          inactiveIcon={<ShieldCheckIcon className="h-4 w-4 shrink-0" />}
        />
        <span>{isPending ? translateText("保存中...") : translateText("保存并进入面板")}</span>
      </Button>
    </form>
  </LoginLayout>;
}
