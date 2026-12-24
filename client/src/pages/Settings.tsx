import { getFormatLocale, t as translateText } from "@/i18n";
import { translateErrorNotificationText } from "@/i18n/messages";
import { useAuth } from "@/_core/hooks/useAuth";
import AuthCaptchaSettingsFields from "@/components/AuthCaptchaSettingsFields";
import DashboardLayout from "@/components/DashboardLayout";
import DataSectionLoading from "@/components/DataSectionLoading";
import { JustForwardLogo } from "@/components/JustForwardLogo";
import AgentPanelUrlSection from "@/components/settings/AgentPanelUrlSection";
import BackupRestoreSection from "@/components/settings/BackupRestoreSection";
import PanelLogsSection from "@/components/settings/PanelLogsSection";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { IconSwitch } from "@/components/ui/icon-switch";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { SlidingTabsList } from "@/components/ui/sliding-tabs";
import { OptimisticSwitch } from "@/components/ui/switch";
import { Tabs, TabsContent } from "@/components/ui/tabs";
import { useUrlTab } from "@/hooks/useUrlTab";
import { formatBytes } from "@/lib/formatBytes";
import { compressImageFile, imageDataUrlSize } from "@/lib/imageUpload";
import { toast } from "@/lib/localizedToast";
import { getPanelUpgradeProgress, PANEL_UPGRADE_REFRESH_DELAY_SECONDS, pickLatestUpdateInfo, setManualUpdateCheckPending } from "@/lib/panelUpgrade";
import { pollingInterval } from "@/lib/polling";
import { isAuthenticationFailure } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";
import { normalizeAuthCaptchaProvider, type AuthCaptchaProvider } from "@shared/authCaptcha";
import { BRAND_LOGO_MAX_BYTES } from "@shared/avatar";
import { FORWARD_PROTOCOL_LABELS, FORWARD_TYPES, normalizeForwardProtocolSettings, TUNNEL_PROTOCOLS, type ForwardProtocolSettings } from "@shared/forwardTypes";
import { normalizeGithubAcceleratorUrl } from "@shared/githubAccelerator";
import { formatVersionLabel } from "@shared/versions";
import { ArrowsClockwiseIcon, CheckIcon, DatabaseIcon, FileTextIcon, GithubLogoIcon, GlobeIcon, ImageIcon, RocketLaunchIcon, ShieldCheckIcon, ShieldIcon, SlidersIcon, SpinnerGapIcon, UploadSimpleIcon, WarningIcon, WifiHighIcon } from "@phosphor-icons/react";
import { useEffect, useRef, useState } from "react";
import { useLocation } from "wouter";

const isValidPort = (v: string) => { const n = Number(v); return Number.isInteger(n) && n >= 1 && n <= 65535; };
const DIRECT_KEYS = [...FORWARD_TYPES] as const, TUNNEL_KEYS = [...TUNNEL_PROTOCOLS], SETTINGS_TABS = ["system", "backup", "logs"] as const;
type SettingsTab = (typeof SETTINGS_TABS)[number];

function SettingsContent() {
  const { user } = useAuth(), [, setLocation] = useLocation();
  const [activeTab, setTab] = useUrlTab<SettingsTab>({ values: SETTINGS_TABS, defaultValue: "system", queryKey: "tab" });
  useEffect(() => { if (user && user.role !== "admin") setLocation("/"); }, [user, setLocation]);
  const { data: sysSettings } = trpc.system.adminSettings.useQuery(undefined, { enabled: user?.role === "admin" });
  const panelUrl = (() => {
    const explicit = sysSettings?.panelPublicUrl?.trim();
    if (explicit) return explicit;
    if (typeof window === "undefined") return "";
    const bp = Number(sysSettings?.backendPort || 0), wp = Number(sysSettings?.webPort || 0);
    if (window.location.protocol === "http:" && bp >= 1 && bp <= 65535 && bp !== wp) {
      try { const u = new URL(window.location.origin); u.port = bp === 80 ? "" : String(bp); return u.origin; } catch { return window.location.origin; }
    }
    return window.location.origin;
  })();
  if (user?.role !== "admin") return null;
  const tabItems = [{ value: "system", label: translateText("系统配置"), icon: SlidersIcon }, { value: "backup", label: translateText("备份恢复"), icon: DatabaseIcon }, { value: "logs", label: translateText("面板日志"), icon: FileTextIcon }] as const;
  return (
    <div className="space-y-4 sm:space-y-6">
      <div className="pearl-page-header flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between"><h1 className="font-heading text-[22px] font-[450] tracking-[-0.03em] [text-wrap:balance] [text-box:trim-both_cap_alphabetic] text-foreground sm:text-2xl">{translateText("系统设置")}</h1></div>
      <Tabs value={activeTab} onValueChange={setTab} className="space-y-4">
        <SlidingTabsList items={tabItems} activeValue={activeTab} onValueChange={setTab} ariaLabel={translateText("系统设置")} minItemWidthRem={7.5} />
        <TabsContent value="system" className="space-y-4"><SystemInfoSection /><PersonalizationSection /></TabsContent>
        <TabsContent value="backup" className="space-y-4"><BackupRestoreSection panelUrl={panelUrl} /></TabsContent>
        <TabsContent value="logs" className="space-y-4"><PanelLogsSection /></TabsContent>
      </Tabs>
    </div>
  );
}

function PersonalizationSection() {
  const utils = trpc.useUtils(), { data: settings, isLoading } = trpc.system.adminSettings.useQuery();
  const logoInputRef = useRef<HTMLInputElement | null>(null), savingRef = useRef<"title" | "logo" | null>(null);
  const [titleInput, setTitleInput] = useState("JustForward"), [logoUrl, setLogoUrl] = useState(""), [saving, setSaving] = useState<"title" | "logo" | null>(null), [compressing, setCompressing] = useState(false);
  useEffect(() => { if (settings) { setTitleInput((settings as any).siteTitle || (settings as any).siteName || "JustForward"); setLogoUrl(settings.siteLogoDataUrl || ""); } }, [settings]);
  const updateMut = trpc.system.updateSettings.useMutation({
    onSuccess: async () => { await Promise.all([utils.system.adminSettings.invalidate(), utils.system.getSettings.invalidate(), utils.system.publicInfo.invalidate()]); toast.success(savingRef.current === "logo" ? translateText("Logo 已保存") : translateText("网站标题已保存")); },
    onError: (e) => toast.error(e.message || translateText("保存失败")), onSettled: () => { savingRef.current = null; setSaving(null); },
  });
  const isBusy = (k: "title" | "logo") => saving === k && updateMut.isPending;
  const save = (k: "title" | "logo", payload: Parameters<typeof updateMut.mutate>[0]) => { if (!updateMut.isPending) { savingRef.current = k; setSaving(k); updateMut.mutate(payload); } };
  const onLogoFile = async (file?: File) => {
    if (!file) return;
    try { setCompressing(true); const r = await compressImageFile(file, { maxBytes: BRAND_LOGO_MAX_BYTES, maxSide: 512, preferredType: file.type === "image/png" ? "image/png" : "image/webp", minQuality: 0.55 }); setLogoUrl(r.dataUrl); toast.success(translateText("Logo 已处理为 {0}", [formatBytes(r.size)])); }
    catch (e: any) { toast.error(e?.message || translateText("Logo 上传失败")); } finally { setCompressing(false); if (logoInputRef.current) logoInputRef.current.value = ""; }
  };
  if (isLoading) return null;
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card>
        <CardHeader><CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]"><GlobeIcon className="h-4 w-4 shrink-0 text-foreground" />{translateText("网站标题")}</CardTitle></CardHeader>
        <CardContent>
          <div className="flex flex-col gap-2 sm:flex-row">
            <Input value={titleInput} onChange={(e) => setTitleInput(e.target.value.slice(0, 64))} placeholder="JustForward" className="flex-1" />
            <Button type="button" onClick={() => save("title", { siteTitle: titleInput.trim().slice(0, 64) })} disabled={isBusy("title")} className="gap-2">
              <IconSwitch active={isBusy("title")} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<CheckIcon className="h-4 w-4 shrink-0" />} />
              <span>{translateText("保存")}</span>
            </Button>
          </div>
        </CardContent>
      </Card>
      <Card>
        <CardHeader><CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]"><ImageIcon className="h-4 w-4 shrink-0 text-foreground" />Logo</CardTitle></CardHeader>
        <CardContent>
          <div className="flex items-center gap-4">
            <div className="flex h-16 w-16 shrink-0 items-center justify-center overflow-hidden rounded-[4px] border-0 bg-secondary/45 bg-clip-padding [box-shadow:var(--geist-shadow-subtle-2)]">{logoUrl ? <img src={logoUrl} alt={translateText("Logo 预览")} className="h-full w-full object-contain p-2" /> : <JustForwardLogo size={48} alt={translateText("默认 Logo")} />}</div>
            <div className="flex min-w-0 flex-1 flex-wrap gap-2" data-hit-gap-row="md">
              <input ref={logoInputRef} type="file" accept="image/*" className="hidden" onChange={(e) => void onLogoFile(e.target.files?.[0])} />
              <Button type="button" variant="outline" className="gap-2" onClick={() => logoInputRef.current?.click()} disabled={compressing || isBusy("logo")}>
                <IconSwitch active={compressing} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<UploadSimpleIcon className="h-4 w-4 shrink-0" />} />
                <span>{translateText("上传 Logo")}</span>
              </Button>
              <Button type="button" variant="outline" className="gap-2" onClick={() => setLogoUrl("")} disabled={!logoUrl || compressing || isBusy("logo")}><ArrowsClockwiseIcon className="h-4 w-4 shrink-0" /><span>{translateText("还原默认")}</span></Button>
              <Button type="button" onClick={() => { if (logoUrl && imageDataUrlSize(logoUrl) > BRAND_LOGO_MAX_BYTES) toast.error(translateText("Logo 超过 100KB，请重新上传")); else save("logo", { siteLogoDataUrl: logoUrl }); }} disabled={compressing || isBusy("logo")} className="gap-2">
                <IconSwitch active={isBusy("logo")} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<CheckIcon className="h-4 w-4 shrink-0" />} />
                <span>{translateText("保存 Logo")}</span>
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

function SystemInfoSection() {
  const utils = trpc.useUtils(), { data: settings, isLoading } = trpc.system.adminSettings.useQuery(), { data: cachedUpdate } = trpc.system.checkUpdate.useQuery(undefined, { enabled: false });
  const { data: upgradeStatus, refetch: refetchUpgrade } = trpc.system.upgradeStatus.useQuery(undefined, {
    refetchInterval: (q) => (isAuthenticationFailure(q.state.error) ? false : ["running", "waiting_assets"].includes(String((q.state.data as any)?.job?.status || "")) ? pollingInterval("fast") : false),
    refetchIntervalInBackground: true, refetchOnReconnect: true,
  });
  const [panelUrlInput, setPanelUrlInput] = useState(""), [backendPortInput, setBackendPortInput] = useState(""), [webPortInput, setWebPortInput] = useState("");
  const [showWebPortConfirm, setShowWebPortConfirm] = useState(false), [webPortCountdown, setWebPortCountdown] = useState(5);
  const [captcha, setCaptcha] = useState({ enabled: true, provider: "random" as AuthCaptchaProvider, siteKey: "", secretKey: "", secretConfigured: false, secretMasked: "", clearSecret: false });
  const [allowPrivate, setAllowPrivate] = useState(false), [protocols, setProtocols] = useState<ForwardProtocolSettings>(() => normalizeForwardProtocolSettings());
  const [accelEnabled, setAccelEnabled] = useState(false), [accelPanelUpdate, setAccelPanelUpdate] = useState(true), [accelUrlInput, setAccelUrlInput] = useState("");
  const [autoCheck, setAutoCheck] = useState(true), [showProtoDlg, setShowProtoDlg] = useState(false), [savingKey, setSavingKey] = useState<"panelUrl" | "authCaptcha" | "githubAccelerator" | null>(null);
  const [rolloutId, setRolloutId] = useState<string | null>(null), [checkingUpdate, setCheckingUpdate] = useState(false), [showUpgradeDlg, setShowUpgradeDlg] = useState(false);
  const prevUpgradeStatus = useRef<string | null>(null), lastCheckRef = useRef(0);

  useEffect(() => {
    if (!settings) return;
    const s = settings as any;
    setPanelUrlInput(s.panelPublicUrl || ""); setBackendPortInput(Number(s.backendPort || 0) > 0 ? String(s.backendPort) : ""); setWebPortInput(String(s.webPort || 54321));
    setCaptcha({ enabled: s.authCaptchaEnabled ?? true, provider: normalizeAuthCaptchaProvider(s.authCaptchaProvider), siteKey: String(s.authTurnstileSiteKey || ""), secretKey: "", secretConfigured: Boolean(s.authTurnstileSecretKeyConfigured), secretMasked: String(s.authTurnstileSecretKeyMasked || ""), clearSecret: false });
    setAllowPrivate(s.allowPrivateRuleTargets === true || s.allowPrivateRuleTargets === "true"); setAutoCheck(s.upgrade?.autoCheckEnabled !== false); setProtocols(normalizeForwardProtocolSettings(s.forwardProtocols));
    setAccelEnabled(Boolean(s.githubAccelerator?.enabled)); setAccelPanelUpdate(s.githubAccelerator?.panelUpdateEnabled !== false); setAccelUrlInput(String(s.githubAccelerator?.url || ""));
  }, [settings]);
  useEffect(() => {
    if (!showWebPortConfirm) return;
    let remaining = 5;
    setWebPortCountdown(remaining);
    const t = window.setInterval(() => {
      remaining -= 1;
      setWebPortCountdown(Math.max(0, remaining));
      if (remaining <= 0) window.clearInterval(t);
    }, 1000);
    return () => window.clearInterval(t);
  }, [showWebPortConfirm]);
  useEffect(() => {
    const st = upgradeStatus?.job?.status;
    if (!st || st === "idle") return;
    if (prevUpgradeStatus.current === "running") {
      if (st === "success") toast.success(translateText("面板升级成功，{0} 秒后自动刷新", [PANEL_UPGRADE_REFRESH_DELAY_SECONDS]));
      else if (st === "waiting_assets") toast.info(upgradeStatus?.job?.error || translateText("发布资产仍在构建中，请稍后重试"));
      else if (st === "error") toast.error(upgradeStatus?.job?.error || translateText("面板升级失败"));
    }
    prevUpgradeStatus.current = st;
  }, [upgradeStatus?.job?.status, upgradeStatus?.job?.error]);

  const invalidate = (pub = false) => { void utils.system.adminSettings.invalidate(); void utils.system.getSettings.invalidate(); if (pub) void utils.system.publicInfo.invalidate(); };
  const portAlert = <Alert><WarningIcon className="h-4 w-4" /><AlertTitle>{translateText("当前环境不支持后台修改端口")}</AlertTitle><AlertDescription>{translateText("请在服务环境变量或启动脚本中修改监听端口。")}</AlertDescription></Alert>;
  const updateMut = trpc.system.updateSettings.useMutation({
    onSuccess: (r, v) => { invalidate(true); void utils.system.upgradeStatus.invalidate(); if (v?.githubAccelerator !== undefined) void utils.hosts.getInstallCommand.invalidate(); if (v?.panelPublicUrl !== undefined) { if (r?.panelUrlRollout) { utils.system.panelUrlRolloutStatus.setData(undefined, r.panelUrlRollout); setRolloutId(r.panelUrlRollout.rolloutId); } else void utils.system.panelUrlRolloutStatus.invalidate(); } toast.success(translateText("面板设置已保存")); },
    onError: (e) => toast.error(e.message || translateText("保存失败")), onSettled: () => setSavingKey(null),
  });
  const switchMut = trpc.system.updateSettings.useMutation();
  const webPortMut = trpc.system.updateWebPort.useMutation({ onSuccess: (r) => { invalidate(); toast[r.restartScheduled ? "success" : "info"](r.restartScheduled ? translateText("Web 端口已修改为 {0}，服务正在重启", [r.port]) : translateText("Web 端口未变化")); setShowWebPortConfirm(false); }, onError: (e) => toast.error(e.message || translateText("修改 Web 端口失败")) });
  const backendPortMut = trpc.system.updateBackendPort.useMutation({ onSuccess: (r) => { invalidate(); toast.success(!r.port ? translateText("已恢复与 Web 服务共用监听端口") : r.sharedWithWebPort ? translateText("面板后端监听端口已保存为 {0}（当前与 Web 端口共用）", [r.port]) : translateText("面板后端监听端口已更新为 {0}", [r.port])); }, onError: (e) => toast.error(e.message || translateText("保存失败")) });
  const startUpgradeMut = trpc.system.startUpgrade.useMutation({ onSuccess: async (r) => { if (r?.pendingReason) toast.info(r.pendingReason); else toast.success(translateText("升级任务已启动")); await refetchUpgrade(); }, onError: (e) => toast.error(e.message || translateText("启动升级失败")) });
  const saveKey = (k: "panelUrl" | "authCaptcha" | "githubAccelerator", payload: Parameters<typeof updateMut.mutate>[0]) => { setSavingKey(k); updateMut.mutate(payload); };
  const saveGithubAcceleratorUrl = () => {
    const raw = accelUrlInput.trim();
    if (raw && !/^https?:\/\//i.test(raw)) return void toast.error(translateText("GitHub 加速地址必须以 http:// 或 https:// 开头"));
    if (raw && /\/https?:\/?/i.test(raw.replace(/^https?:\/\//i, ""))) {
      return void toast.error(translateText("GitHub 加速地址请填写加速站根地址（例如 https://mirror.example.com），不要附带完整 GitHub 链接"));
    }
    const normalized = raw ? normalizeGithubAcceleratorUrl(raw) : "";
    if (raw && !normalized) return void toast.error(translateText("GitHub 加速地址必须是 HTTP(S) 基础地址，且不能包含查询参数或锚点"));
    saveKey("githubAccelerator", { githubAccelerator: { url: normalized } });
  };
  const webPortDisp = Number(settings?.webPort || settings?.webPortManagement?.publicPort || 54321), isDockerWeb = !!settings?.webPortManagement?.docker;
  const backendPortDisp = Number(settings?.backendPort || settings?.backendPortManagement?.publicPort || 0), isDockerBackend = !!settings?.backendPortManagement?.docker;

  const checkUpdate = async () => {
    const now = Date.now(), wait = 60_000 - (now - lastCheckRef.current);
    if (wait > 0) return void toast.info(translateText("请 {0} 秒后重试", [Math.ceil(wait / 1000)]));
    try {
      setCheckingUpdate(true); setManualUpdateCheckPending(true); lastCheckRef.current = now;
      await utils.system.checkUpdate.cancel(undefined);
      const fresh = await utils.system.checkUpdate.fetch({ force: true });
      utils.system.checkUpdate.setData(undefined, fresh); utils.system.upgradeStatus.setData(undefined, (p) => (p ? { ...p, update: fresh } : p)); void refetchUpgrade();
      if (fresh?.error) toast.error(translateErrorNotificationText(fresh.error)); else if (fresh?.hasUpdate) toast.success(translateText("版本检查完成")); else if (fresh?.pendingReason) toast.info(fresh.pendingReason); else toast.info(translateText("版本检查完成"));
    } catch (e: any) { toast.error(e?.message || translateText("检查更新失败")); } finally { setManualUpdateCheckPending(false); setCheckingUpdate(false); }
  };

  const updateInfo = pickLatestUpdateInfo(cachedUpdate, upgradeStatus?.update);
  const canUpgrade = !!upgradeStatus?.upgradeEnabled && !!updateInfo?.hasUpdate && !updateInfo?.pendingReason, upgradeRunning = upgradeStatus?.job.status === "running";
  const progress = getPanelUpgradeProgress(upgradeStatus?.job, translateText, { success: translateText("升级完成"), runningFallback: translateText("等待服务重启"), idle: translateText("等待升级") });
  const directOn = DIRECT_KEYS.filter((k) => protocols[k]).length, tunnelOn = TUNNEL_KEYS.filter((k) => protocols[k]).length;

  if (isLoading) return <DataSectionLoading label={translateText("正在加载系统设置")} minHeight="min-h-[220px]" />;
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="responsive-actions space-y-0 gap-3 sm:flex-row sm:flex-wrap sm:items-start sm:justify-between">
          <CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]"><ShieldCheckIcon className="h-4 w-4 shrink-0 text-foreground" />{translateText("转发协议总开关")}</CardTitle>
          <Button variant="outline" size="sm" className="w-full gap-2 sm:w-auto" onClick={() => { setProtocols(normalizeForwardProtocolSettings(settings?.forwardProtocols)); setShowProtoDlg(true); }}><SlidersIcon className="h-4 w-4 shrink-0" /><span>{translateText("管理协议开关")}</span></Button>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="stagger-children grid divide-y divide-border sm:grid-cols-3 sm:divide-x sm:divide-y-0">{([[translateText("全部协议"), directOn + tunnelOn, DIRECT_KEYS.length + TUNNEL_KEYS.length], [translateText("端口转发"), directOn, DIRECT_KEYS.length], [translateText("隧道协议"), tunnelOn, TUNNEL_KEYS.length]] as const).map(([l, on, tot]) => <div key={l} className="py-2 first:pt-0 last:pb-0 sm:px-4 sm:py-0 sm:first:pl-0 sm:last:pr-0"><p className="geist-eyebrow">{l}</p><p className="mt-1 font-heading text-xl font-[450] tracking-[-0.03em] tabular-nums">{on} / {tot}</p></div>)}</div>
          <div className="flex items-center justify-between gap-3 border-t border-border pt-4">
            <p className="min-w-0 text-[13px] font-[450]">{translateText("允许普通用户转发到本地/内网地址")}</p>
            <OptimisticSwitch className="shrink-0" aria-label={translateText("允许普通用户转发到本地/内网地址")} checked={allowPrivate} onCheckedChangeAsync={(c) => switchMut.mutateAsync({ allowPrivateRuleTargets: c } as any)} onToggleSuccess={(c) => { setAllowPrivate(c); invalidate(); toast.success(translateText("内网转发限制已更新")); }} onToggleError={(e) => toast.error(e instanceof Error ? e.message : translateText("保存失败"))} />
          </div>
        </CardContent>
      </Card>

      <div className={cn("grid gap-4", !isDockerWeb && "xl:grid-cols-2")}>
        <Card>
          <CardHeader><CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]"><GlobeIcon className="h-4 w-4 shrink-0 text-foreground" />{translateText("面板后端地址")}</CardTitle></CardHeader>
          <CardContent className="space-y-4">
            <AgentPanelUrlSection panelUrlInput={panelUrlInput} configuredPanelUrl={String((settings as any)?.panelPublicUrl || "")} onPanelUrlInputChange={setPanelUrlInput} onSave={() => { const v = panelUrlInput.trim(); if (v && !/^https?:\/\//i.test(v)) toast.error(translateText("面板后端地址必须以 http:// 或 https:// 开头")); else saveKey("panelUrl", { panelPublicUrl: v }); }} saving={savingKey === "panelUrl" && updateMut.isPending} startedRolloutId={rolloutId} />
            {!isDockerBackend && <>
              <div className="space-y-2"><Label htmlFor="settings-backend-port">{translateText("后端监听端口")}</Label><div className="flex flex-col gap-2 sm:flex-row"><Input id="settings-backend-port" type="number" inputMode="numeric" min={1} max={65535} placeholder={translateText("留空则共用 Web 端口（{0}）", [webPortDisp])} value={backendPortInput} onChange={(e) => setBackendPortInput(e.target.value.replace(/\D/g, "").slice(0, 5))} disabled={!settings?.backendPortManagement?.enabled} className="flex-1 font-mono tabular-nums" /><Button className="gap-2" onClick={() => { if (!settings?.backendPortManagement?.enabled) return void toast.info(translateText("当前环境不支持在后台修改后端端口。")); const t = backendPortInput.trim(); if (!t) return void (backendPortDisp === 0 ? toast.info(translateText("面板后端监听端口未变化")) : backendPortMut.mutate({ port: null })); if (!isValidPort(t)) return void toast.error(translateText("请输入有效的后端监听端口（1-65535），或留空共用 Web 端口")); const p = Math.floor(Number(t)); if (p === backendPortDisp) toast.info(translateText("面板后端监听端口未变化")); else backendPortMut.mutate({ port: p }); }} disabled={!settings?.backendPortManagement?.enabled || backendPortMut.isPending}><IconSwitch active={backendPortMut.isPending} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<CheckIcon className="h-4 w-4 shrink-0" />} /><span>{translateText("保存端口")}</span></Button></div></div>
              {!settings?.backendPortManagement?.enabled && backendPortDisp > 0 && portAlert}
            </>}
          </CardContent>
        </Card>
        {!isDockerWeb && (
          <Card>
            <CardHeader><CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]"><WifiHighIcon className="h-4 w-4 shrink-0 text-foreground" />{translateText("Web 服务监听端口")}</CardTitle></CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2"><Label htmlFor="settings-web-port">{translateText("前端监听端口")}</Label><div className="flex flex-col gap-2 sm:flex-row"><Input id="settings-web-port" type="number" inputMode="numeric" min={1} max={65535} value={webPortInput} onChange={(e) => setWebPortInput(e.target.value.replace(/\D/g, "").slice(0, 5))} disabled={!settings?.webPortManagement?.enabled} className="flex-1 font-mono tabular-nums" /><Button className="gap-2" onClick={() => { if (!settings?.webPortManagement?.enabled) toast.info(translateText("当前环境不支持在后台修改 Web 端口。")); else if (!isValidPort(webPortInput)) toast.error(translateText("端口必须是 1-65535 的数字")); else if (Math.floor(Number(webPortInput)) === webPortDisp) toast.info(translateText("端口未变化")); else setShowWebPortConfirm(true); }} disabled={!settings?.webPortManagement?.enabled || webPortMut.isPending}><IconSwitch active={webPortMut.isPending} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<CheckIcon className="h-4 w-4 shrink-0" />} /><span>{translateText("修改端口")}</span></Button></div></div>
              {!settings?.webPortManagement?.enabled && portAlert}
            </CardContent>
          </Card>
        )}
      </div>

      <Card>
        <CardHeader><CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]"><ShieldIcon className="h-4 w-4 shrink-0 text-foreground" />{translateText("登录人机验证")}</CardTitle></CardHeader>
        <CardContent><AuthCaptchaSettingsFields enabled={captcha.enabled} provider={captcha.provider} turnstileSiteKey={captcha.siteKey} turnstileSecretKey={captcha.secretKey} turnstileSecretKeyConfigured={captcha.secretConfigured} turnstileSecretKeyMasked={captcha.secretMasked} clearTurnstileSecretKey={captcha.clearSecret} onEnabledChange={(v) => setCaptcha((c) => ({ ...c, enabled: v }))} onEnabledChangeAsync={(c) => switchMut.mutateAsync({ authCaptchaEnabled: c })} onEnabledSuccess={(c) => { setCaptcha((p) => ({ ...p, enabled: c })); invalidate(true); toast.success(translateText("面板设置已保存")); }} onEnabledError={(e) => toast.error(e instanceof Error ? e.message : translateText("保存失败"))} onProviderChange={(p) => { const prev = captcha.provider; setCaptcha((c) => ({ ...c, provider: p })); switchMut.mutate({ authCaptchaProvider: p }, { onSuccess: () => { invalidate(true); toast.success(translateText("面板设置已保存")); }, onError: (e) => { setCaptcha((c) => ({ ...c, provider: prev })); toast.error(e.message || translateText("保存失败")); } }); }} onTurnstileSiteKeyChange={(v) => setCaptcha((c) => ({ ...c, siteKey: v }))} onTurnstileSecretKeyChange={(v) => setCaptcha((c) => ({ ...c, secretKey: v, clearSecret: v ? false : c.clearSecret }))} onClearTurnstileSecretKey={() => setCaptcha((c) => ({ ...c, secretKey: "", clearSecret: true }))} onSaveTurnstile={() => { const p: Record<string, unknown> = { authTurnstileSiteKey: captcha.siteKey.trim() }; if (captcha.secretKey.trim()) p.authTurnstileSecretKey = captcha.secretKey.trim(); else if (captcha.clearSecret) p.clearAuthTurnstileSecretKey = true; saveKey("authCaptcha", p as any); }} savingTurnstile={savingKey === "authCaptcha" && updateMut.isPending} /></CardContent>
      </Card>

      <Card className="@container/panel-upgrade min-w-0">
        <CardHeader><CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]"><RocketLaunchIcon className="h-4 w-4 shrink-0 text-foreground" />{translateText("版本升级")}</CardTitle></CardHeader>
        <CardContent className="space-y-4">
          <div className="grid min-w-0 divide-y divide-border @min-[38rem]/panel-upgrade:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(14rem,1.2fr)] @min-[38rem]/panel-upgrade:divide-x @min-[38rem]/panel-upgrade:divide-y-0">
            {([[translateText("当前面板版本"), formatVersionLabel(upgradeStatus?.currentVersion || settings?.version) || "-"], [translateText("当前 Agent 目标版本"), formatVersionLabel(upgradeStatus?.currentAgentVersion || settings?.agentVersion) || "-"]] as const).map(([l, v]) => <div key={l} className="min-w-0 py-2 first:pt-0 @min-[38rem]/panel-upgrade:px-4 @min-[38rem]/panel-upgrade:py-0 @min-[38rem]/panel-upgrade:first:pl-0"><p className="geist-eyebrow">{l}</p><p className="mt-1 break-all font-mono text-sm tabular-nums text-foreground">{v}</p></div>)}
            <div className="flex min-w-0 items-center justify-between gap-3 pt-3 @min-[38rem]/panel-upgrade:pl-4 @min-[38rem]/panel-upgrade:pt-0">
              <p className="min-w-0 text-[13px] font-[450]">{translateText("自动检查更新")}</p>
              <OptimisticSwitch className="shrink-0" aria-label={translateText("自动检查更新")} checked={autoCheck} onCheckedChangeAsync={(c) => switchMut.mutateAsync({ updateAutoCheckEnabled: c })} onToggleSuccess={(c) => { setAutoCheck(c); invalidate(true); toast.success(translateText("自动检查更新已{0}", [c ? translateText("开启") : translateText("关闭")])); }} onToggleError={(e) => toast.error(e instanceof Error ? e.message : translateText("自动检查更新失败"))} />
            </div>
          </div>
          {updateInfo?.error && <Alert variant="destructive"><WarningIcon className="h-4 w-4 shrink-0" /><AlertTitle>{translateText("检查更新失败")}</AlertTitle><AlertDescription>{translateErrorNotificationText(updateInfo.error)}</AlertDescription></Alert>}
          {updateInfo?.hasUpdate && (
            <div className="geist-card-inverted p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex min-w-0 flex-[1_1_14rem] items-start gap-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[4px] bg-white/15 dark:bg-black/15"><RocketLaunchIcon className="h-4 w-4" /></div>
                  <div className="min-w-0 flex-1">
                    <p className="break-words font-heading text-sm font-[450] tabular-nums">{translateText("发现新版本 ")}{updateInfo.latestVersion}</p>
                    <p className="mt-1 break-words font-mono text-[11px] tabular-nums opacity-70">{translateText("来源：")}{updateInfo.source === "release" ? "GitHub Release" : updateInfo.source === "tag" ? "GitHub Tag" : "GitHub"}{updateInfo.publishedAt ? translateText("，发布时间：{0}", [new Date(updateInfo.publishedAt).toLocaleString(getFormatLocale())]) : ""}</p>
                  </div>
                </div>
                <span className="inline-flex shrink-0 items-center gap-2 rounded-full bg-white/15 px-3 py-1 font-mono text-[11px] [text-box:trim-both_cap_alphabetic] dark:bg-black/15"><span className="size-2 rounded-full bg-[#3dd68c] dark:bg-[#297a3a]" />{translateText("可升级")}</span>
              </div>
            </div>
          )}
          {updateInfo && !updateInfo.error && updateInfo.pendingReason && <Alert><WarningIcon className="h-4 w-4 shrink-0" /><AlertTitle>{translateText("发布资产构建中")}</AlertTitle><AlertDescription>{updateInfo.pendingReason}</AlertDescription></Alert>}
          {updateInfo && !updateInfo.error && !updateInfo.pendingReason && !updateInfo.hasUpdate && <p className="border-t border-border pt-3 text-xs [text-wrap:pretty] text-muted-foreground">{translateText("当前已是最新版本，上次检查时间：")}<time className="font-mono tabular-nums">{new Date(updateInfo.checkedAt).toLocaleString(getFormatLocale())}</time></p>}
          <div className="flex flex-wrap gap-2" data-hit-gap-row="md">
            <Button variant="outline" size="sm" onClick={() => void checkUpdate()} disabled={checkingUpdate || upgradeRunning} className="gap-2">
              <IconSwitch active={checkingUpdate} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<ArrowsClockwiseIcon className="h-4 w-4 shrink-0" />} />
              <span>{translateText("检查更新")}</span>
            </Button>
            <Button size="sm" onClick={() => { if (!updateInfo?.latestVersion) toast.error(translateText("请先检查更新")); else setShowUpgradeDlg(true); }} disabled={!canUpgrade || upgradeRunning || startUpgradeMut.isPending} className="gap-2">
              <IconSwitch active={upgradeRunning || startUpgradeMut.isPending} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<RocketLaunchIcon className="h-4 w-4 shrink-0" />} />
              <span>{upgradeRunning ? translateText("升级中...") : translateText("升级")}</span>
            </Button>
          </div>
          {upgradeStatus?.job && upgradeStatus.job.status !== "idle" && (
            <div className="border-t border-border pt-4">
              <div className="flex items-center justify-between font-mono text-xs tabular-nums text-muted-foreground"><span>{progress.label}</span><span>{progress.percent}%</span></div>
              <Progress value={progress.percent} className="mt-2 h-2" />
              {upgradeStatus.job.status === "error" && <div className="mt-3 space-y-2">{upgradeStatus.job.error && <p className="text-xs font-medium [text-wrap:pretty] text-destructive">{upgradeStatus.job.error}</p>}<pre className="max-h-52 overflow-auto rounded-[4px] border-0 bg-destructive/5 bg-clip-padding p-3 font-mono text-xs leading-relaxed tabular-nums text-destructive [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_30%,transparent)]">{(upgradeStatus.job.logs || []).slice(-80).join("\n") || translateText("暂无异常日志")}</pre></div>}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]"><GithubLogoIcon className="h-4 w-4 shrink-0 text-foreground" />{translateText("GitHub 下载加速")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid divide-y divide-border sm:grid-cols-2 sm:divide-x sm:divide-y-0">
            <div className="flex items-center justify-between gap-3 py-2 first:pt-0 sm:py-0 sm:pr-4">
              <p className="min-w-0 text-[13px] font-[450]">{translateText("启用 GitHub 加速地址")}</p>
              <OptimisticSwitch
                className="shrink-0"
                aria-label={translateText("启用 GitHub 加速地址")}
                checked={accelEnabled}
                onCheckedChangeAsync={async (c) => {
                  const raw = accelUrlInput.trim();
                  const savedUrl = String(settings?.githubAccelerator?.url || "");
                  if (c && raw && raw !== savedUrl) {
                    if (!/^https?:\/\//i.test(raw)) throw new Error(translateText("GitHub 加速地址必须以 http:// 或 https:// 开头"));
                    if (/\/https?:\/?/i.test(raw.replace(/^https?:\/\//i, ""))) {
                      throw new Error(translateText("GitHub 加速地址请填写加速站根地址（例如 https://mirror.example.com），不要附带完整 GitHub 链接"));
                    }
                    const normalized = normalizeGithubAcceleratorUrl(raw);
                    if (!normalized) throw new Error(translateText("GitHub 加速地址必须是 HTTP(S) 基础地址，且不能包含查询参数或锚点"));
                    return switchMut.mutateAsync({ githubAccelerator: { enabled: true, url: normalized } });
                  }
                  return switchMut.mutateAsync({ githubAccelerator: { enabled: c } });
                }}
                onToggleSuccess={(c) => { setAccelEnabled(c); invalidate(); void utils.system.upgradeStatus.invalidate(); void utils.hosts.getInstallCommand.invalidate(); toast.success(translateText("面板设置已保存")); }}
                onToggleError={(e) => toast.error(e instanceof Error ? e.message : translateText("保存失败"))}
              />
            </div>
            <div className="flex items-center justify-between gap-3 pt-3 sm:pl-4 sm:pt-0">
              <p className="min-w-0 text-[13px] font-[450]">{translateText("面板更新使用加速站")}</p>
              <OptimisticSwitch className="shrink-0" aria-label={translateText("面板更新使用加速站")} checked={accelPanelUpdate} onCheckedChangeAsync={(c) => switchMut.mutateAsync({ githubAccelerator: { panelUpdateEnabled: c } })} onToggleSuccess={(c) => { setAccelPanelUpdate(c); invalidate(); void utils.system.upgradeStatus.invalidate(); toast.success(translateText("面板设置已保存")); }} onToggleError={(e) => toast.error(e instanceof Error ? e.message : translateText("保存失败"))} />
            </div>
          </div>
          <div className="space-y-2 border-t border-border pt-4">
            <Label htmlFor="settings-github-accelerator-url">{translateText("GitHub 加速地址")}</Label>
            <div className="flex flex-col gap-2 sm:flex-row">
              <Input id="settings-github-accelerator-url" value={accelUrlInput} onChange={(e) => setAccelUrlInput(e.target.value)} placeholder="https://mirror.example.com" className="flex-1 font-mono" />
              <Button className="gap-2" onClick={saveGithubAcceleratorUrl} disabled={savingKey === "githubAccelerator" && updateMut.isPending}>
                <IconSwitch active={savingKey === "githubAccelerator" && updateMut.isPending} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<CheckIcon className="h-4 w-4 shrink-0" />} />
                <span>{translateText("保存")}</span>
              </Button>
            </div>
            {!accelEnabled && accelUrlInput.trim() && (
              <p className="text-xs [text-wrap:pretty] text-foreground">{translateText("当前尚未开启「启用 GitHub 加速地址」开关，开启后加速地址才会生效。")}</p>
            )}
          </div>
        </CardContent>
      </Card>

      <Dialog open={showWebPortConfirm} onOpenChange={setShowWebPortConfirm}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader><DialogTitle className="flex items-center gap-2"><WarningIcon className="h-5 w-5 shrink-0 text-foreground" />{translateText("确认修改 Web 端口")}</DialogTitle><DialogDescription className="tabular-nums [text-wrap:pretty]">{translateText("将 Web 监听端口从 {0} 修改为 {1}，保存后服务会自动重启。", [webPortDisp, webPortInput])}</DialogDescription></DialogHeader>
          <DialogFooter data-hit-gap-row="md"><Button variant="outline" onClick={() => setShowWebPortConfirm(false)} disabled={webPortMut.isPending}>{translateText("取消")}</Button><Button className="gap-2 tabular-nums" onClick={() => { if (!isValidPort(webPortInput)) toast.error(translateText("端口必须是 1-65535 的数字")); else webPortMut.mutate({ port: Math.floor(Number(webPortInput)), confirmed: true }); }} disabled={webPortCountdown > 0 || webPortMut.isPending}><IconSwitch active={webPortMut.isPending} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<CheckIcon className="h-4 w-4 shrink-0" />} /><span>{webPortCountdown > 0 ? translateText("确认修改（{0}s）", [webPortCountdown]) : translateText("确认并重启")}</span></Button></DialogFooter>
        </DialogContent>
      </Dialog>
      <Dialog open={showProtoDlg} onOpenChange={(o) => { if (o) setProtocols(normalizeForwardProtocolSettings(settings?.forwardProtocols)); setShowProtoDlg(o); }}>
        <DialogContent className="flex max-h-[calc(100svh-1.5rem)] w-[calc(100vw-0.75rem)] max-w-[42rem] flex-col gap-3 overflow-hidden p-3 sm:max-h-[92svh] sm:w-full sm:max-w-3xl sm:p-6">
          <DialogHeader className="shrink-0 pr-8"><DialogTitle className="flex items-center gap-2"><ShieldCheckIcon className="h-5 w-5 shrink-0 text-primary" />{translateText("转发协议总开关")}</DialogTitle></DialogHeader>
          <div className="-mx-1 min-h-0 overflow-y-auto overscroll-contain px-1 pb-1">
            <div className="grid gap-6 min-[420px]:grid-cols-2 min-[420px]:divide-x min-[420px]:divide-border">
              {([{ title: translateText("端口转发"), keys: DIRECT_KEYS }, { title: translateText("隧道协议"), keys: TUNNEL_KEYS }]).map((g) => (
                <div key={g.title} className="min-w-0 space-y-2 min-[420px]:last:pl-6">
                  <p className="geist-eyebrow text-muted-foreground">{g.title}</p>
                  <div className="divide-y divide-border border-t border-border">{g.keys.map((k) => <div key={k} className="flex min-h-10 items-center justify-between gap-3 py-2"><span className="min-w-0 truncate text-sm">{FORWARD_PROTOCOL_LABELS[k]}</span><OptimisticSwitch className="shrink-0" aria-label={FORWARD_PROTOCOL_LABELS[k]} checked={protocols[k]} onCheckedChangeAsync={(c) => switchMut.mutateAsync({ forwardProtocols: { [k]: c } as any })} onToggleSuccess={(c) => { setProtocols((p) => ({ ...p, [k]: c })); invalidate(); }} onToggleError={(e) => toast.error(e instanceof Error ? e.message : translateText("保存失败"))} /></div>)}</div>
                </div>
              ))}
            </div>
          </div>
          <DialogFooter className="shrink-0 gap-2 pt-2"><Button variant="outline" onClick={() => setShowProtoDlg(false)}>{translateText("关闭")}</Button></DialogFooter>
        </DialogContent>
      </Dialog>
      <Dialog open={showUpgradeDlg} onOpenChange={setShowUpgradeDlg}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader><DialogTitle className="flex items-center gap-2"><RocketLaunchIcon className="h-5 w-5 shrink-0 text-primary" />{translateText("确认升级并重启")}</DialogTitle></DialogHeader>
          <div className="divide-y divide-border border-y border-border text-sm"><div className="flex items-center justify-between py-2.5"><span className="text-muted-foreground">{translateText("当前版本")}</span><code className="font-mono tabular-nums">{formatVersionLabel(upgradeStatus?.currentVersion || settings?.version) || "-"}</code></div><div className="flex items-center justify-between py-2.5"><span className="text-muted-foreground">{translateText("目标版本")}</span><code className="font-mono tabular-nums">{formatVersionLabel(updateInfo?.latestVersion) || "-"}</code></div></div>
          <DialogFooter className="gap-2" data-hit-gap-row="md"><Button variant="outline" onClick={() => setShowUpgradeDlg(false)}>{translateText("取消")}</Button><Button className="gap-2" disabled={startUpgradeMut.isPending || upgradeRunning} onClick={() => { if (updateInfo?.latestVersion) { setShowUpgradeDlg(false); startUpgradeMut.mutate({ targetVersion: updateInfo.latestVersion }); } }}><IconSwitch active={startUpgradeMut.isPending || upgradeRunning} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<RocketLaunchIcon className="h-4 w-4 shrink-0" />} /><span>{translateText("确认升级")}</span></Button></DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export default function Settings() { return <DashboardLayout><SettingsContent /></DashboardLayout>; }
