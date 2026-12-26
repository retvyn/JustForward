import { useEffect, useRef, useState, type ReactNode } from "react";
import { useLocation } from "wouter";
import { ArrowsClockwiseIcon, CheckCircleIcon, CheckIcon, DatabaseIcon, DownloadSimpleIcon, FileTextIcon, GithubLogoIcon, GlobeIcon, ImageIcon, RocketLaunchIcon, ShieldCheckIcon, ShieldIcon, SlidersIcon, SpinnerGapIcon, TrashIcon, UploadSimpleIcon, WarningIcon, WifiHighIcon } from "@phosphor-icons/react";
import { getFormatLocale, t } from "@/i18n";
import { translateErrorNotificationText } from "@/i18n/messages";
import { useAuth } from "@/_core/hooks/useAuth";
import AuthCaptchaSettingsFields from "@/components/AuthCaptchaSettingsFields";
import { JustForwardLogo } from "@/components/JustForwardLogo";
import BackupRestoreSection from "@/components/settings/BackupRestoreSection";
import { Alert, AlertDescription, AlertTitle, Badge, type BadgeVariant, Button, Card, CardContent, CardHeader, CardTitle, Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, IconMorph, Input, Label, Progress, SlidingTabsList, OptimisticSwitch, Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui";
import { useUrlTab } from "@/hooks/useUrlTab";
import { compressImageFile, imageDataUrlSize } from "@/lib/avatar";
import { downloadTextFile } from "@/lib/fileDownload";
import { formatBytes } from "@/lib/formatBytes";
import { toast } from "@/lib/localizedToast";
import { DataSectionLoading, DialogActions, PageHeader, SpinButton } from "@/lib/pagePrimitives";
import { assessPanelBackendUrl } from "@/lib/panelBackendUrlWarning";
import { getPanelUpgradeProgress, PANEL_UPGRADE_REFRESH_DELAY_SECONDS, pickLatestUpdateInfo, setManualUpdateCheckPending } from "@/lib/panelUpgrade";
import { adaptivePollingInterval, isAuthenticationFailure, pollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";
import { BRAND_LOGO_MAX_BYTES } from "@shared/avatar";
import { normalizeAuthCaptchaProvider, type AuthCaptchaProvider } from "@shared/const";
import { FORWARD_PROTOCOL_LABELS, FORWARD_TYPES, normalizeForwardProtocolSettings, TUNNEL_PROTOCOLS, type ForwardProtocolSettings } from "@shared/forwardTypes";
import { normalizeGithubAcceleratorUrl } from "@shared/githubAccelerator";
import { formatVersionLabel } from "@shared/versions";

const isValidPort = (v: string) => { const n = Number(v); return Number.isInteger(n) && n >= 1 && n <= 65535; };
const DIRECT_KEYS = [...FORWARD_TYPES] as const, TUNNEL_KEYS = [...TUNNEL_PROTOCOLS], SETTINGS_TABS = ["system", "backup", "logs"] as const;
type SettingsTab = (typeof SETTINGS_TABS)[number];
type BrandingDraft = { title: string; logoUrl: string };
export type SystemDraft = { panelUrl: string; backendPort: string; webPort: string; captchaSiteKey: string; captchaSecretKey: string; captchaClearSecret: boolean; accelUrl: string };
type HostRolloutStatus = "testing" | "applied" | "failed" | "timeout" | "offline";
type PanelLogLevel = "all" | "info" | "warn" | "error" | "log";
type PanelLogSummary = Record<PanelLogLevel, number>;
const EMPTY_LOG_SUMMARY: PanelLogSummary = { all: 0, info: 0, warn: 0, error: 0, log: 0 };
const LOG_LEVEL_CLS: Record<string, string> = { error: "text-destructive", warn: "text-foreground", info: "text-[var(--ink-terminal)]" };
const HOST_BADGES: Record<HostRolloutStatus, { label: string; variant: BadgeVariant }> = { applied: { label: "已连通并更新", variant: "success" }, testing: { label: "测试中", variant: "info" }, failed: { label: "无法连通", variant: "error" }, timeout: { label: "测试超时", variant: "error" }, offline: { label: "离线待同步", variant: "outline" } };

export function reconcileSettingsDraft<T extends Record<string, unknown>>(current: T, incoming: T, dirty: ReadonlySet<keyof T>, initialized: boolean): T {
  if (!initialized) return { ...incoming };
  const next = { ...incoming };
  for (const key of dirty) if (Object.hasOwn(current, key)) next[key] = current[key];
  return next;
}
function validateGithubAccelUrl(raw: string): { ok: true; normalized: string } | { ok: false; error: string } {
  const s = raw.trim();
  if (!s) return { ok: true, normalized: "" };
  if (!/^https?:\/\//i.test(s)) return { ok: false, error: t("GitHub 加速地址必须以 http:// 或 https:// 开头") };
  if (/\/https?:\/?/i.test(s.replace(/^https?:\/\//i, ""))) return { ok: false, error: t("GitHub 加速地址请填写加速站根地址（例如 https://mirror.example.com），不要附带完整 GitHub 链接") };
  const normalized = normalizeGithubAcceleratorUrl(s);
  return normalized ? { ok: true, normalized } : { ok: false, error: t("GitHub 加速地址必须是 HTTP(S) 基础地址，且不能包含查询参数或锚点") };
}

const SectionCard = ({ icon, title, action, className, headerClassName, contentClassName, children }: { icon: ReactNode; title: ReactNode; action?: ReactNode; className?: string; headerClassName?: string; contentClassName?: string; children: ReactNode }) => (
  <Card className={className}>
    <CardHeader className={headerClassName}>
      {action ? <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between"><CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]">{icon}{title}</CardTitle>{action}</div>
        : <CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]">{icon}{title}</CardTitle>}
    </CardHeader>
    <CardContent className={contentClassName}>{children}</CardContent>
  </Card>
);

function AgentPanelUrlSection({ panelUrlInput, configuredPanelUrl, onPanelUrlInputChange, onSave, saving, startedRolloutId = null }: { panelUrlInput: string; configuredPanelUrl: string; onPanelUrlInputChange: (v: string) => void; onSave: () => void; saving: boolean; startedRolloutId?: string | null }) {
  const utils = trpc.useUtils(), prevConfiguredRef = useRef(configuredPanelUrl);
  const trackRef = useRef({ lastStarted: null as string | null, sawRunning: null as string | null, pendingToast: null as string | null, toastedKey: null as string | null });
  const { data: rolloutStatus } = trpc.system.panelUrlRolloutStatus.useQuery(undefined, { refetchInterval: (q) => (isAuthenticationFailure(q.state.error) ? false : q.state.data?.status === "running" ? 1500 : false), refetchIntervalInBackground: false, refetchOnWindowFocus: true, retry: false });
  const triggerMut = trpc.system.triggerPanelUrlRollout.useMutation({
    onSuccess: (next) => { trackRef.current.pendingToast = next.rolloutId; trackRef.current.toastedKey = null; utils.system.panelUrlRolloutStatus.setData(undefined, next); void utils.system.panelUrlRolloutStatus.invalidate(); toast.info(t("已重新下发 Agent 连接地址并开始通信测试")); },
    onError: (e) => toast.error(e.message || t("下发失败")),
  });
  useEffect(() => { if (prevConfiguredRef.current !== configuredPanelUrl) { prevConfiguredRef.current = configuredPanelUrl; void utils.system.panelUrlRolloutStatus.invalidate(); } }, [configuredPanelUrl, utils]);
  useEffect(() => {
    const tr = trackRef.current;
    if (startedRolloutId && startedRolloutId !== tr.lastStarted) { tr.lastStarted = startedRolloutId; tr.pendingToast = startedRolloutId; tr.toastedKey = null; }
    const rid = rolloutStatus?.rolloutId, st = rolloutStatus?.status;
    if (!rid || !st || st === "idle") return;
    if (st === "running") { tr.sawRunning = rid; return; }
    const key = `${rid}:${st}`;
    if ((tr.sawRunning !== rid && tr.pendingToast !== rid) || tr.toastedKey === key) return;
    tr.toastedKey = key; if (tr.pendingToast === rid) tr.pendingToast = null; if (tr.sawRunning === rid) tr.sawRunning = null;
    const c = rolloutStatus.counts, failed = (c?.failed ?? 0) + (c?.timeout ?? 0), applied = c?.applied ?? 0, offline = c?.offline ?? 0, online = c?.online ?? 0;
    if (failed > 0) toast.error(t("有 {0} 台主机的 Agent 无法连通新的连接地址，请及时检查", [failed]));
    else if (applied > 0) toast.success(t("所有在线主机的 Agent 已更新连接地址并通过通信测试（{0} 台）", [applied]));
    else if (offline > 0 && online === 0) toast.info(t("当前无在线主机，{0} 台离线主机恢复上线后将自动同步新地址", [offline]));
  }, [rolloutStatus, startedRolloutId]);
  const isRunning = rolloutStatus?.status === "running", c = rolloutStatus?.counts, failedCount = (c?.failed ?? 0) + (c?.timeout ?? 0), appliedCount = c?.applied ?? 0, onlineCount = c?.online ?? 0, offlineCount = c?.offline ?? 0;
  const testing = isRunning || triggerMut.isPending, loopback = assessPanelBackendUrl(panelUrlInput.trim() || (typeof window !== "undefined" ? window.location.origin : ""));
  return (
    <div className="space-y-3">
      <div className="space-y-2">
        <Label htmlFor="settings-panel-public-url">{t("Agent 连接地址")}</Label>
        <div className="flex flex-col gap-2 sm:flex-row">
          <Input id="settings-panel-public-url" placeholder={t("例如：https://agent.example.com 或 http://1.2.3.4:54322")} value={panelUrlInput} onChange={(e) => onPanelUrlInputChange(e.target.value)} className="flex-1 font-mono" />
          <div className="flex shrink-0 flex-wrap items-center gap-2" data-hit-gap-row="md">
            <SpinButton pending={saving} icon={<CheckIcon className="h-4 w-4 shrink-0" />} onClick={onSave} disabled={saving}><span>{t("保存")}</span></SpinButton>
            {configuredPanelUrl.trim().length > 0 && <SpinButton type="button" variant="outline" pending={testing} icon={<ArrowsClockwiseIcon className="h-4 w-4 shrink-0" />} onClick={() => triggerMut.mutate()} disabled={saving || testing}><span>{t(testing ? "测试中..." : "重新下发并测试")}</span></SpinButton>}
          </div>
        </div>
        {loopback.level === "loopback" && <div role="alert" className="flex items-start gap-2 rounded-[4px] border-0 bg-secondary/70 bg-clip-padding p-3 text-xs text-foreground [box-shadow:var(--geist-shadow-subtle-2)]"><WarningIcon className="h-4 w-4 shrink-0 text-foreground" /><p className="font-[450] [text-wrap:pretty]">{t("当前检测到回环地址，远程 Linux 节点无法通过 localhost/127.0.0.1 连接面板，请填写公网 IP 或域名。")}</p></div>}
      </div>
      {rolloutStatus && rolloutStatus.status !== "idle" && rolloutStatus.rolloutId && (
        <div className="space-y-3 border-t border-border pt-4">
          {failedCount > 0 && <Alert variant="destructive"><WarningIcon className="h-4 w-4 shrink-0" /><AlertTitle>{t("Agent 连接地址通信测试告警")}</AlertTitle><AlertDescription>{t("有 {0} 台主机的 Agent 无法连通 {1}，已自动保留原连接地址以防失联。请检查域名解析、防火墙或反向代理配置后重试。", [failedCount, rolloutStatus.targetPanelUrl])}</AlertDescription></Alert>}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0 space-y-1">
              <div className="flex items-center gap-2 text-xs font-[450] text-foreground"><IconMorph activeKey={isRunning ? "running" : failedCount > 0 ? "failed" : "ok"} className="h-4 w-4" items={[{ key: "running", icon: <SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0 text-foreground" /> }, { key: "failed", icon: <WarningIcon className="h-4 w-4 shrink-0 text-destructive" /> }, { key: "ok", icon: <CheckCircleIcon className="h-4 w-4 shrink-0 text-[var(--ink-terminal)]" /> }]} /><span>{t("Agent 地址下发与通信测试")}</span></div>
              <p className="break-all font-mono text-[11px] tabular-nums text-muted-foreground">{t("目标地址：{0}", [rolloutStatus.targetPanelUrl])}</p>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs tabular-nums">
              {onlineCount > 0 && <Badge variant={appliedCount === onlineCount && failedCount === 0 ? "success" : "secondary"}>{t("已更新 {0}/{1}", [appliedCount, onlineCount])}</Badge>}
              {failedCount > 0 && <Badge variant="error">{t("异常 {0}", [failedCount])}</Badge>}
              {offlineCount > 0 && <Badge variant="outline">{t("离线 {0}", [offlineCount])}</Badge>}
            </div>
          </div>
          {rolloutStatus.hosts.length === 0 ? <p className="text-xs [text-wrap:pretty] text-muted-foreground">{t("当前没有需要同步的主机（已跳过独立配置连接地址的主机）")}</p> : (
            <div className="max-h-60 divide-y divide-border/70 overflow-y-auto rounded-[4px] border-0 bg-card bg-clip-padding [box-shadow:var(--geist-shadow-subtle-2)]">
              {rolloutStatus.hosts.map((host) => {
                const badge = HOST_BADGES[host.status as HostRolloutStatus] ?? HOST_BADGES.offline, fail = host.status === "failed" || host.status === "timeout";
                return <div key={host.hostId} className="space-y-1 px-3 py-2 text-xs"><div className="flex flex-wrap items-center justify-between gap-2"><div className="min-w-0 flex items-center gap-2"><span className="truncate font-medium text-foreground">{host.hostName}</span>{host.ip && <span className="truncate font-mono text-[11px] tabular-nums text-muted-foreground">{host.ip}</span>}</div><Badge variant={badge.variant} className="shrink-0 gap-1"><IconMorph activeKey={host.status === "testing" ? "testing" : host.status === "applied" ? "applied" : fail ? "failed" : "offline"} className="h-3 w-3" items={[{ key: "testing", icon: <SpinnerGapIcon className="justforward-icon-spin h-3 w-3 shrink-0" /> }, { key: "applied", icon: <CheckCircleIcon className="h-3 w-3 shrink-0" /> }, { key: "failed", icon: <WarningIcon className="h-3 w-3 shrink-0" /> }, { key: "offline", icon: <span className="h-2 w-2 rounded-full bg-current opacity-45" /> }]} /><span>{t(badge.label)}</span></Badge></div>{host.error && <p className={`break-words text-[11px] [text-wrap:pretty] ${fail ? "text-destructive" : "text-muted-foreground"}`}>{t(host.error)}</p>}</div>;
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function PanelLogsSection() {
  const [level, setLevel] = useState<PanelLogLevel>("all"), summaryRef = useRef<PanelLogSummary>(EMPTY_LOG_SUMMARY);
  const { data: panelLogs, isLoading, isFetching, refetch } = trpc.system.panelLogs.useQuery({ level, all: true }, { placeholderData: (p) => p, refetchInterval: adaptivePollingInterval(pollingInterval("log")), refetchIntervalInBackground: false });
  const exportMut = trpc.system.exportPanelLogs.useMutation({
    onSuccess: (d) => { try { downloadTextFile(d.filename, d.content, d.mimeType || "text/plain;charset=utf-8"); toast.success(t("已导出 {0} 条日志", [d.count])); } catch (e) { toast.error(e instanceof Error ? e.message : t("日志已生成，但浏览器保存文件失败")); } },
    onError: (e) => toast.error(e.message || t("导出日志失败")),
  });
  const clearMut = trpc.system.clearPanelLogs.useMutation({ onSuccess: async () => { toast.success(t("日志已清空")); await refetch(); }, onError: (e) => toast.error(e.message || t("清空日志失败")) });
  const entries = panelLogs?.logs || [];
  if (panelLogs?.summary) { const s = panelLogs.summary as Partial<PanelLogSummary>; summaryRef.current = { all: Number(s.all) || 0, info: Number(s.info) || 0, warn: Number(s.warn) || 0, error: Number(s.error) || 0, log: Number(s.log) || 0 }; }
  const s = summaryRef.current;
  const tabs = [{ value: "all", label: t("全部"), count: s.all }, { value: "info", label: "Info", count: s.info }, { value: "warn", label: "Warn", count: s.warn }, { value: "error", label: "Error", count: s.error }, { value: "log", label: "Log", count: s.log }] as const;
  return (
    <SectionCard icon={<FileTextIcon className="h-4 w-4 shrink-0 text-foreground" />} title={t("面板日志")} contentClassName="space-y-4" action={
      <div className="flex flex-wrap items-center gap-2" data-hit-gap-row="md">
        <SpinButton variant="outline" size="sm" pending={exportMut.isPending} icon={<DownloadSimpleIcon className="h-4 w-4 shrink-0" />} onClick={() => exportMut.mutate({ level })} disabled={exportMut.isPending}><span>{t("导出日志")}</span></SpinButton>
        <SpinButton variant="outline" size="sm" pending={isFetching && !isLoading} icon={<ArrowsClockwiseIcon className="h-4 w-4 shrink-0" />} onClick={() => refetch()} disabled={isFetching}><span>{t("刷新")}</span></SpinButton>
        <SpinButton variant="destructive" size="sm" pending={clearMut.isPending} icon={<TrashIcon className="h-4 w-4 shrink-0" />} onClick={() => clearMut.mutate()} disabled={clearMut.isPending}><span>{t("清空日志")}</span></SpinButton>
      </div>
    }>
      <Tabs value={level} onValueChange={(v) => setLevel(v as PanelLogLevel)}>
        <TabsList className="grid h-auto w-full grid-cols-2 gap-1 rounded-[8px] bg-secondary p-1 sm:grid-cols-5" data-hit-gap-row="sm">
          {tabs.map((tab) => <TabsTrigger key={tab.value} value={tab.value} className="min-h-8 min-w-0 gap-2 text-xs [@media(pointer:coarse)]:min-h-11"><span>{tab.label}</span><span className="rounded-[2px] bg-card/80 px-2 py-0 font-mono text-[10px] leading-4 tabular-nums [text-box:trim-both_cap_alphabetic] text-muted-foreground">{tab.count}</span></TabsTrigger>)}
        </TabsList>
      </Tabs>
      {isLoading ? <DataSectionLoading label={t("正在加载面板日志")} minHeight="h-[28rem] max-h-[65vh]" /> : (
        <div className="h-[28rem] max-h-[65vh] overflow-y-auto overflow-x-hidden rounded-[4px] border-0 bg-secondary/45 bg-clip-padding p-3 font-mono text-xs leading-relaxed [box-shadow:var(--geist-shadow-subtle-2)]">
          {entries.length === 0 ? <div className="flex h-full items-center justify-center text-muted-foreground">{t("暂无日志")}</div>
            : <div className="space-y-1">{entries.map((e: any) => <div key={e.id} className="grid gap-2 [content-visibility:auto] [contain-intrinsic-size:auto_24px] sm:grid-cols-[152px_56px_1fr]"><time className="tabular-nums text-muted-foreground">{new Date(e.createdAt).toLocaleString(getFormatLocale())}</time><span className={LOG_LEVEL_CLS[e.level] ?? "text-muted-foreground"}>{String(e.level).toUpperCase()}</span><span className="whitespace-pre-wrap break-words text-foreground/90">{e.message}</span></div>)}</div>}
        </div>
      )}
      <div className="flex items-center justify-between font-mono text-[11px] tabular-nums text-muted-foreground"><span>{t("共 {0} 条日志", [panelLogs?.total ?? entries.length])}{isFetching && !isLoading ? t("，正在刷新") : ""}</span></div>
    </SectionCard>
  );
}

function PersonalizationSection() {
  const utils = trpc.useUtils(), { data: settings, isLoading } = trpc.system.adminSettings.useQuery();
  const logoInputRef = useRef<HTMLInputElement | null>(null), savingRef = useRef<"title" | "logo" | null>(null), dirtyRef = useRef<Set<keyof BrandingDraft>>(new Set()), initRef = useRef(false);
  const [draft, setDraft] = useState<BrandingDraft>({ title: "JustForward", logoUrl: "" }), [saving, setSaving] = useState<"title" | "logo" | null>(null), [compressing, setCompressing] = useState(false);
  useEffect(() => { if (!settings) return; setDraft((prev) => reconcileSettingsDraft(prev, { title: (settings as any).siteTitle || (settings as any).siteName || "JustForward", logoUrl: settings.siteLogoDataUrl || "" }, dirtyRef.current, initRef.current)); initRef.current = true; }, [settings]);
  const updateField = <K extends keyof BrandingDraft>(key: K, val: BrandingDraft[K]) => { dirtyRef.current.add(key); setDraft((p) => ({ ...p, [key]: val })); };
  const updateMut = trpc.system.updateSettings.useMutation({
    onSuccess: async () => { if (savingRef.current === "title") dirtyRef.current.delete("title"); if (savingRef.current === "logo") dirtyRef.current.delete("logoUrl"); await Promise.all([utils.system.adminSettings.invalidate(), utils.system.getSettings.invalidate(), utils.system.publicInfo.invalidate()]); toast.success(t(savingRef.current === "logo" ? "Logo 已保存" : "网站标题已保存")); },
    onError: (e) => toast.error(e.message || t("保存失败")), onSettled: () => { savingRef.current = null; setSaving(null); },
  });
  const isBusy = (k: "title" | "logo") => saving === k && updateMut.isPending;
  const save = (k: "title" | "logo", payload: Parameters<typeof updateMut.mutate>[0]) => { if (!updateMut.isPending) { savingRef.current = k; setSaving(k); updateMut.mutate(payload); } };
  const onLogoFile = async (file?: File) => {
    if (!file) return;
    try { setCompressing(true); const r = await compressImageFile(file, { maxBytes: BRAND_LOGO_MAX_BYTES, maxSide: 512, preferredType: file.type === "image/png" ? "image/png" : "image/webp", minQuality: 0.55 }); updateField("logoUrl", r.dataUrl); toast.success(t("Logo 已处理为 {0}", [formatBytes(r.size)])); }
    catch (e: any) { toast.error(e?.message || t("Logo 上传失败")); } finally { setCompressing(false); if (logoInputRef.current) logoInputRef.current.value = ""; }
  };
  if (isLoading) return null;
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <SectionCard icon={<GlobeIcon className="h-4 w-4 shrink-0 text-foreground" />} title={t("网站标题")}>
        <div className="flex flex-col gap-2 sm:flex-row"><Input value={draft.title} onChange={(e) => updateField("title", e.target.value.slice(0, 64))} placeholder="JustForward" className="flex-1" /><SpinButton type="button" pending={isBusy("title")} icon={<CheckIcon className="h-4 w-4 shrink-0" />} onClick={() => save("title", { siteTitle: draft.title.trim().slice(0, 64) })} disabled={isBusy("title")}><span>{t("保存")}</span></SpinButton></div>
      </SectionCard>
      <SectionCard icon={<ImageIcon className="h-4 w-4 shrink-0 text-foreground" />} title="Logo">
        <div className="flex items-center gap-4">
          <div className="flex h-16 w-16 shrink-0 items-center justify-center overflow-hidden rounded-[4px] border-0 bg-secondary/45 bg-clip-padding [box-shadow:var(--geist-shadow-subtle-2)]">{draft.logoUrl ? <img src={draft.logoUrl} alt={t("Logo 预览")} className="h-full w-full object-contain p-2" /> : <JustForwardLogo size={48} alt={t("默认 Logo")} />}</div>
          <div className="flex min-w-0 flex-1 flex-wrap gap-2" data-hit-gap-row="md">
            <input ref={logoInputRef} type="file" accept="image/*" className="hidden" onChange={(e) => void onLogoFile(e.target.files?.[0])} />
            <SpinButton type="button" variant="outline" pending={compressing} icon={<UploadSimpleIcon className="h-4 w-4 shrink-0" />} onClick={() => logoInputRef.current?.click()} disabled={compressing || isBusy("logo")}><span>{t("上传 Logo")}</span></SpinButton>
            <Button type="button" variant="outline" className="gap-2" onClick={() => updateField("logoUrl", "")} disabled={!draft.logoUrl || compressing || isBusy("logo")}><ArrowsClockwiseIcon className="h-4 w-4 shrink-0" /><span>{t("还原默认")}</span></Button>
            <SpinButton type="button" pending={isBusy("logo")} icon={<CheckIcon className="h-4 w-4 shrink-0" />} onClick={() => { if (draft.logoUrl && imageDataUrlSize(draft.logoUrl) > BRAND_LOGO_MAX_BYTES) toast.error(t("Logo 超过 100KB，请重新上传")); else save("logo", { siteLogoDataUrl: draft.logoUrl }); }} disabled={compressing || isBusy("logo")}><span>{t("保存 Logo")}</span></SpinButton>
          </div>
        </div>
      </SectionCard>
    </div>
  );
}

function SystemInfoSection() {
  const utils = trpc.useUtils(), { data: settings, isLoading } = trpc.system.adminSettings.useQuery(), { data: cachedUpdate } = trpc.system.checkUpdate.useQuery(undefined, { enabled: false });
  const { data: upgradeStatus, refetch: refetchUpgrade } = trpc.system.upgradeStatus.useQuery(undefined, { refetchInterval: (q) => (isAuthenticationFailure(q.state.error) ? false : ["running", "waiting_assets"].includes(String((q.state.data as any)?.job?.status || "")) ? pollingInterval("fast") : false), refetchIntervalInBackground: true, refetchOnReconnect: true });
  const dirtyRef = useRef<Set<keyof SystemDraft>>(new Set()), initRef = useRef(false), prevUpgradeStatus = useRef<string | null>(null), lastCheckRef = useRef(0);
  const [draft, setDraft] = useState<SystemDraft>({ panelUrl: "", backendPort: "", webPort: "", captchaSiteKey: "", captchaSecretKey: "", captchaClearSecret: false, accelUrl: "" });
  const [captchaMeta, setCaptchaMeta] = useState({ enabled: true, provider: "random" as AuthCaptchaProvider, secretConfigured: false, secretMasked: "" });
  const [allowPrivate, setAllowPrivate] = useState(false), [protocols, setProtocols] = useState<ForwardProtocolSettings>(() => normalizeForwardProtocolSettings());
  const [accelEnabled, setAccelEnabled] = useState(false), [accelPanelUpdate, setAccelPanelUpdate] = useState(true), [autoCheck, setAutoCheck] = useState(true);
  const [showProtoDlg, setShowProtoDlg] = useState(false), [savingKey, setSavingKey] = useState<"panelUrl" | "authCaptcha" | "githubAccelerator" | null>(null);
  const [showWebPortConfirm, setShowWebPortConfirm] = useState(false), [webPortCountdown, setWebPortCountdown] = useState(5), [rolloutId, setRolloutId] = useState<string | null>(null), [checkingUpdate, setCheckingUpdate] = useState(false), [showUpgradeDlg, setShowUpgradeDlg] = useState(false);
  const setDraftField = <K extends keyof SystemDraft>(key: K, val: SystemDraft[K]) => { dirtyRef.current.add(key); setDraft((p) => ({ ...p, [key]: val })); };
  useEffect(() => {
    if (!settings) return;
    const s = settings as any;
    setDraft((prev) => reconcileSettingsDraft(prev, { panelUrl: s.panelPublicUrl || "", backendPort: Number(s.backendPort || 0) > 0 ? String(s.backendPort) : "", webPort: String(s.webPort || 54321), captchaSiteKey: String(s.authTurnstileSiteKey || ""), captchaSecretKey: "", captchaClearSecret: false, accelUrl: String(s.githubAccelerator?.url || "") }, dirtyRef.current, initRef.current));
    initRef.current = true;
    setCaptchaMeta({ enabled: s.authCaptchaEnabled ?? true, provider: normalizeAuthCaptchaProvider(s.authCaptchaProvider), secretConfigured: Boolean(s.authTurnstileSecretKeyConfigured), secretMasked: String(s.authTurnstileSecretKeyMasked || "") });
    setAllowPrivate(s.allowPrivateRuleTargets === true || s.allowPrivateRuleTargets === "true");
    setAutoCheck(s.upgrade?.autoCheckEnabled !== false); setProtocols(normalizeForwardProtocolSettings(s.forwardProtocols));
    setAccelEnabled(Boolean(s.githubAccelerator?.enabled)); setAccelPanelUpdate(s.githubAccelerator?.panelUpdateEnabled !== false);
  }, [settings]);
  useEffect(() => { if (!showWebPortConfirm) return; let rem = 5; setWebPortCountdown(rem); const tm = window.setInterval(() => { rem -= 1; setWebPortCountdown(Math.max(0, rem)); if (rem <= 0) window.clearInterval(tm); }, 1000); return () => window.clearInterval(tm); }, [showWebPortConfirm]);
  useEffect(() => {
    const st = upgradeStatus?.job?.status; if (!st || st === "idle") return;
    if (prevUpgradeStatus.current === "running") {
      if (st === "success") toast.success(t("面板升级成功，{0} 秒后自动刷新", [PANEL_UPGRADE_REFRESH_DELAY_SECONDS]));
      else if (st === "waiting_assets") toast.info(upgradeStatus?.job?.error || t("发布资产仍在构建中，请稍后重试"));
      else if (st === "error") toast.error(upgradeStatus?.job?.error || t("面板升级失败"));
    }
    prevUpgradeStatus.current = st;
  }, [upgradeStatus?.job?.status, upgradeStatus?.job?.error]);
  const invalidate = (pub = false) => { void utils.system.adminSettings.invalidate(); void utils.system.getSettings.invalidate(); if (pub) void utils.system.publicInfo.invalidate(); };
  const portAlert = <Alert><WarningIcon className="h-4 w-4" /><AlertTitle>{t("当前环境不支持后台修改端口")}</AlertTitle><AlertDescription>{t("请在服务环境变量或启动脚本中修改监听端口。")}</AlertDescription></Alert>;
  const updateMut = trpc.system.updateSettings.useMutation({
    onSuccess: (r, v) => {
      if (v?.panelPublicUrl !== undefined) dirtyRef.current.delete("panelUrl");
      if (v?.githubAccelerator?.url !== undefined) dirtyRef.current.delete("accelUrl");
      if (v?.authTurnstileSiteKey !== undefined || (v as any)?.authTurnstileSecretKey !== undefined || (v as any)?.clearAuthTurnstileSecretKey !== undefined) { dirtyRef.current.delete("captchaSiteKey"); dirtyRef.current.delete("captchaSecretKey"); dirtyRef.current.delete("captchaClearSecret"); }
      invalidate(true); void utils.system.upgradeStatus.invalidate();
      if (v?.githubAccelerator !== undefined) void utils.hosts.getInstallCommand.invalidate();
      if (v?.panelPublicUrl !== undefined) { if (r?.panelUrlRollout) { utils.system.panelUrlRolloutStatus.setData(undefined, r.panelUrlRollout); setRolloutId(r.panelUrlRollout.rolloutId); } else void utils.system.panelUrlRolloutStatus.invalidate(); }
      toast.success(t("面板设置已保存"));
    },
    onError: (e) => toast.error(e.message || t("保存失败")), onSettled: () => setSavingKey(null),
  });
  const switchMut = trpc.system.updateSettings.useMutation();
  const webPortMut = trpc.system.updateWebPort.useMutation({ onSuccess: (r) => { dirtyRef.current.delete("webPort"); invalidate(); toast[r.restartScheduled ? "success" : "info"](r.restartScheduled ? t("Web 端口已修改为 {0}，服务正在重启", [r.port]) : t("Web 端口未变化")); setShowWebPortConfirm(false); }, onError: (e) => toast.error(e.message || t("修改 Web 端口失败")) });
  const backendPortMut = trpc.system.updateBackendPort.useMutation({ onSuccess: (r) => { dirtyRef.current.delete("backendPort"); invalidate(); toast.success(!r.port ? t("已恢复与 Web 服务共用监听端口") : r.sharedWithWebPort ? t("面板后端监听端口已保存为 {0}（当前与 Web 端口共用）", [r.port]) : t("面板后端监听端口已更新为 {0}", [r.port])); }, onError: (e) => toast.error(e.message || t("保存失败")) });
  const startUpgradeMut = trpc.system.startUpgrade.useMutation({ onSuccess: async (r) => { if (r?.pendingReason) toast.info(r.pendingReason); else toast.success(t("升级任务已启动")); await refetchUpgrade(); }, onError: (e) => toast.error(e.message || t("启动升级失败")) });
  const saveKey = (k: "panelUrl" | "authCaptcha" | "githubAccelerator", payload: Parameters<typeof updateMut.mutate>[0]) => { setSavingKey(k); updateMut.mutate(payload); };
  const webPortDisp = Number(settings?.webPort || settings?.webPortManagement?.publicPort || 54321), isDockerWeb = !!settings?.webPortManagement?.docker;
  const backendPortDisp = Number(settings?.backendPort || settings?.backendPortManagement?.publicPort || 0), isDockerBackend = !!settings?.backendPortManagement?.docker;
  const checkUpdate = async () => {
    const now = Date.now(), wait = 60_000 - (now - lastCheckRef.current);
    if (wait > 0) return void toast.info(t("请 {0} 秒后重试", [Math.ceil(wait / 1000)]));
    try {
      setCheckingUpdate(true); setManualUpdateCheckPending(true); lastCheckRef.current = now;
      await utils.system.checkUpdate.cancel(undefined);
      const fresh = await utils.system.checkUpdate.fetch({ force: true });
      utils.system.checkUpdate.setData(undefined, fresh); utils.system.upgradeStatus.setData(undefined, (p) => (p ? { ...p, update: fresh } : p)); void refetchUpgrade();
      if (fresh?.error) toast.error(translateErrorNotificationText(fresh.error)); else if (fresh?.hasUpdate) toast.success(t("版本检查完成")); else toast.info(fresh?.pendingReason || t("版本检查完成"));
    } catch (e: any) { toast.error(e?.message || t("检查更新失败")); } finally { setManualUpdateCheckPending(false); setCheckingUpdate(false); }
  };
  const updateInfo = pickLatestUpdateInfo(cachedUpdate, upgradeStatus?.update);
  const canUpgrade = !!upgradeStatus?.upgradeEnabled && !!updateInfo?.hasUpdate && !updateInfo?.pendingReason, upgradeRunning = upgradeStatus?.job.status === "running";
  const progress = getPanelUpgradeProgress(upgradeStatus?.job, t, { success: t("升级完成"), runningFallback: t("等待服务重启"), idle: t("等待升级") });
  const directOn = DIRECT_KEYS.filter((k) => protocols[k]).length, tunnelOn = TUNNEL_KEYS.filter((k) => protocols[k]).length;
  const onSwitchErr = (fb = "保存失败") => (e: unknown) => toast.error(e instanceof Error ? e.message : t(fb));
  if (isLoading) return <DataSectionLoading label={t("正在加载系统设置")} minHeight="min-h-[220px]" />;
  return (
    <div className="space-y-4">
      <SectionCard icon={<ShieldCheckIcon className="h-4 w-4 shrink-0 text-foreground" />} title={t("转发协议总开关")} headerClassName="responsive-actions space-y-0 gap-3" contentClassName="space-y-4" action={<Button variant="outline" size="sm" className="w-full gap-2 sm:w-auto" onClick={() => { setProtocols(normalizeForwardProtocolSettings(settings?.forwardProtocols)); setShowProtoDlg(true); }}><SlidersIcon className="h-4 w-4 shrink-0" /><span>{t("管理协议开关")}</span></Button>}>
        <div className="stagger-children grid divide-y divide-border sm:grid-cols-3 sm:divide-x sm:divide-y-0">{([[t("全部协议"), directOn + tunnelOn, DIRECT_KEYS.length + TUNNEL_KEYS.length], [t("端口转发"), directOn, DIRECT_KEYS.length], [t("隧道协议"), tunnelOn, TUNNEL_KEYS.length]] as const).map(([l, on, tot]) => <div key={l} className="py-2 first:pt-0 last:pb-0 sm:px-4 sm:py-0 sm:first:pl-0 sm:last:pr-0"><p className="geist-eyebrow">{l}</p><p className="mt-1 font-heading text-xl font-[450] tracking-[-0.03em] tabular-nums">{on} / {tot}</p></div>)}</div>
        <div className="flex items-center justify-between gap-3 border-t border-border pt-4"><p className="min-w-0 text-[13px] font-[450]">{t("允许普通用户转发到本地/内网地址")}</p><OptimisticSwitch className="shrink-0" aria-label={t("允许普通用户转发到本地/内网地址")} checked={allowPrivate} onCheckedChangeAsync={(c) => switchMut.mutateAsync({ allowPrivateRuleTargets: c } as any)} onToggleSuccess={(c) => { setAllowPrivate(c); invalidate(); toast.success(t("内网转发限制已更新")); }} onToggleError={onSwitchErr()} /></div>
      </SectionCard>
      <div className={cn("grid gap-4", !isDockerWeb && "xl:grid-cols-2")}>
        <SectionCard icon={<GlobeIcon className="h-4 w-4 shrink-0 text-foreground" />} title={t("面板后端地址")} contentClassName="space-y-4">
          <AgentPanelUrlSection panelUrlInput={draft.panelUrl} configuredPanelUrl={String((settings as any)?.panelPublicUrl || "")} onPanelUrlInputChange={(v) => setDraftField("panelUrl", v)} onSave={() => { const v = draft.panelUrl.trim(); if (v && !/^https?:\/\//i.test(v)) toast.error(t("面板后端地址必须以 http:// 或 https:// 开头")); else saveKey("panelUrl", { panelPublicUrl: v }); }} saving={savingKey === "panelUrl" && updateMut.isPending} startedRolloutId={rolloutId} />
          {!isDockerBackend && <>
            <div className="space-y-2"><Label htmlFor="settings-backend-port">{t("后端监听端口")}</Label><div className="flex flex-col gap-2 sm:flex-row"><Input id="settings-backend-port" type="number" inputMode="numeric" min={1} max={65535} placeholder={t("留空则共用 Web 端口（{0}）", [webPortDisp])} value={draft.backendPort} onChange={(e) => setDraftField("backendPort", e.target.value.replace(/\D/g, "").slice(0, 5))} disabled={!settings?.backendPortManagement?.enabled} className="flex-1 font-mono tabular-nums" /><SpinButton pending={backendPortMut.isPending} icon={<CheckIcon className="h-4 w-4 shrink-0" />} onClick={() => { if (!settings?.backendPortManagement?.enabled) return void toast.info(t("当前环境不支持在后台修改后端端口。")); const v = draft.backendPort.trim(); if (!v) return void (backendPortDisp === 0 ? toast.info(t("面板后端监听端口未变化")) : backendPortMut.mutate({ port: null })); if (!isValidPort(v)) return void toast.error(t("请输入有效的后端监听端口（1-65535），或留空共用 Web 端口")); const p = Math.floor(Number(v)); if (p === backendPortDisp) toast.info(t("面板后端监听端口未变化")); else backendPortMut.mutate({ port: p }); }} disabled={!settings?.backendPortManagement?.enabled || backendPortMut.isPending}><span>{t("保存端口")}</span></SpinButton></div></div>
            {!settings?.backendPortManagement?.enabled && backendPortDisp > 0 && portAlert}
          </>}
        </SectionCard>
        {!isDockerWeb && (
          <SectionCard icon={<WifiHighIcon className="h-4 w-4 shrink-0 text-foreground" />} title={t("Web 服务监听端口")} contentClassName="space-y-4">
            <div className="space-y-2"><Label htmlFor="settings-web-port">{t("前端监听端口")}</Label><div className="flex flex-col gap-2 sm:flex-row"><Input id="settings-web-port" type="number" inputMode="numeric" min={1} max={65535} value={draft.webPort} onChange={(e) => setDraftField("webPort", e.target.value.replace(/\D/g, "").slice(0, 5))} disabled={!settings?.webPortManagement?.enabled} className="flex-1 font-mono tabular-nums" /><SpinButton pending={webPortMut.isPending} icon={<CheckIcon className="h-4 w-4 shrink-0" />} onClick={() => { if (!settings?.webPortManagement?.enabled) toast.info(t("当前环境不支持在后台修改 Web 端口。")); else if (!isValidPort(draft.webPort)) toast.error(t("端口必须是 1-65535 的数字")); else if (Math.floor(Number(draft.webPort)) === webPortDisp) toast.info(t("端口未变化")); else setShowWebPortConfirm(true); }} disabled={!settings?.webPortManagement?.enabled || webPortMut.isPending}><span>{t("修改端口")}</span></SpinButton></div></div>
            {!settings?.webPortManagement?.enabled && portAlert}
          </SectionCard>
        )}
      </div>
      <SectionCard icon={<ShieldIcon className="h-4 w-4 shrink-0 text-foreground" />} title={t("登录人机验证")}>
        <AuthCaptchaSettingsFields enabled={captchaMeta.enabled} provider={captchaMeta.provider} turnstileSiteKey={draft.captchaSiteKey} turnstileSecretKey={draft.captchaSecretKey} turnstileSecretKeyConfigured={captchaMeta.secretConfigured} turnstileSecretKeyMasked={captchaMeta.secretMasked} clearTurnstileSecretKey={draft.captchaClearSecret} onEnabledChange={(v) => setCaptchaMeta((c) => ({ ...c, enabled: v }))} onEnabledChangeAsync={(c) => switchMut.mutateAsync({ authCaptchaEnabled: c })} onEnabledSuccess={(c) => { setCaptchaMeta((p) => ({ ...p, enabled: c })); invalidate(true); toast.success(t("面板设置已保存")); }} onEnabledError={onSwitchErr()} onProviderChange={(p) => { const prev = captchaMeta.provider; setCaptchaMeta((c) => ({ ...c, provider: p })); switchMut.mutate({ authCaptchaProvider: p }, { onSuccess: () => { invalidate(true); toast.success(t("面板设置已保存")); }, onError: (e) => { setCaptchaMeta((c) => ({ ...c, provider: prev })); toast.error(e.message || t("保存失败")); } }); }} onTurnstileSiteKeyChange={(v) => setDraftField("captchaSiteKey", v)} onTurnstileSecretKeyChange={(v) => { dirtyRef.current.add("captchaSecretKey"); if (v) dirtyRef.current.add("captchaClearSecret"); setDraft((c) => ({ ...c, captchaSecretKey: v, captchaClearSecret: v ? false : c.captchaClearSecret })); }} onClearTurnstileSecretKey={() => { dirtyRef.current.add("captchaSecretKey"); dirtyRef.current.add("captchaClearSecret"); setDraft((c) => ({ ...c, captchaSecretKey: "", captchaClearSecret: true })); }} onSaveTurnstile={() => { const p: Record<string, unknown> = { authTurnstileSiteKey: draft.captchaSiteKey.trim() }; if (draft.captchaSecretKey.trim()) p.authTurnstileSecretKey = draft.captchaSecretKey.trim(); else if (draft.captchaClearSecret) p.clearAuthTurnstileSecretKey = true; saveKey("authCaptcha", p as any); }} savingTurnstile={savingKey === "authCaptcha" && updateMut.isPending} />
      </SectionCard>
      <SectionCard className="@container/panel-upgrade min-w-0" icon={<RocketLaunchIcon className="h-4 w-4 shrink-0 text-foreground" />} title={t("版本升级")} contentClassName="space-y-4">
        <div className="grid min-w-0 divide-y divide-border @min-[38rem]/panel-upgrade:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(14rem,1.2fr)] @min-[38rem]/panel-upgrade:divide-x @min-[38rem]/panel-upgrade:divide-y-0">
          {([[t("当前面板版本"), formatVersionLabel(upgradeStatus?.currentVersion || settings?.version) || "-"], [t("当前 Agent 目标版本"), formatVersionLabel(upgradeStatus?.currentAgentVersion || settings?.agentVersion) || "-"]] as const).map(([l, v]) => <div key={l} className="min-w-0 py-2 first:pt-0 @min-[38rem]/panel-upgrade:px-4 @min-[38rem]/panel-upgrade:py-0 @min-[38rem]/panel-upgrade:first:pl-0"><p className="geist-eyebrow">{l}</p><p className="mt-1 break-all font-mono text-sm tabular-nums text-foreground">{v}</p></div>)}
          <div className="flex min-w-0 items-center justify-between gap-3 pt-3 @min-[38rem]/panel-upgrade:pl-4 @min-[38rem]/panel-upgrade:pt-0"><p className="min-w-0 text-[13px] font-[450]">{t("自动检查更新")}</p><OptimisticSwitch className="shrink-0" aria-label={t("自动检查更新")} checked={autoCheck} onCheckedChangeAsync={(c) => switchMut.mutateAsync({ updateAutoCheckEnabled: c })} onToggleSuccess={(c) => { setAutoCheck(c); invalidate(true); toast.success(t("自动检查更新已{0}", [t(c ? "开启" : "关闭")])); }} onToggleError={onSwitchErr("自动检查更新失败")} /></div>
        </div>
        {updateInfo?.error && <Alert variant="destructive"><WarningIcon className="h-4 w-4 shrink-0" /><AlertTitle>{t("检查更新失败")}</AlertTitle><AlertDescription>{translateErrorNotificationText(updateInfo.error)}</AlertDescription></Alert>}
        {updateInfo?.hasUpdate && <div className="geist-card-inverted p-4"><div className="flex flex-wrap items-start justify-between gap-3"><div className="flex min-w-0 flex-[1_1_14rem] items-start gap-3"><div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[4px] bg-white/15 dark:bg-black/15"><RocketLaunchIcon className="h-4 w-4" /></div><div className="min-w-0 flex-1"><p className="break-words font-heading text-sm font-[450] tabular-nums">{t("发现新版本 ")}{updateInfo.latestVersion}</p><p className="mt-1 break-words font-mono text-[11px] tabular-nums opacity-70">{t("来源：")}{updateInfo.source === "release" ? "GitHub Release" : updateInfo.source === "tag" ? "GitHub Tag" : "GitHub"}{updateInfo.publishedAt ? t("，发布时间：{0}", [new Date(updateInfo.publishedAt).toLocaleString(getFormatLocale())]) : ""}</p></div></div><span className="inline-flex shrink-0 items-center gap-2 rounded-full bg-white/15 px-3 py-1 font-mono text-[11px] [text-box:trim-both_cap_alphabetic] dark:bg-black/15"><span className="size-2 rounded-full bg-[#3dd68c] dark:bg-[#297a3a]" />{t("可升级")}</span></div></div>}
        {updateInfo && !updateInfo.error && updateInfo.pendingReason && <Alert><WarningIcon className="h-4 w-4 shrink-0" /><AlertTitle>{t("发布资产构建中")}</AlertTitle><AlertDescription>{updateInfo.pendingReason}</AlertDescription></Alert>}
        {updateInfo && !updateInfo.error && !updateInfo.pendingReason && !updateInfo.hasUpdate && <p className="border-t border-border pt-3 text-xs [text-wrap:pretty] text-muted-foreground">{t("当前已是最新版本，上次检查时间：")}<time className="font-mono tabular-nums">{new Date(updateInfo.checkedAt).toLocaleString(getFormatLocale())}</time></p>}
        <div className="flex flex-wrap gap-2" data-hit-gap-row="md">
          <SpinButton variant="outline" size="sm" pending={checkingUpdate} icon={<ArrowsClockwiseIcon className="h-4 w-4 shrink-0" />} onClick={() => void checkUpdate()} disabled={checkingUpdate || upgradeRunning}><span>{t("检查更新")}</span></SpinButton>
          <SpinButton size="sm" pending={upgradeRunning || startUpgradeMut.isPending} icon={<RocketLaunchIcon className="h-4 w-4 shrink-0" />} onClick={() => { if (!updateInfo?.latestVersion) toast.error(t("请先检查更新")); else setShowUpgradeDlg(true); }} disabled={!canUpgrade || upgradeRunning || startUpgradeMut.isPending}><span>{t(upgradeRunning ? "升级中..." : "升级")}</span></SpinButton>
        </div>
        {upgradeStatus?.job && upgradeStatus.job.status !== "idle" && (
          <div className="border-t border-border pt-4">
            <div className="flex items-center justify-between font-mono text-xs tabular-nums text-muted-foreground"><span>{progress.label}</span><span>{progress.percent}%</span></div>
            <Progress value={progress.percent} className="mt-2 h-2" />
            {upgradeStatus.job.status === "error" && <div className="mt-3 space-y-2">{upgradeStatus.job.error && <p className="text-xs font-medium [text-wrap:pretty] text-destructive">{upgradeStatus.job.error}</p>}<pre className="max-h-52 overflow-auto rounded-[4px] border-0 bg-destructive/5 bg-clip-padding p-3 font-mono text-xs leading-relaxed tabular-nums text-destructive [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_30%,transparent)]">{(upgradeStatus.job.logs || []).slice(-80).join("\n") || t("暂无异常日志")}</pre></div>}
          </div>
        )}
      </SectionCard>
      <SectionCard icon={<GithubLogoIcon className="h-4 w-4 shrink-0 text-foreground" />} title={t("GitHub 下载加速")} contentClassName="space-y-4">
        <div className="grid divide-y divide-border sm:grid-cols-2 sm:divide-x sm:divide-y-0">
          <div className="flex items-center justify-between gap-3 py-2 first:pt-0 sm:py-0 sm:pr-4">
            <p className="min-w-0 text-[13px] font-[450]">{t("启用 GitHub 加速地址")}</p>
            <OptimisticSwitch className="shrink-0" aria-label={t("启用 GitHub 加速地址")} checked={accelEnabled} onCheckedChangeAsync={async (c) => {
              const raw = draft.accelUrl.trim(), savedUrl = String(settings?.githubAccelerator?.url || "");
              if (c && raw && raw !== savedUrl) { const v = validateGithubAccelUrl(raw); if (!v.ok) throw new Error(v.error); const res = await switchMut.mutateAsync({ githubAccelerator: { enabled: true, url: v.normalized } }); dirtyRef.current.delete("accelUrl"); return res; }
              return switchMut.mutateAsync({ githubAccelerator: { enabled: c } });
            }} onToggleSuccess={(c) => { setAccelEnabled(c); invalidate(); void utils.system.upgradeStatus.invalidate(); void utils.hosts.getInstallCommand.invalidate(); toast.success(t("面板设置已保存")); }} onToggleError={onSwitchErr()} />
          </div>
          <div className="flex items-center justify-between gap-3 pt-3 sm:pl-4 sm:pt-0"><p className="min-w-0 text-[13px] font-[450]">{t("面板更新使用加速站")}</p><OptimisticSwitch className="shrink-0" aria-label={t("面板更新使用加速站")} checked={accelPanelUpdate} onCheckedChangeAsync={(c) => switchMut.mutateAsync({ githubAccelerator: { panelUpdateEnabled: c } })} onToggleSuccess={(c) => { setAccelPanelUpdate(c); invalidate(); void utils.system.upgradeStatus.invalidate(); toast.success(t("面板设置已保存")); }} onToggleError={onSwitchErr()} /></div>
        </div>
        <div className="space-y-2 border-t border-border pt-4">
          <Label htmlFor="settings-github-accelerator-url">{t("GitHub 加速地址")}</Label>
          <div className="flex flex-col gap-2 sm:flex-row">
            <Input id="settings-github-accelerator-url" value={draft.accelUrl} onChange={(e) => setDraftField("accelUrl", e.target.value)} placeholder="https://mirror.example.com" className="flex-1 font-mono" />
            <SpinButton pending={savingKey === "githubAccelerator" && updateMut.isPending} icon={<CheckIcon className="h-4 w-4 shrink-0" />} onClick={() => { const v = validateGithubAccelUrl(draft.accelUrl); if (!v.ok) toast.error(v.error); else saveKey("githubAccelerator", { githubAccelerator: { url: v.normalized } }); }} disabled={savingKey === "githubAccelerator" && updateMut.isPending}><span>{t("保存")}</span></SpinButton>
          </div>
          {!accelEnabled && draft.accelUrl.trim() && <p className="text-xs [text-wrap:pretty] text-foreground">{t("当前尚未开启「启用 GitHub 加速地址」开关，开启后加速地址才会生效。")}</p>}
        </div>
      </SectionCard>
      <Dialog open={showWebPortConfirm} onOpenChange={setShowWebPortConfirm}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader><DialogTitle className="flex items-center gap-2"><WarningIcon className="h-5 w-5 shrink-0 text-foreground" />{t("确认修改 Web 端口")}</DialogTitle><DialogDescription className="tabular-nums [text-wrap:pretty]">{t("将 Web 监听端口从 {0} 修改为 {1}，保存后服务会自动重启。", [webPortDisp, draft.webPort])}</DialogDescription></DialogHeader>
          <DialogActions onCancel={() => setShowWebPortConfirm(false)} onSubmit={() => { if (!isValidPort(draft.webPort)) toast.error(t("端口必须是 1-65535 的数字")); else webPortMut.mutate({ port: Math.floor(Number(draft.webPort)), confirmed: true }); }} cancelDisabled={webPortMut.isPending} pending={webPortMut.isPending} submitIcon={<CheckIcon className="h-4 w-4 shrink-0" />} submitDisabled={webPortCountdown > 0 || webPortMut.isPending} submitLabel={<span className="tabular-nums">{webPortCountdown > 0 ? t("确认修改（{0}s）", [webPortCountdown]) : t("确认并重启")}</span>} />
        </DialogContent>
      </Dialog>
      <Dialog open={showProtoDlg} onOpenChange={(o) => { if (o) setProtocols(normalizeForwardProtocolSettings(settings?.forwardProtocols)); setShowProtoDlg(o); }}>
        <DialogContent className="flex max-h-[calc(100svh-1.5rem)] w-[calc(100vw-0.75rem)] max-w-[42rem] flex-col gap-3 overflow-hidden p-3 sm:max-h-[92svh] sm:w-full sm:max-w-3xl sm:p-6">
          <DialogHeader className="shrink-0 pr-8"><DialogTitle className="flex items-center gap-2"><ShieldCheckIcon className="h-5 w-5 shrink-0 text-primary" />{t("转发协议总开关")}</DialogTitle></DialogHeader>
          <div className="-mx-1 min-h-0 overflow-y-auto overscroll-contain px-1 pb-1">
            <div className="grid gap-6 min-[420px]:grid-cols-2 min-[420px]:divide-x min-[420px]:divide-border">
              {([{ title: t("端口转发"), keys: DIRECT_KEYS }, { title: t("隧道协议"), keys: TUNNEL_KEYS }]).map((g) => (
                <div key={g.title} className="min-w-0 space-y-2 min-[420px]:last:pl-6"><p className="geist-eyebrow text-muted-foreground">{g.title}</p><div className="divide-y divide-border border-t border-border">{g.keys.map((k) => <div key={k} className="flex min-h-10 items-center justify-between gap-3 py-2"><span className="min-w-0 truncate text-sm">{FORWARD_PROTOCOL_LABELS[k]}</span><OptimisticSwitch className="shrink-0" aria-label={FORWARD_PROTOCOL_LABELS[k]} checked={protocols[k]} onCheckedChangeAsync={(c) => switchMut.mutateAsync({ forwardProtocols: { [k]: c } as any })} onToggleSuccess={(c) => { setProtocols((p) => ({ ...p, [k]: c })); invalidate(); }} onToggleError={onSwitchErr()} /></div>)}</div></div>
              ))}
            </div>
          </div>
          <DialogFooter className="shrink-0 gap-2 pt-2"><Button variant="outline" onClick={() => setShowProtoDlg(false)}>{t("关闭")}</Button></DialogFooter>
        </DialogContent>
      </Dialog>
      <Dialog open={showUpgradeDlg} onOpenChange={setShowUpgradeDlg}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader><DialogTitle className="flex items-center gap-2"><RocketLaunchIcon className="h-5 w-5 shrink-0 text-primary" />{t("确认升级并重启")}</DialogTitle></DialogHeader>
          <div className="divide-y divide-border border-y border-border text-sm"><div className="flex items-center justify-between py-2.5"><span className="text-muted-foreground">{t("当前版本")}</span><code className="font-mono tabular-nums">{formatVersionLabel(upgradeStatus?.currentVersion || settings?.version) || "-"}</code></div><div className="flex items-center justify-between py-2.5"><span className="text-muted-foreground">{t("目标版本")}</span><code className="font-mono tabular-nums">{formatVersionLabel(updateInfo?.latestVersion) || "-"}</code></div></div>
          <DialogActions onCancel={() => setShowUpgradeDlg(false)} onSubmit={() => { if (updateInfo?.latestVersion) { setShowUpgradeDlg(false); startUpgradeMut.mutate({ targetVersion: updateInfo.latestVersion }); } }} pending={startUpgradeMut.isPending || upgradeRunning} submitIcon={<RocketLaunchIcon className="h-4 w-4 shrink-0" />} submitLabel={<span>{t("确认升级")}</span>} />
        </DialogContent>
      </Dialog>
    </div>
  );
}

export default function Settings() {
  const { user } = useAuth(), [, setLocation] = useLocation(), [activeTab, setTab] = useUrlTab<SettingsTab>({ values: SETTINGS_TABS, defaultValue: "system", queryKey: "tab" });
  useEffect(() => { if (user && user.role !== "admin") setLocation("/"); }, [user, setLocation]);
  const { data: sysSettings } = trpc.system.adminSettings.useQuery(undefined, { enabled: user?.role === "admin" });
  const panelUrl = (() => {
    const explicit = sysSettings?.panelPublicUrl?.trim(); if (explicit) return explicit;
    if (typeof window === "undefined") return "";
    const bp = Number(sysSettings?.backendPort || 0), wp = Number(sysSettings?.webPort || 0);
    if (window.location.protocol === "http:" && bp >= 1 && bp <= 65535 && bp !== wp) { try { const u = new URL(window.location.origin); u.port = bp === 80 ? "" : String(bp); return u.origin; } catch { return window.location.origin; } }
    return window.location.origin;
  })();
  if (user?.role !== "admin") return null;
  const tabItems = [{ value: "system", label: t("系统配置"), icon: SlidersIcon }, { value: "backup", label: t("备份恢复"), icon: DatabaseIcon }, { value: "logs", label: t("面板日志"), icon: FileTextIcon }] as const;
  return (
    <div className="space-y-4 sm:space-y-6">
      <PageHeader title={t("系统设置")} />
      <Tabs value={activeTab} onValueChange={setTab} className="space-y-4">
        <SlidingTabsList items={tabItems} activeValue={activeTab} onValueChange={setTab} ariaLabel={t("系统设置")} minItemWidthRem={7.5} />
        <TabsContent value="system" className="space-y-4"><SystemInfoSection /><PersonalizationSection /></TabsContent>
        <TabsContent value="backup" className="space-y-4"><BackupRestoreSection panelUrl={panelUrl} /></TabsContent>
        <TabsContent value="logs" className="space-y-4"><PanelLogsSection /></TabsContent>
      </Tabs>
    </div>
  );
}
