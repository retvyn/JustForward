import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ArrowRightIcon, CheckCircleIcon, DatabaseIcon, DownloadSimpleIcon, ShieldCheckIcon, SpinnerGapIcon, UploadSimpleIcon, WarningIcon } from "@phosphor-icons/react";
import { t } from "@/i18n";
import { Alert, AlertDescription, AlertTitle, Badge, Button, Card, CardContent, CardHeader, CardTitle, Dialog, DialogContent, DialogHeader, DialogTitle, IconMorph, IconSwitch, Input, Label, Progress, Switch } from "@/components/ui";
import { downloadTextFile, type TextDownloadFile } from "@/lib/fileDownload";
import { toast } from "@/lib/localizedToast";
import { DialogActions, lsGet, lsSet, SpinButton } from "@/lib/pagePrimitives";
import { adaptivePollingInterval, pollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";

type DatabaseType = "sqlite" | "mysql" | "postgresql";
type BackupSummaryCache = { userCount: number; hostCount: number; ruleCount: number; tunnelCount: number; forwardGroupCount: number; hasExistingData: boolean; cachedAt?: number };
type BackupTaskProgress = { percent: number; step: string; detail: string; status: "running" | "success" | "error" };

const CACHE_KEY = "justforward.settings.backupSummary", DEFAULT_SQLITE = "/data/justforward.db";
const ZERO_SUMMARY: BackupSummaryCache = { userCount: 0, hostCount: 0, ruleCount: 0, tunnelCount: 0, forwardGroupCount: 0, hasExistingData: false };
const DB_META: Record<DatabaseType, string> = { sqlite: "SQLite", mysql: "MySQL", postgresql: "PostgreSQL" };
const defaultExternalDb = (port: number) => ({ host: "127.0.0.1", port, user: "justforward", password: "", database: "justforward", ssl: false });
const formatDuration = (ms: number) => {
  const s = Math.max(0, Math.floor(ms / 1000)); if (s < 60) return t("{0} 秒", [s]);
  const m = Math.floor(s / 60), rs = s % 60; if (m < 60) return rs > 0 ? t("{0} 分 {1} 秒", [m, rs]) : t("{0} 分钟", [m]);
  const h = Math.floor(m / 60), rm = m % 60; return rm > 0 ? t("{0} 小时 {1} 分", [h, rm]) : t("{0} 小时", [h]);
};
const normSummary = (v: any): BackupSummaryCache => ({ userCount: Math.max(0, Number(v?.userCount || 0)), hostCount: Math.max(0, Number(v?.hostCount || 0)), ruleCount: Math.max(0, Number(v?.ruleCount || 0)), tunnelCount: Math.max(0, Number(v?.tunnelCount || 0)), forwardGroupCount: Math.max(0, Number(v?.forwardGroupCount || 0)), hasExistingData: !!v?.hasExistingData, cachedAt: Number(v?.cachedAt || 0) || undefined });
const readCache = (): BackupSummaryCache | null => { try { const r = lsGet(CACHE_KEY); return r ? normSummary(JSON.parse(r)) : null; } catch { return null; } };

const TaskProgress = ({ progress }: { progress: BackupTaskProgress | null }) => !progress ? null : (
  <div className="border-t border-border pt-4">
    <div className="flex items-center justify-between gap-3 text-sm">
      <div className="flex min-w-0 items-center gap-2"><IconMorph activeKey={progress.status} className="h-4 w-4" items={[{ key: "running", icon: <SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0 text-foreground" /> }, { key: "success", icon: <CheckCircleIcon className="h-4 w-4 shrink-0 text-[var(--ink-terminal)]" /> }, { key: "error", icon: <WarningIcon className="h-4 w-4 shrink-0 text-destructive" /> }]} /><span className="truncate font-[450]">{progress.step}</span></div>
      <span className="shrink-0 font-mono text-xs tabular-nums">{progress.percent}%</span>
    </div>
    <Progress value={progress.percent} className="mt-3" /><p className="mt-2 text-xs [text-wrap:pretty] text-muted-foreground">{progress.detail}</p>
  </div>
);
const ConfirmActionDialog = ({ open, onOpenChange, title, alertTitle, alertDesc, body, cancelDisabled, confirmDisabled, confirmLabel, onConfirm }: { open: boolean; onOpenChange: (o: boolean) => void; title: string; alertTitle: string; alertDesc: string; body?: ReactNode; cancelDisabled?: boolean; confirmDisabled?: boolean; confirmLabel: string; onConfirm: () => void }) => (
  <Dialog open={open} onOpenChange={onOpenChange}>
    <DialogContent>
      <DialogHeader><DialogTitle className="flex items-center gap-2"><WarningIcon className="h-5 w-5 shrink-0 text-foreground" />{title}</DialogTitle></DialogHeader>
      <Alert><ShieldCheckIcon className="h-4 w-4 shrink-0" /><AlertTitle>{alertTitle}</AlertTitle><AlertDescription>{alertDesc}</AlertDescription></Alert>
      {body}
      <DialogActions onCancel={() => onOpenChange(false)} onSubmit={onConfirm} cancelDisabled={cancelDisabled} submitDisabled={confirmDisabled} submitLabel={confirmLabel} />
    </DialogContent>
  </Dialog>
);
function useTaskTicker(pending: boolean, setProgress: React.Dispatch<React.SetStateAction<BackupTaskProgress | null>>, opts: { cap: number; fastBelow: number; slowAt: number; step: string; detail: string }) {
  const ref = useRef(opts); ref.current = opts;
  useEffect(() => { if (!pending) return; const id = window.setInterval(() => setProgress((cur) => { if (!cur || cur.status !== "running") return cur; const o = ref.current, pct = Math.min(o.cap, cur.percent + (cur.percent < o.fastBelow ? 3 : 1)); return { percent: pct, step: pct >= o.slowAt ? o.step : cur.step, detail: pct >= o.slowAt ? o.detail : cur.detail, status: "running" }; }), 1800); return () => window.clearInterval(id); }, [pending, setProgress]);
}

export default function BackupRestoreSection({ panelUrl }: { panelUrl: string }) {
  const utils = trpc.useUtils(), fileInputRef = useRef<HTMLInputElement | null>(null), readSeqRef = useRef(0);
  const timersRef = useRef<Record<"cooldown" | "exportStage" | "importStage" | "reload", number | null>>({ cooldown: null, exportStage: null, importStage: null, reload: null });
  const [backupPassword, setBackupPassword] = useState(""), [backupPasswordConfirm, setBackupPasswordConfirm] = useState("");
  const [importPassword, setImportPassword] = useState(""), [importContent, setImportContent] = useState(""), [importFilename, setImportFilename] = useState("");
  const [importFileEncrypted, setImportFileEncrypted] = useState<boolean | null>(null), [showImportConfirm, setShowImportConfirm] = useState(false);
  const [exportProgress, setExportProgress] = useState<BackupTaskProgress | null>(null), [importProgress, setImportProgress] = useState<BackupTaskProgress | null>(null);
  const [pendingDownload, setPendingDownload] = useState<TextDownloadFile | null>(null), [saveCooldown, setSaveCooldown] = useState(false);
  const [dbType, setDbType] = useState<DatabaseType>("sqlite"), [mysqlCfg, setMysqlCfg] = useState(() => defaultExternalDb(3306)), [pgCfg, setPgCfg] = useState(() => defaultExternalDb(5432));
  const [sqlitePath, setSqlitePath] = useState(DEFAULT_SQLITE), [testedDbKey, setTestedDbKey] = useState(""), [dbValErr, setDbValErr] = useState("");
  const [dbJobId, setDbJobId] = useState<string | null>(null), [reportedJobId, setReportedJobId] = useState<string | null>(null), [showDbConfirm, setShowDbConfirm] = useState(false);
  const [cachedSummary, setCachedSummary] = useState<BackupSummaryCache | null>(() => readCache());
  const { data: dbStatus } = trpc.system.databaseSwitchStatus.useQuery(undefined, { refetchInterval: adaptivePollingInterval(pollingInterval("normal")), refetchIntervalInBackground: false });
  const { data: backupSummary } = trpc.system.backupSummary.useQuery(undefined, { staleTime: 60_000, gcTime: 5 * 60_000, refetchOnWindowFocus: false });
  const { data: dbJob } = trpc.system.databaseSwitchJob.useQuery({ jobId: dbJobId || "" }, { enabled: !!dbJobId, refetchInterval: (q) => (q.state.data?.status === "success" || q.state.data?.status === "failed" ? false : adaptivePollingInterval(1200)(q)), refetchIntervalInBackground: false });
  const actualSqlite = dbStatus?.defaultSqlitePath || DEFAULT_SQLITE;
  const dbCfg = useMemo(() => (dbType === "mysql" ? { type: "mysql" as const, mysql: mysqlCfg } : dbType === "postgresql" ? { type: "postgresql" as const, postgresql: pgCfg } : { type: "sqlite" as const, sqlite: { path: sqlitePath || actualSqlite } }), [actualSqlite, mysqlCfg, pgCfg, sqlitePath, dbType]);
  const dbCfgKey = useMemo(() => JSON.stringify(dbCfg), [dbCfg]), extDb = dbType === "postgresql" ? pgCfg : mysqlCfg, setExtDb = dbType === "postgresql" ? setPgCfg : setMysqlCfg;
  const isDbTested = testedDbKey === dbCfgKey, dbRunning = dbJob?.status === "pending" || dbJob?.status === "running", dbFailed = dbJob?.status === "failed", dbSucceeded = dbJob?.status === "success";
  const dbElapsed = dbJob ? formatDuration((dbJob.finishedAt || Date.now()) - dbJob.startedAt) : t("0 秒"), dbUpdatedAgo = dbJob ? formatDuration(Date.now() - (dbJob.updatedAt || dbJob.startedAt)) : t("0 秒");
  const scheduleTimer = (k: keyof typeof timersRef.current, ms: number, fn: () => void) => { if (timersRef.current[k] !== null) window.clearTimeout(timersRef.current[k]!); timersRef.current[k] = window.setTimeout(() => { timersRef.current[k] = null; fn(); }, ms); };
  useEffect(() => { if (!backupSummary) return; const n = normSummary(backupSummary); setCachedSummary(n); lsSet(CACHE_KEY, JSON.stringify({ ...n, cachedAt: Date.now() })); }, [backupSummary]);
  useEffect(() => { if (!dbJobId && dbStatus?.activeJob?.id) setDbJobId(dbStatus.activeJob.id); }, [dbJobId, dbStatus?.activeJob]);
  useEffect(() => { if (dbStatus?.defaultSqlitePath) setSqlitePath((c) => (!c || c === DEFAULT_SQLITE ? dbStatus.defaultSqlitePath : c)); }, [dbStatus?.defaultSqlitePath]);
  useEffect(() => { if (!dbJob || reportedJobId === dbJob.id) return; if (dbJob.status === "success") { toast.success(dbJob.message || t("数据库切换完成")); utils.system.backupSummary.invalidate(); utils.system.databaseSwitchStatus.invalidate(); setReportedJobId(dbJob.id); if (dbJob.restartRequired) scheduleTimer("reload", 3000, () => window.location.reload()); } else if (dbJob.status === "failed") { toast.error(dbJob.error || t("数据库切换失败")); setReportedJobId(dbJob.id); } }, [dbJob, reportedJobId, utils.system.backupSummary, utils.system.databaseSwitchStatus]);
  useEffect(() => { setDbValErr(""); }, [dbCfgKey]);
  useEffect(() => () => { Object.values(timersRef.current).forEach((id) => { if (id !== null) window.clearTimeout(id); }); }, []);
  const updateExtDb = (patch: Partial<ReturnType<typeof defaultExternalDb>>) => { setExtDb({ ...extDb, ...patch }); setTestedDbKey(""); };
  const resetImportBackupFile = (clearInput = false) => { setImportContent(""); setImportFilename(""); setImportFileEncrypted(null); setImportPassword(""); if (clearInput && fileInputRef.current) fileInputRef.current.value = ""; };
  const exportMut = trpc.system.exportPanelBackup.useMutation({
    onSuccess: (data) => {
      const f: TextDownloadFile = { filename: data.filename, content: data.content, mimeType: data.mimeType || "application/json;charset=utf-8" };
      setExportProgress({ percent: 92, step: t("正在准备下载文件"), detail: t("备份文件 {0} 已生成，浏览器即将保存。", [data.filename]), status: "running" });
      setBackupPassword(""); setBackupPasswordConfirm(""); setPendingDownload(f); setSaveCooldown(true); scheduleTimer("cooldown", 1500, () => setSaveCooldown(false));
      try { downloadTextFile(f.filename, f.content, f.mimeType); setExportProgress({ percent: 100, step: t("备份文件已生成"), detail: t("已请求浏览器保存；若浏览器没有开始下载，可点击“再次保存已生成备份”。"), status: "success" }); toast.success(t("备份文件已生成")); }
      catch { setExportProgress({ percent: 100, step: t("备份已生成，浏览器保存失败"), detail: t("无需重新导出，请点击“再次保存已生成备份”重试。"), status: "error" }); toast.error(t("备份已生成，但浏览器未能保存文件，请点击重新保存")); }
    },
    onError: (e) => { setExportProgress({ percent: 100, step: t("备份生成失败"), detail: e.message || t("服务器生成备份失败"), status: "error" }); toast.error(e.message || t("服务器生成备份失败")); },
  });
  const importMut = trpc.system.importPanelBackup.useMutation({
    onSuccess: async (r: any) => {
      const [ins, upd, reu, skp] = [r.insertedRows, r.updatedRows, r.reusedRows, r.skippedRows].map((n) => Number(n || 0));
      setImportProgress({ percent: 88, step: t("正在刷新面板数据"), detail: t("备份已导入，正在更新当前页面的数据概览。"), status: "running" });
      setShowImportConfirm(false); resetImportBackupFile(true); await utils.invalidate();
      setImportProgress({ percent: 100, status: "success", step: r.alreadyImported ? t("已阻止重复导入") : r.partial ? t("备份已部分恢复") : r.mode === "incremental" ? t("增量导入完成") : t("备份恢复完成"), detail: r.alreadyImported ? t("该备份文件已经导入过，本次未再次写入数据。") : t("可用数据已导入：新增 {0} 条，更新 {1} 条，复用 {2} 条，跳过 {3} 条。", [ins, upd, reu, skp]) });
      if (r.alreadyImported) toast.warning(t("该备份已经导入过，已阻止重复写入"));
      else if (r.partial) toast.warning(r.warnings?.[0] || t("备份已部分恢复，跳过 {0} 条；其余数据已经导入", [skp]));
      else toast.success(t(r.mode === "incremental" ? "增量导入完成，当前面板数据已保留" : "备份恢复完成"));
    },
    onError: (e) => { setImportProgress({ percent: 100, step: t("备份恢复失败"), detail: e.message || t("恢复备份失败"), status: "error" }); toast.error(e.message || t("恢复备份失败")); },
  });
  useTaskTicker(exportMut.isPending, setExportProgress, { cap: 86, fastBelow: 70, slowAt: 78, step: t("等待服务器完成导出"), detail: t("数据量较大时导出会多花一些时间，请保持当前页面打开。") });
  useTaskTicker(importMut.isPending, setImportProgress, { cap: 84, fastBelow: 65, slowAt: 74, step: t("等待服务器完成恢复"), detail: t("备份文件较大时恢复会多花一些时间，请不要关闭页面。") });
  const testDbMut = trpc.system.testDatabaseSwitchTarget.useMutation({ onSuccess: (d, vars) => { setTestedDbKey(JSON.stringify(vars)); setDbValErr(""); toast.success(d.message || t("目标数据库连接及写入权限测试通过")); }, onError: (e) => { setTestedDbKey(""); const m = e.message || t("目标数据库连接或迁移写入权限验证失败"); setDbValErr(m); toast.error(m); } });
  const startDbMut = trpc.system.startDatabaseSwitch.useMutation({ onSuccess: (j) => { setDbJobId(j.id); setReportedJobId(null); setShowDbConfirm(false); toast.success(t("数据库迁移切换任务已开始")); }, onError: (e) => toast.error(e.message || t("启动数据库切换失败")) });
  const displaySummary = backupSummary ? normSummary(backupSummary) : cachedSummary || ZERO_SUMMARY, summaryReady = !!backupSummary, hasExistingData = !!displaySummary.hasExistingData;
  const handleExport = () => {
    const enc = backupPassword.length > 0 || backupPasswordConfirm.length > 0;
    if (enc && backupPassword.length < 8) return void toast.error(t("备份密码至少需要 8 位"));
    if (enc && backupPassword !== backupPasswordConfirm) return void toast.error(t("两次输入的备份密码不一致"));
    setExportProgress({ percent: 12, step: t("正在读取面板数据"), detail: t("正在整理用户、主机、规则、隧道和系统配置。"), status: "running" });
    scheduleTimer("exportStage", 800, () => setExportProgress((c) => c?.status === "running" ? { percent: 62, status: "running", step: t(enc ? "正在加密备份内容" : "正在生成无密码备份"), detail: t(enc ? "备份文件会使用当前输入的密码加密保存。" : "正在生成标准 JSON 格式备份文件。") } : c));
    exportMut.mutate({ password: enc ? backupPassword : "" });
  };
  const handleRetryDownload = () => {
    if (!pendingDownload || saveCooldown) return;
    setSaveCooldown(true); scheduleTimer("cooldown", 1500, () => setSaveCooldown(false));
    try { downloadTextFile(pendingDownload.filename, pendingDownload.content, pendingDownload.mimeType); setExportProgress({ percent: 100, step: t("已再次请求浏览器保存"), detail: t("若下载仍未开始，请检查当前浏览器对该站点的下载权限。"), status: "success" }); toast.success(t("已再次请求浏览器保存备份文件")); }
    catch { setExportProgress({ percent: 100, step: t("浏览器保存失败"), detail: t("请检查当前浏览器的下载权限后再次重试。"), status: "error" }); toast.error(t("当前浏览器未能保存文件，请检查该站点的下载权限")); }
  };
  const handleBackupFileChange = async (file: File | undefined) => {
    const seq = ++readSeqRef.current;
    if (!file) { resetImportBackupFile(false); return; }
    if (file.size > 50 * 1024 * 1024) { resetImportBackupFile(true); toast.error(t("备份文件过大")); return; }
    try {
      const text = await file.text(); if (readSeqRef.current !== seq) return;
      setImportContent(text); setImportFilename(file.name);
      try { const p = JSON.parse(text); if (p && typeof p === "object" && p.encrypted === false) { setImportFileEncrypted(false); setImportPassword(""); } else setImportFileEncrypted(true); } catch { setImportFileEncrypted(true); }
    } catch { if (readSeqRef.current === seq) { resetImportBackupFile(true); toast.error(t("读取备份文件失败，请重新选择")); } }
  };
  const openImportConfirm = () => { if (!summaryReady) return void toast.info(t("正在读取当前面板数据，请稍后再恢复")); if (!importContent) return void toast.error(t("请选择备份文件")); if (importFileEncrypted !== false && !importPassword) return void toast.error(t("该备份已加密，请输入备份密码")); setShowImportConfirm(true); };
  const confirmImport = () => {
    setImportProgress({ percent: 15, step: t("正在读取备份文件"), detail: importFilename ? t("正在处理 {0}。", [importFilename]) : t("正在处理已选择的备份文件。"), status: "running" });
    scheduleTimer("importStage", 700, () => setImportProgress((c) => c?.status === "running" ? { percent: 48, status: "running", step: t(importFileEncrypted === false ? "正在校验备份结构" : "正在解密备份内容"), detail: t("正在准备恢复主机、规则、隧道和系统配置。") } : c));
    importMut.mutate({ content: importContent, password: importFileEncrypted === false ? "" : importPassword, targetPanelUrl: panelUrl || undefined, confirmed: true });
  };
  const openDbConfirm = () => { if (dbStatus?.blockedReason) return void toast.error(dbStatus.blockedReason); if (!summaryReady) return void toast.info(t("正在读取当前面板数据，请稍后再切换")); if (!isDbTested) return void toast.error(t("请先验证目标数据库连接和写入权限，通过后才能开始切换")); if (dbRunning || startDbMut.isPending) return void toast.info(t("已有数据库切换任务正在执行")); setShowDbConfirm(true); };
  const titleCls = "flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]";
  return (
    <div className="space-y-4">
      <div className="stagger-children grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
        {([[t("当前用户"), displaySummary.userCount], [t("当前主机"), displaySummary.hostCount], [t("当前规则"), displaySummary.ruleCount], [t("当前隧道"), displaySummary.tunnelCount], [t("端口转发"), displaySummary.forwardGroupCount]] as const).map(([label, value]) => (
          <Card key={label} disableEnterAnimation><CardContent className="min-h-[80px] p-4"><p className="geist-eyebrow">{label}</p><div className="mt-2 flex h-7 items-center"><p className="font-heading text-2xl font-[450] leading-7 tracking-[-0.03em] tabular-nums [text-box:trim-both_cap_alphabetic]">{value ?? 0}</p></div></CardContent></Card>
        ))}
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader><CardTitle className={titleCls}><DownloadSimpleIcon className="h-4 w-4 shrink-0 text-foreground" />{t("备份导出")}</CardTitle></CardHeader>
          <CardContent className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="min-w-0 space-y-2"><Label>{t("备份密码（选填）")}</Label><Input type="password" value={backupPassword} onChange={(e) => setBackupPassword(e.target.value)} placeholder={t("留空不加密；加密需至少 8 位")} /></div>
              <div className="min-w-0 space-y-2"><Label>{t("确认备份密码（选填）")}</Label><Input type="password" value={backupPasswordConfirm} onChange={(e) => setBackupPasswordConfirm(e.target.value)} placeholder={t("留空不加密")} /></div>
            </div>
            <TaskProgress progress={exportProgress} />
            <div className="flex flex-wrap gap-2" data-hit-gap-row="md">
              <SpinButton pending={exportMut.isPending} icon={<DownloadSimpleIcon className="h-4 w-4 shrink-0" />} onClick={handleExport} disabled={exportMut.isPending}><span>{t(exportMut.isPending ? "正在导出..." : "导出备份")}</span></SpinButton>
              {pendingDownload && <SpinButton variant="outline" pending={saveCooldown} icon={<DownloadSimpleIcon className="h-4 w-4 shrink-0" />} onClick={handleRetryDownload} disabled={saveCooldown}><span>{t(saveCooldown ? "请稍候..." : "再次保存已生成备份")}</span></SpinButton>}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle className={titleCls}><UploadSimpleIcon className="h-4 w-4 shrink-0 text-foreground" />{t("备份恢复")}</CardTitle></CardHeader>
          <CardContent className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="min-w-0 space-y-2"><Label>{t("备份文件")}</Label><Input ref={fileInputRef} type="file" accept=".jfbak,application/json" onChange={(e) => handleBackupFileChange(e.target.files?.[0])} /></div>
              <div className="min-w-0 space-y-2"><Label>{t("备份密码")}</Label><Input type="password" value={importFileEncrypted === false ? "" : importPassword} onChange={(e) => setImportPassword(e.target.value)} disabled={importFileEncrypted === false} placeholder={t(importFileEncrypted === false ? "无密码备份" : "加密备份需输入密码")} /></div>
            </div>
            <TaskProgress progress={importProgress} />
            <SpinButton pending={importMut.isPending} icon={<UploadSimpleIcon className="h-4 w-4 shrink-0" />} onClick={openImportConfirm} disabled={importMut.isPending}><span>{t(importMut.isPending ? "正在恢复..." : "恢复备份")}</span></SpinButton>
          </CardContent>
        </Card>
      </div>
      <Card>
        <CardHeader><CardTitle className={titleCls}><DatabaseIcon className="h-4 w-4 shrink-0 text-foreground" />{t("数据库在线切换")}</CardTitle></CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-2 sm:grid-cols-3" data-hit-gap-row="md">
            {(["sqlite", "mysql", "postgresql"] as DatabaseType[]).map((type) => (
              <button key={type} type="button" aria-pressed={dbType === type} onClick={() => { setDbType(type); setTestedDbKey(""); }} className={cn("flex min-h-11 items-center justify-between gap-3 rounded-[4px] border-0 bg-clip-padding px-3 py-3 text-left touch-manipulation transition-[background-color,box-shadow,transform] duration-150 ease-[cubic-bezier(0.2,0,0,1)] focus-visible:outline-none focus-visible:[box-shadow:0_0_0_2px_var(--ring)] active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100", dbType === type ? "bg-secondary/80 [box-shadow:inset_0_0_0_1px_var(--foreground)]" : "bg-card [box-shadow:var(--geist-shadow-subtle-2)] hover:bg-secondary/45")}>
                <span className="font-heading text-sm font-[450] [text-box:trim-both_cap_alphabetic]">{DB_META[type]}</span>
                <IconSwitch active={dbType === type} className="h-4 w-4" activeIcon={<CheckCircleIcon className="h-4 w-4 shrink-0 text-[var(--ink-terminal)]" />} inactiveIcon={<span className="h-4 w-4 shrink-0" />} />
              </button>
            ))}
          </div>
          <Alert><DatabaseIcon className="h-4 w-4 shrink-0" /><AlertTitle>{t("数据库版本要求")}</AlertTitle><AlertDescription>{t("SQLite 无需额外服务；MySQL 需要 8.0.13 或更高版本；PostgreSQL 建议使用 12 或更高版本。")}</AlertDescription></Alert>
          <div className="grid gap-4 border-t border-border pt-4">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between"><p className="text-sm font-[450]">{t("当前数据库：")}{dbStatus?.currentType ? DB_META[dbStatus.currentType as DatabaseType] || dbStatus.currentType : t("未识别")}</p><Badge variant={isDbTested ? "success" : "outline"} className="w-fit">{t(isDbTested ? "连接与写入已验证" : "等待测试")}</Badge></div>
            {dbStatus?.blockedReason && <Alert variant="destructive"><WarningIcon className="h-4 w-4 shrink-0" /><AlertTitle>{t("当前环境暂不支持面板内切换")}</AlertTitle><AlertDescription>{dbStatus.blockedReason}</AlertDescription></Alert>}
            {dbType === "sqlite" ? <div className="space-y-2"><Label>{t("SQLite 数据文件")}</Label><Input value={sqlitePath} onChange={(e) => { setSqlitePath(e.target.value); setTestedDbKey(""); }} placeholder={actualSqlite} className="font-mono" /></div> : (
              <div className="grid gap-4">
                <div className="grid min-w-0 grid-cols-[minmax(0,1fr)_5.5rem] gap-3 sm:grid-cols-[minmax(0,1fr)_120px]"><div className="min-w-0 space-y-2"><Label>{t("地址")}</Label><Input value={extDb.host} onChange={(e) => updateExtDb({ host: e.target.value })} placeholder="127.0.0.1" className="font-mono" /></div><div className="space-y-2"><Label>{t("端口")}</Label><Input type="number" min={1} max={65535} value={extDb.port} onChange={(e) => updateExtDb({ port: Number(e.target.value || (dbType === "postgresql" ? 5432 : 3306)) })} className="font-mono tabular-nums" /></div></div>
                <div className="grid gap-4 sm:grid-cols-2"><div className="space-y-2"><Label>{t("数据库名")}</Label><Input value={extDb.database} onChange={(e) => updateExtDb({ database: e.target.value })} className="font-mono" /></div><div className="space-y-2"><Label>{t("用户名")}</Label><Input value={extDb.user} onChange={(e) => updateExtDb({ user: e.target.value })} className="font-mono" /></div></div>
                <div className="space-y-2"><Label>{t("密码")}</Label><Input type="password" value={extDb.password} onChange={(e) => updateExtDb({ password: e.target.value })} /></div>
                <div className="flex items-center justify-between border-t border-border pt-3"><p className="text-sm font-[450]">{t("启用 SSL")}</p><Switch checked={extDb.ssl} onCheckedChange={(ssl) => updateExtDb({ ssl })} /></div>
              </div>
            )}
            {dbValErr && <Alert variant="destructive"><WarningIcon className="h-4 w-4 shrink-0" /><AlertTitle>{t("目标数据库验证失败，迁移未启动")}</AlertTitle><AlertDescription><p className="whitespace-pre-wrap break-words [text-wrap:pretty]">{dbValErr}</p></AlertDescription></Alert>}
            {dbJob && (
              <div className={cn("rounded-[4px] border-0 bg-clip-padding p-4", dbFailed ? "bg-destructive/5 [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_35%,transparent)]" : dbSucceeded ? "bg-[#297a3a]/8 [box-shadow:inset_0_0_0_1px_rgba(41,122,58,0.3)] dark:bg-[#3dd68c]/10 dark:[box-shadow:inset_0_0_0_1px_rgba(61,214,140,0.3)]" : "bg-card [box-shadow:var(--geist-shadow-subtle-2)]")}>
                <div className="flex items-start justify-between gap-4">
                  <div className="flex min-w-0 items-start gap-3">
                    <IconMorph activeKey={dbFailed ? "failed" : dbSucceeded ? "success" : dbRunning ? "running" : "pending"} className="h-4 w-4" items={[{ key: "failed", icon: <WarningIcon className="h-4 w-4 shrink-0 text-destructive" /> }, { key: "success", icon: <CheckCircleIcon className="h-4 w-4 shrink-0 text-[var(--ink-terminal)]" /> }, { key: "running", icon: <SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0 text-foreground" /> }, { key: "pending", icon: <DatabaseIcon className="h-4 w-4 shrink-0 text-muted-foreground" /> }]} />
                    <div className="min-w-0"><p className="text-sm font-[450]">{dbJob.step}</p><p className="mt-1 font-mono text-xs text-muted-foreground">{dbJob.sourceType || t("未识别")} → {dbJob.targetType || dbCfg.type}</p></div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2"><Badge variant={dbFailed ? "destructive" : dbSucceeded ? "success" : dbRunning ? "secondary" : "outline"}>{t(dbFailed ? "已失败" : dbSucceeded ? "已完成" : dbRunning ? "执行中" : "等待中")}</Badge><span className="font-mono text-xs tabular-nums">{dbJob.progress}%</span></div>
                </div>
                <Progress value={dbJob.progress} className="mt-3 h-2" indicatorClassName={dbFailed ? "bg-destructive" : undefined} />
                <div className="mt-2 space-y-2 text-xs text-muted-foreground"><p className="[text-wrap:pretty]">{dbJob.detail || dbJob.error || dbJob.message || t("数据库迁移切换正在执行，请不要重复提交。")}</p><div className="flex flex-wrap gap-x-4 gap-y-1 tabular-nums"><span>{t("耗时：")}{dbElapsed}</span>{dbRunning && <span>{t("最后进度更新：")}{dbUpdatedAgo}{t("前")}</span>}</div></div>
              </div>
            )}
            <div className="flex flex-col gap-2 sm:flex-row sm:justify-end" data-hit-gap-row="md">
              <Button variant="outline" className="gap-2" onClick={() => { setTestedDbKey(""); setDbValErr(""); testDbMut.mutate(dbCfg); }} disabled={testDbMut.isPending || dbRunning || !!dbStatus?.blockedReason}><IconMorph activeKey={testDbMut.isPending ? "testing" : isDbTested ? "tested" : "idle"} className="h-4 w-4" items={[{ key: "testing", icon: <SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" /> }, { key: "tested", icon: <CheckCircleIcon className="h-4 w-4 shrink-0 text-[var(--ink-terminal)]" /> }, { key: "idle", icon: <ShieldCheckIcon className="h-4 w-4 shrink-0" /> }]} /><span>{t(testDbMut.isPending ? "验证中..." : "验证连接与权限")}</span></Button>
              <SpinButton pending={startDbMut.isPending} icon={<ArrowRightIcon className="h-4 w-4 shrink-0" />} onClick={openDbConfirm} disabled={!isDbTested || dbRunning || startDbMut.isPending || !!dbStatus?.blockedReason}><span>{t("开始迁移切换")}</span></SpinButton>
            </div>
          </div>
        </CardContent>
      </Card>
      <ConfirmActionDialog open={showImportConfirm} onOpenChange={setShowImportConfirm} title={t("确认恢复备份")} alertTitle={t(hasExistingData ? "将执行增量恢复" : "将执行完整恢复")} alertDesc={t(hasExistingData ? "当前面板已有数据会被保留，备份内数据会增量追加；重复数据会尽量复用现有记录。" : "当前面板没有业务数据，恢复后会保留当前管理员账户，并以备份数据作为当前面板数据。")} cancelDisabled={importMut.isPending} confirmDisabled={importMut.isPending} confirmLabel={t(importMut.isPending ? "正在恢复..." : "确认恢复")} onConfirm={confirmImport} />
      <ConfirmActionDialog open={showDbConfirm} onOpenChange={setShowDbConfirm} title={t("确认切换数据库")} alertTitle={t("请确认目标数据库为空库")} alertDesc={t("迁移会保留当前数据 ID；如果目标数据库已有业务数据，后端会阻止切换以避免覆盖或混合数据。")} body={<div className="divide-y divide-border border-y border-border text-sm"><div className="flex items-center justify-between gap-3 py-2.5"><span className="text-muted-foreground">{t("当前数据库")}</span><code className="font-mono tabular-nums">{dbStatus?.currentType || "-"}</code></div><div className="flex items-center justify-between gap-3 py-2.5"><span className="text-muted-foreground">{t("目标数据库")}</span><code className="font-mono tabular-nums">{dbCfg.type}</code></div></div>} cancelDisabled={startDbMut.isPending} confirmDisabled={startDbMut.isPending || !isDbTested} confirmLabel={t("确认切换")} onConfirm={() => startDbMut.mutate({ target: dbCfg, confirmed: true })} />
    </div>
  );
}
