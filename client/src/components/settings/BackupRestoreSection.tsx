import { t as translateText } from "@/i18n";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { IconMorph, IconSwitch } from "@/components/ui/icon-switch";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Switch } from "@/components/ui/switch";
import { pollingInterval } from "@/lib/polling";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { downloadTextFile, type TextDownloadFile } from "@/lib/fileDownload";
import { cn } from "@/lib/utils";
import { ArrowRightIcon, CheckCircleIcon, DatabaseIcon, DownloadSimpleIcon, ShieldCheckIcon, SpinnerGapIcon, UploadSimpleIcon, WarningIcon } from "@phosphor-icons/react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { useMemo, useRef, useState, useEffect, type ReactNode } from "react";
import { toast } from "@/lib/localizedToast";

type DatabaseType = "sqlite" | "mysql" | "postgresql";
type BackupSummaryCache = { userCount: number; hostCount: number; ruleCount: number; tunnelCount: number; forwardGroupCount: number; hasExistingData: boolean; cachedAt?: number };
type BackupTaskProgress = { percent: number; step: string; detail: string; status: "running" | "success" | "error" };

const CACHE_KEY = "justforward.settings.backupSummary", DEFAULT_SQLITE = "/data/justforward.db";
const ZERO_SUMMARY: BackupSummaryCache = { userCount: 0, hostCount: 0, ruleCount: 0, tunnelCount: 0, forwardGroupCount: 0, hasExistingData: false };
const DB_META: Record<DatabaseType, { label: string }> = { sqlite: { label: "SQLite" }, mysql: { label: "MySQL" }, postgresql: { label: "PostgreSQL" } };
const defaultExternalDb = (port: number) => ({ host: "127.0.0.1", port, user: "justforward", password: "", database: "justforward", ssl: false });
const formatDuration = (ms: number) => {
  const s = Math.max(0, Math.floor(ms / 1000)); if (s < 60) return translateText("{0} 秒", [s]);
  const m = Math.floor(s / 60), rs = s % 60; if (m < 60) return rs > 0 ? translateText("{0} 分 {1} 秒", [m, rs]) : translateText("{0} 分钟", [m]);
  const h = Math.floor(m / 60), rm = m % 60; return rm > 0 ? translateText("{0} 小时 {1} 分", [h, rm]) : translateText("{0} 小时", [h]);
};
const normSummary = (v: any): BackupSummaryCache => ({ userCount: Math.max(0, Number(v?.userCount || 0)), hostCount: Math.max(0, Number(v?.hostCount || 0)), ruleCount: Math.max(0, Number(v?.ruleCount || 0)), tunnelCount: Math.max(0, Number(v?.tunnelCount || 0)), forwardGroupCount: Math.max(0, Number(v?.forwardGroupCount || 0)), hasExistingData: !!v?.hasExistingData, cachedAt: Number(v?.cachedAt || 0) || undefined });
const readCache = (): BackupSummaryCache | null => { if (typeof window === "undefined") return null; try { const r = window.localStorage.getItem(CACHE_KEY); return r ? normSummary(JSON.parse(r)) : null; } catch { return null; } };
const writeCache = (s: BackupSummaryCache) => { if (typeof window !== "undefined") try { window.localStorage.setItem(CACHE_KEY, JSON.stringify({ ...s, cachedAt: Date.now() })); } catch {} };

function BackupTaskProgressView({ progress }: { progress: BackupTaskProgress | null }) {
  if (!progress) return null;
  return (
    <div className="border-t border-border pt-4">
      <div className="flex items-center justify-between gap-3 text-sm">
        <div className="flex min-w-0 items-center gap-2">
          <IconMorph
            activeKey={progress.status}
            className="h-4 w-4"
            items={[
              { key: "running", icon: <SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0 text-foreground" /> },
              { key: "success", icon: <CheckCircleIcon className="h-4 w-4 shrink-0 text-[var(--ink-terminal)]" /> },
              { key: "error", icon: <WarningIcon className="h-4 w-4 shrink-0 text-destructive" /> },
            ]}
          />
          <span className="truncate font-[450]">{progress.step}</span>
        </div>
        <span className="shrink-0 font-mono text-xs tabular-nums">{progress.percent}%</span>
      </div>
      <Progress value={progress.percent} className="mt-3" />
      <p className="mt-2 text-xs [text-wrap:pretty] text-muted-foreground">{progress.detail}</p>
    </div>
  );
}
function ConfirmActionDialog({ open, onOpenChange, title, alertTitle, alertDesc, body, cancelDisabled, confirmDisabled, confirmLabel, onConfirm }: { open: boolean; onOpenChange: (o: boolean) => void; title: string; alertTitle: string; alertDesc: string; body?: ReactNode; cancelDisabled?: boolean; confirmDisabled?: boolean; confirmLabel: string; onConfirm: () => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2"><WarningIcon className="h-5 w-5 shrink-0 text-foreground" />{title}</DialogTitle>
        </DialogHeader>
        <Alert>
          <ShieldCheckIcon className="h-4 w-4 shrink-0" />
          <AlertTitle>{alertTitle}</AlertTitle>
          <AlertDescription>{alertDesc}</AlertDescription>
        </Alert>
        {body}
        <DialogFooter data-hit-gap-row="md">
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={cancelDisabled}>{translateText("取消")}</Button>
          <Button onClick={onConfirm} disabled={confirmDisabled}>{confirmLabel}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
function useTaskTicker(pending: boolean, setProgress: React.Dispatch<React.SetStateAction<BackupTaskProgress | null>>, opts: { cap: number; fastBelow: number; slowAt: number; step: string; detail: string }) {
  const optsRef = useRef(opts);
  optsRef.current = opts;
  useEffect(() => { if (!pending) return; const id = window.setInterval(() => setProgress((cur) => { if (!cur || cur.status !== "running") return cur; const o = optsRef.current, pct = Math.min(o.cap, cur.percent + (cur.percent < o.fastBelow ? 3 : 1)); return { percent: pct, step: pct >= o.slowAt ? o.step : cur.step, detail: pct >= o.slowAt ? o.detail : cur.detail, status: "running" }; }), 1800); return () => window.clearInterval(id); }, [pending, setProgress]);
}

export default function BackupRestoreSection({ panelUrl }: { panelUrl: string }) {
  const utils = trpc.useUtils(), fileInputRef = useRef<HTMLInputElement | null>(null), readSeqRef = useRef(0);
  const timersRef = useRef<{ cooldown: number | null; exportStage: number | null; importStage: number | null; reload: number | null }>({ cooldown: null, exportStage: null, importStage: null, reload: null });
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
  const dbElapsed = dbJob ? formatDuration((dbJob.finishedAt || Date.now()) - dbJob.startedAt) : translateText("0 秒"), dbUpdatedAgo = dbJob ? formatDuration(Date.now() - (dbJob.updatedAt || dbJob.startedAt)) : translateText("0 秒");

  useEffect(() => { if (!backupSummary) return; const n = normSummary(backupSummary); setCachedSummary(n); writeCache(n); }, [backupSummary]);
  useEffect(() => { if (!dbJobId && dbStatus?.activeJob?.id) setDbJobId(dbStatus.activeJob.id); }, [dbJobId, dbStatus?.activeJob]);
  useEffect(() => { if (dbStatus?.defaultSqlitePath) setSqlitePath((c) => (!c || c === DEFAULT_SQLITE ? dbStatus.defaultSqlitePath : c)); }, [dbStatus?.defaultSqlitePath]);
  useEffect(() => { if (!dbJob || reportedJobId === dbJob.id) return; if (dbJob.status === "success") { toast.success(dbJob.message || translateText("数据库切换完成")); utils.system.backupSummary.invalidate(); utils.system.databaseSwitchStatus.invalidate(); setReportedJobId(dbJob.id); if (dbJob.restartRequired) { if (timersRef.current.reload !== null) window.clearTimeout(timersRef.current.reload); timersRef.current.reload = window.setTimeout(() => { timersRef.current.reload = null; window.location.reload(); }, 3000); } } else if (dbJob.status === "failed") { toast.error(dbJob.error || translateText("数据库切换失败")); setReportedJobId(dbJob.id); } }, [dbJob, reportedJobId, utils.system.backupSummary, utils.system.databaseSwitchStatus]);
  useEffect(() => { setDbValErr(""); }, [dbCfgKey]);
  useEffect(() => () => { Object.values(timersRef.current).forEach((id) => { if (id !== null) window.clearTimeout(id); }); }, []);

  const scheduleTimer = (k: keyof typeof timersRef.current, ms: number, fn: () => void) => { if (timersRef.current[k] !== null) window.clearTimeout(timersRef.current[k]!); timersRef.current[k] = window.setTimeout(() => { timersRef.current[k] = null; fn(); }, ms); };
  const updateExtDb = (patch: Partial<ReturnType<typeof defaultExternalDb>>) => { setExtDb({ ...extDb, ...patch }); setTestedDbKey(""); };
  const resetImportBackupFile = (clearInput = false) => { setImportContent(""); setImportFilename(""); setImportFileEncrypted(null); setImportPassword(""); if (clearInput && fileInputRef.current) fileInputRef.current.value = ""; };

  const exportBackupMutation = trpc.system.exportPanelBackup.useMutation({
    onSuccess: (data) => {
      const f: TextDownloadFile = { filename: data.filename, content: data.content, mimeType: data.mimeType || "application/json;charset=utf-8" };
      setExportProgress({ percent: 92, step: translateText("正在准备下载文件"), detail: translateText("备份文件 {0} 已生成，浏览器即将保存。", [data.filename]), status: "running" });
      setBackupPassword(""); setBackupPasswordConfirm(""); setPendingDownload(f); setSaveCooldown(true); scheduleTimer("cooldown", 1500, () => setSaveCooldown(false));
      try { downloadTextFile(f.filename, f.content, f.mimeType); setExportProgress({ percent: 100, step: translateText("备份文件已生成"), detail: translateText("已请求浏览器保存；若浏览器没有开始下载，可点击“再次保存已生成备份”。"), status: "success" }); toast.success(translateText("备份文件已生成")); }
      catch { setExportProgress({ percent: 100, step: translateText("备份已生成，浏览器保存失败"), detail: translateText("无需重新导出，请点击“再次保存已生成备份”重试。"), status: "error" }); toast.error(translateText("备份已生成，但浏览器未能保存文件，请点击重新保存")); }
    },
    onError: (e) => { setExportProgress({ percent: 100, step: translateText("备份生成失败"), detail: e.message || translateText("服务器生成备份失败"), status: "error" }); toast.error(e.message || translateText("服务器生成备份失败")); },
  });
  const importBackupMutation = trpc.system.importPanelBackup.useMutation({
    onSuccess: async (r: any) => {
      const [ins, upd, reu, skp] = [r.insertedRows, r.updatedRows, r.reusedRows, r.skippedRows].map((n) => Number(n || 0));
      setImportProgress({ percent: 88, step: translateText("正在刷新面板数据"), detail: translateText("备份已导入，正在更新当前页面的数据概览。"), status: "running" });
      setShowImportConfirm(false); resetImportBackupFile(true); await utils.invalidate();
      setImportProgress({ percent: 100, status: "success", step: r.alreadyImported ? translateText("已阻止重复导入") : r.partial ? translateText("备份已部分恢复") : r.mode === "incremental" ? translateText("增量导入完成") : translateText("备份恢复完成"), detail: r.alreadyImported ? translateText("该备份文件已经导入过，本次未再次写入数据。") : translateText("可用数据已导入：新增 {0} 条，更新 {1} 条，复用 {2} 条，跳过 {3} 条。", [ins, upd, reu, skp]) });
      if (r.alreadyImported) toast.warning(translateText("该备份已经导入过，已阻止重复写入"));
      else if (r.partial) toast.warning(r.warnings?.[0] || translateText("备份已部分恢复，跳过 {0} 条；其余数据已经导入", [skp]));
      else toast.success(r.mode === "incremental" ? translateText("增量导入完成，当前面板数据已保留") : translateText("备份恢复完成"));
    },
    onError: (e) => { setImportProgress({ percent: 100, step: translateText("备份恢复失败"), detail: e.message || translateText("恢复备份失败"), status: "error" }); toast.error(e.message || translateText("恢复备份失败")); },
  });
  useTaskTicker(exportBackupMutation.isPending, setExportProgress, { cap: 86, fastBelow: 70, slowAt: 78, step: translateText("等待服务器完成导出"), detail: translateText("数据量较大时导出会多花一些时间，请保持当前页面打开。") });
  useTaskTicker(importBackupMutation.isPending, setImportProgress, { cap: 84, fastBelow: 65, slowAt: 74, step: translateText("等待服务器完成恢复"), detail: translateText("备份文件较大时恢复会多花一些时间，请不要关闭页面。") });
  const testDbMutation = trpc.system.testDatabaseSwitchTarget.useMutation({ onSuccess: (d, vars) => { setTestedDbKey(JSON.stringify(vars)); setDbValErr(""); toast.success(d.message || translateText("目标数据库连接及写入权限测试通过")); }, onError: (e) => { setTestedDbKey(""); const m = e.message || translateText("目标数据库连接或迁移写入权限验证失败"); setDbValErr(m); toast.error(m); } });
  const startDbMutation = trpc.system.startDatabaseSwitch.useMutation({ onSuccess: (j) => { setDbJobId(j.id); setReportedJobId(null); setShowDbConfirm(false); toast.success(translateText("数据库迁移切换任务已开始")); }, onError: (e) => toast.error(e.message || translateText("启动数据库切换失败")) });

  const displaySummary = backupSummary ? normSummary(backupSummary) : cachedSummary || ZERO_SUMMARY, summaryReady = !!backupSummary, hasExistingData = !!displaySummary.hasExistingData;
  const handleExport = () => {
    const enc = backupPassword.length > 0 || backupPasswordConfirm.length > 0;
    if (enc && backupPassword.length < 8) return void toast.error(translateText("备份密码至少需要 8 位"));
    if (enc && backupPassword !== backupPasswordConfirm) return void toast.error(translateText("两次输入的备份密码不一致"));
    setExportProgress({ percent: 12, step: translateText("正在读取面板数据"), detail: translateText("正在整理用户、主机、规则、隧道和系统配置。"), status: "running" });
    scheduleTimer("exportStage", 800, () => setExportProgress((c) => c?.status === "running" ? { percent: 62, status: "running", step: enc ? translateText("正在加密备份内容") : translateText("正在生成无密码备份"), detail: enc ? translateText("备份文件会使用当前输入的密码加密保存。") : translateText("正在生成标准 JSON 格式备份文件。") } : c));
    exportBackupMutation.mutate({ password: enc ? backupPassword : "" });
  };
  const handleRetryDownload = () => {
    if (!pendingDownload || saveCooldown) return;
    setSaveCooldown(true); scheduleTimer("cooldown", 1500, () => setSaveCooldown(false));
    try { downloadTextFile(pendingDownload.filename, pendingDownload.content, pendingDownload.mimeType); setExportProgress({ percent: 100, step: translateText("已再次请求浏览器保存"), detail: translateText("若下载仍未开始，请检查当前浏览器对该站点的下载权限。"), status: "success" }); toast.success(translateText("已再次请求浏览器保存备份文件")); }
    catch { setExportProgress({ percent: 100, step: translateText("浏览器保存失败"), detail: translateText("请检查当前浏览器的下载权限后再次重试。"), status: "error" }); toast.error(translateText("当前浏览器未能保存文件，请检查该站点的下载权限")); }
  };
  const handleBackupFileChange = async (file: File | undefined) => {
    const seq = ++readSeqRef.current;
    if (!file) { resetImportBackupFile(false); return; }
    if (file.size > 50 * 1024 * 1024) { resetImportBackupFile(true); toast.error(translateText("备份文件过大")); return; }
    try {
      const text = await file.text(); if (readSeqRef.current !== seq) return;
      setImportContent(text); setImportFilename(file.name);
      try { const p = JSON.parse(text); if (p && typeof p === "object" && p.encrypted === false) { setImportFileEncrypted(false); setImportPassword(""); } else setImportFileEncrypted(true); } catch { setImportFileEncrypted(true); }
    } catch { if (readSeqRef.current === seq) { resetImportBackupFile(true); toast.error(translateText("读取备份文件失败，请重新选择")); } }
  };
  const openImportConfirm = () => { if (!summaryReady) return void toast.info(translateText("正在读取当前面板数据，请稍后再恢复")); if (!importContent) return void toast.error(translateText("请选择备份文件")); if (importFileEncrypted !== false && !importPassword) return void toast.error(translateText("该备份已加密，请输入备份密码")); setShowImportConfirm(true); };
  const confirmImport = () => {
    setImportProgress({ percent: 15, step: translateText("正在读取备份文件"), detail: importFilename ? translateText("正在处理 {0}。", [importFilename]) : translateText("正在处理已选择的备份文件。"), status: "running" });
    scheduleTimer("importStage", 700, () => setImportProgress((c) => c?.status === "running" ? { percent: 48, status: "running", step: importFileEncrypted === false ? translateText("正在校验备份结构") : translateText("正在解密备份内容"), detail: translateText("正在准备恢复主机、规则、隧道和系统配置。") } : c));
    importBackupMutation.mutate({ content: importContent, password: importFileEncrypted === false ? "" : importPassword, targetPanelUrl: panelUrl || undefined, confirmed: true });
  };
  const openDbConfirm = () => { if (dbStatus?.blockedReason) return void toast.error(dbStatus.blockedReason); if (!summaryReady) return void toast.info(translateText("正在读取当前面板数据，请稍后再切换")); if (!isDbTested) return void toast.error(translateText("请先验证目标数据库连接和写入权限，通过后才能开始切换")); if (dbRunning || startDbMutation.isPending) return void toast.info(translateText("已有数据库切换任务正在执行")); setShowDbConfirm(true); };

  return (
    <div className="space-y-4">
      <div className="stagger-children grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
        {[[translateText("当前用户"), displaySummary.userCount], [translateText("当前主机"), displaySummary.hostCount], [translateText("当前规则"), displaySummary.ruleCount], [translateText("当前隧道"), displaySummary.tunnelCount], [translateText("端口转发"), displaySummary.forwardGroupCount]].map(([label, value]) => (
          <Card key={String(label)} disableEnterAnimation>
            <CardContent className="min-h-[80px] p-4">
              <p className="geist-eyebrow">{label}</p>
              <div className="mt-2 flex h-7 items-center">
                <p className="font-heading text-2xl font-[450] leading-7 tracking-[-0.03em] tabular-nums [text-box:trim-both_cap_alphabetic]">{value ?? 0}</p>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader><CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]"><DownloadSimpleIcon className="h-4 w-4 shrink-0 text-foreground" />{translateText("备份导出")}</CardTitle></CardHeader>
          <CardContent className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="min-w-0 space-y-2"><Label>{translateText("备份密码（选填）")}</Label><Input type="password" value={backupPassword} onChange={(e) => setBackupPassword(e.target.value)} placeholder={translateText("留空不加密；加密需至少 8 位")} /></div>
              <div className="min-w-0 space-y-2"><Label>{translateText("确认备份密码（选填）")}</Label><Input type="password" value={backupPasswordConfirm} onChange={(e) => setBackupPasswordConfirm(e.target.value)} placeholder={translateText("留空不加密")} /></div>
            </div>
            <BackupTaskProgressView progress={exportProgress} />
            <div className="flex flex-wrap gap-2" data-hit-gap-row="md">
              <Button className="gap-2" onClick={handleExport} disabled={exportBackupMutation.isPending}>
                <IconSwitch active={exportBackupMutation.isPending} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<DownloadSimpleIcon className="h-4 w-4 shrink-0" />} />
                <span>{exportBackupMutation.isPending ? translateText("正在导出...") : translateText("导出备份")}</span>
              </Button>
              {pendingDownload && (
                <Button variant="outline" className="gap-2" onClick={handleRetryDownload} disabled={saveCooldown}>
                  <IconSwitch active={saveCooldown} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<DownloadSimpleIcon className="h-4 w-4 shrink-0" />} />
                  <span>{saveCooldown ? translateText("请稍候...") : translateText("再次保存已生成备份")}</span>
                </Button>
              )}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]"><UploadSimpleIcon className="h-4 w-4 shrink-0 text-foreground" />{translateText("备份恢复")}</CardTitle></CardHeader>
          <CardContent className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="min-w-0 space-y-2"><Label>{translateText("备份文件")}</Label><Input ref={fileInputRef} type="file" accept=".jfbak,application/json" onChange={(e) => handleBackupFileChange(e.target.files?.[0])} /></div>
              <div className="min-w-0 space-y-2"><Label>{translateText("备份密码")}</Label><Input type="password" value={importFileEncrypted === false ? "" : importPassword} onChange={(e) => setImportPassword(e.target.value)} disabled={importFileEncrypted === false} placeholder={importFileEncrypted === false ? translateText("无密码备份") : translateText("加密备份需输入密码")} /></div>
            </div>
            <BackupTaskProgressView progress={importProgress} />
            <div className="flex flex-wrap gap-2">
              <Button className="gap-2" onClick={openImportConfirm} disabled={importBackupMutation.isPending}>
                <IconSwitch active={importBackupMutation.isPending} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<UploadSimpleIcon className="h-4 w-4 shrink-0" />} />
                <span>{importBackupMutation.isPending ? translateText("正在恢复...") : translateText("恢复备份")}</span>
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>
      <Card>
        <CardHeader><CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]"><DatabaseIcon className="h-4 w-4 shrink-0 text-foreground" />{translateText("数据库在线切换")}</CardTitle></CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-2 sm:grid-cols-3" data-hit-gap-row="md">
            {(["sqlite", "mysql", "postgresql"] as DatabaseType[]).map((type) => (
              <button
                key={type}
                type="button"
                aria-pressed={dbType === type}
                onClick={() => { setDbType(type); setTestedDbKey(""); }}
                className={cn(
                  "flex min-h-11 items-center justify-between gap-3 rounded-[4px] border-0 bg-clip-padding px-3 py-3 text-left touch-manipulation transition-[background-color,box-shadow,transform] duration-150 ease-[cubic-bezier(0.2,0,0,1)] focus-visible:outline-none focus-visible:[box-shadow:0_0_0_2px_var(--ring)] active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100",
                  dbType === type
                    ? "bg-secondary/80 [box-shadow:inset_0_0_0_1px_var(--foreground)]"
                    : "bg-card [box-shadow:var(--geist-shadow-subtle-2)] hover:bg-secondary/45",
                )}
              >
                <span className="font-heading text-sm font-[450] [text-box:trim-both_cap_alphabetic]">{DB_META[type].label}</span>
                <IconSwitch
                  active={dbType === type}
                  className="h-4 w-4"
                  activeIcon={<CheckCircleIcon className="h-4 w-4 shrink-0 text-[var(--ink-terminal)]" />}
                  inactiveIcon={<span className="h-4 w-4 shrink-0" />}
                />
              </button>
            ))}
          </div>
          <Alert><DatabaseIcon className="h-4 w-4 shrink-0" /><AlertTitle>{translateText("数据库版本要求")}</AlertTitle><AlertDescription>{translateText("SQLite 无需额外服务；MySQL 需要 8.0.13 或更高版本；PostgreSQL 建议使用 12 或更高版本。")}</AlertDescription></Alert>
          <div className="grid gap-4 border-t border-border pt-4">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <p className="text-sm font-[450]">{translateText("当前数据库：")}{dbStatus?.currentType ? DB_META[dbStatus.currentType as DatabaseType]?.label || dbStatus.currentType : translateText("未识别")}</p>
              <Badge variant={isDbTested ? "success" : "outline"} className="w-fit">{isDbTested ? translateText("连接与写入已验证") : translateText("等待测试")}</Badge>
            </div>
            {dbStatus?.blockedReason && <Alert variant="destructive"><WarningIcon className="h-4 w-4 shrink-0" /><AlertTitle>{translateText("当前环境暂不支持面板内切换")}</AlertTitle><AlertDescription>{dbStatus.blockedReason}</AlertDescription></Alert>}
            {dbType === "sqlite" ? <div className="space-y-2"><Label>{translateText("SQLite 数据文件")}</Label><Input value={sqlitePath} onChange={(e) => { setSqlitePath(e.target.value); setTestedDbKey(""); }} placeholder={actualSqlite} className="font-mono" /></div> : (
              <div className="grid gap-4">
                <div className="grid min-w-0 grid-cols-[minmax(0,1fr)_5.5rem] gap-3 sm:grid-cols-[minmax(0,1fr)_120px]"><div className="min-w-0 space-y-2"><Label>{translateText("地址")}</Label><Input value={extDb.host} onChange={(e) => updateExtDb({ host: e.target.value })} placeholder="127.0.0.1" className="font-mono" /></div><div className="space-y-2"><Label>{translateText("端口")}</Label><Input type="number" min={1} max={65535} value={extDb.port} onChange={(e) => updateExtDb({ port: Number(e.target.value || (dbType === "postgresql" ? 5432 : 3306)) })} className="font-mono tabular-nums" /></div></div>
                <div className="grid gap-4 sm:grid-cols-2"><div className="space-y-2"><Label>{translateText("数据库名")}</Label><Input value={extDb.database} onChange={(e) => updateExtDb({ database: e.target.value })} className="font-mono" /></div><div className="space-y-2"><Label>{translateText("用户名")}</Label><Input value={extDb.user} onChange={(e) => updateExtDb({ user: e.target.value })} className="font-mono" /></div></div>
                <div className="space-y-2"><Label>{translateText("密码")}</Label><Input type="password" value={extDb.password} onChange={(e) => updateExtDb({ password: e.target.value })} /></div>
                <div className="flex items-center justify-between border-t border-border pt-3"><p className="text-sm font-[450]">{translateText("启用 SSL")}</p><Switch checked={extDb.ssl} onCheckedChange={(ssl) => updateExtDb({ ssl })} /></div>
              </div>
            )}
            {dbValErr && <Alert variant="destructive"><WarningIcon className="h-4 w-4 shrink-0" /><AlertTitle>{translateText("目标数据库验证失败，迁移未启动")}</AlertTitle><AlertDescription className="space-y-2"><p className="whitespace-pre-wrap break-words [text-wrap:pretty]">{dbValErr}</p></AlertDescription></Alert>}
            {dbJob && (
              <div className={cn("rounded-[4px] border-0 bg-clip-padding p-4", dbFailed ? "bg-destructive/5 [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_35%,transparent)]" : dbSucceeded ? "bg-[#297a3a]/8 [box-shadow:inset_0_0_0_1px_rgba(41,122,58,0.3)] dark:bg-[#3dd68c]/10 dark:[box-shadow:inset_0_0_0_1px_rgba(61,214,140,0.3)]" : "bg-card [box-shadow:var(--geist-shadow-subtle-2)]")}>
                <div className="flex items-start justify-between gap-4">
                  <div className="flex min-w-0 items-start gap-3">
                    <IconMorph
                      activeKey={dbFailed ? "failed" : dbSucceeded ? "success" : dbRunning ? "running" : "pending"}
                      className="h-4 w-4"
                      items={[
                        { key: "failed", icon: <WarningIcon className="h-4 w-4 shrink-0 text-destructive" /> },
                        { key: "success", icon: <CheckCircleIcon className="h-4 w-4 shrink-0 text-[var(--ink-terminal)]" /> },
                        { key: "running", icon: <SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0 text-foreground" /> },
                        { key: "pending", icon: <DatabaseIcon className="h-4 w-4 shrink-0 text-muted-foreground" /> },
                      ]}
                    />
                    <div className="min-w-0"><p className="text-sm font-[450]">{dbJob.step}</p><p className="mt-1 font-mono text-xs text-muted-foreground">{dbJob.sourceType || translateText("未识别")} → {dbJob.targetType || dbCfg.type}</p></div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2"><Badge variant={dbFailed ? "destructive" : dbSucceeded ? "success" : dbRunning ? "secondary" : "outline"}>{dbFailed ? translateText("已失败") : dbSucceeded ? translateText("已完成") : dbRunning ? translateText("执行中") : translateText("等待中")}</Badge><span className="font-mono text-xs tabular-nums">{dbJob.progress}%</span></div>
                </div>
                <Progress value={dbJob.progress} className="mt-3 h-2" indicatorClassName={dbFailed ? "bg-destructive" : undefined} />
                <div className="mt-2 space-y-2 text-xs text-muted-foreground"><p className="[text-wrap:pretty]">{dbJob.detail || dbJob.error || dbJob.message || translateText("数据库迁移切换正在执行，请不要重复提交。")}</p><div className="flex flex-wrap gap-x-4 gap-y-1 tabular-nums"><span>{translateText("耗时：")}{dbElapsed}</span>{dbRunning && <span>{translateText("最后进度更新：")}{dbUpdatedAgo}{translateText("前")}</span>}</div></div>
              </div>
            )}
            <div className="flex flex-col gap-2 sm:flex-row sm:justify-end" data-hit-gap-row="md">
              <Button variant="outline" className="gap-2" onClick={() => { setTestedDbKey(""); setDbValErr(""); testDbMutation.mutate(dbCfg); }} disabled={testDbMutation.isPending || dbRunning || !!dbStatus?.blockedReason}>
                <IconMorph
                  activeKey={testDbMutation.isPending ? "testing" : isDbTested ? "tested" : "idle"}
                  className="h-4 w-4"
                  items={[
                    { key: "testing", icon: <SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" /> },
                    { key: "tested", icon: <CheckCircleIcon className="h-4 w-4 shrink-0 text-[var(--ink-terminal)]" /> },
                    { key: "idle", icon: <ShieldCheckIcon className="h-4 w-4 shrink-0" /> },
                  ]}
                />
                <span>{testDbMutation.isPending ? translateText("验证中...") : translateText("验证连接与权限")}</span>
              </Button>
              <Button className="gap-2" onClick={openDbConfirm} disabled={!isDbTested || dbRunning || startDbMutation.isPending || !!dbStatus?.blockedReason}>
                <IconSwitch active={startDbMutation.isPending} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<ArrowRightIcon className="h-4 w-4 shrink-0" />} />
                <span>{translateText("开始迁移切换")}</span>
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>
      <ConfirmActionDialog open={showImportConfirm} onOpenChange={setShowImportConfirm} title={translateText("确认恢复备份")} alertTitle={hasExistingData ? translateText("将执行增量恢复") : translateText("将执行完整恢复")} alertDesc={hasExistingData ? translateText("当前面板已有数据会被保留，备份内数据会增量追加；重复数据会尽量复用现有记录。") : translateText("当前面板没有业务数据，恢复后会保留当前管理员账户，并以备份数据作为当前面板数据。")} cancelDisabled={importBackupMutation.isPending} confirmDisabled={importBackupMutation.isPending} confirmLabel={importBackupMutation.isPending ? translateText("正在恢复...") : translateText("确认恢复")} onConfirm={confirmImport} />
      <ConfirmActionDialog open={showDbConfirm} onOpenChange={setShowDbConfirm} title={translateText("确认切换数据库")} alertTitle={translateText("请确认目标数据库为空库")} alertDesc={translateText("迁移会保留当前数据 ID；如果目标数据库已有业务数据，后端会阻止切换以避免覆盖或混合数据。")} body={<div className="divide-y divide-border border-y border-border text-sm"><div className="flex items-center justify-between gap-3 py-2.5"><span className="text-muted-foreground">{translateText("当前数据库")}</span><code className="font-mono tabular-nums">{dbStatus?.currentType || "-"}</code></div><div className="flex items-center justify-between gap-3 py-2.5"><span className="text-muted-foreground">{translateText("目标数据库")}</span><code className="font-mono tabular-nums">{dbCfg.type}</code></div></div>} cancelDisabled={startDbMutation.isPending} confirmDisabled={startDbMutation.isPending || !isDbTested} confirmLabel={translateText("确认切换")} onConfirm={() => startDbMutation.mutate({ target: dbCfg, confirmed: true })} />
    </div>
  );
}
