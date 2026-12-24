import { getFormatLocale, t as translateText } from "@/i18n";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { IconSwitch } from "@/components/ui/icon-switch";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import DataSectionLoading from "@/components/DataSectionLoading";
import { pollingInterval } from "@/lib/polling";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { downloadTextFile } from "@/lib/fileDownload";
import { ArrowsClockwiseIcon, DownloadSimpleIcon, FileTextIcon, SpinnerGapIcon, TrashIcon } from "@phosphor-icons/react";
import { useRef, useState } from "react";
import { toast } from "@/lib/localizedToast";

type PanelLogLevel = "all" | "info" | "warn" | "error" | "log";
type PanelLogSummary = Record<PanelLogLevel, number>;
const EMPTY_SUMMARY: PanelLogSummary = { all: 0, info: 0, warn: 0, error: 0, log: 0 };
const LEVEL_CLS: Record<string, string> = { error: "text-destructive", warn: "text-foreground", info: "text-[var(--ink-terminal)]" };
const normSummary = (s?: Partial<PanelLogSummary> | null): PanelLogSummary => ({ all: Number(s?.all) || 0, info: Number(s?.info) || 0, warn: Number(s?.warn) || 0, error: Number(s?.error) || 0, log: Number(s?.log) || 0 });

export default function PanelLogsSection() {
  const [level, setLevel] = useState<PanelLogLevel>("all"), summaryRef = useRef<PanelLogSummary>(EMPTY_SUMMARY);
  const { data: panelLogs, isLoading, isFetching, refetch } = trpc.system.panelLogs.useQuery({ level, all: true }, { placeholderData: (p) => p, refetchInterval: adaptivePollingInterval(pollingInterval("log")), refetchIntervalInBackground: false });
  const exportMut = trpc.system.exportPanelLogs.useMutation({
    onSuccess: (d) => { try { downloadTextFile(d.filename, d.content, d.mimeType || "text/plain;charset=utf-8"); toast.success(translateText("已导出 {0} 条日志", [d.count])); } catch (e) { toast.error(e instanceof Error ? e.message : translateText("日志已生成，但浏览器保存文件失败")); } },
    onError: (e) => toast.error(e.message || translateText("导出日志失败")),
  });
  const clearMut = trpc.system.clearPanelLogs.useMutation({ onSuccess: async () => { toast.success(translateText("日志已清空")); await refetch(); }, onError: (e) => toast.error(e.message || translateText("清空日志失败")) });

  const entries = panelLogs?.logs || [];
  if (panelLogs?.summary) summaryRef.current = normSummary(panelLogs.summary as Partial<PanelLogSummary>);
  const s = summaryRef.current;
  const tabs = [{ value: "all", label: translateText("全部"), count: s.all }, { value: "info", label: "Info", count: s.info }, { value: "warn", label: "Warn", count: s.warn }, { value: "error", label: "Error", count: s.error }, { value: "log", label: "Log", count: s.log }] as const;

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]"><FileTextIcon className="h-4 w-4 shrink-0 text-foreground" />{translateText("面板日志")}</CardTitle>
            <div className="flex flex-wrap items-center gap-2" data-hit-gap-row="md">
              <Button variant="outline" size="sm" className="gap-2" onClick={() => exportMut.mutate({ level })} disabled={exportMut.isPending}>
                <IconSwitch active={exportMut.isPending} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<DownloadSimpleIcon className="h-4 w-4 shrink-0" />} />
                <span>{translateText("导出日志")}</span>
              </Button>
              <Button variant="outline" size="sm" className="gap-2" onClick={() => refetch()} disabled={isFetching}>
                <IconSwitch active={isFetching && !isLoading} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<ArrowsClockwiseIcon className="h-4 w-4 shrink-0" />} />
                <span>{translateText("刷新")}</span>
              </Button>
              <Button variant="destructive" size="sm" className="gap-2" onClick={() => clearMut.mutate()} disabled={clearMut.isPending}>
                <IconSwitch active={clearMut.isPending} className="h-4 w-4" activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<TrashIcon className="h-4 w-4 shrink-0" />} />
                <span>{translateText("清空日志")}</span>
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <Tabs value={level} onValueChange={(v) => setLevel(v as PanelLogLevel)}>
            <TabsList className="grid h-auto w-full grid-cols-2 gap-1 rounded-[8px] bg-secondary p-1 sm:grid-cols-5" data-hit-gap-row="sm">
              {tabs.map((tab) => (
                <TabsTrigger key={tab.value} value={tab.value} className="min-h-8 min-w-0 gap-2 text-xs [@media(pointer:coarse)]:min-h-11">
                  <span>{tab.label}</span>
                  <span className="rounded-[2px] bg-card/80 px-2 py-0 font-mono text-[10px] leading-4 tabular-nums [text-box:trim-both_cap_alphabetic] text-muted-foreground">{tab.count}</span>
                </TabsTrigger>
              ))}
            </TabsList>
          </Tabs>
          {isLoading ? <DataSectionLoading label={translateText("正在加载面板日志")} minHeight="h-[28rem] max-h-[65vh]" /> : (
            <div className="h-[28rem] max-h-[65vh] overflow-y-auto overflow-x-hidden rounded-[4px] border-0 bg-secondary/45 bg-clip-padding p-3 font-mono text-xs leading-relaxed [box-shadow:var(--geist-shadow-subtle-2)]">
              {entries.length === 0 ? <div className="flex h-full items-center justify-center text-muted-foreground">{translateText("暂无日志")}</div> : (
                <div className="space-y-1">
                  {entries.map((entry: any) => (
                    <div key={entry.id} className="grid gap-2 [content-visibility:auto] [contain-intrinsic-size:auto_24px] sm:grid-cols-[152px_56px_1fr]">
                      <time className="tabular-nums text-muted-foreground">{new Date(entry.createdAt).toLocaleString(getFormatLocale())}</time>
                      <span className={LEVEL_CLS[entry.level] ?? "text-muted-foreground"}>{String(entry.level).toUpperCase()}</span>
                      <span className="whitespace-pre-wrap break-words text-foreground/90">{entry.message}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
          <div className="flex items-center justify-between font-mono text-[11px] tabular-nums text-muted-foreground"><span>{translateText("共 {0} 条日志", [panelLogs?.total ?? entries.length])}{isFetching && !isLoading ? translateText("，正在刷新") : ""}</span></div>
        </CardContent>
      </Card>
    </div>
  );
}
