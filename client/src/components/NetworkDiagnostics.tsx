import { useEffect, useRef, useState } from "react";
import { trpc } from "@/lib/trpc";
import { getFormatLocale, t } from "@/i18n";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { IconSwitch } from "@/components/ui/icon-switch";
import { CheckIcon, CopyIcon, PulseIcon, SpinnerGapIcon } from "@phosphor-icons/react";
import { copyTextToClipboard } from "@/lib/clipboard";
import { toast } from "@/lib/localizedToast";

export default function NetworkDiagnostics({ hostId }: { hostId: number }) {
  const report = trpc.lookingGlass.diagnose.useQuery({ hostId }, { enabled: false, retry: false });
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<number | null>(null);
  useEffect(() => () => { if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current); }, []);
  const copyReport = async () => {
    if (!report.data) return;
    if (await copyTextToClipboard(JSON.stringify(report.data, null, 2))) {
      setCopied(true);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => setCopied(false), 1800);
      toast.success(t("已复制"));
    } else {
      toast.error(t("复制失败"));
    }
  };
  return <Card><CardHeader className="flex-row items-center justify-between gap-2"><CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]"><PulseIcon className="size-4 text-foreground" />{t("网络配置体检")}</CardTitle><Button variant="outline" size="sm" disabled={!hostId || report.isFetching} onClick={() => void report.refetch()}><IconSwitch active={report.isFetching} activeIcon={<SpinnerGapIcon className={`size-3.5 ${report.isFetching ? "justforward-icon-spin" : ""}`} />} inactiveIcon={<PulseIcon className="size-3.5" />} />{report.isFetching ? t("检查中") : t("开始检查")}</Button></CardHeader>
    {(report.error || report.data) && <CardContent className="space-y-3">
      {report.error && <p role="alert" className="text-sm text-destructive">{report.error.message}</p>}
      {report.data && <><div className="grid gap-2 sm:grid-cols-2">{report.data.checks.map((item) => <div key={item.name} className="rounded-[4px] border border-border bg-secondary/45 bg-clip-padding p-3"><p className="flex items-center gap-2 text-[13px] font-[450]"><span className={`size-2 shrink-0 rounded-full ${item.status === "ok" ? "bg-[#297a3a] dark:bg-[#3dd68c]" : item.status === "error" ? "bg-destructive" : item.status === "warning" ? "bg-foreground/60" : "bg-muted-foreground/45"}`} />{t(item.name)}</p><p className="mt-1 text-xs text-muted-foreground">{t(item.messageTemplate || item.message, item.messageArgs)}</p></div>)}</div>
        <div className="flex flex-wrap items-center justify-between gap-2"><span className="font-mono text-[11px] tabular-nums text-muted-foreground">{report.data.resourceName} · {new Date(report.data.sampledAt).toLocaleString(getFormatLocale())}</span><Button size="sm" variant="outline" onClick={() => void copyReport()}><IconSwitch active={copied} activeIcon={<CheckIcon className="size-3.5 text-[var(--ink-terminal)]" />} inactiveIcon={<CopyIcon className="size-3.5" />} />{t("复制排查报告")}</Button></div></>}
    </CardContent>}
  </Card>;
}
