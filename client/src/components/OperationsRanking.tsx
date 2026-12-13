import { t } from "@/i18n";
import { Card, CardHeader, CardTitle, CardContent } from "./ui/card";
import { Button } from "./ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "./ui/dialog";
import { ArrowUpRightIcon } from "@phosphor-icons/react";

const BYTE_UNITS = ["B", "KiB", "MiB", "GiB", "TiB"];
export function operationsBytes(value: unknown) {
  let bytes = Number(value) || 0, unit = 0;
  while (bytes >= 1024 && unit < 4) { bytes /= 1024; unit++; }
  return `${bytes.toFixed(unit ? 2 : 0)} ${BYTE_UNITS[unit]}`;
}

type RankingRow = { id: string | number; name?: string | null; bytesIn: number | string; bytesOut: number | string };
const PREVIEW_COUNT = 5, RANKING_COUNT = 10;

function RankingEntries({ rows, max, ruleLabels }: { rows: RankingRow[]; max: number; ruleLabels: boolean }) {
  return <ol className="space-y-3">{rows.map((row, index) => {
    const label = row.name?.trim() || (ruleLabels ? t("规则 #{0}", [row.id]) : `#${row.id}`);
    const total = Number(row.bytesIn) + Number(row.bytesOut), percent = Math.max(0, Math.min(100, (100 * total) / max));
    return <li key={row.id} className="min-w-0 space-y-1.5">
      <div className="flex items-center justify-between gap-3 text-sm">
        <span className="flex min-w-0 items-center gap-2"><span className="shrink-0 text-muted-foreground">{index + 1}</span><span className="truncate" title={ruleLabels ? `${label} · #${row.id}` : label}>{label}</span></span>
        <span className="shrink-0 tabular-nums">{operationsBytes(total)}</span>
      </div>
      <div className="h-1 overflow-hidden rounded-full bg-muted"><div className="h-full w-full rounded-full bg-primary/65 will-change-transform transition-transform duration-300 ease-out" style={{ transform: `translateX(-${100 - percent}%)` }} /></div>
    </li>;
  })}</ol>;
}

export default function OperationsRanking({ title, rows, ruleLabels = false }: { title: string; rows: RankingRow[]; ruleLabels?: boolean }) {
  const rankedRows = rows.slice(0, RANKING_COUNT), max = Math.max(1, ...rankedRows.map((row) => Number(row.bytesIn) + Number(row.bytesOut)));
  return <Dialog>
    <Card className="min-w-0 self-start">
      <CardHeader className="flex-row items-center justify-between gap-2 space-y-0 pb-4">
        <CardTitle className="min-w-0 text-base">{title}</CardTitle>
        {rankedRows.length > PREVIEW_COUNT && <DialogTrigger asChild><Button variant="ghost" size="sm" className="h-7 shrink-0 gap-1 px-2 text-xs text-muted-foreground" aria-label={`${title} · ${t("更多")}`}>{t("更多")}<ArrowUpRightIcon className="size-3.5" /></Button></DialogTrigger>}
      </CardHeader>
      <CardContent>{!rankedRows.length ? <p className="text-sm text-muted-foreground">{t("暂无数据")}</p> : <RankingEntries rows={rankedRows.slice(0, PREVIEW_COUNT)} max={max} ruleLabels={ruleLabels} />}</CardContent>
    </Card>
    <DialogContent className="sm:max-w-xl">
      <DialogHeader><DialogTitle>{title}</DialogTitle><DialogDescription>{t("按所选时间范围内的流量排序，展示前 {0} 项。", [rankedRows.length])}</DialogDescription></DialogHeader>
      <RankingEntries rows={rankedRows} max={max} ruleLabels={ruleLabels} />
    </DialogContent>
  </Dialog>;
}
