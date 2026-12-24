import type { ReactNode } from "react";
import { CaretRightIcon } from "@phosphor-icons/react";
import { t } from "@/i18n";
import { LatencyRating } from "./LatencyRating";
import { Badge } from "./ui/badge";
import { Dialog, DialogTrigger, DialogContent, DialogHeader, DialogTitle, DialogDescription } from "./ui/dialog";
import { Popover, PopoverContent, PopoverTrigger } from "./ui/popover";

export type TunnelLatencyItem = { key: string; label: string; latencyMs: number | null; isTimeout: boolean };

function SummaryDetails({ label, trigger, children }: { label: string; trigger: ReactNode; children: ReactNode }) {
  return <Popover>
    <PopoverTrigger asChild>{trigger}</PopoverTrigger>
    <PopoverContent align="end" sideOffset={8} collisionPadding={12} aria-label={label} className="action-menu-content z-50 w-80 max-w-[calc(100vw-1.5rem)] max-h-[min(24rem,var(--available-height))] overflow-y-auto rounded-[12px] bg-clip-padding p-3 text-popover-foreground [box-shadow:var(--geist-shadow-elevated)]">
      <p className="geist-eyebrow mb-2 text-muted-foreground">{label}</p>{children}
    </PopoverContent>
  </Popover>;
}

export function TunnelCardRoute({ summary, name, mode, children }: { summary: string; name: string; mode: string; children: ReactNode }) {
  return <Dialog>
    <DialogTrigger asChild><button type="button" aria-label={t("链路详情")} className="pearl-button flex h-9 w-full min-w-0 items-center gap-2 rounded-[4px] border border-border bg-background bg-clip-padding px-3 text-left font-mono text-xs hover:bg-muted/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30"><span className="min-w-0 flex-1 truncate text-foreground">{summary}</span><Badge variant="outline" className="shrink-0">{mode}</Badge><CaretRightIcon className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" /></button></DialogTrigger>
    <DialogContent><DialogHeader><DialogTitle>{t("链路详情")}</DialogTitle><DialogDescription>{name} · {mode}</DialogDescription></DialogHeader>{children}</DialogContent>
  </Dialog>;
}

export function TunnelCardLatency({ items }: { items: TunnelLatencyItem[] }) {
  const total = items.find((i) => i.key === "total"), details = items.filter((i) => i.key !== "total");
  const timeouts = details.filter((i) => i.isTimeout).length, summary = total ?? (details.length === 1 ? details[0] : undefined);
  const values = details.filter((i) => !i.isTimeout && typeof i.latencyMs === "number" && Number.isFinite(i.latencyMs) && i.latencyMs >= 0).map((i) => i.latencyMs as number);
  return <div data-tunnel-card-latency="" className="flex min-h-8 min-w-0 items-center justify-between gap-2 text-xs">
    <span className="shrink-0 text-muted-foreground">{t("延迟")}</span>
    <div className="flex min-w-0 items-center gap-2">
      {!summary && values.length > 0
        ? <span className="shrink-0 font-mono tabular-nums">{Math.min(...values)}{Math.min(...values) !== Math.max(...values) ? `–${Math.max(...values)}` : ""}ms</span>
        : <LatencyRating latencyMs={summary?.latencyMs} isTimeout={summary?.isTimeout || (!summary && details.length > 0 && timeouts === details.length)} emptyText={t("未测试")} timeoutText={t("超时")} icon="none" className="shrink-0" />}
      {details.length > 0 && <SummaryDetails label={t("延迟明细")} trigger={<button type="button" aria-label={t("延迟明细")} className="pearl-button inline-flex h-8 min-h-8 shrink-0 items-center gap-1 rounded-[4px] bg-card bg-clip-padding px-2 font-mono text-[11px] tabular-nums text-muted-foreground [box-shadow:var(--geist-shadow-subtle-2)] hover:bg-muted/70 hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30">{timeouts > 0 && <span role="img" aria-label={t("{0} 项超时", [timeouts])} className="size-2 rounded-full bg-destructive" />}{t("{0} 条明细", [details.length])}<CaretRightIcon className="h-3 w-3" aria-hidden="true" /></button>}><TunnelLatencyDetails items={items} /></SummaryDetails>}
    </div>
  </div>;
}

export function TunnelLatencyDetails({ items }: { items: TunnelLatencyItem[] }) {
  return <div className="space-y-2">{items.map((item) => <div key={item.key} className="flex items-start justify-between gap-3 text-xs"><span className="min-w-0 break-words text-muted-foreground">{item.label}</span><LatencyRating latencyMs={item.latencyMs} isTimeout={item.isTimeout} icon="none" timeoutText={t("超时")} className="shrink-0" /></div>)}</div>;
}
