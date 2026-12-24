import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { useMotionEnabled } from "@/components/MotionPolicy";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";

export type HistoryDayOption = { date: string; health: "good" | "warning" | "bad" | "none"; label: string; partial?: boolean; tooltip: ReactNode; trend?: ReactNode };

const healthClasses = {
  good: "bg-[#297a3a]/20 text-[var(--ink-terminal)] hover:bg-[#297a3a]/30 dark:bg-[#3dd68c]/20 dark:hover:bg-[#3dd68c]/30",
  warning: "bg-foreground/15 text-foreground hover:bg-foreground/25",
  bad: "bg-destructive/20 text-destructive hover:bg-destructive/30",
  none: "bg-secondary text-muted-foreground hover:bg-secondary/80",
};
const partialStyle = { backgroundImage: "repeating-linear-gradient(135deg, transparent, transparent 5px, var(--color-border) 5px, var(--color-border) 6px)" };

export function HistoryDaySelector({ items, selectedDay, onSelect, ariaLabel }: { items: HistoryDayOption[]; selectedDay: string | null; onSelect: (date: string) => void; ariaLabel: string }) {
  const motionEnabled = useMotionEnabled(), selected = items.find((i) => i.date === selectedDay), fadeCls = motionEnabled ? "transition-opacity duration-150" : "transition-none";
  const renderLabel = (item: HistoryDayOption) => <span className="flex min-w-0 flex-1 items-center gap-2"><span aria-hidden="true" className={cn("h-3 w-3 shrink-0 rounded-[4px]", healthClasses[item.health])} style={item.partial ? partialStyle : undefined} /><span className="tabular-nums">{item.date}</span><span className="ml-auto truncate text-xs text-muted-foreground">{item.label}</span></span>;
  return <div className="min-w-0 w-full" data-history-day-selector="true">
    <div className="sm:hidden" data-history-day-mobile="true">
      <Select value={selected?.date || ""} onValueChange={onSelect}>
        <SelectTrigger aria-label={ariaLabel} className="h-9 text-xs [&>span]:flex-1"><SelectValue placeholder={ariaLabel}>{selected ? renderLabel(selected) : undefined}</SelectValue></SelectTrigger>
        <SelectContent className="max-h-[min(24rem,var(--available-height))]">{items.map((item) => <SelectItem key={item.date} value={item.date} textValue={item.date} className="min-h-10">{renderLabel(item)}</SelectItem>)}</SelectContent>
      </Select>
    </div>
    <div role="group" aria-label={ariaLabel} data-history-day-strip="true" className="hidden w-full min-w-0 gap-1 rounded-[8px] bg-secondary/70 p-1 sm:flex">
      {items.map((item) => <Tooltip key={item.date}><TooltipTrigger asChild>
        <button type="button" data-history-day={item.date} data-health={item.health} data-partial={item.partial || false} aria-label={`${item.date} ${item.label}`} aria-pressed={selectedDay === item.date} onClick={() => onSelect(item.date)} className={cn("group/day relative h-8 min-w-0 flex-1 rounded-[4px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset active:scale-[0.98] [@media(pointer:coarse)]:h-11", motionEnabled ? "transition-[background-color,color,transform] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none" : "transition-none", healthClasses[item.health], selectedDay === item.date && "ring-2 ring-primary ring-inset")} style={item.partial ? partialStyle : undefined}>
          {item.trend && <span aria-hidden="true" data-history-trend-preview="true" className={cn("pointer-events-none absolute inset-0 overflow-hidden rounded-[4px] opacity-0 group-hover/day:opacity-100 group-focus-visible/day:opacity-100", fadeCls)}>{item.trend}{item.partial && <span className="absolute inset-0" style={partialStyle} />}</span>}
          <span aria-hidden="true" className={cn("pointer-events-none absolute left-1/2 top-1/2 z-20 block w-fit -translate-x-1/2 -translate-y-1/2 rounded-[2px] bg-popover/90 px-1 whitespace-nowrap font-mono text-[11px] font-medium tabular-nums text-popover-foreground [box-shadow:var(--geist-shadow-subtle-2)] opacity-0 group-hover/day:opacity-100 group-focus-visible/day:opacity-100", fadeCls)}>{item.date.slice(5).replace("-", "/")}</span>
        </button>
      </TooltipTrigger><TooltipContent side="top" className="max-w-80 space-y-1">{item.tooltip}</TooltipContent></Tooltip>)}
    </div>
  </div>;
}
