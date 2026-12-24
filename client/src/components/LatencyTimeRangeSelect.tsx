import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { cn } from "@/lib/utils";
import { t } from "@/i18n";

export type LatencyTimeRangeHours = 720 | 336 | 168 | 72 | 24 | 12 | 6 | 3 | 1 | 0.5;
export const DEFAULT_LATENCY_TIME_RANGE_HOURS: LatencyTimeRangeHours = 24;
export const LATENCY_TIME_RANGE_OPTIONS: Array<{ value: string; hours: LatencyTimeRangeHours; label: string }> = ([[720, "30D"], [336, "14D"], [168, "7D"], [72, "3D"], [24, "24H"], [12, "12H"], [6, "6H"], [3, "3H"], [1, "1H"], [0.5, "0.5H"]] as const).map(([hours, label]) => ({ value: String(hours), hours, label }));
export const latencyHistoryPollingInterval = (hours: number, open: boolean, recentInterval: number | false) => (!open ? false : hours > 24 ? 5 * 60_000 : recentInterval);
export const latencyTimeRangeLabel = (hours: number) => LATENCY_TIME_RANGE_OPTIONS.find((item) => item.hours === hours)?.label || `${hours}H`;

export function LatencyTimeRangeSelect({ value, onChange, className, daySelected = false }: { value: LatencyTimeRangeHours; onChange: (value: LatencyTimeRangeHours) => void; className?: string; daySelected?: boolean }) {
  return <Select value={daySelected ? "day" : String(value)} onValueChange={(next) => { const opt = LATENCY_TIME_RANGE_OPTIONS.find((i) => i.value === next); if (opt) onChange(opt.hours); }}>
    <SelectTrigger className={cn("h-8 w-24 shrink-0 font-mono text-xs tabular-nums", className)}><SelectValue /></SelectTrigger>
    <SelectContent align="end">{daySelected && <SelectItem value="day" disabled>{t("按天")}</SelectItem>}{LATENCY_TIME_RANGE_OPTIONS.map((o) => <SelectItem key={o.value} value={o.value} className="font-mono tabular-nums">{o.label}</SelectItem>)}</SelectContent>
  </Select>;
}
