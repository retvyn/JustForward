import { DatePicker } from "@cloudflare/kumo/components/date-picker";
import { CalendarBlankIcon } from "@phosphor-icons/react";
import { useMemo, useState } from "react";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { getFormatLocale, t as translateText } from "@/i18n";
import { cn } from "@/lib/utils";

const pad = (v: number) => String(v).padStart(2, "0");

export function formatDateInputValue(value: unknown) {
  if (!value) return "";
  const d = value instanceof Date ? value : new Date(String(value));
  return Number.isFinite(d.getTime()) && d.getTime() > 0 ? `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}` : "";
}

export function parseDateInputValue(value: string) {
  const m = /^(\d{4})-(\d{1,2})-(\d{1,2})/.exec(String(value || "").trim());
  if (!m) return null;
  const [y, mo, day] = [+m[1], +m[2], +m[3]], d = new Date(y, mo - 1, day, 0, 0, 0, 0);
  return d.getFullYear() === y && d.getMonth() === mo - 1 && d.getDate() === day ? d : null;
}

const formatPickerLabel = (value: string) => { const d = parseDateInputValue(value); return d ? translateText("{0}年{1}月{2}日", [d.getFullYear(), pad(d.getMonth() + 1), pad(d.getDate())]) : ""; };

type DatePickerInputProps = { id?: string; value: string; onChange: (value: string) => void; align?: "start" | "end"; className?: string; placeholder?: string; min?: string; max?: string; allowClear?: boolean };

export default function DatePickerInput({ id, value, onChange, align = "start", className, placeholder = translateText("年/月/日"), min, max, allowClear = true }: DatePickerInputProps) {
  const selected = useMemo(() => parseDateInputValue(value), [value]), minDate = useMemo(() => (min ? parseDateInputValue(min) : null), [min]), maxDate = useMemo(() => (max ? parseDateInputValue(max) : null), [max]);
  const [open, setOpen] = useState(false), [viewDate, setViewDate] = useState(() => selected || new Date());
  const disabledMatchers = useMemo(() => {
    const m: Array<{ before: Date } | { after: Date }> = [];
    if (minDate) m.push({ before: minDate });
    if (maxDate) m.push({ after: maxDate });
    return m.length ? m : undefined;
  }, [minDate, maxDate]);
  const inRange = (d: Date) => { const s = formatDateInputValue(d); return (!min || s >= min) && (!max || s <= max); };
  const commitDate = (d: Date) => { if (!inRange(d)) return; const next = new Date(d.getFullYear(), d.getMonth(), d.getDate(), 0, 0, 0, 0); onChange(formatDateInputValue(next)); setViewDate(next); setOpen(false); };
  const label = formatPickerLabel(value), formatLocale = getFormatLocale();
  return <div className={cn("relative", className)}>
    <Popover open={open} onOpenChange={(next) => { setOpen(next); if (next) setViewDate(selected || new Date()); }}>
      <PopoverTrigger asChild>
        <button id={id} type="button" data-date-picker-trigger="" aria-expanded={open} className="pearl-field flex h-8 w-full items-center justify-between gap-2 rounded-[8px] border border-input bg-card bg-clip-padding px-3 py-1 text-left text-sm text-foreground transition-[border-color,background-color,color,box-shadow] duration-150 hover:border-foreground/20 focus-visible:border-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/20">
          <span className={label ? "truncate tabular-nums text-foreground" : "truncate text-muted-foreground"}>{label || placeholder}</span><CalendarBlankIcon className="h-4 w-4 shrink-0 text-muted-foreground" />
        </button>
      </PopoverTrigger>
      <PopoverContent align={align} sideOffset={8} collisionPadding={12} className="w-fit rounded-[12px] p-2">
        <DatePicker mode="single" selected={selected ?? undefined} month={viewDate} onMonthChange={setViewDate} onChange={(d) => { if (d) commitDate(d); }} disabled={disabledMatchers} startMonth={minDate ?? undefined} endMonth={maxDate ?? undefined} weekStartsOn={1} formatters={{ formatCaption: (d) => d.toLocaleDateString(formatLocale, { year: "numeric", month: "long" }), formatWeekdayName: (d) => d.toLocaleDateString(formatLocale, { weekday: "short" }) }} />
        <div data-hit-gap-row="md" className={`mt-2 grid gap-2 border-t border-border pt-2 ${allowClear ? "grid-cols-2" : "grid-cols-1"}`}>
          <Button type="button" size="sm" variant="outline" disabled={!inRange(new Date())} className="h-8 rounded-[4px]" onClick={() => commitDate(new Date())}>{translateText("今天")}</Button>
          {allowClear && <Button type="button" size="sm" variant="outline" className="h-8 rounded-[4px] text-muted-foreground" onClick={() => { onChange(""); setOpen(false); }}>{translateText("清除")}</Button>}
        </div>
      </PopoverContent>
    </Popover>
  </div>;
}
