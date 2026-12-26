import { t as translateText } from "@/i18n";
import { translateErrorNotificationText } from "@/i18n/messages";
import { Button, type ButtonProps, Card, CardContent, DialogFooter, IconSwitch, Input, Label, Switch, TableHead, TableHeader, TableRow, Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui";
import { copyTextToClipboard } from "@/lib/clipboard";
import { toast } from "@/lib/localizedToast";
import { cn, lsGet, lsSet } from "@/lib/utils";
export { lsGet, lsSet };
import type { ForwardType } from "@shared/forwardTypes";
import type { TableColumn } from "@shared/tableLayout";
import { CaretDownIcon, CaretUpIcon, GridFourIcon, ListBulletsIcon, MagnifyingGlassIcon, SlidersHorizontalIcon, SpinnerGapIcon, WarningCircleIcon, XCircleIcon } from "@phosphor-icons/react";
import { useCallback, useEffect, useRef, useState, type CSSProperties, type ElementType, type PointerEvent, type ReactNode } from "react";

export const CHART_AXIS = { tick: { fontSize: 10, fill: "var(--muted-foreground)", fontFamily: "var(--font-mono)" }, axisLine: { stroke: "var(--border)" }, tickLine: false } as const;
export const CHART_TIP_STYLE: CSSProperties = { backgroundColor: "var(--popover)", backgroundClip: "padding-box", border: "none", borderRadius: "8px", boxShadow: "var(--geist-shadow-elevated)", color: "var(--popover-foreground)", fontSize: "12px", fontFamily: "var(--font-mono)", fontVariantNumeric: "tabular-nums" };
export type HostViewMode = "card" | "table";
export const readStoredViewMode = (key: string): HostViewMode => (lsGet(key) === "table" ? "table" : "card");

export const PageHeader = ({ title, meta, actions, className }: { title: ReactNode; meta?: ReactNode; actions?: ReactNode; className?: string }) => (
  <div className={cn("pearl-page-header flex flex-col justify-between gap-3 sm:flex-row sm:items-end", className)}>
    <div className="min-w-0"><h1 className="font-heading text-[22px] font-[450] tracking-[-0.03em] text-balance text-foreground sm:text-2xl">{title}</h1>{meta}</div>
    {actions}
  </div>
);
export const WithTip = ({ tip, children, side = "top", hidden, contentClassName, wrapperClassName }: { tip?: ReactNode; children: ReactNode; side?: "top" | "bottom" | "left" | "right"; hidden?: boolean; contentClassName?: string; wrapperClassName?: string }) =>
  tip ? <Tooltip><TooltipTrigger asChild>{wrapperClassName ? <span className={wrapperClassName}>{children}</span> : children}</TooltipTrigger><TooltipContent side={side} hidden={hidden} className={contentClassName}>{tip}</TooltipContent></Tooltip> : <>{children}</>;
export const Field = ({ label, htmlFor, extra, hint, className, labelClassName, children }: { label: ReactNode; htmlFor?: string; extra?: ReactNode; hint?: ReactNode; className?: string; labelClassName?: string; children: ReactNode }) => (
  <div className={cn("space-y-2", className)}>
    {extra ? <div className="flex min-h-5 items-center justify-between gap-2"><Label htmlFor={htmlFor} className={labelClassName}>{label}</Label>{extra}</div> : <Label htmlFor={htmlFor} className={labelClassName}>{label}</Label>}
    {children}{hint}
  </div>
);
export const SwitchRow = ({ label, description, checked, onCheckedChange, disabled, className }: { label: ReactNode; description?: ReactNode; checked: boolean; onCheckedChange: (checked: boolean) => void; disabled?: boolean; className?: string }) => (
  <div className={cn("flex items-center justify-between gap-3 rounded-[8px] border border-border bg-secondary/45 bg-clip-padding px-3 py-2", className)}>
    <div className="min-w-0 space-y-0.5"><div className="text-sm font-medium text-foreground">{label}</div>{description && <div className="text-xs text-pretty text-muted-foreground">{description}</div>}</div>
    <Switch checked={checked} onCheckedChange={onCheckedChange} disabled={disabled} />
  </div>
);
export const DialogActions = ({ onCancel, onSubmit, cancelLabel = translateText("取消"), submitLabel, pending = false, submitIcon, submitDisabled, cancelDisabled, submitVariant, extra, className }: {
  onCancel: () => void; onSubmit: () => void; cancelLabel?: ReactNode; submitLabel: ReactNode; pending?: boolean; submitIcon?: ReactNode; submitDisabled?: boolean; cancelDisabled?: boolean; submitVariant?: ButtonProps["variant"]; extra?: ReactNode; className?: string;
}) => (
  <DialogFooter data-hit-gap-row="md" className={cn("shrink-0 gap-2", className)}>
    {extra}<Button type="button" variant="outline" onClick={onCancel} disabled={cancelDisabled}>{cancelLabel}</Button>
    {submitIcon ? <SpinButton type="button" variant={submitVariant} pending={pending} icon={submitIcon} onClick={onSubmit} disabled={submitDisabled ?? pending}>{submitLabel}</SpinButton>
      : <Button type="button" variant={submitVariant} onClick={onSubmit} disabled={submitDisabled ?? pending}>{submitLabel}</Button>}
  </DialogFooter>
);

export function useCopyState<K extends string = string>(durationMs = 1800) {
  const [copiedKey, setCopiedKey] = useState<K | null>(null), timerRef = useRef<number | null>(null);
  useEffect(() => () => { if (timerRef.current !== null) window.clearTimeout(timerRef.current); }, []);
  const copy = useCallback(async (key: K, text: string, opts?: { success?: string; error?: string }) => {
    if (await copyTextToClipboard(text)) {
      setCopiedKey(key);
      if (opts?.success !== "") toast.success(opts?.success ?? translateText("已复制"));
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(() => { timerRef.current = null; setCopiedKey((c) => (c === key ? null : c)); }, durationMs);
      return true;
    }
    if (opts?.error !== "") toast.error(opts?.error ?? translateText("复制失败"));
    return false;
  }, [durationMs]);
  return { copiedKey, copy };
}

function ColumnResizeHandle({ column, onResize, onReset }: { column: TableColumn; onResize: (width: number) => void; onReset: () => void }) {
  const drag = useRef<{ table: HTMLTableElement; handle: HTMLSpanElement; startX: number; startWidth: number; renderedWidth: number; width: number; previous: string; pointer: number; initial: string } | null>(null);
  const variable = `--list-col-${column.id}`, clamp = (w: number) => Math.max(column.min, Math.min(column.max, Math.round(w)));
  const cancel = () => {
    const c = drag.current; if (!c) return;
    c.table.style.setProperty(variable, c.initial); c.table.style.userSelect = c.previous;
    c.handle.setAttribute("aria-valuenow", String(c.startWidth)); drag.current = null;
  };
  useEffect(() => cancel, [variable]);
  const start = (e: PointerEvent<HTMLSpanElement>) => {
    const table = e.button === 0 && !drag.current ? e.currentTarget.closest("table") : null; if (!table) return;
    e.preventDefault(); e.stopPropagation();
    const renderedWidth = e.currentTarget.closest("th")?.getBoundingClientRect().width ?? column.width;
    drag.current = { table, handle: e.currentTarget, startX: e.clientX, startWidth: column.width, renderedWidth, width: column.width, previous: table.style.userSelect, pointer: e.pointerId, initial: table.style.getPropertyValue(variable) };
    table.style.userSelect = "none"; e.currentTarget.setPointerCapture(e.pointerId);
  };
  return <span role="separator" tabIndex={0} aria-orientation="vertical" aria-label={translateText("调整{0}列宽", [translateText(column.label)])} aria-valuemin={column.min} aria-valuemax={column.max} aria-valuenow={column.width} title={translateText("拖动调整列宽，双击恢复默认")}
    className="absolute inset-y-0 right-0 z-10 flex w-3 touch-none cursor-col-resize items-center justify-center rounded-[2px] hover:bg-primary/10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-primary"
    onPointerDown={start}
    onPointerMove={(e) => { const c = drag.current; if (!c || c.pointer !== e.pointerId) return; c.width = clamp(c.renderedWidth + e.clientX - c.startX); c.table.style.setProperty(variable, `${c.width}px`); e.currentTarget.setAttribute("aria-valuenow", String(c.width)); }}
    onPointerUp={(e) => { const c = drag.current; if (!c || c.pointer !== e.pointerId) return; drag.current = null; c.table.style.userSelect = c.previous; e.currentTarget.releasePointerCapture(e.pointerId); onResize(c.width); }}
    onPointerCancel={cancel} onLostPointerCapture={cancel} onDoubleClick={onReset}
    onKeyDown={(e) => {
      if (e.key === "Home") { e.preventDefault(); onReset(); }
      if (e.key === "ArrowLeft" || e.key === "ArrowRight") { e.preventDefault(); onResize(clamp((e.currentTarget.closest("th")?.getBoundingClientRect().width ?? column.width) + (e.key === "ArrowLeft" ? -1 : 1) * (e.shiftKey ? 32 : 8))); }
    }}><span aria-hidden="true" className="h-4 w-px bg-border" /></span>;
}

export function tableLayoutStyle<T extends string>(columns: readonly TableColumn<T>[], prefix?: string | string[]): CSSProperties {
  const pre = !prefix ? [] : Array.isArray(prefix) ? prefix : [prefix];
  return { ...Object.fromEntries(columns.map((c) => [`--list-col-${c.id}`, `${c.width}px`])), width: `max(100%, calc(${[...pre, ...columns.map((c) => `var(--list-col-${c.id})`)].join(" + ")}))` } as CSSProperties;
}

export function ResizableColGroup<T extends string>({ columns, prefixClass, prefixClasses }: { columns: readonly TableColumn<T>[]; prefixClass?: string; prefixClasses?: string[] }) {
  const lastId = columns.at(-1)?.id, prefixes = prefixClasses ?? (prefixClass ? [prefixClass] : []);
  return <colgroup>{prefixes.map((cls, i) => <col key={i} className={cls} />)}{columns.map((c) => <col key={c.id} data-autofit-col={c.id} style={{ width: c.id === lastId ? undefined : `var(--list-col-${c.id})` }} />)}</colgroup>;
}

export function ResizableTableHeader<T extends string>({ columns, prefixClass, prefixHeads, rowClassName, headClassName, onResize, onReset, renderLabel }: {
  columns: readonly TableColumn<T>[]; prefixClass?: string; prefixHeads?: ReactNode; rowClassName?: string; headClassName?: string;
  onResize: (id: T, width: number) => void; onReset: (id: T) => void; renderLabel?: (col: TableColumn<T>) => ReactNode;
}) {
  return (
    <TableHeader><TableRow className={rowClassName}>
      {prefixHeads ?? (prefixClass && <TableHead className={prefixClass} />)}
      {columns.map((col) => (
        <TableHead key={col.id} data-col-id={col.id} className={cn("relative overflow-hidden whitespace-nowrap select-none", headClassName)}>
          {renderLabel ? renderLabel(col) : <span className="block truncate" title={translateText(col.label)}>{translateText(col.label)}</span>}
          <ColumnResizeHandle column={col} onResize={(w) => onResize(col.id, w)} onReset={() => onReset(col.id)} />
        </TableHead>
      ))}
    </TableRow></TableHeader>
  );
}

export function TipIconButton({ label, icon, side = "top", hidden, disabled, wrapDisabled = false, className = "h-8 w-8", ...props }: Omit<ButtonProps, "children"> & {
  label: string; icon: ReactNode; side?: "top" | "bottom" | "left" | "right"; hidden?: boolean; wrapDisabled?: boolean;
}) {
  const btn = <Button type="button" variant="ghost" size="icon" className={className} aria-label={label} disabled={disabled} {...props}>{icon}</Button>;
  return <Tooltip><TooltipTrigger asChild>{wrapDisabled && disabled ? <span className="inline-flex cursor-not-allowed">{btn}</span> : btn}</TooltipTrigger><TooltipContent side={side} hidden={hidden}>{label}</TooltipContent></Tooltip>;
}

export const SpinButton = ({ pending, icon, iconClassName = "h-4 w-4", children, className, disabled, ...props }: ButtonProps & { pending: boolean; icon: ReactNode; iconClassName?: string }) => (
  <Button className={cn("gap-2", className)} disabled={disabled} {...props}><IconSwitch active={pending} className={iconClassName} activeIcon={<SpinnerGapIcon className={cn("justforward-icon-spin shrink-0", iconClassName)} />} inactiveIcon={icon} />{children}</Button>
);

export const SearchInput = ({ value, onChange, placeholder, clearLabel, disabled, inputClassName = "h-9 pl-8 pr-9 text-xs", iconClassName = "left-3 h-3.5 w-3.5", clearBtnClassName = "right-1", wrapperClassName = "relative", ariaLabel }: {
  value: string; onChange: (v: string) => void; placeholder: string; clearLabel?: string; disabled?: boolean; inputClassName?: string; iconClassName?: string; clearBtnClassName?: string; wrapperClassName?: string; ariaLabel?: string;
}) => (
  <div className={wrapperClassName}>
    <MagnifyingGlassIcon className={cn("pointer-events-none absolute top-1/2 -translate-y-1/2 text-muted-foreground", iconClassName)} />
    <Input value={value} disabled={disabled} aria-label={ariaLabel} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} className={inputClassName} />
    {value && clearLabel && <div className={cn("absolute inset-y-0 flex items-center", clearBtnClassName)}><button type="button" data-icon-button="true" aria-label={clearLabel} disabled={disabled} onClick={() => onChange("")} className="pearl-button inline-flex h-8 w-8 items-center justify-center rounded-[4px] text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30"><XCircleIcon className="h-3.5 w-3.5" /></button></div>}
  </div>
);

export const WarningBanner = ({ text, className = "text-xs" }: { text: string; className?: string }) => (
  <div role="alert" className={cn("rounded-[8px] border border-border bg-secondary/70 bg-clip-padding px-3 py-2 text-pretty text-foreground", className)}>
    <div className="flex min-w-0 items-start gap-2"><WarningCircleIcon className="mt-0.5 h-4 w-4 shrink-0 text-foreground" /><span className="min-w-0 leading-5">{text}</span></div>
  </div>
);

export const DataSectionLoading = ({ label = translateText("数据加载中"), className, minHeight = "min-h-[180px]" }: { label?: string; className?: string; minHeight?: string }) => (
  <div className={cn("geist-card flex w-full items-center justify-center text-muted-foreground", minHeight, className)}><div className="flex items-center gap-2 font-mono text-xs"><SpinnerGapIcon aria-hidden="true" className="justforward-icon-spin h-4 w-4 text-foreground" /><span>{label}</span></div></div>
);

export const MetricReadout = ({ title, value, hint, icon: Icon, compact = false, direction }: { title: string; value: ReactNode; hint?: ReactNode; icon?: ElementType; compact?: boolean; direction?: "inbound" | "outbound" }) => (
  <div className="pearl-metric" data-compact={compact || undefined} data-direction={direction}>
    <div className="pearl-metric-heading"><p className="pearl-metric-label">{title}</p>{Icon && <span aria-hidden="true" className="pearl-metric-icon"><Icon className="h-4 w-4 shrink-0" /></span>}</div>
    <div className="pearl-metric-value tabular-nums">{value}</div>
    {hint && <div className="pearl-metric-hint tabular-nums">{hint}</div>}
  </div>
);

export const MobileFilterToggle = ({ open, onOpenChange, activeCount = 0 }: { open: boolean; onOpenChange: (open: boolean) => void; activeCount?: number }) => (
  <Button type="button" variant="outline" aria-expanded={open} className="h-8 shrink-0 gap-2 px-3 text-xs font-normal sm:hidden" onClick={() => onOpenChange(!open)}>
    <SlidersHorizontalIcon className="h-3.5 w-3.5" />{translateText("筛选")}
    {activeCount > 0 && <span className="inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-primary px-1 font-mono text-[11px] font-medium leading-none tabular-nums text-primary-foreground">{activeCount}</span>}
    <IconSwitch active={open} activeIcon={<CaretUpIcon className="h-3.5 w-3.5 text-muted-foreground" />} inactiveIcon={<CaretDownIcon className="h-3.5 w-3.5 text-muted-foreground" />} />
  </Button>
);
export const mobileFilterPanelClass = (open: boolean) => cn(open ? "grid" : "hidden", "gap-2 sm:contents");

const VIEW_OPTS = [{ value: "card", label: "卡片", icon: GridFourIcon }, { value: "table", label: "列表", icon: ListBulletsIcon }] as const;
export const HostViewSelect = ({ value, onChange, className }: { value: HostViewMode; onChange: (value: HostViewMode) => void; className?: string }) => (
  <div role="group" aria-label={translateText("视图")} data-hit-gap-row="sm" className={cn("pearl-segmented inline-flex shrink-0 items-center gap-1 rounded-[8px] bg-secondary p-1", className)}>
    {VIEW_OPTS.map((v) => {
      const active = value === v.value;
      return <Tooltip key={v.value}><TooltipTrigger asChild><button type="button" aria-label={translateText(v.label)} aria-pressed={active} onClick={() => onChange(v.value)} className={cn("relative inline-flex h-8 w-8 items-center justify-center rounded-[4px] touch-manipulation [text-box:trim-both_cap_alphabetic] transition-[transform,background-color,color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30 [@media(pointer:coarse)]:min-h-11 [@media(pointer:coarse)]:min-w-11", active ? "bg-card text-foreground shadow-[0_1px_2px_rgba(0,0,0,0.06)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]" : "text-muted-foreground hover:text-foreground")}><v.icon aria-hidden="true" className="h-4 w-4 shrink-0" /></button></TooltipTrigger><TooltipContent side="top">{translateText(v.label)}</TooltipContent></Tooltip>;
    })}
  </div>
);

export const QueryErrorCard = ({ message, onRetry }: { message: string; onRetry: () => void }) => (
  <Card role="alert" className="shadow-[inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_35%,transparent)]">
    <CardContent className="flex flex-col items-center justify-center gap-3 py-10 text-center"><p className="text-sm font-[450] text-destructive">{message}</p><Button variant="outline" size="sm" onClick={onRetry}>{translateText("重试")}</Button></CardContent>
  </Card>
);

export const EmptyStateCard = ({ icon, title, description, action }: { icon: ReactNode; title: string; description?: string; action?: ReactNode }) => (
  <Card className="border border-dashed border-border bg-background bg-clip-padding shadow-none">
    <CardContent className="flex flex-col items-center justify-center gap-3 py-12 text-center">
      <div className="text-muted-foreground">{icon}</div>
      <div className="space-y-1"><p className="text-sm font-[450] text-foreground">{title}</p>{description?.trim() ? <p className="text-xs text-muted-foreground">{description.trim()}</p> : null}</div>
      {action}
    </CardContent>
  </Card>
);

export const PortRangeFields = ({ start, end, onStart, onEnd }: { start: string; end: string; onStart: (v: string) => void; onEnd: (v: string) => void }) => (
  <div className="space-y-2">
    <div className="flex min-h-5 items-center justify-between gap-2"><Label>{translateText("端口限制")}</Label></div>
    <div className="grid grid-cols-2 gap-3">{([[translateText("起始端口"), start, onStart], [translateText("结束端口"), end, onEnd]] as const).map(([l, v, set]) => <div key={l} className="space-y-1"><Label className="text-xs text-muted-foreground">{l}</Label><Input type="number" min={1} max={65535} step={1} className="font-mono tabular-nums" placeholder={translateText("不限制（跟随入口主机）")} value={v} onChange={(e) => set(e.target.value)} /></div>)}</div>
    <div className="min-h-4">{Boolean(start.trim() && end.trim() && Number(start) > Number(end)) && <p className="text-xs text-destructive">{translateText("起始端口不能大于结束端口")}</p>}</div>
  </div>
);

export const RateMultiplierFields = ({ rate, mult, onRate, onMult }: { rate: string; mult: string; onRate: (v: string) => void; onMult: (v: string) => void }) => (
  <div className="grid grid-cols-2 gap-3">
    <div className="space-y-2"><Label>{translateText("限速 (Mbps)")}</Label><Input type="number" min={0} max={1000000} className="font-mono tabular-nums" value={rate} onChange={(e) => onRate(e.target.value)} placeholder="0" /></div>
    <div className="space-y-2"><Label>{translateText("流量倍率")}</Label><Input type="number" step="0.01" min={0.01} max={50} className="font-mono tabular-nums" value={mult} onChange={(e) => onMult(e.target.value)} placeholder="1" /></div>
  </div>
);

export function findJustForwardUnsupportedHosts(hosts: readonly any[]): Array<{ name: string; reason: string }> {
  const out: Array<{ name: string; reason: string }> = [];
  for (const h of hosts) {
    const st = (h?.forwardTools as Partial<Record<ForwardType, boolean>> | undefined)?.justforward;
    if (st === false || (st === undefined && Boolean(h?.isOnline))) out.push({ name: String(h?.name || `#${h?.id || ""}`), reason: (h?.forwardToolReasons as Partial<Record<ForwardType, string>> | undefined)?.justforward || translateText("Agent 版本过低或内核不支持（需 Linux 5.10+、BTF 与 fq 队列）") });
  }
  return out;
}

export function DeleteImpactGuard({ isLoading, isError, isFetching, errorMessage, fallbackError, onRetry, children }: { isLoading: boolean; isError: boolean; isFetching: boolean; errorMessage?: string | null; fallbackError: string; onRetry: () => void; children: ReactNode }) {
  if (isLoading) return <div className="flex items-center gap-2 py-3 text-sm text-muted-foreground"><SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" /><span>{translateText("正在检查关联规则...")}</span></div>;
  if (isError) return <div role="alert" className="space-y-3 rounded-[4px] border border-destructive/35 bg-destructive/5 bg-clip-padding p-3 text-sm text-destructive"><p className="break-words text-pretty">{translateErrorNotificationText(errorMessage || fallbackError)}</p><Button type="button" size="sm" variant="outline" disabled={isFetching} onClick={onRetry}>{translateText("重新检查")}</Button></div>;
  return <>{children}</>;
}

export function validateRateAndMultiplier(rateRaw: string, multRaw: string): { ok: true; rateLimitMbps: number; multInput: number } | { ok: false; error: string } {
  const rateLimitMbps = Math.max(0, Math.floor(Number(rateRaw || 0)));
  if (!Number.isFinite(rateLimitMbps) || rateLimitMbps > 1_000_000) return { ok: false, error: translateText("限速必须在 0-1000000 Mbps 之间") };
  const multInput = Number(multRaw);
  if (!Number.isFinite(multInput) || multInput < 0.01 || multInput > 50) return { ok: false, error: translateText("流量倍率必须在 0.01 到 50 之间") };
  return { ok: true, rateLimitMbps, multInput };
}
