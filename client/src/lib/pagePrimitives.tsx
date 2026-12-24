import { t as translateText } from "@/i18n";
import ColumnResizeHandle from "@/components/ColumnResizeHandle";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { TableColumn } from "@shared/tableLayout";
import type { CSSProperties, ReactNode } from "react";

export const lsGet = (key: string): string | null => {
  if (typeof window === "undefined") return null;
  try { return window.localStorage.getItem(key); } catch { return null; }
};
export const lsSet = (key: string, val: string) => {
  if (typeof window !== "undefined") try { window.localStorage.setItem(key, val); } catch {}
};
export const readStoredViewMode = (key: string): "card" | "table" => (lsGet(key) === "table" ? "table" : "card");

export function applyOptimisticOrder<T extends { id?: unknown }>(raw: T[], order: number[] | null): T[] {
  if (!order) return raw;
  const rank = new Map(order.map((id, idx) => [id, idx]));
  if (raw.length !== rank.size || raw.some((item) => !rank.has(Number(item.id)))) return raw;
  return [...raw].sort((a, b) => Number(rank.get(Number(a.id))) - Number(rank.get(Number(b.id))));
}

export function tableLayoutStyle<T extends string>(columns: readonly TableColumn<T>[], prefixWidth?: string): CSSProperties {
  const vars = Object.fromEntries(columns.map((c) => [`--list-col-${c.id}`, `${c.width}px`]));
  const parts = [...(prefixWidth ? [prefixWidth] : []), ...columns.map((c) => `var(--list-col-${c.id})`)];
  return { ...vars, width: `max(100%, calc(${parts.join(" + ")}))` } as CSSProperties;
}

export function ResizableColGroup<T extends string>({ columns, prefixClass }: { columns: readonly TableColumn<T>[]; prefixClass?: string }) {
  const lastId = columns.at(-1)?.id;
  return (
    <colgroup>
      {prefixClass && <col className={prefixClass} />}
      {columns.map((c) => <col key={c.id} data-autofit-col={c.id} style={{ width: c.id === lastId ? undefined : `var(--list-col-${c.id})` }} />)}
    </colgroup>
  );
}

export function ResizableTableHeader<T extends string>({
  columns, prefixClass, rowClassName, onResize, onReset, renderLabel,
}: {
  columns: readonly TableColumn<T>[]; prefixClass?: string; rowClassName?: string;
  onResize: (id: T, width: number) => void; onReset: (id: T) => void;
  renderLabel?: (col: TableColumn<T>) => ReactNode;
}) {
  return (
    <TableHeader>
      <TableRow className={rowClassName}>
        {prefixClass && <TableHead className={prefixClass} />}
        {columns.map((col) => (
          <TableHead key={col.id} data-col-id={col.id} className="relative overflow-hidden whitespace-nowrap select-none">
            {renderLabel ? renderLabel(col) : <span className="block truncate" title={translateText(col.label)}>{translateText(col.label)}</span>}
            <ColumnResizeHandle column={col} onResize={(w) => onResize(col.id, w)} onReset={() => onReset(col.id)} />
          </TableHead>
        ))}
      </TableRow>
    </TableHeader>
  );
}

export function QueryErrorCard({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <Card role="alert" className="shadow-[inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_35%,transparent)]">
      <CardContent className="flex flex-col items-center justify-center gap-3 py-10 text-center">
        <p className="text-sm font-[450] text-destructive">{message}</p>
        <Button variant="outline" size="sm" onClick={onRetry}>{translateText("重试")}</Button>
      </CardContent>
    </Card>
  );
}

export function EmptyStateCard({ icon, title, description, action }: { icon: ReactNode; title: string; description?: string; action?: ReactNode }) {
  const trimmedDescription = typeof description === "string" ? description.trim() : "";
  return (
    <Card className="border border-dashed border-border bg-background bg-clip-padding shadow-none">
      <CardContent className="flex flex-col items-center justify-center gap-3 py-12 text-center">
        <div className="text-muted-foreground">{icon}</div>
        <div className="space-y-1">
          <p className="text-sm font-[450] text-foreground">{title}</p>
          {trimmedDescription ? <p className="text-xs text-muted-foreground">{trimmedDescription}</p> : null}
        </div>
        {action}
      </CardContent>
    </Card>
  );
}

export function PortRangeFields({ start, end, onStart, onEnd }: { start: string; end: string; onStart: (v: string) => void; onEnd: (v: string) => void }) {
  const rangeError = Boolean(start.trim() && end.trim() && Number(start) > Number(end));
  return (
    <div className="space-y-2">
      <div className="flex min-h-5 items-center justify-between gap-2">
        <Label>{translateText("端口限制")}</Label>
      </div>
      <div className="grid grid-cols-2 gap-3">
        {([[translateText("起始端口"), start, onStart], [translateText("结束端口"), end, onEnd]] as const).map(([label, val, set]) => (
          <div key={label} className="space-y-1">
            <Label className="text-xs text-muted-foreground">{label}</Label>
            <Input type="number" min={1} max={65535} step={1} className="font-mono tabular-nums" placeholder={translateText("不限制（跟随入口主机）")} value={val} onChange={(e) => set(e.target.value)} />
          </div>
        ))}
      </div>
      <div className="min-h-4">
        {rangeError && <p className="text-xs text-destructive">{translateText("起始端口不能大于结束端口")}</p>}
      </div>
    </div>
  );
}

export function validateRateAndMultiplier(rateRaw: string, multRaw: string): { ok: true; rateLimitMbps: number; multInput: number } | { ok: false; error: string } {
  const rateLimitMbps = Math.max(0, Math.floor(Number(rateRaw || 0)));
  if (!Number.isFinite(rateLimitMbps) || rateLimitMbps > 1_000_000) return { ok: false, error: translateText("限速必须在 0-1000000 Mbps 之间") };
  const multInput = Number(multRaw);
  if (!Number.isFinite(multInput) || multInput < 0.01 || multInput > 50) return { ok: false, error: translateText("流量倍率必须在 0.01 到 50 之间") };
  return { ok: true, rateLimitMbps, multInput };
}
