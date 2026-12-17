import { useMemo, type ReactNode } from "react";
import { t as translateText } from "@/i18n";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import { cn } from "@/lib/utils";

export type HostMultiSelectOption = {
  id: number;
  name: string;
  ip?: string | null;
  ipv4?: string | null;
  ipv6?: string | null;
  entryIp?: string | null;
  isOnline?: boolean | null;
  trafficLimit?: number | null;
  trafficFailoverEnabled?: boolean | null;
  trafficFailoverExcluded?: boolean | null;
};
const hostPrimaryIp = (h?: HostMultiSelectOption | null) => (h ? String(h.entryIp || h.ipv4 || h.ip || h.ipv6 || "-").trim() || "-" : "-");

export function HostMultiSelect({ hosts, value, onChange, disabledHostIds, disabledReason, emptyLabel, placeholder, getSelectedTag, renderHostBadge }: {
  hosts: HostMultiSelectOption[]; value: number[]; onChange: (nextIds: number[]) => void;
  disabledHostIds?: Set<number>; disabledReason?: string; emptyLabel?: string; placeholder?: string;
  getSelectedTag?: (hostId: number, index: number) => string | null;
  renderHostBadge?: (host: HostMultiSelectOption) => ReactNode;
}) {
  const selectedIndex = useMemo(() => new Map(value.map((id, idx) => [id, idx])), [value]);
  const toggleHost = (id: number) => onChange(selectedIndex.has(id) ? value.filter((x) => x !== id) : [...value, id]);
  const selectable = useMemo(() => hosts.filter((h) => !disabledHostIds?.has(Number(h.id))), [hosts, disabledHostIds]);
  const selectAll = () => {
    const existing = value.filter((id) => selectable.some((h) => Number(h.id) === id));
    const existingSet = new Set(existing);
    onChange([...existing, ...selectable.map((h) => Number(h.id)).filter((id) => !existingSet.has(id))]);
  };
  return <div className="overflow-hidden rounded-lg border border-kumo-line bg-kumo-control">
    {(selectable.length > 0 || placeholder) && <div className="flex items-center justify-between gap-2 border-b border-kumo-hairline bg-kumo-recessed px-3 py-1.5 text-xs text-kumo-subtle">
      <span className="tabular-nums">{value.length > 0 ? translateText("已选 {0} 台", [value.length]) : (placeholder || translateText("请选择主机（可多选）"))}</span>
      {selectable.length > 1 && <div className="flex shrink-0 items-center gap-2.5">
        {value.length < selectable.length && <button type="button" className="font-medium text-primary transition-colors hover:underline" onClick={selectAll}>{translateText("全选")}</button>}
        {value.length > 0 && <button type="button" className="text-kumo-subtle transition-colors hover:text-kumo-strong hover:underline" onClick={() => onChange([])}>{translateText("清空")}</button>}
      </div>}
    </div>}
    <div className="max-h-44 space-y-1 overflow-y-auto p-1.5">
      {hosts.length === 0 ? <div className="py-4 text-center text-xs text-kumo-subtle">{emptyLabel || translateText("暂无可用主机")}</div> : hosts.map((host) => {
        const hid = Number(host.id), selIdx = selectedIndex.get(hid), checked = selIdx !== undefined, isDisabled = !checked && !!disabledHostIds?.has(hid), primaryIp = hostPrimaryIp(host);
        const tag = checked && getSelectedTag ? getSelectedTag(hid, selIdx) : null;
        const extraBadge = renderHostBadge ? renderHostBadge(host) : null;
        return <div key={hid} role="checkbox" aria-checked={checked} aria-disabled={isDisabled || undefined} tabIndex={isDisabled ? -1 : 0} onClick={() => { if (!isDisabled) toggleHost(hid); }} onKeyDown={(e) => { if (!isDisabled && (e.key === " " || e.key === "Enter")) { e.preventDefault(); toggleHost(hid); } }} className={cn("flex select-none items-center justify-between gap-2.5 rounded-md px-2.5 py-2 text-sm transition-colors outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand/45", isDisabled ? "cursor-not-allowed opacity-50" : checked ? "cursor-pointer bg-primary/10 text-kumo-strong" : "cursor-pointer text-kumo-default hover:bg-kumo-tint")}>
          <span className="flex min-w-0 items-center gap-2"><span className="pointer-events-none inline-flex shrink-0 items-center" aria-hidden="true"><Checkbox aria-label={host.name} checked={checked} disabled={isDisabled} /></span><span className={cn("size-1.5 shrink-0 rounded-full", host.isOnline ? "bg-[#297a3a] dark:bg-[#3dd68c]" : "bg-destructive")} /><span className="truncate font-[450]" title={host.name}>{host.name}</span>{tag && <Badge variant={selIdx === 0 ? "default" : "secondary"} className="h-4 shrink-0 px-1.5 text-[10px] font-normal">{tag}</Badge>}{extraBadge}</span>
          <span className="flex max-w-[45%] shrink-0 items-center gap-1.5">{isDisabled && disabledReason ? <Badge variant="outline" className="px-1.5 py-0 text-[11px] font-normal">{disabledReason}</Badge> : <span className="truncate font-mono text-xs tabular-nums text-kumo-subtle" title={primaryIp}>{primaryIp}</span>}</span>
        </div>;
      })}
    </div>
  </div>;
}
