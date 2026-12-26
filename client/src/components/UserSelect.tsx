import { useEffect, useId, useRef, useState } from "react";
import { CaretDownIcon, CaretLeftIcon, CaretRightIcon, CaretUpIcon, CheckIcon, MagnifyingGlassIcon } from "@phosphor-icons/react";
import { useAuth } from "@/_core/hooks/useAuth";
import { Button, IconSwitch, Input, Popover, PopoverContent, PopoverTrigger } from "@/components/ui";
import { t } from "@/i18n";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";

type UserOption = { id: number; username: string; name?: string | null; email?: string | null; displayRemark?: string | null };
const userOptionLabel = (u: UserOption) => { const n = u.name || u.username; return u.displayRemark ? `${n} · ${u.displayRemark}` : n; };
const userOptionDetail = (u: UserOption) => [u.name && u.name !== u.username ? u.username : null, u.email !== u.username ? u.email : null, `#${u.id}`].filter(Boolean).join(" · ");
export const ruleOwnerOptionIds = (rules: Array<{ userId?: number | null }>, selected?: number) => [...new Set([selected, ...rules.map((r) => Number(r.userId))].filter((id): id is number => Number.isSafeInteger(id) && Number(id) > 0))].slice(0, 100).sort((a, b) => a - b);

type Props = { id?: string; value: string; onValueChange: (value: string) => void; specialOptions?: Array<{ value: string; label: string }>; excludeUserId?: number; placeholder?: string; className?: string };

export default function UserSelect({ id, value, onValueChange, specialOptions = [], excludeUserId, placeholder = t("选择用户"), className }: Props) {
  const { user } = useAuth(), utils = trpc.useUtils(), admin = user?.role === "admin", listId = useId();
  const inputRef = useRef<HTMLInputElement>(null), listRef = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false), [search, setSearch] = useState(""), [query, setQuery] = useState("");
  const [cursors, setCursors] = useState<Array<number | undefined>>([undefined]), [active, setActive] = useState(-1);
  const searching = search.trim() !== query;
  useEffect(() => { const timer = window.setTimeout(() => { setQuery(search.trim()); setCursors([undefined]); setActive(-1); }, 300); return () => window.clearTimeout(timer); }, [search]);
  useEffect(() => { if (!open) return; const frame = window.requestAnimationFrame(() => inputRef.current?.focus({ preventScroll: true })); return () => window.cancelAnimationFrame(frame); }, [open]);
  const page = trpc.users.optionsPage.useQuery({ search: query, cursor: cursors[cursors.length - 1], limit: 20, excludeUserId }, { enabled: admin && open && !searching, staleTime: 30_000, refetchOnWindowFocus: false });
  const selectedId = /^\d+$/.test(value) ? Number(value) : undefined;
  const selected = trpc.users.optionsByIds.useQuery({ ids: selectedId ? [selectedId] : [] }, { enabled: admin && !!selectedId, staleTime: 30_000, refetchOnWindowFocus: false });
  const items = searching ? [] : page.data?.items || [], fixed = specialOptions.map((o) => ({ ...o, detail: "" }));
  const options = [...fixed, ...items.map((item) => ({ value: String(item.id), label: userOptionLabel(item), detail: userOptionDetail(item) }))];
  const label = specialOptions.find((o) => o.value === value)?.label || (selected.data?.[0] ? userOptionLabel(selected.data[0]) : selectedId ? t("用户 #{0}", [selectedId]) : placeholder);
  const busy = searching || page.isFetching;
  const choose = (next: string) => { const option = items.find((item) => String(item.id) === next); if (option) utils.users.optionsByIds.setData({ ids: [option.id] }, [option]); onValueChange(next); setOpen(false); };
  const move = (index: number) => { if (!options.length) return; const next = Math.max(0, Math.min(options.length - 1, index)); setActive(next); listRef.current?.querySelectorAll<HTMLElement>('[role="option"]')[next]?.scrollIntoView({ block: "nearest" }); };
  const renderOption = (option: typeof options[number], index: number) => <button key={option.value} id={`${listId}-${index}`} type="button" role="option" tabIndex={-1} aria-selected={value === option.value} onPointerMove={() => setActive(index)} onClick={() => choose(option.value)} className={cn("flex min-h-8 w-full items-center gap-2 rounded-[4px] px-2 py-2 text-left text-sm transition-colors duration-150", active === index && "bg-accent", value === option.value && "text-primary")}><CheckIcon className={cn("size-4 shrink-0", value !== option.value && "invisible")} /><span className="min-w-0 flex-1"><span className="block truncate" title={option.label}>{option.label}</span>{option.detail && <span className="block truncate font-mono text-xs tabular-nums text-muted-foreground" title={option.detail}>{option.detail}</span>}</span></button>;
  return <Popover open={open} onOpenChange={(next) => { setOpen(next); if (next) { setSearch(""); setQuery(""); setCursors([undefined]); setActive(-1); } }}>
    <PopoverTrigger asChild><Button id={id} type="button" variant="outline" role="combobox" aria-label={t("选择用户")} aria-expanded={open} aria-controls={open ? listId : undefined} disabled={!admin} className={cn("w-full min-w-0 justify-between gap-2 font-normal", className)}><span className="min-w-0 truncate" title={label}>{label}</span><IconSwitch active={open} activeIcon={<CaretUpIcon className="size-4 shrink-0 text-muted-foreground" />} inactiveIcon={<CaretDownIcon className="size-4 shrink-0 text-muted-foreground" />} /></Button></PopoverTrigger>
    <PopoverContent align="start" sideOffset={8} aria-label={t("选择用户")} className="user-select-content z-50 flex max-h-[var(--available-height)] w-[max(var(--anchor-width),18rem)] max-w-[calc(100vw-2rem)] flex-col rounded-[8px] border-0 bg-popover bg-clip-padding p-1 text-popover-foreground [box-shadow:var(--geist-shadow-elevated)]">
      <div className="relative mb-1 shrink-0"><MagnifyingGlassIcon className="pointer-events-none absolute left-2 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" /><Input ref={inputRef} value={search} maxLength={128} placeholder={t("搜索用户名、邮箱、ID 或备注")} role="combobox" aria-label={t("搜索用户")} aria-autocomplete="list" aria-expanded={open} aria-controls={listId} aria-activedescendant={active >= 0 && options[active] ? `${listId}-${active}` : undefined} className="h-8 rounded-[4px] pl-8" onChange={(event) => { setSearch(event.target.value); setActive(-1); }} onKeyDown={(event) => {
        if (event.key === "ArrowDown" || event.key === "ArrowUp") { event.preventDefault(); move(active < 0 && event.key === "ArrowUp" ? options.length - 1 : active + (event.key === "ArrowDown" ? 1 : -1)); }
        if (event.key === "Enter" && options[active]) { event.preventDefault(); choose(options[active].value); }
      }} /></div>
      <div ref={listRef} id={listId} role="listbox" aria-label={t("用户")} aria-busy={busy} data-hit-gap-col="sm" className="flex min-h-0 max-h-64 flex-col gap-1 overflow-y-auto overscroll-contain">
        {!!fixed.length && <div role="group" data-hit-gap-col="sm" className="sticky top-0 z-10 flex flex-col gap-1 border-b border-border bg-popover pb-1">{options.slice(0, fixed.length).map(renderOption)}</div>}
        {options.slice(fixed.length).map((option, index) => renderOption(option, fixed.length + index))}
      </div>
      {busy ? <p role="status" className="p-3 text-center text-xs text-muted-foreground">{t("加载中...")}</p> : page.error ? <div role="alert" className="p-2 text-center text-xs text-destructive"><p>{t("用户加载失败")}</p><Button size="sm" variant="ghost" onClick={() => void page.refetch()}>{t("重试")}</Button></div> : !items.length && <p role="status" className="p-3 text-center text-xs text-muted-foreground">{t("未找到用户")}</p>}
      <div className="mt-1 flex shrink-0 items-center justify-between gap-2 border-t border-border pt-1 text-xs text-muted-foreground">
        <Button type="button" variant="ghost" size="sm" aria-label={t("上一页")} disabled={busy || cursors.length === 1} onClick={() => { setCursors((c) => c.slice(0, -1)); setActive(-1); listRef.current?.scrollTo({ top: 0 }); }}><CaretLeftIcon className="size-4" /></Button>
        <span className="font-mono tabular-nums">{t("第 {0} 页", [cursors.length])}</span>
        <Button type="button" variant="ghost" size="sm" aria-label={t("下一页")} disabled={busy || !page.data?.nextCursor} onClick={() => { if (page.data?.nextCursor) setCursors((c) => [...c, page.data!.nextCursor]); setActive(-1); listRef.current?.scrollTo({ top: 0 }); }}><CaretRightIcon className="size-4" /></Button>
      </div>
    </PopoverContent>
  </Popover>;
}
