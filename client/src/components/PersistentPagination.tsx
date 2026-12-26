import { t as translateText } from "@/i18n";
import { Button } from "@/components/ui";
import { lsGet, lsSet } from "@/lib/utils";
import { CaretLeftIcon, CaretRightIcon } from "@phosphor-icons/react";
import { Fragment, useCallback, useEffect, useState } from "react";
import { cn } from "@/lib/utils";

export type PersistentPaginationState<T> = { currentPage: number; totalPages: number; totalItems: number; pageSize: number; startItem: number; endItem: number; items: T[]; setPage: (page: number) => void; nextPage: () => void; previousPage: () => void };
export type PersistentPageRequestState = { page: number; setPage: (page: number) => void };
const readPage = (k: string) => { const v = Number(lsGet(k)); return Number.isFinite(v) && v > 0 ? Math.floor(v) : 1; };

export function usePersistentPageRequest(storageKey: string): PersistentPageRequestState {
  const [page, setStoredPage] = useState(() => readPage(storageKey));
  useEffect(() => { setStoredPage(readPage(storageKey)); }, [storageKey]);
  const setPage = useCallback((next: number) => { const n = Math.max(1, Math.floor(Number(next) || 1)); setStoredPage(n); lsSet(storageKey, String(n)); }, [storageKey]);
  return { page, setPage };
}

export function useServerPagination<T>(items: T[], totalItems: number, request: PersistentPageRequestState, { pageSize = 12, isReady = true }: { pageSize?: number; isReady?: boolean } = {}): PersistentPaginationState<T> {
  const norm = Math.max(0, Math.floor(Number(totalItems) || 0)), totalPages = isReady ? Math.max(1, Math.ceil(norm / pageSize)) : Math.max(1, request.page);
  const currentPage = isReady ? Math.min(Math.max(request.page, 1), totalPages) : Math.max(request.page, 1);
  useEffect(() => { if (isReady && request.page !== currentPage) request.setPage(currentPage); }, [currentPage, isReady, request]);
  const setPage = (n: number) => request.setPage(Math.min(Math.max(Math.floor(Number(n) || 1), 1), totalPages));
  return { currentPage, totalPages, totalItems: norm, pageSize, startItem: norm === 0 ? 0 : (currentPage - 1) * pageSize + 1, endItem: norm === 0 ? 0 : Math.min(norm, currentPage * pageSize), items: isReady ? items : [], setPage, nextPage: () => setPage(currentPage + 1), previousPage: () => setPage(currentPage - 1) };
}

export function PersistentPagination<T>({ pagination: p, itemName = translateText("项"), className }: { pagination: PersistentPaginationState<T>; itemName?: string; className?: string }) {
  if (p.totalItems <= p.pageSize) return null;
  const pages = p.totalPages <= 5 ? Array.from({ length: p.totalPages }, (_, i) => i + 1) : Array.from(new Set([1, p.totalPages, p.currentPage, ...(p.currentPage > 2 ? [p.currentPage - 1] : []), ...(p.currentPage < p.totalPages - 1 ? [p.currentPage + 1] : [])])).sort((a, b) => a - b);
  return (
    <div className={cn("geist-card flex flex-col gap-3 px-4 py-2 text-sm sm:flex-row sm:items-center sm:justify-between", className)}>
      <div className="shrink-0 whitespace-nowrap font-mono text-[11px] tracking-[0.04em] tabular-nums text-muted-foreground">{translateText("{0}–{1} / {2} {3}", [p.startItem, p.endItem, p.totalItems, itemName])}</div>
      <div data-hit-gap-row="sm" className="flex items-center justify-between gap-1 sm:justify-end">
        <Button variant="outline" size="sm" className="h-8 shrink-0 gap-1 whitespace-nowrap" disabled={p.currentPage <= 1} onClick={p.previousPage}><CaretLeftIcon className="h-3.5 w-3.5" />{translateText("上一页")}</Button>
        <span className="px-2 font-mono text-[11px] tabular-nums text-muted-foreground sm:hidden" aria-label={translateText("第 {0} 页，共 {1} 页", [p.currentPage, p.totalPages])}>{p.currentPage} / {p.totalPages}</span>
        <div data-hit-gap-row="sm" className="hidden items-center gap-1 sm:flex">{pages.map((pg, i) => <Fragment key={pg}>{pages[i - 1] && pg - pages[i - 1] > 1 && <span className="px-1 font-mono text-xs text-muted-foreground">...</span>}<Button variant={pg === p.currentPage ? "default" : "ghost"} size="sm" className="relative h-8 min-w-8 px-2 font-mono text-xs tabular-nums" onClick={() => p.setPage(pg)}>{pg}</Button></Fragment>)}</div>
        <Button variant="outline" size="sm" className="h-8 shrink-0 gap-1 whitespace-nowrap" disabled={p.currentPage >= p.totalPages} onClick={p.nextPage}>{translateText("下一页")}<CaretRightIcon className="h-3.5 w-3.5" /></Button>
      </div>
    </div>
  );
}
