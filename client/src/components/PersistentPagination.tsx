import { t as translateText } from "@/i18n";
import { Button } from "@/components/ui/button";
import { CaretLeftIcon, CaretRightIcon } from "@phosphor-icons/react";
import { Fragment, useCallback, useEffect, useState } from "react";
import { cn } from "@/lib/utils";

type PersistentPaginationOptions = { storageKey: string; pageSize?: number; isReady?: boolean };
export type PersistentPaginationState<T> = { currentPage: number; totalPages: number; totalItems: number; pageSize: number; startItem: number; endItem: number; items: T[]; setPage: (page: number) => void; nextPage: () => void; previousPage: () => void };
export type PersistentPageRequestState = { page: number; setPage: (page: number) => void };

function readStoredPage(storageKey: string) {
  if (typeof window === "undefined") return 1;
  try { const v = Number(window.localStorage.getItem(storageKey)); return Number.isFinite(v) && v > 0 ? Math.floor(v) : 1; } catch { return 1; }
}
const writeStoredPage = (storageKey: string, page: number) => { if (typeof window !== "undefined") try { window.localStorage.setItem(storageKey, String(page)); } catch {} };

export function usePersistentPageRequest(storageKey: string): PersistentPageRequestState {
  const [page, setStoredPage] = useState(() => readStoredPage(storageKey));
  useEffect(() => { setStoredPage(readStoredPage(storageKey)); }, [storageKey]);
  const setPage = useCallback((nextPage: number) => { const n = Math.max(1, Math.floor(Number(nextPage) || 1)); setStoredPage(n); writeStoredPage(storageKey, n); }, [storageKey]);
  return { page, setPage };
}

export function useServerPagination<T>(items: T[], totalItems: number, request: PersistentPageRequestState, { pageSize = 12, isReady = true }: Omit<PersistentPaginationOptions, "storageKey"> = {}): PersistentPaginationState<T> {
  const normalizedTotal = Math.max(0, Math.floor(Number(totalItems) || 0));
  const totalPages = isReady ? Math.max(1, Math.ceil(normalizedTotal / pageSize)) : Math.max(1, request.page);
  const currentPage = isReady ? Math.min(Math.max(request.page, 1), totalPages) : Math.max(request.page, 1);
  useEffect(() => { if (isReady && request.page !== currentPage) request.setPage(currentPage); }, [currentPage, isReady, request]);
  const setPage = (nextPage: number) => request.setPage(Math.min(Math.max(Math.floor(Number(nextPage) || 1), 1), totalPages));
  return {
    currentPage, totalPages, totalItems: normalizedTotal, pageSize,
    startItem: normalizedTotal === 0 ? 0 : (currentPage - 1) * pageSize + 1, endItem: normalizedTotal === 0 ? 0 : Math.min(normalizedTotal, currentPage * pageSize),
    items: isReady ? items : [], setPage, nextPage: () => setPage(currentPage + 1), previousPage: () => setPage(currentPage - 1),
  };
}

function getPageWindow(currentPage: number, totalPages: number) {
  if (totalPages <= 5) return Array.from({ length: totalPages }, (_, i) => i + 1);
  const pages = new Set([1, totalPages, currentPage]);
  if (currentPage > 2) pages.add(currentPage - 1);
  if (currentPage < totalPages - 1) pages.add(currentPage + 1);
  return Array.from(pages).sort((a, b) => a - b);
}

export function PersistentPagination<T>({ pagination, itemName = translateText("项"), className }: { pagination: PersistentPaginationState<T>; itemName?: string; className?: string }) {
  if (pagination.totalItems <= pagination.pageSize) return null;
  const pages = getPageWindow(pagination.currentPage, pagination.totalPages);
  return <div className={cn("geist-card flex flex-col gap-3 px-4 py-2 text-sm sm:flex-row sm:items-center sm:justify-between", className)}>
    <div className="shrink-0 whitespace-nowrap font-mono text-[11px] tracking-[0.04em] tabular-nums text-muted-foreground">{translateText("{0}–{1} / {2} {3}", [pagination.startItem, pagination.endItem, pagination.totalItems, itemName])}</div>
    <div data-hit-gap-row="sm" className="flex items-center justify-between gap-1 sm:justify-end">
      <Button variant="outline" size="sm" className="h-8 shrink-0 gap-1 whitespace-nowrap" disabled={pagination.currentPage <= 1} onClick={pagination.previousPage}><CaretLeftIcon className="h-3.5 w-3.5" />{translateText("上一页")}</Button>
      <span className="px-2 font-mono text-[11px] tabular-nums text-muted-foreground sm:hidden" aria-label={translateText("第 {0} 页，共 {1} 页", [pagination.currentPage, pagination.totalPages])}>{pagination.currentPage} / {pagination.totalPages}</span>
      <div data-hit-gap-row="sm" className="hidden items-center gap-1 sm:flex">
        {pages.map((page, i) => <Fragment key={page}>{pages[i - 1] && page - pages[i - 1] > 1 && <span className="px-1 font-mono text-xs text-muted-foreground">...</span>}<Button variant={page === pagination.currentPage ? "default" : "ghost"} size="sm" className="relative h-8 min-w-8 px-2 font-mono text-xs tabular-nums" onClick={() => pagination.setPage(page)}>{page}</Button></Fragment>)}
      </div>
      <Button variant="outline" size="sm" className="h-8 shrink-0 gap-1 whitespace-nowrap" disabled={pagination.currentPage >= pagination.totalPages} onClick={pagination.nextPage}>{translateText("下一页")}<CaretRightIcon className="h-3.5 w-3.5" /></Button>
    </div>
  </div>;
}
