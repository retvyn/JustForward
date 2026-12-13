export type PageRequest = { page?: number; pageSize?: number };
export type PageResult<T> = { items: T[]; page: number; pageSize: number; totalItems: number; totalPages: number };
export type PageWindow = { page: number; pageSize: number; offset: number };

export function normalizePageRequest(input: PageRequest | null | undefined, defaultPageSize = 12) {
  return {
    page: Math.max(1, Math.floor(Number(input?.page) || 1)),
    pageSize: Math.min(100, Math.max(1, Math.floor(Number(input?.pageSize) || defaultPageSize))),
  };
}

export function pageWindowForTotal(input: PageRequest | null | undefined, totalItems: number, defaultPageSize = 12): PageWindow {
  const { page: reqPage, pageSize } = normalizePageRequest(input, defaultPageSize);
  const totalPages = Math.max(1, Math.ceil(Math.max(0, Math.floor(Number(totalItems) || 0)) / pageSize));
  const page = Math.min(reqPage, totalPages);
  return { page, pageSize, offset: (page - 1) * pageSize };
}

export function pageResult<T>(items: T[], totalItems: number, input: PageRequest | null | undefined, defaultPageSize = 12): PageResult<T> {
  const { page: reqPage, pageSize } = normalizePageRequest(input, defaultPageSize);
  const safeTotal = Math.max(0, Math.floor(Number(totalItems) || 0));
  const totalPages = Math.max(1, Math.ceil(safeTotal / pageSize));
  return { items, page: Math.min(reqPage, totalPages), pageSize, totalItems: safeTotal, totalPages };
}
