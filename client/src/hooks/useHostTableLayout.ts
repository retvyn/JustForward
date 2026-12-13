import { useCallback } from "react";
import { trpc } from "@/lib/trpc";
import { defaultHostTableLayout, normalizeHostTableLayout, hostTableColumns, type HostTableColumn, type HostTableLayout } from "@shared/hostTableLayout";
import { usePersistedTableLayout } from "./usePersistedTableLayout";

export function useHostTableLayout(user: { id?: number; role?: string; hostTableLayout?: unknown } | null) {
  const mutation = trpc.auth.updateHostTableLayout.useMutation();
  const selectColumns = useCallback(
    (layout: HostTableLayout, includeHidden: boolean) => hostTableColumns(layout, includeHidden),
    [],
  );
  return usePersistedTableLayout<HostTableLayout, HostTableColumn>({
    user,
    field: "hostTableLayout",
    normalize: normalizeHostTableLayout,
    defaultLayout: defaultHostTableLayout,
    selectColumns,
    persist: mutation.mutateAsync,
  });
}
