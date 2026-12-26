import { useCallback, useMemo, useRef } from "react";
import { trpc } from "@/lib/trpc";
import { toast } from "@/lib/localizedToast";
import { t } from "@/i18n";
import { defaultHostTableLayout, defaultRuleTableLayout, hostTableColumns, normalizeHostTableLayout, normalizeRuleTableLayout, ruleTableColumns, type HostTableColumn, type HostTableLayout, type RuleTableColumn, type RuleTableLayout } from "@shared/tableLayout";

export function usePersistedTableLayout<TLayout, TColumn>(options: {
  user: { id?: number; role?: string; hostTableLayout?: unknown; ruleTableLayout?: unknown } | null;
  field: "hostTableLayout" | "ruleTableLayout";
  normalize: (input: unknown) => TLayout; defaultLayout: () => TLayout;
  selectColumns: (layout: TLayout, includeHidden: boolean) => TColumn[];
  persist: (input: { accountId: number; layout: TLayout }) => Promise<unknown>;
}) {
  const { user, field, normalize, defaultLayout, selectColumns, persist } = options;
  const utils = trpc.useUtils(), queue = useRef<Promise<unknown>>(Promise.resolve()), revision = useRef(0);
  const rawLayout = user?.[field], layout = useMemo(() => normalize(rawLayout), [normalize, rawLayout]);
  const setLayout = useCallback((next: TLayout) => {
    if (!user?.id) return;
    const accountId = user.id, normalized = normalize(next), request = ++revision.current;
    utils.auth.me.setData(undefined, (cur: any) => (cur?.id === accountId ? { ...cur, [field]: JSON.stringify(normalized) } : cur));
    queue.current = queue.current.catch(() => {}).then(async () => {
      if (utils.auth.me.getData()?.id === accountId) await persist({ accountId, layout: normalized });
    }).catch(() => {
      if (utils.auth.me.getData()?.id !== accountId) return;
      toast.error(t("列表设置保存失败"));
      if (request === revision.current) void utils.auth.me.invalidate();
    });
  }, [user?.id, field, normalize, persist, utils]);
  const reset = useCallback(() => setLayout(defaultLayout()), [defaultLayout, setLayout]);
  const columns = useMemo(() => selectColumns(layout, false), [layout, selectColumns]);
  const allColumns = useMemo(() => selectColumns(layout, true), [layout, selectColumns]);
  return useMemo(() => ({ layout, setLayout, columns, allColumns, reset }), [layout, setLayout, columns, allColumns, reset]);
}

export function useHostTableLayout(user: { id?: number; role?: string; hostTableLayout?: unknown } | null) {
  const mutation = trpc.auth.updateHostTableLayout.useMutation();
  const selectColumns = useCallback((l: HostTableLayout, all: boolean) => hostTableColumns(l, all), []);
  return usePersistedTableLayout<HostTableLayout, HostTableColumn>({ user, field: "hostTableLayout", normalize: normalizeHostTableLayout, defaultLayout: defaultHostTableLayout, selectColumns, persist: mutation.mutateAsync });
}

export function useRuleTableLayout(user: { id?: number; role?: string; ruleTableLayout?: unknown } | null) {
  const mutation = trpc.auth.updateRuleTableLayout.useMutation(), isAdmin = user?.role === "admin";
  const selectColumns = useCallback((l: RuleTableLayout, all: boolean) => ruleTableColumns(l, isAdmin, all), [isAdmin]);
  return usePersistedTableLayout<RuleTableLayout, RuleTableColumn>({ user, field: "ruleTableLayout", normalize: normalizeRuleTableLayout, defaultLayout: defaultRuleTableLayout, selectColumns, persist: mutation.mutateAsync });
}
