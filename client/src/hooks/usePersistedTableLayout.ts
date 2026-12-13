import { useCallback, useMemo, useRef } from "react";
import { trpc } from "@/lib/trpc";
import { toast } from "@/lib/localizedToast";
import { t } from "@/i18n";

type TableLayoutField = "hostTableLayout" | "ruleTableLayout";

export function usePersistedTableLayout<TLayout, TColumn>(options: {
  user: { id?: number; role?: string; hostTableLayout?: unknown; ruleTableLayout?: unknown } | null;
  field: TableLayoutField;
  normalize: (input: unknown) => TLayout;
  defaultLayout: () => TLayout;
  selectColumns: (layout: TLayout, includeHidden: boolean) => TColumn[];
  persist: (input: { accountId: number; layout: TLayout }) => Promise<unknown>;
}) {
  const { user, field, normalize, defaultLayout, selectColumns, persist } = options;
  const utils = trpc.useUtils();
  const queue = useRef<Promise<unknown>>(Promise.resolve());
  const revision = useRef(0);
  const rawLayout = user?.[field];
  const layout = useMemo(() => normalize(rawLayout), [normalize, rawLayout]);

  const setLayout = useCallback((next: TLayout) => {
    if (!user?.id) return;
    const accountId = user.id;
    const normalized = normalize(next);
    const request = ++revision.current;
    utils.auth.me.setData(undefined, (current: any) =>
      current?.id === accountId ? { ...current, [field]: JSON.stringify(normalized) } : current,
    );
    // Serialize saves so a slower older response cannot overwrite a newer edit.
    queue.current = queue.current.catch(() => {}).then(async () => {
      if (utils.auth.me.getData()?.id !== accountId) return;
      await persist({ accountId, layout: normalized });
    }).catch(() => {
      if (utils.auth.me.getData()?.id !== accountId) return;
      toast.error(t("列表设置保存失败"));
      if (request === revision.current) void utils.auth.me.invalidate();
    });
  }, [user?.id, field, normalize, persist, utils]);

  const reset = useCallback(() => {
    setLayout(defaultLayout());
  }, [defaultLayout, setLayout]);

  const columns = useMemo(() => selectColumns(layout, false), [layout, selectColumns]);
  const allColumns = useMemo(() => selectColumns(layout, true), [layout, selectColumns]);

  return useMemo(
    () => ({ layout, setLayout, columns, allColumns, reset }),
    [layout, setLayout, columns, allColumns, reset],
  );
}
