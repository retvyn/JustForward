import { useCallback } from "react";
import { trpc } from "@/lib/trpc";
import { defaultRuleTableLayout, normalizeRuleTableLayout, ruleTableColumns, type RuleTableColumn, type RuleTableLayout } from "@shared/ruleTableLayout";
import { usePersistedTableLayout } from "./usePersistedTableLayout";

export function useRuleTableLayout(user: { id?: number; role?: string; ruleTableLayout?: unknown } | null) {
  const mutation = trpc.auth.updateRuleTableLayout.useMutation();
  const isAdmin = user?.role === "admin";
  const selectColumns = useCallback(
    (layout: RuleTableLayout, includeHidden: boolean) => ruleTableColumns(layout, isAdmin, includeHidden),
    [isAdmin],
  );
  return usePersistedTableLayout<RuleTableLayout, RuleTableColumn>({
    user,
    field: "ruleTableLayout",
    normalize: normalizeRuleTableLayout,
    defaultLayout: defaultRuleTableLayout,
    selectColumns,
    persist: mutation.mutateAsync,
  });
}
