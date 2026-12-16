import { getFormatLocale, t as translateText } from "@/i18n";
import { useEffect, useRef, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { WarningIcon, ArrowsClockwiseIcon, DatabaseIcon } from "@phosphor-icons/react";
import type { DatabaseHealth } from "@shared/databaseHealth";

const DB_LABELS: Record<string, string> = { postgresql: "PostgreSQL", mysql: "MySQL", sqlite: "SQLite" };

export function DatabaseUnavailableView({ health, checking, onRetry }: { health: DatabaseHealth; checking: boolean; onRetry: () => void }) {
  return <main className="min-h-screen bg-kumo-canvas px-5 py-12 text-foreground flex items-center justify-center">
    <section className="w-full max-w-2xl rounded-xl border border-kumo-line bg-kumo-base p-6 shadow-sm sm:p-9" role="alert">
      <div className="mb-6 space-y-1">
        <div className="flex items-center gap-2.5"><WarningIcon className="h-5 w-5 shrink-0 text-amber-600 dark:text-amber-400" /><h1 className="text-xl font-semibold">{translateText("数据库暂时不可用")}</h1></div>
        <p className="text-sm text-muted-foreground">{translateText("面板 Web 服务仍在运行，数据库相关功能暂时暂停。")}</p>
      </div>
      <div className="space-y-4 rounded-lg border border-kumo-hairline bg-kumo-recessed p-5">
        <div className="flex items-center gap-2 text-sm font-medium"><DatabaseIcon className="h-4 w-4" />{DB_LABELS[health.databaseType || ""] || translateText("数据库")}</div>
        <div><p className="text-sm text-muted-foreground">{translateText("异常原因")}</p><p className="mt-1 break-words font-medium">{translateText(health.reason?.message || "数据库服务暂时无法访问")}</p>{health.reason?.code && <code className="mt-2 inline-block rounded bg-muted px-2 py-1 text-xs">{health.reason.code}</code>}</div>
        <p className="text-sm leading-6">{translateText(health.reason?.suggestion || "请联系管理员检查数据库服务和面板日志。")}</p>
        {health.restartRequired && <p className="text-sm text-muted-foreground">{translateText("连接故障恢复后会自动重试初始化；若为结构、配置或存储错误，请检查日志，修正后重启面板。")}</p>}
        {health.unavailableSince && <p className="text-xs text-muted-foreground">{translateText("异常检测时间：")}{new Date(health.unavailableSince).toLocaleString(getFormatLocale())}</p>}
        {health.checkedAt && <p className="text-xs text-muted-foreground">{translateText("最近检查：")}{new Date(health.checkedAt).toLocaleString(getFormatLocale())}</p>}
      </div>
      <div className="mt-6 flex flex-wrap items-center gap-4">
        <button type="button" disabled={checking} onClick={onRetry} className="inline-flex items-center gap-2 rounded-lg bg-primary px-4 py-2 text-sm font-medium text-primary-foreground disabled:opacity-60"><ArrowsClockwiseIcon className={`h-4 w-4 ${checking ? "animate-spin" : ""}`} />{checking ? translateText("检查中") : translateText("重新检查")}</button>
        <p className="text-xs text-muted-foreground">{translateText("自动检查恢复状态，不会清除你的登录信息。")}</p>
      </div>
      <p className="mt-6 text-xs leading-5 text-muted-foreground">{translateText("详细原因请通过 docker logs 查看容器日志。这里只显示错误摘要，不含数据库密码和连接串。")}</p>
    </section>
  </main>;
}

export default function DatabaseHealthGate({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient(), wasUnavailable = useRef(false);
  const health = useQuery<DatabaseHealth | null>({
    queryKey: ["database-health"],
    queryFn: async ({ signal }) => {
      const res = await fetch("/api/database-health", { signal: AbortSignal.any([signal, AbortSignal.timeout(5000)]), cache: "no-store" });
      if (!res.ok) return null;
      const data = await res.json();
      return ["checking", "healthy", "unavailable", "not_configured"].includes(data?.state) ? data : null;
    },
    retry: false, refetchOnWindowFocus: true, refetchIntervalInBackground: false, refetchInterval: (q) => (q.state.data?.state === "unavailable" ? 5000 : 15_000),
  });
  useEffect(() => {
    if (health.data?.state === "unavailable") wasUnavailable.current = true;
    if ((health.data?.state === "healthy" || health.data?.state === "not_configured") && wasUnavailable.current) { wasUnavailable.current = false; void queryClient.invalidateQueries({ predicate: (q) => q.queryKey[0] !== "database-health" }); }
  }, [health.data?.state, queryClient]);
  return health.data?.state === "unavailable" ? <DatabaseUnavailableView health={health.data} checking={health.isFetching} onRetry={() => { void health.refetch(); }} /> : <>{children}</>;
}
