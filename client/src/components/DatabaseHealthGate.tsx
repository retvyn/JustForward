import { getFormatLocale, t as translateText } from "@/i18n";
import { useEffect, useRef, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { WarningIcon, ArrowsClockwiseIcon, DatabaseIcon, SpinnerGapIcon } from "@phosphor-icons/react";
import { Button } from "@/components/ui/button";
import { IconSwitch } from "@/components/ui/icon-switch";
import type { DatabaseHealth } from "@shared/databaseHealth";

const DB_LABELS: Record<string, string> = { postgresql: "PostgreSQL", mysql: "MySQL", sqlite: "SQLite" };

export function DatabaseUnavailableView({ health, checking, onRetry }: { health: DatabaseHealth; checking: boolean; onRetry: () => void }) {
  return (
    <main className="bg-paper-grid flex min-h-screen items-center justify-center bg-background px-5 py-12 text-foreground">
      <section className="geist-card w-full max-w-2xl p-6 sm:p-8" role="alert">
        <div className="mb-5 border-b border-border pb-4">
          <div className="flex items-center gap-2">
            <WarningIcon className="h-5 w-5 shrink-0 text-destructive" />
            <h1 className="font-heading text-[20px] font-[450] tracking-[-0.03em]">{translateText("数据库暂时不可用")}</h1>
          </div>
        </div>
        <div className="space-y-3 rounded-[4px] border border-border bg-background bg-clip-padding p-4">
          <div className="flex items-center gap-2 font-mono text-xs uppercase tracking-[0.04em] text-muted-foreground">
            <DatabaseIcon className="h-3.5 w-3.5 text-foreground" />
            {DB_LABELS[health.databaseType || ""] || translateText("数据库")}
          </div>
          <div>
            <p className="geist-eyebrow text-muted-foreground">{translateText("异常原因")}</p>
            <p className="mt-1 break-words text-sm font-[450] text-foreground">{translateText(health.reason?.message || "数据库服务暂时无法访问")}</p>
            {health.reason?.code && <code className="mt-2 inline-flex min-h-5 items-center rounded-[4px] border border-border bg-card bg-clip-padding px-2 py-0 font-mono text-xs">{health.reason.code}</code>}
          </div>
          <p className="text-[13px] leading-[1.54] text-[var(--ink-secondary)]">{translateText(health.reason?.suggestion || "请联系管理员检查数据库服务和面板日志。")}</p>
          {health.restartRequired && <p className="text-xs text-muted-foreground">{translateText("连接故障恢复后会自动重试初始化；若为结构、配置或存储错误，请检查日志，修正后重启面板。")}</p>}
          <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] text-muted-foreground tabular-nums">
            {health.unavailableSince && <span>{translateText("异常检测时间：")}{new Date(health.unavailableSince).toLocaleString(getFormatLocale())}</span>}
            {health.checkedAt && <span>{translateText("最近检查：")}{new Date(health.checkedAt).toLocaleString(getFormatLocale())}</span>}
          </div>
        </div>
        <div className="mt-5 flex flex-wrap items-center gap-3">
          <Button type="button" disabled={checking} onClick={onRetry}>
            <IconSwitch active={checking} activeIcon={<SpinnerGapIcon className={`h-3.5 w-3.5 ${checking ? "justforward-icon-spin" : ""}`} />} inactiveIcon={<ArrowsClockwiseIcon className="h-3.5 w-3.5" />} />
            {checking ? translateText("检查中") : translateText("重新检查")}
          </Button>
        </div>
      </section>
    </main>
  );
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
