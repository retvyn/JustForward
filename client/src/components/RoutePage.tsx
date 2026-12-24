import { useEffect, useSyncExternalStore } from "react";
import { t } from "@/i18n";
import type { ClientPage } from "../../../shared/clientRoutes";
import { getRouteModule } from "@/lib/routeModules";

export function RoutePagePlaceholder() {
  return <div role="status" aria-label={t("加载中")} className="w-full min-w-0 space-y-4 p-4 sm:p-6"><div className="h-6 w-32 rounded-[4px] bg-secondary" /><div className="h-24 rounded-[12px] border border-border bg-secondary/40 bg-clip-padding" /><span className="sr-only">{t("加载中")}</span></div>;
}

export default function RoutePage({ page, pageProps }: { page: ClientPage; pageProps?: Record<string, unknown> }) {
  const resource = getRouteModule(page), snapshot = useSyncExternalStore(resource.subscribe, resource.getSnapshot, resource.getSnapshot);
  useEffect(() => { void resource.load(); }, [resource]);
  if (snapshot.status === "ready" && snapshot.value) { const Component = snapshot.value.default; return <Component {...pageProps} />; }
  if (snapshot.status === "error") return <div role="alert" className="m-4 rounded-[12px] border border-border bg-card bg-clip-padding p-4 text-sm sm:m-6"><p>{t("页面加载失败，请重试")}</p><div data-hit-gap-row="md" className="mt-3 flex items-center gap-2"><button type="button" className="pearl-button inline-flex h-8 items-center rounded-[8px] border border-border px-3 py-1 hover:bg-secondary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring" onClick={() => void resource.load()}>{t("重试")}</button><button type="button" className="pearl-button inline-flex h-8 items-center rounded-[8px] border border-border px-3 py-1 hover:bg-secondary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring" onClick={() => window.location.reload()}>{t("刷新页面")}</button></div></div>;
  return <RoutePagePlaceholder />;
}
