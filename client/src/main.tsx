import { trpc } from "@/lib/trpc";
import { DATABASE_UNAVAILABLE_MESSAGE } from "@shared/databaseHealth";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { httpBatchLink, httpLink, splitLink, TRPCClientError } from "@trpc/client";
import { createTRPCQueryUtils } from "@trpc/react-query";
import { createRoot } from "react-dom/client";
import superjson from "superjson";
import { initializeLanguage } from "./i18n";
import "./index.css";
import { installDashboardCache } from "./lib/dashboardCache";
import { fetchManualProbe, MANUAL_PROBE_QUERY_PATHS } from "./lib/manualProbe";
import { LOGIN_NOTICE_EVENT, LOGIN_NOTICE_STORAGE_KEY, pickLoginNotice, shouldRetryQuery } from "./lib/queryPolicy";
import { readSiteBranding, saveSiteBranding } from "./lib/siteBranding";

const queryClient = new QueryClient({
  defaultOptions: { queries: { refetchOnWindowFocus: false, refetchIntervalInBackground: false, retry: shouldRetryQuery, staleTime: 5_000, gcTime: 30 * 60_000 } },
});
const dashboardCache = installDashboardCache(queryClient, () => window.location.origin);

let redirectingToLogin = false;
const redirectOnUnauth = (error: unknown) => {
  if (!(error instanceof TRPCClientError) || typeof window === "undefined") return;
  let existing: string | null = null;
  try { existing = window.sessionStorage.getItem(LOGIN_NOTICE_STORAGE_KEY); } catch {}
  const notice = pickLoginNotice(existing, error.message);
  if (!notice) return;
  try { window.sessionStorage.setItem(LOGIN_NOTICE_STORAGE_KEY, notice); } catch {}
  dashboardCache.clear();
  void queryClient.cancelQueries();
  queryClient.clear();
  if (window.location.pathname === "/login") {
    window.dispatchEvent(new CustomEvent(LOGIN_NOTICE_EVENT));
    return;
  }
  if (!redirectingToLogin) {
    redirectingToLogin = true;
    window.location.href = "/login";
  }
};
const handleApiError = (tag: string, error: unknown) => {
  if (error instanceof TRPCClientError && error.message === DATABASE_UNAVAILABLE_MESSAGE) { void queryClient.invalidateQueries({ queryKey: ["database-health"] }); return; }
  redirectOnUnauth(error);
  console.error(tag, error);
};
queryClient.getQueryCache().subscribe((e) => { if (e.type === "updated" && e.action.type === "error") handleApiError("[API Query Error]", e.query.state.error); });
queryClient.getMutationCache().subscribe((e) => {
  if (e.type === "updated" && e.action.type === "success" && JSON.stringify(e.mutation.options.mutationKey?.[0]) === JSON.stringify(["auth", "logout"])) dashboardCache.clear();
  if (e.type === "updated" && e.action.type === "error") handleApiError("[API Mutation Error]", e.mutation.state.error);
});

const criticalPaths = new Set(["auth.me", "system.publicInfo", "dashboard.stats", "dashboard.trafficTotals", "dashboard.trafficSeries", "dashboard.trafficBreakdown", "dashboard.userTraffic"]);
const trpcFetch = (input: RequestInfo | URL, init?: RequestInit) => globalThis.fetch(input, { ...(init ?? {}), credentials: "include" });
const trpcClient = trpc.createClient({
  links: [splitLink({
    condition: (op) => MANUAL_PROBE_QUERY_PATHS.has(op.path),
    true: httpLink({ url: "/api/trpc", transformer: superjson, fetch: (i, init) => fetchManualProbe(trpcFetch, i, init) }),
    false: splitLink({
      condition: (op) => op.type === "query" && criticalPaths.has(op.path),
      true: httpLink({ url: "/api/trpc", transformer: superjson, fetch: trpcFetch }),
      false: httpBatchLink({ url: "/api/trpc", transformer: superjson, fetch: trpcFetch }),
    }),
  })],
});

async function bootstrap() {
  document.title = readSiteBranding().siteTitle;
  const api = createTRPCQueryUtils({ queryClient, client: trpcClient });
  void api.system.publicInfo.fetch().then((info) => { document.title = saveSiteBranding(info).siteTitle; }).catch(() => {});
  void api.auth.me.fetch().then((user) => {
    if (!user || user.mustChangePassword || window.location.pathname !== "/") return;
    void api.dashboard.stats.prefetch(); void api.dashboard.trafficTotals.prefetch();
    void api.dashboard.trafficSeries.prefetch({ hours: 24, bucketMinutes: 60 }); void api.dashboard.trafficBreakdown.prefetch({ hours: 24, limit: 30 });
  }).catch(() => {});
  await initializeLanguage("");
  const { default: App } = await import("./App");
  createRoot(document.getElementById("root")!).render(<trpc.Provider client={trpcClient} queryClient={queryClient}><QueryClientProvider client={queryClient}><App /></QueryClientProvider></trpc.Provider>);
}
void bootstrap();
