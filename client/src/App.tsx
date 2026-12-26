import { KumoLocaleProvider, KumoPortalProvider } from "@cloudflare/kumo/utils";
import { Toasty } from "@cloudflare/kumo/components/toast";
import { kumoToastManager } from "@/lib/localizedToast";
import { t, useLanguage } from "@/i18n";
import { useAuth } from "@/_core/hooks/useAuth";
import { Component, Suspense, lazy, useEffect, useLayoutEffect, useSyncExternalStore, type ComponentType, type ErrorInfo, type ReactNode } from "react";
import { clearSidebarPresentation } from "@/lib/sidebarPresentation";
import { defaultLogoSvg, saveSiteBranding } from "@/lib/siteBranding";
import { getRouteModule } from "@/lib/routeModules";
import { trpc } from "@/lib/trpc";
import { Button, ConfirmDialogProvider, TooltipProvider, useOverlayContainer } from "@/components/ui";
import { Redirect, Route, Switch, useLocation } from "wouter";
import MotionPolicy from "./components/MotionPolicy";
import { ThemeProvider } from "./contexts/ThemeContext";
import { resolveClientRoute, type ClientPage } from "@shared/clientRoutes";
import DatabaseHealthGate from "./components/DatabaseHealthGate";
import PanelStartView from "./components/PanelStartView";
import RuleTaskNotifications from "./components/RuleTaskNotifications";

const DashboardLayout = lazy(() => import("./components/DashboardLayout"));
const ForcePasswordChange = lazy(() => import("./components/ForcePasswordChange"));

class ErrorBoundary extends Component<{ children: ReactNode }, { hasError: boolean; error?: Error }> {
  public override state: { hasError: boolean; error?: Error } = { hasError: false };
  public static getDerivedStateFromError(error: Error) { return { hasError: true, error }; }
  public override componentDidCatch(error: Error, errorInfo: ErrorInfo) { console.error("Uncaught error:", error, errorInfo); }
  public override render() {
    if (!this.state.hasError) return this.props.children;
    return <div className="flex items-center justify-center min-h-screen bg-background"><div className="text-center p-8"><h1 className="font-heading text-2xl font-[450] tracking-[-0.03em] text-balance text-foreground mb-4">{t("出错了")}</h1><p className="text-muted-foreground mb-4">{this.state.error?.message || t("发生了未知错误")}</p><button type="button" onClick={() => window.location.reload()} className="pearl-button inline-flex h-9 items-center justify-center px-4 py-2 bg-primary text-primary-foreground rounded-[8px] hover:bg-primary/90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">{t("刷新页面")}</button></div></div>;
  }
}

function NotFound() {
  const [, setLocation] = useLocation();
  return <div className="bg-paper-grid flex min-h-screen items-center justify-center bg-background px-4"><div className="geist-card stagger-card flex w-full max-w-md flex-col items-center gap-3 p-8 text-center"><span className="geist-eyebrow tabular-nums text-muted-foreground">HTTP 404</span><h1 className="font-heading text-[28px] font-[450] leading-none tracking-[-0.03em] tabular-nums [text-wrap:balance] [text-box:trim-both_cap_alphabetic] text-foreground">404</h1><p className="text-[13px] [text-wrap:pretty] text-muted-foreground">{t("页面未找到")}</p><div className="pt-2"><Button size="sm" onClick={() => setLocation("/")}>{t("返回首页")}</Button></div></div></div>;
}

function PersonalizationLayer() {
  const { data } = trpc.system.publicInfo.useQuery(undefined, { refetchOnWindowFocus: false, retry: false, staleTime: 5 * 60_000, refetchInterval: false });
  const siteTitle = (data as any)?.siteTitle || (data as any)?.siteName || "", siteLogoDataUrl = (data as any)?.siteLogoDataUrl || "";
  useEffect(() => { if (data) document.title = saveSiteBranding({ siteTitle, siteLogoDataUrl }).siteTitle; }, [siteTitle, siteLogoDataUrl, !!data]);
  useLayoutEffect(() => {
    if (!data) return;
    const root = document.documentElement;
    const sync = () => {
      const custom = siteLogoDataUrl?.trim() || "", mime = /^data:(image\/(?:png|jpe?g|webp|gif));base64,/i.exec(custom)?.[1];
      const icon = mime ? { href: custom, type: mime.toLowerCase(), svg: false } : { href: `data:image/svg+xml,${encodeURIComponent(defaultLogoSvg(getComputedStyle(root).getPropertyValue("--primary")))}`, type: "image/svg+xml", svg: true };
      const existing = [...document.querySelectorAll<HTMLLinkElement>('link[rel~="icon"]')];
      if (existing.length === 1 && existing[0].getAttribute("href") === icon.href && existing[0].type === icon.type) return;
      const link = document.createElement("link"); link.id = "justforward-site-favicon"; link.rel = "icon"; link.type = icon.type;
      if (icon.svg) link.setAttribute("sizes", "any");
      link.setAttribute("href", icon.href); existing.forEach((n) => n.remove()); document.head.appendChild(link);
    };
    sync();
    const observer = new MutationObserver(sync);
    observer.observe(root, { attributes: true, attributeFilter: ["class", "data-mode"] });
    return () => observer.disconnect();
  }, [siteLogoDataUrl, !!data]);
  return null;
}

function RoutePage({ page, pageProps }: { page: ClientPage; pageProps?: Record<string, unknown> }) {
  const resource = getRouteModule(page), snapshot = useSyncExternalStore(resource.subscribe, resource.getSnapshot, resource.getSnapshot);
  useEffect(() => { void resource.load(); }, [resource]);
  if (snapshot.status === "ready" && snapshot.value) { const Page = snapshot.value.default; return <Page {...pageProps} />; }
  if (snapshot.status === "error") return <div role="alert" className="m-4 rounded-[12px] border border-border bg-card bg-clip-padding p-4 text-sm sm:m-6"><p>{t("页面加载失败，请重试")}</p><div data-hit-gap-row="md" className="mt-3 flex items-center gap-2"><button type="button" className="pearl-button inline-flex h-8 items-center rounded-[8px] border border-border px-3 py-1 hover:bg-secondary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring" onClick={() => void resource.load()}>{t("重试")}</button><button type="button" className="pearl-button inline-flex h-8 items-center rounded-[8px] border border-border px-3 py-1 hover:bg-secondary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring" onClick={() => window.location.reload()}>{t("刷新页面")}</button></div></div>;
  return <div role="status" aria-label={t("加载中")} className="w-full min-w-0 space-y-4 p-4 sm:p-6"><div className="h-6 w-32 rounded-[4px] bg-secondary" /><div className="h-24 rounded-[12px] border border-border bg-secondary/40 bg-clip-padding" /><span className="sr-only">{t("加载中")}</span></div>;
}

const pageComp = (page: ClientPage) => (props: Record<string, any>) => <RoutePage page={page} pageProps={props} />;
const [HomePage, OperationsPage, HostsPage, LoginPage, LookingGlassPage, RulesPage, SettingsPage, TunnelsPage, UsersPage] =
  (["Home", "Operations", "Hosts", "Login", "LookingGlass", "Rules", "Settings", "Tunnels", "Users"] as const).map(pageComp);

function AdminRoute({ component: Comp }: { component: ComponentType<any> }) {
  const { user, loading } = useAuth();
  if (loading) return <PanelStartView />;
  if (!user) return <Redirect to="/login" />;
  return user.role !== "admin" ? <Redirect to="/" /> : <Comp />;
}

function Router() {
  const [location] = useLocation(), { user, loading } = useAuth();
  useEffect(() => { if (!loading && !user) clearSidebarPresentation(); }, [loading, user]);
  const route = resolveClientRoute(location);
  if (loading && route?.dashboard) return <PanelStartView />;
  if (!loading && user && Boolean((user as any).mustChangePassword)) return <Suspense fallback={<PanelStartView />}><ForcePasswordChange /></Suspense>;
  if (!loading && !user && route?.dashboard) return <Redirect to="/login" />;
  const content = (
    <Switch>
      <Route path="/setup">{() => <Redirect to={user ? "/" : "/login"} />}</Route>
      <Route path="/login">{() => <LoginPage />}</Route>
      <Route path="/">{() => <HomePage />}</Route>
      <Route path="/hosts">{() => <AdminRoute component={HostsPage} />}</Route>
      <Route path="/rules">{() => <RulesPage />}</Route>
      <Route path="/looking-glass">{() => <AdminRoute component={LookingGlassPage} />}</Route>
      <Route path="/tunnels">{() => <TunnelsPage />}</Route>
      <Route path="/users">{() => <AdminRoute component={UsersPage} />}</Route>
      <Route path="/settings">{() => <AdminRoute component={SettingsPage} />}</Route>
      <Route path="/operations">{() => <AdminRoute component={OperationsPage} />}</Route>
      <Route path="/404" component={NotFound} />
      <Route component={NotFound} />
    </Switch>
  );
  return user && route?.dashboard ? <Suspense fallback={<PanelStartView />}><DashboardLayout key={`${user.id}:${user.role}`}>{content}</DashboardLayout></Suspense> : content;
}

export default function App() {
  useLanguage();
  const overlayContainer = useOverlayContainer();
  return (
    <ErrorBoundary><MotionPolicy><ThemeProvider defaultTheme="light">
      <KumoLocaleProvider translations={{ label: { optional: t("可选"), tooltip: t("更多信息") }, layerDialog: { close: t("关闭"), cancel: t("取消") } }}>
        <KumoPortalProvider container={overlayContainer ?? null}>
          <Toasty toastManager={kumoToastManager}><TooltipProvider><ConfirmDialogProvider>
            <DatabaseHealthGate><PersonalizationLayer /><RuleTaskNotifications /><Router /></DatabaseHealthGate>
          </ConfirmDialogProvider></TooltipProvider></Toasty>
        </KumoPortalProvider>
      </KumoLocaleProvider>
    </ThemeProvider></MotionPolicy></ErrorBoundary>
  );
}
