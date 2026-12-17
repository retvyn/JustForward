import { KumoLocaleProvider, KumoPortalProvider } from "@cloudflare/kumo/utils";
import { Toasty } from "@cloudflare/kumo/components/toast";
import { kumoToastManager } from "@/lib/localizedToast";
import { useOverlayContainer } from "@/components/ui/overlay-root";
import { t, useLanguage } from "@/i18n";
import { TooltipProvider } from "@/components/ui/tooltip";
import { ConfirmDialogProvider } from "@/components/ui/confirm-dialog";
import { useAuth } from "@/_core/hooks/useAuth";
import type { ComponentType } from "react";
import { Suspense, lazy, useEffect } from "react";
import { clearSidebarPresentation } from "@/lib/sidebarPresentation";
import NotFound from "@/pages/NotFound";
import { Redirect, Route, Switch, useLocation } from "wouter";
import ErrorBoundary from "./components/ErrorBoundary";
import MotionPolicy from "./components/MotionPolicy";
import { ThemeProvider } from "./contexts/ThemeContext";
import PersonalizationLayer from "./components/PersonalizationLayer";
import RoutePage from "./components/RoutePage";
import { resolveClientRoute, type ClientPage } from "@shared/clientRoutes";
import DatabaseHealthGate from "./components/DatabaseHealthGate";
import PanelStartView from "./components/PanelStartView";
import RuleTaskNotifications from "./components/RuleTaskNotifications";

const DashboardLayout = lazy(() => import("./components/DashboardLayout"));
const ForcePasswordChange = lazy(() => import("./components/ForcePasswordChange"));
const pageComp = (page: ClientPage) => (props: Record<string, any>) => <RoutePage page={page} pageProps={props} />;
const [HomePage, OperationsPage, HostsPage, LoginPage, LookingGlassPage, RulesPage, SettingsPage, TunnelsPage, UsersPage] =
  (["Home", "Operations", "Hosts", "Login", "LookingGlass", "Rules", "Settings", "Tunnels", "Users"] as const).map(pageComp);

function AdminRoute({ component: Component }: { component: ComponentType<any> }) {
  const { user, loading } = useAuth();
  if (loading) return <PanelStartView />;
  if (!user) return <Redirect to="/login" />;
  return user.role !== "admin" ? <Redirect to="/" /> : <Component />;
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
    <ErrorBoundary>
      <MotionPolicy>
        <ThemeProvider defaultTheme="light">
          <KumoLocaleProvider translations={{ label: { optional: t("可选"), tooltip: t("更多信息") }, layerDialog: { close: t("关闭"), cancel: t("取消") } }}>
            <KumoPortalProvider container={overlayContainer ?? null}>
              <Toasty toastManager={kumoToastManager}>
                <TooltipProvider>
                  <ConfirmDialogProvider>
                    <DatabaseHealthGate>
                      <PersonalizationLayer />
                      <RuleTaskNotifications />
                      <Router />
                    </DatabaseHealthGate>
                  </ConfirmDialogProvider>
                </TooltipProvider>
              </Toasty>
            </KumoPortalProvider>
          </KumoLocaleProvider>
        </ThemeProvider>
      </MotionPolicy>
    </ErrorBoundary>
  );
}
