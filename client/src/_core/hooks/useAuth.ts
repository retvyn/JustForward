import { trpc } from "@/lib/trpc";
import { clearSidebarPresentation } from "@/lib/sidebarPresentation";
import { isAuthCheckPending, retryAuthCheck } from "@/lib/queryPolicy";

export function useAuth() {
  const { data: user, isLoading, error } = trpc.auth.me.useQuery(undefined, { retry: false, refetchOnWindowFocus: (q) => (q.state.data ? "always" : false), refetchInterval: retryAuthCheck, refetchIntervalInBackground: false });
  const logoutMutation = trpc.auth.logout.useMutation({ onSuccess: () => { clearSidebarPresentation(); window.location.href = "/login"; } });
  return { user: user ?? null, loading: isAuthCheckPending(user, isLoading, error), logout: () => logoutMutation.mutate() };
}
