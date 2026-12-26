import { ACCOUNT_DISABLED_ERR_MSG, DATABASE_UNAVAILABLE_MESSAGE, SESSION_REPLACED_ERR_MSG, UNAUTHED_ERR_MSG } from "@shared/const";

export const AUTH_SESSION_CHECK_INTERVAL_MS = 15_000, LOGIN_NOTICE_STORAGE_KEY = "justforward.loginNotice", LOGIN_NOTICE_EVENT = "justforward:login-notice", SESSION_EXPIRED_NOTICE = "登录状态已失效，请重新登录";
export const isAuthenticationFailure = (err: unknown) => { const m = (err as { message?: string } | null)?.message; return m === UNAUTHED_ERR_MSG || m === ACCOUNT_DISABLED_ERR_MSG || m === SESSION_REPLACED_ERR_MSG; };
export function pickLoginNotice(existing: string | null | undefined, msg: string): string | null {
  if (msg === SESSION_REPLACED_ERR_MSG || msg === ACCOUNT_DISABLED_ERR_MSG) return msg;
  if (msg !== UNAUTHED_ERR_MSG) return null;
  return existing === SESSION_REPLACED_ERR_MSG || existing === ACCOUNT_DISABLED_ERR_MSG ? existing : SESSION_EXPIRED_NOTICE;
}
export function shouldRetryQuery(failureCount: number, error: unknown) {
  if (isAuthenticationFailure(error)) return false;
  const v = error as { message?: string; data?: { code?: string; httpStatus?: number } } | null;
  return v?.message !== DATABASE_UNAVAILABLE_MESSAGE && v?.data?.code !== "SERVICE_UNAVAILABLE" && v?.data?.code !== "TOO_MANY_REQUESTS" && v?.data?.httpStatus !== 503 && v?.data?.httpStatus !== 429 && failureCount < 1;
}
type PollingQuery = { state: { status: string; data?: unknown; error: unknown; errorUpdateCount: number } };
const failures = new WeakMap<object, { errorUpdateCount: number; count: number }>();
export function adaptivePollingInterval(interval: number | false) {
  return (q: PollingQuery): number | false => {
    if (interval === false) return false;
    if (q.state.status !== "error") { failures.delete(q); return interval; }
    if (isAuthenticationFailure(q.state.error)) return false;
    const prev = failures.get(q), count = prev ? prev.count + (prev.errorUpdateCount !== q.state.errorUpdateCount ? 1 : 0) : 1;
    failures.set(q, { errorUpdateCount: q.state.errorUpdateCount, count });
    return Math.max(interval, Math.min(30_000, 5_000 * 2 ** Math.min(count - 1, 3)));
  };
}
const authRetry = adaptivePollingInterval(3000);
export const retryAuthCheck = (q: PollingQuery) => (q.state.status === "error" ? authRetry(q) : (failures.delete(q), q.state.data ? AUTH_SESSION_CHECK_INTERVAL_MS : false));
export const isAuthCheckPending = (user: unknown, loading: boolean, error: unknown) => loading || (user === undefined && !!error && !isAuthenticationFailure(error));
export const POLLING_INTERVALS = { realtime: 1_000, interactive: 1_500, live: 2_000, active: 3_000, fast: 5_000, log: 10_000, normal: 15_000, slow: 30_000 } as const;
export type PollingIntervalName = keyof typeof POLLING_INTERVALS;
export const pollingInterval = (name: PollingIntervalName, enabled = true): number | false => (enabled ? POLLING_INTERVALS[name] : false);
export const visiblePollingInterval = pollingInterval;
export const MANUAL_PROBE_QUERY_PATHS = new Set(["tunnels.test", "tunnels.getById"]);
export async function fetchManualProbe(fetcher: typeof fetch, input: RequestInfo | URL, init?: RequestInit, timeoutMs = 30_000): Promise<Response> {
  const controller = new AbortController(), source = init?.signal || (input instanceof Request ? input.signal : undefined), abort = () => controller.abort(source?.reason);
  const safeTimeout = Number.isFinite(timeoutMs) ? Math.min(2_147_483_647, Math.max(10, Math.floor(timeoutMs))) : 30_000;
  let timer: ReturnType<typeof setTimeout> | undefined;
  if (source?.aborted) abort();
  else { source?.addEventListener("abort", abort, { once: true }); timer = setTimeout(() => controller.abort(new DOMException("Probe request timed out", "TimeoutError")), safeTimeout); }
  try {
    const res = await fetcher(input, { ...init, signal: controller.signal, cache: "no-store" }), body = await res.arrayBuffer();
    return new Response([204, 205, 304].includes(res.status) ? null : body, { status: res.status, statusText: res.statusText, headers: res.headers });
  } finally { if (timer !== undefined) clearTimeout(timer); source?.removeEventListener("abort", abort); }
}
