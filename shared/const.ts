export const COOKIE_NAME = "app_session_id";
export const TEN_DAYS_MS = 1000 * 60 * 60 * 24 * 10;
export const UNAUTHED_ERR_MSG = "Please login (10001)";
export const NOT_ADMIN_ERR_MSG = "You do not have required permission (10002)";
export const ACCOUNT_DISABLED_ERR_MSG = "账户已被禁用，请联系管理员";
export const SESSION_REPLACED_ERR_MSG = "账号已在其他地方登录，请重新登录";
export const PASSWORD_CHANGE_REQUIRED_ERR_MSG = "PASSWORD_CHANGE_REQUIRED";
export const DATABASE_UNAVAILABLE_MESSAGE = "数据库暂时不可用，请查看数据库异常提示";
export const SERVICE_BUSY_MESSAGE = "服务繁忙，请稍后重试";
/** Remote metadata is refreshed on administrator visits, never by an idle timer. */
export const ADMIN_VISIT_CHECK_INTERVAL_MS = 30 * 60_000;

export type DatabaseHealth = {
  state: "checking" | "healthy" | "unavailable" | "not_configured";
  databaseType: "mysql" | "postgresql" | "sqlite" | null;
  checkedAt: string | null; unavailableSince: string | null;
  reason: { code: string; message: string; suggestion: string } | null; restartRequired: boolean;
};

export const LOCAL_CAPTCHA_KINDS = ["slider", "word_click", "rotate", "concat"] as const;
export type LocalCaptchaKind = (typeof LOCAL_CAPTCHA_KINDS)[number];
export const AUTH_CAPTCHA_PROVIDERS = ["random", ...LOCAL_CAPTCHA_KINDS] as const;
export type AuthCaptchaProvider = (typeof AUTH_CAPTCHA_PROVIDERS)[number];
export type AuthCaptchaMode = "turnstile" | "local";
export type PublicAuthCaptchaConfig = { enabled: boolean; mode: AuthCaptchaMode; provider: AuthCaptchaProvider; turnstileSiteKey: string };

export function normalizeAuthCaptchaProvider(value: unknown): AuthCaptchaProvider {
  const n = String(value ?? "").trim().toLowerCase();
  return n === "word_click" || n === "word_image_click" ? "word_click" : n === "slider" || n === "rotate" || n === "concat" ? n : "random";
}
export const normalizeAuthCaptchaMode = (value: unknown): AuthCaptchaMode =>
  String(value ?? "").trim().toLowerCase() === "turnstile" ? "turnstile" : "local";

export type PanelMigrationScope = "essential" | "full";
export const normalizePanelMigrationScope = (value: unknown): PanelMigrationScope =>
  String(value || "").trim().toLowerCase() === "essential" ? "essential" : "full";

export type PageRequest = { page?: number; pageSize?: number };
export type PageResult<T> = { items: T[]; page: number; pageSize: number; totalItems: number; totalPages: number };
export type PageWindow = { page: number; pageSize: number; offset: number };

export function pageWindowForTotal(input: PageRequest | null | undefined, totalItems: number, defaultPageSize = 12): PageWindow {
  const pageSize = Math.min(100, Math.max(1, Math.floor(Number(input?.pageSize) || defaultPageSize)));
  const totalPages = Math.max(1, Math.ceil(Math.max(0, Math.floor(Number(totalItems) || 0)) / pageSize));
  const page = Math.min(Math.max(1, Math.floor(Number(input?.page) || 1)), totalPages);
  return { page, pageSize, offset: (page - 1) * pageSize };
}
export function pageResult<T>(items: T[], totalItems: number, input: PageRequest | null | undefined, defaultPageSize = 12): PageResult<T> {
  const safeTotal = Math.max(0, Math.floor(Number(totalItems) || 0)), { page, pageSize } = pageWindowForTotal(input, safeTotal, defaultPageSize);
  return { items, page, pageSize, totalItems: safeTotal, totalPages: Math.max(1, Math.ceil(safeTotal / pageSize)) };
}
