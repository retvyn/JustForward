export const LOCAL_CAPTCHA_KINDS = ["slider", "word_click", "rotate", "concat"] as const;
export type LocalCaptchaKind = (typeof LOCAL_CAPTCHA_KINDS)[number];
export const AUTH_CAPTCHA_PROVIDERS = ["random", ...LOCAL_CAPTCHA_KINDS] as const;
export type AuthCaptchaProvider = (typeof AUTH_CAPTCHA_PROVIDERS)[number];
export const AUTH_CAPTCHA_MODES = ["turnstile", "local"] as const;
export type AuthCaptchaMode = (typeof AUTH_CAPTCHA_MODES)[number];
export type PublicAuthCaptchaConfig = { enabled: boolean; mode: AuthCaptchaMode; provider: AuthCaptchaProvider; turnstileSiteKey: string };

export function normalizeAuthCaptchaProvider(value: unknown): AuthCaptchaProvider {
  const n = String(value ?? "").trim().toLowerCase();
  if (n === "word_click" || n === "word_image_click") return "word_click";
  return n === "slider" || n === "rotate" || n === "concat" ? n : "random";
}
export const normalizeAuthCaptchaMode = (value: unknown): AuthCaptchaMode =>
  String(value ?? "").trim().toLowerCase() === "turnstile" ? "turnstile" : "local";
