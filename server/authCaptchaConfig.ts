import { getSetting } from "./repositories/settingsRepository";
import { normalizeAuthCaptchaProvider, type AuthCaptchaMode, type AuthCaptchaProvider, type PublicAuthCaptchaConfig } from "../shared/authCaptcha";

export type AuthCaptchaRuntimeConfig = { enabled: boolean; mode: AuthCaptchaMode; provider: AuthCaptchaProvider; turnstileSiteKey: string; turnstileSecretKey: string };

export function resolveAuthCaptchaConfig(s: { authCaptchaEnabled?: string | null; authCaptchaProvider?: string | null; authTurnstileSiteKey?: string | null; authTurnstileSecretKey?: string | null }): AuthCaptchaRuntimeConfig {
  const turnstileSiteKey = String(s.authTurnstileSiteKey ?? "").trim(), turnstileSecretKey = String(s.authTurnstileSecretKey ?? "").trim();
  return { enabled: s.authCaptchaEnabled !== "false", mode: turnstileSiteKey && turnstileSecretKey ? "turnstile" : "local", provider: normalizeAuthCaptchaProvider(s.authCaptchaProvider), turnstileSiteKey, turnstileSecretKey };
}

export const toPublicAuthCaptchaConfig = (c: AuthCaptchaRuntimeConfig): PublicAuthCaptchaConfig => ({ enabled: c.enabled, mode: c.mode, provider: c.provider, turnstileSiteKey: c.mode === "turnstile" ? c.turnstileSiteKey : "" });

export async function getAuthCaptchaConfig(): Promise<AuthCaptchaRuntimeConfig> {
  const [authCaptchaEnabled, authCaptchaProvider, authTurnstileSiteKey, authTurnstileSecretKey] = await Promise.all(["authCaptchaEnabled", "authCaptchaProvider", "authTurnstileSiteKey", "authTurnstileSecretKey"].map((k) => getSetting(k)));
  return resolveAuthCaptchaConfig({ authCaptchaEnabled, authCaptchaProvider, authTurnstileSiteKey, authTurnstileSecretKey });
}
