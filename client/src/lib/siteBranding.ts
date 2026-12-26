import { isValidBrandLogoValue } from "@shared/avatar";

const PREFIX = "justforward.branding.v1:", MAX_BYTES = 200_000;
export type SiteBranding = { siteTitle: string; siteLogoDataUrl: string };
export const defaultSiteBranding: SiteBranding = { siteTitle: "JustForward", siteLogoDataUrl: "" };
export const siteBrandingScope = () => { try { return window.location.origin.replace(/\/+$/, ""); } catch { return ""; } };

export function normalizeSiteBranding(input: { siteTitle?: unknown; siteName?: unknown; siteLogoDataUrl?: unknown }): SiteBranding {
  const logo = typeof input.siteLogoDataUrl === "string" ? input.siteLogoDataUrl.trim() : "";
  const raw = typeof input.siteTitle === "string" ? input.siteTitle : typeof input.siteName === "string" ? input.siteName : "";
  return { siteTitle: raw.trim().slice(0, 160) || "JustForward", siteLogoDataUrl: isValidBrandLogoValue(logo) ? logo : "" };
}
export function readSiteBranding(scope = siteBrandingScope(), allowLegacy = true): SiteBranding {
  if (!scope) return defaultSiteBranding;
  try {
    const raw = window.localStorage.getItem(PREFIX + scope);
    if (raw && raw.length <= MAX_BYTES) {
      const value = JSON.parse(raw);
      if (value?.version === 1 && value.scope === scope) return normalizeSiteBranding(value);
    }
    if (allowLegacy) return normalizeSiteBranding({ siteTitle: window.localStorage.getItem("justforward.siteTitle"), siteLogoDataUrl: window.localStorage.getItem("justforward.siteLogoDataUrl") });
  } catch {}
  return defaultSiteBranding;
}
export function saveSiteBranding(input: { siteTitle?: unknown; siteName?: unknown; siteLogoDataUrl?: unknown }, scope = siteBrandingScope()) {
  const value = normalizeSiteBranding(input);
  if (scope) try { window.localStorage.setItem(PREFIX + scope, JSON.stringify({ version: 1, scope, ...value })); } catch {}
  return value;
}
export const JUSTFORWARD_LOGO = { viewBox: "0 0 120 120", radius: 24, body: "M24 24 H64 L100 60 L64 96 H42 L78 60 L58 40 H24 Z", chevron: "M24 52 H52 L60 60 L34 86 H24 Z" } as const;
export function defaultLogoSvg(primary = "#171717") {
  const fill = (primary.trim() || "#171717").replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const fg = /^#(fff|ffffff|ededed|fafafa|f5f5f5)$/i.test(fill) ? "#0a0a0a" : "#fafafa";
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${JUSTFORWARD_LOGO.viewBox}" width="120" height="120" fill="none"><rect width="120" height="120" rx="${JUSTFORWARD_LOGO.radius}" fill="${fill}"/><path d="${JUSTFORWARD_LOGO.body}" fill="${fg}"/><path d="${JUSTFORWARD_LOGO.chevron}" fill="${fg}" fill-opacity="0.78"/></svg>`;
}
