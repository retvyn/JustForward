/**
 * Shared geometric brand mark for JustForward.
 * Precision 45-degree interlocking twin-prism forward conduit on a 120x120 Swiss grid:
 * outer ingress-to-egress relay spearhead + nested forward packet prism centered at (60, 60).
 */
export const JUSTFORWARD_LOGO = {
  viewBox: "0 0 120 120",
  radius: 24,
  body: "M24 24 H64 L100 60 L64 96 H42 L78 60 L58 40 H24 Z",
  chevron: "M24 52 H52 L60 60 L34 86 H24 Z",
} as const;

export function logoSecondaryColor(primary: string) {
  return `color-mix(in srgb, ${primary} 72%, #171717)`;
}

function xmlAttribute(value: string) {
  return value.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export function defaultLogoSvg(primary = "#171717") {
  const fill = primary.trim() || "#171717";
  const fg = /^#(fff|ffffff|ededed|fafafa|f5f5f5)$/i.test(fill) ? "#0a0a0a" : "#fafafa";
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${JUSTFORWARD_LOGO.viewBox}" width="120" height="120" fill="none"><rect width="120" height="120" rx="${JUSTFORWARD_LOGO.radius}" fill="${xmlAttribute(fill)}"/><path d="${JUSTFORWARD_LOGO.body}" fill="${fg}"/><path d="${JUSTFORWARD_LOGO.chevron}" fill="${fg}" fill-opacity="0.78"/></svg>`;
}
