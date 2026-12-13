/** Shared geometric brand mark for JustForward (architectural J conduit + forward relay prism). */
export const JUSTFORWARD_LOGO = {
  viewBox: "0 0 120 120",
  radius: 26,
  body: "M56 26 H70 V68 C70 83 59 94 44 94 H26 V80 H43 C50.5 80 56 74.5 56 67 V26 Z M26 38 H46 V52 H26 Z",
  chevron: "M76 40 L98 60 L76 80 V67 L85 60 L76 53 Z M76 26 H92 V36 H76 Z",
} as const;

export function logoSecondaryColor(primary: string) {
  return `color-mix(in srgb, ${primary} 72%, #0f172a)`;
}

function xmlAttribute(value: string) {
  return value.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export function defaultLogoSvg(primary = "#131822") {
  const color = primary.trim() || "#131822";
  const isDefaultDark = color === "#131822";
  const stopEnd = isDefaultDark ? "#1c2433" : logoSecondaryColor(color);
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${JUSTFORWARD_LOGO.viewBox}" width="120" height="120" fill="none"><defs><linearGradient id="jf-bg" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="${xmlAttribute(color)}"/><stop offset="100%" stop-color="${xmlAttribute(stopEnd)}"/></linearGradient><linearGradient id="jf-prism" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#38bdf8"/><stop offset="100%" stop-color="#2dd4bf"/></linearGradient></defs><rect width="120" height="120" rx="${JUSTFORWARD_LOGO.radius}" fill="url(#jf-bg)"/><rect x="1.5" y="1.5" width="117" height="117" rx="${Math.max(0, JUSTFORWARD_LOGO.radius - 1)}" stroke="rgba(148,163,184,0.22)" stroke-width="2"/><path d="${JUSTFORWARD_LOGO.body}" fill="#f8fafc"/><path d="${JUSTFORWARD_LOGO.chevron}" fill="url(#jf-prism)"/></svg>`;
}
