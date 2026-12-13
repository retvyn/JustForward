import { useId } from "react";
import { cn } from "@/lib/utils";
import { JUSTFORWARD_LOGO } from "@/lib/brandLogo";

interface JustForwardLogoProps { size?: number | string; className?: string; alt?: string; src?: string | null; markOnly?: boolean }

export function JustForwardLogo({ size = 28, className, alt = "JustForward", src, markOnly = false }: JustForwardLogoProps) {
  const uid = useId().replace(/:/g, ""), dim = typeof size === "number" ? `${size}px` : size, decorative = alt === "";
  if (src) return <img src={src} alt={alt} aria-hidden={decorative || undefined} style={{ width: dim, height: dim }} className={cn("shrink-0 object-contain", className)} />;
  return <svg viewBox={JUSTFORWARD_LOGO.viewBox} width={dim} height={dim} fill="none" xmlns="http://www.w3.org/2000/svg" className={cn("shrink-0 select-none", className)} role={decorative ? undefined : "img"} aria-label={decorative ? undefined : alt} aria-hidden={decorative || undefined}>
    <defs>
      <linearGradient id={`jf-logo-bg-${uid}`} x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stopColor="#131822" /><stop offset="100%" stopColor="#1c2433" /></linearGradient>
      <linearGradient id={`jf-logo-prism-${uid}`} x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stopColor="#38bdf8" /><stop offset="100%" stopColor="#2dd4bf" /></linearGradient>
    </defs>
    {!markOnly && <><rect width="120" height="120" rx={JUSTFORWARD_LOGO.radius} fill={`url(#jf-logo-bg-${uid})`} /><rect x="1.5" y="1.5" width="117" height="117" rx={JUSTFORWARD_LOGO.radius - 1} stroke="rgba(148,163,184,0.22)" strokeWidth="2" /></>}
    <path d={JUSTFORWARD_LOGO.body} fill={markOnly ? "var(--text-color-kumo-strong, #0f172a)" : "#f8fafc"} />
    <path d={JUSTFORWARD_LOGO.chevron} fill={`url(#jf-logo-prism-${uid})`} />
  </svg>;
}

export default JustForwardLogo;
