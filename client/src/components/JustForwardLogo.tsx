import { cn } from "@/lib/utils";
import { JUSTFORWARD_LOGO } from "@/lib/brandLogo";

export interface JustForwardLogoProps {
  size?: number | string;
  className?: string;
  alt?: string;
  src?: string | null;
  markOnly?: boolean;
}

/**
 * JustForward monochrome Paper/Carbon brand emblem.
 * Interlocking twin-prism forward conduit mark in disciplined Vercel/Swiss monochrome ink.
 */
export function JustForwardLogo({
  size = 24,
  className,
  alt = "JustForward",
  src,
  markOnly = false,
}: JustForwardLogoProps) {
  const dim = typeof size === "number" ? `${size}px` : size;
  const decorative = alt === "";

  if (src) {
    return (
      <img
        src={src}
        alt={alt}
        aria-hidden={decorative || undefined}
        style={{ width: dim, height: dim }}
        className={cn("shrink-0 rounded-[4px] object-contain", className)}
      />
    );
  }

  return (
    <svg
      viewBox={JUSTFORWARD_LOGO.viewBox}
      width={dim}
      height={dim}
      fill="none"
      shapeRendering="geometricPrecision"
      xmlns="http://www.w3.org/2000/svg"
      className={cn("shrink-0 select-none text-[var(--triangle-ink)]", className)}
      role={decorative ? undefined : "img"}
      aria-label={decorative ? undefined : alt}
      aria-hidden={decorative || undefined}
    >
      {!markOnly && <rect width="120" height="120" rx={JUSTFORWARD_LOGO.radius} fill="currentColor" />}
      <path d={JUSTFORWARD_LOGO.body} fill={markOnly ? "currentColor" : "var(--background)"} />
      <path
        d={JUSTFORWARD_LOGO.chevron}
        fill={markOnly ? "currentColor" : "var(--background)"}
        opacity={markOnly ? 0.68 : 0.78}
      />
    </svg>
  );
}

export default JustForwardLogo;
