import * as React from "react"
import { SpinnerGapIcon } from "@phosphor-icons/react"
import { cn } from "@/lib/utils"
import { IconSwitch } from "./icon-switch"
import { cloneAsChild } from "./overlay-root"

export type ButtonVariant = "default" | "primary" | "destructive" | "secondary-destructive" | "outline" | "secondary" | "ghost" | "link" | "pill"
export type ButtonSize = "default" | "base" | "xs" | "sm" | "lg" | "icon"
export interface ButtonProps extends React.ComponentProps<"button"> { variant?: ButtonVariant | null; size?: ButtonSize | null; asChild?: boolean; loading?: boolean }

const BASE_CLASSES =
  "pearl-button group/button inline-flex shrink-0 items-center justify-center rounded-[8px] border border-transparent bg-clip-padding text-sm font-normal whitespace-nowrap outline-none select-none focus-visible:ring-2 focus-visible:ring-ring/30 disabled:pointer-events-none disabled:opacity-45 [&_svg]:pointer-events-none [&_svg]:shrink-0"

const VARIANT_CLASSES: Record<ButtonVariant, string> = {
  default: "bg-primary text-primary-foreground hover:bg-primary/90",
  primary: "bg-primary text-primary-foreground hover:bg-primary/90",
  pill: "!rounded-full bg-primary px-3 text-primary-foreground hover:bg-primary/90",
  outline: "bg-card text-foreground [box-shadow:var(--geist-shadow-subtle-2)] hover:bg-secondary/70 hover:text-foreground aria-expanded:bg-secondary aria-expanded:text-foreground",
  secondary: "bg-secondary text-secondary-foreground [box-shadow:var(--geist-shadow-subtle-2)] hover:bg-accent aria-expanded:bg-accent aria-expanded:text-foreground",
  ghost: "bg-transparent text-[var(--ink-secondary)] hover:bg-secondary hover:text-foreground aria-expanded:bg-secondary aria-expanded:text-foreground",
  destructive: "bg-destructive/10 text-destructive [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_25%,transparent)] hover:bg-destructive/15 focus-visible:ring-destructive/25",
  "secondary-destructive": "bg-destructive/10 text-destructive [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_25%,transparent)] hover:bg-destructive/15 focus-visible:ring-destructive/25",
  link: "h-auto rounded-none bg-transparent px-0 text-foreground underline-offset-4 hover:bg-transparent hover:underline",
}

const SIZE_CLASSES: Record<ButtonSize, string> = {
  xs: "h-8 min-h-8 min-w-8 gap-1 px-2 text-xs",
  sm: "h-8 min-w-8 gap-2 px-3 text-[13px]",
  default: "h-8 min-w-8 gap-2 px-3 text-sm",
  base: "h-8 min-w-8 gap-2 px-3 text-sm",
  lg: "h-10 min-w-10 gap-2 px-4 text-sm",
  icon: "h-8 w-8 p-0",
}

export function buttonVariants({ variant = "default", size = "default", className }: { variant?: ButtonVariant | null; size?: ButtonSize | null; className?: string } = {}) {
  const v = variant ?? "default", s = size ?? "default"
  return cn(BASE_CLASSES, VARIANT_CLASSES[v] ?? VARIANT_CLASSES.default, SIZE_CLASSES[s] ?? SIZE_CLASSES.default, className)
}

export function Button({ className, variant = "default", size = "default", asChild = false, children, loading, disabled, type, ref, ...props }: ButtonProps) {
  const v = variant ?? "default", s = size ?? "default"
  if (asChild && React.isValidElement(children)) {
    return cloneAsChild(children, buttonVariants({ variant: v, size: s, className }), ref, props, { "data-theme-part": "button" })
  }
  const iconAriaLabel = s === "icon" && !props["aria-label"] && !props["aria-labelledby"] && typeof props.title === "string" && props.title.trim() ? props.title : undefined
  return (
    <button
      ref={ref}
      type={type ?? "button"}
      data-slot="button"
      data-variant={v}
      data-size={s}
      data-theme-part="button"
      data-icon-button={s === "icon" ? "true" : undefined}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={buttonVariants({ variant: v, size: s, className })}
      {...props}
      {...(iconAriaLabel ? { "aria-label": iconAriaLabel } : {})}
    >
      {loading !== undefined ? (
        s === "icon" ? (
          <IconSwitch
            active={Boolean(loading)}
            activeIcon={<SpinnerGapIcon className={cn("h-4 w-4 shrink-0", loading && "justforward-icon-spin")} aria-hidden="true" />}
            inactiveIcon={children}
          />
        ) : (
          <span className="inline-grid place-items-center">
            <span
              className={cn(
                "col-start-1 row-start-1 inline-flex items-center justify-center transition-[opacity,transform,filter] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none",
                s === "xs" ? "gap-1" : "gap-2",
                loading ? "scale-[0.92] opacity-0 blur-[2px]" : "scale-100 opacity-100 blur-0",
              )}
            >
              {children}
            </span>
            <span
              className={cn(
                "pointer-events-none col-start-1 row-start-1 inline-flex items-center justify-center transition-[opacity,transform,filter] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none",
                loading ? "scale-100 opacity-100 blur-0" : "scale-[0.85] opacity-0 blur-[3px]",
              )}
              aria-hidden="true"
            >
              <SpinnerGapIcon className={cn("h-4 w-4 shrink-0", loading && "justforward-icon-spin")} />
            </span>
          </span>
        )
      ) : (
        children
      )}
    </button>
  )
}
