import * as React from "react"
import { cn } from "@/lib/utils"

export type BadgeVariant = "default" | "primary" | "secondary" | "destructive" | "outline" | "success" | "terminal" | "warning" | "error" | "info" | "neutral" | "pill"
export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> { variant?: BadgeVariant | null }

const BASE_BADGE_CLASSES =
  "group/badge inline-flex min-h-5 w-fit shrink-0 items-center justify-center gap-1 rounded-[6px] border border-transparent bg-clip-padding px-2 py-0.5 font-mono text-[11px] leading-[1.2] font-normal tracking-[0.04em] tabular-nums whitespace-nowrap transition-[background-color,color,border-color,box-shadow] duration-150 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg]:size-3"

const BADGE_CLASSES: Record<BadgeVariant, string> = {
  default: "bg-primary text-primary-foreground",
  primary: "bg-primary text-primary-foreground",
  secondary: "border-border bg-secondary text-foreground",
  destructive: "border-destructive/25 bg-destructive/10 text-destructive",
  error: "border-destructive/25 bg-destructive/10 text-destructive",
  outline: "border-border bg-transparent text-foreground",
  success: "border-border bg-card text-[var(--ink-terminal)]",
  terminal: "border-border bg-card text-[var(--ink-terminal)]",
  warning: "border-border bg-card text-[var(--ink-secondary)]",
  info: "border-border bg-secondary text-[var(--ink-secondary)]",
  neutral: "border-border bg-secondary text-muted-foreground",
  pill: "rounded-full border-border bg-card px-2 text-foreground",
}

export const badgeVariants = ({ variant = "default" }: { variant?: BadgeVariant | null } = {}) =>
  cn(BASE_BADGE_CLASSES, BADGE_CLASSES[variant ?? "default"] ?? BADGE_CLASSES.default)

export function Badge({ className, variant = "default", children, ...props }: BadgeProps) {
  const key = variant ?? "default"
  return (
    <span data-slot="badge" data-variant={key} data-kumo-component="Badge" className={cn(badgeVariants({ variant: key }), className)} {...props}>
      {children}
    </span>
  )
}
