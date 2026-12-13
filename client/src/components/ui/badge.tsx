import * as React from "react"
import { Badge as KumoBadge, KUMO_BADGE_BASE_STYLES, type BadgeVariant as KumoBadgeVariant } from "@cloudflare/kumo/components/badge"
import { cn } from "@/lib/utils"

export type BadgeVariant = "default" | "primary" | "secondary" | "destructive" | "outline" | "success" | "warning" | "error" | "info" | "neutral"
export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> { variant?: BadgeVariant | null }

const BADGE_CLASSES: Record<BadgeVariant, string> = {
  default: "border-transparent bg-primary text-primary-foreground",
  primary: "border-transparent bg-primary text-primary-foreground",
  secondary: "border-transparent bg-secondary text-secondary-foreground",
  destructive: "border-transparent bg-destructive text-destructive-foreground",
  outline: "border border-kumo-fill bg-kumo-base text-kumo-default",
  success: "border-transparent bg-kumo-success-tint text-kumo-success",
  warning: "border-transparent bg-kumo-warning-tint text-kumo-warning",
  error: "border-transparent bg-kumo-danger-tint text-kumo-danger",
  info: "border-transparent bg-kumo-info-tint text-kumo-info",
  neutral: "border-transparent bg-kumo-badge-neutral text-white",
}
const KUMO_OVERRIDES: Partial<Record<BadgeVariant, string>> = {
  default: "bg-primary text-primary-foreground", secondary: "bg-secondary text-secondary-foreground", destructive: "bg-destructive text-destructive-foreground",
}

export const badgeVariants = ({ variant = "default" }: { variant?: BadgeVariant | null } = {}) =>
  cn(KUMO_BADGE_BASE_STYLES, "[&_svg]:shrink-0", BADGE_CLASSES[variant ?? "default"])

export function Badge({ className, variant = "default", children, ...props }: BadgeProps) {
  const key = variant ?? "default"
  return Object.keys(props).length === 0
    ? <KumoBadge variant={(key === "default" ? "primary" : key) as KumoBadgeVariant} className={cn("[&_svg]:shrink-0", KUMO_OVERRIDES[key], className)}>{children}</KumoBadge>
    : <span data-kumo-component="Badge" className={cn(badgeVariants({ variant: key }), className)} {...props}>{children}</span>
}
