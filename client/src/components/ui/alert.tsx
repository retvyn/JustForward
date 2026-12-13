import * as React from "react"
import { Banner, BannerVariant } from "@cloudflare/kumo/components/banner"
import { cn } from "@/lib/utils"
import { slot } from "./overlay-root"

export type AlertVariant = "default" | "destructive" | "warning" | "info"
const ALERT_VARIANTS: Record<AlertVariant, string> = {
  default: "bg-kumo-base text-kumo-default border-kumo-hairline",
  destructive: "bg-kumo-danger-tint border-kumo-danger/40 text-kumo-danger [&>svg]:text-kumo-danger",
  warning: "bg-kumo-warning-tint border-kumo-warning/40 text-kumo-warning [&>svg]:text-kumo-warning",
  info: "bg-kumo-info-tint border-kumo-info/40 text-kumo-info [&>svg]:text-kumo-info",
}

export const Alert = ({ className, variant = "default", ...props }: React.ComponentProps<"div"> & { variant?: AlertVariant | null }) => {
  const key = variant ?? "default"
  return <div role="alert" data-kumo-component="Banner" data-variant={key} className={cn("pearl-alert relative w-full rounded-lg border px-4 py-3 text-sm [&>svg+div]:translate-y-[-3px] [&>svg]:absolute [&>svg]:left-4 [&>svg]:top-4 [&>svg]:text-current [&>svg~*]:pl-7", ALERT_VARIANTS[key], className)} {...props} />
}
export const AlertTitle = slot("h5", "mb-1 font-medium leading-none tracking-tight")
export const AlertDescription = slot("div", "text-sm [&_p]:leading-relaxed")
export { Banner, BannerVariant }
