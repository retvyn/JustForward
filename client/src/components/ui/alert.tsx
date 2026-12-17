import * as React from "react"
import { Banner, BannerVariant } from "@cloudflare/kumo/components/banner"
import { cn } from "@/lib/utils"
import { slot } from "./overlay-root"

export type AlertVariant = "default" | "destructive" | "warning" | "info"
const ALERT_VARIANTS: Record<AlertVariant, string> = {
  default: "bg-card text-foreground [box-shadow:var(--geist-shadow-subtle-2)]",
  destructive: "bg-card text-destructive [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_35%,transparent)] [&>svg]:text-destructive",
  warning: "bg-card text-foreground [box-shadow:var(--geist-shadow-subtle-2)] [&>svg]:text-foreground",
  info: "bg-card text-foreground [box-shadow:var(--geist-shadow-subtle-2)] [&>svg]:text-muted-foreground",
}

export const Alert = ({ className, variant = "default", ...props }: React.ComponentProps<"div"> & { variant?: AlertVariant | null }) => {
  const key = variant ?? "default"
  return (
    <div
      role="alert"
      data-kumo-component="Banner"
      data-variant={key}
      className={cn(
        "pearl-alert relative w-full rounded-[6px] border-0 bg-clip-padding px-4 py-3 text-[13px] [&>svg+div]:translate-y-[-2px] [&>svg]:absolute [&>svg]:left-4 [&>svg]:top-3.5 [&>svg]:text-current [&>svg~*]:pl-6",
        ALERT_VARIANTS[key],
        className,
      )}
      {...props}
    />
  )
}
export const AlertTitle = slot("h5", "mb-1 font-medium text-[13px] leading-snug tracking-[-0.01em]", { "data-slot": "alert-title" })
export const AlertDescription = slot("div", "text-[12px] leading-[1.54] text-muted-foreground [&_p]:leading-relaxed", { "data-slot": "alert-description" })
export { Banner, BannerVariant }
