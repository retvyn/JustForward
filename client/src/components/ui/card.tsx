import * as React from "react"
import { LayerCard } from "@cloudflare/kumo/components/layer-card"
import { cn } from "@/lib/utils"
import { slot } from "./overlay-root"

type CardProps = React.ComponentProps<"div"> & {
  enterIndex?: number; disableEnterAnimation?: boolean; variant?: "default" | "featured"; interactive?: boolean; hoverable?: boolean
}

const isDialogMotionLocked = () => typeof document !== "undefined" && (
  document.body.hasAttribute("data-dialog-motion-lock") || document.body.hasAttribute("data-dialog-scroll-lock") ||
  document.body.hasAttribute("data-scroll-locked") || Date.now() < Number(document.body.dataset.dialogMotionLockUntil || "0")
)

export function Card({ className, style, enterIndex, disableEnterAnimation, variant = "default", interactive = false, hoverable = false, ref, ...props }: CardProps) {
  const [animateEnter, setAnimateEnter] = React.useState(() => !disableEnterAnimation && !isDialogMotionLocked())
  const delay = Math.min(Math.max(enterIndex ?? 0, 0), 12) * 45
  React.useEffect(() => {
    if (!animateEnter) return
    const timer = window.setTimeout(() => setAnimateEnter(false), (enterIndex === undefined ? 360 : delay) + 420)
    return () => window.clearTimeout(timer)
  }, [animateEnter, delay, enterIndex])

  return (
    <LayerCard
      data-theme-part="card" data-kumo-component="LayerCard" ref={ref as any} {...(props as any)}
      style={enterIndex === undefined ? style : ({ ...style, "--card-enter-delay": `${delay}ms` } as React.CSSProperties)}
      className={cn(
        "pearl-card rounded-xl border border-kumo-hairline bg-kumo-base text-kumo-default shadow-none ring-0 overflow-visible transition-[border-color,box-shadow,transform] duration-200",
        variant === "featured" && "pearl-card-featured", interactive && "pearl-card-interactive", hoverable && "pearl-hover-card", animateEnter && "stagger-card", className,
      )}
    />
  )
}

export const CardHeader = slot("div", "pearl-card-header flex min-w-0 flex-col space-y-1.5")
export const CardTitle = slot("div", "min-w-0 break-words [&>svg]:shrink-0 text-lg font-semibold leading-snug tracking-tight")
export const CardDescription = slot("div", "min-w-0 [overflow-wrap:anywhere] text-sm leading-relaxed text-muted-foreground")
export const CardContent = slot("div", "pearl-card-content min-w-0")
export const CardFooter = slot("div", "pearl-card-footer flex min-w-0 items-center")
