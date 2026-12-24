import * as React from "react"
import { cn } from "@/lib/utils"
import { slot } from "./overlay-root"

type CardProps = React.ComponentProps<"div"> & {
  disableEnterAnimation?: boolean; variant?: "default" | "featured" | "inverted"; interactive?: boolean; hoverable?: boolean
}

const isDialogMotionLocked = () => typeof document !== "undefined" && (
  document.body.hasAttribute("data-dialog-motion-lock") || document.body.hasAttribute("data-dialog-scroll-lock") ||
  document.body.hasAttribute("data-scroll-locked") || Date.now() < Number(document.body.dataset.dialogMotionLockUntil || "0")
)

export function Card({ className, style, disableEnterAnimation, variant = "default", interactive = false, hoverable = false, ref, ...props }: CardProps) {
  const [animateEnter, setAnimateEnter] = React.useState(() => !disableEnterAnimation && !isDialogMotionLocked())
  React.useEffect(() => {
    if (!animateEnter) return
    const timer = window.setTimeout(() => setAnimateEnter(false), 520)
    return () => window.clearTimeout(timer)
  }, [animateEnter])

  return (
    <div
      data-theme-part="card"
      data-slot="card"
      ref={ref}
      {...props}
      style={style}
      className={cn(
        variant === "inverted"
          ? "geist-card-inverted overflow-visible"
          : cn(
              "pearl-card rounded-[12px] bg-card bg-clip-padding text-card-foreground border-0 overflow-visible transition-[box-shadow,background-color,opacity] duration-150",
              variant === "featured"
                ? "pearl-card-featured [box-shadow:var(--geist-shadow-elevated)]"
                : "[box-shadow:var(--geist-shadow-subtle)]",
            ),
        interactive && "pearl-card-interactive",
        hoverable && "pearl-hover-card",
        animateEnter && "stagger-card",
        className,
      )}
    />
  )
}

export const CardHeader = slot("div", "pearl-card-header flex min-w-0 flex-col space-y-1", { "data-slot": "card-header" })
export const CardTitle = slot("div", "min-w-0 break-words [&>svg]:shrink-0 font-heading text-[15px] font-[450] leading-snug tracking-[-0.02em] text-foreground", { "data-slot": "card-title" })
export const CardDescription = slot("div", "min-w-0 [overflow-wrap:anywhere] text-[13px] leading-[1.54] text-muted-foreground", { "data-slot": "card-description" })
export const CardContent = slot("div", "pearl-card-content min-w-0", { "data-slot": "card-content" })
export const CardFooter = slot("div", "pearl-card-footer flex min-w-0 items-center", { "data-slot": "card-footer" })
