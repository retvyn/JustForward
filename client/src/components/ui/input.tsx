import * as React from "react"
import { cn } from "@/lib/utils"

export const kumoFieldClass = (pre: string, post: string, ariaInvalid: React.AriaAttributes["aria-invalid"], className?: string) => {
  const err = ariaInvalid === true || ariaInvalid === "true"
  return cn(
    "pearl-field flex min-w-0 w-full rounded-[6px] border border-input bg-card bg-clip-padding px-3 text-sm text-foreground shadow-none transition-[border-color,background-color,color,box-shadow] duration-150 outline-none placeholder:text-[var(--ink-subtle)] hover:border-foreground/20 focus-visible:border-foreground focus-visible:ring-2 focus-visible:ring-ring/20 disabled:pointer-events-none disabled:cursor-not-allowed disabled:bg-muted/60 disabled:opacity-50",
    pre,
    post,
    err && "border-destructive focus-visible:border-destructive focus-visible:ring-destructive/20",
    className,
  )
}

export const Input = ({ className, "aria-invalid": ariaInvalid, ...props }: React.ComponentProps<"input">) => (
  <input
    data-slot="input"
    data-theme-part="input"
    data-kumo-component="Input"
    aria-invalid={ariaInvalid}
    className={kumoFieldClass("h-8 py-1 file:inline-flex file:h-6 file:border-0 file:bg-transparent file:text-sm file:font-normal file:text-foreground", "text-sm", ariaInvalid, className)}
    {...props}
  />
)
