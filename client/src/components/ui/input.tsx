import * as React from "react"
import { inputVariants } from "@cloudflare/kumo/components/input"
import { cn } from "@/lib/utils"

export const kumoFieldClass = (pre: string, post: string, ariaInvalid: React.AriaAttributes["aria-invalid"], className?: string) => {
  const err = ariaInvalid === true || ariaInvalid === "true"
  return cn(
    "pearl-field flex min-w-0 w-full rounded-lg bg-kumo-control px-3 text-sm text-kumo-default ring-1 ring-kumo-line transition-shadow duration-150 placeholder:text-kumo-placeholder hover:ring-kumo-interact focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand/45 disabled:cursor-not-allowed disabled:opacity-50",
    pre, inputVariants({ variant: err ? "error" : "default", size: "base" }), post, err && "ring-kumo-danger focus-visible:ring-kumo-danger/45", className,
  )
}

export const Input = ({ className, "aria-invalid": ariaInvalid, ...props }: React.ComponentProps<"input">) => (
  <input data-theme-part="input" data-kumo-component="Input" aria-invalid={ariaInvalid} className={kumoFieldClass("h-9 py-1.5 file:border-0 file:bg-transparent file:text-sm file:font-medium", "h-9 text-sm", ariaInvalid, className)} {...props} />
)
