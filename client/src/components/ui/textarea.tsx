import type * as React from "react"
import { kumoFieldClass } from "./input"

export const Textarea = ({ className, "aria-invalid": ariaInvalid, ...props }: React.ComponentProps<"textarea">) => (
  <textarea
    data-slot="textarea"
    data-kumo-component="Textarea"
    aria-invalid={ariaInvalid}
    className={kumoFieldClass("min-h-[84px] py-2", "h-auto text-sm leading-relaxed", ariaInvalid, className)}
    {...props}
  />
)
