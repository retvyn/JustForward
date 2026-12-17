import { slot } from "./overlay-root"

export const Label = slot(
  "label",
  "block text-[13px] font-normal leading-5 text-[var(--ink-secondary)] peer-disabled:cursor-not-allowed peer-disabled:opacity-60",
  { "data-kumo-component": "Label", "data-slot": "label" },
)
