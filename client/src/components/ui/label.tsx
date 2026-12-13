import { labelVariants as kumoLabelVariants } from "@cloudflare/kumo/components/label"
import { cn } from "@/lib/utils"
import { slot } from "./overlay-root"

export const Label = slot("label", cn(kumoLabelVariants().replace(/(?:^|\s)m-0(?=\s|$)/g, " ").trim(), "block text-sm font-medium leading-5 text-kumo-default peer-disabled:cursor-not-allowed peer-disabled:opacity-70"), { "data-kumo-component": "Label" })
