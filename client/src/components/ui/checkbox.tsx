import type * as React from "react"
import { Checkbox as KumoCheckbox } from "@cloudflare/kumo/components/checkbox"
import { slot } from "./overlay-root"

export type CheckboxProps = React.ComponentProps<typeof KumoCheckbox>
export const Checkbox = slot(KumoCheckbox, "shrink-0")
