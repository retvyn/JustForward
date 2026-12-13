import * as React from "react"
import { Button as KumoButton, buttonVariants as kumoButtonVariants, type ButtonProps as KumoButtonProps } from "@cloudflare/kumo/components/button"
import { cn } from "@/lib/utils"
import { cloneAsChild } from "./overlay-root"

export type ButtonVariant = "default" | "primary" | "destructive" | "secondary-destructive" | "outline" | "secondary" | "ghost" | "link"
export type ButtonSize = "default" | "base" | "xs" | "sm" | "lg" | "icon"
export interface ButtonProps extends React.ComponentProps<"button"> { variant?: ButtonVariant | null; size?: ButtonSize | null; asChild?: boolean; loading?: boolean }

const VARIANT_MAP: Record<ButtonVariant, NonNullable<KumoButtonProps["variant"]>> = {
  default: "primary", primary: "primary", destructive: "destructive", "secondary-destructive": "secondary-destructive",
  outline: "secondary", secondary: "secondary", ghost: "ghost", link: "ghost",
}
const SIZE_MAP: Record<ButtonSize, { size: NonNullable<KumoButtonProps["size"]>; shape: NonNullable<KumoButtonProps["shape"]> }> = {
  xs: { size: "xs", shape: "base" }, sm: { size: "sm", shape: "base" }, lg: { size: "lg", shape: "base" },
  icon: { size: "base", shape: "square" }, default: { size: "base", shape: "base" }, base: { size: "base", shape: "base" },
}
const BASE_CLASSES = "pearl-button inline-flex items-center justify-center whitespace-nowrap [&_svg]:shrink-0 [&_svg]:pointer-events-none"
const LINK_CLASSES = "text-primary underline-offset-4 hover:underline bg-transparent hover:bg-transparent shadow-none ring-0 px-0 h-auto"

export function buttonVariants({ variant = "default", size = "default", className }: { variant?: ButtonVariant | null; size?: ButtonSize | null; className?: string } = {}) {
  const v = variant ?? "default", { size: mappedSize, shape } = SIZE_MAP[size ?? "default"] ?? SIZE_MAP.default
  return cn(BASE_CLASSES, kumoButtonVariants({ variant: VARIANT_MAP[v], size: mappedSize, shape }), v === "link" && LINK_CLASSES, className)
}

export function Button({ className, variant = "default", size = "default", asChild = false, children, loading, ref, ...props }: ButtonProps) {
  const v = variant ?? "default", s = size ?? "default"
  if (asChild && React.isValidElement(children)) {
    return cloneAsChild(children, cn(buttonVariants({ variant: v, size: s }), className), ref, props, { "data-theme-part": "button" })
  }
  const { size: mappedSize, shape } = SIZE_MAP[s] ?? SIZE_MAP.default
  const iconAriaLabel = s === "icon" && !props["aria-label"] && !props["aria-labelledby"] && typeof props.title === "string" && props.title.trim() ? props.title : undefined
  return (
    <KumoButton ref={ref} data-theme-part="button" data-icon-button={s === "icon" ? "true" : undefined} variant={VARIANT_MAP[v]} size={mappedSize} shape={shape as any} loading={loading} className={cn(BASE_CLASSES, v === "link" && LINK_CLASSES, className)} {...(props as any)} {...(iconAriaLabel ? { "aria-label": iconAriaLabel } : {})}>
      {children}
    </KumoButton>
  )
}
