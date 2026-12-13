import { Avatar as AvatarPrimitive } from "@cloudflare/kumo/primitives/avatar"
import { slot } from "./overlay-root"

export const Avatar = slot(AvatarPrimitive.Root, "relative flex h-10 w-10 shrink-0 overflow-hidden rounded-full")
export const AvatarImage = slot(AvatarPrimitive.Image, "aspect-square h-full w-full object-cover")
export const AvatarFallback = slot(AvatarPrimitive.Fallback, "flex h-full w-full items-center justify-center rounded-full bg-kumo-recessed text-kumo-default")
