import { Avatar as AvatarPrimitive } from "@cloudflare/kumo/primitives/avatar";
import { avatarInitial, avatarSrc } from "@/lib/avatar";
import { cn } from "@/lib/utils";

type UserAvatarProps = { user?: { id?: number | string | null; username?: string | null; name?: string | null; avatar?: string | null } | null; className?: string; imageClassName?: string; decorative?: boolean };

export function UserAvatar({ user, className, imageClassName, decorative = false }: UserAvatarProps) {
  const raw = String(user?.avatar || "").trim();
  const isCustomImage = raw.startsWith("data:image/") && !raw.startsWith("data:image/svg+xml");
  const src = avatarSrc(user?.avatar, user?.id || user?.username || user?.name);
  return (
    <AvatarPrimitive.Root className={cn("relative flex h-10 w-10 shrink-0 overflow-hidden rounded-[4px] border border-border bg-secondary bg-clip-padding", className)} aria-hidden={decorative || undefined}>
      <AvatarPrimitive.Image src={src} alt={decorative ? "" : String(user?.username || user?.name || "User")} className={cn("aspect-square h-full w-full object-cover", !isCustomImage && "dark:invert-[0.92]", imageClassName)} />
      <AvatarPrimitive.Fallback className="flex h-full w-full items-center justify-center rounded-[4px] bg-secondary font-mono text-xs font-medium text-foreground">{avatarInitial(user)}</AvatarPrimitive.Fallback>
    </AvatarPrimitive.Root>
  );
}
