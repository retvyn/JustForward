import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";
import { avatarInitial, avatarSrc } from "@/lib/avatar";
import { cn } from "@/lib/utils";

type UserAvatarProps = { user?: { id?: number | string | null; username?: string | null; name?: string | null; avatar?: string | null } | null; className?: string; imageClassName?: string; decorative?: boolean };

export function UserAvatar({ user, className, imageClassName, decorative = false }: UserAvatarProps) {
  const raw = String(user?.avatar || "").trim();
  const isCustomImage = raw.startsWith("data:image/") && !raw.startsWith("data:image/svg+xml");
  const src = avatarSrc(user?.avatar, user?.id || user?.username || user?.name);
  return (
    <Avatar className={cn("rounded-[4px] border border-border bg-secondary bg-clip-padding", className)} aria-hidden={decorative || undefined}>
      <AvatarImage src={src} alt={decorative ? "" : String(user?.username || user?.name || "User")} className={cn("object-cover", !isCustomImage && "dark:invert-[0.92]", imageClassName)} />
      <AvatarFallback className="rounded-[4px] bg-secondary font-mono text-xs font-medium text-foreground">{avatarInitial(user)}</AvatarFallback>
    </Avatar>
  );
}
