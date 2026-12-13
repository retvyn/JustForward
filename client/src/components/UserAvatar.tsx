import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";
import { avatarInitial, avatarSrc } from "@/lib/avatar";
import { cn } from "@/lib/utils";

type UserAvatarProps = { user?: { id?: number | string | null; username?: string | null; name?: string | null; avatar?: string | null } | null; className?: string; imageClassName?: string; decorative?: boolean };

export function UserAvatar({ user, className, imageClassName, decorative = false }: UserAvatarProps) {
  const src = avatarSrc(user?.avatar, user?.id || user?.username || user?.name);
  return <Avatar className={cn("border", className)} aria-hidden={decorative || undefined}><AvatarImage src={src} alt={decorative ? "" : String(user?.username || user?.name || "User")} className={cn("object-cover", imageClassName)} /><AvatarFallback className="bg-primary/10 text-xs font-medium text-primary">{avatarInitial(user)}</AvatarFallback></Avatar>;
}
