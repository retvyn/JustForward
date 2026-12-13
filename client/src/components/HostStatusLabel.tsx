import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

type HostLike = { isOnline?: boolean | null };

export function HostStatusDot({ host, className }: { host?: HostLike | null; className?: string }) {
  return <span className="relative inline-flex size-4 shrink-0 items-center justify-center"><span className={cn("inline-flex size-2 shrink-0 rounded-full transition-colors duration-150", host?.isOnline ? "bg-emerald-500" : "bg-destructive", className)} aria-hidden="true" /></span>;
}

export default function HostStatusLabel({ host, label, className, labelClassName }: { host?: HostLike | null; label: ReactNode; className?: string; labelClassName?: string }) {
  return <span className={cn("inline-flex min-w-0 items-center gap-2", className)}><HostStatusDot host={host} /><span className={cn("min-w-0 truncate", labelClassName)}>{label}</span></span>;
}
