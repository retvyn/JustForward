import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

export function HostStatusDot({ host, className }: { host?: { isOnline?: boolean | null } | null; className?: string }) {
  return (
    <span className="relative inline-flex size-4 shrink-0 items-center justify-center">
      <span
        className={cn(
          "inline-flex size-1.5 shrink-0 rounded-full transition-colors duration-150",
          host?.isOnline ? "bg-[#297a3a] dark:bg-[#3dd68c]" : "bg-[#ff1744]",
          className,
        )}
        aria-hidden="true"
      />
    </span>
  );
}

export default function HostStatusLabel({ host, name, label, className }: { host?: { name?: string | null; isOnline?: boolean | null } | null; name?: string | null; label?: ReactNode; className?: string }) {
  return (
    <span className={cn("inline-flex min-w-0 items-center gap-1.5", className)}>
      <HostStatusDot host={host} />
      <span className="min-w-0 truncate">{label ?? name ?? host?.name ?? "-"}</span>
    </span>
  );
}
