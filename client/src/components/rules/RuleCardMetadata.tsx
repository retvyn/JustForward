import type { ReactNode } from "react";
import { Badge } from "@/components/ui/badge";
export function RuleCardMetadata({ routeBadges, protocol, path, warning }: { routeBadges: ReactNode; protocol: string; path?: ReactNode; warning?: ReactNode }) {
  return <div data-rule-card-meta className="min-w-0 space-y-1 text-xs">
    <div data-rule-card-tags className="flex h-5 min-w-0 flex-nowrap items-center gap-1.5"><div className="flex min-w-0 shrink items-center gap-1 overflow-hidden">{routeBadges}</div><Badge variant="secondary" className="h-5 shrink-0 whitespace-nowrap px-1.5 text-[11px]">{protocol}</Badge></div>
    {path && <div data-rule-card-path className="h-4 min-w-0 overflow-hidden text-muted-foreground">{path}</div>}{warning}
  </div>;
}
