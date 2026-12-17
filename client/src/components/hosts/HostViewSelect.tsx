import { GridFourIcon, ListBulletsIcon } from "@phosphor-icons/react";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

const views = [{ value: "card", label: "卡片", icon: GridFourIcon }, { value: "table", label: "列表", icon: ListBulletsIcon }] as const;
export type HostViewMode = (typeof views)[number]["value"];

export default function HostViewSelect({ value, onChange, className }: { value: HostViewMode; onChange: (value: HostViewMode) => void; className?: string }) {
  return (
    <div role="group" aria-label={t("视图")} data-hit-gap-row="xs" className={cn("inline-flex h-8 shrink-0 items-center gap-0.5 rounded-[7px] bg-secondary p-[3px] [box-shadow:var(--geist-shadow-subtle-2)]", className)}>
      {views.map((view) => {
        const active = value === view.value;
        return (
          <Tooltip key={view.value}>
            <TooltipTrigger asChild>
              <button
                type="button"
                className={cn(
                  "relative inline-flex h-[26px] w-[26px] items-center justify-center rounded-[4px] transition-[background-color,color,box-shadow] duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30",
                  active ? "bg-card text-foreground [box-shadow:var(--geist-shadow-subtle-2)]" : "text-muted-foreground hover:text-foreground",
                )}
                aria-label={t(view.label)}
                aria-pressed={active}
                onClick={() => onChange(view.value)}
              >
                <view.icon aria-hidden="true" className="h-3.5 w-3.5 shrink-0" />
              </button>
            </TooltipTrigger>
            <TooltipContent side="top">{t(view.label)}</TooltipContent>
          </Tooltip>
        );
      })}
    </div>
  );
}
