import { GridFourIcon, ListBulletsIcon } from "@phosphor-icons/react";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

const views = [{ value: "card", label: "卡片", icon: GridFourIcon }, { value: "table", label: "列表", icon: ListBulletsIcon }] as const;
export type HostViewMode = (typeof views)[number]["value"];

export default function HostViewSelect({ value, onChange, className }: { value: HostViewMode; onChange: (value: HostViewMode) => void; className?: string }) {
  return (
    <div role="group" aria-label={t("视图")} data-hit-gap-row="sm" className={cn("pearl-segmented inline-flex shrink-0 items-center gap-1 rounded-[8px] bg-secondary p-1", className)}>
      {views.map((view) => {
        const active = value === view.value;
        return (
          <Tooltip key={view.value}>
            <TooltipTrigger asChild>
              <button
                type="button"
                className={cn(
                  "relative inline-flex h-8 w-8 items-center justify-center rounded-[4px] touch-manipulation [text-box:trim-both_cap_alphabetic] transition-[transform,background-color,color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30 [@media(pointer:coarse)]:min-h-11 [@media(pointer:coarse)]:min-w-11",
                  active ? "bg-card text-foreground shadow-[0_1px_2px_rgba(0,0,0,0.06)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]" : "text-muted-foreground hover:text-foreground",
                )}
                aria-label={t(view.label)}
                aria-pressed={active}
                onClick={() => onChange(view.value)}
              >
                <view.icon aria-hidden="true" className="h-4 w-4 shrink-0" />
              </button>
            </TooltipTrigger>
            <TooltipContent side="top">{t(view.label)}</TooltipContent>
          </Tooltip>
        );
      })}
    </div>
  );
}
