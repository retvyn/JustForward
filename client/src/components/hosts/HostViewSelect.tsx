import { GridFourIcon, ListBulletsIcon } from "@phosphor-icons/react";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

const views = [{ value: "card", label: "卡片", icon: GridFourIcon }, { value: "table", label: "列表", icon: ListBulletsIcon }] as const;
export type HostViewMode = (typeof views)[number]["value"];

export default function HostViewSelect({ value, onChange, className }: { value: HostViewMode; onChange: (value: HostViewMode) => void; className?: string }) {
  return (
    <div role="group" aria-label={t("视图")} data-hit-gap-row="xs" className={cn("inline-flex h-9 shrink-0 items-center gap-0.5 rounded-lg border border-kumo-hairline bg-kumo-recessed p-1", className)}>
      {views.map((view) => {
        const active = value === view.value;
        return (
          <button key={view.value} type="button" className={cn("relative inline-flex h-7 w-7 items-center justify-center rounded-md transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring", active ? "bg-kumo-base text-kumo-strong shadow-2xs ring-1 ring-kumo-line" : "text-kumo-subtle hover:bg-kumo-tint/60 hover:text-kumo-default")} title={t(view.label)} aria-label={t(view.label)} aria-pressed={active} onClick={() => onChange(view.value)}>
            <view.icon aria-hidden="true" className="h-4 w-4 shrink-0" />
          </button>
        );
      })}
    </div>
  );
}
