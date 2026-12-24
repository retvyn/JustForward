import { CaretDownIcon, CaretUpIcon, SlidersHorizontalIcon } from "@phosphor-icons/react";
import { Button } from "@/components/ui/button";
import { IconSwitch } from "@/components/ui/icon-switch";
import { t as translateText } from "@/i18n";
import { cn } from "@/lib/utils";

export function MobileFilterToggle({ open, onOpenChange, activeCount = 0 }: { open: boolean; onOpenChange: (open: boolean) => void; activeCount?: number }) {
  return <Button type="button" variant="outline" aria-expanded={open} className="h-8 shrink-0 gap-2 px-3 text-xs font-normal sm:hidden" onClick={() => onOpenChange(!open)}>
    <SlidersHorizontalIcon className="h-3.5 w-3.5" />{translateText("筛选")}
    {activeCount > 0 && <span className="inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-primary px-1 font-mono text-[11px] font-medium leading-none tabular-nums text-primary-foreground">{activeCount}</span>}
    <IconSwitch active={open} activeIcon={<CaretUpIcon className="h-3.5 w-3.5 text-muted-foreground" />} inactiveIcon={<CaretDownIcon className="h-3.5 w-3.5 text-muted-foreground" />} />
  </Button>;
}

export const mobileFilterPanelClass = (open: boolean) => cn(open ? "grid" : "hidden", "gap-2 sm:contents");
