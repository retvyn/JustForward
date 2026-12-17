import { useState } from "react";
import { CheckIcon, MoonIcon, SunIcon } from "@phosphor-icons/react";
import { IconSwitch } from "@/components/ui/icon-switch";
import { useTheme, type Theme } from "@/contexts/ThemeContext";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";
import { DropdownMenu, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";

const THEME_OPTIONS: ReadonlyArray<{ value: Theme; label: string }> = [
  { value: "light", label: "浅色主题" },
  { value: "dark", label: "深色主题" },
  { value: "system", label: "跟随系统" },
];

export function ThemeSwitcher({ align = "end", side = "bottom", className }: { align?: "start" | "end"; side?: "top" | "bottom"; className?: string }) {
  const { theme, resolvedTheme, setTheme } = useTheme();
  const [menuOpen, setMenuOpen] = useState(false);
  const triggerTitle = t((THEME_OPTIONS.find((item) => item.value === theme) ?? THEME_OPTIONS[0]).label);
  return (
    <DropdownMenu modal={false} open={menuOpen} onOpenChange={setMenuOpen}>
      <Tooltip>
        <TooltipTrigger asChild>
          <DropdownMenuTrigger asChild>
            <button
              type="button"
              data-theme-switcher
              aria-label={t("主题模式")}
              className={cn(
                "pearl-button relative inline-flex size-8 shrink-0 items-center justify-center rounded-[6px] text-[var(--ink-secondary)] hover:bg-muted/70 hover:text-foreground focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30",
                className,
              )}
            >
              <IconSwitch active={resolvedTheme === "dark"} activeIcon={<SunIcon className="h-4 w-4" />} inactiveIcon={<MoonIcon className="h-4 w-4" />} />
            </button>
          </DropdownMenuTrigger>
        </TooltipTrigger>
        <TooltipContent side={side} hidden={menuOpen}>{triggerTitle}</TooltipContent>
      </Tooltip>
      <DropdownMenuContent align={align} side={side} sideOffset={6} className="w-auto min-w-[8.5rem]">
        <DropdownMenuRadioGroup value={theme} onValueChange={(v) => { if (v === "system" || v === "light" || v === "dark") setTheme(v); }}>
          {THEME_OPTIONS.map((item) => (
            <DropdownMenuRadioItem
              key={item.value}
              value={item.value}
              className="relative flex min-h-8 cursor-pointer select-none items-center rounded-[4px] px-2 py-1 pr-8 text-[13px] font-normal leading-5 outline-none transition-colors duration-150 data-[disabled]:pointer-events-none data-[disabled]:opacity-40"
            >
              <span>{t(item.label)}</span>
              <DropdownMenu.RadioItemIndicator className="pointer-events-none absolute right-2 flex h-3.5 w-3.5 items-center justify-center text-foreground">
                <CheckIcon className="h-3.5 w-3.5" aria-hidden="true" />
              </DropdownMenu.RadioItemIndicator>
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

export default ThemeSwitcher;
