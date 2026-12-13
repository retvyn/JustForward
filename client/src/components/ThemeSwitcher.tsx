import { CheckIcon, MoonIcon, SunIcon } from "@phosphor-icons/react";
import { IconSwitch } from "@/components/ui/icon-switch";
import { useTheme, type Theme } from "@/contexts/ThemeContext";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";
import { DropdownMenu, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";

const THEME_OPTIONS: ReadonlyArray<{ value: Theme; label: string }> = [{ value: "system", label: "跟随系统" }, { value: "light", label: "浅色主题" }, { value: "dark", label: "深色主题" }];

export function ThemeSwitcher({ align = "end", side = "bottom", className }: { align?: "start" | "end"; side?: "top" | "bottom"; className?: string }) {
  const { theme, resolvedTheme, setTheme } = useTheme(), triggerTitle = t((THEME_OPTIONS.find((item) => item.value === theme) ?? THEME_OPTIONS[0]).label);
  return <DropdownMenu modal={false}>
    <DropdownMenuTrigger asChild><button type="button" data-theme-switcher aria-label={t("主题模式")} title={triggerTitle} className={cn("inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-kumo-hairline bg-kumo-base text-kumo-subtle transition-colors hover:border-kumo-line hover:bg-kumo-tint hover:text-kumo-strong focus:outline-none focus-visible:ring-2 focus-visible:ring-ring", className)}><IconSwitch active={resolvedTheme === "dark"} activeIcon={<MoonIcon className="h-4 w-4" />} inactiveIcon={<SunIcon className="h-4 w-4" />} /></button></DropdownMenuTrigger>
    <DropdownMenuContent align={align} side={side} sideOffset={8} className="w-auto min-w-[9rem]">
      <DropdownMenuRadioGroup value={theme} onValueChange={(v) => { if (v === "system" || v === "light" || v === "dark") setTheme(v); }}>
        {THEME_OPTIONS.map((item) => <DropdownMenuRadioItem key={item.value} value={item.value} className="relative flex min-h-9 cursor-pointer select-none items-center rounded-md px-2.5 py-2 pr-8 text-sm font-medium leading-5 outline-none transition-colors data-[disabled]:pointer-events-none data-[disabled]:opacity-40"><span>{t(item.label)}</span><DropdownMenu.RadioItemIndicator className="pointer-events-none absolute right-2.5 flex h-4 w-4 items-center justify-center text-primary"><CheckIcon className="h-3.5 w-3.5" aria-hidden="true" /></DropdownMenu.RadioItemIndicator></DropdownMenuRadioItem>)}
      </DropdownMenuRadioGroup>
    </DropdownMenuContent>
  </DropdownMenu>;
}

export default ThemeSwitcher;
