import { useState, type ReactNode } from "react";
import { CheckIcon, MoonIcon, SunIcon } from "@phosphor-icons/react";
import { useTheme, type Theme } from "@/contexts/ThemeContext";
import { getLanguage, getLanguagePreference, initializeLanguage, setLanguagePreference, t, useLanguage, type Language } from "@/i18n";
import { toast } from "@/lib/localizedToast";
import { cn } from "@/lib/utils";
import { DropdownMenu, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger, IconSwitch, Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui";

const THEME_OPTIONS: ReadonlyArray<{ value: Theme; label: string }> = [{ value: "light", label: "浅色主题" }, { value: "dark", label: "深色主题" }, { value: "system", label: "跟随系统" }];
const LANGUAGE_OPTIONS: ReadonlyArray<{ value: Language; label: string }> = [{ value: "zh-CN", label: "简体中文" }, { value: "en", label: "English" }];
const ITEM_CLS = "relative flex min-h-8 cursor-pointer select-none items-center rounded-[4px] px-2 py-1 pr-8 text-[13px] font-normal leading-5 outline-none transition-colors duration-150 data-[disabled]:pointer-events-none data-[disabled]:opacity-40";

function SwitcherMenu({ value, options, onSelect, align, side, label, tip, triggerAttr, triggerCls, icon }: {
  value: string; options: ReadonlyArray<{ value: string; label: string }>; onSelect: (v: string) => void;
  align: "start" | "end"; side: "top" | "bottom"; label: string; tip: string; triggerAttr: Record<string, true>; triggerCls: string; icon: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <DropdownMenu modal={false} open={open} onOpenChange={setOpen}>
      <Tooltip>
        <TooltipTrigger asChild><DropdownMenuTrigger asChild>
          <button type="button" {...triggerAttr} aria-label={label} className={triggerCls}>{icon}</button>
        </DropdownMenuTrigger></TooltipTrigger>
        <TooltipContent side={side} hidden={open}>{tip}</TooltipContent>
      </Tooltip>
      <DropdownMenuContent align={align} side={side} sideOffset={8} className="w-auto min-w-[8.5rem]">
        <DropdownMenuRadioGroup value={value} onValueChange={onSelect}>
          {options.map((item) => (
            <DropdownMenuRadioItem key={item.value} value={item.value} className={ITEM_CLS}>
              <span>{item.label}</span>
              <DropdownMenu.RadioItemIndicator className="pointer-events-none absolute right-2 flex h-3.5 w-3.5 items-center justify-center text-foreground"><CheckIcon className="h-3.5 w-3.5" aria-hidden="true" /></DropdownMenu.RadioItemIndicator>
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

export function LanguageSelector({ onLanguageChange, align = "end", side = "bottom", className }: { compact?: boolean; setup?: boolean; onLanguageChange?: () => void; align?: "start" | "end"; side?: "top" | "bottom"; className?: string }) {
  const current = useLanguage(), title = t("界面语言");
  const selectLanguage = async (next: Language) => {
    if (next === current) return;
    const prev = getLanguagePreference();
    if (!setLanguagePreference(next)) return void toast.error(t("浏览器禁止保存语言偏好，请允许本地存储后重试。"));
    await initializeLanguage();
    if (getLanguage() !== next) { if (getLanguagePreference() === next) setLanguagePreference(prev); return; }
    onLanguageChange?.();
  };
  return <SwitcherMenu value={current} options={LANGUAGE_OPTIONS} onSelect={(v) => { if (v === "zh-CN" || v === "en") void selectLanguage(v); }} align={align} side={side} label={title} tip={title} triggerAttr={{ "data-language-selector": true }} triggerCls={cn("pearl-button relative inline-flex h-8 min-w-8 shrink-0 items-center justify-center rounded-[8px] px-2 font-mono text-[12px] font-normal tabular-nums text-[var(--ink-secondary)] hover:bg-muted/70 hover:text-foreground focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30", className)} icon={<IconSwitch active={current === "en"} activeIcon={<span>EN</span>} inactiveIcon={<span>中</span>} />} />;
}

export function ThemeSwitcher({ align = "end", side = "bottom", className }: { align?: "start" | "end"; side?: "top" | "bottom"; className?: string }) {
  const { theme, resolvedTheme, setTheme } = useTheme();
  const opts = THEME_OPTIONS.map((o) => ({ value: o.value, label: t(o.label) }));
  const triggerTitle = (opts.find((o) => o.value === theme) ?? opts[0]).label;
  return <SwitcherMenu value={theme} options={opts} onSelect={(v) => { if (v === "system" || v === "light" || v === "dark") setTheme(v); }} align={align} side={side} label={t("主题模式")} tip={triggerTitle} triggerAttr={{ "data-theme-switcher": true }} triggerCls={cn("pearl-button relative inline-flex size-8 shrink-0 items-center justify-center rounded-[8px] text-[var(--ink-secondary)] hover:bg-muted/70 hover:text-foreground focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30", className)} icon={<IconSwitch active={resolvedTheme === "dark"} activeIcon={<SunIcon className="h-4 w-4" />} inactiveIcon={<MoonIcon className="h-4 w-4" />} />} />;
}

export default ThemeSwitcher;
