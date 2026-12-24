import { useState } from "react";
import { CheckIcon } from "@phosphor-icons/react";
import { IconSwitch } from "@/components/ui/icon-switch";
import { getLanguage, getLanguagePreference, initializeLanguage, setLanguagePreference, t, useLanguage, type Language } from "@/i18n";
import { toast } from "@/lib/localizedToast";
import { cn } from "@/lib/utils";
import { DropdownMenu, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";

const LANGUAGE_OPTIONS: ReadonlyArray<{ value: Language; label: string }> = [
  { value: "zh-CN", label: "简体中文" },
  { value: "en", label: "English" },
];

export default function LanguageSelector({
  onLanguageChange,
  align = "end",
  side = "bottom",
  className,
}: {
  compact?: boolean;
  setup?: boolean;
  onLanguageChange?: () => void;
  align?: "start" | "end";
  side?: "top" | "bottom";
  className?: string;
}) {
  const current = useLanguage();
  const [menuOpen, setMenuOpen] = useState(false);
  const title = t("界面语言");
  const selectLanguage = async (next: Language) => {
    if (next === current) return;
    const prev = getLanguagePreference();
    if (!setLanguagePreference(next)) return void toast.error(t("浏览器禁止保存语言偏好，请允许本地存储后重试。"));
    await initializeLanguage();
    if (getLanguage() !== next) {
      if (getLanguagePreference() === next) setLanguagePreference(prev);
      return;
    }
    onLanguageChange?.();
  };
  return (
    <DropdownMenu modal={false} open={menuOpen} onOpenChange={setMenuOpen}>
      <Tooltip>
        <TooltipTrigger asChild>
          <DropdownMenuTrigger asChild>
            <button
              type="button"
              data-language-selector
              aria-label={title}
              className={cn(
                "pearl-button relative inline-flex h-8 min-w-8 shrink-0 items-center justify-center rounded-[8px] px-2 font-mono text-[12px] font-normal tabular-nums text-[var(--ink-secondary)] hover:bg-muted/70 hover:text-foreground focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30",
                className,
              )}
            >
              <IconSwitch active={current === "en"} activeIcon={<span>EN</span>} inactiveIcon={<span>中</span>} />
            </button>
          </DropdownMenuTrigger>
        </TooltipTrigger>
        <TooltipContent side={side} hidden={menuOpen}>{title}</TooltipContent>
      </Tooltip>
      <DropdownMenuContent align={align} side={side} sideOffset={8} className="w-auto min-w-[8.5rem]">
        <DropdownMenuRadioGroup value={current} onValueChange={(v) => { if (v === "zh-CN" || v === "en") void selectLanguage(v); }}>
          {LANGUAGE_OPTIONS.map((item) => (
            <DropdownMenuRadioItem
              key={item.value}
              value={item.value}
              className="relative flex min-h-8 cursor-pointer select-none items-center rounded-[4px] px-2 py-1 pr-8 text-[13px] font-normal leading-5 outline-none transition-colors duration-150 data-[disabled]:pointer-events-none data-[disabled]:opacity-40"
            >
              <span>{item.label}</span>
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
