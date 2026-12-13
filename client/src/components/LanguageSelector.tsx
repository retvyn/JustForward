import { CheckIcon, TranslateIcon } from "@phosphor-icons/react";
import { getLanguage, getLanguagePreference, initializeLanguage, setLanguagePreference, t, useLanguage, type Language } from "@/i18n";
import { toast } from "@/lib/localizedToast";
import { cn } from "@/lib/utils";
import { DropdownMenu, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";

const LANGUAGE_OPTIONS: ReadonlyArray<{ value: Language; label: string }> = [{ value: "zh-CN", label: "简体中文" }, { value: "en", label: "English" }];

export default function LanguageSelector({ onLanguageChange, align = "end", side = "bottom", className }: { compact?: boolean; setup?: boolean; onLanguageChange?: () => void; align?: "start" | "end"; side?: "top" | "bottom"; className?: string }) {
  const current = useLanguage(), title = t("界面语言");
  const selectLanguage = async (next: Language) => {
    if (next === current) return;
    const prev = getLanguagePreference();
    if (!setLanguagePreference(next)) return void toast.error(t("浏览器禁止保存语言偏好，请允许本地存储后重试。"));
    await initializeLanguage();
    if (getLanguage() !== next) { if (getLanguagePreference() === next) setLanguagePreference(prev); return; }
    onLanguageChange?.();
  };
  return <DropdownMenu modal={false}>
    <DropdownMenuTrigger asChild><button type="button" data-language-selector aria-label={title} title={title} className={cn("inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-kumo-hairline bg-kumo-base text-kumo-subtle transition-colors hover:border-kumo-line hover:bg-kumo-tint hover:text-kumo-strong focus:outline-none focus-visible:ring-2 focus-visible:ring-ring", className)}><TranslateIcon className="h-4 w-4" aria-hidden="true" /></button></DropdownMenuTrigger>
    <DropdownMenuContent align={align} side={side} sideOffset={8} className="w-auto min-w-[9rem]">
      <DropdownMenuRadioGroup value={current} onValueChange={(v) => { if (v === "zh-CN" || v === "en") void selectLanguage(v); }}>
        {LANGUAGE_OPTIONS.map((item) => <DropdownMenuRadioItem key={item.value} value={item.value} className="relative flex min-h-9 cursor-pointer select-none items-center rounded-md px-2.5 py-2 pr-8 text-sm font-medium leading-5 outline-none transition-colors data-[disabled]:pointer-events-none data-[disabled]:opacity-40"><span>{item.label}</span><DropdownMenu.RadioItemIndicator className="pointer-events-none absolute right-2.5 flex h-4 w-4 items-center justify-center text-primary"><CheckIcon className="h-3.5 w-3.5" aria-hidden="true" /></DropdownMenu.RadioItemIndicator></DropdownMenuRadioItem>)}
      </DropdownMenuRadioGroup>
    </DropdownMenuContent>
  </DropdownMenu>;
}
