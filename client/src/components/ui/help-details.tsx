import type { ReactNode } from "react";
import { CaretDownIcon, QuestionIcon } from "@phosphor-icons/react";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

export const HelpDetails = ({ title, children, className }: { title?: string; children: ReactNode; className?: string }) => (
  <details className={cn("pearl-disclosure pearl-help min-w-0", className)}>
    <summary className="flex w-fit max-w-full cursor-pointer items-center gap-1.5 rounded-[6px] text-xs font-medium text-muted-foreground transition-colors duration-150 hover:text-foreground">
      <QuestionIcon aria-hidden="true" className="h-3.5 w-3.5 shrink-0" />
      <span className="min-w-0 break-words">{title || t("使用说明")}</span>
      <CaretDownIcon aria-hidden="true" className="pearl-disclosure-chevron h-3.5 w-3.5 shrink-0" />
    </summary>
    <div className="pearl-help-content mt-2 space-y-2 rounded-[6px] border border-kumo-hairline bg-kumo-recessed bg-clip-padding p-3 text-xs leading-relaxed text-muted-foreground [overflow-wrap:anywhere]">{children}</div>
  </details>
);
