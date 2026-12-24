import { HardDrivesIcon } from "@phosphor-icons/react";
import { t } from "@/i18n";
import { ruleBatchHostLabel, type RuleBatchHost } from "@/lib/ruleBatchHosts";
export function RuleBatchHostSummary({ hosts }: { hosts: readonly RuleBatchHost[] }) {
  const labels = hosts.map(ruleBatchHostLabel);
  return <span className="mt-1 flex min-w-0 items-center gap-2 text-xs text-muted-foreground" title={labels.join("\n") || t("未知")}><HardDrivesIcon aria-hidden="true" className="size-3 shrink-0" /><span className="shrink-0">{t("入口主机")}:</span><span className="min-w-0 truncate tabular-nums">{labels.slice(0, 2).join(" / ") || t("未知")}</span>{hosts.length > 2 && <span className="shrink-0 tabular-nums">+{hosts.length - 2}</span>}</span>;
}
