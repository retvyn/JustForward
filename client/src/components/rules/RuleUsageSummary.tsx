import { t } from "@/i18n";
import { InfoIcon } from "@phosphor-icons/react";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Progress } from "@/components/ui/progress";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";
import { isAdminManagedRule, ruleTrafficUsed } from "../../../../shared/ruleLimits";

const UNITS = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
function bytes(v: number) { let i = 0; while (v >= 1024 && i < UNITS.length - 1) { v /= 1024; i++; } return `${v.toFixed(i ? 2 : 0)} ${UNITS[i]}`; }

/** Uses the same logical-rule counters and cumulative calculation as enforcement. */
export function RuleUsageSummary({ rule, totals, compact = false, iconOnly = false }: { rule: any; totals?: { bytesIn: number; bytesOut: number }; compact?: boolean; iconOnly?: boolean }) {
  if (!isAdminManagedRule(rule)) return null;
  const init = rule.quotaUsedIn != null && rule.quotaUsedOut != null, known = init || !!totals;
  const used = ruleTrafficUsed(rule.trafficMode, init ? rule.quotaUsedIn : totals?.bytesIn || 0, init ? rule.quotaUsedOut : totals?.bytesOut || 0);
  const limit = Math.max(0, Number(rule.trafficLimit) || 0), percent = limit ? Math.min(100, (used / limit) * 100) : 0;
  const mode = rule.trafficMode === "outbound" ? t("仅出向") : rule.trafficMode === "max" ? t("取最大值") : t("双向");
  const reasonText = rule.ruleLimitReason ? (rule.ruleLimitReason === "expired" ? t("规则已到期") : t("规则流量额度已用尽")) : "";
  const usageText = t("已用 {0} / 额度 {1}", [known ? bytes(used) : "—", limit ? bytes(limit) : t("不限")]);
  if (iconOnly) return <Popover><PopoverTrigger asChild><button type="button" aria-label={t("规则额度")} title={t("规则额度")} className={`inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-sm hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${rule.ruleLimitReason ? "text-destructive" : "text-muted-foreground hover:text-foreground"}`}><InfoIcon className="h-3.5 w-3.5" aria-hidden="true" /></button></PopoverTrigger><PopoverContent aria-label={t("规则额度")} sideOffset={6} collisionPadding={12} className="action-menu-content w-64 max-w-[calc(100vw-1.5rem)] max-h-[var(--available-height)] overflow-y-auto rounded-md p-0 shadow-md"><RuleUsageSummary rule={rule} totals={totals} /></PopoverContent></Popover>;
  if (compact) return <TooltipProvider delayDuration={200}><Tooltip><TooltipTrigger asChild><span tabIndex={0} className={`block truncate text-[11px] leading-4 ${rule.ruleLimitReason ? "text-destructive" : "text-muted-foreground"}`}>{reasonText || usageText}</span></TooltipTrigger><TooltipContent className="w-64 p-0"><RuleUsageSummary rule={rule} totals={totals} /></TooltipContent></Tooltip></TooltipProvider>;
  return <div className="min-w-0 space-y-1.5 rounded-md border border-kumo-hairline bg-kumo-recessed p-2 text-[11px] leading-4">
    <div className="flex flex-wrap justify-between gap-x-2 gap-y-1"><span className="text-kumo-subtle">{t("管理员自定义规则")}</span><span>{mode}</span></div>
    <div className="break-words tabular-nums">{usageText}</div>
    {limit > 0 && known && <><Progress value={Math.round(percent)} aria-label={t("流量用量")} className="h-1.5" indicatorClassName={used >= limit ? "bg-kumo-danger" : undefined} /><div className="text-kumo-subtle">{t("剩余 {0}", [bytes(Math.max(0, limit - used))])}</div></>}
    {reasonText && <div className="text-destructive">{reasonText}</div>}
  </div>;
}
