import DatePickerInput, { formatDateInputValue, parseDateInputValue } from "@/components/DatePickerInput";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { ruleTrafficUsed, type RuleTrafficMode } from "@shared/ruleLimits";
import { CaretDownIcon } from "@phosphor-icons/react";

export type RuleLimitsFormValue = { speed: string; quota: string; mode: RuleTrafficMode; createdDate: string; createdTime: string; expiresDate: string; expiresTime: string; quotaUsedIn: number | null; quotaUsedOut: number | null };
const timeText = (d: Date) => [d.getHours(), d.getMinutes(), d.getSeconds()].map(n => String(n).padStart(2, "0")).join(":");
export function newRuleLimitsForm(rule?: any): RuleLimitsFormValue {
  const created = rule?.createdAt ? new Date(rule.createdAt) : new Date(), expires = rule?.expiresAt ? new Date(rule.expiresAt) : null;
  return { speed: String(rule?.rateLimitMbps || ""), quota: rule?.trafficLimit ? String(rule.trafficLimit / 1024 ** 3) : "", mode: rule?.trafficMode === "outbound" || rule?.trafficMode === "max" ? rule.trafficMode : "both", createdDate: formatDateInputValue(created), createdTime: timeText(created), expiresDate: expires ? formatDateInputValue(expires) : "", expiresTime: expires ? timeText(expires) : "23:59:59", quotaUsedIn: rule?.quotaUsedIn == null ? null : Number(rule.quotaUsedIn), quotaUsedOut: rule?.quotaUsedOut == null ? null : Number(rule.quotaUsedOut) };
}
export function ruleLimitsPayload(value: RuleLimitsFormValue) {
  const speed = Number(value.speed || 0), quota = Number(value.quota || 0);
  if (!Number.isInteger(speed) || speed < 0 || speed > 1_000_000 || !Number.isFinite(quota) || quota < 0 || quota * 1024 ** 3 > Number.MAX_SAFE_INTEGER) throw new Error(t("请输入有效的限速和流量额度"));
  const parseTs = (date: string, time: string) => {
    const res = parseDateInputValue(date);
    if (!res || !/^\d{2}:\d{2}(:\d{2})?$/.test(time)) throw new Error(t("请选择有效的日期和时间"));
    const [h, m, s = 0] = time.split(":").map(Number);
    if (h > 23 || m > 59 || s > 59) throw new Error(t("请选择有效的日期和时间"));
    res.setHours(h, m, s, 0); return res;
  };
  const createdAt = parseTs(value.createdDate, value.createdTime), expiresAt = value.expiresDate ? parseTs(value.expiresDate, value.expiresTime) : null;
  if (expiresAt && expiresAt <= createdAt) throw new Error(t("到期时间必须晚于创建时间"));
  return { rateLimitMbps: speed, trafficLimit: Math.max(quota > 0 ? 1 : 0, Math.round(quota * 1024 ** 3)), trafficMode: value.mode, createdAt, expiresAt };
}
export function RuleLimitsForm({ value, onChange }: { value: RuleLimitsFormValue; onChange: (value: RuleLimitsFormValue) => void }) {
  const patch = (data: Partial<RuleLimitsFormValue>) => onChange({ ...value, ...data });
  return <details className="pearl-disclosure border-t border-border pt-3">
    <summary className="flex min-h-8 cursor-pointer items-center justify-between gap-3 text-sm font-medium [@media(pointer:coarse)]:min-h-11"><span className="[text-box:trim-both_cap_alphabetic]">{t("限额与有效期")}</span><CaretDownIcon aria-hidden="true" className="pearl-disclosure-chevron h-4 w-4 shrink-0 text-muted-foreground" /></summary>
    <div className="mt-3 space-y-4">
      {value.quotaUsedIn !== null && <p className="font-mono text-xs tabular-nums text-muted-foreground">{t("已用额度：{0} 字节", [ruleTrafficUsed(value.mode, value.quotaUsedIn || 0, value.quotaUsedOut || 0).toLocaleString()])}</p>}
      <div className="grid min-w-0 grid-cols-2 gap-3 [&>*]:min-w-0">
        <div className="space-y-2"><Label>{t("速度限制 (Mbps)")}</Label><Input type="number" min="0" max="1000000" step="1" className="font-mono tabular-nums" value={value.speed} placeholder="0" onChange={e => patch({ speed: e.target.value })} /></div>
        <div className="space-y-2"><Label>{t("流量额度 (GiB)")}</Label><Input type="number" min="0" step="any" className="font-mono tabular-nums" value={value.quota} placeholder="0" onChange={e => patch({ quota: e.target.value })} /></div>
      </div>
      <div className="space-y-2"><Label>{t("流量计算方式")}</Label><Select value={value.mode} onValueChange={mode => patch({ mode: mode as RuleTrafficMode })}><SelectTrigger className="w-full"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="outbound">{t("单向（仅出向）")}</SelectItem><SelectItem value="both">{t("双向合计")}</SelectItem><SelectItem value="max">{t("取最大值")}</SelectItem></SelectContent></Select></div>
      <div className="grid min-w-0 grid-cols-[repeat(auto-fit,minmax(min(100%,9rem),1fr))] gap-3 [&>*]:min-w-0">
        {([["创建时间", "createdDate", "createdTime", undefined, false], ["到期时间", "expiresDate", "expiresTime", t("不限制"), !value.expiresDate]] as const).map(([label, dk, tk, ph, dis]) => (
          <div key={dk} className="space-y-2"><Label>{t(label)}</Label><div className="space-y-2"><DatePickerInput value={value[dk]} placeholder={ph} onChange={v => patch({ [dk]: v })} /><Input aria-label={t(label)} type="time" step="1" className="font-mono tabular-nums" disabled={dis} value={value[tk]} onChange={e => patch({ [tk]: e.target.value })} /></div></div>
        ))}
      </div>
    </div>
  </details>;
}
