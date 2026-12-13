import { t } from "@/i18n";

export default function OperationsPeriodSummary({ from, to }: { from: string; to: string }) {
  const start = from.replaceAll("-", "/"), end = to.replaceAll("-", "/");
  return <p className="mt-1 text-sm leading-relaxed text-muted-foreground">{t("{0} · 北京时间 · 实际规则流量，不含计费倍率", [from === to ? start : `${start} – ${end}`])}</p>;
}
