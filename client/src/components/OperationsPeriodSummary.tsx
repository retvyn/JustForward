export default function OperationsPeriodSummary({ from, to }: { from: string; to: string }) {
  const start = from.replaceAll("-", "/"), end = to.replaceAll("-", "/");
  return <p className="mt-1 font-mono text-xs tabular-nums text-muted-foreground">{from === to ? start : `${start} – ${end}`} · UTC+8</p>;
}
