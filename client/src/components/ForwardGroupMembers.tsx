import type { ReactNode } from "react";
import { t } from "../i18n";

export type ForwardGroupMemberDisplay = { id: number | string; label: string; title?: string; active: boolean; icon?: ReactNode };

export function ForwardGroupMembers({ title, entryGroupName, members, compact = false, children }: { title: string; entryGroupName?: string; members: ForwardGroupMemberDisplay[]; compact?: boolean; children?: ReactNode }) {
  const visible = compact ? members.slice(0, 2) : members;
  return <div className={compact ? "min-w-0 max-w-xs space-y-2" : "min-w-0 space-y-2 border-t border-border pt-3"}>
    <div className="flex min-w-0 flex-wrap items-center justify-between gap-2 text-xs">
      <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-muted-foreground">{title}</span>
      {entryGroupName && <span className="inline-flex min-h-5 max-w-full items-center truncate rounded-[4px] border border-border bg-card bg-clip-padding px-2 py-0 text-[11px]" title={entryGroupName}>{t("入口组")} · {entryGroupName}</span>}
    </div>
    <div className="flex min-w-0 flex-wrap gap-1">
      {visible.map((m) => <span key={m.id} title={m.title} className={`inline-flex min-h-5 max-w-full items-center gap-1 rounded-[4px] border bg-clip-padding px-2 py-0 font-mono text-[11px] tabular-nums ${m.active ? "border-[#297a3a]/30 bg-[#297a3a]/8 text-[var(--ink-terminal)] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10" : "border-border bg-card text-muted-foreground"}`}>{m.icon}<span className="truncate">{m.label}</span></span>)}
      {members.length === 0 && <span className="text-xs text-muted-foreground">{t("暂无成员")}</span>}
      {members.length > visible.length && <span title={members.slice(visible.length).map((m) => m.label).join("\n")} className="inline-flex min-h-5 items-center rounded-[4px] border border-border bg-card bg-clip-padding px-2 py-0 font-mono text-[11px] tabular-nums text-muted-foreground">+{members.length - visible.length}</span>}
    </div>
    {children}
  </div>;
}
