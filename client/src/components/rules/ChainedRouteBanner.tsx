import { Fragment, type ReactNode } from "react";
import { ArrowRightIcon, GitBranchIcon } from "@phosphor-icons/react";
import { t as translateText } from "@/i18n";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { addNodeMetaAliases, targetGeoNodeMeta } from "@/lib/linkTestNodeMeta";

export type ChainedRouteHopItem = { ruleId: number; ruleName: string; routeType: "tunnel" | "port" | "chain" | "group"; sourcePort: number; targetIp: string; targetPort: number };
export type ChainedNodeTooltipPayload = { title: string; lines: string[]; items?: Array<{ kind: "cross" | "same-virtual" | "same-dnat"; routeType: ChainedRouteHopItem["routeType"]; ruleName: string; sourcePort: number; targetAddr: string; hostLabel?: string }> };
const routeTypeLabel = (t: ChainedRouteHopItem["routeType"]) => t === "tunnel" ? translateText("隧道转发") : t === "chain" ? translateText("转发链") : t === "group" ? translateText("转发组") : translateText("端口转发");

export function formatChainedNodeTooltipLines(payload: ChainedNodeTooltipPayload | null | undefined): string[] {
  if (!payload) return [];
  if (Array.isArray(payload.items) && payload.items.length > 0) {
    return payload.items.map((i) => {
      const l = routeTypeLabel(i.routeType);
      return i.kind === "same-virtual" ? translateText("{0} · {1} :{2} → {3}", [i.hostLabel || "", l, i.sourcePort, i.targetAddr]) : translateText(i.kind === "same-dnat" ? "本机串联 {0}：{1} (:{2} → {3})" : "{0}：{1} (:{2} → {3})", [l, i.ruleName, i.sourcePort, i.targetAddr]);
    });
  }
  return Array.isArray(payload.lines) ? payload.lines : [];
}

/** Resolve merged nodeMeta, rendered tooltips, and enriched plannedSegments for a chained topology response. */
export function buildChainedTopologyView(linkTopology: any, targetGeoRows: any[] | undefined, baseNodeMeta?: Record<string, any>) {
  if (!linkTopology?.isChained || !Array.isArray(linkTopology.plannedSegments) || !linkTopology.plannedSegments.length) return { isChained: false as const, nodeMeta: baseNodeMeta, nodeTooltips: undefined, plannedSegments: undefined };
  const nodeMeta: Record<string, any> = { ...(baseNodeMeta || {}), ...(linkTopology.nodeMeta || {}) }, finalIp = String(linkTopology.finalTargetIp || "").trim();
  const geoRow = (targetGeoRows || []).find((r: any) => String(r?.target || "").trim().toLowerCase() === finalIp.toLowerCase());
  if (geoRow?.geo && linkTopology.targetLabel && !(nodeMeta[linkTopology.targetLabel] || nodeMeta[linkTopology.targetLabel.toLowerCase()])?.countryCode) {
    addNodeMetaAliases(nodeMeta, [linkTopology.targetLabel, linkTopology.finalTarget, finalIp, linkTopology.finalTarget ? `目标 ${linkTopology.finalTarget}` : ""], targetGeoNodeMeta(linkTopology.targetLabel, linkTopology.finalTarget || finalIp, geoRow.geo));
  }
  let nodeTooltips: Record<string, ReactNode> | undefined;
  if (linkTopology.nodeTooltips && typeof linkTopology.nodeTooltips === "object") {
    const map: Record<string, ReactNode> = {};
    for (const [k, v] of Object.entries(linkTopology.nodeTooltips as Record<string, any>)) {
      const lines = formatChainedNodeTooltipLines(v);
      if (v && lines.length) map[k] = <div className="space-y-1"><div className="font-semibold text-foreground">{v.title}</div>{lines.map((line, i) => <div key={`${k}-${i}`} className="tabular-nums text-pretty text-muted-foreground">{line}</div>)}</div>;
    }
    if (Object.keys(map).length) nodeTooltips = map;
  }
  const plannedSegments = linkTopology.plannedSegments.map((s: any) => ({ ...s, fromMeta: (s.fromHostId ? nodeMeta[String(s.fromHostId)] : undefined) || nodeMeta[s.from] || s.fromMeta, toMeta: (s.toHostId ? nodeMeta[String(s.toHostId)] : undefined) || nodeMeta[s.to] || s.toMeta }));
  return { isChained: true as const, nodeMeta, nodeTooltips, plannedSegments };
}

export function ChainedRouteBanner({ items, finalTarget, className }: { items: readonly ChainedRouteHopItem[]; finalTarget?: string | null; className?: string }) {
  if (!items || items.length < 2) return null;
  const targetText = String(finalTarget || "").trim();
  return <div data-chained-route-banner="true" className={cn("rounded-[8px] border border-border bg-muted/25 bg-clip-padding px-3 py-2 text-xs leading-5", className)}>
    <div className="flex flex-wrap items-center gap-2">
      <span className="inline-flex shrink-0 items-center gap-1 font-medium text-muted-foreground [text-box:trim-both_cap_alphabetic]"><GitBranchIcon className="h-3.5 w-3.5 shrink-0 text-primary" aria-hidden="true" />{translateText("串联链路")}</span>
      {items.map((item, i) => <Fragment key={`${item.ruleId}-${i}`}>
        {i > 0 && <ArrowRightIcon className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />}
        <span className="inline-flex min-w-0 max-w-full items-center gap-1 rounded-[4px] border border-border bg-card bg-clip-padding px-2 py-1"><Badge variant="outline" className={cn("h-4 shrink-0 rounded-[2px] px-1 py-0 text-[10px] font-normal leading-none [text-box:trim-both_cap_alphabetic]", item.routeType === "tunnel" ? "border-border bg-secondary text-foreground" : "border-[#297a3a]/30 bg-[#297a3a]/8 text-[var(--ink-terminal)] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10")}>{routeTypeLabel(item.routeType)}</Badge><span className="max-w-[11rem] truncate font-[450] text-foreground">{item.ruleName}</span>{i > 0 && item.sourcePort > 0 && <span className="shrink-0 font-mono text-[11px] text-muted-foreground tabular-nums">:{item.sourcePort}</span>}</span>
      </Fragment>)}
      {targetText && <><ArrowRightIcon className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" /><span className="inline-flex max-w-full items-center rounded-[4px] border border-border bg-background/90 bg-clip-padding px-2 py-1 font-mono text-[11px] text-muted-foreground tabular-nums"><span className="truncate">{targetText}</span></span></>}
    </div>
  </div>;
}
