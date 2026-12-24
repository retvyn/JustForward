import { useEffect, useMemo, useRef, useState } from "react";
import { PulseIcon, SpinnerGapIcon } from "@phosphor-icons/react";
import { t as translateText, useLanguage } from "@/i18n";
import { forwardGroupSelfTestSource } from "@shared/forwardGroup";
import { extractLinkTestFailureReason, LinkTestProbeView, parseLinkTestMessage, type LinkTestPlannedSegment } from "@/components/LinkTestLatencySummary";
import { buildChainedTopologyView, ChainedRouteBanner } from "@/components/rules/ChainedRouteBanner";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { IconSwitch } from "@/components/ui/icon-switch";
import { toast } from "@/lib/localizedToast";
import { handoffManualTestResult } from "@/lib/manualTestCache";
import { pollingInterval } from "@/lib/polling";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";

type HopEdge = { from: string; to: string; fromHostId?: number | null; toHostId?: number | null; hopIndex?: number | null; hopCount?: number | null };
function hasConnectedMultiHop(edges: HopEdge[]) {
  if (edges.length < 2) return false;
  if (edges.some((e) => Number(e.hopCount || 0) >= 2 || (e.hopIndex != null && Number(e.hopIndex) >= 1))) return true;
  const norm = (v: string) => v.replace(/^第\s*\d+\s*跳\s*/i, "").replace(/^\d+\s*\/\s*\d+\s*/, "").replace(/\s+/g, " ").trim().toLowerCase();
  const keyOf = (id: number | null | undefined, l: string) => (id && Number(id) > 0 ? `host:${Number(id)}` : norm(l));
  const fKeys = new Set<string>(), fLabels = new Set<string>();
  const rows = edges.map((e) => { const fk = keyOf(e.fromHostId, e.from), tk = keyOf(e.toHostId, e.to), fl = norm(e.from), tl = norm(e.to); if (fk && tk && fk !== tk) { fKeys.add(fk); if (fl) fLabels.add(fl); } return { fk, tk, tl }; });
  return rows.some((e) => !!e.fk && !!e.tk && e.fk !== e.tk && (fKeys.has(e.tk) || (!!e.tl && fLabels.has(e.tl))));
}

export function SelfTestDialog({ ruleId, ruleName, isUdpOnly, sourceLabel, targetLabel, nodeMeta, plannedSegments, open, onOpenChange }: {
  ruleId: number; ruleName: string; isUdpOnly?: boolean; sourceLabel?: string; targetLabel?: string; nodeMeta?: Record<string, any>; plannedSegments?: LinkTestPlannedSegment[]; open: boolean; onOpenChange: (v: boolean) => void;
}) {
  const utils = trpc.useUtils(), language = useLanguage();
  const [optimisticTesting, setOptimisticTesting] = useState(false);
  const [activeTestId, setActiveTestId] = useState<number | null>(null);
  const manualTestRef = useRef(false), lastFailureToastKey = useRef("");
  const { data: latest } = trpc.rules.latestTest.useQuery({ ruleId, includeActive: optimisticTesting }, { enabled: open, refetchInterval: adaptivePollingInterval(pollingInterval("interactive", open)), refetchIntervalInBackground: false, refetchOnWindowFocus: false });
  const { data: linkTopology } = trpc.rules.linkTopology.useQuery({ ruleId }, { enabled: open, staleTime: 10_000, refetchOnMount: "always", refetchOnWindowFocus: false });
  const chainedIp = linkTopology?.isChained ? String(linkTopology.finalTargetIp || "").trim() : "";
  const { data: chainedGeo } = trpc.rules.targetGeoBatch.useQuery({ targets: chainedIp ? [chainedIp] : [] }, { enabled: open && !!linkTopology?.isChained && !!chainedIp, staleTime: 86_400_000, refetchOnWindowFocus: false });

  const resetManual = () => { setOptimisticTesting(false); setActiveTestId(null); manualTestRef.current = false; };
  const startMutation = trpc.rules.startSelfTest.useMutation({
    onSuccess: (d) => { const id = Number(d?.id) || 0; id > 0 ? setActiveTestId(id) : resetManual(); utils.rules.latestTest.invalidate({ ruleId }); utils.rules.linkTopology.invalidate({ ruleId }); },
    onError: (e) => { resetManual(); toast.error(e?.message || translateText("下发失败")); },
  });
  const status = latest?.status as string | undefined, isServerTesting = status === "pending" || status === "running";
  const isTerminal = !!status && !isServerTesting, latestTestId = Number((latest as any)?.id) || 0;
  useEffect(() => { if (!open) resetManual(); }, [open]);
  useEffect(() => {
    if (!optimisticTesting || !activeTestId || !isTerminal || latestTestId < activeTestId) return;
    handoffManualTestResult(latest, (r) => utils.rules.latestTest.setData({ ruleId, includeActive: false }, r), () => setOptimisticTesting(false));
    void Promise.all([utils.rules.trafficSummary.invalidate(), utils.rules.tcpingSeries.invalidate({ ruleId }), utils.rules.probeStatistics.invalidate({ ruleId }), utils.rules.listPage.invalidate(), utils.rules.list.invalidate()]);
    setActiveTestId(null); if (status === "success") manualTestRef.current = false;
  }, [activeTestId, isTerminal, latest, latestTestId, optimisticTesting, ruleId, status, utils]);
  useEffect(() => { if (startMutation.isError) { setOptimisticTesting(false); setActiveTestId(null); } }, [startMutation.isError]);

  const isTesting = startMutation.isPending || optimisticTesting || isServerTesting, isSuccess = status === "success";
  const awaitingNew = optimisticTesting && (!activeTestId || latestTestId < activeTestId);
  const parsedMessage = useMemo(() => parseLinkTestMessage(awaitingNew ? null : latest?.message), [awaitingNew, latest?.message]);
  const testSource = forwardGroupSelfTestSource(latest);
  const chained = useMemo(() => buildChainedTopologyView(linkTopology, chainedGeo, nodeMeta), [chainedGeo, language, linkTopology, nodeMeta]);
  const testSegments: LinkTestPlannedSegment[] | undefined = parsedMessage.kind === "port-entry-summary" ? undefined : chained.isChained ? chained.plannedSegments
    : testSource ? [{ from: testSource.label, to: testSource.targetLabel || targetLabel || ruleName, fromHostId: testSource.hostId, toHostId: null, fromMeta: nodeMeta?.[String(testSource.hostId)], toMeta: nodeMeta?.[testSource.targetLabel || targetLabel || ruleName] }] : plannedSegments;
  const hasMultiHop = useMemo(() => (testSegments && hasConnectedMultiHop(testSegments)) || hasConnectedMultiHop(parsedMessage.details.map((d) => { const ps = String(d.routeLabel || d.hopLabel || "").replace(/^第\s*\d+\s*跳\s*/, "").replace(/\s+/g, " ").trim().split(/\s*(?:->|→|=>|至|到)\s*/).map((p) => p.trim()).filter(Boolean); return { from: ps[0] || "", to: ps.slice(1).join(" -> "), fromHostId: d.fromHostId, toHostId: d.toHostId, hopIndex: d.hopIndex, hopCount: d.hopCount }; })), [parsedMessage.details, testSegments]);
  const segCount = testSegments?.length || parsedMessage.details.length || 0;
  const sizeCls = hasMultiHop || segCount >= 3 ? "sm:max-w-4xl" : segCount >= 2 ? "sm:max-w-3xl" : "sm:max-w-xl";

  useEffect(() => {
    if (!open) { lastFailureToastKey.current = ""; return; }
    if (isTesting || !manualTestRef.current || !latest || isSuccess || !isTerminal) return;
    const reason = extractLinkTestFailureReason(parsedMessage), key = `${ruleId}:${status}:${latest?.updatedAt || ""}:${reason}`;
    if (lastFailureToastKey.current === key) return;
    lastFailureToastKey.current = key; manualTestRef.current = false;
    toast.error(status === "timeout" ? translateText("转发链路自测超时") : translateText("转发链路自测失败"), { ...(reason ? { description: reason } : {}), duration: 5000 });
  }, [open, isTesting, isSuccess, isTerminal, latest, latest?.updatedAt, parsedMessage, ruleId, status]);

  return <Dialog open={open} onOpenChange={onOpenChange}>
    <DialogContent className={`${sizeCls} min-w-0`}>
      <DialogHeader><DialogTitle className="flex items-center gap-2"><PulseIcon className="h-5 w-5 shrink-0" /><span className="truncate">{translateText("链路延迟")} — {ruleName}</span></DialogTitle></DialogHeader>
      {isUdpOnly && <p className="text-xs leading-5 text-pretty text-muted-foreground">{translateText("UDP 延迟仅供参考，不代表实际延迟。")}</p>}
      {chained.isChained && linkTopology && (linkTopology.chainItems?.length ?? 0) >= 2 && <ChainedRouteBanner items={linkTopology.chainItems} finalTarget={linkTopology.finalTarget} />}
      <LinkTestProbeView parsed={parsedMessage} fallbackLatencyMs={!awaitingNew && typeof latest?.latencyMs === "number" && latest.latencyMs > 0 ? latest.latencyMs : null} isSuccess={isSuccess} isTesting={isTesting} sourceLabel={(chained.isChained && linkTopology?.sourceLabel) || testSource?.label || sourceLabel} targetLabel={(chained.isChained && linkTopology?.targetLabel) || targetLabel} nodeMeta={chained.nodeMeta} nodeTooltips={chained.nodeTooltips} plannedSegments={testSegments} ignorePlannedResultsWhenDetailsPresent compactFrom={3} roomyNodes mobileStacked wrapDesktopRows />
      <DialogFooter data-hit-gap-row="md" className="gap-2">
        <Button className="w-full min-w-0 gap-2 sm:w-auto sm:min-w-[128px]" disabled={isTesting} onClick={() => { manualTestRef.current = true; setOptimisticTesting(true); setActiveTestId(null); startMutation.mutate({ ruleId }); }}>
          <IconSwitch active={isTesting} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<PulseIcon className="h-4 w-4 shrink-0" />} className="h-4 w-4" />{isTesting ? translateText("探测中...") : translateText("检测链路延迟")}
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}
