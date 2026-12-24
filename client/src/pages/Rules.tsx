import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { useLocation, useSearch } from "wouter";
import { ArrowCounterClockwiseIcon, ArrowLineDownIcon, ArrowLineUpIcon, ArrowRightIcon, ArrowsLeftRightIcon, CaretRightIcon, CheckCircleIcon, CheckIcon, ClipboardTextIcon, CopyIcon, DownloadSimpleIcon, FunnelIcon, GitBranchIcon, GraphIcon, GridFourIcon, HardDrivesIcon, LightningIcon, MagnifyingGlassIcon, PauseIcon, PencilSimpleIcon, PlayIcon, PlusIcon, PulseIcon, ShieldIcon, ShuffleIcon, SpinnerGapIcon, StackIcon, StethoscopeIcon, TrashIcon, UploadSimpleIcon, WarningCircleIcon, XCircleIcon } from "@phosphor-icons/react";
import { getFormatLocale, t as translateText, useLanguage } from "@/i18n";
import { translateErrorNotificationText } from "@/i18n/messages";
import { useAuth } from "@/_core/hooks/useAuth";
import AnimatedStatValue from "@/components/AnimatedStatValue";
import ColumnResizeHandle from "@/components/ColumnResizeHandle";
import DashboardLayout from "@/components/DashboardLayout";
import DataSectionLoading from "@/components/DataSectionLoading";
import HostViewSelect from "@/components/hosts/HostViewSelect";
import { LatencyRating } from "@/components/LatencyRating";
import { type LinkTestPlannedSegment } from "@/components/LinkTestLatencySummary";
import ListSettings from "@/components/ListSettings";
import { MobileFilterToggle, mobileFilterPanelClass } from "@/components/MobileFilterToggle";
import { useMotionEnabled } from "@/components/MotionPolicy";
import { PersistentPagination, usePersistentPageRequest, useServerPagination } from "@/components/PersistentPagination";
import { RuleBatchHostSummary } from "@/components/rules/RuleBatchHostSummary";
import { RuleCardControls } from "@/components/rules/RuleCardControls";
import { RuleCardMetadata } from "@/components/rules/RuleCardMetadata";
import { newRuleLimitsForm, RuleLimitsForm, ruleLimitsPayload, type RuleLimitsFormValue } from "@/components/rules/RuleLimitsForm";
import { SelfTestDialog } from "@/components/rules/RuleSelfTestDialog";
import { RuleUsageSummary } from "@/components/rules/RuleUsageSummary";
import { TcpingDetailDialog } from "@/components/rules/TcpingDetailDialog";
import { SortableDragHandle, SortableItem, SortableReorderContext, useOptimisticSortableOrder, useSortableReorder } from "@/components/SortableDragHandle";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { useConfirmDialog } from "@/components/ui/confirm-dialog";
import { ContentTransition } from "@/components/ui/content-transition";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { DropdownMenu, DropdownMenuContent, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { IconMorph, IconSwitch } from "@/components/ui/icon-switch";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { SlidingTabsList, type SlidingTabItem } from "@/components/ui/sliding-tabs";
import { OptimisticSwitch, Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import UserSelect from "@/components/UserSelect";
import { useAutoFitTableColumns } from "@/hooks/useAutoFitTableColumns";
import { useIsMobile } from "@/hooks/useMobile";
import { useRuleTableLayout } from "@/hooks/useRuleTableLayout";
import { useUrlTab } from "@/hooks/useUrlTab";
import { batchOperationErrorMessage, type BatchOperationResult } from "@/lib/batchOperations";
import { copyTextToClipboard } from "@/lib/clipboard";
import { downloadTextFile } from "@/lib/fileDownload";
import { formatBytesTabular as formatBytes } from "@/lib/formatBytes";
import { preferLastKnownForwardRuleVisualStatus, resolveForwardRuleVisualStatus } from "@/lib/forwardRuleStatus";
import { buildLinkAvailabilityIndex } from "@/lib/linkAvailability";
import { addHostNodeMeta, addNodeMetaAliases, addTunnelHostNodeMeta, findHostByAddress, hostDisplayName, hostNodeMeta, targetGeoNodeMeta } from "@/lib/linkTestNodeMeta";
import { toast } from "@/lib/localizedToast";
import { pollingInterval } from "@/lib/polling";
import { portEntryProbeHosts } from "@/lib/portEntryProbePlan";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { MAX_RULE_BATCH_SELECTION, deselectPageRuleIds, ruleBatchCanAdvance, ruleBatchModeAvailable, ruleBatchModes, ruleBatchStages, selectPageRuleIds, type RuleBatchManageMode } from "@/lib/ruleBatchFlow";
import { getRuleBatchEntryHosts, matchesRuleBatchHost, ruleBatchHostLabel, ruleBatchHostOptions } from "@/lib/ruleBatchHosts";
import { appendRuleEntryIpv6Addresses, filterRuleEntryAddressesForDisplay, getEntryAddressFamily as addressFamily, resolveRuleEntryHost, type EntryAddressFamily } from "@/lib/ruleEntryDisplay";
import { EMPTY_RULE_CATEGORY_COUNTS, RULE_CATEGORIES, RULE_CATEGORY_STORAGE_KEY, RULE_FILTER_RESOURCE_STORAGE_KEY, clearRuleTrafficStatCaches, formatRuleRemoteAddressesText, getDesktopRuleTypeLabels, getStoredRuleCardSize, getStoredRuleGroupCollapsed, getStoredRulePageSize, getStoredRuleViewMode, getStoredString, isForwardRuleVisibleByFilters, isTunnelRuleProtocolSupported, isValidPort, localizePortPolicyRangeText, normalizePositiveRuleNumber, normalizeRuleCategoryCounts, normalizeRuleForwardType, normalizeRuleProtocol, normalizeRuleResourceFilter, parseRemoteAddressesInput, parseRuleFailoverTargets, parseRuleResourceFilter, readCachedRuleCategoryCounts, resolveAllowedForwardTypes, resolveEditRuleRouteState, resolveResetTrafficAffectedRuleIds, ruleCategoryCountsEqual, ruleFilterStorageKey, sanitizeRuleTransferFilePart, storeRuleCardSize, storeRuleGroupCollapsed, storeRulePageSize, storeRuleViewMode, storeString, tunnelRuleForwardType, writeCachedRuleCategoryCounts, type RuleCardSize, type RuleCategory, type RuleCategoryCounts, type RuleDisplayMode, type RuleFilterState, type RuleGroupCollapsedState, type RuleGroupType, type RulePageSize, type RuleProtocol, type RuleResourceFilter, type RuleTransferScopeType, type RuleViewMode } from "@/lib/rulePageHelpers";
import { buildStableRuleProbeMap, clearRuleProbeCache, hasRuleProbeAfterInvalidation, updateRuleProbeCache } from "@/lib/ruleProbeCache";
import { isCompleteRuleSortScope } from "@/lib/ruleSortScope";
import { clearRuleStatusSnapshots, readRuleStatusSnapshots, writeRuleStatusSnapshots, type RuleVisualStatusSnapshot } from "@/lib/ruleStatusCache";
import { formatAddressWithPort, isValidRuleTargetHost as isValidTargetHost } from "@/lib/ruleTargetAddress";
import { submitRuleTask } from "@/lib/ruleTaskTracker";
import { RULE_TRANSFER_MAX_FILE_SIZE, parseFluxRuleTransferText, serializeFluxRuleTransferText, type FluxRuleTransferEntry } from "@/lib/ruleTransfer";
import { trpc } from "@/lib/trpc";
import { getTunnelExitNames, getTunnelHopIds, getTunnelRouteText, tunnelHopHostName } from "@/lib/tunnelDisplay";
import { ruleOwnerOptionIds } from "@/lib/userSelection";
import { cn } from "@/lib/utils";
import { applyBatchSelection, buildIdMap, type BatchSelectionAction } from "@/lib/viewModelIndex";
import { FORWARD_PROTOCOL_LABELS, FORWARD_TYPE_LABELS, TUNNEL_PROTOCOLS, formatForwardRuleProtocol, isJustForwardTunnelProtocol, isRealmTunnelProtocol, normalizeForwardProtocolSettings, normalizeJustForwardTcpMode, type ForwardProtocolKey, type ForwardType, type JustForwardTcpMode } from "@shared/forwardTypes";
import { forwardGroupRouteMembers } from "../../../shared/forwardGroup";
import { isUdpOnlyProtocol } from "@shared/latencyProbe";
import { isAdminManagedRule } from "../../../shared/ruleLimits";
import type { RuleTableColumnId } from "@shared/ruleTableLayout";
import type { RuleTaskAction, RuleTaskResult } from "@shared/ruleTaskQueue";
import { formatTrafficMultiplier } from "@shared/trafficMultiplier";

type RuleRouteMode = "local" | "tunnel" | "chain" | "group";
type FailoverStrategy = "fallback" | "round_robin" | "random" | "ip_hash";
type RuleFormData = { limits: RuleLimitsFormValue; hostId: number | null; name: string; routeMode: RuleRouteMode; forwardType: ForwardType; justforwardTcpMode: JustForwardTcpMode; protocol: "tcp" | "udp" | "both"; tunnelId: number | null; forwardGroupId: number | null; sourcePort: number; targetIp: string; targetPort: number; remoteAddressesText: string; failoverEnabled: boolean; failoverStrategy: FailoverStrategy; failoverSeconds: number; recoverSeconds: number; autoFailback: boolean };
type BatchEditFormData = Pick<RuleFormData, "routeMode" | "forwardType" | "tunnelId" | "forwardGroupId" | "targetIp" | "targetPort">;
type FluxImportLineResult = { lineNumber: number; line: string; success: boolean; message: string };
type RuleSortableRenderState = { itemProps: any; handleProps: any; isDragging: boolean; isDropTarget: boolean };
type EntryAddress = { label: string; value: string };
type LiteralAddressFamily = "ipv4" | "ipv6";
type KernelWarningInput = { rule: any; host?: any | null; group?: any | null; hostById?: Map<number, any>; forwardGroupById?: Map<number, any> };
type RuleTargetGeo = { address: string; resolvedAddress: string; geoCountryCode: string; geoCountryName: string | null; geoRegion: string | null; geoEmoji: string | null; geoLatitudeMicro: number | null; geoLongitudeMicro: number | null };

const isGroupBackedMode = (mode: RuleRouteMode, fgId?: number | null) => mode === "chain" || mode === "group" || (mode === "local" && Number(fgId || 0) > 0);
const normalizeFailoverStrategy = (v: unknown): FailoverStrategy => (v === "round_robin" || v === "random" || v === "ip_hash" || v === "fallback" ? v : "fallback");
const defaultForm: RuleFormData = { limits: newRuleLimitsForm(), hostId: null, name: "", routeMode: "local", forwardType: "iptables", justforwardTcpMode: "sockmap", protocol: "both", tunnelId: null, forwardGroupId: null, sourcePort: 0, targetIp: "", targetPort: 0, remoteAddressesText: "", failoverEnabled: false, failoverStrategy: "fallback", failoverSeconds: 60, recoverSeconds: 120, autoFailback: true };
const gostTunnelModes = new Set(["tls", "wss", "tcp", "mtls", "mwss", "mtcp", "realm_tls", "realm_wss", "realm_ws", "realm_tcp", "jf_sockmap", "jf_tc_l4"]);
const RULE_SORT_CATEGORY_RANK = new Map<RuleTransferScopeType, number>([["local", 0], ["tunnel", 1], ["chain", 2], ["group", 3]]);
const RULE_PAGE_SIZE_OPTIONS: RulePageSize[] = [12, 24, 36, 48];
const AVAILABILITY_DOT_CLASS: Record<string, string> = { available: "bg-[#297a3a] dark:bg-[#3dd68c]", degraded: "bg-muted-foreground", pending: "bg-foreground/60", unavailable: "bg-destructive", disabled: "bg-muted-foreground/35" };
const RULE_VISUAL_STYLE = {
  running: { dot: "bg-[#297a3a] dark:bg-[#3dd68c]", tableDot: "bg-[#297a3a] dark:bg-[#3dd68c]", pill: "border-[#297a3a]/30 bg-[#297a3a]/8 text-[var(--ink-terminal)] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10" },
  error: { dot: "bg-destructive", tableDot: "bg-destructive", pill: "border-destructive/30 bg-destructive/8 text-destructive" },
  pending: { dot: "bg-foreground/60", tableDot: "bg-foreground/60", pill: "border-border bg-secondary text-foreground" },
  disabled: { dot: "bg-muted-foreground/35", tableDot: "bg-muted-foreground/45", pill: "border-border bg-secondary/60 text-muted-foreground" },
} as const;
const BASE_GOST_DIRECT = { gostMode: "direct" as const, gostRelayHost: null, gostRelayPort: null };
const updateSelectionIds = (prev: number[], action: BatchSelectionAction) => { const next = applyBatchSelection(new Set(prev), action); return next.size === prev.length && prev.every((id) => next.has(id)) ? prev : Array.from(next); };
const availabilityLabel = (s: string | undefined, fb?: string) => (s === "available" ? translateText("可用") : s === "degraded" ? translateText("部分可用") : s === "pending" ? translateText("等待检测") : s === "unavailable" ? translateText("不可用") : fb || translateText("已停用"));

function pushUniqueEntryAddress(rows: EntryAddress[], label: string, value: unknown) { const text = String(value || "").trim(); if (text && !rows.some((r) => r.value === text)) rows.push({ label, value: text }); }
const hostDdnsDomain = (h: any) => (h?.ddnsEnabled ? String(h?.ddnsDomain || "").trim() : "");
const hostAutoIpv4 = (h: any) => { const v = String(h?.ipv4 || "").trim(); if (v) return v; const ip = String(h?.ip || "").trim(); return ip && !ip.includes(":") ? ip : ""; };
const hostAutoIpv6 = (h: any) => { const v = String(h?.ipv6 || "").trim(); if (v) return v; const ip = String(h?.ip || "").trim(); return ip && ip.includes(":") ? ip : ""; };
function getHostEntryAddresses(host: any | null | undefined): EntryAddress[] {
  const rows: EntryAddress[] = [], manual = String(host?.entryIp || "").trim(), ddns = hostDdnsDomain(host), ipv4 = hostAutoIpv4(host), ipv6 = hostAutoIpv6(host), manualIsDomain = addressFamily(manual) === "hostname";
  if (manual && manualIsDomain) pushUniqueEntryAddress(rows, "自定义", manual);
  if (ddns) pushUniqueEntryAddress(rows, "DDNS", ddns);
  if (manual && !manualIsDomain) pushUniqueEntryAddress(rows, "入口", manual);
  if (!manual && !ddns) pushUniqueEntryAddress(rows, ipv4 ? "IPv4" : ipv6 ? "IPv6" : "IP", ipv4 || ipv6 || host?.ip);
  if (ipv6) pushUniqueEntryAddress(rows, "IPv6", ipv6);
  return rows;
}
const getHostEntryAddress = (h: any) => getHostEntryAddresses(h)[0]?.value || "";
const normalizeForwardGroupModeForRule = (g: any) => { const m = String(g?.groupMode || "failover"); return m === "port" || m === "chain" || m === "entry" || m === "exit" ? m : "failover"; };
const isForwardChainGroup = (g: any) => normalizeForwardGroupModeForRule(g) === "chain";
function getForwardGroupRouteLabel(group: any | null | undefined) { const m = normalizeForwardGroupModeForRule(group); return m === "port" ? translateText("端口转发") : m === "chain" ? translateText("转发链") : translateText("转发组"); }

const getRuleForwardGroupKind = (rule: any, fgById: Map<number, any>): "local" | "chain" | "group" | null => { const gid = Number(rule?.forwardGroupId || 0); if (!gid) return null; const m = normalizeForwardGroupModeForRule(fgById.get(gid)); return m === "port" ? "local" : m === "chain" ? "chain" : "group"; };
const isTunnelForwardRule = (r: any) => (r?.forwardType === "gost" || r?.forwardType === "realm") && Number(r?.tunnelId || 0) > 0;
const getRuleCategory = (r: any, fgById: Map<number, any>): Exclude<RuleCategory, "all"> => getRuleForwardGroupKind(r, fgById) ?? (isTunnelForwardRule(r) ? "tunnel" : "local");
const isGostTunnelForMainBackup = (t: any) => gostTunnelModes.has(String(t?.mode || "").toLowerCase());
const isForwardGroupMainBackupTunnelSupported = (g: any, tById: Map<number, any>) => { if (!g || isForwardChainGroup(g) || String(g?.groupType || "") !== "tunnel") return false; const ms = (Array.isArray(g.members) ? g.members : []).filter((m: any) => m?.isEnabled !== false && Number(m?.tunnelId || 0) > 0); return ms.length > 0 && ms.every((m: any) => isGostTunnelForMainBackup(tById.get(Number(m.tunnelId)))); };
const familyLabel = (f: EntryAddressFamily) => (f === "ipv4" ? "IPv4" : f === "ipv6" ? "IPv6" : f === "hostname" ? translateText("域名") : translateText("未知协议族"));
const literalFamilySet = (v: unknown) => { const s = new Set<LiteralAddressFamily>(), f = addressFamily(v); if (f === "ipv4" || f === "ipv6") s.add(f); return s; };
const isSelectableForwardRuleGroup = (g: any) => { const m = normalizeForwardGroupModeForRule(g); return m === "port" || m === "failover" || m === "chain"; };
const getForwardGroupKindLabel = (g: any) => { const m = normalizeForwardGroupModeForRule(g); return m === "port" ? translateText("端口转发") : m === "chain" ? translateText("转发链") : m === "entry" ? translateText("入口组") : m === "exit" ? translateText("出口组") : g?.groupType === "tunnel" ? translateText("隧道组") : translateText("主机组"); };
const normalizeAddressKey = (v: unknown) => String(v || "").trim().replace(/^\[/, "").replace(/\]$/, "").toLowerCase();
const getForwardGroupRuleForwardType = (g: any, fb: ForwardType | undefined = "iptables"): ForwardType => (!g ? (fb || "iptables") : !isForwardChainGroup(g) && String(g?.groupType || "") === "tunnel" ? "gost" : normalizeRuleForwardType(g?.forwardType || fb));
const routeModeSelectPrompt = (m: RuleRouteMode) => (m === "local" ? translateText("请选择端口转发") : m === "chain" ? translateText("请选择转发链") : translateText("请选择转发组"));
const routeModeUseLabel = (m: RuleRouteMode, legacy = false) => (m === "local" ? (legacy ? translateText("迁移到新版端口转发") : translateText("使用端口转发")) : m === "chain" ? translateText("使用转发链") : translateText("使用转发组"));
const getTunnelDisplay = (t: any) => { const m = String(t?.mode || "").toLowerCase(); return isJustForwardTunnelProtocol(m) ? { shortLabel: "JustForward", badgeLabel: translateText("隧道 / JustForward"), toolLabel: translateText("JustForward 隧道") } : isRealmTunnelProtocol(m) ? { shortLabel: `Realm · ${m.replace(/^realm_/, "").toUpperCase()}`, badgeLabel: translateText("隧道 / Realm"), toolLabel: translateText("Realm 隧道") } : gostTunnelModes.has(m) ? { shortLabel: `GOST · ${m.toUpperCase()}`, badgeLabel: translateText("隧道 / GOST"), toolLabel: translateText("GOST 隧道") } : { shortLabel: m ? m.toUpperCase() : translateText("隧道"), badgeLabel: m ? translateText("隧道 / {0}", [m.toUpperCase()]) : translateText("隧道"), toolLabel: translateText("隧道转发") }; };
const enabledHostMembers = (g: any) => [...(g?.members || [])].filter((m: any) => m?.memberType !== "tunnel" && m?.isEnabled !== false && Number(m?.hostId || 0) > 0).sort((a: any, b: any) => Number(a.priority || 0) - Number(b.priority || 0));

function hostEntryFamilies(h: any) {
  const manual = String(h?.entryIp || "").trim();
  if (manual) return literalFamilySet(manual);
  if (hostDdnsDomain(h)) {
    const s = new Set<LiteralAddressFamily>(), v = String(h?.ddnsIpVersion || "").trim().toLowerCase(), r = String(h?.ddnsRecordType || "").trim().toUpperCase();
    if (v === "both" || r === "BOTH") { s.add("ipv4"); s.add("ipv6"); }
    if (v === "ipv6" || r === "AAAA") s.add("ipv6"); else if (v === "ipv4" || r === "A") s.add("ipv4");
    return s;
  }
  return literalFamilySet(hostAutoIpv4(h) || hostAutoIpv6(h) || h?.ip);
}
function kernelFamilyWarning(tool: string, from: string, src: Set<LiteralAddressFamily>, target: string, tf: EntryAddressFamily) {
  if (tf !== "ipv4" && tf !== "ipv6") return null;
  const fs = Array.from(src);
  if (!fs.length) return null;
  if (!fs.includes(tf)) return translateText("{0} 属于内核 NAT/防火墙规则，不能把 {1} 入口直接转成 {2} 目标；{3} 到 {4} 需要改用 realm/socat/gost 等用户态转发，或把两端统一到同一协议族。", [tool, familyLabel(fs[0]), familyLabel(tf), from, target]);
  const other = fs.length > 1 ? fs.find((f) => f !== tf) : null;
  return other ? translateText("{0} 属于内核 NAT/防火墙规则，{1} 同时暴露 IPv4/IPv6，但 {2} 只明确为 {3}；使用 {4} 入口访问时可能不通，跨 IPv4/IPv6 建议改用用户态转发。", [tool, from, target, familyLabel(tf), familyLabel(other)]) : null;
}
function buildKernelForwardWarning({ rule, host, group, hostById, forwardGroupById }: KernelWarningInput) {
  const ft = String(rule?.forwardType || "").trim().toLowerCase();
  const g = group || (Number(rule?.forwardGroupId || 0) > 0 ? forwardGroupById?.get(Number(rule.forwardGroupId)) : null);
  if (ft !== "iptables" && ft !== "nftables") return null;
  const tool = FORWARD_TYPE_LABELS[ft as ForwardType] || ft, getH = (id: unknown) => { const n = Number(id || 0); return n > 0 ? hostById?.get(n) || null : null; };
  const hName = (h: any, fb: string) => String(h?.name || fb).trim(), hEntry = (h: any, tpl: string, id: unknown) => translateText("{0} 入口", [hName(h, translateText(tpl, [Number(id || 0) || ""]))]);
  const connOf = (m: any, h: any) => { const s = String(m?.connectHost || "").trim(); return s && (s === String(h?.tunnelEntryIp || "").trim() || s === String(h?.ipv6 || "").trim()) ? s : getHostEntryAddress(h) || s; };
  const targetStr = String(rule?.targetIp || "").trim() || "-", tf = addressFamily(rule?.targetIp);
  if (g && isForwardChainGroup(g)) {
    const ms = enabledHostMembers(g); if (!ms.length) return null;
    const first = ms[0], fh = getH(first.hostId), fc = connOf(first, fh), eg = Number(g?.entryGroupId || 0) > 0 ? forwardGroupById?.get(Number(g.entryGroupId)) : null;
    const ems = eg && normalizeForwardGroupModeForRule(eg) === "entry" ? enabledHostMembers(eg) : [];
    let inFam = ems.length ? literalFamilySet(fc) : hostEntryFamilies(fh);
    if (ems.length) {
      const fn = hName(fh, translateText("主机{0}", [Number(first.hostId || 0) || ""]));
      for (const em of ems) { const w = kernelFamilyWarning(tool, hEntry(getH(em.hostId), "入口主机{0}", em.hostId), hostEntryFamilies(getH(em.hostId)), translateText("{0} 连接地址", [fn]), addressFamily(fc)); if (w) return w; }
      if (!inFam.size) inFam = hostEntryFamilies(fh);
    }
    for (let i = 0; i < ms.length - 1; i++) {
      const nh = getH(ms[i + 1].hostId), nc = connOf(ms[i + 1], nh);
      const w = kernelFamilyWarning(tool, hEntry(getH(ms[i].hostId), "主机{0}", ms[i].hostId), inFam, translateText("{0} 连接地址", [hName(nh, translateText("主机{0}", [Number(ms[i + 1].hostId || 0) || ""]))]), addressFamily(nc));
      if (w) return w;
      inFam = literalFamilySet(nc); if (!inFam.size) inFam = hostEntryFamilies(nh);
    }
    return kernelFamilyWarning(tool, hEntry(getH(ms.at(-1).hostId), "主机{0}", ms.at(-1).hostId), inFam, translateText("最终目标 {0}", [targetStr]), tf);
  }
  if (g && normalizeForwardGroupModeForRule(g) === "failover" && g.groupType === "host") {
    for (const m of enabledHostMembers(g)) { const w = kernelFamilyWarning(tool, hEntry(getH(m.hostId), "成员主机{0}", m.hostId), hostEntryFamilies(getH(m.hostId)), translateText("最终目标 {0}", [targetStr]), tf); if (w) return w; }
    return null;
  }
  const eh = host || getH(rule?.hostId);
  return eh ? kernelFamilyWarning(tool, translateText("{0} 入口", [hName(eh, translateText("入口主机"))]), hostEntryFamilies(eh), translateText("目标 {0}", [targetStr]), tf) : null;
}

const ruleRouteHostIds = (rule: any, tunnelById: Map<number, any>, forwardGroupById: Map<number, any>) => {
  const g = rule.forwardGroupId ? forwardGroupById.get(Number(rule.forwardGroupId)) : null;
  if (isTunnelForwardRule(rule)) return getTunnelHopIds(tunnelById.get(Number(rule.tunnelId)));
  if (g && g.groupType !== "tunnel") { const m = forwardGroupRouteMembers(g).find((i: any) => i.memberType !== "tunnel" && Number(i.hostId || 0) > 0); if (m) return [Number(m.hostId)]; }
  return [Number(rule.hostId || 0)].filter((id) => id > 0);
};
const RuleGroupItems = ({ open, className, children }: { open: boolean; className: string; children: ReactNode }) => (
  <div className="pearl-collapse -m-1" data-open={open ? "true" : "false"} aria-hidden={!open || undefined}>
    <div inert={!open ? true : undefined}>
      <div className={cn("p-1", className)}>{children}</div>
    </div>
  </div>
);
const RuleRouteTransition = ({ className, children }: { transitionKey: string; className?: string; children: ReactNode }) => <div className={className}>{children}</div>;
function RuleCardModeTransition({ mode, className, children }: { mode: RuleCardSize; className?: string; children: ReactNode }) {
  const ref = useRef<HTMLDivElement | null>(null), motion = useMotionEnabled(), mounted = useRef<RuleCardSize | null>(null);
  useEffect(() => {
    if (mounted.current === null || mounted.current === mode) { mounted.current = mode; return; }
    mounted.current = mode;
    const el = ref.current; if (!el || !motion || typeof el.animate !== "function") return;
    const a = el.animate([{ opacity: 0.9, transform: "translate3d(0, 4px, 0)" }, { opacity: 1, transform: "translate3d(0, 0, 0)" }], { duration: 160, easing: "cubic-bezier(0.2, 0, 0, 1)" });
    return () => a.cancel();
  }, [mode, motion]);
  return <div ref={ref} className={className}>{children}</div>;
}
function ClearableSearchInput({ value, onChange, placeholder, clearLabel, disabled, inputClassName = "h-9 pl-8 pr-9 text-xs", iconClassName = "left-3 h-3.5 w-3.5", clearBtnClassName = "right-1", wrapperClassName = "relative" }: { value: string; onChange: (v: string) => void; placeholder: string; clearLabel: string; disabled?: boolean; inputClassName?: string; iconClassName?: string; clearBtnClassName?: string; wrapperClassName?: string }) {
  return <div className={wrapperClassName}>
    <MagnifyingGlassIcon className={cn("pointer-events-none absolute top-1/2 -translate-y-1/2 text-muted-foreground", iconClassName)} />
    <Input value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} className={inputClassName} />
    {value && <div className={cn("absolute inset-y-0 flex items-center", clearBtnClassName)}><button type="button" data-icon-button="true" aria-label={clearLabel} disabled={disabled} onClick={() => onChange("")} className="pearl-button inline-flex h-8 w-8 items-center justify-center rounded-[4px] text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30"><XCircleIcon className="h-3.5 w-3.5" /></button></div>}
  </div>;
}
const AmberWarningBox = ({ text, className = "text-xs" }: { text: string; className?: string }) => <div className={cn("rounded-[8px] border border-border bg-secondary/70 bg-clip-padding px-3 py-2 text-pretty text-foreground", className)}><div className="flex min-w-0 items-start gap-2"><WarningCircleIcon className="mt-1 h-4 w-4 shrink-0 text-foreground" /><span className="min-w-0 leading-5">{text}</span></div></div>;
const sumTrafficRows = (rows: any[]) => rows.reduce((a, t: any) => ({ bytesIn: a.bytesIn + (Number(t.bytesIn) || 0), bytesOut: a.bytesOut + (Number(t.bytesOut) || 0), connections: a.connections + (Number(t.connections) || 0) }), { bytesIn: 0, bytesOut: 0, connections: 0 });
const toolVisualMeta = (ft: unknown) => { const t = String(ft || ""); const cls = { badge: "border-border bg-secondary/60 text-foreground", border: "border-border text-foreground" }; return t === "iptables" || t === "nftables" ? { Icon: ShieldIcon, ...cls } : t === "socat" ? { Icon: ArrowsLeftRightIcon, ...cls } : t === "gost" ? { Icon: GraphIcon, ...cls } : { Icon: LightningIcon, ...cls }; };

function RulesContent() {
  const language = useLanguage(), desktopRuleTypeLabels = getDesktopRuleTypeLabels();
  const failoverStrategyOptions: Array<{ value: FailoverStrategy; label: string }> = [{ value: "fallback", label: translateText("主备模式 - 自上而下") }, { value: "round_robin", label: translateText("轮询模式 - 依次轮换") }, { value: "random", label: translateText("随机模式 - 随机选择") }, { value: "ip_hash", label: translateText("哈希模式 - IP哈希") }];
  const failoverStrategyLabels: Record<FailoverStrategy, string> = { fallback: translateText("主备"), round_robin: translateText("轮询"), random: translateText("随机"), ip_hash: translateText("IP哈希") };
  const unsupportedProtocolTitle = translateText("当前转发方式已停用，请编辑并切换到可用资源"), revokedResourceTitle = translateText("资源授权已失效，请编辑规则并选择当前有权限的端口转发或隧道");
  const ruleTransferScopeLabels: Record<RuleTransferScopeType, string> = { local: translateText("端口转发"), tunnel: translateText("隧道转发"), chain: translateText("端口转发"), group: translateText("端口转发") };
  const ruleTransferScopeOptions: Array<{ value: RuleTransferScopeType; label: string }> = [{ value: "tunnel", label: translateText("隧道转发") }, { value: "local", label: translateText("端口转发") }];
  const confirmDialog = useConfirmDialog(), { user } = useAuth(), tableLayout = useRuleTableLayout(user), ruleTableRef = useRef<HTMLTableElement | null>(null);
  const [, setLocation] = useLocation(), search = useSearch(), isMobile = useIsMobile(), utils = trpc.useUtils();
  const [copiedEntryKey, setCopiedEntryKey] = useState<string | null>(null), copiedEntryTimerRef = useRef<number | null>(null);
  const [exportCopied, setExportCopied] = useState(false), exportCopiedTimerRef = useRef<number | null>(null);
  useEffect(() => () => { if (copiedEntryTimerRef.current) window.clearTimeout(copiedEntryTimerRef.current); if (exportCopiedTimerRef.current) window.clearTimeout(exportCopiedTimerRef.current); }, []);
  const [ruleProbeCacheRevision, setRuleProbeCacheRevision] = useState(0), invalidatedRuleProbeIdsRef = useRef(new Set<number>());
  useEffect(() => { invalidatedRuleProbeIdsRef.current.clear(); }, [user?.id]);
  const invalidateRuleProbeStatuses = useCallback((ruleIds: Iterable<number> | undefined) => {
    if (!ruleIds) return;
    const ids = Array.from(new Set(Array.from(ruleIds).map(Number).filter((id) => Number.isInteger(id) && id > 0)));
    if (!ids.length) return;
    const set = invalidatedRuleProbeIdsRef.current;
    for (const id of ids) {
      set.delete(id);
      set.add(id);
      while (set.size > 500) {
        const oldest = set.values().next().value;
        if (oldest === undefined) break;
        set.delete(oldest);
      }
    }
    clearRuleProbeCache(user?.id, ids); clearRuleStatusSnapshots(user?.id, ids); setRuleProbeCacheRevision((r) => r + 1);
  }, [user?.id]);

  const [secondaryQueriesReady, setSecondaryQueriesReady] = useState(false);
  useEffect(() => { const t = window.setTimeout(() => setSecondaryQueriesReady(true), 300); return () => window.clearTimeout(t); }, []);
  const normalPollOpts = { refetchInterval: adaptivePollingInterval(pollingInterval("normal")), refetchIntervalInBackground: false, staleTime: 10_000, refetchOnWindowFocus: false } as const;
  const { data: hosts, isFetched: hostsFetched } = trpc.hosts.options.useQuery(undefined, { staleTime: 60000, refetchOnWindowFocus: false });
  const { data: tunnels } = trpc.tunnels.options.useQuery(undefined, normalPollOpts);
  const { data: forwardGroups, isFetched: forwardGroupsFetched, isError: forwardGroupsError } = trpc.forwardGroups.options.useQuery(undefined, normalPollOpts);
  const { data: systemSettings, isFetched: systemSettingsFetched } = trpc.system.getSettings.useQuery(undefined, { enabled: secondaryQueriesReady, staleTime: 60000, refetchOnWindowFocus: false });

  const [showDialog, setShowDialog] = useState(false), [editingId, setEditingId] = useState<number | null>(null), [editingOriginalProtocol, setEditingOriginalProtocol] = useState<RuleProtocol | null>(null);
  const [legacyLocalRuleEditId, setLegacyLocalRuleEditId] = useState<number | null>(null), [editingForwardGroupRuleId, setEditingForwardGroupRuleId] = useState<number | null>(null);
  const [deleteRule, setDeleteRule] = useState<any | null>(null), [resetTrafficTarget, setResetTrafficTarget] = useState<{ scope: "all" } | { scope: "rule"; rule: any } | null>(null);
  const [showCopyDialog, setShowCopyDialog] = useState(false), [form, setForm] = useState<RuleFormData>(defaultForm);
  useEffect(() => { if (showDialog && !editingId) setForm((p) => ({ ...p, limits: newRuleLimitsForm() })); }, [showDialog, editingId]);

  const filterResourceStorageKey = ruleFilterStorageKey(RULE_FILTER_RESOURCE_STORAGE_KEY, user), ruleCategoryStorageKey = ruleFilterStorageKey(RULE_CATEGORY_STORAGE_KEY, user);
  const [filterResource, setFilterResource] = useState<RuleResourceFilter>(() => normalizeRuleResourceFilter(getStoredString(filterResourceStorageKey, "all")));
  const [ruleResourceMenuOpen, setRuleResourceMenuOpen] = useState(false), [mobileFiltersOpen, setMobileFiltersOpen] = useState(false);
  const [ruleResourceMenuType, setRuleResourceMenuType] = useState<RuleTransferScopeType>(parseRuleResourceFilter(getStoredString(filterResourceStorageKey, "all")).type || "local");
  const [filterUser, setFilterUser] = useState<string>("self");
  const previousFilterIdentity = useRef(filterResourceStorageKey);
  useEffect(() => { if (previousFilterIdentity.current === filterResourceStorageKey) return; previousFilterIdentity.current = filterResourceStorageKey; const next = normalizeRuleResourceFilter(getStoredString(filterResourceStorageKey, "all")); setFilterResource(next); setRuleResourceMenuType(parseRuleResourceFilter(next).type || "local"); setFilterUser("self"); }, [filterResourceStorageKey]);
  const [ruleSearchQuery, setRuleSearchQuery] = useState("");
  const [ruleCategory, setRuleCategory] = useUrlTab<RuleCategory>({ values: RULE_CATEGORIES, defaultValue: "all", storageKey: ruleCategoryStorageKey });
  const [viewMode, setViewMode] = useState<RuleViewMode>(() => getStoredRuleViewMode()), [ruleCardSize, setRuleCardSize] = useState<RuleCardSize>(() => getStoredRuleCardSize());
  const effectiveViewMode: RuleViewMode = isMobile ? "card" : viewMode, effectiveRuleCardSize: RuleCardSize = isMobile ? "standard" : ruleCardSize;
  const [rulePageSize, setRulePageSize] = useState<RulePageSize>(() => getStoredRulePageSize(getStoredRuleCardSize() === "compact" ? 24 : 12));
  const [ruleGroupCollapsed, setRuleGroupCollapsed] = useState<RuleGroupCollapsedState>(() => getStoredRuleGroupCollapsed());
  const effectiveRulesQuery = useMemo(() => (user?.role !== "admin" ? undefined : filterUser === "all" ? { scope: "all" as const } : { userId: Number(filterUser === "self" ? user.id : filterUser) }), [filterUser, user?.id, user?.role]);
  const createOwnerUserId = user?.role === "admin" && filterUser !== "self" && filterUser !== "all" ? Number(filterUser) : undefined;

  const [copyManageMode, setCopyManageMode] = useState<RuleBatchManageMode>("copy"), [portStatus, setPortStatus] = useState<"idle" | "checking" | "available" | "used">("idle");
  const [portRangeError, setPortRangeError] = useState<string | null>(null), [portConfigurationError, setPortConfigurationError] = useState<string | null>(null);
  const latestPortCheckRef = useRef(0), latestRandomPortRef = useRef(0), selectAllFilteredRequestRef = useRef(0), previousRulePageIdsRef = useRef<{ key: string; page: number; ids: Set<number> } | null>(null);
  const [copyRuleIds, setCopyRuleIds] = useState<number[]>([]), [selectedRuleIds, setSelectedRuleIds] = useState<number[]>([]), [fetchedAdminManagedRuleIds, setFetchedAdminManagedRuleIds] = useState<Set<number>>(() => new Set());
  const [inlineBatchWorking, setInlineBatchWorking] = useState(false), [selectingAllFiltered, setSelectingAllFiltered] = useState(false);
  const [copyRuleSearch, setCopyRuleSearch] = useState(""), [copyRuleCategory, setCopyRuleCategory] = useState<RuleCategory>("all"), [copyRuleHostId, setCopyRuleHostId] = useState("all");
  useEffect(() => { setCopyRuleHostId("all"); setCopyRuleIds([]); }, [filterUser, user?.id]);
  useEffect(() => { selectAllFilteredRequestRef.current += 1; setSelectingAllFiltered(false); setSelectedRuleIds([]); setFetchedAdminManagedRuleIds(new Set()); }, [filterUser, user?.id]);
  const [batchStep, setBatchStep] = useState(1), copyBodyRef = useRef<HTMLDivElement>(null);
  useEffect(() => { copyBodyRef.current?.scrollTo({ top: 0 }); }, [batchStep, copyManageMode]);
  const [copyTargetScopeType, setCopyTargetScopeType] = useState<RuleTransferScopeType>("local"), [copyTargetResourceIds, setCopyTargetResourceIds] = useState<number[]>([]);
  const copyTargetSelectionRef = useRef<{ scopeType: RuleTransferScopeType; resourceIds: number[] }>({ scopeType: "local", resourceIds: [] });
  const commitCopyTargetSelection = useCallback((scopeType: RuleTransferScopeType, resourceIds: readonly number[]) => {
    const ids = Array.from(new Set(resourceIds.map(Number).filter((id) => Number.isInteger(id) && id > 0)));
    copyTargetSelectionRef.current = { scopeType, resourceIds: ids }; setCopyTargetScopeType(scopeType); setCopyTargetResourceIds(ids);
  }, []);
  const [copyTargetSearch, setCopyTargetSearch] = useState(""), [copyConflictStrategy, setCopyConflictStrategy] = useState<"skip" | "auto" | "error">("auto"), [copyWorking, setCopyWorking] = useState(false);
  const [batchEditForm, setBatchEditForm] = useState<BatchEditFormData>({ routeMode: "local", forwardType: defaultForm.forwardType, tunnelId: null, forwardGroupId: null, targetIp: "", targetPort: 0 });
  const [showExportDialog, setShowExportDialog] = useState(false), [exportScopeType, setExportScopeType] = useState<RuleTransferScopeType>("tunnel"), [exportResourceId, setExportResourceId] = useState(""), exportUserPickedRef = useRef(false);
  const [showImportDialog, setShowImportDialog] = useState(false), [importScopeType, setImportScopeType] = useState<RuleTransferScopeType>("tunnel"), [importResourceId, setImportResourceId] = useState("");
  const [importText, setImportText] = useState(""), [importResults, setImportResults] = useState<FluxImportLineResult[]>([]), [importFileInputKey, setImportFileInputKey] = useState(0);
  const importFileInputRef = useRef<HTMLInputElement>(null), [importingRules, setImportingRules] = useState(false), importingRulesRef = useRef(false);

  const rulePageRequest = usePersistentPageRequest("justforward.rules.page"), rulePageResource = parseRuleResourceFilter(filterResource);
  const rulePageFilterKey = [filterUser, filterResource, ruleCategory, ruleSearchQuery.trim(), rulePageSize].join(":"), prevFilterKey = useRef(rulePageFilterKey);
  useEffect(() => { if (prevFilterKey.current !== rulePageFilterKey) { prevFilterKey.current = rulePageFilterKey; rulePageRequest.setPage(1); } }, [rulePageFilterKey, rulePageRequest.setPage]);
  useEffect(() => { selectAllFilteredRequestRef.current += 1; setSelectingAllFiltered(false); return () => { selectAllFilteredRequestRef.current += 1; }; }, [rulePageFilterKey]);

  const rulePageQuery = trpc.rules.listPage.useQuery({ ...(effectiveRulesQuery || {}), page: rulePageRequest.page, pageSize: rulePageSize, resourceType: rulePageResource.type, resourceId: rulePageResource.id, category: ruleCategory, search: ruleSearchQuery }, { ...normalPollOpts, placeholderData: (p) => p });
  const needsFullRuleList = showCopyDialog || showExportDialog;
  const fullRulesQuery = trpc.rules.list.useQuery(effectiveRulesQuery as any, { enabled: needsFullRuleList, ...normalPollOpts, placeholderData: (p: any) => p });
  useEffect(() => { if (needsFullRuleList) void fullRulesQuery.refetch(); }, [needsFullRuleList]);
  const { data: ruleListSummary, isLoading: ruleListSummaryInitialLoading, isPlaceholderData: ruleListSummaryPlaceholder } = trpc.rules.listSummary.useQuery({ ...(effectiveRulesQuery || {}), resourceType: rulePageResource.type, resourceId: rulePageResource.id, category: ruleCategory, search: ruleSearchQuery }, { enabled: secondaryQueriesReady, ...normalPollOpts, placeholderData: (p) => p });
  const [stableRuleListSummary, setStableRuleListSummary] = useState<any | null>(null);
  useEffect(() => { if (ruleListSummary && !ruleListSummaryPlaceholder) setStableRuleListSummary(ruleListSummary); }, [ruleListSummary, ruleListSummaryPlaceholder]);
  const rules = rulePageQuery.data?.items as any[] | undefined, isLoading = rulePageQuery.isLoading, ruleListDataReady = rulePageQuery.data !== undefined && !rulePageQuery.isPlaceholderData;
  const [stableRulePageMeta, setStableRulePageMeta] = useState({ activeItems: 0, totalItems: 0, scopeTotalItems: 0 });
  useEffect(() => { if (rulePageQuery.data && !rulePageQuery.isPlaceholderData) setStableRulePageMeta({ activeItems: Math.max(0, Number(rulePageQuery.data.activeItems) || 0), totalItems: Math.max(0, Number(rulePageQuery.data.totalItems) || 0), scopeTotalItems: Math.max(0, Number(rulePageQuery.data.scopeTotalItems) || 0) }); }, [rulePageQuery.data, rulePageQuery.isPlaceholderData]);
  const rulePageMeta = rulePageQuery.data ?? stableRulePageMeta, ruleScopeTotal = Math.max(0, Number(rulePageMeta.scopeTotalItems) || 0);

  const ownerOptionIds = useMemo(() => ruleOwnerOptionIds(rules || [], createOwnerUserId), [rules, createOwnerUserId]);
  const { data: users } = trpc.users.optionsByIds.useQuery({ ids: ownerOptionIds }, { enabled: user?.role === "admin" && ownerOptionIds.length > 0, staleTime: 60_000, refetchOnWindowFocus: false });
  const canAdd = user?.role === "admin" || user?.canAddRules === true, rulePermissionLoading = user?.role !== "admin" && user?.canAddRules !== true && !secondaryQueriesReady;

  const hostById = useMemo(() => buildIdMap(hosts), [hosts]), tunnelById = useMemo(() => buildIdMap(tunnels), [tunnels]);
  const userById = useMemo(() => buildIdMap(users), [users]), ruleById = useMemo(() => buildIdMap(rules), [rules]);
  const { forwardGroupById, groupRuntimeByRuleId } = useMemo(() => {
    const fgMap = buildIdMap(forwardGroups), rtMap = new Map<number, any>();
    for (const g of forwardGroups || []) {
      const eg = (g as any)?.entryGroup, egId = Number(eg?.id || (g as any)?.entryGroupId || 0);
      if (egId > 0 && eg && !fgMap.has(egId)) fgMap.set(egId, eg);
      if (Array.isArray((g as any)?.ruleRuntimeStatuses)) for (const rt of (g as any).ruleRuntimeStatuses) { const tid = Number(rt?.templateRuleId); if (tid > 0) rtMap.set(tid, rt); }
    }
    return { forwardGroupById: fgMap, groupRuntimeByRuleId: rtMap };
  }, [forwardGroups]);

  const invalidateRuleQueries = useCallback(async (opts?: { traffic?: boolean; auth?: boolean; refetchFull?: boolean }) => {
    await Promise.all([utils.rules.list.invalidate(), utils.rules.listPage.invalidate(), utils.rules.listSummary.invalidate(), ...(opts?.traffic ? [utils.rules.trafficSummary.invalidate()] : []), ...(opts?.auth ? [utils.auth.me.invalidate()] : [])]);
    if (opts?.refetchFull) await fullRulesQuery.refetch();
  }, [utils, fullRulesQuery]);
  const resetForm = () => { setForm({ ...defaultForm }); setEditingId(null); setEditingOriginalProtocol(null); setLegacyLocalRuleEditId(null); setEditingForwardGroupRuleId(null); setPortStatus("idle"); };
  const createMutation = trpc.rules.create.useMutation({ onSuccess: (d) => { void invalidateRuleQueries(); setShowDialog(false); resetForm(); toast.success(d.sourcePort ? translateText("规则创建成功，源端口: {0}", [d.sourcePort]) : translateText("规则创建成功")); }, onError: (e) => toast.error(e.message || translateText("创建失败")) });
  const updateMutation = trpc.rules.update.useMutation({ onSuccess: (_d, v) => { invalidateRuleProbeStatuses([Number(v.id)]); void invalidateRuleQueries(); setShowDialog(false); resetForm(); toast.success(translateText("规则更新成功")); }, onError: (e) => toast.error(e.message || translateText("更新失败")) });
  const deleteMutation = trpc.rules.delete.useMutation({ onSuccess: (_d, v) => { const id = Number(v.id); setSelectedRuleIds((p) => updateSelectionIds(p, { type: "deselect", ids: [id] })); invalidateRuleProbeStatuses([id]); void invalidateRuleQueries(); toast.success(translateText("规则已删除")); }, onError: (e) => toast.error(e.message || translateText("删除失败")) });
  const reorderRulesMutation = trpc.rules.reorder.useMutation({ onError: (e) => toast.error(e.message || translateText("排序保存失败")) });
  const toggleMutation = trpc.rules.toggle.useMutation({ onSuccess: async (_d, v) => { invalidateRuleProbeStatuses([Number(v.id)]); await invalidateRuleQueries({ auth: true }); } });

  const [ruleTaskEnqueued, setRuleTaskEnqueued] = useState(false), ruleTaskSubmitting = useRef(false);
  const runQueuedRules = async <T, R,>(items: readonly T[], title: string, action: (item: T) => RuleTaskAction, value: (r: RuleTaskResult, item: T) => R): Promise<Array<BatchOperationResult<T, R>>> => {
    if (ruleTaskSubmitting.current) throw Error(translateText("已有批量任务正在提交或执行"));
    if (!user) throw Error(translateText("请先登录"));
    ruleTaskSubmitting.current = true;
    try {
      const task = await submitRuleTask({ enqueue: (i) => utils.client.rules.enqueueTask.mutate(i), lookup: (i) => utils.client.rules.taskLookup.query(i) }, user.id, title, items.map(action), () => setRuleTaskEnqueued(true));
      return (task.results || []).map((r) => r.status === "failed" || r.status === "cancelled" ? { item: items[r.index], status: "rejected" as const, reason: Error(r.error || translateText("任务已停止，该项未执行")) } : { item: items[r.index], status: "fulfilled" as const, value: value(r, items[r.index]) });
    } finally { ruleTaskSubmitting.current = false; setRuleTaskEnqueued(false); }
  };

  const [trafficDetailRule, setTrafficDetailRule] = useState<{ id: number; name: string; isForwardChain?: boolean } | null>(null);
  const [selfTestRule, setSelfTestRule] = useState<{ id: number; name: string } | null>(null);

  const forwardProtocolSettings = useMemo(() => normalizeForwardProtocolSettings(systemSettings?.forwardProtocols), [systemSettings?.forwardProtocols]);
  const protocolUnsupportedLabel = (k: ForwardProtocolKey | null | undefined) => (k && FORWARD_PROTOCOL_LABELS[k]) || translateText("该协议");
  const forwardTypeDisplayLabel = (ft: unknown) => { const k = String(ft || ""); return FORWARD_TYPE_LABELS[k as ForwardType] || k || "-"; };
  const isProtocolEnabled = useCallback((k: ForwardProtocolKey | null | undefined) => !!k && forwardProtocolSettings[k] !== false, [forwardProtocolSettings]);
  const getTunnelProtocolKey = useCallback((t: any): ForwardProtocolKey | null => { const m = String(t?.mode || "").toLowerCase(); return (TUNNEL_PROTOCOLS as readonly string[]).includes(m) ? (m as ForwardProtocolKey) : null; }, []);
  const getRuleProtocolKey = useCallback((r: any): ForwardProtocolKey | null => (isTunnelForwardRule(r) ? getTunnelProtocolKey(tunnelById.get(Number(r.tunnelId))) : (r.forwardType as ForwardProtocolKey)), [getTunnelProtocolKey, tunnelById]);
  const isRuleSupported = useCallback((r: any) => isTunnelRuleProtocolSupported(r, tunnelById, getTunnelProtocolKey, isProtocolEnabled), [getTunnelProtocolKey, isProtocolEnabled, tunnelById]);
  const supportedTunnels = useMemo(() => (tunnels || []).filter((t: any) => Boolean(t?.isEnabled) && isProtocolEnabled(getTunnelProtocolKey(t))), [getTunnelProtocolKey, isProtocolEnabled, tunnels]);
  const availableTunnels = useMemo(() => (form.routeMode === "tunnel" ? supportedTunnels : form.hostId ? supportedTunnels.filter((t: any) => t.entryHostId === form.hostId) : []), [form.hostId, form.routeMode, supportedTunnels]);
  const isLegacyLocalRuleEdit = editingId !== null && legacyLocalRuleEditId === editingId;
  const isForwardGroupRouteMode = isGroupBackedMode(form.routeMode, form.forwardGroupId) || ((isLegacyLocalRuleEdit || (editingId !== null && editingForwardGroupRuleId === editingId)) && form.routeMode === "local");
  const selectedHost = isForwardGroupRouteMode || !form.hostId ? null : hostById.get(Number(form.hostId)) || null;
  const selectedTunnel = form.tunnelId ? tunnelById.get(Number(form.tunnelId)) || null : null;
  const selectedForwardGroup = form.forwardGroupId ? forwardGroupById.get(Number(form.forwardGroupId)) || null : null;
  const tunnelEntryHostId = form.routeMode === "tunnel" ? Number(form.hostId || selectedTunnel?.entryHostId || 0) : Number(form.hostId || 0);
  const hasSelectedPortResource = isForwardGroupRouteMode ? !!form.forwardGroupId : tunnelEntryHostId > 0;
  const { data: effectivePortPolicy, isLoading: effectivePortPolicyLoading, isError: effectivePortPolicyError } = trpc.rules.effectivePortPolicy.useQuery({ ...(isForwardGroupRouteMode && form.forwardGroupId ? { forwardGroupId: Number(form.forwardGroupId) } : { hostId: tunnelEntryHostId, tunnelId: form.routeMode === "tunnel" ? form.tunnelId : null }), userId: editingId ? undefined : createOwnerUserId }, { enabled: showDialog && hasSelectedPortResource, staleTime: 30000, refetchOnWindowFocus: false });
  const sourcePortRangeText = hasSelectedPortResource ? localizePortPolicyRangeText(effectivePortPolicy?.rangeText) || (effectivePortPolicyLoading ? translateText("读取中...") : effectivePortPolicyError ? translateText("暂不可用") : translateText("读取中...")) : translateText("请选择链路");
  const portStatusHint = portStatus === "used" ? { text: portRangeError && /必须在.*(?:范围|区间)|must be.*range/i.test(portRangeError) ? translateText("超范围") : translateText("不可用"), title: (portRangeError && translateErrorNotificationText(portRangeError)) || translateText("端口已被占用") } : portStatus === "available" ? { text: translateText("可用"), title: translateText("允许端口范围: {0}", [sourcePortRangeText]) } : null;

  const ruleOperationOwner = createOwnerUserId ? userById.get(createOwnerUserId) : user;
  const ruleOperationOwnerLabel = ruleOperationOwner?.name || ruleOperationOwner?.username || translateText("用户 #{0}", [createOwnerUserId || user?.id]);
  const { tunnelAvailabilityById, groupAvailabilityById } = useMemo(() => buildLinkAvailabilityIndex({ hosts, tunnels, groups: forwardGroups, isTunnelSupported: (t: any) => isProtocolEnabled(getTunnelProtocolKey(t)) }), [forwardGroups, getTunnelProtocolKey, hosts, isProtocolEnabled, language, tunnels]);

  const getRuleEntryHostIdForSort = useCallback((rule: any) => {
    const g = rule.forwardGroupId ? forwardGroupById.get(Number(rule.forwardGroupId)) : null;
    if (g) {
      const m = [...(g.members || [])].filter((i: any) => i.isEnabled !== false).sort((a: any, b: any) => Number(a.priority) - Number(b.priority)).find((i: any) => Number(i.hostId || 0) > 0 || Number(i.tunnelId || 0) > 0);
      if (Number(m?.hostId || 0) > 0) return Number(m.hostId);
      const t = Number(m?.tunnelId || 0) > 0 ? tunnelById.get(Number(m.tunnelId)) : null;
      if (Number(t?.entryHostId || 0) > 0) return Number(t.entryHostId);
    }
    const t = rule.tunnelId ? tunnelById.get(Number(rule.tunnelId)) : null;
    return Number(t?.entryHostId || 0) > 0 ? Number(t.entryHostId) : Number(rule.hostId || 0);
  }, [forwardGroupById, tunnelById]);

  const allowedForwardTypes = useMemo<ForwardType[]>(() => resolveAllowedForwardTypes(user as any), [user]);
  const usableForwardTypes = useMemo(() => allowedForwardTypes.filter((t) => isProtocolEnabled(t)), [allowedForwardTypes, isProtocolEnabled]);
  const groupBuckets = useMemo(() => {
    const availPort: any[] = [], availChain: any[] = [], availFailover: any[] = [], port: any[] = [], chain: any[] = [], failover: any[] = [];
    for (const g of forwardGroups || []) {
      const m = normalizeForwardGroupModeForRule(g);
      if (m === "port") port.push(g); else if (m === "chain") chain.push(g); else if (m === "failover") failover.push(g);
      if (isSelectableForwardRuleGroup(g) && g.isEnabled && (g.members || []).length > 0) {
        if (m === "port" && usableForwardTypes.includes(getForwardGroupRuleForwardType(g))) availPort.push(g);
        else if (m === "chain") availChain.push(g); else if (m === "failover") availFailover.push(g);
      }
    }
    return { availPort, availChain, availFailover, port, chain, failover };
  }, [forwardGroups, usableForwardTypes]);
  const availableGroupsForMode = useCallback((m: RuleRouteMode) => (m === "local" ? groupBuckets.availPort : m === "chain" ? groupBuckets.availChain : m === "group" ? groupBuckets.availFailover : []), [groupBuckets]);
  const getTransferResources = useCallback((t: RuleTransferScopeType): any[] => (t === "local" ? groupBuckets.port : t === "tunnel" ? (tunnels || []) : t === "chain" ? groupBuckets.chain : groupBuckets.failover), [groupBuckets, tunnels]);
  const getImportResources = useCallback((t: RuleTransferScopeType): any[] => (t === "local" ? groupBuckets.availPort : t === "tunnel" ? (allowedForwardTypes.includes("gost") ? supportedTunnels : []) : t === "chain" ? groupBuckets.availChain : groupBuckets.availFailover), [allowedForwardTypes, groupBuckets, supportedTunnels]);
  useEffect(() => {
    const sel = parseRuleResourceFilter(filterResource);
    if (!sel.type || !sel.id || (sel.type === "tunnel" ? !Array.isArray(tunnels) : !Array.isArray(forwardGroups)) || getTransferResources(sel.type).some((r: any) => Number(r.id) === sel.id)) return;
    setFilterResource("all"); storeString(filterResourceStorageKey, "all");
  }, [filterResource, filterResourceStorageKey, getTransferResources, forwardGroups, tunnels]);

  const exportResources = useMemo(() => getTransferResources(exportScopeType), [exportScopeType, getTransferResources]), importResources = useMemo(() => getImportResources(importScopeType), [getImportResources, importScopeType]);
  const exportResourceById = useMemo(() => buildIdMap(exportResources), [exportResources]), importResourceById = useMemo(() => buildIdMap(importResources), [importResources]);
  useEffect(() => {
    const sync = (list: any[], byId: Map<number, any>, cur: string, set: (v: string) => void) => { const fid = list[0]?.id; if (!fid) { if (cur) set(""); } else if (!cur || !byId.has(Number(cur))) set(String(fid)); };
    sync(exportResources, exportResourceById, exportResourceId, setExportResourceId); sync(importResources, importResourceById, importResourceId, setImportResourceId);
  }, [exportResourceById, exportResourceId, exportResources, importResourceById, importResourceId, importResources]);

  const effectiveRouteForwardType: ForwardType = form.routeMode === "tunnel" ? "gost" : isForwardGroupRouteMode ? getForwardGroupRuleForwardType(selectedForwardGroup, form.forwardType) : form.forwardType;
  const canUseSavedLocalForward = groupBuckets.availPort.length > 0, canUseGost = allowedForwardTypes.includes("gost") && supportedTunnels.length > 0, canCreateRule = canUseSavedLocalForward || canUseGost;
  const routeModeTabItems: SlidingTabItem<RuleRouteMode>[] = [{ value: "tunnel", label: translateText("隧道转发"), icon: GraphIcon, disabled: !canUseGost }, { value: "local", label: translateText("端口转发"), icon: ArrowsLeftRightIcon, disabled: !canUseSavedLocalForward }];

  const setRouteMode = (mode: RuleRouteMode) => {
    if (mode === form.routeMode || (mode === "local" && !canUseSavedLocalForward) || (mode === "tunnel" && !canUseGost)) return;
    const usesFg = mode === "chain" || mode === "group" || (mode === "local" && canUseSavedLocalForward), nextGroups = availableGroupsForMode(mode);
    const reusableSelectedTunnel = selectedTunnel && supportedTunnels.some((t: any) => Number(t.id) === Number(selectedTunnel.id)) ? selectedTunnel : null;
    const nextTunnel = mode === "tunnel" ? (reusableSelectedTunnel || availableTunnels[0] || supportedTunnels[0]) : null;
    if ((mode === "tunnel" && !nextTunnel) || (usesFg && !nextGroups.length) || (mode === "local" && !usesFg)) return;
    const expected = mode === "local" ? "port" : mode === "chain" ? "chain" : "failover";
    const reusableSelectedGroup = selectedForwardGroup && normalizeForwardGroupModeForRule(selectedForwardGroup) === expected && nextGroups.some((g: any) => Number(g.id) === Number(selectedForwardGroup.id)) ? selectedForwardGroup : null;
    const nextGroup = usesFg ? (reusableSelectedGroup || nextGroups[0]) : null;
    const nextFt = mode === "tunnel" ? "gost" : getForwardGroupRuleForwardType(nextGroup, usableForwardTypes.includes(form.forwardType) ? form.forwardType : usableForwardTypes[0]);
    if (!nextFt) return;
    latestPortCheckRef.current += 1; setPortStatus("idle"); setPortRangeError(null);
    setForm((p) => ({ ...p, routeMode: mode, forwardType: nextFt, tunnelId: mode === "tunnel" && nextTunnel ? Number(nextTunnel.id) : null, forwardGroupId: usesFg && nextGroup ? Number(nextGroup.id) : null, hostId: mode === "tunnel" && nextTunnel ? nextTunnel.entryHostId : null, failoverEnabled: false }));
  };
  const openCreate = (preferred?: RuleRouteMode) => {
    resetForm();
    const pg = canUseSavedLocalForward ? groupBuckets.availPort[0] : null, lft = pg ? getForwardGroupRuleForwardType(pg, defaultForm.forwardType) : null, ft = canUseGost ? supportedTunnels[0] : null, hasLocal = !!pg && !!lft;
    if (preferred === "local") { if (!hasLocal) { toast.error(translateText("暂无可用端口转发，请检查链路配置或资源授权")); return; } setForm({ ...defaultForm, routeMode: "local", hostId: null, forwardType: lft, tunnelId: null, forwardGroupId: Number(pg.id) }); setShowDialog(true); return; }
    if (!hasLocal && !ft) { toast.error(translateText("暂无可用转发资源，请检查链路配置或资源授权。")); return; }
    const rm: RuleRouteMode = hasLocal ? "local" : "tunnel";
    setForm({ ...defaultForm, routeMode: rm, hostId: rm === "tunnel" && ft ? ft.entryHostId : null, forwardType: rm === "tunnel" ? "gost" : lft!, tunnelId: rm === "tunnel" && ft ? ft.id : null, forwardGroupId: rm === "local" && pg ? Number(pg.id) : null });
    setShowDialog(true);
  };
  useEffect(() => {
    const params = new URLSearchParams(search); if (params.get("create") !== "local") return;
    if (rulePermissionLoading || !hostsFetched || !forwardGroupsFetched || !systemSettingsFetched) return;
    params.delete("create"); setLocation(`/rules${params.toString() ? `?${params.toString()}` : ""}`, { replace: true });
    if (!canAdd) { toast.error(translateText("当前账号没有添加转发规则的权限")); return; }
    openCreate("local");
  }, [search, setLocation, rulePermissionLoading, hostsFetched, forwardGroupsFetched, systemSettingsFetched, canAdd, canUseSavedLocalForward, groupBuckets.availPort, usableForwardTypes]);

  const isChainFg = form.routeMode === "chain" || isForwardChainGroup(selectedForwardGroup), mbUsesTun = form.routeMode === "tunnel" || (!isChainFg && selectedForwardGroup?.groupType === "tunnel");
  const mbIsTun = (form.routeMode === "tunnel" && isGostTunnelForMainBackup(selectedTunnel)) || isForwardGroupMainBackupTunnelSupported(selectedForwardGroup, tunnelById);
  const canAutoGost = !isChainFg && !mbUsesTun && effectiveRouteForwardType !== "gost" && effectiveRouteForwardType !== "realm" && effectiveRouteForwardType !== "justforward" && usableForwardTypes.includes("gost") && form.routeMode === "local" && normalizeForwardGroupModeForRule(selectedForwardGroup) !== "port";
  const canUseMainBackup = !isChainFg && ((mbUsesTun && (effectiveRouteForwardType === "gost" || effectiveRouteForwardType === "realm") && mbIsTun) || (!mbUsesTun && (effectiveRouteForwardType === "gost" || effectiveRouteForwardType === "realm" || effectiveRouteForwardType === "justforward")) || canAutoGost);
  const mainBackupDisabledText = isChainFg ? translateText("转发链不支持多远程地址负载。") : mbUsesTun && !mbIsTun ? translateText("当前隧道或转发工具不支持多远程地址负载。") : effectiveRouteForwardType !== "gost" && effectiveRouteForwardType !== "realm" && effectiveRouteForwardType !== "justforward" && !canAutoGost ? translateText("iptables / nftables / socat 仅支持单个远程地址，多地址负载请使用隧道转发或 JustForward / GOST / Realm 端口转发。") : "";
  const parsedRemoteAddresses = useMemo(() => parseRemoteAddressesInput(form.remoteAddressesText), [form.remoteAddressesText, language]), remoteAddressCount = parsedRemoteAddresses.targets.length;
  const kernelForwardWarning = useMemo(() => buildKernelForwardWarning({ rule: form, host: selectedHost, group: selectedForwardGroup, hostById, forwardGroupById }), [form, selectedHost, selectedForwardGroup, hostById, forwardGroupById, language]);

  const checkPort = useCallback(async () => {
    const cid = ++latestPortCheckRef.current, { routeMode, hostId, forwardGroupId, tunnelId, sourcePort, protocol } = form;
    if (!sourcePort || sourcePort < 1 || (isForwardGroupRouteMode ? !forwardGroupId : !hostId)) return;
    if (!isValidPort(sourcePort)) { setPortRangeError(translateText("端口必须在 1-65535 之间")); setPortStatus("used"); return; }
    setPortRangeError(null); setPortConfigurationError(null); setPortStatus("checking");
    try {
      const res = await utils.rules.checkPort.fetch({ userId: editingId ? undefined : createOwnerUserId, ...(isForwardGroupRouteMode ? { forwardGroupId: Number(forwardGroupId) } : { hostId: Number(hostId), tunnelId: routeMode === "tunnel" ? tunnelId : null }), sourcePort, excludeRuleId: editingId || undefined, protocol }, { staleTime: 0 });
      if (latestPortCheckRef.current !== cid) return;
      setPortRangeError(res.used && res.reason ? translateErrorNotificationText(res.reason) : null);
      setPortConfigurationError(res.configurationError ? translateErrorNotificationText(res.configurationError) : null);
      setPortStatus(res.used ? "used" : "available");
    } catch (e: any) { if (latestPortCheckRef.current === cid) { setPortStatus("idle"); setPortConfigurationError(e?.message ? translateErrorNotificationText(e.message) : translateText("端口检查失败，请重试")); } }
  }, [form.forwardGroupId, form.hostId, form.protocol, form.routeMode, form.sourcePort, form.tunnelId, editingId, createOwnerUserId, utils, isForwardGroupRouteMode]);
  useEffect(() => () => { latestPortCheckRef.current += 1; latestRandomPortRef.current += 1; selectAllFilteredRequestRef.current += 1; }, []);
  useEffect(() => { latestPortCheckRef.current += 1; latestRandomPortRef.current += 1; setPortStatus("idle"); setPortRangeError(null); setPortConfigurationError(null); }, [showDialog, editingId, createOwnerUserId, form.forwardGroupId, form.hostId, form.protocol, form.routeMode, form.sourcePort, form.tunnelId, isForwardGroupRouteMode]);
  useEffect(() => { if (!showDialog) return; if (form.sourcePort > 0 && (isForwardGroupRouteMode ? !!form.forwardGroupId : !!form.hostId)) { const t = setTimeout(checkPort, 500); return () => clearTimeout(t); } setPortStatus("idle"); }, [showDialog, form.sourcePort, form.forwardGroupId, form.hostId, form.protocol, form.routeMode, form.tunnelId, checkPort, isForwardGroupRouteMode]);
  useEffect(() => { if (form.routeMode === "local" && !editingId && usableForwardTypes.length > 0 && !usableForwardTypes.includes(form.forwardType)) setForm((p) => ({ ...p, forwardType: usableForwardTypes[0], tunnelId: null })); }, [editingId, form.forwardType, form.routeMode, usableForwardTypes]);
  useEffect(() => {
    if (!isForwardGroupRouteMode) return;
    const cands = availableGroupsForMode(form.routeMode);
    if (!selectedForwardGroup && cands.length > 0) { if (!(isLegacyLocalRuleEdit && form.routeMode === "local" && !form.forwardGroupId)) setForm((p) => ({ ...p, forwardGroupId: Number(cands[0].id) })); return; }
    if (!selectedForwardGroup && !cands.length && form.forwardGroupId && forwardGroupsFetched) { setForm((p) => ({ ...p, forwardGroupId: null })); return; }
    const exp = form.routeMode === "local" ? "port" : form.routeMode === "chain" ? "chain" : "failover";
    if (selectedForwardGroup && normalizeForwardGroupModeForRule(selectedForwardGroup) !== exp) { setForm((p) => ({ ...p, forwardGroupId: cands[0] ? Number(cands[0].id) : null, failoverEnabled: form.routeMode === "chain" ? false : p.failoverEnabled })); return; }
    const gft = getForwardGroupRuleForwardType(selectedForwardGroup, form.forwardType);
    if (selectedForwardGroup && form.forwardType !== gft) setForm((p) => ({ ...p, forwardType: gft }));
  }, [availableGroupsForMode, form.forwardGroupId, form.forwardType, form.routeMode, forwardGroupsFetched, isForwardGroupRouteMode, isLegacyLocalRuleEdit, selectedForwardGroup]);
  useEffect(() => { if (form.failoverEnabled && !canUseMainBackup) setForm((p) => ({ ...p, failoverEnabled: false })); }, [canUseMainBackup, form.failoverEnabled]);

  const handleRandomPort = async () => {
    if (isForwardGroupRouteMode ? !form.forwardGroupId : !form.hostId) { toast.error(isForwardGroupRouteMode ? (form.routeMode === "local" ? translateText("请先选择端口转发") : form.routeMode === "chain" ? translateText("请先选择转发链") : translateText("请先选择转发组")) : translateText("请先选择主机")); return; }
    const rid = ++latestRandomPortRef.current;
    try {
      const res = await utils.rules.randomPort.fetch({ ...(isForwardGroupRouteMode ? { forwardGroupId: Number(form.forwardGroupId) } : { hostId: Number(form.hostId), tunnelId: form.routeMode === "tunnel" ? form.tunnelId : null }), excludeRuleId: editingId || undefined, excludePort: form.sourcePort || undefined, protocol: form.protocol, userId: editingId ? undefined : createOwnerUserId }, { staleTime: 0 });
      if (latestRandomPortRef.current !== rid) return;
      latestPortCheckRef.current += 1; setForm((p) => ({ ...p, sourcePort: res.port })); setPortRangeError(null); setPortConfigurationError(null); setPortStatus("available");
      toast.success(translateText("已分配随机端口: {0}", [res.port])); if (res.port === form.sourcePort) void checkPort();
    } catch (e: any) { if (latestRandomPortRef.current === rid) toast.error(e.message || translateText("无法获取随机端口")); }
  };

  const ruleFilters = useMemo<RuleFilterState>(() => ({ filterUser, filterResource, ruleCategory, searchQuery: ruleSearchQuery, isAdmin: user?.role === "admin", userId: user?.id, hostById, tunnelById, userById, forwardGroupById, getRuleEntryHostId: getRuleEntryHostIdForSort, getHostEntryAddresses, getRuleCategory, getRuleForwardGroupKind, getForwardGroupKindLabel, normalizeForwardGroupModeForRule, isForwardChainGroup }), [filterResource, forwardGroupById, getRuleEntryHostIdForSort, hostById, ruleCategory, ruleSearchQuery, filterUser, tunnelById, user?.id, user?.role, userById]);
  const baseScopedRules = useMemo(() => rules || [], [rules]), [stableFilteredRules, setStableFilteredRules] = useState<any[]>([]), [filteredRulesPrimed, setFilteredRulesPrimed] = useState(false);
  useEffect(() => { if (ruleListDataReady) { setStableFilteredRules(baseScopedRules); setFilteredRulesPrimed(true); } }, [baseScopedRules, ruleListDataReady]);
  const filteredRules = stableFilteredRules;
  const transferSourceRules = useMemo(() => (needsFullRuleList ? ((fullRulesQuery.data as any[] | undefined) ?? baseScopedRules) : baseScopedRules).filter((r: any) => user?.role === "admin" || !isAdminManagedRule(r)), [baseScopedRules, fullRulesQuery.data, needsFullRuleList, user?.role]);
  const isBatchSelectableRule = useCallback((r: any) => !r.forwardGroupRuleId && !r.forwardGroupMemberId && isRuleSupported(r), [isRuleSupported]);
  const copyRuleEntryHosts = useMemo(() => new Map(transferSourceRules.filter(isBatchSelectableRule).map((r: any) => [Number(r.id), getRuleBatchEntryHosts(r, { hostById, tunnelById, forwardGroupById })])), [transferSourceRules, isBatchSelectableRule, hostById, tunnelById, forwardGroupById, language]);
  const copyRuleHostOptions = useMemo(() => ruleBatchHostOptions(copyRuleEntryHosts), [copyRuleEntryHosts]);
  const copyRuleIdSet = useMemo(() => new Set(copyRuleIds.map(Number)), [copyRuleIds]), copyTargetResourceIdSet = useMemo(() => new Set(copyTargetResourceIds.map(Number)), [copyTargetResourceIds]);
  const copyableSourceRules = useMemo(() => {
    const batchFilters: RuleFilterState = { ...ruleFilters, filterResource: "all", ruleCategory: copyRuleCategory, searchQuery: copyRuleSearch };
    return transferSourceRules.filter((rule: any) => isBatchSelectableRule(rule) && matchesRuleBatchHost(copyRuleEntryHosts.get(Number(rule.id)) || [], copyRuleHostId) && isForwardRuleVisibleByFilters(rule, batchFilters));
  }, [copyRuleCategory, copyRuleSearch, isBatchSelectableRule, ruleFilters, transferSourceRules, copyRuleEntryHosts, copyRuleHostId]);
  const copySelectedRules = useMemo(() => transferSourceRules.filter((rule: any) => copyRuleIdSet.has(Number(rule.id)) && !rule.forwardGroupRuleId && !rule.forwardGroupMemberId && (copyRuleCategory === "all" || getRuleCategory(rule, forwardGroupById) === copyRuleCategory) && matchesRuleBatchHost(copyRuleEntryHosts.get(Number(rule.id)) || [], copyRuleHostId)), [copyRuleCategory, copyRuleIdSet, transferSourceRules, copyRuleEntryHosts, copyRuleHostId, forwardGroupById]);
  const copyTargetResources = useMemo(() => getImportResources(copyTargetScopeType), [copyTargetScopeType, getImportResources]);
  const filteredCopyTargetResources = useMemo(() => {
    const kw = copyTargetSearch.trim().toLowerCase();
    return !kw ? copyTargetResources : copyTargetResources.filter((r: any) => [r?.id, r?.name, r?.description, r?.displayRemark, r?.domain, r?.forwardType, r?.groupMode, r?.groupType, r?.mode, r?.entryHostId, r?.exitHostId, getForwardGroupKindLabel(r), copyTargetScopeType === "tunnel" ? getTunnelRouteText(r, hostById) : "", ...(r?.members || []).flatMap((m: any) => [m?.hostId, m?.tunnelId, m?.entryAddress, m?.connectHost, m?.name])].filter((v) => v != null && String(v).trim()).join(" ").toLowerCase().includes(kw));
  }, [copyTargetResources, copyTargetScopeType, copyTargetSearch, hostById, language]);
  const selectedCopyTargetResources = useMemo(() => copyTargetResources.filter((r: any) => copyTargetResourceIdSet.has(Number(r.id))), [copyTargetResourceIdSet, copyTargetResources]);
  const copyTargetScopeLabel = ruleTransferScopeLabels[copyTargetScopeType], copyActionPending = copyWorking;
  const batchAccess = { hasRules: transferSourceRules.length > 0 || ruleScopeTotal > 0 };
  const canOpenBatchManage = ruleBatchModes().some((m) => ruleBatchModeAvailable(m, batchAccess));
  const batchModeLabels: Record<RuleBatchManageMode, string> = { operate: translateText("批量操作"), copy: translateText("批量复制"), edit: translateText("批量编辑") };
  const isBatchOperateMode = copyManageMode === "operate", isBatchEditMode = copyManageMode === "edit", isBatchCopyMode = copyManageMode === "copy";
  const selectedBatchRuleCount = copySelectedRules.length, selectedBatchTargetCount = selectedCopyTargetResources.length;
  const allVisibleCopyRulesSelected = copyableSourceRules.length > 0 && copyableSourceRules.every((r: any) => copyRuleIdSet.has(Number(r.id)));
  const allVisibleCopyTargetsSelected = filteredCopyTargetResources.length > 0 && filteredCopyTargetResources.every((r: any) => copyTargetResourceIdSet.has(Number(r.id)));
  const batchSteps = ruleBatchStages(copyManageMode), batchIsFinalStep = batchStep === batchSteps.length;
  const batchStepLabels = { selectRules: translateText("选择规则"), configureTarget: translateText("选择目标"), editRules: translateText("编辑内容"), confirm: translateText("确认执行"), operate: translateText("批量操作") };
  const renderRuleGroupIcon = (type: RuleGroupType, cls = "h-4 w-4") => (type === "chain" ? <GitBranchIcon className={`${cls} text-foreground`} /> : type === "group" ? <StackIcon className={`${cls} text-foreground`} /> : type === "tunnel" ? <GraphIcon className={`${cls} text-foreground`} /> : <ArrowsLeftRightIcon className={`${cls} text-foreground`} />);
  const toggleCopyRule = (id: number, checked: boolean) => setCopyRuleIds((p) => updateSelectionIds(p, checked ? { type: "selectAll", ids: [id] } : { type: "deselect", ids: [id] }));

  const batchRuleSelectionPanel = (
    <div className="space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1 basis-40 space-y-1"><Label>{translateText("规则筛选")}</Label></div>
        <div className="inline-flex shrink-0 items-center gap-2 self-start whitespace-nowrap rounded-full border border-border bg-secondary bg-clip-padding px-3 py-1 font-mono text-[11px] tabular-nums text-foreground [text-box:trim-both_cap_alphabetic]"><span>{translateText("已选规则")}</span><span className="inline-flex h-5 items-center rounded-full bg-card px-2 tabular-nums">{selectedBatchRuleCount}</span><span className="text-muted-foreground tabular-nums">/ {copyableSourceRules.length}</span></div>
      </div>
      <div className="grid gap-2">
        <Select value={copyRuleHostId} disabled={copyActionPending} onValueChange={(value) => { setCopyRuleHostId(value); setCopyRuleIds([]); }}>
          <SelectTrigger className="h-9 min-w-0 text-xs" aria-label={translateText("入口主机")}><SelectValue /></SelectTrigger>
          <SelectContent className="w-[var(--anchor-width)] max-w-[calc(100vw-2rem)]">
            <SelectItem value="all">{translateText("所有主机")}</SelectItem>
            {copyRuleHostOptions.map((h) => <SelectItem key={h.id} value={String(h.id)} className="[&>span:last-child]:min-w-0 [&>span:last-child]:flex-1"><span className="block truncate tabular-nums" title={ruleBatchHostLabel(h)}>{ruleBatchHostLabel(h)}</span></SelectItem>)}
          </SelectContent>
        </Select>
        <Select value={copyRuleCategory} onValueChange={(v) => { setCopyRuleCategory(v as RuleCategory); setCopyRuleIds([]); }} disabled={copyActionPending}><SelectTrigger className="h-9 text-xs"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="all">{translateText("全部规则")}</SelectItem><SelectItem value="tunnel">{translateText("隧道转发")}</SelectItem><SelectItem value="local">{translateText("端口转发")}</SelectItem></SelectContent></Select>
        <ClearableSearchInput value={copyRuleSearch} onChange={setCopyRuleSearch} disabled={copyActionPending} placeholder={translateText("查找规则名称、端口或目标地址")} clearLabel={translateText("清空查找")} />
      </div>
      <div data-hit-gap-row="md" className="flex flex-wrap items-center gap-2">
        <Button type="button" variant="outline" size="sm" className="h-8 px-2 text-xs" disabled={!copyableSourceRules.length || copyActionPending} onClick={() => { const vis = copyableSourceRules.map((r: any) => Number(r.id)); setCopyRuleIds((p) => updateSelectionIds(p, allVisibleCopyRulesSelected ? { type: "deselect", ids: vis } : { type: "selectAll", ids: vis })); }}>{allVisibleCopyRulesSelected ? translateText("取消") : translateText("全选")}</Button>
        <span className="text-xs text-muted-foreground tabular-nums">{copyableSourceRules.length}{translateText(" 项")}</span>
      </div>
      <div className="space-y-1 rounded-[8px] border border-border bg-clip-padding p-1">
        {copyableSourceRules.length > 0 ? copyableSourceRules.map((rule: any) => {
          const cat = getRuleCategory(rule, forwardGroupById), checked = copyRuleIdSet.has(Number(rule.id));
          return <label key={rule.id} className={cn("flex cursor-pointer items-start gap-3 rounded-[4px] bg-clip-padding p-2 transition-[background-color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none hover:bg-secondary/70", checked ? "bg-secondary/70 [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--foreground)_28%,transparent)]" : "bg-card [box-shadow:var(--geist-shadow-subtle-2)]")}>
            <Checkbox aria-label={rule.name} className="mt-1" checked={checked} disabled={copyActionPending} onCheckedChange={(c) => toggleCopyRule(Number(rule.id), c)} />
            <span className="min-w-0 flex-1">
              <span className="flex min-w-0 flex-wrap items-center gap-2">{renderRuleGroupIcon(cat, "h-3.5 w-3.5")}<span className="min-w-0 truncate text-sm font-medium">{rule.name}</span><Badge variant="secondary" className="h-5 shrink-0 px-2 text-[11px]">{desktopRuleTypeLabels[cat]}</Badge></span>
              <RuleBatchHostSummary hosts={copyRuleEntryHosts.get(Number(rule.id)) || []} />
              <span className="mt-1 block truncate font-mono text-xs tabular-nums text-muted-foreground">:{rule.sourcePort} -&gt; {rule.targetIp}:{rule.targetPort} / {forwardTypeDisplayLabel(rule.forwardType)} / {formatForwardRuleProtocol(rule.protocol)}</span>
            </span>
          </label>;
        }) : <div className="py-10 text-center text-sm text-muted-foreground">{translateText("没有匹配的转发规则")}</div>}
      </div>
    </div>
  );
  const buildEmptyBatchEditForm = useCallback((): BatchEditFormData => ({ routeMode: canUseSavedLocalForward ? "local" : canUseGost ? "tunnel" : "local", forwardType: defaultForm.forwardType, tunnelId: null, forwardGroupId: null, targetIp: "", targetPort: 0 }), [canUseGost, canUseSavedLocalForward]);
  const selectedBatchEditTunnel = batchEditForm.tunnelId ? tunnelById.get(Number(batchEditForm.tunnelId)) || null : null;
  const selectedBatchEditForwardGroup = batchEditForm.forwardGroupId ? forwardGroupById.get(Number(batchEditForm.forwardGroupId)) || null : null;
  const batchEditAvailableGroups = availableGroupsForMode(batchEditForm.routeMode), batchEditTargetIp = String(batchEditForm.targetIp || "").trim(), batchEditTargetPort = Number(batchEditForm.targetPort || 0);
  const hasBatchEditRouteSelection = batchEditForm.routeMode === "tunnel" ? !!selectedBatchEditTunnel : !!selectedBatchEditForwardGroup;
  const hasBatchEditTargetIpChange = batchEditTargetIp.length > 0, hasBatchEditTargetPortChange = isValidPort(batchEditTargetPort);
  const hasBatchEditChanges = hasBatchEditRouteSelection || hasBatchEditTargetIpChange || hasBatchEditTargetPortChange;
  const batchCopyDisabled = !canAdd || copyActionPending || !selectedBatchRuleCount || !selectedBatchTargetCount, batchEditDisabled = copyActionPending || !selectedBatchRuleCount || !hasBatchEditChanges;

  const openCopyDialog = (preferredMode?: RuleBatchManageMode | unknown) => {
    const req = typeof preferredMode === "string" ? (preferredMode as RuleBatchManageMode) : undefined, avail = ruleBatchModes().filter((m) => ruleBatchModeAvailable(m, batchAccess)), next = req && avail.includes(req) ? req : avail[0];
    if (!next) return;
    setBatchStep(1); setCopyManageMode(next); setBatchEditForm(buildEmptyBatchEditForm()); setCopyRuleCategory(ruleCategory); setCopyRuleHostId("all"); setCopyRuleSearch(ruleSearchQuery);
    commitCopyTargetSelection(canUseSavedLocalForward ? "local" : canUseGost ? "tunnel" : "group", []); setCopyTargetSearch(""); setCopyRuleIds([]); setCopyConflictStrategy("auto"); setShowCopyDialog(true);
  };
  const openExportDialog = () => {
    exportUserPickedRef.current = false;
    const scopes: RuleTransferScopeType[] = ruleCategory === "local" ? ["local", "tunnel"] : ["tunnel", "local"];
    let ns = scopes[0], nid = "";
    for (const s of scopes) { const m = getTransferResources(s).find((r: any) => getRulesForTransferScope(s, String(r.id)).length > 0); if (m) { ns = s; nid = String(m.id); break; } }
    if (!nid) for (const s of scopes) { const f = getTransferResources(s)[0]; if (f) { ns = s; nid = String(f.id); break; } }
    setExportScopeType(ns); setExportResourceId(nid); setShowExportDialog(true);
  };
  const openImportDialog = () => {
    if (!canAdd) { toast.error(translateText("当前账号没有添加转发规则的权限")); return; }
    if (!canCreateRule) { toast.error(translateText("暂无可用转发资源")); return; }
    const s: RuleTransferScopeType = ruleCategory === "local" && canUseSavedLocalForward ? "local" : canUseGost ? "tunnel" : "local";
    setImportScopeType(s); setImportResourceId(getImportResources(s)[0] ? String(getImportResources(s)[0].id) : ""); setImportText(""); setImportResults([]); setImportFileInputKey((k) => k + 1); setShowImportDialog(true);
  };
  const openEdit = (rule: any) => {
    const hasFg = Number(rule.forwardGroupId || 0) > 0, resolved = resolveEditRuleRouteState(rule, hasFg ? forwardGroupById.get(Number(rule.forwardGroupId)) : null, forwardGroupsFetched);
    setForm({ hostId: hasFg && resolved.forwardGroupId === null ? null : rule.hostId, limits: newRuleLimitsForm(rule), name: rule.name, routeMode: resolved.routeMode, forwardType: rule.forwardType, justforwardTcpMode: normalizeJustForwardTcpMode(rule.justforwardTcpMode), protocol: rule.protocol, tunnelId: rule.tunnelId || null, forwardGroupId: resolved.forwardGroupId, sourcePort: rule.sourcePort, targetIp: rule.targetIp, targetPort: rule.targetPort, remoteAddressesText: formatRuleRemoteAddressesText(rule.targetIp, rule.targetPort, rule.failoverTargets), failoverEnabled: !!rule.failoverEnabled, failoverStrategy: normalizeFailoverStrategy(rule.failoverStrategy), failoverSeconds: Number(rule.failoverSeconds || 60), recoverSeconds: Number(rule.recoverSeconds || 120), autoFailback: rule.autoFailback !== false });
    setEditingId(rule.id); setEditingOriginalProtocol(normalizeRuleProtocol(rule.protocol)); setLegacyLocalRuleEditId(!hasFg && !isTunnelForwardRule(rule) ? Number(rule.id) : null); setEditingForwardGroupRuleId(hasFg ? Number(rule.id) : null); setPortStatus("idle"); setShowDialog(true);
  };

  const switchCopyManageMode = (mode: RuleBatchManageMode) => { if (copyActionPending || mode === copyManageMode || !ruleBatchModeAvailable(mode, batchAccess)) return; setBatchStep(1); setCopyManageMode(mode); if (mode === "edit") { commitCopyTargetSelection(copyTargetSelectionRef.current.scopeType, []); setBatchEditForm(buildEmptyBatchEditForm()); } };
  const setBatchEditRouteMode = (mode: RuleRouteMode) => { if (mode === batchEditForm.routeMode || (mode === "local" && !canUseSavedLocalForward) || (mode === "tunnel" && !canUseGost) || mode === "chain" || mode === "group") return; setBatchEditForm((p) => ({ ...p, routeMode: mode, forwardType: mode === "tunnel" ? "gost" : p.forwardType, tunnelId: null, forwardGroupId: null })); };
  const toggleCopyTargetResource = (id: number, checked: boolean, scope: RuleTransferScopeType) => { const cur = copyTargetSelectionRef.current, ids = cur.scopeType === scope ? cur.resourceIds : []; commitCopyTargetSelection(scope, !checked ? updateSelectionIds(ids, { type: "deselect", ids: [id] }) : copyManageMode === "edit" ? [id] : updateSelectionIds(ids, { type: "selectAll", ids: [id] })); };

  const handleCopyRules = async () => {
    if (!canAdd) { toast.error(translateText("当前账号没有添加转发规则的权限")); return; }
    if (!copySelectedRules.length) { toast.error(translateText("请选择要复制的规则")); return; }
    const sel = copyTargetSelectionRef.current, targetType = sel.scopeType, tidSet = new Set(sel.resourceIds.map(Number)), targets = getImportResources(targetType).filter((r: any) => tidSet.has(Number(r.id)));
    if (!targets.length) { toast.error(translateText("请选择目标") + ruleTransferScopeLabels[targetType]); return; }
    setCopyWorking(true);
    try {
      const defName = translateText("复制规则"), isTun = targetType === "tunnel";
      const res = await runQueuedRules(targets.flatMap((resource: any) => copySelectedRules.map((rule: any) => ({ resource, rule }))), "批量复制", ({ resource, rule }) => ({
        operation: "create", conflictStrategy: copyConflictStrategy,
        input: { ...BASE_GOST_DIRECT, hostId: isTun ? Number(resource.entryHostId) : undefined, userId: createOwnerUserId, name: String(rule.name || defName).trim().slice(0, 128) || defName, forwardType: isTun ? tunnelRuleForwardType(resource) : getForwardGroupRuleForwardType(resource, rule.forwardType), justforwardTcpMode: !isTun && getForwardGroupRuleForwardType(resource, rule.forwardType) === "justforward" ? normalizeJustForwardTcpMode(resource?.justforwardTcpMode ?? rule.justforwardTcpMode) : "sockmap", protocol: normalizeRuleProtocol(rule.protocol), tunnelId: isTun ? Number(resource.id) : null, forwardGroupId: !isTun ? Number(resource.id) : null, sourcePort: Number(rule.sourcePort || 0), targetIp: String(rule.targetIp || ""), targetPort: Number(rule.targetPort || 0), telegramErrorNotifyEnabled: false, proxyProtocolReceive: !!rule.proxyProtocolReceive, proxyProtocolSend: !!rule.proxyProtocolSend, proxyProtocolExitReceive: false, proxyProtocolExitSend: false, proxyProtocolVersion: Number(rule.proxyProtocolVersion) === 2 ? 2 : 1, tcpFastOpen: !!rule.tcpFastOpen, zeroCopy: !!rule.zeroCopy, udpOverTcp: !!rule.udpOverTcp, udpOverTcpPort: Number(rule.udpOverTcpPort || 0), failoverEnabled: !!rule.failoverEnabled, failoverStrategy: normalizeFailoverStrategy(rule.failoverStrategy), failoverTargets: rule.failoverEnabled ? parseRuleFailoverTargets(rule.failoverTargets) : [], failoverSeconds: normalizePositiveRuleNumber(rule.failoverSeconds, 60), recoverSeconds: normalizePositiveRuleNumber(rule.recoverSeconds, 120), autoFailback: rule.autoFailback !== false },
      }), (r) => ({ copied: r.status === "succeeded", skipped: r.status === "skipped" }));
      await invalidateRuleQueries({ traffic: true, refetchFull: showCopyDialog });
      if (!res.some((r) => r.status === "rejected") && res.some((r) => r.status === "fulfilled" && r.value.copied)) setShowCopyDialog(false);
    } catch (e: any) { toast.error(translateText("批量复制处理失败：") + (e?.message || translateText("请检查目标配置"))); } finally { setCopyWorking(false); }
  };
  const handleBatchEditRules = async () => {
    if (!copySelectedRules.length) { toast.error(translateText("请选择要批量编辑的规则")); return; }
    if (!hasBatchEditChanges) { toast.error(translateText("请至少选择要替换的入口资源，或填写目标地址/端口")); return; }
    if (!hasBatchEditTargetIpChange && !hasBatchEditTargetPortChange) {
      if (batchEditForm.routeMode === "tunnel" && !selectedBatchEditTunnel) { toast.error(translateText("请选择要替换到的隧道")); return; }
      if (batchEditForm.routeMode !== "tunnel" && !selectedBatchEditForwardGroup) { toast.error(batchEditForm.routeMode === "local" ? translateText("请选择要替换到的端口转发") : batchEditForm.routeMode === "chain" ? translateText("请选择要替换到的转发链") : translateText("请选择要替换到的转发组")); return; }
    }
    if (hasBatchEditTargetIpChange && !isValidTargetHost(batchEditTargetIp)) { toast.error(translateText("请输入有效的目标地址")); return; }
    if (batchEditForm.targetPort && !hasBatchEditTargetPortChange) { toast.error(translateText("请输入有效的目标端口")); return; }
    setCopyWorking(true);
    try {
      const res = await runQueuedRules(copySelectedRules, "批量编辑", (rule: any) => {
        const input: Record<string, any> = { id: Number(rule.id) };
        if (hasBatchEditRouteSelection) {
          const sp = Number(rule.sourcePort || 0);
          if (batchEditForm.routeMode === "tunnel" && selectedBatchEditTunnel) Object.assign(input, { forwardType: tunnelRuleForwardType(selectedBatchEditTunnel), tunnelId: Number(selectedBatchEditTunnel.id), forwardGroupId: null, hostId: Number(selectedBatchEditTunnel.entryHostId), sourcePort: sp });
          else if (selectedBatchEditForwardGroup) Object.assign(input, { forwardGroupId: Number(selectedBatchEditForwardGroup.id), forwardType: getForwardGroupRuleForwardType(selectedBatchEditForwardGroup, rule.forwardType), sourcePort: sp });
        }
        if (hasBatchEditTargetIpChange) input.targetIp = batchEditTargetIp;
        if (hasBatchEditTargetPortChange) input.targetPort = batchEditTargetPort;
        return { operation: "update", input, conflictStrategy: hasBatchEditRouteSelection ? copyConflictStrategy : "error" };
      }, (r) => ({ updated: r.status === "succeeded", skipped: r.status === "skipped" }));
      const upd = res.filter((r) => r.status === "fulfilled" && r.value.updated);
      invalidateRuleProbeStatuses(upd.map((r) => Number(r.item.id)));
      await invalidateRuleQueries({ traffic: true, refetchFull: showCopyDialog });
      if (!res.some((r) => r.status === "rejected") && upd.length > 0) setShowCopyDialog(false);
    } catch (e: any) { toast.error(translateText("批量编辑处理失败：") + (e?.message || translateText("请检查目标配置"))); } finally { setCopyWorking(false); }
  };
  const runBatchStatusOp = async (targetIds: number[], operation: "enable" | "pause" | "restart", setBusy: (busy: boolean) => void, onDone: (failedIds: number[]) => void, refetchFull = false) => {
    setBusy(true);
    try {
      const title = operation === "enable" ? "批量启用" : operation === "pause" ? "批量暂停" : "批量重启";
      const res = await runQueuedRules(targetIds, title, (id) => ({ operation: operation === "restart" ? "restart" : "toggle", input: operation === "restart" ? { id } : { id, isEnabled: operation === "enable" }, conflictStrategy: "error" }), (r) => r.value || {});
      onDone(res.filter((r) => r.status === "rejected").map((r) => Number(r.item)));
      invalidateRuleProbeStatuses(targetIds); void invalidateRuleQueries({ traffic: true, auth: true, refetchFull });
    } catch (e) { toast.error(batchOperationErrorMessage(e)); } finally { setBusy(false); }
  };
  const runBatchDeleteOp = async (rawIds: number[], setBusy: (busy: boolean) => void, refetchFull = false) => {
    const ids = Array.from(new Set(rawIds));
    if (!(await confirmDialog({ title: translateText("删除转发规则"), description: translateText("确认删除选中的 {0} 条转发规则？", [ids.length]), confirmText: translateText("删除"), tone: "destructive" }))) return;
    setBusy(true);
    try {
      const res = await runQueuedRules(ids, "批量删除", (id) => ({ operation: "delete", input: { id }, conflictStrategy: "error" }), (_r, id) => id);
      const del = res.filter((r): r is Extract<typeof r, { status: "fulfilled" }> => r.status === "fulfilled").map((r) => Number(r.value));
      invalidateRuleProbeStatuses(del); setCopyRuleIds((p) => updateSelectionIds(p, { type: "deselect", ids: del })); setSelectedRuleIds((p) => updateSelectionIds(p, { type: "deselect", ids: del }));
      await invalidateRuleQueries({ traffic: true, refetchFull });
    } catch (e: any) { toast.error(translateText("批量删除失败：") + (e?.message || translateText("请稍后重试"))); } finally { setBusy(false); }
  };
  const handleBatchRuleOperation = async (op: "enable" | "pause" | "restart") => { if (!copyActionPending && copySelectedRules.length) await runBatchStatusOp(copySelectedRules.map((r: any) => Number(r.id)), op, setCopyWorking, setCopyRuleIds, true); };
  const handleBatchDeleteRules = async () => { if (copyActionPending) return; if (!copySelectedRules.length) { toast.error(translateText("请选择要删除的规则")); return; } await runBatchDeleteOp(copySelectedRules.map((r: any) => Number(r.id)), setCopyWorking, showCopyDialog); };
  const handleConfirmResetTraffic = () => { if (resetTrafficTarget) resetTrafficMutation.mutate(resetTrafficTarget.scope === "rule" ? { scope: "rule", ruleId: Number(resetTrafficTarget.rule?.id || 0) } : { scope: "all", userId: user?.role === "admin" && filterUser === "all" ? undefined : createOwnerUserId ?? Number(user?.id) }); };

  const handleSubmit = async () => {
    let limitPayload: Partial<ReturnType<typeof ruleLimitsPayload>> = {};
    if (user?.role === "admin") { try { limitPayload = ruleLimitsPayload(form.limits); } catch (e) { toast.error(e instanceof Error ? e.message : String(e)); return; } }
    const parsed = parseRemoteAddressesInput(form.remoteAddressesText); if (parsed.error) { toast.error(parsed.error); return; }
    if (!form.name || !parsed.targets.length || (!isForwardGroupRouteMode && !form.hostId)) { toast.error(translateText("请填写规则名称与至少一个有效的远程地址（格式：地址:端口）")); return; }
    const [primary, ...extra] = parsed.targets, multi = extra.length > 0, submitFt = multi && canAutoGost ? "gost" : effectiveRouteForwardType;
    const err = isForwardGroupRouteMode && !form.forwardGroupId ? routeModeSelectPrompt(form.routeMode) : form.routeMode === "local" && !canUseSavedLocalForward ? translateText("暂无可用端口转发资源") : form.routeMode === "chain" ? translateText("暂无可用转发链") : form.routeMode === "group" ? translateText("暂无可用转发组") : form.routeMode === "tunnel" && !canUseGost ? translateText("当前账号没有隧道转发权限") : form.routeMode === "tunnel" && !form.tunnelId ? translateText("请选择要使用的隧道") : (form.routeMode === "local" && !isProtocolEnabled(submitFt)) || (form.routeMode === "tunnel" && !isProtocolEnabled(getTunnelProtocolKey(selectedTunnel))) || (isForwardGroupRouteMode && !isProtocolEnabled(submitFt)) ? unsupportedProtocolTitle : !isValidPort(form.sourcePort, !editingId) ? (editingId ? translateText("源端口必须在 1-65535 之间") : translateText("源端口必须为 0 或 1-65535，0 表示随机分配")) : !isValidPort(primary.targetPort) ? translateText("目标端口必须在 1-65535 之间") : multi && !canUseMainBackup ? (mainBackupDisabledText || translateText("当前转发方式仅支持单个远程地址")) : !isForwardGroupRouteMode && portStatus === "used" ? translateText("源端口已被占用，请更换端口或使用随机分配") : !editingId && !isForwardGroupRouteMode && form.sourcePort > 0 && portStatus !== "available" ? translateText("请等待端口可用后再保存") : null;
    if (err) { toast.error(err); return; }
    if (kernelForwardWarning) toast.warning(kernelForwardWarning, { duration: 7000 });
    if (editingId && editingOriginalProtocol === "both" && form.protocol !== "both" && !(await confirmDialog({ title: translateText("确认缩小协议范围"), description: translateText("当前规则同时转发 TCP 和 UDP。保存后将只保留 {0}，另一协议的监听会被停止。", [form.protocol.toUpperCase()]), confirmText: translateText("继续保存") }))) return;
    const payload = { ...BASE_GOST_DIRECT, hostId: isForwardGroupRouteMode ? undefined : form.hostId!, name: form.name, forwardType: submitFt, justforwardTcpMode: submitFt === "justforward" ? normalizeJustForwardTcpMode(isForwardGroupRouteMode ? selectedForwardGroup?.justforwardTcpMode : form.justforwardTcpMode) : ("sockmap" as const), protocol: form.protocol, tunnelId: form.routeMode === "tunnel" ? form.tunnelId : null, forwardGroupId: isForwardGroupRouteMode ? form.forwardGroupId : null, sourcePort: form.sourcePort, targetIp: primary.targetIp, targetPort: primary.targetPort, telegramErrorNotifyEnabled: false, failoverEnabled: multi, failoverStrategy: form.failoverStrategy || "fallback", failoverTargets: multi ? extra : [], failoverSeconds: form.failoverSeconds || 60, recoverSeconds: form.recoverSeconds || 120, autoFailback: form.autoFailback, ...limitPayload };
    editingId ? updateMutation.mutate({ id: editingId, ...payload }) : createMutation.mutate({ userId: createOwnerUserId, ...payload });
  };
  const isPending = createMutation.isPending || updateMutation.isPending;

  const ruleFilterCacheScope = user?.role === "admin" ? `admin-${user?.id || "self"}-${filterUser}` : `user-${user?.id || "self"}`;
  const catCacheKey = useMemo(() => encodeURIComponent(JSON.stringify([ruleFilterCacheScope, ruleSearchQuery.trim()])), [ruleFilterCacheScope, ruleSearchQuery]);
  const [stableCatCounts, setStableCatCounts] = useState(() => { const c = readCachedRuleCategoryCounts(catCacheKey); return { k: catCacheKey, counts: c || EMPTY_RULE_CATEGORY_COUNTS, ready: !!c }; });
  const prevCatKey = useRef(catCacheKey);
  useEffect(() => { if (prevCatKey.current !== catCacheKey) { prevCatKey.current = catCacheKey; const c = readCachedRuleCategoryCounts(catCacheKey); setStableCatCounts({ k: catCacheKey, counts: c || EMPTY_RULE_CATEGORY_COUNTS, ready: !!c }); } }, [catCacheKey]);
  const liveCatCounts = useMemo<RuleCategoryCounts>(() => (rulePageQuery.data?.categoryCounts ? normalizeRuleCategoryCounts(rulePageQuery.data.categoryCounts) : EMPTY_RULE_CATEGORY_COUNTS), [rulePageQuery.data?.categoryCounts]);
  const hasFreshCat = rulePageQuery.data?.categoryCounts !== undefined && !rulePageQuery.isPlaceholderData;
  useEffect(() => { if (!hasFreshCat) return; setStableCatCounts((p) => (p.k === catCacheKey && p.ready && ruleCategoryCountsEqual(p.counts, liveCatCounts) ? p : { k: catCacheKey, counts: liveCatCounts, ready: true })); writeCachedRuleCategoryCounts(catCacheKey, liveCatCounts); }, [hasFreshCat, liveCatCounts, catCacheKey]);
  const matchCat = stableCatCounts.k === catCacheKey ? stableCatCounts : { counts: EMPTY_RULE_CATEGORY_COUNTS, ready: false };
  const catReady = hasFreshCat || matchCat.ready, catCounts = hasFreshCat ? liveCatCounts : matchCat.counts;
  const ruleCategoryItems = useMemo<SlidingTabItem<RuleCategory>[]>(() => [
    { value: "all", label: translateText("全部"), icon: GridFourIcon, badge: catReady ? catCounts.all : null },
    { value: "tunnel", label: desktopRuleTypeLabels.tunnel, icon: GraphIcon, badge: catReady ? catCounts.tunnel : null },
    { value: "local", label: desktopRuleTypeLabels.local, icon: ArrowsLeftRightIcon, badge: catReady ? catCounts.local : null },
  ], [language, catCounts, catReady]);

  const visibleRuleIdsForMetrics = useMemo(() => Array.from(new Set(filteredRules.map((r: any) => Number(r.id)).filter((id: number) => Number.isInteger(id) && id > 0))).sort((a, b) => a - b), [filteredRules]);
  const selfTestRuleDetail = selfTestRule ? ruleById.get(Number(selfTestRule.id)) || null : null;
  const selfTestTargetAddr = String(selfTestRuleDetail?.targetIp || "").trim() ? normalizeAddressKey(selfTestRuleDetail?.targetIp) : "";
  const { data: ruleTargetGeoRows } = trpc.rules.targetGeoBatch.useQuery({ targets: selfTestTargetAddr ? [selfTestTargetAddr] : [] }, { enabled: !!selfTestTargetAddr, staleTime: 86_400_000, refetchOnWindowFocus: false });
  const targetGeoByAddress = useMemo(() => { const m = new Map<string, RuleTargetGeo>(); for (const r of ruleTargetGeoRows || []) if ((r as any)?.target && (r as any).geo) m.set(normalizeAddressKey((r as any).target), (r as any).geo); return m; }, [ruleTargetGeoRows]);

  const trafficPollOpts = { refetchInterval: adaptivePollingInterval(pollingInterval("normal")), refetchIntervalInBackground: false, staleTime: 5000, refetchOnWindowFocus: false, placeholderData: (p: any) => p };
  const { data: totalTrafficSummary } = trpc.rules.trafficSummary.useQuery({ hours: 24, range: "total", ruleIds: visibleRuleIdsForMetrics }, { enabled: secondaryQueriesReady && visibleRuleIdsForMetrics.length > 0, ...trafficPollOpts });
  const { data: dailyTrafficSummary, isFetched: dailyTrafficSummaryFetched } = trpc.rules.trafficSummary.useQuery({ hours: 24, range: "24h", ruleIds: visibleRuleIdsForMetrics }, { enabled: visibleRuleIdsForMetrics.length > 0, ...trafficPollOpts });
  const [stableTotalRows, setStableTotalRows] = useState<any[]>([]), [stableDailyRows, setStableDailyRows] = useState<any[]>([]);
  const resetTrafficMutation = trpc.rules.resetTraffic.useMutation({
    onSuccess: async (data, variables) => {
      invalidateRuleProbeStatuses(resolveResetTrafficAffectedRuleIds(data, variables, visibleRuleIdsForMetrics)); clearRuleTrafficStatCaches();
      setStableRuleListSummary(null); setStableTotalRows([]); setStableDailyRows([]);
      await Promise.all([utils.rules.listSummary.invalidate(), utils.rules.listPage.invalidate(), utils.rules.list.invalidate(), utils.rules.tcpingSeries.invalidate(), utils.rules.trafficSummary.invalidate(), utils.rules.traffic.invalidate(), utils.rules.trafficSeries.invalidate(), utils.dashboard.trafficTotals.invalidate(), utils.dashboard.trafficSeries.invalidate(), utils.dashboard.trafficBreakdown.invalidate()]);
      setResetTrafficTarget(null); toast.success(translateText("规则统计数据已重置"));
    },
    onError: (e) => toast.error(e.message || translateText("重置数据失败")),
  });
  useEffect(() => { if (!visibleRuleIdsForMetrics.length) setStableTotalRows([]); else if (totalTrafficSummary) setStableTotalRows(totalTrafficSummary); }, [totalTrafficSummary, visibleRuleIdsForMetrics.length]);
  useEffect(() => { if (!visibleRuleIdsForMetrics.length) setStableDailyRows([]); else if (dailyTrafficSummary) setStableDailyRows(dailyTrafficSummary); }, [dailyTrafficSummary, visibleRuleIdsForMetrics.length]);
  const totalTrafficRows = visibleRuleIdsForMetrics.length ? (totalTrafficSummary ?? stableTotalRows) : [], dailyTrafficRows = visibleRuleIdsForMetrics.length ? (dailyTrafficSummary ?? stableDailyRows) : [];
  const dailyTrafficByRule = useMemo(() => {
    const m = new Map<number, { bytesIn: number; bytesOut: number; connections: number; latestLatencyMs: number | null; latestLatencyIsTimeout: boolean; latestLatencyAt: Date | string | null }>();
    for (const t of dailyTrafficRows) {
      const rid = Number(t.ruleId), p = m.get(rid), ms = t.latestLatencyMs == null ? null : Number(t.latestLatencyMs);
      if (p) { p.bytesIn += Number(t.bytesIn) || 0; p.bytesOut += Number(t.bytesOut) || 0; p.connections += Number(t.connections) || 0; if ((t.latestLatencyAt ? new Date(t.latestLatencyAt).getTime() : 0) > (p.latestLatencyAt ? new Date(p.latestLatencyAt).getTime() : 0)) { p.latestLatencyMs = ms; p.latestLatencyIsTimeout = !!t.latestLatencyIsTimeout; p.latestLatencyAt = t.latestLatencyAt || null; } }
      else m.set(rid, { bytesIn: Number(t.bytesIn) || 0, bytesOut: Number(t.bytesOut) || 0, connections: Number(t.connections) || 0, latestLatencyMs: ms, latestLatencyIsTimeout: !!t.latestLatencyIsTimeout, latestLatencyAt: t.latestLatencyAt || null });
    }
    return m;
  }, [dailyTrafficRows]);
  useEffect(() => {
    if (dailyTrafficSummary === undefined) return;
    updateRuleProbeCache(user?.id, dailyTrafficByRule);
    let released = false;
    for (const rid of invalidatedRuleProbeIdsRef.current) if (hasRuleProbeAfterInvalidation(user?.id, rid, dailyTrafficByRule.get(rid))) { invalidatedRuleProbeIdsRef.current.delete(rid); released = true; }
    if (released) setRuleProbeCacheRevision((r) => r + 1);
  }, [dailyTrafficSummary, dailyTrafficByRule, user?.id]);
  const stableProbeByRule = useMemo(() => buildStableRuleProbeMap(user?.id, visibleRuleIdsForMetrics, dailyTrafficByRule, Date.now(), invalidatedRuleProbeIdsRef.current), [ruleProbeCacheRevision, dailyTrafficByRule, user?.id, visibleRuleIdsForMetrics]);
  const ruleStatusSnapshotReady = !filteredRules.length || (dailyTrafficSummaryFetched && (!filteredRules.some((r: any) => Number(r.forwardGroupId || 0) > 0) || forwardGroupsFetched || forwardGroupsError));
  const totalTrafficByRule = useMemo(() => { const m = new Map<number, { bytesIn: number; bytesOut: number; connections: number }>(); for (const t of totalTrafficRows) { const rid = Number(t.ruleId), e = m.get(rid) || { bytesIn: 0, bytesOut: 0, connections: 0 }; e.bytesIn += Number(t.bytesIn) || 0; e.bytesOut += Number(t.bytesOut) || 0; e.connections += Number(t.connections) || 0; m.set(rid, e); } return m; }, [totalTrafficRows]);
  const effectiveSummary = ruleListSummary ?? stableRuleListSummary, dailyTrafficTotals = effectiveSummary?.dailyTraffic || sumTrafficRows(dailyTrafficRows), totalTrafficTotals = effectiveSummary?.totalTraffic || sumTrafficRows(totalTrafficRows);

  const sortedFilteredRules = useMemo(() => [...filteredRules].sort((a, b) => {
    if (ruleCategory === "all") { const cmp = (RULE_SORT_CATEGORY_RANK.get(getRuleCategory(a, forwardGroupById)) ?? 99) - (RULE_SORT_CATEGORY_RANK.get(getRuleCategory(b, forwardGroupById)) ?? 99); if (cmp) return cmp; }
    const as = Number.isFinite(Number(a.sortOrder)) ? Number(a.sortOrder) : Number.MAX_SAFE_INTEGER, bs = Number.isFinite(Number(b.sortOrder)) ? Number(b.sortOrder) : Number.MAX_SAFE_INTEGER;
    return as !== bs ? as - bs : (new Date(b.createdAt || 0).getTime() - new Date(a.createdAt || 0).getTime()) || (Number(b.id || 0) - Number(a.id || 0));
  }), [filteredRules, forwardGroupById, ruleCategory]);
  const ruleOrder = useOptimisticSortableOrder({ items: sortedFilteredRules, getId: (r: any) => Number(r.id) });
  const trafficTotalsCacheScope = [ruleFilterCacheScope, filterResource, ruleCategory, ruleSearchQuery.trim() || "search-all"].join(".");
  const trafficTotalsLastCacheScope = user?.role === "admin" ? `admin-${user?.id || "self"}` : `user-${user?.id || "self"}`;
  const hasActiveRuleFilter = (user?.role === "admin" && filterUser !== "self") || filterResource !== "all" || ruleCategory !== "all" || ruleSearchQuery.trim().length > 0;
  const rulesHeaderLoading = isLoading || !rules || !ruleListDataReady || !filteredRulesPrimed, totalTrafficTotalsLoading = rulesHeaderLoading || !secondaryQueriesReady || ruleListSummaryInitialLoading || ruleListSummaryPlaceholder;
  const activeCount = Math.max(0, Number(rulePageMeta.activeItems) || 0), filteredRuleTotal = Math.max(0, Number(rulePageMeta.totalItems) || 0);
  const rulePagination = useServerPagination(ruleOrder.items, filteredRuleTotal, rulePageRequest, { pageSize: rulePageSize, isReady: !isLoading && !!rulePageQuery.data }), pagedRules = rulePagination.items;
  const ruleSortingEnabled = isCompleteRuleSortScope(ruleCategory, filterResource) && (user?.role === "admin" || !pagedRules.some(isAdminManagedRule)) && ruleSearchQuery.trim().length === 0 && (user?.role !== "admin" || filterUser !== "all");
  const ruleSortingReady = ruleSortingEnabled && !rulePageQuery.isPlaceholderData;
  const ruleSortableItems = useMemo(() => (ruleSortingEnabled ? pagedRules.filter((r: any) => !r.forwardGroupRuleId && !r.forwardGroupMemberId) : []), [pagedRules, ruleSortingEnabled]);
  const ruleSortable = useSortableReorder({ items: ruleSortableItems, getId: (r: any) => Number(r.id), disabled: !ruleSortingReady || reorderRulesMutation.isPending || ruleSortableItems.length < 2, onReorder: (next) => { if (ruleCategory === "all") return; const reqId = ruleOrder.begin(next); reorderRulesMutation.mutate({ category: ruleCategory, ids: next.map((r: any) => Number(r.id)), startIndex: (rulePagination.currentPage - 1) * rulePagination.pageSize }, { onError: () => ruleOrder.release(reqId), onSettled: () => ruleOrder.resync(reqId, () => invalidateRuleQueries()) }); } });
  const desktopRuleGroups = useMemo(() => { const gs = (["local", "tunnel", "chain", "group"] as const).map((type) => ({ type, label: desktopRuleTypeLabels[type], rules: [] as any[] })); const m = new Map(gs.map((g) => [g.type, g])); pagedRules.forEach((r: any) => m.get(getRuleCategory(r, forwardGroupById))?.rules.push(r)); return gs.filter((g) => g.rules.length > 0); }, [forwardGroupById, language, pagedRules]);
  const shouldGroupRuleCards = ruleCategory === "all", canSelectRule = useCallback((r: any) => !r?.forwardGroupRuleId && !r?.forwardGroupMemberId, []);
  const syncAdminManagedRuleIds = useCallback((items: readonly any[] | undefined) => {
    if (!items?.length) return;
    setFetchedAdminManagedRuleIds((prev) => { let next: Set<number> | null = null; for (const r of items) { const id = Number(r?.id); if (!Number.isInteger(id) || id <= 0) continue; const am = isAdminManagedRule(r), has = (next ?? prev).has(id); if (am !== has) { next ??= new Set(prev); am ? next.add(id) : next.delete(id); } } return next ?? prev; });
  }, []);
  useEffect(() => { syncAdminManagedRuleIds(pagedRules); }, [pagedRules, syncAdminManagedRuleIds]);
  useEffect(() => { if (fullRulesQuery.data && !fullRulesQuery.isPlaceholderData) syncAdminManagedRuleIds(fullRulesQuery.data as any[]); }, [fullRulesQuery.data, fullRulesQuery.isPlaceholderData, syncAdminManagedRuleIds]);
  const adminManagedRuleIdSet = useMemo(() => { const ids = new Set<number>(fetchedAdminManagedRuleIds); for (const list of [fullRulesQuery.data as any[] | undefined, pagedRules]) for (const r of list || []) { const id = Number(r?.id); if (Number.isInteger(id) && id > 0) isAdminManagedRule(r) ? ids.add(id) : ids.delete(id); } return ids; }, [fetchedAdminManagedRuleIds, fullRulesQuery.data, pagedRules]);
  const writableSelectedRuleIds = useMemo(() => (user?.role === "admin" ? selectedRuleIds : selectedRuleIds.filter((id) => !adminManagedRuleIdSet.has(id))), [adminManagedRuleIdSet, selectedRuleIds, user?.role]);
  const selectedRuleIdSet = useMemo(() => new Set(selectedRuleIds), [selectedRuleIds]);
  const selectablePagedRuleIds = useMemo(() => pagedRules.filter(canSelectRule).map((r: any) => Number(r.id)).filter((id: number) => Number.isInteger(id) && id > 0), [pagedRules, canSelectRule]);
  const allPagedRulesSelected = selectablePagedRuleIds.length > 0 && selectablePagedRuleIds.every((id: number) => selectedRuleIdSet.has(id)), somePagedRulesSelected = selectablePagedRuleIds.some((id: number) => selectedRuleIdSet.has(id));

  useEffect(() => { if (fullRulesQuery.data && !fullRulesQuery.isPlaceholderData) setSelectedRuleIds((p) => updateSelectionIds(p, { type: "prune", validIds: new Set((fullRulesQuery.data as any[]).map((r: any) => Number(r.id))) })); }, [fullRulesQuery.data, fullRulesQuery.isPlaceholderData]);
  useEffect(() => {
    const pd = rulePageQuery.data; if (!pd || rulePageQuery.isPlaceholderData) return;
    const curIds = new Set(((pd.items || []) as any[]).filter(canSelectRule).map((r: any) => Number(r.id)).filter((id: number) => Number.isInteger(id) && id > 0));
    const prev = previousRulePageIdsRef.current, curPage = Number(pd.page || rulePageRequest.page);
    previousRulePageIdsRef.current = { key: rulePageFilterKey, page: curPage, ids: curIds };
    if (Number(pd.scopeTotalItems || 0) === 0) { setSelectedRuleIds((p) => (p.length ? [] : p)); return; }
    if (!hasActiveRuleFilter && Number(pd.totalPages || 1) <= 1) { setSelectedRuleIds((p) => updateSelectionIds(p, { type: "prune", validIds: curIds })); return; }
    if (prev && prev.key === rulePageFilterKey && prev.page === curPage) { const vanished = Array.from(prev.ids).filter((id) => !curIds.has(id)); if (vanished.length) setSelectedRuleIds((p) => updateSelectionIds(p, { type: "deselect", ids: vanished })); }
  }, [canSelectRule, hasActiveRuleFilter, rulePageFilterKey, rulePageQuery.data, rulePageQuery.isPlaceholderData, rulePageRequest.page]);

  const toggleSelectedRule = useCallback((id: number, checked: boolean) => { if (!Number.isInteger(id) || id <= 0) return; setSelectedRuleIds((p) => { if (!checked) return updateSelectionIds(p, { type: "deselect", ids: [id] }); const r = selectPageRuleIds(p, [id]); if (r.capped) toast.info(translateText("单次最多选择 500 条规则")); return r.ids; }); }, []);
  const toggleSelectCurrentPage = useCallback((checked: boolean) => { setSelectedRuleIds((p) => { if (!checked) return deselectPageRuleIds(p, selectablePagedRuleIds); const r = selectPageRuleIds(p, selectablePagedRuleIds); if (r.capped) toast.info(translateText("单次最多选择 500 条规则")); return r.ids; }); }, [selectablePagedRuleIds]);
  const handleSelectAllFilteredRules = async () => {
    if (selectingAllFiltered || inlineBatchWorking || copyActionPending) return;
    if (filteredRuleTotal <= selectablePagedRuleIds.length) { setSelectedRuleIds(selectablePagedRuleIds.slice(0, MAX_RULE_BATCH_SELECTION)); if (selectablePagedRuleIds.length > MAX_RULE_BATCH_SELECTION) toast.info(translateText("单次最多选择 500 条规则，已选前 500 条")); return; }
    const reqId = ++selectAllFilteredRequestRef.current; setSelectingAllFiltered(true);
    try {
      const collected: number[] = [], fetched: any[] = [], seen = new Set<number>(); let page = 1, totalPages = 1, totalItems = filteredRuleTotal;
      while (page <= totalPages && page <= 5 && collected.length < MAX_RULE_BATCH_SELECTION) {
        const res = await utils.rules.listPage.fetch({ ...(effectiveRulesQuery || {}), page, pageSize: 100, resourceType: rulePageResource.type, resourceId: rulePageResource.id, category: ruleCategory, search: ruleSearchQuery });
        if (selectAllFilteredRequestRef.current !== reqId) return;
        totalPages = Math.max(1, Number(res?.totalPages || 1)); totalItems = Math.max(totalItems, Number(res?.totalItems || 0));
        for (const item of (res?.items || []) as any[]) { const id = Number(item.id); if (!canSelectRule(item) || !Number.isInteger(id) || id <= 0 || seen.has(id)) continue; seen.add(id); collected.push(id); fetched.push(item); if (collected.length >= MAX_RULE_BATCH_SELECTION) break; }
        page += 1;
      }
      if (selectAllFilteredRequestRef.current !== reqId) return;
      syncAdminManagedRuleIds(fetched); setSelectedRuleIds(collected);
      if (totalItems > MAX_RULE_BATCH_SELECTION) toast.info(translateText("单次最多选择 500 条规则，已选前 500 条"));
    } catch { if (selectAllFilteredRequestRef.current === reqId) toast.error(translateText("获取匹配规则失败，请稍后重试")); } finally { if (selectAllFilteredRequestRef.current === reqId) setSelectingAllFiltered(false); }
  };
  const handleSelectedRuleOperation = async (op: "enable" | "pause" | "restart") => { if (inlineBatchWorking || copyActionPending || !writableSelectedRuleIds.length) return; const ids = Array.from(new Set(writableSelectedRuleIds)); await runBatchStatusOp(ids, op, setInlineBatchWorking, (failed) => { const fSet = new Set(failed); setSelectedRuleIds((p) => updateSelectionIds(p, { type: "deselect", ids: ids.filter((id) => !fSet.has(id)) })); }); };
  const handleSelectedDeleteRules = async () => { if (!inlineBatchWorking && !copyActionPending && writableSelectedRuleIds.length) await runBatchDeleteOp(writableSelectedRuleIds, setInlineBatchWorking); };

  const getHostName = (hid: number) => hostById.get(hid)?.name || translateText("主机 #{0}", [hid]);
  const getPortRangeText = (i: any) => { const s = Number(i?.portRangeStart || 0), e = Number(i?.portRangeEnd || 0); return s > 0 && e > 0 ? `${s}-${e}` : ""; };
  const renderTrafficMultiplierBadge = (v: unknown) => <span className="inline-flex h-5 shrink-0 items-center rounded-[4px] border border-[#297a3a]/30 bg-[#297a3a]/8 bg-clip-padding px-2 font-mono text-[10px] font-normal leading-none tabular-nums text-[var(--ink-terminal)] [text-box:trim-both_cap_alphabetic] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10">{formatTrafficMultiplier(v)}</span>;
  const renderAvailabilityDot = (s: string | undefined) => <span className={cn("size-2 shrink-0 rounded-full", AVAILABILITY_DOT_CLASS[s || ""] || "bg-muted-foreground/30")} aria-hidden="true" />;
  const getTunnelSelectName = (t: any) => String(t?.name || translateText("隧道 #{0}", [t?.id || "-"]));
  const getTunnelSelectText = (t: any) => [getTunnelSelectName(t), getTunnelDisplay(t).shortLabel, getPortRangeText(t), formatTrafficMultiplier(t?.trafficMultiplier)].filter(Boolean).join(" / ");
  const renderTunnelSelectLabel = (t: any) => { const av = tunnelAvailabilityById.get(Number(t?.id || 0)), st = availabilityLabel(av?.status, av?.message), pr = getPortRangeText(t); return <span className="inline-flex min-w-0 items-center gap-2" title={`${st} / ${getTunnelSelectText(t)}`}>{renderAvailabilityDot(av?.status)}<span className="min-w-0 truncate">{getTunnelSelectName(t)}</span><span className="inline-flex h-5 shrink-0 items-center rounded-[4px] border border-border bg-secondary bg-clip-padding px-2 text-[11px] font-medium leading-none text-foreground [text-box:trim-both_cap_alphabetic]">{getTunnelDisplay(t).shortLabel}</span>{pr && <span className="inline-flex h-5 shrink-0 items-center rounded-[4px] border border-border bg-background/60 bg-clip-padding px-2 font-mono text-[11px] tabular-nums leading-none text-muted-foreground [text-box:trim-both_cap_alphabetic]">{pr}</span>}{renderTrafficMultiplierBadge(t?.trafficMultiplier)}<span className="sr-only">{st}</span></span>; };
  const getForwardGroupSelectName = (g: any) => String(g?.name || `${getForwardGroupRouteLabel(g)} #${g?.id || "-"}`);
  const getForwardGroupSelectText = (g: any) => (isForwardChainGroup(g) || normalizeForwardGroupModeForRule(g) === "port" ? [getForwardGroupSelectName(g), formatTrafficMultiplier(g?.trafficMultiplier)].join(" / ") : translateText("{0} / {1} / {2} 成员{3}", [getForwardGroupSelectName(g), getForwardGroupKindLabel(g), g?.members?.length || 0, ""]));
  const getForwardGroupConfigStatus = useCallback((g: any) => groupAvailabilityById.get(Number(g?.id || 0))?.status || ("unavailable" as const), [groupAvailabilityById]);
  const resolveRuleVisualStatus = useCallback((rule: any): ReturnType<typeof resolveForwardRuleVisualStatus> => {
    if (rule.ruleLimitReason) return { state: "disabled", title: rule.ruleLimitReason === "expired" ? translateText("规则已到期") : translateText("规则流量额度已用尽") };
    const latest = stableProbeByRule.get(Number(rule.id)), g = rule.forwardGroupId ? forwardGroupById.get(Number(rule.forwardGroupId)) : null, rt = g ? groupRuntimeByRuleId.get(Number(rule.id)) : null;
    const rawGs = rule.forwardGroupId ? (g ? getForwardGroupConfigStatus(g) : (forwardGroupsFetched || forwardGroupsError) ? "unavailable" : "pending") : "available";
    return resolveForwardRuleVisualStatus({ ruleEnabled: !!rule.isEnabled, ruleRunning: !!rule.isRunning, resourceAccessAllowed: rule.resourceAccessAllowed, groupEnabled: rule.forwardGroupId ? g?.isEnabled !== false : true, groupConfigStatus: rawGs === "degraded" ? "available" : rawGs, runtimeStatus: rt?.status, runningCount: rt?.runningRuleCount, expectedCount: rt?.expectedRuleCount, latestLatencyMs: latest?.latestLatencyMs, latestLatencyIsTimeout: latest?.latestLatencyIsTimeout, latestLatencyAt: latest?.latestLatencyAt });
  }, [forwardGroupById, forwardGroupsError, forwardGroupsFetched, getForwardGroupConfigStatus, groupRuntimeByRuleId, stableProbeByRule]);
  const ruleVisualStatuses = useMemo(() => {
    const map = new Map<number, { current: ReturnType<typeof resolveForwardRuleVisualStatus>; display: ReturnType<typeof resolveForwardRuleVisualStatus>; lastKnown: RuleVisualStatusSnapshot | null; invalidated: boolean }>();
    const cached = readRuleStatusSnapshots(user?.id, filteredRules.map((r: any) => Number(r?.id || 0)).filter((id: number) => Number.isInteger(id) && id > 0));
    for (const r of filteredRules) { const id = Number(r?.id || 0); if (!Number.isInteger(id) || id <= 0) continue; const cur = resolveRuleVisualStatus(r), inv = invalidatedRuleProbeIdsRef.current.has(id), lk = inv ? null : cached.get(id) || null; map.set(id, { current: cur, lastKnown: lk, invalidated: inv, display: preferLastKnownForwardRuleVisualStatus(cur, lk) }); }
    return map;
  }, [filteredRules, language, resolveRuleVisualStatus, ruleProbeCacheRevision, user?.id]);
  const hasCachedRuleStatus = useMemo(() => Array.from(ruleVisualStatuses.values()).some((i) => !!i.lastKnown), [ruleVisualStatuses]);
  const effectiveRuleColumns = useAutoFitTableColumns({ tableRef: ruleTableRef, columns: tableLayout.columns, userWidths: tableLayout.layout.widths, deps: [isLoading, ruleStatusSnapshotReady, hasCachedRuleStatus, effectiveViewMode, pagedRules, shouldGroupRuleCards, ruleGroupCollapsed, hosts, tunnels, forwardGroups, users, totalTrafficByRule.size, dailyTrafficByRule.size, stableProbeByRule.size, user?.role] });
  useEffect(() => {
    if (!user?.id || !ruleVisualStatuses.size) return;
    const snaps = new Map<number, { state: ReturnType<typeof resolveForwardRuleVisualStatus>["state"]; title: string }>();
    ruleVisualStatuses.forEach(({ current, lastKnown, invalidated }, id) => { if (!invalidated && !(current.state === "pending" && lastKnown) && !(lastKnown && lastKnown.state === current.state && lastKnown.title === current.title)) snaps.set(id, { state: current.state, title: current.title }); });
    if (snaps.size) writeRuleStatusSnapshots(user.id, snaps);
  }, [ruleVisualStatuses, user?.id]);

  const renderForwardGroupSelectLabel = (g: any) => { const m = normalizeForwardGroupModeForRule(g), s = getForwardGroupConfigStatus(g), st = availabilityLabel(s); return <span className="inline-flex min-w-0 items-center gap-2" title={`${st} / ${getForwardGroupSelectText(g)}`}>{renderAvailabilityDot(s)}<span className="min-w-0 truncate">{getForwardGroupSelectName(g)}</span>{(isForwardChainGroup(g) || m === "port") && renderTrafficMultiplierBadge(g?.trafficMultiplier)}{m === "failover" && <span className="inline-flex h-5 shrink-0 items-center rounded-[4px] border border-border bg-background/60 bg-clip-padding px-2 font-mono text-[11px] tabular-nums leading-none text-muted-foreground [text-box:trim-both_cap_alphabetic]">{Number(g?.members?.length || 0)}{translateText(" 成员")}</span>}<span className="sr-only">{st}</span></span>; };
  const renderTunnelRoute = (tunnel: any, compact = false) => {
    const hopIds = getTunnelHopIds(tunnel), eg = Number(tunnel?.exitGroupId || 0) > 0 ? forwardGroupById.get(Number(tunnel.exitGroupId)) : null;
    const egName = eg ? getForwardGroupSelectName(eg) : "", exitNames = egName ? getTunnelExitNames(tunnel, hostById) : [];
    return <div className={cn("flex min-w-0 items-center gap-2 text-xs", compact ? "flex-wrap" : "whitespace-nowrap")} title={getTunnelRouteText(tunnel, hostById, egName)}>
      {hopIds.map((hid: number, i: number) => { const isEg = !!egName && i === hopIds.length - 1; return <Fragment key={`${tunnel?.id || "tunnel"}-${hid}-${i}`}>{i > 0 && <ArrowRightIcon className="h-3 w-3 shrink-0" />}<span className={isEg ? (compact ? "min-w-0 max-w-full break-words" : "min-w-0 truncate") : (compact ? "max-w-[8rem] truncate" : "truncate")}>{isEg ? <>{egName}{exitNames.length > 0 && <span className="text-muted-foreground">{translateText("；出口：")}{exitNames.join(" / ")}</span>}</> : tunnelHopHostName(tunnel, hid, hostById)}</span></Fragment>; })}
    </div>;
  };
  const getRuleEntryHost = useCallback((rule: any) => hostById.get(Number(rule.hostId)) || (() => { const t = rule.tunnelId ? tunnelById.get(Number(rule.tunnelId)) : null; return t && Number(t.entryHostId) === Number(rule.hostId) ? t.entryHost || null : null; })(), [hostById, tunnelById]);

  const selfTestLinkTestNodeData = useMemo(() => {
    const meta: Record<string, any> = {}, rule = selfTestRuleDetail;
    if (!rule) return { nodeMeta: meta, sourceLabel: selfTestRule?.name || translateText("源节点"), targetLabel: selfTestRule?.name || translateText("目标"), plannedSegments: [] as LinkTestPlannedSegment[] };
    const rg = rule.forwardGroupId ? forwardGroupById.get(Number(rule.forwardGroupId)) : null, rm = rg && !isForwardChainGroup(rg) ? forwardGroupRouteMembers(rg)[0] : null;
    const tid = Number(rule.tunnelId || rm?.tunnelId || 0), tunnel = tid ? tunnelById.get(tid) : null, hMap = addTunnelHostNodeMeta(meta, tunnel, hosts), hOf = (id: number) => hMap.get(Number(id));
    const entryMs = (g: any) => (g && normalizeForwardGroupModeForRule(g) === "entry" ? enabledHostMembers(g) : []);
    const chainEms = entryMs(rg && isForwardChainGroup(rg) && Number(rg.entryGroupId || 0) > 0 ? forwardGroupById.get(Number(rg.entryGroupId)) : null);
    const tunEms = entryMs(tunnel && Number(tunnel.entryGroupId || 0) > 0 ? (forwardGroupById.get(Number(tunnel.entryGroupId)) || tunnel.entryGroup) : null);
    const tunEmById = new Map<number, any>(tunEms.filter((m: any) => Number(m?.hostId || 0) > 0).map((m: any) => [Number(m.hostId), m]));
    const lblOf = (id: number) => hostDisplayName(hOf(id)) || String(tunEmById.get(Number(id))?.name || tunEmById.get(Number(id))?.remark || "").trim() || (tunnel ? tunnelHopHostName(tunnel, id, hostById) : "") || translateText("主机 #{0}", [id]);
    const routeIds = ruleRouteHostIds(rule, tunnelById, forwardGroupById);
    routeIds.forEach((id: number, i: number) => addHostNodeMeta(meta, hOf(id), [i === 0 ? "入口" : "", i === routeIds.length - 1 ? "出口" : "", tunnel ? lblOf(id) : "", tunnel ? tunnelHopHostName(tunnel, id, hostById) : "", `主机${id}`, `主机 #${id}`]));
    const srcH = hOf(Number(routeIds[0] || rule.hostId || 0)) || getRuleEntryHost(rule), exitH = hOf(Number(routeIds.at(-1) || 0));
    if (srcH) addHostNodeMeta(meta, srcH, ["入口", "源节点"]);
    chainEms.forEach((m: any) => addHostNodeMeta(meta, hOf(Number(m.hostId || 0)), ["入口", "源节点", `主机${m.hostId || ""}`, `主机 #${m.hostId || ""}`]));
    tunEms.forEach((m: any) => { const id = Number(m.hostId || 0); addHostNodeMeta(meta, hOf(id), ["入口", "源节点", lblOf(id), m.entryAddress, `主机${id || ""}`, `主机 #${id || ""}`]); });
    if (exitH) addHostNodeMeta(meta, exitH, ["出口"]);
    const targetIp = String(rule.targetIp || "").trim(), targetText = formatAddressWithPort(targetIp || "-", Number(rule.targetPort || 0) || "-") || translateText("目标");
    const ruleLabel = String(rule.name || selfTestRule?.name || translateText("规则 #{0}", [rule.id || "-"])).trim(), targetH = findHostByAddress(hosts, targetIp);
    if (targetH) addHostNodeMeta(meta, targetH);
    addNodeMetaAliases(meta, [ruleLabel, targetIp, targetText, `目标 ${targetText}`, `目标 ${targetIp}:${rule.targetPort || "-"}`, "目标", translateText("目标"), "目的节点", translateText("目的节点")], targetH ? { ...hostNodeMeta(targetH), label: ruleLabel } : targetGeoNodeMeta(ruleLabel, targetIp || targetText, targetGeoByAddress.get(normalizeAddressKey(targetIp))));
    const portEntries = portEntryProbeHosts(rg, hosts || []);
    if (portEntries.length) return { nodeMeta: meta, sourceLabel: portEntries.map((e) => e.label).join(" / "), targetLabel: ruleLabel, plannedSegments: portEntries.map((e) => { addHostNodeMeta(meta, e.host, [e.label, `主机 #${e.hostId}`, `主机${e.hostId}`]); return { from: e.label, to: ruleLabel, fromHostId: e.hostId, toHostId: Number(targetH?.id || 0) || null, hopIndex: 0, hopCount: 1, fromMeta: meta[e.label], toMeta: meta[ruleLabel] }; }) };
    const routeHosts = routeIds.map((id: number) => hOf(id)).filter(Boolean), segs: LinkTestPlannedSegment[] = [];
    const isChain = !!rg && isForwardChainGroup(rg), hops = Math.max(0, routeIds.length - 1), pathHops = isChain ? (chainEms.length ? 1 : 0) + hops + 1 : hops;
    if (chainEms.length && routeHosts[0]) chainEms.forEach((em: any) => { const ehId = Number(em.hostId || 0), eh = hOf(ehId); segs.push({ from: hostDisplayName(eh) || translateText("入口主机 #{0}", [em.hostId || "-"]), to: hostDisplayName(routeHosts[0]), fromHostId: ehId || null, toHostId: Number(routeIds[0] || 0) || null, hopIndex: 0, hopCount: pathHops, fromMeta: meta[hostDisplayName(eh)] || meta[String(em.hostId || "")], toMeta: meta[hostDisplayName(routeHosts[0])] }); });
    const tLat = [tunnel?.latestLatencyMs, tunnel?.lastLatencyMs].find((v): v is number => typeof v === "number" && Number.isFinite(v)) ?? null, tTo = !!tunnel?.latestLatencyIsTimeout || (tunnel?.lastTestStatus === "failed" && tLat === null);
    const metaOf = (id: number) => meta[hostDisplayName(hOf(id))] || meta[lblOf(id)] || meta[String(id)] || undefined;
    const mkSeg = (fromId: number, toId: number, fb: boolean, hi: number): LinkTestPlannedSegment => ({ from: lblOf(fromId), to: lblOf(toId), fromHostId: fromId || null, toHostId: toId || null, hopIndex: hi, hopCount: pathHops, fromMeta: metaOf(fromId), toMeta: metaOf(toId), success: fb && tLat !== null ? true : fb && tTo ? false : undefined, latencyMs: fb && tLat !== null ? tLat : null, message: fb && tTo ? translateText("隧道段失败") : null, method: null, pending: false });
    const uniq = (ids: number[]) => Array.from(new Set(ids.filter((id) => Number.isFinite(id) && id > 0)));
    const tunEntryIds = tunnel ? uniq([Number(routeIds[0] || tunnel.entryHostId || 0), ...(tunEms.length ? tunEms.map((m: any) => Number(m?.hostId || 0)) : Array.isArray(tunnel.entryHostIds) ? tunnel.entryHostIds.map(Number) : [])]) : [];
    const tunExitIds = !!tunnel && (tunnel.loadBalanceEnabled === true || Number(tunnel.loadBalanceEnabled) === 1) && String(tunnel.loadBalanceStrategy || "").trim().toLowerCase() !== "none" && routeIds.length === 2 ? uniq([Number(routeIds.at(-1) || tunnel.exitHostId || 0), ...(Array.isArray(tunnel.loadBalanceExits) ? tunnel.loadBalanceExits.filter((i: any) => i?.isEnabled == null || i?.isEnabled === true || Number(i?.isEnabled) === 1).map((i: any) => Number(i?.hostId || i?.host?.id || 0)) : [])]) : [];
    const hasME = !!tunnel && tunEntryIds.length > 1, hasMX = tunExitIds.length > 1;
    if (hasMX) (hasME ? tunEntryIds : uniq([Number(routeIds[0] || tunnel.entryHostId || 0)])).forEach((e) => tunExitIds.forEach((x) => { if (e !== x) segs.push(mkSeg(e, x, false, 0)); }));
    else if (hasME) { const eSet = new Set(tunEntryIds), rest = routeIds.filter((id: number) => !eSet.has(Number(id))), nxt = Number(rest[0] || routeIds.at(-1) || tunnel.exitHostId || 0); if (nxt > 0) tunEntryIds.forEach((e) => { if (e !== nxt) segs.push(mkSeg(e, nxt, false, 0)); }); for (let i = 0; i < rest.length - 1; i++) segs.push(mkSeg(Number(rest[i]), Number(rest[i + 1]), false, i + 1)); }
    else for (let i = 0; i < routeIds.length - 1; i++) segs.push(mkSeg(Number(routeIds[i]), Number(routeIds[i + 1]), routeIds.length === 2, i + (chainEms.length ? 1 : 0)));
    const pushExit = (from: string, fromHostId: number, fromMeta: any) => segs.push({ from, to: ruleLabel, fromHostId: fromHostId || null, toHostId: Number(targetH?.id || 0) || null, hopIndex: isChain ? Math.max(0, pathHops - 1) : null, hopCount: isChain ? pathHops : null, fromMeta, toMeta: meta[ruleLabel] || meta[targetText] || meta[targetIp] });
    if (hasMX) tunExitIds.forEach((x) => pushExit(lblOf(x), x, metaOf(x))); else { const eh = routeHosts.at(-1) || srcH; if (eh) { const n = hostDisplayName(eh); pushExit(n, Number(eh.id || routeIds.at(-1) || 0), meta[n]); } }
    return { nodeMeta: meta, targetLabel: ruleLabel, plannedSegments: segs, sourceLabel: chainEms.length ? chainEms.map((m: any) => hostDisplayName(hOf(Number(m.hostId || 0))) || translateText("入口主机 #{0}", [m.hostId || "-"])).filter(Boolean).join(" / ") : tunEntryIds.length > 1 ? tunEntryIds.map(lblOf).filter(Boolean).join(" / ") : hostDisplayName(srcH) || getRuleEntryHost(rule)?.name || getHostName(Number(rule.hostId)) };
  }, [forwardGroupById, getRuleEntryHost, hostById, hosts, language, selfTestRule?.name, selfTestRuleDetail, targetGeoByAddress, tunnelById]);

  const getTransferResourceLabel = (type: RuleTransferScopeType, r: any) => (!r ? "" : type === "local" ? (r.name || translateText("端口转发 #{0}", [r.id])) : type === "tunnel" ? `${r.name || `#${r.id}`} / ${getTunnelRouteText(r, hostById)}` : (r.name || `#${r.id}`));
  const selectedExportResource = exportResourceId ? exportResourceById.get(Number(exportResourceId)) || null : null, selectedImportResource = importResourceId ? importResourceById.get(Number(importResourceId)) || null : null;
  const renderTransferResourceOption = (type: RuleTransferScopeType, r: any, showStatus = false) => {
    const st = showStatus ? (type === "tunnel" ? tunnelAvailabilityById.get(Number(r?.id || 0))?.status : getForwardGroupConfigStatus(r)) : undefined;
    const sm = !showStatus ? null : st === "available" ? { l: translateText("可用"), d: "bg-[#297a3a] dark:bg-[#3dd68c]" } : st === "degraded" || st === "pending" ? { l: st === "degraded" ? translateText("部分可用") : translateText("检测中"), d: "bg-foreground/60" } : st === "disabled" ? { l: translateText("停用"), d: "bg-muted-foreground/50" } : type === "tunnel" ? { l: translateText("不可用"), d: "bg-destructive" } : { l: translateText("离线"), d: "bg-muted-foreground/50" };
    const badge = sm ? <span className="inline-flex shrink-0 items-center" title={sm.l}><span className={`size-2 shrink-0 rounded-full ${sm.d}`} aria-hidden="true" /><span className="sr-only">{sm.l}</span></span> : null;
    const title = type === "local" ? (r.name || translateText("端口转发 #{0}", [r.id])) : (r.name || `#${r.id}`);
    const sub = type === "local" ? (((r?.members || []).filter((m: any) => m?.isEnabled !== false).map((m: any) => m.entryAddress || m.connectHost || (m.hostId ? translateText("主机 #{0}", [m.hostId]) : translateText("所属主机"))).join(" / ")) || getForwardGroupKindLabel(r)) : type === "tunnel" ? getTunnelRouteText(r, hostById) : null;
    return sub ? <div className="flex min-w-0 flex-col gap-1"><span className="flex min-w-0 items-center gap-2">{badge}<span className="truncate">{title}</span></span><span className="truncate text-xs tabular-nums text-muted-foreground">{sub}</span></div> : <span className="flex min-w-0 items-center gap-2">{badge}<span className="truncate">{title}</span></span>;
  };
  const getRulesForTransferScope = useCallback((type: RuleTransferScopeType, rid: string) => { const id = Number(rid); return !Number.isFinite(id) || id <= 0 ? [] : transferSourceRules.filter((r: any) => !r.forwardGroupRuleId && !r.forwardGroupMemberId && getRuleCategory(r, forwardGroupById) === type && Number(type === "tunnel" ? r.tunnelId : r.forwardGroupId) === id); }, [forwardGroupById, transferSourceRules]);
  const exportableRules = useMemo(() => getRulesForTransferScope(exportScopeType, exportResourceId), [exportScopeType, exportResourceId, getRulesForTransferScope]), exportText = useMemo(() => serializeFluxRuleTransferText(exportableRules), [exportableRules]);
  useEffect(() => {
    if (!showExportDialog || exportUserPickedRef.current || (exportResourceId && getRulesForTransferScope(exportScopeType, exportResourceId).length > 0)) return;
    for (const s of (ruleCategory === "local" ? ["local", "tunnel"] : ["tunnel", "local"]) as RuleTransferScopeType[]) { const m = getTransferResources(s).find((r: any) => getRulesForTransferScope(s, String(r.id)).length > 0); if (m) { setExportScopeType(s); setExportResourceId(String(m.id)); return; } }
  }, [exportResourceId, exportScopeType, getRulesForTransferScope, getTransferResources, ruleCategory, showExportDialog]);

  const importTunnelEntryHostId = importScopeType === "tunnel" ? Number(selectedImportResource?.entryHostId || 0) : 0;
  const canQueryImportPortPolicy = showImportDialog && !!selectedImportResource && (importScopeType !== "tunnel" || importTunnelEntryHostId > 0);
  const importEffectivePortPolicy = trpc.rules.effectivePortPolicy.useQuery(importScopeType === "tunnel" ? { hostId: importTunnelEntryHostId, tunnelId: Number(selectedImportResource?.id || 0), userId: createOwnerUserId } : { forwardGroupId: Number(selectedImportResource?.id || 0), userId: createOwnerUserId }, { enabled: canQueryImportPortPolicy, staleTime: 30_000, refetchOnWindowFocus: false });
  const importAllowedPortRangeText = !selectedImportResource ? "" : localizePortPolicyRangeText(importEffectivePortPolicy.data?.rangeText) || getPortRangeText(selectedImportResource) || (canQueryImportPortPolicy && importEffectivePortPolicy.isLoading ? translateText("读取中...") : translateText("不限制"));
  const importTargetForwardType: ForwardType = !selectedImportResource ? "gost" : importScopeType === "tunnel" ? tunnelRuleForwardType(selectedImportResource) : getForwardGroupRuleForwardType(selectedImportResource, "iptables");
  const importTargetSupportsMultiTarget = importTargetForwardType === "gost" || importTargetForwardType === "realm" || importTargetForwardType === "justforward";
  const batchCanAdvance = ruleBatchCanAdvance(copyManageMode, batchStep, { busy: copyActionPending, selectedRules: selectedBatchRuleCount, selectedTargets: selectedBatchTargetCount });

  const handleLoadImportTxtFile = async (e: any) => { const f = e.target.files?.[0]; setImportFileInputKey((k) => k + 1); if (!f) return; if (Number(f.size || 0) > RULE_TRANSFER_MAX_FILE_SIZE) { toast.error(translateText("规则文件不能超过 5 MiB")); return; } try { setImportText((await f.text()).replace(/^\uFEFF/, "")); setImportResults([]); } catch { toast.error(translateText("文件读取失败，请选择 TXT 文本文件")); } };
  const handleImportRules = async () => {
    if (importingRulesRef.current) return;
    if (!selectedImportResource) { toast.error(translateText("请选择{0}", [ruleTransferScopeLabels[importScopeType]])); return; }
    const parsed = parseFluxRuleTransferText(importText); if (!parsed.ok) { toast.error(parsed.error); return; }
    const lineResults: FluxImportLineResult[] = [], execEntries: FluxRuleTransferEntry[] = [];
    for (const i of parsed.items) { if (!i.ok) lineResults.push({ lineNumber: i.lineNumber, line: i.rawLine, success: false, message: i.error }); else if (i.rule.failoverEnabled && !importTargetSupportsMultiTarget) lineResults.push({ lineNumber: i.lineNumber, line: i.rawLine, success: false, message: translateText("{0} 仅支持单个目标地址", [forwardTypeDisplayLabel(importTargetForwardType)]) }); else execEntries.push({ lineNumber: i.lineNumber, rawLine: i.rawLine, ...i.rule }); }
    if (!execEntries.length) { setImportResults(lineResults); setImportText(lineResults.map((i) => i.line).join("\n")); toast.error(translateText("没有可执行的有效规则，请根据提示修正后重试")); return; }
    importingRulesRef.current = true; setImportingRules(true); setImportResults([]);
    try {
      const rid = Number(importResourceId), isTun = importScopeType === "tunnel";
      const res = await runQueuedRules([...execEntries.filter((e) => e.sourcePort > 0), ...execEntries.filter((e) => e.sourcePort <= 0)], "批量导入", (entry) => ({ operation: "create", conflictStrategy: "error", input: { ...BASE_GOST_DIRECT, hostId: isTun ? Number(selectedImportResource?.entryHostId || 0) : undefined, userId: createOwnerUserId, name: entry.name, forwardType: importTargetForwardType, protocol: "both" as const, tunnelId: isTun ? rid : null, forwardGroupId: isTun ? null : rid, sourcePort: entry.sourcePort, targetIp: entry.targetIp, targetPort: entry.targetPort, isEnabled: true, failoverEnabled: entry.failoverEnabled, failoverStrategy: "fallback" as const, failoverTargets: entry.failoverEnabled ? entry.failoverTargets : [], failoverSeconds: 60, recoverSeconds: 120, autoFailback: true } }), (r) => r.value);
      for (const r of res) lineResults.push(r.status === "fulfilled" ? { lineNumber: r.item.lineNumber, line: r.item.rawLine, success: true, message: Number(r.value?.sourcePort || r.item.sourcePort || 0) > 0 ? translateText("创建成功（端口 {0}）", [Number(r.value?.sourcePort || r.item.sourcePort)]) : translateText("创建成功") } : { lineNumber: r.item.lineNumber, line: r.item.rawLine, success: false, message: batchOperationErrorMessage(r.reason) });
      lineResults.sort((a, b) => a.lineNumber - b.lineNumber); setImportResults(lineResults); setImportText(lineResults.filter((i) => !i.success).map((i) => i.line).join("\n"));
      await invalidateRuleQueries({ traffic: true, refetchFull: needsFullRuleList });
    } catch (e: any) { toast.error(translateText("批量导入处理失败：{0}", [e?.message || translateText("请检查规则配置")])); } finally { importingRulesRef.current = false; setImportingRules(false); }
  };
  const handleCopyExportText = async () => { if (!exportText) { toast.error(translateText("当前选择没有可导出的规则")); return; } if (await copyTextToClipboard(exportText)) { setExportCopied(true); if (exportCopiedTimerRef.current) window.clearTimeout(exportCopiedTimerRef.current); exportCopiedTimerRef.current = window.setTimeout(() => setExportCopied(false), 1800); toast.success(translateText("已复制 {0} 条规则", [exportableRules.length])); } else toast.error(translateText("复制失败")); };
  const handleDownloadExportTxt = () => { if (!selectedExportResource) { toast.error(translateText("请选择{0}", [ruleTransferScopeLabels[exportScopeType]])); return; } if (!exportText || !exportableRules.length) { toast.error(translateText("当前选择没有可导出的规则")); return; } try { downloadTextFile(`justforward-rules-${exportScopeType}-${sanitizeRuleTransferFilePart(getTransferResourceLabel(exportScopeType, selectedExportResource))}-${new Date().toISOString().slice(0, 10).replace(/-/g, "")}.txt`, exportText, "text/plain;charset=utf-8"); toast.success(translateText("已导出 {0} 条规则", [exportableRules.length])); } catch (e: any) { toast.error(e?.message || translateText("下载失败")); } };

  const getRuleOwnerName = (r: any) => { const o = userById.get(Number(r.userId)); return o?.name || o?.username || translateText("用户 #{0}", [r.userId]); };
  const getRuleResourceName = (r: any) => (Number(r?.forwardGroupId || 0) > 0 ? (() => { const g = forwardGroupById.get(Number(r.forwardGroupId)); return g?.name || `${getForwardGroupRouteLabel(g)} #${r.forwardGroupId}`; })() : Number(r?.tunnelId || 0) > 0 ? getTunnelSelectName(tunnelById.get(Number(r.tunnelId)) || { id: Number(r.tunnelId) }) : (getRuleEntryHost(r)?.name || getHostName(Number(r.hostId))));
  const getForwardGroupMemberLabel = (m: any) => (m.memberType === "host" ? (m.hostId ? getHostName(m.hostId) : translateText("主机成员")) : (() => { const t = m.tunnelId ? tunnelById.get(Number(m.tunnelId)) : null; return t ? `${t.name} / ${getTunnelRouteText(t, hostById)}` : m.tunnelId ? translateText("隧道 #{0}", [m.tunnelId]) : translateText("隧道成员"); })());

  const entryDomainForForwardGroup = (group: any | null | undefined) => (group && (isForwardChainGroup(group) || normalizeForwardGroupModeForRule(group) === "port") && group.entryGroupId ? String((forwardGroupById.get(Number(group.entryGroupId)) || group.entryGroup)?.domain || "").trim() : "");
  const entryHostLookup = typeof hostById !== "undefined" ? hostById : hosts;
  const getRuleEntry = (rule: any): string => getRuleEntries(rule)[0]?.value || getHostEntryAddress(getRuleEntryHost(rule));
  const getRuleEntries = (rule: any, includeIpv6 = false): EntryAddress[] => { const tunnel = rule.tunnelId ? tunnelById.get(Number(rule.tunnelId)) : null, te = getTunnelEntryAddresses(tunnel, includeIpv6); return te.length > 0 ? te : getHostEntryAddresses(getRuleEntryHost(rule)); };
  const getTunnelEntryHostForDisplay = (tunnel: any, hostId: number) => {
    const id = Number(hostId || 0);
    return resolveRuleEntryHost(entryHostLookup, id) || (Array.isArray(tunnel?.entryHosts) ? tunnel.entryHosts.find((h: any) => Number(h?.id) === id) : null) || (Array.isArray(tunnel?.hopHosts) ? tunnel.hopHosts.find((h: any) => Number(h?.id) === id) : null) || (Number(tunnel?.entryHost?.id || 0) === id ? tunnel.entryHost : null) || (Number(tunnel?.exitHost?.id || 0) === id ? tunnel.exitHost : null) || (Array.isArray(tunnel?.entryGroup?.members) ? tunnel.entryGroup.members.find((m: any) => Number(m?.host?.id || 0) === id)?.host : null);
  };
  const getTunnelEntryAddresses = (tunnel: any, includeIpv6 = false): EntryAddress[] => {
    if (!tunnel) return [];
    const rows: EntryAddress[] = [], eg = Number(tunnel?.entryGroupId || 0) > 0 ? (forwardGroupById.get(Number(tunnel.entryGroupId)) || tunnel.entryGroup) : null;
    const egDomain = String(eg?.domain || "").trim(), ems = eg && normalizeForwardGroupModeForRule(eg) === "entry" ? enabledHostMembers(eg) : [];
    const ids: number[] = Array.isArray(tunnel?.entryHostIds) && tunnel.entryHostIds.length > 0 ? tunnel.entryHostIds.map(Number).filter((id: number) => Number.isInteger(id) && id > 0) : ems.length > 0 ? ems.map((m: any) => Number(m?.hostId || 0)).filter((id: number) => id > 0) : [Number(tunnel?.entryHostId || getTunnelHopIds(tunnel)[0] || 0)].filter((id) => id > 0);
    const withV6 = () => (includeIpv6 ? appendRuleEntryIpv6Addresses(rows, ids.flatMap((hid) => getHostEntryAddresses(getTunnelEntryHostForDisplay(tunnel, hid)))) : rows);
    if (egDomain) { pushUniqueEntryAddress(rows, "入口组", egDomain); return withV6(); }
    if (ids.length > 1) { for (const hid of ids) { const h = getTunnelEntryHostForDisplay(tunnel, hid); for (const e of getHostEntryAddresses(h)) pushUniqueEntryAddress(rows, h?.name ? `${h.name}` : e.label, e.value); } return withV6(); }
    for (const e of getHostEntryAddresses(getTunnelEntryHostForDisplay(tunnel, ids[0] || Number(tunnel?.entryHostId || getTunnelHopIds(tunnel)[0] || 0)))) pushUniqueEntryAddress(rows, e.label, e.value);
    return rows;
  };
  const getMemberEntryHost = (m: any) => { const hid = Number(m?.hostId || 0); if (hid > 0) return resolveRuleEntryHost(entryHostLookup, hid, m?.host || null); const tid = Number(m?.tunnelId || 0); if (tid > 0) { const t = tunnelById.get(tid); return resolveRuleEntryHost(entryHostLookup, Number(t?.entryHostId || 0), t?.entryHost || m?.host || null); } return m?.host || null; };
  const pushMemberEntryAddresses = (rows: EntryAddress[], m: any, includeIpv6 = false) => { const tid = Number(m?.tunnelId || 0); if (tid > 0) { const tr = getTunnelEntryAddresses(tunnelById.get(tid), includeIpv6); tr.forEach((e) => pushUniqueEntryAddress(rows, e.label, e.value)); if (tr.length > 0) return; } getHostEntryAddresses(getMemberEntryHost(m)).forEach((e) => pushUniqueEntryAddress(rows, e.label, e.value)); pushUniqueEntryAddress(rows, "入口", m?.entryAddress); };
  const getForwardGroupEntryAddresses = (group: any, includeIpv6 = false): EntryAddress[] => {
    if (!group) return [];
    const rows: EntryAddress[] = [], ems = (Array.isArray(group?.members) ? group.members : []).filter((m: any) => m?.isEnabled !== false);
    const parallel = normalizeForwardGroupModeForRule(group) === "port" && (Number(group.entryGroupId || 0) > 0 || ems.length > 1), domain = String(group?.domain || (parallel ? entryDomainForForwardGroup(group) : "")).trim();
    if (domain) { pushUniqueEntryAddress(rows, getForwardGroupRouteLabel(group), domain); if (!parallel && !includeIpv6) return rows; }
    const activeId = Number(group?.activeMemberId || 0), ms = [...ems].sort((a: any, b: any) => (activeId > 0 && Number(a.id) === activeId ? -1 : activeId > 0 && Number(b.id) === activeId ? 1 : Number(a.priority || 0) - Number(b.priority || 0)));
    for (const m of ms) { const mr: EntryAddress[] = []; pushMemberEntryAddresses(mr, m, includeIpv6); if (domain && !parallel) { if (mr.length > 0) return appendRuleEntryIpv6Addresses(rows, mr); } else { mr.forEach((e) => pushUniqueEntryAddress(rows, e.label, e.value)); if (rows.length > 0 && !parallel) return rows; } }
    return rows;
  };
  const getForwardChainEntryAddresses = (group: any, includeIpv6 = false): EntryAddress[] => {
    if (!group) return [];
    const rows: EntryAddress[] = [], eg = isForwardChainGroup(group) && group.entryGroupId ? (forwardGroupById.get(Number(group.entryGroupId)) || group.entryGroup) : null;
    const domain = entryDomainForForwardGroup(group), ems = eg && normalizeForwardGroupModeForRule(eg) === "entry" ? enabledHostMembers(eg) : [];
    const withV6 = () => { if (!includeIpv6) return rows; const c: EntryAddress[] = []; for (const m of ems.length > 0 ? ems : (group.members || []).slice(0, 1)) pushMemberEntryAddresses(c, m, true); return appendRuleEntryIpv6Addresses(rows, c); };
    if (domain) { pushUniqueEntryAddress(rows, "入口组", domain); return withV6(); }
    if (ems.length > 0) { const md = ems.map((m: any) => getHostEntryAddresses(getMemberEntryHost(m)).find((e) => addressFamily(e.value) === "hostname")).find(Boolean); md ? pushUniqueEntryAddress(rows, md.label, md.value) : pushMemberEntryAddresses(rows, ems[0], includeIpv6); return withV6(); }
    pushMemberEntryAddresses(rows, (group.members || [])[0], includeIpv6); return rows;
  };
  /** 复制入口 IP:端口 到剪贴板 */
  const copyEntryAddress = async (rule: any, entryValue?: string, entryKey?: string) => {
    const g = rule.forwardGroupId ? forwardGroupById.get(Number(rule.forwardGroupId)) : null, isChain = !!g && isForwardChainGroup(g);
    const entry = String(entryValue || (g ? (isChain ? getForwardChainEntryAddresses(g)[0]?.value : getForwardGroupEntryAddresses(g)[0]?.value) : getRuleEntry(rule)) || "").trim();
    if (!entry) { toast.error(!rule.forwardGroupId ? translateText("未获取到主机入口地址") : isChain ? translateText("该转发链未配置可用入口地址") : translateText("该{0}未配置可用入口地址", [getForwardGroupRouteLabel(g)])); return; }
    const text = formatAddressWithPort(entry, rule.sourcePort);
    if (await copyTextToClipboard(text)) {
      if (entryKey) { setCopiedEntryKey(entryKey); if (copiedEntryTimerRef.current) window.clearTimeout(copiedEntryTimerRef.current); copiedEntryTimerRef.current = window.setTimeout(() => setCopiedEntryKey((cur) => (cur === entryKey ? null : cur)), 1800); }
      toast.success(translateText("已复制入口地址: {0}", [text]));
    } else toast.error(translateText("复制未成功。请检查浏览器权限；HTTP 访问建议使用 HTTPS，也可手动复制。"));
  };

  const renderStatusDot = (rule: any) => { const v = ruleVisualStatuses.get(Number(rule.id))?.display || resolveRuleVisualStatus(rule); return <Tooltip><TooltipTrigger asChild><span role="img" tabIndex={0} aria-label={v.title} className={cn("inline-block size-2 shrink-0 rounded-full focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30", RULE_VISUAL_STYLE[v.state].dot)} /></TooltipTrigger><TooltipContent side="top" className="max-w-72 text-xs">{v.title}</TooltipContent></Tooltip>; };
  const renderRuleTableStatus = (rule: any) => { const v = isRuleSupported(rule) ? (ruleVisualStatuses.get(Number(rule.id))?.display || resolveRuleVisualStatus(rule)) : { state: "error" as const, title: unsupportedProtocolTitle }; const st = RULE_VISUAL_STYLE[v.state], lbl = v.state === "running" ? translateText("在线") : v.state === "pending" ? translateText("检测中") : translateText("离线"); return <Tooltip><TooltipTrigger asChild><span tabIndex={0} aria-label={`${lbl} · ${v.title}`} className={cn("mx-auto inline-flex h-6 items-center justify-center gap-2 whitespace-nowrap rounded-full border bg-clip-padding px-3 text-xs font-medium leading-none [text-box:trim-both_cap_alphabetic] focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30", st.pill)}><span aria-hidden="true" className={cn("size-2 shrink-0 rounded-full", st.tableDot)} /><span>{lbl}</span></span></TooltipTrigger><TooltipContent side="top" className="max-w-72 text-xs">{v.title}</TooltipContent></Tooltip>; };
  const switchHitCls = "after:content-[''] after:absolute after:-inset-y-2 after:inset-x-0 [@media(pointer:coarse)]:after:-inset-y-3 [@media(pointer:coarse)]:after:-inset-x-2";
  const renderRuleEnabledSwitch = (rule: any) => {
    if (user?.role !== "admin" && isAdminManagedRule(rule)) return <Tooltip><TooltipTrigger asChild><span className="inline-flex shrink-0"><Switch checked={isRuleSupported(rule) && rule.resourceAccessAllowed !== false && !!rule.isEnabled && !rule.ruleLimitReason} disabled className={switchHitCls} aria-label={translateText("仅可查看")} /></span></TooltipTrigger><TooltipContent>{translateText("管理员自定义规则仅可查看，请联系管理员修改")}</TooltipContent></Tooltip>;
    const supported = isRuleSupported(rule), allowed = rule.resourceAccessAllowed !== false, enabled = allowed && !!rule.isEnabled;
    if (supported && allowed) return <Tooltip><TooltipTrigger asChild><OptimisticSwitch checked={enabled} onCheckedChangeAsync={async (c) => { const id = Number(rule?.id || 0); if (!id) throw new Error(translateText("规则不存在")); await toggleMutation.mutateAsync({ id, isEnabled: c }); }} onToggleSuccess={(c) => toast.success(c ? translateText("规则已开启") : translateText("规则已关闭"))} onToggleError={(e) => toast.error(e instanceof Error ? e.message : translateText("切换规则状态失败"))} className={switchHitCls} aria-label={translateText("{0}转发规则 {1}", [enabled ? translateText("停用") : translateText("启用"), rule.name || ""])} /></TooltipTrigger><TooltipContent>{enabled ? translateText("关闭后该转发规则将停止下发和转发") : translateText("开启后该转发规则将重新下发并恢复转发")}</TooltipContent></Tooltip>;
    const hint = allowed ? unsupportedProtocolTitle : revokedResourceTitle;
    return <Tooltip><TooltipTrigger asChild><span className="inline-flex shrink-0"><Switch checked={false} disabled className={switchHitCls} aria-label={allowed ? translateText("当前协议不支持，规则已停用") : translateText("资源授权已失效，规则已停用")} /></span></TooltipTrigger><TooltipContent>{hint}</TooltipContent></Tooltip>;
  };
  const getRuleTransferDisplay = (rule: any, includeIpv6 = false) => {
    const group = rule.forwardGroupId ? forwardGroupById.get(Number(rule.forwardGroupId)) : null, isChain = isForwardChainGroup(group), groupRouteLabel = getForwardGroupRouteLabel(group);
    const raw = rule.forwardGroupId ? (isChain ? getForwardChainEntryAddresses(group, includeIpv6) : getForwardGroupEntryAddresses(group, includeIpv6)) : getRuleEntries(rule, includeIpv6);
    const entryItems = raw.length > 0 ? raw : [{ label: rule.forwardGroupId ? (isChain ? translateText("转发链") : groupRouteLabel) : translateText("入口"), value: rule.forwardGroupId ? ((isChain ? entryDomainForForwardGroup(group) : group?.domain) || group?.members?.[0]?.entryAddress || "") : "" }];
    const resolved = filterRuleEntryAddressesForDisplay(entryItems, includeIpv6).filter((e) => String(e.value || "").trim()).map((e) => ({ ...e, text: formatAddressWithPort(e.value, rule.sourcePort), copyable: true }));
    const entryAddresses = resolved.length > 0 ? resolved : [{ label: translateText("入口"), value: "", text: translateText("入口地址暂不可用"), copyable: false }], entryAddress = resolved.map((e) => e.text).join(" / ");
    return { entryAddresses, entryAddress, targetAddress: formatAddressWithPort(rule.targetIp, rule.targetPort), entryTitle: rule.forwardGroupId ? translateText("复制{0}入口: {1}", [groupRouteLabel, entryAddress]) : translateText("复制入口地址: {0}", [entryAddress]), failoverCount: parseRuleFailoverTargets(rule.failoverTargets).filter((t) => t.targetIp && t.targetPort > 0).length, failoverEnabled: !!rule.failoverEnabled, failoverStrategy: normalizeFailoverStrategy(rule.failoverStrategy) };
  };
  const renderFailoverBadge = (en: boolean, st: FailoverStrategy, cnt: number) => (en ? <Badge variant="outline" className="h-5 shrink-0 border-border bg-secondary bg-clip-padding px-2 font-mono text-[10px] tabular-nums text-foreground">{failoverStrategyLabels[st]} +{cnt}</Badge> : null);

  const renderTransfer = (rule: any, compact = false) => {
    const { entryAddresses, targetAddress, failoverCount, failoverEnabled, failoverStrategy } = getRuleTransferDisplay(rule, effectiveRuleCardSize === "standard");
    const inlineEndpoints = effectiveRuleCardSize === "compact";
    const panelClass = inlineEndpoints ? "pearl-readout flex min-w-0 items-start gap-2 px-2 py-1" : compact ? "pearl-readout px-2 py-2" : "pearl-readout px-3 py-2";
    const labelClass = cn("font-mono text-[10px] uppercase tracking-[0.06em] leading-4 text-muted-foreground", inlineEndpoints ? "shrink-0 whitespace-nowrap py-1" : "mb-1 flex items-center gap-1");
    const valueClass = cn(
      "min-w-0 font-mono font-normal tabular-nums",
      compact ? "text-[11px] leading-4" : "text-xs leading-5",
      inlineEndpoints ? "flex-1 truncate" : "break-all",
    );
    return (
      <div className={cn("pearl-transfer min-w-0 font-mono text-xs tabular-nums", inlineEndpoints ? "space-y-2" : "rule-standard-transfer-sections")}>
        <div className={panelClass}>
          <div className={labelClass}>{translateText("入口")}</div>
          <div className={cn("flex min-w-0 flex-col gap-1", inlineEndpoints && "flex-1")}>
            {entryAddresses.map((entry) => {
              const entryKey = `card:${rule.id}:${entry.label}:${entry.value}`, isCopied = copiedEntryKey === entryKey;
              const btnEl = <button key={`${entry.label}:${entry.value}`} type="button" onClick={() => entry.copyable && copyEntryAddress(rule, entry.value, entryKey)} disabled={!entry.copyable} className={cn("pearl-button group flex min-h-8 max-w-full min-w-0 items-center gap-2 rounded-[2px] px-2 py-1 text-left enabled:hover:bg-secondary disabled:cursor-default disabled:text-muted-foreground", !inlineEndpoints && "bg-card/80")}>{!inlineEndpoints && entry.copyable && <span className="w-[4ch] shrink-0 text-[10px] leading-4 text-muted-foreground">{addressFamily(entry.value) === "ipv6" ? "IPv6" : "IPv4"}</span>}<code className={cn(valueClass, "flex-1 text-left")}>{entry.text}</code>{entry.copyable && <IconSwitch active={isCopied} activeIcon={<CheckIcon className="h-3 w-3 text-[var(--ink-terminal)]" />} inactiveIcon={<CopyIcon className="h-3 w-3 text-muted-foreground opacity-60 group-hover:opacity-100" />} className="h-3 w-3 shrink-0" />}</button>;
              return entry.copyable ? <Tooltip key={`${entry.label}:${entry.value}`}><TooltipTrigger asChild>{btnEl}</TooltipTrigger><TooltipContent>{isCopied ? translateText("已复制") : translateText("复制入口地址: {0}", [entry.text])}</TooltipContent></Tooltip> : btnEl;
            })}
          </div>
        </div>
        <div className="flex justify-center"><span aria-hidden="true" className="pearl-transfer-connector inline-flex h-5 w-5 items-center justify-center rounded-full border border-border bg-card bg-clip-padding text-foreground"><ArrowLineDownIcon className="h-3 w-3 shrink-0" /></span></div>
        <div className={panelClass}>
          <div className={labelClass}>{translateText("出口")}</div>
          <div className={cn("flex min-w-0 items-center gap-2", inlineEndpoints && "flex-1")}><code className={cn(valueClass, "flex-1 rounded-[2px] px-2 py-1", !inlineEndpoints && "bg-card/80")} title={targetAddress}>{targetAddress}</code>{renderFailoverBadge(failoverEnabled, failoverStrategy, failoverCount)}</div>
        </div>
      </div>
    );
  };
  const renderTableTransferEntry = (rule: any) => {
    const { entryAddresses, entryTitle } = getRuleTransferDisplay(rule);
    return <div data-hit-gap-row="sm" className="flex min-w-0 flex-wrap items-center justify-center gap-1 font-mono text-[11px] tabular-nums leading-5">
      {entryAddresses.map((entry) => {
        const entryKey = `table:${rule.id}:${entry.label}:${entry.value}`, isCopied = copiedEntryKey === entryKey;
        const btnEl = <button key={`${entry.label}:${entry.value}`} type="button" onClick={() => entry.copyable && copyEntryAddress(rule, entry.value, entryKey)} disabled={!entry.copyable} className="pearl-button group inline-flex min-h-8 max-w-full min-w-0 items-center gap-1 rounded-[4px] border border-border bg-muted/30 bg-clip-padding px-2 py-1 text-left enabled:hover:bg-muted/70 disabled:cursor-default disabled:text-muted-foreground">{entryAddresses.length > 1 && <span className="shrink-0 text-[11px] text-muted-foreground">{translateText(entry.label)}</span>}<code className="min-w-0 truncate tabular-nums">{entry.text}</code>{entry.copyable && <IconSwitch active={isCopied} activeIcon={<CheckIcon className="h-3 w-3 text-[var(--ink-terminal)]" />} inactiveIcon={<CopyIcon className="h-3 w-3 text-muted-foreground opacity-60 group-hover:opacity-100" />} className="h-3 w-3 shrink-0" />}</button>;
        return entry.copyable ? <Tooltip key={`${entry.label}:${entry.value}`}><TooltipTrigger asChild>{btnEl}</TooltipTrigger><TooltipContent>{isCopied ? translateText("已复制") : `${entryTitle}${entryAddresses.length > 1 ? ` (${translateText(entry.label)})` : ""}`}</TooltipContent></Tooltip> : btnEl;
      })}
    </div>;
  };
  const renderTableTransferExit = (rule: any) => { const { targetAddress, failoverCount, failoverEnabled, failoverStrategy } = getRuleTransferDisplay(rule); return <div className="flex min-w-0 items-center justify-center gap-2 font-mono text-[11px] tabular-nums leading-5"><code className="min-w-0 truncate rounded-[4px] border border-border bg-muted/30 bg-clip-padding px-2 py-1 tabular-nums" title={targetAddress}>{targetAddress}</code>{renderFailoverBadge(failoverEnabled, failoverStrategy, failoverCount)}</div>; };

  const getRuleKernelForwardWarning = (r: any) => buildKernelForwardWarning({ rule: r, host: getRuleEntryHost(r), group: r.forwardGroupId ? forwardGroupById.get(Number(r.forwardGroupId)) : null, hostById, forwardGroupById });
  const renderKernelWarnBadge = (w: string | null) => (w ? <Tooltip><TooltipTrigger asChild><Badge tabIndex={0} variant="outline" className="h-5 w-fit border-border bg-secondary px-2 text-[10px] text-foreground"><WarningCircleIcon className="h-3 w-3" />{translateText("跨 IPv4/IPv6 风险")}</Badge></TooltipTrigger><TooltipContent className="max-w-72 text-pretty">{w}</TooltipContent></Tooltip> : null);
  const renderRouteBadge = (rule: any, compactRow = false, badgesOnly = false) => {
    const tunnel = isTunnelForwardRule(rule) ? tunnelById.get(Number(rule.tunnelId)) : null, g = rule.forwardGroupId ? forwardGroupById.get(Number(rule.forwardGroupId)) : null;
    const warning = renderKernelWarnBadge(getRuleKernelForwardWarning(rule)), label = rule.forwardGroupId ? getForwardGroupRouteLabel(g) : tunnel ? getTunnelDisplay(tunnel).badgeLabel : forwardTypeDisplayLabel(rule.forwardType);
    const meta = toolVisualMeta(rule.forwardType), RouteIcon = rule.forwardGroupId ? (normalizeForwardGroupModeForRule(g) === "port" ? ArrowsLeftRightIcon : StackIcon) : tunnel ? GraphIcon : meta.Icon;
    const badge = <Badge variant="outline" className={`h-5 min-w-0 w-fit whitespace-nowrap px-2 text-[10px] ${rule.forwardGroupId ? "border-border bg-secondary/50 text-foreground" : meta.border}`}><RouteIcon className="h-3 w-3 shrink-0" /><span className="truncate">{label}</span></Badge>;
    const toolFt = g ? getForwardGroupRuleForwardType(g, rule.forwardType) : normalizeRuleForwardType(rule.forwardType), tm = toolVisualMeta(toolFt), tl = forwardTypeDisplayLabel(toolFt);
    const toolBadge = !!rule.forwardGroupId && <Badge variant="outline" className={`h-5 min-w-0 w-fit whitespace-nowrap px-2 text-[10px] [&>svg]:shrink-0 ${tm.badge}`}><tm.Icon className="h-3 w-3" /><span className="truncate">{tl}</span></Badge>;
    if (badgesOnly) return <>{badge}{toolBadge}</>;
    if (rule.forwardGroupId || !tunnel) return !rule.forwardGroupId && !warning ? badge : <div className={`flex min-w-0 items-center gap-1 ${compactRow ? "justify-center overflow-hidden" : "flex-wrap"}`}>{badge}{toolBadge}{warning}</div>;
    return compactRow ? <div className="flex min-w-0 items-center justify-center gap-2 overflow-hidden">{badge}<div className="min-w-0 text-muted-foreground">{renderTunnelRoute(tunnel, false)}</div>{warning}</div> : <div className="flex min-w-0 flex-col gap-1">{badge}<div className="min-w-0 text-muted-foreground">{renderTunnelRoute(tunnel, true)}</div></div>;
  };
  const renderRuleCardMetadata = (rule: any) => { const t = !rule.forwardGroupId && isTunnelForwardRule(rule) ? tunnelById.get(Number(rule.tunnelId)) : null; return <RuleCardMetadata routeBadges={renderRouteBadge(rule, false, true)} protocol={formatForwardRuleProtocol(rule.protocol)} path={t ? renderTunnelRoute(t, false) : null} warning={<>{renderKernelWarnBadge(getRuleKernelForwardWarning(rule))}{!isRuleSupported(rule) && <Badge variant="outline" className="h-5 border-destructive/30 px-2 text-[11px] text-destructive">{protocolUnsupportedLabel(getRuleProtocolKey(rule))}{translateText(" 不支持")}</Badge>}</>} />; };
  const renderRuleDailyTrafficValue = (rule: any, dir: "in" | "out") => { const t = dailyTrafficByRule.get(rule.id), v = dir === "in" ? Number(t?.bytesIn || 0) : Number(t?.bytesOut || 0); if (!t || v <= 0) return <span className="font-mono text-xs tabular-nums text-muted-foreground">—</span>; const Icon = dir === "in" ? ArrowLineDownIcon : ArrowLineUpIcon; return <span className={`inline-flex items-center justify-center gap-1 whitespace-nowrap font-mono text-xs tabular-nums ${dir === "in" ? "text-[var(--ink-terminal)]" : "text-foreground"}`}><Icon className="h-3 w-3 shrink-0" /> {formatBytes(v)}</span>; };
  const renderMobileRuleTotalTraffic = (rule: any) => { const t = totalTrafficByRule.get(rule.id), tot = Number(t?.bytesIn || 0) + Number(t?.bytesOut || 0); return !t || tot <= 0 ? <span className="text-xs tabular-nums text-muted-foreground">—</span> : <Tooltip><TooltipTrigger asChild><span tabIndex={0} className="inline-flex items-center gap-1 whitespace-nowrap text-xs font-medium tabular-nums text-foreground"><ArrowsLeftRightIcon className="h-3 w-3 shrink-0 text-muted-foreground" />{formatBytes(tot)}</span></TooltipTrigger><TooltipContent className="tabular-nums">{translateText("累计入向 {0} / 出向 {1}", [formatBytes(Number(t.bytesIn || 0)), formatBytes(Number(t.bytesOut || 0))])}</TooltipContent></Tooltip>; };
  const renderTableRuleTotalTraffic = (rule: any) => { const t = totalTrafficByRule.get(rule.id); return <div className="flex min-w-0 items-center justify-center whitespace-nowrap text-xs">{!t ? <span className="text-xs tabular-nums text-muted-foreground">{translateText("累计 —")}</span> : <Tooltip><TooltipTrigger asChild><span tabIndex={0} className="inline-flex items-center justify-center gap-1 whitespace-nowrap text-xs font-medium tabular-nums text-foreground"><ArrowsLeftRightIcon className="h-3 w-3 shrink-0 text-muted-foreground" />{translateText("累计 ")}{formatBytes(Number(t.bytesIn || 0) + Number(t.bytesOut || 0))}</span></TooltipTrigger><TooltipContent className="tabular-nums">{translateText("累计入向 {0} / 出向 {1}", [formatBytes(t.bytesIn), formatBytes(t.bytesOut)])}</TooltipContent></Tooltip>}</div>; };
  const renderLatestLatency = (rule: any) => { const t = stableProbeByRule.get(Number(rule.id)); return !t?.latestLatencyAt ? <span className="whitespace-nowrap text-xs text-muted-foreground">{translateText("未测试")}</span> : t.latestLatencyIsTimeout ? <LatencyRating isTimeout timeoutText={translateText("超时")} className="whitespace-nowrap" /> : typeof t.latestLatencyMs === "number" && Number.isFinite(t.latestLatencyMs) ? <LatencyRating latencyMs={t.latestLatencyMs} className="whitespace-nowrap" /> : <span className="whitespace-nowrap text-xs text-muted-foreground">{translateText("未测试")}</span>; };
  const renderRuleActions = (rule: any, centered = false) => {
    const jc = centered ? "justify-center" : "justify-end", supported = isRuleSupported(rule), openDetail = () => setTrafficDetailRule({ id: rule.id, name: rule.name, isForwardChain: getRuleCategory(rule, forwardGroupById) === "chain" });
    const btn = (k: string, label: string, onClick: () => void, icon: ReactNode, extra?: { className?: string; disabled?: boolean }) => {
      const buttonEl = <Button variant="ghost" size="icon" className={cn("h-8 w-8", extra?.className)} onClick={onClick} disabled={extra?.disabled} aria-label={label}>{icon}</Button>;
      return <Tooltip key={k}><TooltipTrigger asChild>{extra?.disabled ? <span className="inline-flex">{buttonEl}</span> : buttonEl}</TooltipTrigger><TooltipContent side="top">{label}</TooltipContent></Tooltip>;
    };
    if (user?.role !== "admin" && isAdminManagedRule(rule)) return <div data-hit-gap-row="sm" className={cn("flex items-center gap-1", jc)}><span className="text-[11px] text-muted-foreground">{translateText("仅可查看")}</span>{btn("detail", translateText("查看链路延迟历史"), openDetail, <PulseIcon className="h-3.5 w-3.5 shrink-0" />)}{supported && btn("test", translateText("检测链路延迟"), () => setSelfTestRule({ id: rule.id, name: rule.name }), <StethoscopeIcon className="h-3.5 w-3.5 shrink-0" />)}</div>;
    if (!supported) return <div data-hit-gap-row="sm" className={cn("flex items-center gap-1 whitespace-nowrap", jc)}>{btn("edit", translateText("编辑并切换到可用转发资源"), () => openEdit(rule), <PencilSimpleIcon className="h-3.5 w-3.5 shrink-0" />)}{btn("del", translateText("删除规则"), () => setDeleteRule(rule), <TrashIcon className="h-3.5 w-3.5 shrink-0" />, { className: "text-destructive hover:text-destructive" })}</div>;
    const resetting = resetTrafficMutation.isPending && resetTrafficTarget?.scope === "rule" && Number(resetTrafficTarget.rule?.id) === Number(rule.id);
    return <div data-hit-gap-row="sm" className={cn("flex items-center gap-1 whitespace-nowrap", jc)}>{btn("detail", translateText("查看链路延迟历史"), openDetail, <PulseIcon className="h-3.5 w-3.5 shrink-0" />)}{btn("test", translateText("检测链路延迟"), () => setSelfTestRule({ id: rule.id, name: rule.name }), <StethoscopeIcon className="h-3.5 w-3.5 shrink-0" />)}{btn("reset", resetTrafficMutation.isPending ? translateText("正在重置统计数据") : translateText("重置规则数据"), () => setResetTrafficTarget({ scope: "rule", rule }), <IconSwitch active={resetting} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-3.5 w-3.5 shrink-0" />} inactiveIcon={<ArrowCounterClockwiseIcon className="h-3.5 w-3.5 shrink-0" />} className="h-3.5 w-3.5" />, { disabled: resetTrafficMutation.isPending })}{btn("edit", translateText("编辑规则"), () => openEdit(rule), <PencilSimpleIcon className="h-3.5 w-3.5 shrink-0" />)}{btn("del", translateText("删除规则"), () => setDeleteRule(rule), <TrashIcon className="h-3.5 w-3.5 shrink-0" />, { className: "text-destructive hover:text-destructive" })}</div>;
  };

  const handleDisplayModeChange = (m: RuleDisplayMode) => { if (m === "table") { setViewMode("table"); storeRuleViewMode("table"); } else { setViewMode("card"); storeRuleViewMode("card"); setRuleCardSize(m); storeRuleCardSize(m); } };
  const displayMode: RuleDisplayMode = effectiveViewMode === "table" ? "table" : effectiveRuleCardSize;
  const handleRuleCategoryChange = (v: string) => { const next = (v === "local" || v === "tunnel" ? v : "all") as RuleCategory; setRuleCategory(next); const sel = parseRuleResourceFilter(filterResource); if (next === "all" && sel.type) { setFilterResource("all"); storeString(filterResourceStorageKey, "all"); } else if (next !== "all" && sel.type !== next) { setFilterResource(next); storeString(filterResourceStorageKey, next); setRuleResourceMenuType(next); } };
  const handleFilterUserChange = (value: string) => { setCopyRuleIds([]); setSelectedRuleIds([]); setShowCopyDialog(false); setShowDialog(false); resetForm(); setResetTrafficTarget(null); setFilterUser(value); };
  const handleFilterResourceChange = (value: string) => { const next = normalizeRuleResourceFilter(value), p = parseRuleResourceFilter(next); setFilterResource(next); storeString(filterResourceStorageKey, next); if (p.type) { setRuleResourceMenuType(p.type); setRuleCategory(p.type); } else setRuleCategory("all"); setRuleResourceMenuOpen(false); };
  const clearRuleFilters = () => { setRuleSearchQuery(""); setRuleCategory("all"); handleFilterResourceChange("all"); if (user?.role === "admin") setFilterUser("self"); };
  const toggleRuleGroupCollapsed = (t: RuleGroupType) => setRuleGroupCollapsed((p) => { const n = { ...p, [t]: !p[t] }; storeRuleGroupCollapsed(n); return n; });
  const renderRuleGroupHeader = (g: { type: RuleGroupType; label: string; rules: any[] }, compact = false) => { const c = !!ruleGroupCollapsed[g.type]; return <button type="button" aria-expanded={!c} onClick={() => toggleRuleGroupCollapsed(g.type)} className={cn("pearl-button flex min-h-9 w-full min-w-0 items-center gap-2 px-2 py-2 text-left hover:bg-muted/45 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring/30", compact ? "rounded-[4px]" : "rounded-[8px]")}><CaretRightIcon className={`h-4 w-4 shrink-0 text-muted-foreground transition-transform duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none ${c ? "" : "rotate-90"}`} />{renderRuleGroupIcon(g.type, compact ? "h-3.5 w-3.5" : "h-4 w-4")}<span className="truncate text-sm font-medium">{g.label}</span><Badge variant="secondary" className="h-5 shrink-0 px-2 font-mono text-[11px] tabular-nums">{g.rules.length}</Badge></button>; };
  const isRuleCheckboxDisabled = (sel: boolean, isSel: boolean) => !sel || inlineBatchWorking || selectingAllFiltered || copyActionPending || (!isSel && selectedRuleIds.length >= MAX_RULE_BATCH_SELECTION);
  const renderRuleTableCell = (rule: any, column: RuleTableColumnId) => {
    switch (column) {
      case "status": return <div className="flex justify-center">{renderRuleTableStatus(rule)}</div>;
      case "name": { const w = [!isRuleSupported(rule) && `${protocolUnsupportedLabel(getRuleProtocolKey(rule))}${translateText(" 当前不支持")}`, rule.protocolBlockReason || (rule.resourceAccessAllowed === false && revokedResourceTitle)].filter(Boolean).join(" · "); return <><span className="block truncate font-medium" title={rule.name}>{rule.name}</span>{w && <span className="mt-1 block truncate text-[11px] leading-4 text-destructive" title={w}>{w}</span>}</>; }
      case "owner": return <span className="block truncate text-sm text-muted-foreground" title={getRuleOwnerName(rule)}>{getRuleOwnerName(rule)}</span>;
      case "resource": return <span className="block truncate text-sm text-muted-foreground" title={getRuleResourceName(rule)}>{getRuleResourceName(rule)}</span>;
      case "entry": return renderTableTransferEntry(rule);
      case "exit": return renderTableTransferExit(rule);
      case "route": return renderRouteBadge(rule, true);
      case "protocol": return <Badge variant="secondary" className="max-w-full truncate whitespace-nowrap text-[11px]">{formatForwardRuleProtocol(rule.protocol)}</Badge>;
      case "total": return renderTableRuleTotalTraffic(rule);
      case "quota": return isAdminManagedRule(rule) ? <RuleUsageSummary rule={rule} totals={totalTrafficByRule.get(rule.id)} compact /> : <span className="text-muted-foreground">—</span>;
      case "daily": return <div className="mx-auto inline-flex min-w-0 flex-col items-center gap-1 whitespace-nowrap text-xs leading-4">{renderRuleDailyTrafficValue(rule, "in")}{renderRuleDailyTrafficValue(rule, "out")}</div>;
      case "latency": return <div className="flex min-w-0 items-center justify-center whitespace-nowrap text-xs">{renderLatestLatency(rule)}</div>;
      case "enabled": return <div className="flex justify-center">{renderRuleEnabledSwitch(rule)}</div>;
      case "actions": return renderRuleActions(rule, true);
    }
  };
  const renderRuleTableRow = (rule: any, sortable?: RuleSortableRenderState) => {
    const supported = isRuleSupported(rule), id = Number(rule.id), isSel = selectedRuleIdSet.has(id);
    return <TableRow key={rule.id} data-state={isSel ? "selected" : undefined} {...(sortable?.itemProps || {})} className={cn("group/sortable h-16", !supported && "opacity-70", sortable?.isDragging && "opacity-55", sortable?.isDropTarget && "bg-primary/5")}>
      <TableCell className="w-[44px] px-2 py-2">{sortable && <SortableDragHandle dragHandleProps={sortable.handleProps} visible={sortable.isDragging} busy={reorderRulesMutation.isPending} className="mx-auto" />}</TableCell>
      <TableCell className="w-[36px] px-2 py-2 text-center [&:has([role=checkbox])]:pr-2"><div className="flex items-center justify-center" onClick={(e) => e.stopPropagation()}><Checkbox aria-label={rule.name} className="after:-inset-2 [@media(pointer:coarse)]:after:-inset-4" checked={isSel} disabled={isRuleCheckboxDisabled(canSelectRule(rule), isSel)} onCheckedChange={(c) => toggleSelectedRule(id, Boolean(c))} /></div></TableCell>
      {effectiveRuleColumns.map(column => <TableCell key={column.id} className="overflow-hidden px-3 py-2 text-center">{renderRuleTableCell(rule, column.id)}</TableCell>)}
    </TableRow>;
  };
  const renderRuleCardHeader = (rule: any, cmp: boolean, supported: boolean, isSel: boolean, sel: boolean, sortable?: RuleSortableRenderState, blockMsg?: string) => (
    <div className={cn("flex min-w-0 items-start justify-between", cmp ? "gap-2" : "gap-3")}>
      <div className="flex min-w-0 flex-1 items-start gap-2">
        <div className="mt-1 flex shrink-0 items-center" onClick={(e) => e.stopPropagation()}><Checkbox aria-label={rule.name} className="after:-inset-2 [@media(pointer:coarse)]:after:-inset-4" checked={isSel} disabled={isRuleCheckboxDisabled(sel, isSel)} onCheckedChange={(c) => toggleSelectedRule(Number(rule.id), Boolean(c))} /></div>
        <div className={cn("flex shrink-0 items-center justify-center", cmp ? "mt-1 h-4 w-4" : "mt-1 h-5 w-4")}>{supported ? renderStatusDot(rule) : <span className="size-2 rounded-full bg-destructive/60" />}</div>
        <div className="min-w-0"><div className={cn("truncate font-medium", cmp && "text-sm")}>{rule.name}</div>{!cmp && user?.role === "admin" && <div className="mt-1 text-xs text-muted-foreground">{translateText("用户: ")}{getRuleOwnerName(rule)}</div>}<div className={cn("mt-1 text-muted-foreground", cmp ? "truncate text-[11px]" : "text-xs")}>{getRuleResourceName(rule)}</div>{!cmp && !supported && <div className="mt-1 text-[11px] text-destructive">{protocolUnsupportedLabel(getRuleProtocolKey(rule))}{translateText(" 当前不支持")}</div>}{!cmp && blockMsg && <div className="mt-1 text-[11px] leading-4 text-pretty text-destructive">{blockMsg}</div>}</div>
      </div>
      <RuleCardControls dragHandle={sortable && <SortableDragHandle dragHandleProps={sortable.handleProps} visible={sortable.isDragging} busy={reorderRulesMutation.isPending} className="bg-card/70" />}>{renderRuleEnabledSwitch(rule)}</RuleCardControls>
    </div>
  );
  const renderRuleCard = (rule: any, sortable?: RuleSortableRenderState) => {
    const supported = isRuleSupported(rule), isSel = selectedRuleIdSet.has(Number(rule.id)), sel = canSelectRule(rule), blockMsg = rule.protocolBlockReason || (rule.resourceAccessAllowed === false ? revokedResourceTitle : "");
    const baseCls = cn("group/sortable relative action-card", !supported && "opacity-70", isSel && "[box-shadow:0_0_0_1px_color-mix(in_srgb,var(--foreground)_30%,transparent),var(--geist-shadow-subtle)]", sortable?.isDragging && "opacity-55 [box-shadow:0_0_0_1px_color-mix(in_srgb,var(--foreground)_35%,transparent),var(--geist-shadow-elevated)]", sortable?.isDropTarget && "[box-shadow:0_0_0_1px_color-mix(in_srgb,var(--foreground)_45%,transparent),var(--geist-shadow-elevated)]");
    if (effectiveRuleCardSize === "compact") return <Card key={rule.id} disableEnterAnimation={Boolean(sortable?.isDragging)} interactive={supported && !sortable?.isDragging} {...(sortable?.itemProps || {})} className={baseCls}>
      <CardContent className="action-card-content space-y-3 p-3">
        {renderRuleCardHeader(rule, true, supported, isSel, sel, sortable)}
        <div className="min-w-0">{renderTransfer(rule, true)}</div>
        {renderRuleCardMetadata(rule)}{blockMsg && <div className="line-clamp-2 text-[11px] leading-4 text-pretty text-destructive">{blockMsg}</div>}
        <div className="grid grid-cols-[minmax(0,1fr)_auto] items-end gap-2 border-t border-border pt-2.5 text-xs tabular-nums"><div className="min-w-0"><div className="mb-1 flex h-4 items-center gap-1 text-[11px] text-muted-foreground">{translateText("累计流量")}<RuleUsageSummary rule={rule} totals={totalTrafficByRule.get(rule.id)} iconOnly /></div>{renderMobileRuleTotalTraffic(rule)}</div><div className="min-w-0 text-right"><div className="mb-1 font-mono text-[11px] tabular-nums text-muted-foreground">24H</div><div className="flex flex-wrap justify-end gap-x-2 gap-y-1">{renderRuleDailyTrafficValue(rule, "in")}{renderRuleDailyTrafficValue(rule, "out")}</div></div></div>
        <div className="action-card-footer flex justify-end pt-1">{renderRuleActions(rule)}</div>
      </CardContent>
    </Card>;
    return <Card key={rule.id} disableEnterAnimation={Boolean(sortable?.isDragging)} interactive={supported && !sortable?.isDragging} {...(sortable?.itemProps || {})} className={cn(baseCls, "rule-standard-card")}>
      <CardContent className="action-card-content rule-standard-card-content p-4">
        {renderRuleCardHeader(rule, false, supported, isSel, sel, sortable, blockMsg)}
        <div className="rule-standard-card-transfer min-w-0">{renderTransfer(rule, true)}</div>
        {renderRuleCardMetadata(rule)}
        <div className="grid grid-cols-2 gap-x-3 gap-y-2 border-t border-border pt-3 text-xs tabular-nums"><div className="min-w-0"><div className="mb-1 text-muted-foreground">{translateText("24H 入向")}</div>{renderRuleDailyTrafficValue(rule, "in")}</div><div className="min-w-0"><div className="mb-1 text-muted-foreground">{translateText("24H 出向")}</div>{renderRuleDailyTrafficValue(rule, "out")}</div><div className="min-w-0"><div className="mb-1 flex h-4 items-center gap-1 text-muted-foreground">{translateText("累计流量")}<RuleUsageSummary rule={rule} totals={totalTrafficByRule.get(rule.id)} iconOnly /></div>{renderMobileRuleTotalTraffic(rule)}</div><div className="min-w-0"><div className="mb-1 text-muted-foreground">{translateText("链路延迟")}</div>{renderLatestLatency(rule)}</div></div>
        <div className="action-card-footer flex justify-end pt-1">{renderRuleActions(rule)}</div>
      </CardContent>
    </Card>;
  };

  const renderCardCollection = (mobile: boolean) => {
    const cmp = effectiveRuleCardSize === "compact";
    const grpCls = mobile ? (cmp ? "grid gap-2" : "grid gap-3") : (cmp ? "standard-card-grid-compact gap-3" : "standard-card-grid gap-4");
    const sortCls = mobile ? (cmp ? "grid gap-2" : "grid gap-3") : (cmp ? "standard-card-grid-compact gap-3" : "standard-card-grid gap-4");
    return <RuleCardModeTransition mode={effectiveRuleCardSize} className={mobile ? "sm:hidden" : undefined}>
      {shouldGroupRuleCards ? <div className={mobile ? "space-y-4" : "space-y-5"}>{desktopRuleGroups.map((g) => <section key={g.type} className="space-y-2">{renderRuleGroupHeader(g)}<RuleGroupItems open={!ruleGroupCollapsed[g.type]} className={grpCls}>{g.rules.map((r: any) => renderRuleCard(r))}</RuleGroupItems></section>)}</div>
        : <SortableReorderContext sortable={ruleSortable} ids={pagedRules.map((r: any) => Number(r.id))} strategy={mobile ? "vertical" : "rect"} restrictToList={mobile}><div className={sortCls}>{pagedRules.map((r: any) => <SortableItem key={r.id} id={Number(r.id)} disabled={ruleSortable.disabled}>{(s) => renderRuleCard(r, ruleSortingEnabled ? s : undefined)}</SortableItem>)}</div></SortableReorderContext>}
    </RuleCardModeTransition>;
  };
  const renderGroupMemberChips = (ms: any[], cls: string) => <>{ms.slice(0, 4).map((m: any, i: number) => <span key={m.id} className={cn("tabular-nums", cls)}>{i + 1}. {getForwardGroupMemberLabel(m)}</span>)}{ms.length > 4 && <span className="tabular-nums">+{ms.length - 4}</span>}</>;
  const renderConflictStrategySelect = (disabled: boolean) => <div className="space-y-2"><Label>{translateText("端口冲突处理")}</Label><Select value={copyConflictStrategy} onValueChange={(v) => setCopyConflictStrategy(v as any)} disabled={disabled}><SelectTrigger className="h-9 text-xs"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="skip">{translateText("跳过冲突规则")}</SelectItem><SelectItem value="auto">{translateText("自动分配新端口")}</SelectItem><SelectItem value="error">{translateText("遇到冲突时报错")}</SelectItem></SelectContent></Select></div>;
  const renderScopeResourceFields = (o: { scope: RuleTransferScopeType; onScopeChange: (n: RuleTransferScopeType) => void; resourceId: string; onResourceChange: (id: string) => void; resources: any[]; disabled?: boolean; showCounts?: boolean }) => <div className="grid gap-3 sm:grid-cols-[minmax(0,10rem)_minmax(0,1fr)]"><div className="space-y-2"><Label>{translateText("类型")}</Label><Select value={o.scope} disabled={o.disabled} onValueChange={(v) => o.onScopeChange(v as RuleTransferScopeType)}><SelectTrigger><SelectValue /></SelectTrigger><SelectContent>{ruleTransferScopeOptions.map((opt) => <SelectItem key={opt.value} value={opt.value}>{opt.label}</SelectItem>)}</SelectContent></Select></div><div className="space-y-2"><Label>{ruleTransferScopeLabels[o.scope]}</Label><Select value={o.resourceId || undefined} disabled={o.disabled || !o.resources.length} onValueChange={o.onResourceChange}><SelectTrigger><SelectValue placeholder={translateText("请选择{0}", [ruleTransferScopeLabels[o.scope]])} /></SelectTrigger><SelectContent>{o.resources.map((r: any) => { const lbl = getTransferResourceLabel(o.scope, r); return <SelectItem key={r.id} value={String(r.id)} textValue={lbl} className="tabular-nums">{o.showCounts ? `${lbl} (${getRulesForTransferScope(o.scope, String(r.id)).length})` : lbl}</SelectItem>; })}</SelectContent></Select></div></div>;
  const renderTrafficSummaryCard = (title: string, totalNode: ReactNode, dailyNode: ReactNode, icon: ReactNode) => <Card hoverable disableEnterAnimation><CardContent className="relative flex min-w-0 items-center justify-between p-3 sm:gap-3 sm:p-4"><div className="w-full min-w-0 sm:flex-1"><p className="rule-traffic-title geist-eyebrow">{title}</p><div className="mt-2 grid min-w-0 gap-1 sm:flex sm:flex-wrap sm:items-baseline sm:gap-x-3 sm:gap-y-1"><div className="rule-traffic-total flex min-w-0 flex-wrap items-baseline gap-x-1 gap-y-1"><span className="shrink-0 whitespace-nowrap font-mono text-[10px] uppercase tracking-[0.06em] text-muted-foreground"><span className="sm:hidden">{translateText("总")}</span><span className="hidden sm:inline">{translateText("累计")}</span></span>{totalNode}</div><div className="flex min-w-0 flex-wrap items-baseline gap-x-1 gap-y-1"><span className="shrink-0 whitespace-nowrap font-mono text-[10px] uppercase tracking-[0.06em] text-muted-foreground">24H</span>{dailyNode}</div></div></div>{icon}</CardContent></Card>;
  const currentFilterResourceLabel = (() => { const s = parseRuleResourceFilter(filterResource); if (!s.type) return translateText("所有链路"); if (!s.id) return translateText("全部{0}", [ruleTransferScopeLabels[s.type]]); const r = s.type === "tunnel" ? tunnelById.get(s.id) : forwardGroupById.get(s.id); return r?.name || `${ruleTransferScopeLabels[s.type]} #${s.id}`; })();
  const formGroupsForCurrentMode = availableGroupsForMode(form.routeMode);

  const withDisabledTooltip = (node: ReactNode, tip?: string, key?: string, fullWidthMobile = false) => tip ? <Tooltip key={key}><TooltipTrigger asChild><span className={cn("inline-flex", fullWidthMobile && "w-full sm:w-auto")}>{node}</span></TooltipTrigger><TooltipContent>{tip}</TooltipContent></Tooltip> : <Fragment key={key}>{node}</Fragment>;
  const importDisabledTip = !canAdd ? translateText("需要管理员授权后才能添加规则") : !canCreateRule ? translateText("暂无可用转发资源") : undefined;
  const exportDisabledTip = transferSourceRules.length === 0 && ruleScopeTotal === 0 ? translateText("暂无可导出的转发规则") : undefined;
  const batchDisabledTip = !canOpenBatchManage ? translateText("暂无可批量管理的规则") : undefined;
  const createDisabledTip = !canAdd && !rulePermissionLoading ? translateText("需要管理员授权后才能添加规则") : canAdd && !canCreateRule ? translateText("暂无可用转发资源") : undefined;

  return (
    <div className="space-y-6">
      <div className="pearl-page-header flex flex-col justify-between gap-3 sm:flex-row sm:items-end">
        <div className="min-w-0">
          <h1 className="font-heading text-[22px] font-[450] tracking-[-0.03em] text-balance text-foreground sm:text-2xl">{translateText("转发规则")}</h1>
          <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground"><span className="inline-flex items-center gap-2"><span aria-hidden="true" className="size-2 rounded-full bg-[#297a3a] dark:bg-[#3dd68c]" /><AnimatedStatValue value={translateText("{0} / {1} 已启用", [activeCount, filteredRuleTotal])} loading={rulesHeaderLoading} cacheKey={`rules.header.active.${trafficTotalsCacheScope}`} fallbackValue={translateText("0 / 0 已启用")} /></span></div>
        </div>
        <div data-hit-gap-row="md" className="responsive-actions pearl-toolbar grid min-w-0 w-full grid-cols-2 gap-2 sm:flex sm:w-auto sm:flex-wrap sm:items-center sm:justify-end">
          <HostViewSelect className="hidden md:inline-flex" value={displayMode === "table" ? "table" : "card"} onChange={(m) => handleDisplayModeChange(m === "table" ? "table" : "standard")} />
          <Button variant="outline" size="sm" onClick={() => setResetTrafficTarget({ scope: "all" })} className="gap-2" disabled={ruleScopeTotal === 0 || resetTrafficMutation.isPending}><IconSwitch active={resetTrafficMutation.isPending && resetTrafficTarget?.scope === "all"} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-3.5 w-3.5 shrink-0" />} inactiveIcon={<ArrowCounterClockwiseIcon className="h-3.5 w-3.5 shrink-0" />} className="h-3.5 w-3.5" />{translateText("重置数据")}</Button>
          {withDisabledTooltip(<Button variant="outline" size="sm" onClick={openImportDialog} className="w-full gap-2 sm:w-auto" disabled={!canAdd || !canCreateRule}><UploadSimpleIcon className="h-3.5 w-3.5 shrink-0" />{translateText("导入")}</Button>, importDisabledTip, undefined, true)}
          {withDisabledTooltip(<Button variant="outline" size="sm" onClick={openExportDialog} className="w-full gap-2 sm:w-auto" disabled={transferSourceRules.length === 0 && ruleScopeTotal === 0}><DownloadSimpleIcon className="h-3.5 w-3.5 shrink-0" />{translateText("导出")}</Button>, exportDisabledTip, undefined, true)}
          {withDisabledTooltip(<Button variant="outline" size="sm" onClick={openCopyDialog} className="w-full gap-2 sm:w-auto" disabled={!canOpenBatchManage}><ClipboardTextIcon className="h-3.5 w-3.5 shrink-0" />{translateText("批量管理")}</Button>, batchDisabledTip, undefined, true)}
          {withDisabledTooltip(<Button size="sm" onClick={() => openCreate()} className="w-full gap-2 sm:w-auto" disabled={rulePermissionLoading || !canAdd || !canCreateRule}><IconSwitch active={rulePermissionLoading} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-3.5 w-3.5 shrink-0" />} inactiveIcon={<PlusIcon className="h-4 w-4 shrink-0" />} className="h-4 w-4" />{rulePermissionLoading ? translateText("权限加载中") : translateText("添加规则")}</Button>, createDisabledTip, undefined, true)}
        </div>
      </div>

      {!canAdd && !rulePermissionLoading && <div role="alert" className="flex items-center gap-2 rounded-[8px] border border-border bg-secondary/70 bg-clip-padding p-3 text-sm text-pretty text-foreground"><WarningCircleIcon className="h-4 w-4 shrink-0 text-foreground" /><span className="font-[450]">{translateText("当前账号没有添加转发规则的权限")}</span></div>}

      {/* 转发流量汇总 */}
      <div className="rule-traffic-summary stagger-children grid grid-cols-3 gap-2 sm:gap-4">
        {renderTrafficSummaryCard(translateText("入向流量"),
          <AnimatedStatValue as="span" value={formatBytes(totalTrafficTotals.bytesIn)} loading={totalTrafficTotalsLoading} cacheKey={`rules.traffic.${trafficTotalsCacheScope}.total.bytesIn`} fallbackCacheKeys={[`rules.traffic.${trafficTotalsLastCacheScope}.total.last.bytesIn`, "rules.traffic.total.last.bytesIn"]} mirrorCacheKeys={[`rules.traffic.${trafficTotalsLastCacheScope}.total.last.bytesIn`, "rules.traffic.total.last.bytesIn"]} fallbackValue="0 B" className="min-w-0 break-words font-heading text-base font-[450] tracking-[-0.03em] tabular-nums [overflow-wrap:anywhere] sm:text-xl" />,
          <AnimatedStatValue as="span" value={formatBytes(dailyTrafficTotals.bytesIn)} loading={totalTrafficTotalsLoading} cacheKey={`rules.traffic.${trafficTotalsCacheScope}.daily.bytesIn`} fallbackCacheKeys={[`rules.traffic.${trafficTotalsLastCacheScope}.daily.last.bytesIn`, "rules.traffic.daily.last.bytesIn"]} mirrorCacheKeys={[`rules.traffic.${trafficTotalsLastCacheScope}.daily.last.bytesIn`, "rules.traffic.daily.last.bytesIn"]} fallbackValue="0 B" className="min-w-0 break-words font-mono text-xs tabular-nums text-[var(--ink-terminal)] [overflow-wrap:anywhere]" />,
          <ArrowLineDownIcon className="hidden h-4 w-4 shrink-0 text-[var(--ink-terminal)] sm:block" />)}
        {renderTrafficSummaryCard(translateText("出向流量"),
          <AnimatedStatValue as="span" value={formatBytes(totalTrafficTotals.bytesOut)} loading={totalTrafficTotalsLoading} cacheKey={`rules.traffic.${trafficTotalsCacheScope}.total.bytesOut`} fallbackCacheKeys={[`rules.traffic.${trafficTotalsLastCacheScope}.total.last.bytesOut`, "rules.traffic.total.last.bytesOut"]} mirrorCacheKeys={[`rules.traffic.${trafficTotalsLastCacheScope}.total.last.bytesOut`, "rules.traffic.total.last.bytesOut"]} fallbackValue="0 B" className="min-w-0 break-words font-heading text-base font-[450] tracking-[-0.03em] tabular-nums [overflow-wrap:anywhere] sm:text-xl" />,
          <AnimatedStatValue as="span" value={formatBytes(dailyTrafficTotals.bytesOut)} loading={totalTrafficTotalsLoading} cacheKey={`rules.traffic.${trafficTotalsCacheScope}.daily.bytesOut`} fallbackCacheKeys={[`rules.traffic.${trafficTotalsLastCacheScope}.daily.last.bytesOut`, "rules.traffic.daily.last.bytesOut"]} mirrorCacheKeys={[`rules.traffic.${trafficTotalsLastCacheScope}.daily.last.bytesOut`, "rules.traffic.daily.last.bytesOut"]} fallbackValue="0 B" className="min-w-0 break-words font-mono text-xs tabular-nums text-foreground [overflow-wrap:anywhere]" />,
          <ArrowLineUpIcon className="hidden h-4 w-4 shrink-0 text-muted-foreground sm:block" />)}
        {renderTrafficSummaryCard(translateText("连接次数"),
          <AnimatedStatValue as="span" value={totalTrafficTotals.connections.toLocaleString(getFormatLocale())} loading={totalTrafficTotalsLoading} cacheKey={`rules.traffic.${trafficTotalsCacheScope}.total.connections`} fallbackCacheKeys={[`rules.traffic.${trafficTotalsLastCacheScope}.total.last.connections`, "rules.traffic.total.last.connections"]} mirrorCacheKeys={[`rules.traffic.${trafficTotalsLastCacheScope}.total.last.connections`, "rules.traffic.total.last.connections"]} fallbackValue="0" className="min-w-0 break-words font-heading text-base font-[450] tracking-[-0.03em] tabular-nums [overflow-wrap:anywhere] sm:text-xl" />,
          <AnimatedStatValue as="span" value={dailyTrafficTotals.connections.toLocaleString(getFormatLocale())} loading={totalTrafficTotalsLoading} cacheKey={`rules.traffic.${trafficTotalsCacheScope}.daily.connections`} fallbackCacheKeys={[`rules.traffic.${trafficTotalsLastCacheScope}.daily.last.connections`, "rules.traffic.daily.last.connections"]} mirrorCacheKeys={[`rules.traffic.${trafficTotalsLastCacheScope}.daily.last.connections`, "rules.traffic.daily.last.connections"]} fallbackValue="0" className="min-w-0 break-words font-mono text-xs tabular-nums text-foreground [overflow-wrap:anywhere]" />,
          <PulseIcon className="hidden h-4 w-4 shrink-0 text-muted-foreground sm:block" />)}
      </div>

      {(user?.role === "admin" || ruleScopeTotal > 0 || hasActiveRuleFilter || (rules && rules.length > 0)) && (
        <div className="space-y-3">
          <div className="grid gap-2 sm:flex sm:flex-wrap sm:items-center sm:gap-3">
            <div className="hidden items-center gap-2 sm:flex"><FunnelIcon className="h-4 w-4 text-muted-foreground" /><span className="text-sm text-muted-foreground">{translateText("筛选：")}</span></div>
            <div className="flex items-center gap-2 sm:contents">
              <ClearableSearchInput value={ruleSearchQuery} onChange={setRuleSearchQuery} placeholder={translateText("搜索端口、IP、域名或备注")} clearLabel={translateText("清空搜索")} wrapperClassName="relative min-w-0 flex-1 sm:w-[260px] sm:flex-none lg:w-[320px]" inputClassName="h-9 w-full pl-9 pr-9 text-sm" iconClassName="left-3 h-4 w-4" clearBtnClassName="right-1" />
              <MobileFilterToggle open={mobileFiltersOpen} onOpenChange={setMobileFiltersOpen} activeCount={Number(filterResource !== "all") + Number(user?.role === "admin" && filterUser !== "self")} />
            </div>
            <div className={mobileFilterPanelClass(mobileFiltersOpen)}>
              {user?.role === "admin" && <UserSelect value={filterUser} onValueChange={handleFilterUserChange} excludeUserId={user?.id} className="h-9 w-full text-xs sm:w-[180px]" specialOptions={[{ value: "self", label: translateText("我的规则") }, { value: "all", label: translateText("所有用户") }]} />}
              <DropdownMenu open={ruleResourceMenuOpen} onOpenChange={setRuleResourceMenuOpen} modal={false}>
                <DropdownMenuTrigger asChild><Button type="button" variant="outline" className="h-9 w-full justify-between px-3 text-xs font-normal sm:w-[192px]">{currentFilterResourceLabel}<CaretRightIcon className="h-3.5 w-3.5 rotate-90 text-muted-foreground" /></Button></DropdownMenuTrigger>
                <DropdownMenuContent align="start" className="w-[min(34rem,calc(100vw-2rem))] p-1"><div className="grid min-h-[13rem] grid-cols-[8.5rem_minmax(0,1fr)]">
                  <div data-hit-gap-col="sm" className="flex flex-col gap-1 border-r border-border pr-1">
                    <button type="button" onClick={() => handleFilterResourceChange("all")} className={`action-menu-item pearl-button flex h-8 w-full items-center gap-2 rounded-[4px] px-2 text-left text-xs ${filterResource === "all" ? "bg-accent text-accent-foreground" : "hover:bg-muted"}`}><GridFourIcon className="h-3.5 w-3.5 shrink-0" />{translateText("全部")}</button>
                    {ruleTransferScopeOptions.map((o) => { const Icon = o.value === "local" ? ArrowsLeftRightIcon : GraphIcon; return <button key={o.value} type="button" onMouseEnter={() => setRuleResourceMenuType(o.value)} onFocus={() => setRuleResourceMenuType(o.value)} onClick={() => setRuleResourceMenuType(o.value)} className={`action-menu-item pearl-button flex h-8 w-full items-center gap-2 rounded-[4px] px-2 text-left text-xs ${ruleResourceMenuType === o.value ? "bg-accent text-accent-foreground" : "hover:bg-muted"}`}><Icon className="h-3.5 w-3.5 shrink-0" />{o.label}<CaretRightIcon className="ml-auto h-3.5 w-3.5 shrink-0 text-muted-foreground" /></button>; })}
                  </div>
                  <div className="min-w-0 pl-1">
                    <button type="button" onClick={() => handleFilterResourceChange(ruleResourceMenuType)} className={`action-menu-item pearl-button flex h-8 w-full items-center rounded-[4px] px-2 text-left text-xs font-medium ${filterResource === ruleResourceMenuType ? "bg-accent text-accent-foreground" : "hover:bg-muted"}`}>{translateText("全部")}{ruleTransferScopeLabels[ruleResourceMenuType]}</button>
                    <div data-hit-gap-col="sm" className="mt-1 flex max-h-64 flex-col gap-1 overflow-y-auto">
                      {getTransferResources(ruleResourceMenuType).length > 0 ? getTransferResources(ruleResourceMenuType).map((r: any) => {
                        const val = `${ruleResourceMenuType}:${Number(r.id)}` as RuleResourceFilter, detail = ruleResourceMenuType === "tunnel" ? getTunnelRouteText(r, hostById) : r?.domain || r?.displayRemark || r?.remark || r?.description || "";
                        return <button key={val} type="button" onClick={() => handleFilterResourceChange(val)} className={`action-menu-item pearl-button flex min-h-9 w-full flex-col justify-center rounded-[4px] px-2 text-left ${filterResource === val ? "bg-accent text-accent-foreground" : "hover:bg-muted"}`}><span className="truncate text-xs font-medium">{r?.name || `${ruleTransferScopeLabels[ruleResourceMenuType]} #${r?.id}`}</span>{detail ? <span className="truncate text-[11px] tabular-nums text-muted-foreground">{detail}</span> : null}</button>;
                      }) : <div className="px-2 py-6 text-center text-xs text-muted-foreground">{translateText("暂无可筛选的")}{ruleTransferScopeLabels[ruleResourceMenuType]}</div>}
                    </div>
                  </div>
                </div></DropdownMenuContent>
              </DropdownMenu>
              <Select value={String(rulePageSize)} onValueChange={(v) => { const n = Number(v) as RulePageSize; if (RULE_PAGE_SIZE_OPTIONS.includes(n)) { setRulePageSize(n); storeRulePageSize(n); } }}><SelectTrigger aria-label={translateText("每页数量")} className="h-9 w-full shrink-0 whitespace-nowrap text-xs tabular-nums sm:w-auto"><SelectValue placeholder={translateText("每页数量")} /></SelectTrigger><SelectContent>{RULE_PAGE_SIZE_OPTIONS.map((ps) => <SelectItem key={ps} value={String(ps)} className="tabular-nums">{translateText("每页 ")}{ps}{translateText(" 条")}</SelectItem>)}</SelectContent></Select>
            </div>
          </div>
          <Tabs value={ruleCategory} onValueChange={handleRuleCategoryChange}><SlidingTabsList items={ruleCategoryItems} activeValue={ruleCategory} onValueChange={handleRuleCategoryChange} ariaLabel={translateText("转发规则分类")} minItemWidthRem={6} /></Tabs>
        </div>
      )}

      {selectedRuleIds.length > 0 && (
        <div role="region" aria-label={translateText("批量操作")} className="flex flex-wrap items-center justify-between gap-3 rounded-[8px] bg-card bg-clip-padding px-4 py-3 [box-shadow:0_0_0_1px_color-mix(in_srgb,var(--foreground)_18%,transparent),var(--geist-shadow-elevated)]">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-2 text-[13px] font-[450] tabular-nums text-foreground"><span className="inline-flex size-2 rounded-full bg-[#297a3a] dark:bg-[#3dd68c]" aria-hidden="true" />{translateText("已选 {0} 条规则", [selectedRuleIds.length])}</span>
            <div className="flex flex-wrap items-center gap-1" data-hit-gap-row="sm">
              <Button type="button" variant="outline" size="sm" className="h-8 px-2 text-xs" disabled={inlineBatchWorking || selectingAllFiltered || copyActionPending || selectablePagedRuleIds.length === 0} onClick={() => toggleSelectCurrentPage(!allPagedRulesSelected)}>{allPagedRulesSelected ? translateText("取消本页") : translateText("全选本页")}</Button>
              {filteredRuleTotal > selectablePagedRuleIds.length && <Button type="button" variant="outline" size="sm" className="h-8 gap-1 px-2 text-xs tabular-nums" disabled={inlineBatchWorking || selectingAllFiltered || copyActionPending} onClick={handleSelectAllFilteredRules}><IconSwitch active={selectingAllFiltered} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-3.5 w-3.5 shrink-0" />} inactiveIcon={<CheckCircleIcon className="h-3.5 w-3.5 shrink-0" />} className="h-3.5 w-3.5" />{translateText("全选筛选结果 ({0})", [filteredRuleTotal])}</Button>}
              <Button type="button" variant="ghost" size="sm" className="h-8 px-2 text-xs text-muted-foreground hover:text-foreground" disabled={inlineBatchWorking || selectingAllFiltered || copyActionPending} onClick={() => setSelectedRuleIds([])}>{translateText("清空选择")}</Button>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2" data-hit-gap-row="md">
            {([
              { key: "enable", label: translateText("启用"), icon: <PlayIcon className="h-3.5 w-3.5 shrink-0" />, variant: "outline" as const, onClick: () => handleSelectedRuleOperation("enable") },
              { key: "pause", label: translateText("暂停"), icon: <PauseIcon className="h-3.5 w-3.5 shrink-0" />, variant: "outline" as const, onClick: () => handleSelectedRuleOperation("pause") },
              { key: "restart", label: translateText("重启"), icon: <ArrowCounterClockwiseIcon className="h-3.5 w-3.5 shrink-0" />, variant: "outline" as const, onClick: () => handleSelectedRuleOperation("restart") },
              { key: "delete", label: translateText("删除"), icon: <IconSwitch active={inlineBatchWorking} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-3.5 w-3.5 shrink-0" />} inactiveIcon={<TrashIcon className="h-3.5 w-3.5 shrink-0" />} className="h-3.5 w-3.5" />, variant: "destructive" as const, onClick: handleSelectedDeleteRules },
            ]).map((a) => withDisabledTooltip(<Button type="button" variant={a.variant} size="sm" className="h-8 gap-2 px-3 text-xs" disabled={inlineBatchWorking || selectingAllFiltered || copyActionPending || writableSelectedRuleIds.length === 0} onClick={a.onClick}>{a.icon}{a.label}</Button>, writableSelectedRuleIds.length === 0 ? translateText("管理员自定义规则仅可查看，请联系管理员修改") : undefined, a.key))}
          </div>
        </div>
      )}

      <ContentTransition transitionKey={`${ruleCategory}-${effectiveViewMode === "card" ? "card" : displayMode}`}>
        {rulePageQuery.isError ? <Card role="alert" className="bg-destructive/5 [box-shadow:0_0_0_1px_color-mix(in_srgb,var(--destructive)_35%,transparent),var(--geist-shadow-subtle)]"><CardContent className="flex flex-col items-center justify-center gap-2 py-10 text-center"><p className="text-sm font-medium text-pretty text-destructive">{translateErrorNotificationText(rulePageQuery.error?.message || "加载转发规则失败")}</p><Button variant="outline" size="sm" onClick={() => void rulePageQuery.refetch()}>{translateText("重试")}</Button></CardContent></Card>
          : isLoading || (!ruleStatusSnapshotReady && !hasCachedRuleStatus) ? <DataSectionLoading label={isLoading ? translateText("正在加载转发规则") : translateText("正在加载规则状态")} />
          : filteredRules.length > 0 ? <>
            {effectiveViewMode === "card" ? renderCardCollection(false) : <>
              {renderCardCollection(true)}
              <Card className="hidden sm:block"><CardContent className="p-0"><div className="overflow-x-auto">
                <Table floatingScrollbar ref={ruleTableRef} className="table-fixed" style={{ ...Object.fromEntries(effectiveRuleColumns.map((c) => [`--list-col-${c.id}`, `${c.width}px`])), width: `max(100%, calc(${["44px", "36px", ...effectiveRuleColumns.map((c) => `var(--list-col-${c.id})`)].join(" + ")}))` } as CSSProperties}>
                  <colgroup><col className="w-[44px]" /><col className="w-[36px]" />{effectiveRuleColumns.map(column => <col key={column.id} data-autofit-col={column.id} style={{ width: column.id === effectiveRuleColumns.at(-1)?.id ? undefined : `var(--list-col-${column.id})` }} />)}</colgroup>
                  <TableHeader><TableRow className="hover:bg-transparent">
                    <TableHead className="sticky left-0 z-20 w-[44px] bg-card px-2 text-center"><ListSettings columns={tableLayout.allColumns} layout={tableLayout.layout} onChange={tableLayout.setLayout} onReset={tableLayout.reset} /></TableHead>
                    <TableHead className="w-[36px] px-2 text-center [&:has([role=checkbox])]:pr-2"><div className="flex items-center justify-center" onClick={(e) => e.stopPropagation()}><Checkbox aria-label={translateText("全选当前页")} className="after:-inset-2 [@media(pointer:coarse)]:after:-inset-4" checked={allPagedRulesSelected} indeterminate={somePagedRulesSelected && !allPagedRulesSelected} disabled={selectablePagedRuleIds.length === 0 || inlineBatchWorking || selectingAllFiltered || copyActionPending} onCheckedChange={(c) => toggleSelectCurrentPage(Boolean(c))} /></div></TableHead>
                    {effectiveRuleColumns.map(column => <TableHead key={column.id} data-col-id={column.id} className="relative overflow-hidden whitespace-nowrap px-3 text-center"><span className="block truncate" title={translateText(column.label)}>{translateText(column.label)}</span><ColumnResizeHandle column={column} onResize={(w) => tableLayout.setLayout({ ...tableLayout.layout, widths: { ...tableLayout.layout.widths, [column.id]: w } })} onReset={() => { const widths = { ...tableLayout.layout.widths }; delete widths[column.id]; tableLayout.setLayout({ ...tableLayout.layout, widths }); }} /></TableHead>)}
                  </TableRow></TableHeader>
                  {shouldGroupRuleCards ? <TableBody>{desktopRuleGroups.map((g) => <Fragment key={g.type}><TableRow className="border-border bg-muted/35 hover:bg-muted/50"><TableCell colSpan={tableLayout.columns.length + 2} className="p-1">{renderRuleGroupHeader(g, true)}</TableCell></TableRow>{!ruleGroupCollapsed[g.type] && g.rules.map((r: any) => renderRuleTableRow(r))}</Fragment>)}</TableBody>
                    : <SortableReorderContext sortable={ruleSortable} ids={pagedRules.map((r: any) => Number(r.id))} strategy="vertical" restrictToList><TableBody>{pagedRules.map((r: any) => <SortableItem key={r.id} id={Number(r.id)} disabled={ruleSortable.disabled} itemKind="row">{(s) => renderRuleTableRow(r, ruleSortingEnabled ? s : undefined)}</SortableItem>)}</TableBody></SortableReorderContext>}
                </Table>
              </div></CardContent></Card>
            </>}
            <PersistentPagination pagination={rulePagination} itemName={translateText("条规则")} className="mt-5" />
          </> : (
            <Card><CardContent className="p-0">
              {(rules && rules.length > 0) || ruleScopeTotal > 0 || hasActiveRuleFilter ? <div className="flex flex-col items-center justify-center py-16 text-muted-foreground"><FunnelIcon className="mb-3 h-9 w-9 opacity-30" /><h2 className="font-heading text-base font-[450] tracking-[-0.02em] text-balance text-foreground [text-box:trim-both_cap_alphabetic]">{translateText("没有匹配的规则")}</h2>{hasActiveRuleFilter && <Button type="button" variant="outline" size="sm" className="mt-4 gap-2" onClick={clearRuleFilters}><XCircleIcon className="h-3.5 w-3.5" />{translateText("清除筛选")}</Button>}</div>
                : <div className="flex flex-col items-center justify-center px-4 py-20 text-center text-muted-foreground"><div className="mb-4 flex h-12 w-12 items-center justify-center rounded-[8px] border border-border bg-secondary/60 bg-clip-padding"><ArrowsLeftRightIcon className="h-6 w-6 opacity-50" /></div><h2 className="font-heading text-base font-[450] tracking-[-0.02em] text-balance text-foreground [text-box:trim-both_cap_alphabetic]">{translateText("暂无转发规则")}</h2>{!canCreateRule && <p className="mt-2 text-xs text-pretty text-muted-foreground">{user?.role === "admin" ? translateText("请先添加主机并创建隧道或端口转发，再配置转发规则") : translateText("当前账号没有可用的转发资源")}</p>}{canAdd && canCreateRule ? <Button onClick={() => openCreate()} variant="outline" size="sm" className="mt-4 gap-2"><PlusIcon className="h-3.5 w-3.5" />{translateText("创建第一条规则")}</Button> : !canCreateRule && user?.role === "admin" ? <div data-hit-gap-row="md" className="mt-4 flex flex-wrap items-center justify-center gap-2"><Button type="button" size="sm" onClick={() => setLocation("/hosts")} className="gap-2"><HardDrivesIcon className="h-4 w-4" />{translateText("添加主机")}</Button><Button type="button" size="sm" variant="outline" onClick={() => setLocation("/tunnels")} className="gap-2"><GraphIcon className="h-4 w-4" />{translateText("隧道管理")}</Button></div> : null}</div>}
            </CardContent></Card>
          )}
      </ContentTransition>

      {trafficDetailRule && <TcpingDetailDialog ruleId={trafficDetailRule.id} ruleName={trafficDetailRule.name} isForwardChain={!!trafficDetailRule.isForwardChain} open={!!trafficDetailRule} onOpenChange={(v) => { if (!v) setTrafficDetailRule(null); }} />}
      {selfTestRule && <SelfTestDialog ruleId={selfTestRule.id} ruleName={selfTestRule.name} isUdpOnly={isUdpOnlyProtocol(selfTestRuleDetail?.protocol)} sourceLabel={selfTestLinkTestNodeData.sourceLabel} targetLabel={selfTestLinkTestNodeData.targetLabel} nodeMeta={selfTestLinkTestNodeData.nodeMeta} plannedSegments={selfTestLinkTestNodeData.plannedSegments} open={!!selfTestRule} onOpenChange={(v) => { if (!v) setSelfTestRule(null); }} />}

      <Dialog open={showDialog} onOpenChange={(open) => { if (!open) resetForm(); setShowDialog(open); }}>
        <DialogContent className="max-h-[min(92svh,calc(100svh-1.5rem))] w-[calc(100vw-1rem)] grid-rows-[auto_minmax(0,1fr)_auto] gap-4 overflow-hidden p-4 sm:max-h-[min(92svh,calc(100svh-3rem))] sm:w-full sm:max-w-2xl sm:p-6">
          <DialogHeader><DialogTitle>{editingId ? translateText("编辑规则") : translateText("添加转发规则")}</DialogTitle>{!editingId && user?.role === "admin" && createOwnerUserId && <DialogDescription>{translateText("新增规则归属：")}{ruleOperationOwnerLabel}</DialogDescription>}</DialogHeader>
          <div className="-mx-4 min-h-0 touch-pan-y scroll-pb-6 space-y-4 overflow-y-auto overscroll-contain px-4 py-1 sm:-mx-6 sm:px-6">
            <Tabs value={form.routeMode} onValueChange={(v) => setRouteMode(v as RuleRouteMode)} className="space-y-3"><SlidingTabsList items={routeModeTabItems} activeValue={form.routeMode} onValueChange={setRouteMode} ariaLabel={translateText("转发规则类型")} minItemWidthRem={6} fullWidth /></Tabs>
            <RuleRouteTransition transitionKey={`rule-route-${form.routeMode}-${isForwardGroupRouteMode ? "resource" : "direct"}`} className="space-y-3">
              {form.routeMode === "tunnel" && <div className="space-y-2">
                <div className="flex min-h-5 items-center"><Label>{translateText("使用隧道")}</Label></div>
                <Select value={form.tunnelId ? String(form.tunnelId) : undefined} disabled={!availableTunnels.length} onValueChange={(v) => { const id = Number(v), t = id ? tunnelById.get(id) : null; setForm({ ...form, tunnelId: id, hostId: t ? t.entryHostId : null }); }}><SelectTrigger><SelectValue placeholder={translateText("请选择隧道")} /></SelectTrigger><SelectContent>{availableTunnels.map((t: any) => <SelectItem key={t.id} value={String(t.id)} textValue={getTunnelSelectText(t)}>{renderTunnelSelectLabel(t)}</SelectItem>)}</SelectContent></Select>
                {!availableTunnels.length && <p className="text-xs text-pretty text-muted-foreground">{translateText("暂无可用隧道，请先在隧道管理中创建隧道。")}</p>}
                {selectedTunnel && <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-2 text-xs text-muted-foreground"><div className="flex min-w-0 flex-wrap items-center gap-2">{renderTunnelRoute(selectedTunnel, true)}</div>{sourcePortRangeText && <span className="inline-flex h-5 shrink-0 items-center rounded-[4px] bg-secondary/75 bg-clip-padding px-2 font-mono tabular-nums text-foreground [text-box:trim-both_cap_alphabetic]">{translateText("端口 ")}{sourcePortRangeText}</span>}</div>}
              </div>}
              {isForwardGroupRouteMode && <div className="space-y-2">
                <div className="flex min-h-5 items-center"><Label>{routeModeUseLabel(form.routeMode, isLegacyLocalRuleEdit)}</Label></div>
                <Select value={form.forwardGroupId ? String(form.forwardGroupId) : undefined} disabled={!formGroupsForCurrentMode.length} onValueChange={(v) => { const id = Number(v), g = id ? forwardGroupById.get(id) : null; setForm({ ...form, forwardGroupId: id, forwardType: getForwardGroupRuleForwardType(g, form.forwardType), hostId: null, tunnelId: null, failoverEnabled: isForwardChainGroup(g) ? false : form.failoverEnabled }); }}><SelectTrigger><SelectValue placeholder={routeModeSelectPrompt(form.routeMode)} /></SelectTrigger><SelectContent>{formGroupsForCurrentMode.map((g: any) => <SelectItem key={g.id} value={String(g.id)} textValue={getForwardGroupSelectText(g)}>{renderForwardGroupSelectLabel(g)}</SelectItem>)}</SelectContent></Select>
                {isLegacyLocalRuleEdit && form.routeMode === "local" && <p className="text-xs text-pretty text-muted-foreground">{translateText("旧版端口转发规则需要选择新版端口转发，保存后会保留当前目标地址和端口配置。")}</p>}
                {form.routeMode === "local" && !canUseSavedLocalForward && <p className="text-xs text-pretty text-muted-foreground">{translateText("暂无可用端口转发，请先在隧道管理中创建并启用。")}</p>}
                {selectedForwardGroup && <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-2 text-xs text-muted-foreground"><div className="flex min-w-0 flex-wrap items-center gap-2"><Badge variant="outline" className="h-5 font-mono text-[11px] font-normal">{FORWARD_TYPE_LABELS[effectiveRouteForwardType] || effectiveRouteForwardType}</Badge>{renderGroupMemberChips(selectedForwardGroup.members || [], "inline-flex h-5 items-center rounded-[4px] bg-secondary/75 bg-clip-padding px-2 text-foreground [text-box:trim-both_cap_alphabetic]")}</div>{sourcePortRangeText && <span className="inline-flex h-5 shrink-0 items-center rounded-[4px] bg-secondary/75 bg-clip-padding px-2 font-mono tabular-nums text-foreground [text-box:trim-both_cap_alphabetic]">{translateText("端口 ")}{sourcePortRangeText}</span>}</div>}
              </div>}
            </RuleRouteTransition>
            <div className="grid min-w-0 grid-cols-1 items-start gap-3 sm:grid-cols-2 [&>*]:min-w-0">
              <div className={cn("space-y-2", !isForwardGroupRouteMode && form.routeMode === "local" && "sm:col-span-2")}><div className="flex min-h-5 items-center"><Label>{translateText("规则名称")}</Label></div><Input placeholder={translateText("例如: Web 服务转发")} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
              {!isForwardGroupRouteMode && form.routeMode === "local" && (() => {
                const hostTools = (selectedHost as any)?.forwardTools as Partial<Record<ForwardType, boolean>> | undefined;
                const hostReasons = (selectedHost as any)?.forwardToolReasons as Partial<Record<ForwardType, string>> | undefined;
                const jfHostUnsupported = Boolean(selectedHost) && (hostTools?.justforward === false || (Boolean((selectedHost as any)?.isOnline) && hostTools?.justforward === undefined));
                return (
                  <div className="space-y-2">
                    <div className="flex min-h-5 items-center"><Label>{translateText("转发工具")}</Label></div>
                    <Select value={form.forwardType} onValueChange={(v) => setForm({ ...form, forwardType: v as any, tunnelId: null })}>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>{usableForwardTypes.map((t) => {
                        const dis = t === "justforward" && jfHostUnsupported;
                        return <SelectItem key={t} value={t} disabled={dis}>{FORWARD_TYPE_LABELS[t]}{dis ? ` (${translateText("当前主机不支持")})` : ""}</SelectItem>;
                      })}</SelectContent>
                    </Select>
                    {jfHostUnsupported && hostReasons?.justforward && <p className="text-[11px] text-pretty text-muted-foreground">{hostReasons.justforward}</p>}
                  </div>
                );
              })()}
              <div className="space-y-2">
                <div className="flex min-h-5 items-center justify-between gap-2"><Label>{translateText("源端口")}</Label>{hasSelectedPortResource && sourcePortRangeText && <span className="truncate font-mono text-[11px] tabular-nums text-kumo-subtle" title={translateText("允许端口范围: {0}", [sourcePortRangeText])}>{translateText("允许端口范围: {0}", [sourcePortRangeText])}</span>}</div>
                <div className="flex items-center gap-2">
                  <div className="relative min-w-0 flex-1">
                    <Input type="text" pattern="[0-9]*" placeholder={translateText("留空自动分配")} value={form.sourcePort || ""} inputMode="numeric" onChange={(e) => { latestPortCheckRef.current += 1; setPortRangeError(null); setPortStatus("idle"); setForm({ ...form, sourcePort: parseInt(e.target.value) || 0 }); }} className={cn("pr-20 font-mono tabular-nums", portStatus === "used" ? "border-destructive/50 ring-1 ring-destructive/20" : portStatus === "available" ? "border-[#297a3a]/45 ring-1 ring-[#297a3a]/15 dark:border-[#3dd68c]/45 dark:ring-[#3dd68c]/15" : "")} />
                    {portStatus !== "idle" && (() => {
                      const indicator = <div className={cn("absolute right-3 top-1/2 inline-flex max-w-[5rem] -translate-y-1/2 items-center gap-1 text-[11px] font-medium", portStatus === "checking" ? "text-muted-foreground" : portStatus === "used" ? "text-destructive" : "text-[var(--ink-terminal)]")}><IconMorph activeKey={portStatus} className="h-3.5 w-3.5 shrink-0" items={[{ key: "checking", icon: <SpinnerGapIcon className="justforward-icon-spin h-3.5 w-3.5" /> }, { key: "used", icon: <XCircleIcon className="h-3.5 w-3.5" /> }, { key: "available", icon: <CheckCircleIcon className="h-3.5 w-3.5" /> }]} /><span className="truncate">{portStatus === "checking" ? translateText("检测中") : portStatusHint?.text || translateText(portStatus === "used" ? "不可用" : "可用")}</span></div>;
                      return portStatusHint?.title ? <Tooltip><TooltipTrigger asChild>{indicator}</TooltipTrigger><TooltipContent>{portStatusHint.title}</TooltipContent></Tooltip> : indicator;
                    })()}
                  </div>
                  <Tooltip><TooltipTrigger asChild><span className="inline-flex shrink-0"><Button type="button" variant="outline" size="icon" className="h-9 w-9 shrink-0" onClick={handleRandomPort} aria-label={translateText("随机分配端口")} disabled={isForwardGroupRouteMode ? !form.forwardGroupId : !form.hostId}><ShuffleIcon className="h-4 w-4 shrink-0" /></Button></span></TooltipTrigger><TooltipContent>{translateText("随机分配端口")}</TooltipContent></Tooltip>
                </div>
                <div className="min-h-4">{(portConfigurationError || portRangeError) && <p role="status" aria-live="polite" className="text-xs leading-4 text-pretty text-destructive" data-testid="rule-port-diagnostic">{translateErrorNotificationText(portConfigurationError || portRangeError || "")}</p>}</div>
              </div>
            </div>
            <div className="space-y-2">
              <div className="flex min-h-5 items-center justify-between gap-2"><Label>{translateText("远程地址")} <span className="text-destructive">*</span></Label>{remoteAddressCount > 1 && <Badge variant="secondary" className="h-5 px-2 text-[11px] font-normal tabular-nums">{translateText("共 {0} 个地址", [remoteAddressCount])}</Badge>}</div>
              <Textarea rows={3} className="min-h-24 font-mono text-sm leading-relaxed tabular-nums" spellCheck={false} placeholder={"192.168.1.1:3000\n[2001:db8::1]:443\nexample.com:8000"} value={form.remoteAddressesText} onChange={(e) => { const txt = e.target.value, p = parseRemoteAddressesInput(txt), f = p.targets[0]; setForm((prev) => ({ ...prev, remoteAddressesText: txt, targetIp: f?.targetIp ?? "", targetPort: f?.targetPort ?? 0, failoverEnabled: p.targets.length > 1 })); }} />
              <div className="min-h-4">{parsedRemoteAddresses.error && <p role="status" aria-live="polite" className="text-xs leading-4 text-pretty text-destructive">{parsedRemoteAddresses.error}</p>}</div>
            </div>
            {kernelForwardWarning && <AmberWarningBox text={kernelForwardWarning} className="text-sm" />}
            {remoteAddressCount > 1 && !canUseMainBackup && <AmberWarningBox text={mainBackupDisabledText} />}
            {canUseMainBackup && <div className="space-y-2"><Label>{translateText("负载策略")}</Label><Select value={form.failoverStrategy || "fallback"} onValueChange={(r) => setForm((p) => ({ ...p, failoverEnabled: parseRemoteAddressesInput(p.remoteAddressesText).targets.length > 1, failoverStrategy: normalizeFailoverStrategy(r) }))}><SelectTrigger className="h-9 w-full"><SelectValue /></SelectTrigger><SelectContent>{failoverStrategyOptions.map((o) => <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>)}</SelectContent></Select></div>}
            {user?.role === "admin" && <RuleLimitsForm key={`${showDialog}-${editingId}`} value={form.limits} onChange={(limits) => setForm((p) => ({ ...p, limits }))} />}
          </div>
          <DialogFooter data-hit-gap-row="md" className="shrink-0 gap-2 pt-2">
            <Button variant="outline" onClick={() => { setShowDialog(false); resetForm(); }}>{translateText("取消")}</Button>
            <Button onClick={handleSubmit} className="gap-2" disabled={isPending || !form.name || (!isForwardGroupRouteMode && !form.hostId) || !remoteAddressCount || !!parsedRemoteAddresses.error || (remoteAddressCount > 1 && !canUseMainBackup) || portStatus === "used" || (form.routeMode === "local" && !canUseSavedLocalForward) || (form.routeMode === "tunnel" && !form.tunnelId) || (isForwardGroupRouteMode && !form.forwardGroupId)}><IconSwitch active={isPending} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<CheckIcon className="h-4 w-4 shrink-0" />} className="h-4 w-4" />{isPending ? translateText("处理中...") : editingId ? translateText("保存") : translateText("创建")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={showExportDialog} onOpenChange={setShowExportDialog}>
        <DialogContent className="grid-rows-[auto_minmax(0,1fr)_auto] gap-3 overflow-hidden sm:max-w-2xl">
          <DialogHeader><DialogTitle className="flex items-center gap-2"><DownloadSimpleIcon className="h-5 w-5" />{translateText("导出转发数据")}</DialogTitle></DialogHeader>
          <div className="min-h-0 touch-pan-y space-y-4 overflow-x-hidden overflow-y-auto overscroll-contain px-1 py-1">
            {renderScopeResourceFields({ scope: exportScopeType, resources: exportResources, resourceId: exportResourceId, showCounts: true, onScopeChange: (ns) => { exportUserPickedRef.current = true; setExportScopeType(ns); const list = getTransferResources(ns), m = list.find((r: any) => getRulesForTransferScope(ns, String(r.id)).length > 0); setExportResourceId(m ? String(m.id) : list[0] ? String(list[0].id) : ""); }, onResourceChange: (v) => { exportUserPickedRef.current = true; setExportResourceId(v); } })}
            <div className="space-y-2"><div className="flex items-center justify-between gap-2"><Label>{translateText("导出内容")}</Label><span className="text-xs tabular-nums text-muted-foreground">{fullRulesQuery.isFetching && !fullRulesQuery.data ? translateText("读取中...") : translateText("共 {0} 条规则", [exportableRules.length])}</span></div><Textarea value={exportText} readOnly rows={10} spellCheck={false} placeholder={translateText("当前选择没有可导出的规则")} className="min-h-48 max-h-80 font-mono text-xs leading-relaxed tabular-nums" /></div>
          </div>
          <DialogFooter data-hit-gap-row="md" className="gap-2 pt-2"><Button type="button" variant="outline" onClick={() => setShowExportDialog(false)}>{translateText("关闭")}</Button><Button type="button" variant="outline" onClick={handleCopyExportText} disabled={!exportText} className="gap-2"><IconSwitch active={exportCopied} activeIcon={<CheckIcon className="h-4 w-4 text-[var(--ink-terminal)]" />} inactiveIcon={<CopyIcon className="h-4 w-4" />} className="h-4 w-4" />{translateText("复制内容")}</Button><Button type="button" onClick={handleDownloadExportTxt} disabled={!exportText} className="gap-2"><DownloadSimpleIcon className="h-4 w-4" />{translateText("下载 TXT")}</Button></DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={showImportDialog} onOpenChange={(open) => { if (!importingRules || ruleTaskEnqueued) setShowImportDialog(open); }}>
        <DialogContent className="grid-rows-[auto_minmax(0,1fr)_auto] gap-3 overflow-hidden sm:max-w-2xl">
          <DialogHeader><DialogTitle className="flex items-center gap-2"><UploadSimpleIcon className="h-5 w-5" />{translateText("导入转发数据")}</DialogTitle></DialogHeader>
          <div className="min-h-0 touch-pan-y space-y-4 overflow-x-hidden overflow-y-auto overscroll-contain px-1 py-1">
            {renderScopeResourceFields({ scope: importScopeType, resources: importResources, resourceId: importResourceId, disabled: importingRules, onScopeChange: (ns) => { setImportScopeType(ns); const f = getImportResources(ns)[0]; setImportResourceId(f ? String(f.id) : ""); }, onResourceChange: setImportResourceId })}
            {selectedImportResource && <div className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border bg-secondary/45 bg-clip-padding px-3 py-2 text-xs text-muted-foreground"><div className="flex min-w-0 flex-wrap items-center gap-2"><Badge variant="outline" className="h-5 font-mono text-[11px] font-normal">{forwardTypeDisplayLabel(importTargetForwardType)}</Badge>{!importTargetSupportsMultiTarget && <span>{translateText("仅支持单目标地址")}</span>}</div><span className="shrink-0 font-mono tabular-nums text-foreground">{translateText("允许端口范围: {0}", [importAllowedPortRangeText])}</span></div>}
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2"><Label htmlFor="flux-import-textarea">{translateText("导入数据")}</Label><div className="flex items-center gap-2"><input ref={importFileInputRef} key={importFileInputKey} type="file" accept=".txt,text/plain" onChange={handleLoadImportTxtFile} disabled={importingRules} className="sr-only" /><Button type="button" variant="outline" size="sm" className="h-8 gap-2 px-3 text-xs" disabled={importingRules} onClick={() => importFileInputRef.current?.click()}><UploadSimpleIcon className="h-3.5 w-3.5 shrink-0" />{translateText("读取 TXT 文件")}</Button></div></div>
              <Textarea id="flux-import-textarea" value={importText} onChange={(e) => setImportText(e.target.value)} disabled={importingRules} rows={8} spellCheck={false} placeholder={translateText("example.com:8080|Web 服务|10001\n[2001:db8::1]:443|IPv6 转发\n3.3.3.3:80,4.4.4.4:80|多目标负载|10002")} className="min-h-40 max-h-64 font-mono text-xs leading-relaxed tabular-nums" />
            </div>
            {importResults.length > 0 && <div className="space-y-2">
              <div className="flex items-center justify-between gap-2"><Label>{translateText("导入结果")}</Label><span className="text-xs tabular-nums text-muted-foreground">{translateText("成功 {0} / 总计 {1}", [importResults.filter((i) => i.success).length, importResults.length])}</span></div>
              <div className="max-h-48 space-y-1 overflow-y-auto rounded-[8px] border border-border bg-clip-padding p-1">{importResults.map((r) => <div key={`${r.lineNumber}-${r.line}`} className={cn("rounded-[4px] border bg-clip-padding px-3 py-2 text-xs", r.success ? "border-[#297a3a]/30 bg-[#297a3a]/8 text-[var(--ink-terminal)] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10" : "border-destructive/30 bg-destructive/5 text-destructive")}><div className="flex items-start gap-2">{r.success ? <CheckCircleIcon className="mt-1 h-3.5 w-3.5 shrink-0" /> : <XCircleIcon className="mt-1 h-3.5 w-3.5 shrink-0" />}<div className="min-w-0 flex-1 space-y-1"><div className="flex items-center gap-2"><span className="shrink-0 font-mono font-medium tabular-nums">#{r.lineNumber}</span><code className="truncate font-mono tabular-nums text-foreground/80">{r.line}</code></div><p className="break-words text-pretty">{r.message}</p></div></div></div>)}</div>
            </div>}
          </div>
          <DialogFooter data-hit-gap-row="md" className="gap-2 pt-2"><Button type="button" variant="outline" onClick={() => setShowImportDialog(false)} disabled={importingRules && !ruleTaskEnqueued}>{translateText(ruleTaskEnqueued ? "后台执行" : "关闭")}</Button><Button type="button" onClick={handleImportRules} disabled={!importText.trim() || !selectedImportResource || importingRules} className="gap-2"><IconSwitch active={importingRules} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<UploadSimpleIcon className="h-4 w-4 shrink-0" />} className="h-4 w-4" />{translateText("开始导入")}</Button></DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={showCopyDialog} onOpenChange={(open) => (!copyActionPending || ruleTaskEnqueued) && setShowCopyDialog(open)}>
        <DialogContent className="grid-rows-[auto_minmax(0,1fr)_auto] gap-3 overflow-hidden sm:max-w-[640px]">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2"><ClipboardTextIcon className="h-5 w-5" />{translateText("批量管理转发规则")}</DialogTitle>
            <div className="flex min-w-0 items-center gap-3 pt-2 text-left"><Label htmlFor="batch-manage-operation" className="shrink-0">{translateText("操作方式")}</Label><Select value={copyManageMode} onValueChange={(mode) => switchCopyManageMode(mode as RuleBatchManageMode)} disabled={copyActionPending}><SelectTrigger id="batch-manage-operation" className="min-w-0 flex-1"><SelectValue /></SelectTrigger><SelectContent>{ruleBatchModes().map((mode) => <SelectItem key={mode} value={mode} disabled={!ruleBatchModeAvailable(mode, batchAccess)}>{batchModeLabels[mode]}</SelectItem>)}</SelectContent></Select></div>
          </DialogHeader>
          <div ref={copyBodyRef} className="-mx-1 min-h-0 touch-pan-y space-y-3 overflow-x-hidden overflow-y-auto overscroll-contain px-1 py-1">
            {batchSteps.length > 1 && <div className="flex items-center justify-between gap-2 text-sm font-medium"><span>{batchStepLabels[batchSteps[batchStep - 1]]}</span><span className="text-xs tabular-nums text-muted-foreground">{batchStep} / {batchSteps.length}</span></div>}
            {batchStep > 1 && <div className="flex min-w-0 items-center justify-between gap-2 rounded-[8px] bg-muted/40 bg-clip-padding px-3 py-2 text-sm tabular-nums"><span>{translateText("已选择 {0} 条规则", [selectedBatchRuleCount])}</span><Button type="button" size="sm" variant="ghost" className="h-8 shrink-0 px-2 text-xs" disabled={copyActionPending} onClick={() => setBatchStep(1)}>{translateText("重新选择")}</Button></div>}
            {batchIsFinalStep && isBatchCopyMode ? <div className="space-y-3">
              <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-3 rounded-[8px] border border-border bg-clip-padding p-3 text-sm tabular-nums">
                <dt className="text-muted-foreground">{translateText("操作")}</dt><dd>{translateText("批量复制")}</dd>
                <dt className="text-muted-foreground">{translateText("所属用户")}</dt><dd className="break-words">{ruleOperationOwnerLabel}</dd>
                <dt className="text-muted-foreground">{translateText("目标资源")}</dt><dd className="min-w-0 space-y-1 break-words">{selectedCopyTargetResources.slice(0, 4).map((r: any) => <p key={r.id}>{getTransferResourceLabel(copyTargetScopeType, r)}</p>)}{selectedBatchTargetCount > 4 && <p className="text-xs tabular-nums text-muted-foreground">{translateText("共 {0} 个目标", [selectedBatchTargetCount])}</p>}</dd>
                <dt className="text-muted-foreground">{translateText("预计新增")}</dt><dd className="tabular-nums">{translateText("{0} 条规则", [selectedBatchRuleCount * selectedBatchTargetCount])}</dd>
                <dt className="text-muted-foreground">{translateText("端口冲突处理")}</dt><dd>{copyConflictStrategy === "auto" ? translateText("自动分配新端口") : copyConflictStrategy === "skip" ? translateText("跳过冲突规则") : translateText("遇到冲突时报错")}</dd>
              </dl>
            </div> : isBatchOperateMode ? <div className="space-y-3">{batchRuleSelectionPanel}<div role="status" aria-hidden={!copyWorking || undefined} className={cn("flex min-h-5 items-center gap-2 text-xs text-muted-foreground transition-opacity duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none", copyWorking ? "opacity-100" : "pointer-events-none opacity-0")}><SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />{translateText("处理中...")}</div></div> : (
              <div className="space-y-3">
                {batchStep === 1 && batchRuleSelectionPanel}
                {batchStep === 2 && (isBatchEditMode ? <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2"><Label>{translateText("批量编辑内容")}</Label><div className="inline-flex shrink-0 items-center gap-2 self-start whitespace-nowrap rounded-full border border-border bg-secondary bg-clip-padding px-3 py-1 font-mono text-[11px] text-foreground [text-box:trim-both_cap_alphabetic]">{hasBatchEditChanges ? translateText("按填写项替换") : translateText("未设置替换项")}</div></div>
                  <div className="space-y-3 rounded-[8px] border border-border bg-muted/20 bg-clip-padding p-3">
                    <div className="flex items-center justify-between gap-2"><Label className="text-sm">{translateText("替换入口资源")}</Label><span className="text-xs text-muted-foreground">{hasBatchEditRouteSelection ? translateText("已设置新入口") : translateText("保持原入口")}</span></div>
                    <div className="space-y-2"><Label>{translateText("入口类型")}</Label><Select value={batchEditForm.routeMode} onValueChange={(v) => setBatchEditRouteMode(v as RuleRouteMode)} disabled={copyActionPending}><SelectTrigger className="h-9 text-xs"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="tunnel" disabled={!canUseGost}>{translateText("隧道转发")}</SelectItem><SelectItem value="local" disabled={!canUseSavedLocalForward}>{translateText("端口转发")}</SelectItem></SelectContent></Select></div>
                    {batchEditForm.routeMode === "tunnel" ? <div className="space-y-2">
                      <Label>{translateText("使用隧道")}</Label>
                      <Select value={batchEditForm.tunnelId ? String(batchEditForm.tunnelId) : "none"} disabled={copyActionPending} onValueChange={(v) => { const nid = v === "none" ? null : Number(v), nt = nid ? tunnelById.get(nid) : null; setBatchEditForm((p) => ({ ...p, tunnelId: nid, forwardGroupId: null, forwardType: tunnelRuleForwardType(nt) })); }}><SelectTrigger className="h-9 text-xs"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="none">{translateText("不替换入口")}</SelectItem>{supportedTunnels.map((t: any) => <SelectItem key={t.id} value={String(t.id)} textValue={getTunnelSelectText(t)}>{renderTunnelSelectLabel(t)}</SelectItem>)}</SelectContent></Select>
                      {selectedBatchEditTunnel && <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">{renderTunnelRoute(selectedBatchEditTunnel, true)}<span className="inline-flex h-5 items-center rounded-[4px] bg-card bg-clip-padding px-2 [box-shadow:var(--geist-shadow-subtle-2)] [text-box:trim-both_cap_alphabetic]">{getTunnelDisplay(selectedBatchEditTunnel).shortLabel}</span></div>}
                    </div> : <div className="space-y-2">
                      <Label>{routeModeUseLabel(batchEditForm.routeMode)}</Label>
                      <Select value={batchEditForm.forwardGroupId ? String(batchEditForm.forwardGroupId) : "none"} disabled={copyActionPending} onValueChange={(v) => { const nid = v === "none" ? null : Number(v), g = nid ? forwardGroupById.get(nid) : null; setBatchEditForm((p) => ({ ...p, forwardGroupId: nid, tunnelId: null, forwardType: getForwardGroupRuleForwardType(g, p.forwardType) })); }}><SelectTrigger className="h-9 text-xs"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="none">{translateText("不替换入口")}</SelectItem>{batchEditAvailableGroups.map((g: any) => <SelectItem key={g.id} value={String(g.id)} textValue={getForwardGroupSelectText(g)}>{renderForwardGroupSelectLabel(g)}</SelectItem>)}</SelectContent></Select>
                      {selectedBatchEditForwardGroup && <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">{renderGroupMemberChips(selectedBatchEditForwardGroup.members || [], "inline-flex h-5 items-center rounded-[4px] bg-card bg-clip-padding px-2 [box-shadow:var(--geist-shadow-subtle-2)] [text-box:trim-both_cap_alphabetic]")}</div>}
                    </div>}
                  </div>
                  <div className="space-y-3 rounded-[8px] border border-border bg-muted/20 bg-clip-padding p-3">
                    <div className="flex items-center justify-between gap-2"><Label className="text-sm">{translateText("替换目标地址")}</Label><span className="text-xs text-muted-foreground">{hasBatchEditTargetIpChange || hasBatchEditTargetPortChange ? translateText("按填写项替换") : translateText("保持原目标")}</span></div>
                    <div className="grid gap-3 sm:grid-cols-2">
                      <div className="space-y-2"><Label>{translateText("目标地址")}</Label><Input placeholder={translateText("留空则保持原目标地址")} value={batchEditForm.targetIp} onChange={(e) => setBatchEditForm((p) => ({ ...p, targetIp: e.target.value }))} disabled={copyActionPending} /></div>
                      <div className="space-y-2"><Label>{translateText("目标端口")}</Label><Input type="number" min={1} max={65535} step={1} className="font-mono tabular-nums" placeholder={translateText("留空则保持原目标端口")} value={batchEditForm.targetPort || ""} onChange={(e) => setBatchEditForm((p) => ({ ...p, targetPort: parseInt(e.target.value) || 0 }))} disabled={copyActionPending} /></div>
                    </div>
                  </div>
                  {renderConflictStrategySelect(!hasBatchEditRouteSelection)}
                </div> : <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2"><Label>{translateText("复制目标")}</Label><div className="inline-flex shrink-0 items-center gap-2 self-start whitespace-nowrap rounded-full border border-[#297a3a]/30 bg-[#297a3a]/8 bg-clip-padding px-3 py-1 font-mono text-[11px] tabular-nums text-[var(--ink-terminal)] [text-box:trim-both_cap_alphabetic] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10"><span>{translateText("已选目标")}</span><span className="inline-flex h-5 items-center rounded-full bg-card px-2 tabular-nums">{selectedBatchTargetCount}</span></div></div>
                  <div className="grid gap-2 sm:grid-cols-[10rem_minmax(0,1fr)]"><Select value={copyTargetScopeType} disabled={copyActionPending} onValueChange={(v) => { commitCopyTargetSelection(v as RuleTransferScopeType, []); setCopyTargetSearch(""); }}><SelectTrigger className="h-9 text-xs"><SelectValue /></SelectTrigger><SelectContent>{ruleTransferScopeOptions.map((o) => <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>)}</SelectContent></Select><ClearableSearchInput value={copyTargetSearch} onChange={setCopyTargetSearch} disabled={copyActionPending} placeholder={translateText("查找") + copyTargetScopeLabel} clearLabel={translateText("清空目标查找")} /></div>
                  {renderConflictStrategySelect(copyActionPending)}
                  <div className="flex flex-wrap items-center gap-2" data-hit-gap-row="md">
                    <Button type="button" variant="outline" size="sm" className="h-8 px-2 text-xs" disabled={!filteredCopyTargetResources.length || copyActionPending} onClick={() => { const vis = filteredCopyTargetResources.map((r: any) => Number(r.id)), cur = copyTargetSelectionRef.current, ids = cur.scopeType === copyTargetScopeType ? cur.resourceIds : [], idSet = new Set(ids); commitCopyTargetSelection(copyTargetScopeType, updateSelectionIds(ids, vis.length > 0 && vis.every((id) => idSet.has(id)) ? { type: "deselect", ids: vis } : { type: "selectAll", ids: vis })); }}>{allVisibleCopyTargetsSelected ? translateText("取消") : translateText("全选")}</Button>
                    <Button type="button" variant="ghost" size="sm" className="h-8 px-2 text-xs" onClick={() => commitCopyTargetSelection(copyTargetScopeType, [])} disabled={!copyTargetResourceIds.length || copyActionPending}>{translateText("清空目标")}</Button>
                    <span className="text-xs text-muted-foreground tabular-nums">{filteredCopyTargetResources.length}{translateText(" 项")}</span>
                  </div>
                  <div className="space-y-1 rounded-[8px] border border-border bg-clip-padding p-1">{filteredCopyTargetResources.length > 0 ? filteredCopyTargetResources.map((r: any) => { const checked = copyTargetResourceIdSet.has(Number(r.id)); return <label key={`${copyTargetScopeType}:${r.id}`} className={cn("flex cursor-pointer items-start gap-3 rounded-[4px] bg-clip-padding p-2 transition-[background-color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none hover:bg-secondary/70", checked ? "bg-secondary/70 [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--foreground)_28%,transparent)]" : "bg-card [box-shadow:var(--geist-shadow-subtle-2)]")}><Checkbox aria-label={String(r.name || r.id)} className="mt-1" checked={checked} disabled={copyActionPending} onCheckedChange={(c) => toggleCopyTargetResource(Number(r.id), c, copyTargetScopeType)} /><span className="min-w-0 flex-1">{renderTransferResourceOption(copyTargetScopeType, r, true)}</span></label>; }) : <div className="py-10 text-center text-sm text-muted-foreground">{translateText("没有可选择的")}{copyTargetScopeLabel}</div>}</div>
                  <div className="rounded-[8px] border border-[#297a3a]/30 bg-[#297a3a]/8 bg-clip-padding px-3 py-2 text-xs leading-5 tabular-nums text-[var(--ink-terminal)] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10">{selectedCopyTargetResources.length > 0 ? <><span className="font-medium">{translateText("本次复制目标：")}</span><span>{selectedCopyTargetResources.slice(0, 4).map((r: any, i: number) => <span key={`${copyTargetScopeType}-summary-${r.id}`}>{i > 0 ? "、" : ""}{getTransferResourceLabel(copyTargetScopeType, r)} (#{Number(r.id)})</span>)}{selectedCopyTargetResources.length > 4 ? translateText(" 等 {0} 个目标", [selectedCopyTargetResources.length]) : ""}</span></> : <span>{translateText("尚未选择复制目标")}</span>}</div>
                </div>)}
              </div>
            )}
          </div>
          <DialogFooter data-hit-gap-row="md" className="gap-2 pt-2 sm:justify-between">
            {ruleTaskEnqueued ? <Button variant="outline" onClick={() => setShowCopyDialog(false)}>{translateText("后台执行")}</Button>
              : isBatchOperateMode ? <div className="flex w-full flex-wrap items-center justify-between gap-2"><div data-hit-gap-row="md" className="grid w-full grid-cols-2 gap-2 sm:flex sm:w-auto sm:flex-wrap"><Button variant="outline" onClick={() => handleBatchRuleOperation("enable")} disabled={copyActionPending || !selectedBatchRuleCount}><PlayIcon className="h-4 w-4 shrink-0" />{translateText("启用")}</Button><Button variant="outline" onClick={() => handleBatchRuleOperation("pause")} disabled={copyActionPending || !selectedBatchRuleCount}><PauseIcon className="h-4 w-4 shrink-0" />{translateText("暂停")}</Button><Button variant="outline" onClick={() => handleBatchRuleOperation("restart")} disabled={copyActionPending || !selectedBatchRuleCount}><ArrowCounterClockwiseIcon className="h-4 w-4 shrink-0" />{translateText("重启")}</Button><Button variant="destructive" onClick={handleBatchDeleteRules} disabled={copyActionPending || !selectedBatchRuleCount}><TrashIcon className="h-4 w-4 shrink-0" />{translateText("删除所选")}</Button></div><Button variant="outline" className="w-full sm:w-auto" disabled={copyActionPending} onClick={() => setShowCopyDialog(false)}>{translateText("关闭")}</Button></div>
              : !batchIsFinalStep ? <><Button variant="outline" disabled={copyActionPending} onClick={() => (batchStep > 1 ? setBatchStep(batchStep - 1) : setShowCopyDialog(false))}>{batchStep > 1 ? translateText("上一步") : translateText("取消")}</Button><Button type="button" disabled={!batchCanAdvance} onClick={() => setBatchStep(batchStep + 1)}>{translateText("下一步")}</Button></>
              : <><Button variant="outline" onClick={() => setBatchStep(batchStep - 1)} disabled={copyActionPending}>{translateText("上一步")}</Button><div data-hit-gap-row="md" className="flex flex-wrap gap-2"><Button variant="outline" onClick={() => setShowCopyDialog(false)} disabled={copyActionPending}>{translateText("取消")}</Button><Button type="button" variant={isBatchEditMode ? "default" : "outline"} className="gap-2" onClick={isBatchEditMode ? handleBatchEditRules : handleCopyRules} disabled={isBatchEditMode ? batchEditDisabled : batchCopyDisabled}><IconMorph activeKey={copyActionPending ? "pending" : isBatchEditMode ? "edit" : "copy"} className="h-4 w-4" items={[{ key: "pending", icon: <SpinnerGapIcon className="justforward-icon-spin h-4 w-4" /> }, { key: "edit", icon: <PencilSimpleIcon className="h-4 w-4" /> }, { key: "copy", icon: <ClipboardTextIcon className="h-4 w-4" /> }]} />{isBatchEditMode ? translateText("应用批量编辑") : translateText("复制所选规则")}</Button></div></>}
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!resetTrafficTarget} onOpenChange={(open) => !open && !resetTrafficMutation.isPending && setResetTrafficTarget(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader><DialogTitle>{resetTrafficTarget?.scope === "all" ? translateText("重置全部规则数据") : translateText("重置规则数据")}</DialogTitle><DialogDescription>{resetTrafficTarget?.scope === "all" ? translateText("确认重置{0}的全部规则统计数据？此操作包含其他分页中的规则，不受链路和搜索筛选影响。", [filterUser === "all" ? translateText("所有用户") : filterUser === "self" ? translateText("我的规则") : translateText("所选用户")]) : translateText("确认重置规则 \"{0}\" 的所有统计数据？", [resetTrafficTarget?.rule?.name || ""])}</DialogDescription></DialogHeader>
          <div className="rounded-[8px] border border-border bg-secondary/70 bg-clip-padding p-3 text-xs leading-5 text-pretty text-foreground">{translateText("这里只清除规则页面展示的统计数据，不会清除用户账户的已用流量配额。")}</div>
          <DialogFooter data-hit-gap-row="md"><Button variant="outline" onClick={() => setResetTrafficTarget(null)} disabled={resetTrafficMutation.isPending}>{translateText("取消")}</Button><Button variant="destructive" onClick={handleConfirmResetTraffic} disabled={!resetTrafficTarget || resetTrafficMutation.isPending || (resetTrafficTarget.scope === "all" && ruleScopeTotal === 0)} className="gap-2"><IconSwitch active={resetTrafficMutation.isPending} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<ArrowCounterClockwiseIcon className="h-4 w-4 shrink-0" />} className="h-4 w-4" />{resetTrafficMutation.isPending ? translateText("重置中...") : translateText("确认重置")}</Button></DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!deleteRule} onOpenChange={(open) => !open && setDeleteRule(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader><DialogTitle>{translateText("删除转发规则")}</DialogTitle><DialogDescription>{translateText("确认删除 \"{0}\"？", [deleteRule?.name || ""])}</DialogDescription></DialogHeader>
          <DialogFooter data-hit-gap-row="md"><Button variant="outline" onClick={() => setDeleteRule(null)}>{translateText("取消")}</Button><Button variant="destructive" className="gap-2" disabled={!deleteRule || deleteMutation.isPending} onClick={() => { if (!deleteRule) return; deleteMutation.mutate({ id: deleteRule.id }); setDeleteRule(null); }}><IconSwitch active={deleteMutation.isPending} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />} inactiveIcon={<TrashIcon className="h-4 w-4 shrink-0" />} className="h-4 w-4" />{translateText("删除")}</Button></DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export default function RulesPage() {
  return <DashboardLayout><RulesContent /></DashboardLayout>;
}
